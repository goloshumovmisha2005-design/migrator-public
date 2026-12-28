// Разбор Check Point ShowPolicyPackage JSON в нейтральный пакет.
//
// Отличие от pfSense: правило не содержит адресов и портов inline, а ссылается
// на объекты словаря по UID или имени. Сначала строится словарь объектов,
// затем ссылки правил разрешаются в ключи нейтрального пакета.
//
// Границы объёма: только L3/L4. Прикладные объекты не переносятся и дают issue.
// Несколько слоёв политик — неоднозначность выбора, тоже issue.
//
// Путь: internal/legacy/checkpoint.go
package legacy

import (
	"strconv"
	"strings"

	"migrator-go/internal/intake/pt"
)

// CheckPointZones — обязательное сопоставление зон для Check Point.
type CheckPointZones struct {
	SourceZone string `json:"source_zone"`
	DestZone   string `json:"dest_zone"`
}

const maxServiceGroupDepth = 8

type cpObject struct {
	uid  string
	name string
	kind string
	node *Node
}

type cpIndex struct {
	byUID  map[string]cpObject
	byName map[string]cpObject
}

func (ix cpIndex) resolve(ref string) (cpObject, bool) {
	if o, ok := ix.byUID[ref]; ok {
		return o, true
	}
	o, ok := ix.byName[ref]
	return o, ok
}

func isAnyKind(o cpObject) bool {
	return strings.EqualFold(o.kind, "Any") || strings.EqualFold(o.name, "Any")
}

func isAddressKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "host", "network", "address-range", "group":
		return true
	}
	return false
}

func isServiceKind(kind string) bool {
	switch strings.ToLower(kind) {
	case "service-tcp", "service-udp", "service-icmp", "service-icmp-proto", "service-group":
		return true
	}
	return false
}

// BuildCheckPoint нормализует разобранный JSON в нейтральный пакет.
func BuildCheckPoint(root *Node, zones CheckPointZones, sourceName string) (Package, error) {
	if root == nil {
		return Package{}, errEmptyTree()
	}

	pkg := Package{
		NetworkLists: []pt.NetworkList{},
		Services:     []pt.Service{},
		Rules:        []pt.FirewallRule{},
		Report: Report{
			Source: sourceName,
			Status: StatusReady,
			Issues: []Issue{},
			Notes: []string{
				"Пакет получен из экспорта Check Point; совпадение с реальной выгрузкой проверяется на санитайзненном образце.",
				"Переносится только L3/L4; прикладные объекты и NAT вне объёма.",
				"Все правила переносятся выключенными; включение — ручная операция оператора.",
				"Зоны взяты из явного сопоставления; в access-rule зон нет.",
			},
		},
	}
	addIssue := func(rule, origin, kind, detail string) {
		pkg.Report.Issues = append(pkg.Report.Issues, Issue{
			Rule: rule, Origin: origin, Kind: kind, Detail: detail,
		})
	}

	objNodes := firstNonEmpty(root, "policy-package/objects-dictionary", "objects-dictionary")
	if len(objNodes) == 0 {
		return Package{}, errMissingSection("objects-dictionary")
	}
	layers := firstNonEmpty(root, "policy-package/access-layers", "access-layers")
	if len(layers) == 0 {
		return Package{}, errMissingSection("access-layers")
	}
	if len(layers) > 1 {
		addIssue("", "access-layers", "multiple_layers",
			"несколько слоёв политик: выбор слоя не может быть угадан")
	}

	ix := cpIndex{byUID: map[string]cpObject{}, byName: map[string]cpObject{}}
	for i, on := range objNodes {
		uid, _ := on.FirstText("uid")
		name, _ := on.FirstText("name")
		kind, _ := on.FirstText("type")
		origin := "objects-dictionary[" + strconv.Itoa(i+1) + "]"
		if strings.TrimSpace(uid) == "" && strings.TrimSpace(name) == "" {
			addIssue("", origin, "object_without_identity", "объект без uid и name")
			continue
		}
		o := cpObject{uid: uid, name: name, kind: kind, node: on}
		if uid != "" {
			if _, dup := ix.byUID[uid]; dup {
				addIssue("", origin, "duplicate_uid", "повторный uid "+uid)
				continue
			}
			ix.byUID[uid] = o
		}
		if name != "" {
			if _, dup := ix.byName[name]; !dup {
				ix.byName[name] = o
			}
		}
	}

	netKeyOf := func(o cpObject) string {
		id := o.uid
		if id == "" {
			id = o.name
		}
		return hashKey("net-", id)
	}
	svcKeyOf := func(o cpObject) string {
		id := o.uid
		if id == "" {
			id = o.name
		}
		return hashKey("svc-", id)
	}
	objLabel := func(o cpObject) string {
		if o.name != "" {
			return o.name
		}
		return o.uid
	}

	for _, on := range objNodes {
		uid, _ := on.FirstText("uid")
		name, _ := on.FirstText("name")
		kind, _ := on.FirstText("type")
		o := cpObject{uid: uid, name: name, kind: kind, node: on}
		origin := "objects-dictionary:" + objLabel(o)
		lower := strings.ToLower(kind)

		switch {
		case isAnyKind(o):
			// не создаёт объект
		case lower == "host":
			addr, _ := on.FirstText("ipv4-address")
			if !isIPv4Value(addr) {
				addIssue("", origin, "unsupported_address", "host без корректного ipv4-address")
				continue
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key: netKeyOf(o), Name: "NET_" + safeName(objLabel(o)) + "_" + netKeyOf(o)[4:10],
				Members: []pt.Member{{Type: pt.MemberCIDR, Value: addr + "/32"}},
			})
		case lower == "network":
			subnet, _ := on.FirstText("subnet4")
			cidr := ""
			if ml, ok := on.FirstText("mask-length4"); ok && strings.TrimSpace(ml) != "" {
				cidr = subnet + "/" + strings.TrimSpace(ml)
			} else if mask, ok := on.FirstText("subnet-mask"); ok {
				if n, ok2 := maskToPrefix(mask); ok2 {
					cidr = subnet + "/" + strconv.Itoa(n)
				}
			}
			if !isIPv4Value(cidr) {
				addIssue("", origin, "unsupported_address", "network без корректной подсети")
				continue
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key: netKeyOf(o), Name: "NET_" + safeName(objLabel(o)) + "_" + netKeyOf(o)[4:10],
				Members: []pt.Member{{Type: pt.MemberCIDR, Value: cidr}},
			})
		case lower == "address-range":
			from, _ := on.FirstText("ipv4-address-first")
			to, _ := on.FirstText("ipv4-address-last")
			if !isIPv4Value(from) || !isIPv4Value(to) {
				addIssue("", origin, "unsupported_address", "address-range с некорректными границами")
				continue
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key: netKeyOf(o), Name: "NET_" + safeName(objLabel(o)) + "_" + netKeyOf(o)[4:10],
				Members: []pt.Member{{Type: pt.MemberRange, From: from, To: to}},
			})
		case lower == "group":
			members := on.Select("members")
			if len(members) == 0 {
				addIssue("", origin, "empty_group", "группа пуста")
				continue
			}
			refs := make([]string, 0, len(members))
			seen := map[string]bool{}
			bad := false
			for _, mn := range members {
				ref := strings.TrimSpace(mn.Text)
				mo, ok := ix.resolve(ref)
				if !ok || !isAddressKind(mo.kind) {
					addIssue("", origin, "unresolved_member", "член группы не адресный объект: "+ref)
					bad = true
					break
				}
				k := netKeyOf(mo)
				if !seen[k] {
					seen[k] = true
					refs = append(refs, k)
				}
			}
			if bad {
				continue
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key: netKeyOf(o), Name: "GRP_" + safeName(objLabel(o)) + "_" + netKeyOf(o)[4:10],
				Members: refsToMembers(refs),
			})
		case lower == "service-tcp", lower == "service-udp":
			proto := "tcp"
			if lower == "service-udp" {
				proto = "udp"
			}
			port, _ := on.FirstText("port")
			dst := []string{}
			if p := strings.TrimSpace(port); p != "" {
				dst = append(dst, p)
			}
			pkg.Services = append(pkg.Services, pt.Service{
				Key: svcKeyOf(o), Name: "SVC_" + safeName(objLabel(o)) + "_" + svcKeyOf(o)[4:10],
				Protocol: proto, SourcePorts: []string{}, DestinationPorts: dst,
			})
		case lower == "service-icmp", lower == "service-icmp-proto":
			pkg.Services = append(pkg.Services, pt.Service{
				Key: svcKeyOf(o), Name: "SVC_" + safeName(objLabel(o)) + "_" + svcKeyOf(o)[4:10],
				Protocol: "icmp", SourcePorts: []string{}, DestinationPorts: []string{},
			})
		case lower == "service-group":
			// группа сервисов разворачивается в ссылки, отдельной записи не создаёт
		default:
			addIssue("", origin, "unsupported_object_type", "объект типа "+kind+" вне объёма L3/L4")
		}
	}

	var expandServices func(ref string, depth int, seen map[string]bool) ([]string, bool)
	expandServices = func(ref string, depth int, seen map[string]bool) ([]string, bool) {
		if depth > maxServiceGroupDepth {
			return nil, false
		}
		o, ok := ix.resolve(ref)
		if !ok || !isServiceKind(o.kind) {
			return nil, false
		}
		id := svcKeyOf(o)
		if seen[id] {
			return nil, false
		}
		seen[id] = true
		if strings.EqualFold(o.kind, "service-group") {
			out := []string{}
			for _, mn := range o.node.Select("members") {
				keys, ok := expandServices(strings.TrimSpace(mn.Text), depth+1, seen)
				if !ok {
					return nil, false
				}
				out = append(out, keys...)
			}
			return out, len(out) > 0
		}
		return []string{id}, true
	}

	addressSel := func(ruleLabel, origin string, nodes []*Node) (pt.Selection, bool) {
		if len(nodes) == 0 {
			addIssue(ruleLabel, origin, "empty_condition", "пустое условие адресов")
			return pt.Selection{}, false
		}
		refs := []string{}
		seen := map[string]bool{}
		anyCount := 0
		for _, n := range nodes {
			ref := strings.TrimSpace(n.Text)
			if ref == "" {
				addIssue(ruleLabel, origin, "unresolved_reference", "ссылка не является строкой")
				return pt.Selection{}, false
			}
			if strings.EqualFold(ref, "Any") {
				anyCount++
				continue
			}
			o, ok := ix.resolve(ref)
			if !ok {
				addIssue(ruleLabel, origin, "unresolved_reference", "ссылка отсутствует в словаре: "+ref)
				return pt.Selection{}, false
			}
			if isAnyKind(o) {
				anyCount++
				continue
			}
			if !isAddressKind(o.kind) {
				addIssue(ruleLabel, origin, "wrong_reference_type", "ссылка не адресный объект: "+ref)
				return pt.Selection{}, false
			}
			k := netKeyOf(o)
			if !seen[k] {
				seen[k] = true
				refs = append(refs, k)
			}
		}
		if anyCount > 0 {
			if len(refs) > 0 || anyCount > 1 {
				addIssue(ruleLabel, origin, "any_mixed", "Any вместе с другими ссылками")
				return pt.Selection{}, false
			}
			return pt.Selection{Any: true, Refs: []string{}}, true
		}
		if len(refs) == 0 {
			addIssue(ruleLabel, origin, "empty_condition", "условие адресов не дало ссылок")
			return pt.Selection{}, false
		}
		return pt.Selection{Any: false, Refs: refs}, true
	}

	for li, layer := range layers {
		layerName, _ := layer.FirstText("name")
		if layerName == "" {
			layerName = "layer-" + strconv.Itoa(li+1)
		}
		for ri, rn := range layer.Select("access-rules") {
			origin := layerName + "/access-rules[" + strconv.Itoa(ri+1) + "]"
			label := layerName + "#" + strconv.Itoa(ri+1)

			rawAction, _ := rn.FirstText("action")
			action := ""
			switch strings.ToLower(strings.TrimSpace(rawAction)) {
			case "accept":
				action = pt.ActionAccept
			case "drop", "reject":
				action = pt.ActionDrop
			default:
				addIssue(label, origin, "unknown_action", "действие не сопоставлено: "+rawAction)
				continue
			}

			if zones.SourceZone == "" || zones.DestZone == "" {
				addIssue(label, origin, "unmapped_zone",
					"зоны не заданы: в access-rule зон нет, требуется явное сопоставление")
				continue
			}

			srcSel, ok := addressSel(label, origin, rn.Select("source"))
			if !ok {
				continue
			}
			dstSel, ok := addressSel(label, origin, rn.Select("destination"))
			if !ok {
				continue
			}

			svcNodes := rn.Select("service")
			if len(svcNodes) == 0 {
				addIssue(label, origin, "empty_condition", "пустое условие сервисов")
				continue
			}
			svcRefs := []string{}
			svcSeen := map[string]bool{}
			svcAny := false
			badSvc := false
			for _, sn := range svcNodes {
				ref := strings.TrimSpace(sn.Text)
				if strings.EqualFold(ref, "Any") {
					svcAny = true
					continue
				}
				o, ok := ix.resolve(ref)
				if ok && isAnyKind(o) {
					svcAny = true
					continue
				}
				keys, ok := expandServices(ref, 0, map[string]bool{})
				if !ok {
					addIssue(label, origin, "unresolved_service", "сервис не разрешается в L3/L4: "+ref)
					badSvc = true
					break
				}
				for _, k := range keys {
					if !svcSeen[k] {
						svcSeen[k] = true
						svcRefs = append(svcRefs, k)
					}
				}
			}
			if badSvc {
				continue
			}
			var svcSel pt.Selection
			if svcAny {
				if len(svcRefs) > 0 {
					addIssue(label, origin, "any_mixed", "Any вместе с другими сервисами")
					continue
				}
				svcSel = pt.Selection{Any: true, Refs: []string{}}
			} else {
				if len(svcRefs) == 0 {
					addIssue(label, origin, "empty_condition", "условие сервисов не дало ссылок")
					continue
				}
				svcSel = pt.Selection{Any: false, Refs: svcRefs}
			}

			seq := len(pkg.Rules) + 1
			key := "rule-" + zeroPad(seq, 4)
			name, _ := rn.FirstText("name")
			enabledText, _ := rn.FirstText("enabled")
			enabled := strings.EqualFold(strings.TrimSpace(enabledText), "true")
			trackType, _ := rn.FirstText("track/type")
			logging := trackType != "" && !strings.EqualFold(strings.TrimSpace(trackType), "none")

			pkg.Rules = append(pkg.Rules, pt.FirewallRule{
				Key:      key,
				Sequence: seq,
				Name:     "MIG_CP_" + zeroPad(seq, 5) + "_" + hashKey("", origin+name)[:8],
				Description: "Original Check Point rule: " + name + "\n" + origin + "\nMIG:" + key,
				Action:               action,
				DesiredEnabled:       enabled && action == pt.ActionAccept,
				Logging:              logging,
				SourceAddresses:      srcSel,
				DestinationAddresses: dstSel,
				Services:             svcSel,
				SourceZones:          []pt.ZoneRef{{Source: zones.SourceZone, Target: zones.SourceZone}},
				DestinationZones:     []pt.ZoneRef{{Source: zones.DestZone, Target: zones.DestZone}},
			})
		}
	}

	networks, groups := 0, 0
	for _, nl := range pkg.NetworkLists {
		if allMemberRefs(nl.Members) {
			groups++
		} else {
			networks++
		}
	}
	pkg.Report.Counts = Counts{
		FailedOperations: len(pkg.Report.Issues),
		Rules:            len(pkg.Rules),
		Networks:         networks,
		NetworkGroups:    groups,
		Services:         len(pkg.Services),
	}
	if len(pkg.Report.Issues) > 0 {
		pkg.Report.Status = StatusBlocked
	}
	return pkg, nil
}

func allMemberRefs(ms []pt.Member) bool {
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms {
		if m.Type != pt.MemberRef {
			return false
		}
	}
	return true
}

func zeroPad(n, width int) string {
	s := strconv.Itoa(n)
	for len(s) < width {
		s = "0" + s
	}
	return s
}

func errEmptyTree() error {
	return errSection("пустое дерево")
}

func errMissingSection(name string) error {
	return errSection("не найден раздел " + name)
}

type errSection string

func (e errSection) Error() string { return string(e) }