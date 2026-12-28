// Ссылочная модель и общий билдер для форматов, где правило ссылается на
// объекты, а не содержит адреса и порты inline. Так устроены Check Point,
// Cisco ASA и FortiGate.
//
// Парсер наполняет RefModel, билдер превращает её в нейтральный пакет.
// Разделение даёт одно место, где проверяются ссылки, группы, зоны и счётчики,
// вместо трёх параллельных реализаций.
//
// Путь: internal/legacy/refbuild.go
package legacy

import (
	"fmt"
	"strings"

	"migrator-go/internal/intake/pt"
)

// Виды адресных объектов ссылочной модели.
const (
	RefHost    = "host"
	RefNetwork = "network"
	RefRange   = "range"
	RefGroup   = "group"
)

// RefAddress — адресный объект или группа адресов.
type RefAddress struct {
	ID      string
	Kind    string
	CIDR    string
	From    string
	To      string
	Members []string
}

// RefService — сервис или группа сервисов.
// Для группы заполняется Members, Protocol пустой.
type RefService struct {
	ID       string
	Protocol string
	DstPorts []string
	Members  []string
}

// RefRule — правило со ссылками на объекты.
// SrcInterface и DstInterface — имена интерфейсов источника, если формат их
// несёт; они сопоставляются зонам через RefZones.
type RefRule struct {
	Origin       string
	Name         string
	Action       string
	Enabled      bool
	Logging      bool
	Sources      []string
	Destinations []string
	Services     []string
	SrcInterface string
	DstInterface string
}

// RefModel — результат разбора ссылочного формата.
// Issues содержит проблемы разбора, найденные до нормализации.
type RefModel struct {
	Source    string
	Addresses []RefAddress
	Services  []RefService
	Rules     []RefRule
	Issues    []Issue
}

// RefZones — сопоставление интерфейсов зонам и значения по умолчанию.
// Эвристик нет: если зона не определена ни для интерфейса, ни по умолчанию,
// правило не переносится, а пакет блокируется.
type RefZones struct {
	Interfaces    map[string]string
	DefaultSource string
	DefaultDest   string
}

// DefaultRefZones — учебное сопоставление, не рекомендация для боевой сети.
func DefaultRefZones() RefZones {
	return RefZones{
		Interfaces: map[string]string{
			"inside": "Trusted", "outside": "Untrusted",
			"port1": "Trusted", "port2": "Untrusted",
		},
		DefaultSource: "Trusted",
		DefaultDest:   "Untrusted",
	}
}

const maxRefGroupDepth = 8

// isAnyRef сообщает, что ссылка означает «любой».
// ASA использует any, FortiGate — all.
func isAnyRef(ref string) bool {
	switch strings.ToLower(strings.TrimSpace(ref)) {
	case "any", "all", "any4", "all4":
		return true
	}
	return false
}

// BuildRefModel нормализует ссылочную модель в нейтральный пакет.
func BuildRefModel(m RefModel, zones RefZones) (Package, error) {
	pkg := Package{
		NetworkLists: []pt.NetworkList{},
		Services:     []pt.Service{},
		Rules:        []pt.FirewallRule{},
		Report: Report{
			Source: m.Source,
			Status: StatusReady,
			Issues: append([]Issue{}, m.Issues...),
			Notes: []string{
				"Пакет получен из выгрузки стороннего МСЭ; совпадение с реальной выгрузкой проверяется на санитайзненном образце.",
				"Переносится только L3/L4; прикладные объекты и NAT вне объёма.",
				"Все правила переносятся выключенными; включение — ручная операция оператора.",
				"Зоны взяты из явного сопоставления интерфейсов; эвристики не применялись.",
			},
		},
	}
	addIssue := func(rule, origin, kind, detail string) {
		pkg.Report.Issues = append(pkg.Report.Issues, Issue{
			Rule: rule, Origin: origin, Kind: kind, Detail: detail,
		})
	}

	addrByID := make(map[string]RefAddress, len(m.Addresses))
	for i, a := range m.Addresses {
		if strings.TrimSpace(a.ID) == "" {
			addIssue("", fmt.Sprintf("addresses[%d]", i), "object_without_identity", "адрес без идентификатора")
			continue
		}
		if _, dup := addrByID[a.ID]; dup {
			addIssue("", "addresses:"+a.ID, "duplicate_id", fmt.Sprintf("повторный идентификатор %q", a.ID))
			continue
		}
		addrByID[a.ID] = a
	}
	svcByID := make(map[string]RefService, len(m.Services))
	for i, s := range m.Services {
		if strings.TrimSpace(s.ID) == "" {
			addIssue("", fmt.Sprintf("services[%d]", i), "object_without_identity", "сервис без идентификатора")
			continue
		}
		if _, dup := svcByID[s.ID]; dup {
			addIssue("", "services:"+s.ID, "duplicate_id", fmt.Sprintf("повторный идентификатор %q", s.ID))
			continue
		}
		svcByID[s.ID] = s
	}

	netKey := func(id string) string { return hashKey("net-", m.Source+"|"+id) }
	svcKey := func(id string) string { return hashKey("svc-", m.Source+"|"+id) }
	netName := func(prefix, id string) string {
		k := netKey(id)
		return prefix + safeName(id) + "_" + k[4:10]
	}
	svcName := func(id string) string {
		k := svcKey(id)
		return "SVC_" + safeName(id) + "_" + k[4:10]
	}

	// Адресные объекты. Порядок сохраняется как во входе.
	for _, a := range m.Addresses {
		if _, ok := addrByID[a.ID]; !ok {
			continue
		}
		origin := "addresses:" + a.ID
		switch a.Kind {
		case RefHost, RefNetwork:
			if !isIPv4Value(a.CIDR) {
				addIssue("", origin, "unsupported_address",
					fmt.Sprintf("объект %q: нет корректной IPv4-подсети", a.ID))
				continue
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key: netKey(a.ID), Name: netName("NET_", a.ID),
				Members: []pt.Member{{Type: pt.MemberCIDR, Value: a.CIDR}},
			})
		case RefRange:
			if !isIPv4Value(a.From) || !isIPv4Value(a.To) {
				addIssue("", origin, "unsupported_address",
					fmt.Sprintf("объект %q: некорректные границы диапазона", a.ID))
				continue
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key: netKey(a.ID), Name: netName("NET_", a.ID),
				Members: []pt.Member{{Type: pt.MemberRange, From: a.From, To: a.To}},
			})
		case RefGroup:
			if len(a.Members) == 0 {
				addIssue("", origin, "empty_group", fmt.Sprintf("группа %q пуста", a.ID))
				continue
			}
			refs := make([]string, 0, len(a.Members))
			seen := map[string]bool{}
			bad := false
			for _, mem := range a.Members {
				ma, ok := addrByID[mem]
				if !ok {
					addIssue("", origin, "unresolved_member",
						fmt.Sprintf("группа %q: член %q отсутствует", a.ID, mem))
					bad = true
					break
				}
				if ma.Kind != RefHost && ma.Kind != RefNetwork && ma.Kind != RefRange && ma.Kind != RefGroup {
					addIssue("", origin, "wrong_member_kind",
						fmt.Sprintf("группа %q: член %q не адресный", a.ID, mem))
					bad = true
					break
				}
				k := netKey(mem)
				if !seen[k] {
					seen[k] = true
					refs = append(refs, k)
				}
			}
			if bad {
				continue
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key: netKey(a.ID), Name: netName("GRP_", a.ID),
				Members: refsToMembers(refs),
			})
		default:
			addIssue("", origin, "unsupported_object_type",
				fmt.Sprintf("объект %q типа %q вне объёма L3/L4", a.ID, a.Kind))
		}
	}

	// Сервисы. Группы сервисов отдельных записей не создают.
	for _, s := range m.Services {
		if _, ok := svcByID[s.ID]; !ok {
			continue
		}
		origin := "services:" + s.ID
		if len(s.Members) > 0 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(s.Protocol))
		switch proto {
		case "tcp", "udp":
			pkg.Services = append(pkg.Services, pt.Service{
				Key: svcKey(s.ID), Name: svcName(s.ID), Protocol: proto,
				SourcePorts: []string{}, DestinationPorts: append([]string{}, s.DstPorts...),
			})
		case "icmp":
			if len(s.DstPorts) > 0 {
				addIssue("", origin, "ports_on_portless_proto", "icmp не может иметь порты")
				continue
			}
			pkg.Services = append(pkg.Services, pt.Service{
				Key: svcKey(s.ID), Name: svcName(s.ID), Protocol: "icmp",
				SourcePorts: []string{}, DestinationPorts: []string{},
			})
		default:
			addIssue("", origin, "unsupported_protocol",
				fmt.Sprintf("сервис %q: протокол %q вне объёма", s.ID, s.Protocol))
		}
	}

	// Разворачивание групп сервисов с защитой от циклов.
	var expandSvc func(id string, depth int, seen map[string]bool) ([]string, bool)
	expandSvc = func(id string, depth int, seen map[string]bool) ([]string, bool) {
		if depth > maxRefGroupDepth {
			return nil, false
		}
		s, ok := svcByID[id]
		if !ok {
			return nil, false
		}
		k := svcKey(id)
		if seen[k] {
			return nil, false
		}
		seen[k] = true
		if len(s.Members) == 0 {
			return []string{k}, true
		}
		out := []string{}
		for _, mem := range s.Members {
			keys, ok := expandSvc(mem, depth+1, seen)
			if !ok {
				return nil, false
			}
			out = append(out, keys...)
		}
		return out, len(out) > 0
	}

	// Выборка адресов.
	addrSel := func(label, origin string, refs []string) (pt.Selection, bool) {
		if len(refs) == 0 {
			addIssue(label, origin, "empty_condition", "пустое условие адресов")
			return pt.Selection{}, false
		}
		out := []string{}
		seen := map[string]bool{}
		anyCount := 0
		for _, ref := range refs {
			if isAnyRef(ref) {
				anyCount++
				continue
			}
			a, ok := addrByID[ref]
			if !ok {
				addIssue(label, origin, "unresolved_reference",
					fmt.Sprintf("ссылка %q отсутствует среди адресов", ref))
				return pt.Selection{}, false
			}
			if a.Kind != RefHost && a.Kind != RefNetwork && a.Kind != RefRange && a.Kind != RefGroup {
				addIssue(label, origin, "wrong_reference_type",
					fmt.Sprintf("ссылка %q не адресный объект", ref))
				return pt.Selection{}, false
			}
			k := netKey(ref)
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
		if anyCount > 0 {
			if len(out) > 0 || anyCount > 1 {
				addIssue(label, origin, "any_mixed", "any вместе с другими ссылками")
				return pt.Selection{}, false
			}
			return pt.Selection{Any: true, Refs: []string{}}, true
		}
		if len(out) == 0 {
			addIssue(label, origin, "empty_condition", "условие адресов не дало ссылок")
			return pt.Selection{}, false
		}
		return pt.Selection{Any: false, Refs: out}, true
	}

	zoneOf := func(iface, fallback string) string {
		if iface != "" {
			if z, ok := zones.Interfaces[iface]; ok && z != "" {
				return z
			}
		}
		return fallback
	}

	for i, r := range m.Rules {
		label := fmt.Sprintf("rule-%04d", i+1)
		origin := r.Origin
		if origin == "" {
			origin = fmt.Sprintf("rules[%d]", i)
		}
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action != pt.ActionAccept && action != pt.ActionDrop {
			addIssue(label, origin, "unknown_action",
				fmt.Sprintf("действие %q не сопоставлено", r.Action))
			continue
		}
		srcZone := zoneOf(r.SrcInterface, zones.DefaultSource)
		dstZone := zoneOf(r.DstInterface, zones.DefaultDest)
		if srcZone == "" || dstZone == "" {
			addIssue(label, origin, "unmapped_zone",
				fmt.Sprintf("зоны не определены: src=%q dst=%q", r.SrcInterface, r.DstInterface))
			continue
		}

		srcSel, ok := addrSel(label, origin, r.Sources)
		if !ok {
			continue
		}
		dstSel, ok := addrSel(label, origin, r.Destinations)
		if !ok {
			continue
		}

		if len(r.Services) == 0 {
			addIssue(label, origin, "empty_condition", "пустое условие сервисов")
			continue
		}
		svcRefs := []string{}
		svcSeen := map[string]bool{}
		svcAny := false
		bad := false
		for _, ref := range r.Services {
			if isAnyRef(ref) {
				svcAny = true
				continue
			}
			keys, ok := expandSvc(ref, 0, map[string]bool{})
			if !ok {
				addIssue(label, origin, "unresolved_service",
					fmt.Sprintf("сервис %q не разрешается в L3/L4-сервис", ref))
				bad = true
				break
			}
			for _, k := range keys {
				if !svcSeen[k] {
					svcSeen[k] = true
					svcRefs = append(svcRefs, k)
				}
			}
		}
		if bad {
			continue
		}
		var svcSel pt.Selection
		if svcAny {
			if len(svcRefs) > 0 {
				addIssue(label, origin, "any_mixed", "any вместе с другими сервисами")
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
		key := fmt.Sprintf("rule-%04d", seq)
		pkg.Rules = append(pkg.Rules, pt.FirewallRule{
			Key:      key,
			Sequence: seq,
			Name:     fmt.Sprintf("MIG_%05d_%s", seq, hashKey("", m.Source+origin+r.Name)[:8]),
			Description: fmt.Sprintf("Original rule: %s\n%s\nMIG:%s",
				r.Name, origin, key),
			Action:               action,
			DesiredEnabled:       r.Enabled && action == pt.ActionAccept,
			Logging:              r.Logging,
			SourceAddresses:      srcSel,
			DestinationAddresses: dstSel,
			Services:             svcSel,
			SourceZones:          []pt.ZoneRef{{Source: srcZone, Target: srcZone}},
			DestinationZones:     []pt.ZoneRef{{Source: dstZone, Target: dstZone}},
		})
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