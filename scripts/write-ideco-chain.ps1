# Пишет канонические версии четырёх файлов цепочки Ideco и проверяет сборку.
# Перезаписывает только свои файлы, ничего не удаляет.
# Путь: scripts/write-ideco-chain.ps1
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Go {
    param([string]$Rel, [string]$Content)
    $full = Join-Path $repo $Rel
    $dir = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $text = (($Content -replace "`r`n", "`n") -replace "`r", "`n").TrimEnd("`n") + "`n"
    [System.IO.File]::WriteAllText($full, $text, $utf8)
    Write-Host ("written {0} ({1} bytes)" -f $Rel, (Get-Item -LiteralPath $full).Length)
}

$emit = @'
// Package ideco_plan — генерация plan.File из ir.Package по контракту
// внутреннего валидатора internal/plan.
//
// Гарантии:
//   - маркеры стабильны между прогонами;
//   - порядок объектов = порядок создания: члены группы всегда раньше группы;
//   - списки > 200 адресов разбиваются на промежуточные /aliases/lists/addresses;
//   - все правила создаются с enabled: false;
//   - OSPF и IPv6 не переносятся: попадают в SkippedItem, а не в план.
//
// Путь: internal/ideco_plan/emit.go
package ideco_plan

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"migrator-go/internal/ir"
	"migrator-go/internal/plan"
)

const MaxAddressesInArray = 200
const MaxTitle = 42
const MaxComment = 256

type Options struct {
	Namespace string
	ZoneMap   map[string]string
}

type Result struct {
	File    plan.File
	Skipped []ir.SkippedItem
	Counts  map[string]int
}

func Emit(pkg ir.Package, opts Options) (Result, error) {
	if opts.Namespace == "" {
		opts.Namespace = "mig"
	}
	if !validNamespace(opts.Namespace) {
		return Result{}, fmt.Errorf("namespace %q содержит недопустимые символы", opts.Namespace)
	}
	if opts.ZoneMap == nil {
		opts.ZoneMap = map[string]string{
			"Trusted":   "interface.local_any",
			"Untrusted": "interface.external_any",
		}
	}
	r := Result{File: plan.File{Name: "ideco_migration"}, Counts: map[string]int{}}
	filtered, skipped := filterMigratable(pkg)
	r.Skipped = append(r.Skipped, skipped...)
	if len(filtered.Objects) == 0 && len(filtered.Services) == 0 && len(filtered.Rules) == 0 {
		return r, nil
	}
	addrObjects, err := emitAddressObjects(filtered.Objects, opts)
	if err != nil {
		return Result{}, err
	}
	r.File.Objects = append(r.File.Objects, addrObjects...)
	r.Counts["address_objects"] = len(addrObjects)
	svcObjects, _, err := emitServices(filtered.Services, opts)
	if err != nil {
		return Result{}, err
	}
	r.File.Objects = append(r.File.Objects, svcObjects...)
	r.Counts["services"] = len(svcObjects)
	rules, intermediate, ruleSkipped, err := emitRules(filtered.Rules, opts)
	if err != nil {
		return Result{}, err
	}
	r.File.Objects = append(r.File.Objects, intermediate...)
	r.File.Rules = rules
	r.Skipped = append(r.Skipped, ruleSkipped...)
	r.Counts["rules"] = len(rules)
	r.Counts["intermediate_lists"] = len(intermediate)
	if err := plan.Validate(r.File); err != nil {
		return Result{}, fmt.Errorf("сгенерированный план не прошёл валидацию: %w", err)
	}
	if err := plan.ValidateRefs(r.File, nil); err != nil {
		return Result{}, fmt.Errorf("ссылки в плане некорректны: %w", err)
	}
	return r, nil
}

func filterMigratable(pkg ir.Package) (ir.Package, []ir.SkippedItem) {
	var skipped []ir.SkippedItem
	out := pkg
	out.Services = nil
	skippedServiceKeys := map[string]bool{}
	for _, s := range pkg.Services {
		if s.Protocol == ir.ProtoOSPF {
			skipped = append(skipped, ir.SkippedItem{
				Key: s.Key, Kind: "service", Name: s.Name,
				Reason: "OSPF не поддерживается Ideco (подтверждено на стенде)",
			})
			skippedServiceKeys[s.Key] = true
			continue
		}
		out.Services = append(out.Services, s)
	}
	out.Rules = nil
	for _, rule := range pkg.Rules {
		if refsContainIPv6(rule, pkg.Objects) {
			skipped = append(skipped, ir.SkippedItem{
				Key: rule.Key, Kind: "rule", Name: rule.Name,
				Reason: "правило ссылается на IPv6-адрес",
			})
			continue
		}
		if ruleRefsOnlySkippedServices(rule, skippedServiceKeys) {
			skipped = append(skipped, ir.SkippedItem{
				Key: rule.Key, Kind: "rule", Name: rule.Name,
				Reason: "все сервисы правила были пропущены (OSPF/неподдерживаемые)",
			})
			continue
		}
		out.Rules = append(out.Rules, rule)
	}
	return out, skipped
}

func ruleRefsOnlySkippedServices(rule ir.Rule, skippedKeys map[string]bool) bool {
	if rule.Services.Any || len(rule.Services.Refs) == 0 {
		return false
	}
	for _, ref := range rule.Services.Refs {
		if !skippedKeys[ref] {
			return false
		}
	}
	return true
}

func refsContainIPv6(rule ir.Rule, objects []ir.Object) bool {
	index := map[string]ir.Object{}
	for _, o := range objects {
		index[o.Key] = o
	}
	check := func(sel ir.Selection) bool {
		for _, k := range sel.Refs {
			o, ok := index[k]
			if !ok || o.Kind != ir.ObjectSingle {
				continue
			}
			if strings.Contains(o.Value.CIDR, ":") ||
				strings.Contains(o.Value.IP, ":") ||
				strings.Contains(o.Value.From, ":") {
				return true
			}
		}
		return false
	}
	return check(rule.SourceAddrs) || check(rule.DestAddrs)
}

func orderObjects(objects []ir.Object) ([]ir.Object, error) {
	byKey := make(map[string]ir.Object, len(objects))
	for _, o := range objects {
		if _, dup := byKey[o.Key]; dup {
			return nil, fmt.Errorf("дубликат ключа объекта: %s", o.Key)
		}
		byKey[o.Key] = o
	}
	emitted := make(map[string]bool, len(objects))
	out := make([]ir.Object, 0, len(objects))
	for len(out) < len(objects) {
		pending := make([]string, 0, len(objects))
		for _, o := range objects {
			if !emitted[o.Key] {
				pending = append(pending, o.Key)
			}
		}
		sort.Strings(pending)
		progress := false
		for _, k := range pending {
			o := byKey[k]
			ready := true
			for _, m := range o.Members {
				if _, ok := byKey[m]; !ok {
					return nil, fmt.Errorf("объект %s ссылается на неизвестный ключ %s", o.Key, m)
				}
				if !emitted[m] {
					ready = false
					break
				}
			}
			if ready {
				out = append(out, o)
				emitted[o.Key] = true
				progress = true
			}
		}
		if !progress {
			return nil, fmt.Errorf("циклическая зависимость между объектами")
		}
	}
	return out, nil
}

func emitAddressObjects(objects []ir.Object, opts Options) ([]plan.Object, error) {
	ordered, err := orderObjects(objects)
	if err != nil {
		return nil, err
	}
	out := make([]plan.Object, 0, len(ordered))
	for _, o := range ordered {
		path, body, err := addressBody(o, opts)
		if err != nil {
			return nil, fmt.Errorf("object %s: %w", o.Key, err)
		}
		marker := Marker(opts.Namespace, "addr", o.Key)
		body["title"] = truncateRune(o.Name, MaxTitle)
		body["comment"] = buildComment(marker, o.Comment)
		out = append(out, plan.Object{Marker: marker, Path: path, Body: body})
	}
	return out, nil
}

func addressBody(o ir.Object, opts Options) (string, map[string]any, error) {
	switch o.Kind {
	case ir.ObjectSingle:
		switch o.Value.Kind {
		case "ip":
			return "/aliases/ip_addresses", map[string]any{"value": o.Value.IP}, nil
		case "cidr":
			return "/aliases/networks", map[string]any{"value": o.Value.CIDR}, nil
		case "range":
			return "/aliases/ip_ranges", map[string]any{"start": o.Value.From, "end": o.Value.To}, nil
		case "fqdn":
			return "/aliases/domains", map[string]any{"value": o.Value.FQDN}, nil
		default:
			return "", nil, fmt.Errorf("неизвестный kind адреса: %s", o.Value.Kind)
		}
	case ir.ObjectGroup:
		refs := make([]any, 0, len(o.Members))
		for _, k := range o.Members {
			refs = append(refs, map[string]any{"$ref": Marker(opts.Namespace, "addr", k)})
		}
		return "/aliases/lists/addresses", map[string]any{"values": refs}, nil
	default:
		return "", nil, fmt.Errorf("неизвестный ObjectKind: %s", o.Kind)
	}
}

func emitServices(services []ir.Service, opts Options) ([]plan.Object, map[string]string, error) {
	sorted := append([]ir.Service(nil), services...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	out := make([]plan.Object, 0, len(sorted)*2)
	keys := map[string]string{}
	for _, s := range sorted {
		if s.Protocol == ir.ProtoTCPorUDP && !s.NoPorts &&
			(len(s.SourcePorts) > 0 || len(s.DestPorts) > 0) {
			for _, proto := range []string{"tcp", "udp"} {
				marker := Marker(opts.Namespace, "svc", s.Key+":p:"+proto)
				body := serviceBody(s.SourcePorts, s.DestPorts)
				body["title"] = truncateRune(s.Name+"-"+proto, MaxTitle)
				body["comment"] = buildComment(marker, s.Name)
				out = append(out, plan.Object{Marker: marker, Path: "/aliases/ports", Body: body})
				keys[s.Key+":"+proto] = marker
			}
			continue
		}
		marker := Marker(opts.Namespace, "svc", s.Key)
		body := serviceBody(s.SourcePorts, s.DestPorts)
		body["title"] = truncateRune(s.Name, MaxTitle)
		body["comment"] = buildComment(marker, s.Name)
		out = append(out, plan.Object{Marker: marker, Path: "/aliases/ports", Body: body})
		keys[s.Key] = marker
	}
	return out, keys, nil
}

func serviceBody(src, dst []ir.Port) map[string]any {
	body := map[string]any{}
	if len(src) == 1 {
		body["source_port"] = portSpec(src[0])
	}
	if len(dst) == 1 {
		body["port"] = portSpec(dst[0])
	}
	return body
}

func portSpec(p ir.Port) any {
	if p.Kind == "range" {
		return map[string]any{"start": p.Start, "end": p.End}
	}
	return p.Start
}

func emitRules(rules []ir.Rule, opts Options) ([]plan.Rule, []plan.Object, []ir.SkippedItem, error) {
	sorted := append([]ir.Rule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Sequence < sorted[j].Sequence })
	var planRules []plan.Rule
	var intermediates []plan.Object
	var skipped []ir.SkippedItem
	for _, rule := range sorted {
		ruleMarker := Marker(opts.Namespace, "rule", rule.Key)
		srcSplit, srcInter, srcSkip := splitSelection(rule.SourceAddrs, opts, rule.Key, "src")
		dstSplit, dstInter, dstSkip := splitSelection(rule.DestAddrs, opts, rule.Key, "dst")
		skipped = append(skipped, srcSkip...)
		skipped = append(skipped, dstSkip...)
		intermediates = append(intermediates, srcInter...)
		intermediates = append(intermediates, dstInter...)
		action := string(rule.Action)
		if action == "" {
			action = "drop"
		}
		body := map[string]any{
			"parent_id":           "f3ffde22-a562-4f43-ac04-c40fcec6a88c",
			"enabled":             false,
			"logging":             rule.Logging,
			"protocol":            "any",
			"sources":             buildSide(srcSplit),
			"source_ports":        []any{"any"},
			"incoming_interface":  resolveInterface(rule.SourceZones, opts),
			"destinations":        buildSide(dstSplit),
			"destination_ports":   []any{"any"},
			"outgoing_interface":  resolveInterface(rule.DestZones, opts),
			"hip_profiles":        []any{},
			"hip_profiles_negate": false,
			"dpi_profile":         "",
			"dpi_enabled":         false,
			"ips_profile":         "",
			"ips_enabled":         false,
			"timetable":           []any{"any"},
			"comment":             buildComment(ruleMarker, rule.Description),
			"action":              action,
		}
		planRules = append(planRules, plan.Rule{Marker: ruleMarker, Table: "forward", Body: body})
	}
	return planRules, intermediates, skipped, nil
}

func splitSelection(sel ir.Selection, opts Options, ruleKey, side string) ([]string, []plan.Object, []ir.SkippedItem) {
	if sel.Any {
		return []string{"any"}, nil, nil
	}
	if len(sel.Refs) <= MaxAddressesInArray {
		return refMarkers(sel.Refs, opts), nil, nil
	}
	listKey := ruleKey + ":" + side + ":big"
	listMarker := Marker(opts.Namespace, "list", listKey)
	values := make([]any, 0, len(sel.Refs))
	for _, k := range sel.Refs {
		values = append(values, map[string]any{"$ref": Marker(opts.Namespace, "addr", k)})
	}
	intermediate := plan.Object{
		Marker: listMarker,
		Path:   "/aliases/lists/addresses",
		Body: map[string]any{
			"title":   truncateRune("big-"+side+"-"+ruleKey, MaxTitle),
			"comment": buildComment(listMarker, "промежуточный список для правила "+ruleKey),
			"values":  values,
		},
	}
	return []string{listMarker}, []plan.Object{intermediate}, nil
}

func refMarkers(keys []string, opts Options) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, Marker(opts.Namespace, "addr", k))
	}
	return out
}

func buildSide(markers []string) []any {
	if len(markers) == 1 && markers[0] == "any" {
		return []any{map[string]any{"addresses": []any{"any"}, "addresses_negate": false}}
	}
	addresses := make([]any, 0, len(markers))
	for _, m := range markers {
		addresses = append(addresses, map[string]any{"$ref": m})
	}
	return []any{map[string]any{"addresses": addresses, "addresses_negate": false}}
}

func resolveInterface(zones []ir.Zone, opts Options) string {
	for _, z := range zones {
		if v, ok := opts.ZoneMap[z.Source]; ok {
			return v
		}
	}
	return "any"
}

func Marker(namespace, kind, key string) string {
	return "IDECOAUTO:" + namespace + ":" + kind + ":" + key
}

func validNamespace(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r == ' ' || r == '\t' || r == ',' || r == ';' || r == ':' {
			return false
		}
	}
	return true
}

func buildComment(marker, description string) string {
	if description == "" {
		return marker
	}
	sep := " "
	full := marker + sep + description
	if utf8.RuneCountInString(full) > MaxComment {
		maxDesc := MaxComment - utf8.RuneCountInString(marker+sep) - 3
		if maxDesc < 0 {
			return marker
		}
		full = marker + sep + truncateRune(description, maxDesc) + "..."
	}
	return full
}

func truncateRune(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max])
}
'@

$emitTest = @'
// Путь: internal/ideco_plan/emit_test.go
package ideco_plan

import (
	"fmt"
	"strings"
	"testing"

	"migrator-go/internal/ir"
)

func opts() Options { return Options{Namespace: "mig"} }

func TestEmitEmptyPackage(t *testing.T) {
	r, err := Emit(ir.Package{}, opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File.Objects) != 0 || len(r.File.Rules) != 0 {
		t.Fatal("пустой вход должен давать пустой план")
	}
}

func TestEmitMarkersStable(t *testing.T) {
	pkg := ir.Package{Objects: []ir.Object{{Key: "o1", Name: "srv-web",
		Kind: ir.ObjectSingle, Value: ir.AddressValue{Kind: "ip", IP: "192.0.2.1"}}}}
	a, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	b, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	if a.File.Objects[0].Marker != b.File.Objects[0].Marker {
		t.Fatal("маркеры не детерминированы")
	}
	if !strings.HasPrefix(a.File.Objects[0].Marker, "IDECOAUTO:mig:addr:") {
		t.Fatalf("неожиданный маркер: %s", a.File.Objects[0].Marker)
	}
}

func TestEmitGroupMembersBeforeGroup(t *testing.T) {
	pkg := ir.Package{Objects: []ir.Object{
		{Key: "g", Name: "g", Kind: ir.ObjectGroup, Members: []string{"a", "b"}},
		{Key: "b", Name: "b", Kind: ir.ObjectSingle, Value: ir.AddressValue{Kind: "ip", IP: "192.0.2.2"}},
		{Key: "a", Name: "a", Kind: ir.ObjectSingle, Value: ir.AddressValue{Kind: "ip", IP: "192.0.2.1"}},
	}}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, o := range r.File.Objects {
		pos[o.Marker] = i
	}
	gm := Marker("mig", "addr", "g")
	if pos[Marker("mig", "addr", "a")] > pos[gm] || pos[Marker("mig", "addr", "b")] > pos[gm] {
		t.Fatal("члены группы обязаны объявляться раньше группы")
	}
}

func TestEmitDanglingMemberRejected(t *testing.T) {
	pkg := ir.Package{Objects: []ir.Object{
		{Key: "g", Name: "g", Kind: ir.ObjectGroup, Members: []string{"nope"}}}}
	if _, err := Emit(pkg, opts()); err == nil {
		t.Fatal("ссылка группы на несуществующий ключ обязана давать ошибку")
	}
}

func TestEmitOSPFIsSkipped(t *testing.T) {
	pkg := ir.Package{
		Services: []ir.Service{{Key: "s1", Name: "ospf", Protocol: ir.ProtoOSPF}},
		Rules: []ir.Rule{{Key: "r1", Name: "r1", Sequence: 1, Action: ir.ActionDrop,
			Services: ir.Selection{Refs: []string{"s1"}}}},
	}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Skipped) == 0 {
		t.Fatal("OSPF должен попасть в skipped")
	}
	if len(r.File.Rules) != 0 {
		t.Fatal("правило только с OSPF-сервисом не должно попасть в план")
	}
}

func TestEmitAlwaysDisabled(t *testing.T) {
	pkg := ir.Package{Rules: []ir.Rule{{Key: "r1", Name: "r1", Sequence: 1,
		Action: ir.ActionAccept, DesiredEnabled: true}}}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	enabled, _ := r.File.Rules[0].Body["enabled"].(bool)
	if enabled {
		t.Fatal("даже при desired_enabled=true план обязан выдавать enabled=false")
	}
}

func TestEmitSplitLargeAddressList(t *testing.T) {
	var refs []string
	objects := make([]ir.Object, 0, 250)
	for i := 0; i < 250; i++ {
		k := fmt.Sprintf("ip-%03d", i)
		refs = append(refs, k)
		objects = append(objects, ir.Object{Key: k, Name: k, Kind: ir.ObjectSingle,
			Value: ir.AddressValue{Kind: "ip", IP: "192.0.2.1"}})
	}
	pkg := ir.Package{Objects: objects, Rules: []ir.Rule{{
		Key: "r-big", Name: "r-big", Sequence: 1, Action: ir.ActionDrop,
		SourceAddrs: ir.Selection{Refs: refs}}}}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range r.File.Objects {
		if o.Path == "/aliases/lists/addresses" && strings.Contains(o.Marker, ":list:") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("при >200 адресах emit обязан создать промежуточный список")
	}
	if r.Counts["intermediate_lists"] == 0 {
		t.Fatal("счётчик промежуточных списков должен быть > 0")
	}
}

func TestEmitZoneMapping(t *testing.T) {
	pkg := ir.Package{Rules: []ir.Rule{{Key: "r1", Name: "r1", Sequence: 1, Action: ir.ActionDrop,
		SourceZones: []ir.Zone{{Source: "Trusted"}}, DestZones: []ir.Zone{{Source: "Untrusted"}}}}}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	incoming, _ := r.File.Rules[0].Body["incoming_interface"].(string)
	outgoing, _ := r.File.Rules[0].Body["outgoing_interface"].(string)
	if incoming != "interface.local_any" || outgoing != "interface.external_any" {
		t.Fatalf("зоны не замаплены: incoming=%s outgoing=%s", incoming, outgoing)
	}
}

func TestEmitTitleTruncation(t *testing.T) {
	long := strings.Repeat("д", 80)
	pkg := ir.Package{Objects: []ir.Object{{Key: "o1", Name: long,
		Kind: ir.ObjectSingle, Value: ir.AddressValue{Kind: "ip", IP: "192.0.2.1"}}}}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	title, _ := r.File.Objects[0].Body["title"].(string)
	if len([]rune(title)) != MaxTitle {
		t.Fatalf("title должен быть обрезан до %d rune, получено %d", MaxTitle, len([]rune(title)))
	}
}

func TestEmitIPv6IsSkipped(t *testing.T) {
	pkg := ir.Package{
		Objects: []ir.Object{{Key: "v6", Name: "v6", Kind: ir.ObjectSingle,
			Value: ir.AddressValue{Kind: "cidr", CIDR: "2001:db8::/32"}}},
		Rules: []ir.Rule{{Key: "r1", Name: "r1", Sequence: 1, Action: ir.ActionDrop,
			SourceAddrs: ir.Selection{Refs: []string{"v6"}}}},
	}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Skipped) == 0 || len(r.File.Rules) != 0 {
		t.Fatal("правило с IPv6 должно уйти в skipped, а не в план")
	}
}

func TestEmitParentID(t *testing.T) {
	pkg := ir.Package{Rules: []ir.Rule{{Key: "r1", Name: "r1", Sequence: 1, Action: ir.ActionDrop}}}
	r, err := Emit(pkg, opts())
	if err != nil {
		t.Fatal(err)
	}
	parentID, _ := r.File.Rules[0].Body["parent_id"].(string)
	if parentID != "f3ffde22-a562-4f43-ac04-c40fcec6a88c" {
		t.Fatalf("parent_id должен быть константой корневой группы, получено %s", parentID)
	}
}
'@

$neutral = @'
// Package pt — чтение нейтрального пакета (выход pt_manifest_to_usergate7.py)
// и построение ir.Package. Сеть не трогает, про Ideco не знает.
//
// Путь: internal/vendor/pt/neutral.go
package pt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"migrator-go/internal/ir"
)

const ReportStatusReady = "READY_FOR_MANUAL_MAPPING"

type Member struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	Ref   string `json:"ref,omitempty"`
}

type NetworkList struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Members []Member `json:"members"`
}

type Service struct {
	Key              string   `json:"key"`
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol"`
	SourcePorts      []string `json:"source_ports"`
	DestinationPorts []string `json:"destination_ports"`
}

type Selection struct {
	Any  bool     `json:"any"`
	Refs []string `json:"refs"`
}

type ZoneRef struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type FirewallRule struct {
	Key                  string    `json:"key"`
	Sequence             int       `json:"sequence"`
	Name                 string    `json:"name"`
	Description          string    `json:"description"`
	Action               string    `json:"action"`
	DesiredEnabled       bool      `json:"desired_enabled"`
	Logging              bool      `json:"logging"`
	SourceAddresses      Selection `json:"source_addresses"`
	DestinationAddresses Selection `json:"destination_addresses"`
	Services             Selection `json:"services"`
	SourceZones          []ZoneRef `json:"source_zones"`
	DestinationZones     []ZoneRef `json:"destination_zones"`
}

type ConversionReport struct {
	Status string `json:"status"`
	Counts struct {
		FailedOperations int `json:"failed_operations"`
		Rules            int `json:"rules"`
	} `json:"counts"`
}

type Neutral struct {
	NetworkLists []NetworkList    `json:"network_lists"`
	Services     []Service        `json:"services"`
	Rules        []FirewallRule   `json:"firewall_rules"`
	Report       ConversionReport `json:"conversion_report"`
}

func LoadDir(dir string) (Neutral, error) {
	var n Neutral
	if err := readJSON(filepath.Join(dir, "network_lists.json"), &n.NetworkLists); err != nil {
		return n, err
	}
	if err := readJSON(filepath.Join(dir, "services.json"), &n.Services); err != nil {
		return n, err
	}
	if err := readJSON(filepath.Join(dir, "firewall_rules.json"), &n.Rules); err != nil {
		return n, err
	}
	if err := readJSON(filepath.Join(dir, "conversion_report.json"), &n.Report); err != nil {
		return n, err
	}
	return n, nil
}

func readJSON(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("neutral: %w", err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("neutral: %s не разобран: %w", filepath.Base(path), err)
	}
	return nil
}

func (n Neutral) CheckReport() error {
	if n.Report.Status != ReportStatusReady {
		return fmt.Errorf("neutral: статус отчёта %q, ожидался %q", n.Report.Status, ReportStatusReady)
	}
	if n.Report.Counts.FailedOperations != 0 {
		return fmt.Errorf("neutral: conversion_report содержит %d ошибочных операций", n.Report.Counts.FailedOperations)
	}
	if len(n.Rules) != n.Report.Counts.Rules {
		return fmt.Errorf("neutral: правил в файле %d, в отчёте %d", len(n.Rules), n.Report.Counts.Rules)
	}
	return nil
}

func (n Neutral) ToIR() (ir.Package, error) {
	if err := n.CheckReport(); err != nil {
		return ir.Package{}, err
	}
	pkg := ir.Package{Source: "pt-ngfw-neutral-package"}
	for _, nl := range n.NetworkLists {
		objs, err := networkListToObjects(nl)
		if err != nil {
			return ir.Package{}, err
		}
		pkg.Objects = append(pkg.Objects, objs...)
	}
	for _, s := range n.Services {
		svc, err := serviceToIR(s)
		if err != nil {
			return ir.Package{}, err
		}
		pkg.Services = append(pkg.Services, svc)
	}
	for _, r := range n.Rules {
		rule, err := ruleToIR(r)
		if err != nil {
			return ir.Package{}, err
		}
		pkg.Rules = append(pkg.Rules, rule)
	}
	return pkg, nil
}

func networkListToObjects(nl NetworkList) ([]ir.Object, error) {
	if len(nl.Members) == 0 {
		return nil, fmt.Errorf("neutral: список %s без элементов", nl.Key)
	}
	if allRefs(nl.Members) {
		members := make([]string, 0, len(nl.Members))
		for _, m := range nl.Members {
			members = append(members, m.Ref)
		}
		return []ir.Object{{Key: nl.Key, Name: nl.Name, Kind: ir.ObjectGroup, Members: members}}, nil
	}
	if len(nl.Members) == 1 {
		v, err := memberToValue(nl.Members[0])
		if err != nil {
			return nil, fmt.Errorf("neutral: %s: %w", nl.Key, err)
		}
		return []ir.Object{{Key: nl.Key, Name: nl.Name, Kind: ir.ObjectSingle, Value: v}}, nil
	}
	var out []ir.Object
	members := make([]string, 0, len(nl.Members))
	for i, m := range nl.Members {
		if m.Type == "ref" {
			members = append(members, m.Ref)
			continue
		}
		v, err := memberToValue(m)
		if err != nil {
			return nil, fmt.Errorf("neutral: %s[%d]: %w", nl.Key, i, err)
		}
		leafKey := fmt.Sprintf("%s#%d", nl.Key, i)
		out = append(out, ir.Object{Key: leafKey, Name: fmt.Sprintf("%s-%d", nl.Name, i),
			Kind: ir.ObjectSingle, Value: v})
		members = append(members, leafKey)
	}
	out = append(out, ir.Object{Key: nl.Key, Name: nl.Name, Kind: ir.ObjectGroup, Members: members})
	return out, nil
}

func allRefs(ms []Member) bool {
	for _, m := range ms {
		if m.Type != "ref" {
			return false
		}
	}
	return true
}

func memberToValue(m Member) (ir.AddressValue, error) {
	switch m.Type {
	case "cidr":
		if strings.Contains(m.Value, "/") {
			return ir.AddressValue{Kind: "cidr", CIDR: m.Value}, nil
		}
		return ir.AddressValue{Kind: "ip", IP: m.Value}, nil
	case "range":
		if m.From == "" || m.To == "" {
			return ir.AddressValue{}, fmt.Errorf("range без from/to")
		}
		return ir.AddressValue{Kind: "range", From: m.From, To: m.To}, nil
	default:
		return ir.AddressValue{}, fmt.Errorf("неизвестный type элемента: %q", m.Type)
	}
}

func serviceToIR(s Service) (ir.Service, error) {
	proto, err := protocolToIR(s.Protocol)
	if err != nil {
		return ir.Service{}, fmt.Errorf("neutral: сервис %s: %w", s.Key, err)
	}
	src, err := parsePorts(s.SourcePorts)
	if err != nil {
		return ir.Service{}, fmt.Errorf("neutral: сервис %s source_ports: %w", s.Key, err)
	}
	dst, err := parsePorts(s.DestinationPorts)
	if err != nil {
		return ir.Service{}, fmt.Errorf("neutral: сервис %s destination_ports: %w", s.Key, err)
	}
	return ir.Service{Key: s.Key, Name: s.Name, Protocol: proto,
		SourcePorts: src, DestPorts: dst, NoPorts: len(src) == 0 && len(dst) == 0}, nil
}

func protocolToIR(p string) (ir.Protocol, error) {
	switch strings.ToLower(p) {
	case "tcp":
		return ir.ProtoTCP, nil
	case "udp":
		return ir.ProtoUDP, nil
	case "icmp":
		return ir.ProtoICMP, nil
	case "ospf":
		return ir.ProtoOSPF, nil
	case "tcp_or_udp", "tcp/udp":
		return ir.ProtoTCPorUDP, nil
	default:
		return "", fmt.Errorf("неизвестный протокол %q", p)
	}
}

func parsePorts(in []string) ([]ir.Port, error) {
	var out []ir.Port
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" || strings.EqualFold(s, "any") {
			continue
		}
		if i := strings.Index(s, "-"); i > 0 {
			lo, err1 := strconv.Atoi(s[:i])
			hi, err2 := strconv.Atoi(s[i+1:])
			if err1 != nil || err2 != nil || lo > hi || lo < 1 || hi > 65535 {
				return nil, fmt.Errorf("некорректный диапазон %q", raw)
			}
			out = append(out, ir.Port{Kind: "range", Start: lo, End: hi})
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("некорректный порт %q", raw)
		}
		out = append(out, ir.Port{Kind: "single", Start: n})
	}
	return out, nil
}

func ruleToIR(r FirewallRule) (ir.Rule, error) {
	action, err := actionToIR(r.Action)
	if err != nil {
		return ir.Rule{}, fmt.Errorf("neutral: правило %s: %w", r.Key, err)
	}
	return ir.Rule{
		Key: r.Key, Sequence: r.Sequence, Name: r.Name, Description: r.Description,
		Action: action, DesiredEnabled: r.DesiredEnabled, Logging: r.Logging,
		SourceZones: zonesToIR(r.SourceZones), DestZones: zonesToIR(r.DestinationZones),
		SourceAddrs: selToIR(r.SourceAddresses), DestAddrs: selToIR(r.DestinationAddresses),
		Services: selToIR(r.Services),
	}, nil
}

func actionToIR(a string) (ir.Action, error) {
	switch strings.ToLower(a) {
	case "accept", "allow", "permit":
		return ir.ActionAccept, nil
	case "drop", "deny":
		return ir.ActionDrop, nil
	default:
		return "", fmt.Errorf("неизвестное действие %q", a)
	}
}

func zonesToIR(zs []ZoneRef) []ir.Zone {
	out := make([]ir.Zone, 0, len(zs))
	for _, z := range zs {
		out = append(out, ir.Zone{Source: z.Source, Target: z.Target})
	}
	return out
}

func selToIR(s Selection) ir.Selection {
	return ir.Selection{Any: s.Any, Refs: append([]string(nil), s.Refs...)}
}
'@

$neutralTest = @'
// Путь: internal/vendor/pt/neutral_test.go
package pt

import (
	"os"
	"path/filepath"
	"testing"

	"migrator-go/internal/ideco_plan"
	"migrator-go/internal/ir"
)

func writeNeutral(t *testing.T, lists, svcs, rules, report string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"network_lists.json": lists, "services.json": svcs,
		"firewall_rules.json": rules, "conversion_report.json": report,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const okReport = `{"status":"READY_FOR_MANUAL_MAPPING","counts":{"failed_operations":0,"rules":1}}`

func TestLoadDirMissingFile(t *testing.T) {
	if _, err := LoadDir(t.TempDir()); err == nil {
		t.Fatal("отсутствие файлов обязано давать ошибку")
	}
}

func TestLoadAndToIRBasic(t *testing.T) {
	dir := writeNeutral(t,
		`[{"key":"n1","name":"web","members":[{"type":"cidr","value":"192.0.2.0/24"}]}]`,
		`[{"key":"s1","name":"https","protocol":"tcp","destination_ports":["443"]}]`,
		`[{"key":"r1","sequence":1,"name":"allow-web","action":"accept",
		   "source_addresses":{"any":true,"refs":[]},
		   "destination_addresses":{"any":false,"refs":["n1"]},
		   "services":{"any":false,"refs":["s1"]},
		   "source_zones":[{"source":"Trusted","target":""}],
		   "destination_zones":[{"source":"Untrusted","target":""}]}]`,
		okReport)
	n, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := n.ToIR()
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Objects) != 1 || pkg.Objects[0].Value.Kind != "cidr" {
		t.Fatalf("cidr не смappился: %+v", pkg.Objects)
	}
	if pkg.Services[0].Protocol != ir.ProtoTCP || pkg.Services[0].DestPorts[0].Start != 443 {
		t.Fatalf("сервис не смappился: %+v", pkg.Services[0])
	}
	if pkg.Rules[0].Action != ir.ActionAccept {
		t.Fatalf("правило не смappилось: %+v", pkg.Rules[0])
	}
}

func TestReportGateBlocks(t *testing.T) {
	bad := `{"status":"FAILED","counts":{"failed_operations":2,"rules":1}}`
	dir := writeNeutral(t, `[]`, `[]`, `[{"key":"r1","sequence":1,"action":"drop"}]`, bad)
	n, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.ToIR(); err == nil {
		t.Fatal("нестатус READY обязан блокировать конвертацию")
	}
}

func TestReportRulesCountMismatch(t *testing.T) {
	rep := `{"status":"READY_FOR_MANUAL_MAPPING","counts":{"failed_operations":0,"rules":5}}`
	dir := writeNeutral(t, `[]`, `[]`, `[{"key":"r1","sequence":1,"action":"drop"}]`, rep)
	n, _ := LoadDir(dir)
	if _, err := n.ToIR(); err == nil {
		t.Fatal("рассинхрон числа правил и отчёта обязан блокировать конвертацию")
	}
}

func TestGroupExpandsToLeaves(t *testing.T) {
	dir := writeNeutral(t,
		`[{"key":"g1","name":"grp","members":[
		    {"type":"cidr","value":"192.0.2.0/24"},
		    {"type":"cidr","value":"198.51.100.0/24"}]}]`,
		`[]`, `[]`,
		`{"status":"READY_FOR_MANUAL_MAPPING","counts":{"failed_operations":0,"rules":0}}`)
	n, _ := LoadDir(dir)
	pkg, err := n.ToIR()
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Objects) != 3 {
		t.Fatalf("ожидались 2 листа + группа, получено %d", len(pkg.Objects))
	}
	grp := pkg.Objects[2]
	if grp.Kind != ir.ObjectGroup || len(grp.Members) != 2 {
		t.Fatalf("группа не собрана: %+v", grp)
	}
}

func TestPortRangeParsing(t *testing.T) {
	dir := writeNeutral(t, `[]`,
		`[{"key":"s1","name":"rng","protocol":"tcp","destination_ports":["8000-8100","443"]}]`,
		`[]`,
		`{"status":"READY_FOR_MANUAL_MAPPING","counts":{"failed_operations":0,"rules":0}}`)
	n, _ := LoadDir(dir)
	pkg, err := n.ToIR()
	if err != nil {
		t.Fatal(err)
	}
	dp := pkg.Services[0].DestPorts
	if len(dp) != 2 || dp[0].Kind != "range" || dp[0].Start != 8000 || dp[0].End != 8100 {
		t.Fatalf("диапазон не разобран: %+v", dp)
	}
	if dp[1].Kind != "single" || dp[1].Start != 443 {
		t.Fatalf("одиночный порт не разобран: %+v", dp[1])
	}
}

func TestDenyMapsToDrop(t *testing.T) {
	dir := writeNeutral(t, `[]`, `[]`,
		`[{"key":"r1","sequence":1,"action":"deny"}]`,
		`{"status":"READY_FOR_MANUAL_MAPPING","counts":{"failed_operations":0,"rules":1}}`)
	n, _ := LoadDir(dir)
	pkg, err := n.ToIR()
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Rules[0].Action != ir.ActionDrop {
		t.Fatalf("deny обязан маппиться в drop, получено %s", pkg.Rules[0].Action)
	}
}

func TestUnknownProtocolRejected(t *testing.T) {
	dir := writeNeutral(t, `[]`,
		`[{"key":"s1","name":"x","protocol":"gre"}]`, `[]`,
		`{"status":"READY_FOR_MANUAL_MAPPING","counts":{"failed_operations":0,"rules":0}}`)
	n, _ := LoadDir(dir)
	if _, err := n.ToIR(); err == nil {
		t.Fatal("неизвестный протокол обязан давать ошибку, а не тихий пропуск")
	}
}

func TestEndToEndNeutralToIdecoPlan(t *testing.T) {
	dir := writeNeutral(t,
		`[{"key":"n1","name":"web","members":[{"type":"cidr","value":"192.0.2.0/24"}]}]`,
		`[{"key":"s1","name":"https","protocol":"tcp","destination_ports":["443"]}]`,
		`[{"key":"r1","sequence":1,"name":"allow","action":"accept",
		   "source_addresses":{"any":true,"refs":[]},
		   "destination_addresses":{"any":false,"refs":["n1"]},
		   "services":{"any":false,"refs":["s1"]}}]`,
		okReport)
	n, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := n.ToIR()
	if err != nil {
		t.Fatal(err)
	}
	res, err := ideco_plan.Emit(pkg, ideco_plan.Options{Namespace: "mig"})
	if err != nil {
		t.Fatalf("emit: %v", err)
	}
	if len(res.File.Rules) != 1 || len(res.File.Objects) < 2 {
		t.Fatalf("неожиданный план: правил=%d объектов=%d", len(res.File.Rules), len(res.File.Objects))
	}
}
'@

Write-Go 'internal/ideco_plan/emit.go'      $emit
Write-Go 'internal/ideco_plan/emit_test.go'  $emitTest
Write-Go 'internal/vendor/pt/neutral.go'     $neutral
Write-Go 'internal/vendor/pt/neutral_test.go' $neutralTest

Push-Location $repo
try {
    go build ./...
    if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
    go vet ./internal/ideco_plan ./internal/vendor/pt ./cmd/migrator
    if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
    go test ./internal/ideco_plan ./internal/vendor/pt -count=1
    if ($LASTEXITCODE -ne 0) { throw 'go test failed' }
    Write-Host 'ALL GREEN' -ForegroundColor Green
} finally {
    Pop-Location
}