// Тесты нейтрального пакета: контракт, гейты, разворачивание групп, порты,
// сквозной прогон до плана Ideco.
//
// Фикстуры заполняют контракт целиком: статус, все пять счётчиков, зоны
// с непустым target, непрерывная sequence. Прежние фикстуры этого не делали,
// потому что структура отчёта раньше содержала только два счётчика.
//
// Путь: internal/intake/pt/neutral_test.go
package pt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"migrator-go/internal/ir"
)

func basePackage() Neutral {
	return Neutral{
		NetworkLists: []NetworkList{
			{Key: "net-a", Name: "NET_A", Members: []Member{{Type: "cidr", Value: "192.0.2.0/24"}}},
		},
		Services: []Service{
			{Key: "svc-https", Name: "SVC_HTTPS", Protocol: "tcp",
				SourcePorts: []string{}, DestinationPorts: []string{"443"}},
		},
		Rules: []FirewallRule{
			{
				Key: "rule-1", Sequence: 1, Name: "R_1", Action: "accept",
				DesiredEnabled: false, Logging: true,
				SourceAddresses:      Selection{Any: false, Refs: []string{"net-a"}},
				DestinationAddresses: Selection{Any: true, Refs: []string{}},
				Services:             Selection{Any: false, Refs: []string{"svc-https"}},
				SourceZones:          []ZoneRef{{Source: "Trusted", Target: "Trusted"}},
				DestinationZones:     []ZoneRef{{Source: "Untrusted", Target: "Untrusted"}},
			},
		},
		Report: ConversionReport{
			Status: ReportStatusReady,
			Counts: ReportCounts{FailedOperations: 0, Rules: 1, Networks: 1, NetworkGroups: 0, Services: 1},
		},
	}
}

func writePackage(t *testing.T, n Neutral) string {
	t.Helper()
	dir := t.TempDir()
	items := []struct {
		name string
		data any
	}{
		{"network_lists.json", n.NetworkLists},
		{"services.json", n.Services},
		{"firewall_rules.json", n.Rules},
		{"conversion_report.json", n.Report},
	}
	for _, it := range items {
		b, err := json.MarshalIndent(it.data, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, it.name), append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// recount пересчитывает счётчики по фактическому содержимому.
func recount(n *Neutral) {
	networks, groups := 0, 0
	for _, nl := range n.NetworkLists {
		if allRefs(nl.Members) {
			groups++
		} else {
			networks++
		}
	}
	n.Report.Counts.Rules = len(n.Rules)
	n.Report.Counts.Networks = networks
	n.Report.Counts.NetworkGroups = groups
	n.Report.Counts.Services = len(n.Services)
}

func TestLoadAndToIRBasic(t *testing.T) {
	n := basePackage()
	dir := writePackage(t, n)
	loaded, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	pkg, err := loaded.ToIR()
	if err != nil {
		t.Fatalf("ToIR: %v", err)
	}
	if len(pkg.Objects) != 1 || len(pkg.Services) != 1 || len(pkg.Rules) != 1 {
		t.Fatalf("ожидалось 1/1/1, получено %d/%d/%d",
			len(pkg.Objects), len(pkg.Services), len(pkg.Rules))
	}
	if pkg.Objects[0].Kind != ir.ObjectSingle {
		t.Fatalf("ожидался ObjectSingle, получено %v", pkg.Objects[0].Kind)
	}
}

func TestReportGateBlocks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Neutral)
	}{
		{"failed_operations", func(n *Neutral) { n.Report.Counts.FailedOperations = 1 }},
		{"status", func(n *Neutral) { n.Report.Status = "BLOCKED_BY_CONVERSION_ERRORS" }},
		{"rules_count", func(n *Neutral) { n.Report.Counts.Rules = 5 }},
		{"networks_count", func(n *Neutral) { n.Report.Counts.Networks = 7 }},
		{"services_count", func(n *Neutral) { n.Report.Counts.Services = 9 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := basePackage()
			c.mutate(&n)
			if err := n.CheckReport(); err == nil {
				t.Fatal("CheckReport должен отклонить пакет")
			}
			dir := writePackage(t, n)
			if _, err := LoadDir(dir); err == nil {
				t.Fatal("LoadDir должен отклонить пакет на гейте отчёта")
			}
		})
	}
}

func TestGroupExpandsToLeaves(t *testing.T) {
	n := basePackage()
	n.NetworkLists = append(n.NetworkLists,
		NetworkList{Key: "net-b", Name: "NET_B", Members: []Member{{Type: "cidr", Value: "198.51.100.1/32"}}},
		NetworkList{Key: "mix", Name: "MIX", Members: []Member{
			{Type: "cidr", Value: "203.0.113.0/24"},
			{Type: "cidr", Value: "203.0.113.5/32"},
			{Type: "ref", Ref: "net-a"},
		}},
	)
	n.Rules[0].SourceAddresses = Selection{Any: false, Refs: []string{"mix"}}
	recount(&n)

	pkg, err := n.ToIR()
	if err != nil {
		t.Fatalf("ToIR: %v", err)
	}
	var leaves, groups int
	for _, o := range pkg.Objects {
		switch o.Kind {
		case ir.ObjectSingle:
			leaves++
		case ir.ObjectGroup:
			groups++
		}
	}
	// net-a, net-b — по одному листу; mix — два листа и группа.
	if leaves != 4 || groups != 1 {
		t.Fatalf("ожидалось 4 листа и 1 группа, получено %d и %d", leaves, groups)
	}
}

func TestAllRefsGroupKeepsMemberKeys(t *testing.T) {
	n := basePackage()
	n.NetworkLists = append(n.NetworkLists,
		NetworkList{Key: "net-b", Name: "NET_B", Members: []Member{{Type: "cidr", Value: "198.51.100.1/32"}}},
		NetworkList{Key: "grp", Name: "GRP", Members: []Member{
			{Type: "ref", Ref: "net-a"}, {Type: "ref", Ref: "net-b"},
		}},
	)
	n.Rules[0].SourceAddresses = Selection{Any: false, Refs: []string{"grp"}}
	recount(&n)

	pkg, err := n.ToIR()
	if err != nil {
		t.Fatalf("ToIR: %v", err)
	}
	var group *ir.Object
	for i := range pkg.Objects {
		if pkg.Objects[i].Key == "grp" {
			group = &pkg.Objects[i]
		}
	}
	if group == nil {
		t.Fatal("группа не найдена в IR")
	}
	if group.Kind != ir.ObjectGroup {
		t.Fatalf("ожидался ObjectGroup, получено %v", group.Kind)
	}
	if len(group.Members) != 2 || group.Members[0] != "net-a" || group.Members[1] != "net-b" {
		t.Fatalf("члены группы должны остаться ключами: %v", group.Members)
	}
}

func TestPortRangeParsing(t *testing.T) {
	n := basePackage()
	n.Services[0].DestinationPorts = []string{"8000-8100"}
	recount(&n)
	pkg, err := n.ToIR()
	if err != nil {
		t.Fatalf("ToIR: %v", err)
	}
	ports := pkg.Services[0].DestPorts
	if len(ports) != 1 || ports[0].Kind != "range" || ports[0].Start != 8000 || ports[0].End != 8100 {
		t.Fatalf("диапазон разобран неверно: %+v", ports)
	}
}

// TestNonCanonicalActionRejected заменяет прежний TestDenyMapsToDrop.
// Контракт нейтрального пакета содержит только accept|drop: референсный
// конвертер пишет именно их. Алиас deny не принимается, чтобы дефект
// нормализации не проходил вниз по конвейеру как норма.
func TestNonCanonicalActionRejected(t *testing.T) {
	for _, action := range []string{"deny", "allow", "permit"} {
		t.Run(action, func(t *testing.T) {
			n := basePackage()
			n.Rules[0].Action = action
			recount(&n)
			if _, err := n.ToIR(); err == nil {
				t.Fatalf("действие %q вне контракта, ожидался отказ", action)
			}
		})
	}
}

func TestContractGates(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Neutral)
	}{
		{"empty_refs_not_any", func(n *Neutral) {
			n.Rules[0].SourceAddresses = Selection{Any: false, Refs: []string{}}
		}},
		{"any_with_refs", func(n *Neutral) {
			n.Rules[0].DestinationAddresses = Selection{Any: true, Refs: []string{"net-a"}}
		}},
		{"ghost_ref", func(n *Neutral) {
			n.Rules[0].SourceAddresses = Selection{Any: false, Refs: []string{"ghost"}}
		}},
		{"duplicate_refs", func(n *Neutral) {
			n.Rules[0].SourceAddresses = Selection{Any: false, Refs: []string{"net-a", "net-a"}}
		}},
		{"unmapped_zone", func(n *Neutral) { n.Rules[0].SourceZones[0].Target = "" }},
		{"sequence_gap", func(n *Neutral) { n.Rules[0].Sequence = 3 }},
		{"ipv6_member", func(n *Neutral) {
			n.NetworkLists[0].Members[0] = Member{Type: "cidr", Value: "2001:db8::/32"}
		}},
		{"reversed_range", func(n *Neutral) {
			n.NetworkLists[0].Members[0] = Member{Type: "range", From: "192.0.2.9", To: "192.0.2.1"}
		}},
		{"duplicate_key", func(n *Neutral) { n.Services[0].Key = "net-a" }},
		{"control_char_name", func(n *Neutral) { n.NetworkLists[0].Name = "bad\x00name" }},
		{"ospf_with_ports", func(n *Neutral) {
			n.Services[0].Protocol = "ospf"
		}},
		{"port_out_of_range", func(n *Neutral) {
			n.Services[0].DestinationPorts = []string{"70000"}
		}},
		{"drop_desired_enabled", func(n *Neutral) {
			n.Rules[0].Action = "drop"
			n.Rules[0].DesiredEnabled = true
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := basePackage()
			c.mutate(&n)
			if err := n.Validate(); err == nil {
				t.Fatalf("класс %q должен отклоняться", c.name)
			}
		})
	}
}

func TestEndToEndNeutralToIdecoPlan(t *testing.T) {
	n := basePackage()
	dir := writePackage(t, n)
	loaded, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	pkg, err := loaded.ToIR()
	if err != nil {
		t.Fatalf("ToIR: %v", err)
	}
	result, err := ideco_plan.Emit(pkg, ideco_plan.Options{Namespace: "test"})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if len(result.File.Rules) != 1 {
		t.Fatalf("ожидалось 1 правило в плане, получено %d", len(result.File.Rules))
	}
	if len(result.File.Objects) == 0 {
		t.Fatal("план не содержит объектов")
	}
}