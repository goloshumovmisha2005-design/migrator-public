// Тесты разбора выгрузок: сквозной прогон генератор → профиль → нейтральный
// пакет → загрузчик конвейера, детерминизм и отказ на неоднозначностях.
//
// Путь: internal/legacy/legacy_test.go
package legacy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"migrator-go/internal/intake/pt"
)

func buildFrom(t *testing.T, data []byte, zm ZoneMapping) Package {
	t.Helper()
	prof := PfSenseProfile()
	root, err := prof.Parse(data)
	if err != nil {
		t.Fatalf("разбор: %v", err)
	}
	raw, err := prof.Extract(root)
	if err != nil {
		t.Fatalf("извлечение: %v", err)
	}
	pkg, err := Build(raw, zm, "synthetic-pfsense")
	if err != nil {
		t.Fatalf("нормализация: %v", err)
	}
	return pkg
}

func readAll(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	for _, n := range []string{"network_lists.json", "services.json", "firewall_rules.json", "conversion_report.json"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("чтение %s: %v", n, err)
		}
		out[n] = b
	}
	return out
}

// TestRoundTripLoadsViaIntake — главный тест: пакет принимает реальный загрузчик.
func TestRoundTripLoadsViaIntake(t *testing.T) {
	data := GenPfSenseXML(GenOptions{RuleCount: 6, WithAny: true})
	pkg := buildFrom(t, data, DefaultZoneMapping())
	if pkg.Report.Status != StatusReady {
		t.Fatalf("ожидался READY, получено %s; issues=%+v", pkg.Report.Status, pkg.Report.Issues)
	}
	dir := t.TempDir()
	if err := pkg.Write(dir); err != nil {
		t.Fatal(err)
	}
	n, err := pt.LoadDir(dir)
	if err != nil {
		t.Fatalf("intake/pt отклонил пакет: %v", err)
	}
	if len(n.Rules) != pkg.Report.Counts.Rules {
		t.Fatalf("правил: загрузчик %d, отчёт %d", len(n.Rules), pkg.Report.Counts.Rules)
	}
	if len(n.Services) != pkg.Report.Counts.Services {
		t.Fatalf("сервисов: загрузчик %d, отчёт %d", len(n.Services), pkg.Report.Counts.Services)
	}
	if len(n.NetworkLists) != pkg.Report.Counts.Networks {
		t.Fatalf("сетей: загрузчик %d, отчёт %d", len(n.NetworkLists), pkg.Report.Counts.Networks)
	}
}

// TestDeterministic — один вход даёт побайтово одинаковый пакет.
func TestDeterministic(t *testing.T) {
	data := GenPfSenseXML(GenOptions{RuleCount: 8})
	d1, d2 := t.TempDir(), t.TempDir()
	if err := buildFrom(t, data, DefaultZoneMapping()).Write(d1); err != nil {
		t.Fatal(err)
	}
	if err := buildFrom(t, data, DefaultZoneMapping()).Write(d2); err != nil {
		t.Fatal(err)
	}
	a, b := readAll(t, d1), readAll(t, d2)
	for name := range a {
		if !bytes.Equal(a[name], b[name]) {
			t.Fatalf("%s различается между прогонами", name)
		}
	}
}

// TestUnmappedInterfaceBlocks — без сопоставления зоны пакет блокируется.
func TestUnmappedInterfaceBlocks(t *testing.T) {
	data := GenPfSenseXML(GenOptions{RuleCount: 4})
	zm := ZoneMapping{Interfaces: map[string]string{"lan": "Trusted"}, DestZone: "Untrusted"}
	pkg := buildFrom(t, data, zm)
	if pkg.Report.Status != StatusBlocked {
		t.Fatal("несопоставленный интерфейс wan должен блокировать пакет")
	}
	found := false
	for _, is := range pkg.Report.Issues {
		if is.Kind == "unmapped_zone" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ожидался issue unmapped_zone, получено %+v", pkg.Report.Issues)
	}
}

// TestMissingDestZoneBlocks — целевая зона не угадывается.
func TestMissingDestZoneBlocks(t *testing.T) {
	data := GenPfSenseXML(GenOptions{RuleCount: 2})
	zm := ZoneMapping{Interfaces: map[string]string{"lan": "Trusted", "wan": "Untrusted"}}
	pkg := buildFrom(t, data, zm)
	if pkg.Report.Status != StatusBlocked {
		t.Fatal("пустой dest_zone должен блокировать пакет")
	}
}

// TestIPv6Rejected — IPv6 не проходит молча.
func TestIPv6Rejected(t *testing.T) {
	data := GenPfSenseXML(GenOptions{RuleCount: 2, WithIPv6: true})
	pkg := buildFrom(t, data, DefaultZoneMapping())
	found := false
	for _, is := range pkg.Report.Issues {
		if is.Kind == "ipv6" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ожидался issue ipv6, получено %+v", pkg.Report.Issues)
	}
}

// TestSelectionsNeverEmptyNonAny — пустой refs при any=false не создаётся.
func TestSelectionsNeverEmptyNonAny(t *testing.T) {
	data := GenPfSenseXML(GenOptions{RuleCount: 10, WithAny: true})
	pkg := buildFrom(t, data, DefaultZoneMapping())
	for _, r := range pkg.Rules {
		for _, s := range []struct {
			name string
			sel  pt.Selection
		}{
			{"source", r.SourceAddresses},
			{"destination", r.DestinationAddresses},
			{"services", r.Services},
		} {
			if !s.sel.Any && len(s.sel.Refs) == 0 {
				t.Fatalf("правило %s: %s пустой refs при any=false", r.Key, s.name)
			}
			if s.sel.Any && len(s.sel.Refs) > 0 {
				t.Fatalf("правило %s: %s any вместе с refs", r.Key, s.name)
			}
		}
	}
}

// TestSequenceContinuous — последовательность непрерывна с единицы.
func TestSequenceContinuous(t *testing.T) {
	data := GenPfSenseXML(GenOptions{RuleCount: 7})
	pkg := buildFrom(t, data, DefaultZoneMapping())
	for i, r := range pkg.Rules {
		if r.Sequence != i+1 {
			t.Fatalf("rules[%d].sequence=%d, ожидалось %d", i, r.Sequence, i+1)
		}
	}
}

// TestJSONPathEngine — пути, альтернативы и признак наличия на JSON.
func TestJSONPathEngine(t *testing.T) {
	raw := []byte(`{"layers":[{"rules":[{"src":{"any":{}},"dst":{"address":"192.0.2.1"},"track":{"type":"None"}}]}]}`)
	root, err := ParseJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	rules := root.Select("layers/rules")
	if len(rules) != 1 {
		t.Fatalf("ожидалось 1 правило, получено %d", len(rules))
	}
	rn := rules[0]
	if !rn.Has("src/any") {
		t.Fatal("признак наличия src/any не сработал")
	}
	if txt, ok := rn.FirstText("dst/address"); !ok || txt != "192.0.2.1" {
		t.Fatalf("dst/address: %q %v", txt, ok)
	}
	prof := Profile{
		Name: "t", Format: "json", RulesPath: "layers/rules",
		ActionMap: map[string]string{"accept": "accept"},
		Fields: map[string]Field{
			"addr": {Paths: []string{"missing/path", "dst/address"}},
			"log":  {Present: "track/type"},
			"absent": {Present: "nope", Default: "0"},
		},
	}
	got, err := prof.Extract(root)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Fields["addr"] != "192.0.2.1" {
		t.Fatalf("альтернатива путей не сработала: %q", got[0].Fields["addr"])
	}
	if got[0].Fields["log"] != "1" || got[0].Fields["absent"] != "0" {
		t.Fatalf("признак наличия: %+v", got[0].Fields)
	}
}

// TestBadInputRejected — мусор даёт ошибку, а не панику.
func TestBadInputRejected(t *testing.T) {
	if _, err := ParseXML([]byte("<a><b></a>")); err == nil {
		t.Fatal("несогласованный XML должен давать ошибку")
	}
	if _, err := ParseJSON([]byte(`{"a":1}{"b":2}`)); err == nil {
		t.Fatal("два JSON-значения должны давать ошибку")
	}
	if _, err := DetectFormat([]byte("plain text")); err == nil {
		t.Fatal("нераспознанный формат должен давать ошибку")
	}
}