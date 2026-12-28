// Тесты текстовых парсеров ASA и FortiGate: сквозной прогон до загрузчика
// конвейера, детерминизм и отказ на неоднозначностях.
//
// Путь: internal/legacy/text_test.go
package legacy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"migrator-go/internal/intake/pt"
)

func buildText(t *testing.T, m RefModel, zones RefZones) Package {
	t.Helper()
	pkg, err := BuildRefModel(m, zones)
	if err != nil {
		t.Fatalf("нормализация: %v", err)
	}
	return pkg
}

func textReadAll(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	for _, n := range []string{"network_lists.json", "services.json",
		"firewall_rules.json", "conversion_report.json"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("чтение %s: %v", n, err)
		}
		out[n] = b
	}
	return out
}

func TestASARoundTripLoadsViaIntake(t *testing.T) {
	m, err := ParseASA(GenASAConfig(TextGenOptions{RuleCount: 6, WithAny: true}))
	if err != nil {
		t.Fatalf("ParseASA: %v", err)
	}
	pkg := buildText(t, m, DefaultRefZones())
	if pkg.Report.Status != StatusReady {
		t.Fatalf("ожидался READY, получено %s; issues=%+v", pkg.Report.Status, pkg.Report.Issues)
	}
	dir := t.TempDir()
	if err := pkg.Write(dir); err != nil {
		t.Fatal(err)
	}
	n, err := pt.LoadDir(dir)
	if err != nil {
		t.Fatalf("intake/pt отклонил пакет ASA: %v", err)
	}
	if len(n.Rules) != pkg.Report.Counts.Rules {
		t.Fatalf("правил: загрузчик %d, отчёт %d", len(n.Rules), pkg.Report.Counts.Rules)
	}
	if pkg.Report.Counts.NetworkGroups != 1 {
		t.Fatalf("ожидалась одна группа, получено %d", pkg.Report.Counts.NetworkGroups)
	}
}

func TestFortiGateRoundTripLoadsViaIntake(t *testing.T) {
	m, err := ParseFortiGate(GenFortiGateConfig(TextGenOptions{RuleCount: 6, WithAny: true}))
	if err != nil {
		t.Fatalf("ParseFortiGate: %v", err)
	}
	pkg := buildText(t, m, DefaultRefZones())
	if pkg.Report.Status != StatusReady {
		t.Fatalf("ожидался READY, получено %s; issues=%+v", pkg.Report.Status, pkg.Report.Issues)
	}
	dir := t.TempDir()
	if err := pkg.Write(dir); err != nil {
		t.Fatal(err)
	}
	n, err := pt.LoadDir(dir)
	if err != nil {
		t.Fatalf("intake/pt отклонил пакет FortiGate: %v", err)
	}
	if len(n.Rules) != pkg.Report.Counts.Rules {
		t.Fatalf("правил: загрузчик %d, отчёт %d", len(n.Rules), pkg.Report.Counts.Rules)
	}
	if len(n.Services) != pkg.Report.Counts.Services {
		t.Fatalf("сервисов: загрузчик %d, отчёт %d", len(n.Services), pkg.Report.Counts.Services)
	}
}

func TestTextDeterministic(t *testing.T) {
	asa := GenASAConfig(TextGenOptions{RuleCount: 8})
	fg := GenFortiGateConfig(TextGenOptions{RuleCount: 8})
	for _, c := range []struct {
		name  string
		parse func([]byte) (RefModel, error)
		data  []byte
	}{
		{"asa", ParseASA, asa},
		{"fortigate", ParseFortiGate, fg},
	} {
		t.Run(c.name, func(t *testing.T) {
			d1, d2 := t.TempDir(), t.TempDir()
			m1, err := c.parse(c.data)
			if err != nil {
				t.Fatal(err)
			}
			m2, err := c.parse(c.data)
			if err != nil {
				t.Fatal(err)
			}
			if err := buildText(t, m1, DefaultRefZones()).Write(d1); err != nil {
				t.Fatal(err)
			}
			if err := buildText(t, m2, DefaultRefZones()).Write(d2); err != nil {
				t.Fatal(err)
			}
			a, b := textReadAll(t, d1), textReadAll(t, d2)
			for name := range a {
				if !bytes.Equal(a[name], b[name]) {
					t.Fatalf("%s различается между прогонами", name)
				}
			}
		})
	}
}

func TestTextMissingZonesBlocks(t *testing.T) {
	m, err := ParseFortiGate(GenFortiGateConfig(TextGenOptions{RuleCount: 3}))
	if err != nil {
		t.Fatal(err)
	}
	pkg := buildText(t, m, RefZones{Interfaces: map[string]string{}})
	if pkg.Report.Status != StatusBlocked {
		t.Fatal("без сопоставления зон пакет должен блокироваться")
	}
	found := false
	for _, is := range pkg.Report.Issues {
		if is.Kind == "unmapped_zone" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ожидался issue unmapped_zone: %+v", pkg.Report.Issues)
	}
}

func TestASAUnsupportedProtocolBlocks(t *testing.T) {
	m, err := ParseASA(GenASAConfig(TextGenOptions{RuleCount: 2, WithBadProto: true}))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, is := range m.Issues {
		if is.Kind == "unsupported_protocol" {
			found = true
		}
	}
	if !found {
		t.Fatalf("протокол ip должен давать issue: %+v", m.Issues)
	}
	pkg := buildText(t, m, DefaultRefZones())
	if pkg.Report.Status != StatusBlocked {
		t.Fatal("нераспознанный протокол должен блокировать пакет")
	}
}

func TestTextSelectionsNeverEmptyNonAny(t *testing.T) {
	for _, c := range []struct {
		name  string
		parse func([]byte) (RefModel, error)
		data  []byte
	}{
		{"asa", ParseASA, GenASAConfig(TextGenOptions{RuleCount: 9, WithAny: true})},
		{"fortigate", ParseFortiGate, GenFortiGateConfig(TextGenOptions{RuleCount: 9, WithAny: true})},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, err := c.parse(c.data)
			if err != nil {
				t.Fatal(err)
			}
			pkg := buildText(t, m, DefaultRefZones())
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
		})
	}
}

func TestTextSequenceContinuous(t *testing.T) {
	m, err := ParseASA(GenASAConfig(TextGenOptions{RuleCount: 7}))
	if err != nil {
		t.Fatal(err)
	}
	pkg := buildText(t, m, DefaultRefZones())
	for i, r := range pkg.Rules {
		if r.Sequence != i+1 {
			t.Fatalf("rules[%d].sequence=%d, ожидалось %d", i, r.Sequence, i+1)
		}
	}
}

func TestSplitQuoted(t *testing.T) {
	got := splitQuoted(`set member "ADDR A" "ADDR B"`)
	want := []string{"set", "member", "ADDR A", "ADDR B"}
	if len(got) != len(want) {
		t.Fatalf("получено %v, ожидалось %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("токен %d: %q, ожидалось %q", i, got[i], want[i])
		}
	}
}

func TestTextEmptyInputRejected(t *testing.T) {
	if _, err := ParseASA([]byte("   ")); err == nil {
		t.Fatal("пустая конфигурация ASA должна давать ошибку")
	}
	if _, err := ParseFortiGate([]byte("")); err == nil {
		t.Fatal("пустая конфигурация FortiGate должна давать ошибку")
	}
}