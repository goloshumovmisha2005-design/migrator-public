// Тесты разбора Check Point JSON: сквозной прогон до загрузчика конвейера,
// детерминизм и отказ на неоднозначностях.
//
// Путь: internal/legacy/checkpoint_test.go
package legacy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"migrator-go/internal/intake/pt"
)

func buildCP(t *testing.T, data []byte, zones CheckPointZones) Package {
	t.Helper()
	root, err := ParseJSON(data)
	if err != nil {
		t.Fatalf("разбор JSON: %v", err)
	}
	pkg, err := BuildCheckPoint(root, zones, "synthetic-checkpoint")
	if err != nil {
		t.Fatalf("нормализация: %v", err)
	}
	return pkg
}

func cpReadAll(t *testing.T, dir string) map[string][]byte {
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

// TestCheckPointRoundTripLoadsViaIntake — главный тест цепочки.
func TestCheckPointRoundTripLoadsViaIntake(t *testing.T) {
	data := GenCheckPointJSON(CPGenOptions{RuleCount: 6})
	pkg := buildCP(t, data, DefaultCheckPointZones())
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
	if len(n.NetworkLists) != pkg.Report.Counts.Networks+pkg.Report.Counts.NetworkGroups {
		t.Fatalf("списков: загрузчик %d, отчёт %d+%d", len(n.NetworkLists),
			pkg.Report.Counts.Networks, pkg.Report.Counts.NetworkGroups)
	}
	if pkg.Report.Counts.NetworkGroups != 1 {
		t.Fatalf("ожидалась одна группа, получено %d", pkg.Report.Counts.NetworkGroups)
	}
}

// TestCheckPointDeterministic — один вход даёт побайтово одинаковый пакет.
func TestCheckPointDeterministic(t *testing.T) {
	data := GenCheckPointJSON(CPGenOptions{RuleCount: 8})
	d1, d2 := t.TempDir(), t.TempDir()
	if err := buildCP(t, data, DefaultCheckPointZones()).Write(d1); err != nil {
		t.Fatal(err)
	}
	if err := buildCP(t, data, DefaultCheckPointZones()).Write(d2); err != nil {
		t.Fatal(err)
	}
	a, b := cpReadAll(t, d1), cpReadAll(t, d2)
	for name := range a {
		if !bytes.Equal(a[name], b[name]) {
			t.Fatalf("%s различается между прогонами", name)
		}
	}
}

// TestCheckPointMissingZonesBlocks — зоны не угадываются.
func TestCheckPointMissingZonesBlocks(t *testing.T) {
	data := GenCheckPointJSON(CPGenOptions{RuleCount: 3})
	pkg := buildCP(t, data, CheckPointZones{SourceZone: "Trusted"})
	if pkg.Report.Status != StatusBlocked {
		t.Fatal("пустая зона назначения должна блокировать пакет")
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

// TestCheckPointUnsupportedObjectBlocks — прикладной объект не теряется молча.
func TestCheckPointUnsupportedObjectBlocks(t *testing.T) {
	data := GenCheckPointJSON(CPGenOptions{RuleCount: 3, WithDomain: true})
	pkg := buildCP(t, data, DefaultCheckPointZones())
	found := false
	for _, is := range pkg.Report.Issues {
		if is.Kind == "unsupported_object_type" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ожидался issue unsupported_object_type: %+v", pkg.Report.Issues)
	}
	if pkg.Report.Status != StatusBlocked {
		t.Fatal("нераспознанный объект должен блокировать пакет")
	}
}

// TestCheckPointMultipleLayersBlocks — выбор слоя не угадывается.
func TestCheckPointMultipleLayersBlocks(t *testing.T) {
	data := GenCheckPointJSON(CPGenOptions{RuleCount: 2, WithSecondLayer: true})
	pkg := buildCP(t, data, DefaultCheckPointZones())
	found := false
	for _, is := range pkg.Report.Issues {
		if is.Kind == "multiple_layers" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ожидался issue multiple_layers: %+v", pkg.Report.Issues)
	}
}

// TestCheckPointAnyAndSelections — Any и refs не смешиваются, пустых нет.
func TestCheckPointAnyAndSelections(t *testing.T) {
	data := GenCheckPointJSON(CPGenOptions{RuleCount: 9})
	pkg := buildCP(t, data, DefaultCheckPointZones())
	sawAny := false
	for _, r := range pkg.Rules {
		if r.SourceAddresses.Any {
			sawAny = true
		}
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
	if !sawAny {
		t.Fatal("в наборе должно быть правило с Any")
	}
}

// TestCheckPointSequenceContinuous — последовательность непрерывна с единицы.
func TestCheckPointSequenceContinuous(t *testing.T) {
	data := GenCheckPointJSON(CPGenOptions{RuleCount: 7})
	pkg := buildCP(t, data, DefaultCheckPointZones())
	for i, r := range pkg.Rules {
		if r.Sequence != i+1 {
			t.Fatalf("rules[%d].sequence=%d, ожидалось %d", i, r.Sequence, i+1)
		}
	}
}

// TestMaskToPrefix — маска переводится, разрывная отклоняется.
func TestMaskToPrefix(t *testing.T) {
	cases := map[string]int{
		"255.255.255.0":   24,
		"255.255.255.255": 32,
		"255.0.0.0":       8,
		"0.0.0.0":         0,
	}
	for mask, want := range cases {
		got, ok := maskToPrefix(mask)
		if !ok || got != want {
			t.Fatalf("маска %s: получено %d/%v, ожидалось %d", mask, got, ok, want)
		}
	}
	for _, bad := range []string{"255.0.255.0", "255.255", "abc", "256.0.0.0"} {
		if _, ok := maskToPrefix(bad); ok {
			t.Fatalf("маска %s должна отклоняться", bad)
		}
	}
}

// TestCheckPointBadInputRejected — отсутствие обязательных разделов даёт ошибку.
func TestCheckPointBadInputRejected(t *testing.T) {
	for _, raw := range []string{`{}`, `{"policy-package":{}}`, `{"objects-dictionary":[]}`} {
		root, err := ParseJSON([]byte(raw))
		if err != nil {
			continue
		}
		if _, err := BuildCheckPoint(root, DefaultCheckPointZones(), "t"); err == nil {
			t.Fatalf("вход %s должен давать ошибку структуры", raw)
		}
	}
}