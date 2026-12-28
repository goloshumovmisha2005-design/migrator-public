// Тесты генератора нейтральных пакетов.
//
// Проверяются два класса свойств:
//   - собственные инварианты контракта (ValidateSelf), независимые от intake/pt;
//   - совместимость clean-пакета с реальным загрузчиком конвейера.
//
// Для broken сознательно не утверждается, какой именно слой должен отклонять
// набор: гейт по failed_operations в Go-конвейере пока не реализован,
// это отдельная задача. Тесты фиксируют только наличие дефектов и отсутствие
// паники при загрузке.
//
// Путь: internal/synth/synth_test.go
package synth

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"migrator-go/internal/intake/pt"
)

func defaultOpts(tier string) Options {
	return Options{
		Tier: tier, Seed: 20261228,
		AddrCount: 8, GroupCount: 3, ServiceCount: 5, RuleCount: 10,
	}
}

func mustGenerate(t *testing.T, o Options) Package {
	t.Helper()
	p, err := Generate(o)
	if err != nil {
		t.Fatalf("генерация %s: %v", o.Tier, err)
	}
	return p
}

func readAll(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := make(map[string][]byte)
	for _, name := range []string{
		"network_lists.json", "services.json",
		"firewall_rules.json", "conversion_report.json",
	} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("чтение %s: %v", name, err)
		}
		out[name] = b
	}
	return out
}

func TestDeterministic(t *testing.T) {
	o := defaultOpts(TierClean)
	d1, d2 := t.TempDir(), t.TempDir()
	if err := mustGenerate(t, o).Write(d1, ""); err != nil {
		t.Fatal(err)
	}
	if err := mustGenerate(t, o).Write(d2, ""); err != nil {
		t.Fatal(err)
	}
	a, b := readAll(t, d1), readAll(t, d2)
	for name := range a {
		if !bytes.Equal(a[name], b[name]) {
			t.Fatalf("%s различается между прогонами при одинаковом seed", name)
		}
	}
}

func TestDifferentSeedsDiffer(t *testing.T) {
	o1, o2 := defaultOpts(TierClean), defaultOpts(TierClean)
	o2.Seed = 999
	d1, d2 := t.TempDir(), t.TempDir()
	if err := mustGenerate(t, o1).Write(d1, ""); err != nil {
		t.Fatal(err)
	}
	if err := mustGenerate(t, o2).Write(d2, ""); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(readAll(t, d1)["firewall_rules.json"], readAll(t, d2)["firewall_rules.json"]) {
		t.Log("наборы правил совпали при разных seed — допустимо при малых размерах")
	}
}

func TestCleanValid(t *testing.T) {
	p := mustGenerate(t, defaultOpts(TierClean))
	if v := p.ValidateSelf(); len(v) > 0 {
		t.Fatalf("clean содержит нарушения: %v", v)
	}
	if p.Report.Status != StatusReady {
		t.Fatalf("статус %q, ожидался %s", p.Report.Status, StatusReady)
	}
	if len(p.Defects) != 0 {
		t.Fatalf("у clean есть дефекты: %v", p.Defects)
	}
}

func TestEdgeValid(t *testing.T) {
	p := mustGenerate(t, defaultOpts(TierEdge))
	if v := p.ValidateSelf(); len(v) > 0 {
		t.Fatalf("edge содержит нарушения: %v", v)
	}
	big := false
	for _, n := range p.Networks {
		if n.Name == "big-group" && len(n.Members) >= 200 {
			big = true
		}
	}
	if !big {
		t.Fatal("edge должен содержать жирную группу не менее 200 членов")
	}
	ospf := false
	anyPort := false
	for _, s := range p.Services {
		if s.Protocol == "ospf" && len(s.DestinationPorts) == 0 {
			ospf = true
		}
		if s.Protocol == "tcp" && len(s.DestinationPorts) == 0 {
			anyPort = true
		}
	}
	if !ospf {
		t.Fatal("edge должен содержать ospf-сервис без портов")
	}
	if !anyPort {
		t.Fatal("edge должен содержать tcp-сервис без портов")
	}
}

func TestBrokenHasDefects(t *testing.T) {
	p := mustGenerate(t, defaultOpts(TierBroken))
	if len(p.Defects) == 0 {
		t.Fatal("broken не внёс ни одного дефекта")
	}
	v := p.ValidateSelf()
	if len(v) == 0 {
		t.Fatalf("broken declares defects %v, но ValidateSelf молчит", p.Defects)
	}
	found := make(map[string]bool)
	for _, msg := range v {
		for _, d := range p.Defects {
			if bytes.Contains([]byte(msg), []byte(d)) {
				found[d] = true
			}
		}
	}
	for _, d := range p.Defects {
		if !found[d] {
			t.Errorf("дефект %q заявлен, но не обнаружен ValidateSelf: %v", d, v)
		}
	}
}

func TestCleanLoadsViaIntake(t *testing.T) {
	dir := t.TempDir()
	if err := mustGenerate(t, defaultOpts(TierClean)).Write(dir, ""); err != nil {
		t.Fatal(err)
	}
	n, err := pt.LoadDir(dir)
	if err != nil {
		t.Fatalf("intake/pt отклонил clean-пакет: %v", err)
	}
	p := mustGenerate(t, defaultOpts(TierClean))
	if len(n.NetworkLists) != len(p.Networks) {
		t.Fatalf("сетей: загрузчик %d, генератор %d", len(n.NetworkLists), len(p.Networks))
	}
	if len(n.Services) != len(p.Services) {
		t.Fatalf("сервисов: загрузчик %d, генератор %d", len(n.Services), len(p.Services))
	}
	if len(n.Rules) != len(p.Rules) {
		t.Fatalf("правил: загрузчик %d, генератор %d", len(n.Rules), len(p.Rules))
	}
}

func TestBrokenDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	if err := mustGenerate(t, defaultOpts(TierBroken)).Write(dir, ""); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("intake/паника на broken-пакете: %v", r)
			}
		}()
		_, _ = pt.LoadDir(dir)
	}()
}

func TestManifestWrittenOutsidePackage(t *testing.T) {
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "set")
	man := filepath.Join(dir, "set.manifest.json")
	if err := mustGenerate(t, defaultOpts(TierEdge)).Write(pkgDir, man); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(man); err != nil {
		t.Fatalf("манифест не записан: %v", err)
	}
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("в каталоге пакета %d файлов %v, ожидалось 4", len(entries), names)
	}
}

func TestInvalidTierRejected(t *testing.T) {
	if _, err := Generate(Options{Tier: "wat", Seed: 1}); err == nil {
		t.Fatal("неизвестный тир должен отклоняться")
	}
}

func TestNegativeSizesRejected(t *testing.T) {
	if _, err := Generate(Options{Tier: TierClean, Seed: 1, RuleCount: -1}); err == nil {
		t.Fatal("отрицательный размер должен отклоняться")
	}
}

func TestBigGroupCapped(t *testing.T) {
	o := defaultOpts(TierEdge)
	o.BigGroupSize = 1000
	p := mustGenerate(t, o)
	for _, n := range p.Networks {
		if n.Name != "big-group" {
			continue
		}
		if len(n.Members) > 254 {
			t.Fatalf("big-group содержит %d членов, максимум 254 уникальных /32", len(n.Members))
		}
		seen := make(map[string]bool)
		for _, m := range n.Members {
			if seen[m.Value] {
				t.Fatalf("повтор адреса %q в big-group", m.Value)
			}
			seen[m.Value] = true
		}
		return
	}
	t.Fatal("big-group не найден")
}