// Тесты разбора спецификаций портов нейтрального пакета.
// Путь: internal/evtstream/ports_test.go
package evtstream

import "testing"

func TestParsePortSpecSingle(t *testing.T) {
	iv, err := ParsePortSpec("443")
	if err != nil {
		t.Fatal(err)
	}
	if iv.Low != 443 || iv.High != 443 {
		t.Fatalf("ожидался интервал 443-443, получено %d-%d", iv.Low, iv.High)
	}
}

func TestParsePortSpecRange(t *testing.T) {
	iv, err := ParsePortSpec("8000-8100")
	if err != nil {
		t.Fatal(err)
	}
	if iv.Low != 8000 || iv.High != 8100 {
		t.Fatalf("ожидался интервал 8000-8100, получено %d-%d", iv.Low, iv.High)
	}
}

func TestParsePortSpecWhitespace(t *testing.T) {
	iv, err := ParsePortSpec(" 53 ")
	if err != nil {
		t.Fatal(err)
	}
	if iv.Low != 53 || iv.High != 53 {
		t.Fatal("пробелы по краям должны игнорироваться")
	}
}

func TestParsePortSpecInvalid(t *testing.T) {
	cases := []string{"", "abc", "100-50", "70000", "-1", "1-99999", "80-", "-80", "4-4-4"}
	for _, c := range cases {
		if _, err := ParsePortSpec(c); err == nil {
			t.Fatalf("спецификация %q должна давать ошибку", c)
		}
	}
}

func TestPortIntervalContains(t *testing.T) {
	iv := PortInterval{Low: 8000, High: 8100}
	if !iv.Contains(8000) {
		t.Fatal("нижняя граница включительно")
	}
	if !iv.Contains(8050) {
		t.Fatal("середина интервала")
	}
	if !iv.Contains(8100) {
		t.Fatal("верхняя граница включительно")
	}
	if iv.Contains(7999) {
		t.Fatal("ниже интервала")
	}
	if iv.Contains(8101) {
		t.Fatal("выше интервала")
	}
}

func TestParsePortSpecsMixed(t *testing.T) {
	ivs, err := ParsePortSpecs([]string{"443", "8000-8100", "53"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ivs) != 3 {
		t.Fatalf("ожидалось 3 интервала, получено %d", len(ivs))
	}
	if ivs[0].Low != 443 || ivs[1].High != 8100 || ivs[2].Low != 53 {
		t.Fatalf("интервалы разобраны неверно: %+v", ivs)
	}
}