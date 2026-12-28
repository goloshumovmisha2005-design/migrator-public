// Тесты загрузки утверждённых портов из services.json нейтрального пакета.
// Путь: internal/evtstream/approved_test.go
package evtstream

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadApprovedPortSpecs(t *testing.T) {
	dir := t.TempDir()
	services := `[
  {"key": "svc-https", "name": "https", "protocol": "tcp", "source_ports": [], "destination_ports": ["443"]},
  {"key": "svc-http",  "name": "http",  "protocol": "tcp", "source_ports": [], "destination_ports": ["80"]},
  {"key": "svc-dns",   "name": "dns",   "protocol": "udp", "source_ports": [], "destination_ports": ["53"]},
  {"key": "svc-ospf",  "name": "ospf-routing", "protocol": "ospf", "source_ports": [], "destination_ports": []},
  {"key": "svc-app",   "name": "app-range", "protocol": "tcp", "source_ports": [], "destination_ports": ["8000-8100"]}
]`
	path := filepath.Join(dir, "services.json")
	if err := os.WriteFile(path, []byte(services), 0o644); err != nil {
		t.Fatal(err)
	}
	specs, err := LoadApprovedPortSpecs(path)
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{"443", "80", "53", "8000-8100"}
	if len(specs) != len(expected) {
		t.Fatalf("ожидалось %d спецификаций, получено %d: %v", len(expected), len(specs), specs)
	}
	for i, e := range expected {
		if specs[i] != e {
			t.Fatalf("позиция %d: ожидалось %q, получено %q", i, e, specs[i])
		}
	}
}

func TestLoadApprovedPortSpecsMissingFile(t *testing.T) {
	if _, err := LoadApprovedPortSpecs(filepath.Join(t.TempDir(), "нет-такого-файла.json")); err == nil {
		t.Fatal("отсутствующий файл должен давать ошибку")
	}
}

func TestLoadApprovedPortSpecsInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "services.json")
	if err := os.WriteFile(path, []byte("{некорректный"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadApprovedPortSpecs(path); err == nil {
		t.Fatal("некорректный JSON должен давать ошибку")
	}
}