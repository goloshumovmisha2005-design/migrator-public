// Профиль источника: какие пути читаются и как трактуется действие.
//
// Профиль задаётся JSON, а не YAML: в стандартной библиотеке нет YAML, а
// внешние зависимости запрещены дисциплиной. Это отклонение от диздока
// зафиксировано явно, а не замаскировано.
//
// Механизм путей ровно тот, что описан в диздоке: простой путь через слэш,
// выбор первого найденного из альтернатив, признак наличия тега.
//
// Определение формата выгрузки вынесено в dispatch.go: там оно умеет
// различать текстовые форматы (ASA, FortiGate), чего эта версия не делала.
//
// Путь: internal/legacy/profile.go
package legacy

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Field — как читать одно поле правила.
// Paths — альтернативы, берётся первая непустая.
// Present — если задано, поле равно "1" при наличии узла и "0" иначе.
// Default — значение, когда ничего не найдено.
type Field struct {
	Paths   []string `json:"paths,omitempty"`
	Present string   `json:"present,omitempty"`
	Default string   `json:"default,omitempty"`
}

// Profile — описание источника.
type Profile struct {
	Name      string            `json:"name"`
	Format    string            `json:"format"` // xml | json
	RulesPath string            `json:"rules_path"`
	Fields    map[string]Field  `json:"fields"`
	ActionMap map[string]string `json:"action_map"`
}

// RawRule — извлечённое правило до нормализации.
// Index — порядковый номер в источнике, он задаёт sequence.
// Origin — путь правила, для трассировки в отчёте.
type RawRule struct {
	Index  int
	Origin string
	Fields map[string]string
}

// LoadProfile читает профиль с диска.
func LoadProfile(path string) (Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Profile{}, fmt.Errorf("legacy: профиль: %w", err)
	}
	var p Profile
	if err := json.Unmarshal(b, &p); err != nil {
		return Profile{}, fmt.Errorf("legacy: профиль %s не разобран: %w", path, err)
	}
	if err := p.validate(); err != nil {
		return Profile{}, err
	}
	return p, nil
}

func (p Profile) validate() error {
	if p.Format != "xml" && p.Format != "json" {
		return fmt.Errorf("legacy: профиль %q: format должен быть xml или json", p.Name)
	}
	if strings.TrimSpace(p.RulesPath) == "" {
		return fmt.Errorf("legacy: профиль %q: пустой rules_path", p.Name)
	}
	if len(p.ActionMap) == 0 {
		return fmt.Errorf("legacy: профиль %q: пустой action_map", p.Name)
	}
	return nil
}

// Parse разбирает источник согласно формату профиля.
func (p Profile) Parse(data []byte) (*Node, error) {
	switch p.Format {
	case "xml":
		return ParseXML(data)
	case "json":
		return ParseJSON(data)
	default:
		return nil, fmt.Errorf("legacy: неизвестный формат %q", p.Format)
	}
}

// Extract извлекает правила. Нераспознанное действие не угадывается:
// правило получает пустое action, и нормализатор запишет это в issues.
func (p Profile) Extract(root *Node) ([]RawRule, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	nodes := root.Select(p.RulesPath)
	out := make([]RawRule, 0, len(nodes))
	for i, rn := range nodes {
		fields := make(map[string]string, len(p.Fields))
		for name, f := range p.Fields {
			fields[name] = readField(rn, f)
		}
		if raw, ok := fields["action"]; ok {
			fields["action"] = p.ActionMap[strings.ToLower(strings.TrimSpace(raw))]
		}
		out = append(out, RawRule{
			Index:  i + 1,
			Origin: fmt.Sprintf("%s[%d]", p.RulesPath, i+1),
			Fields: fields,
		})
	}
	return out, nil
}

func readField(n *Node, f Field) string {
	if f.Present != "" {
		if n.Has(f.Present) {
			return "1"
		}
		return "0"
	}
	for _, path := range f.Paths {
		if text, ok := n.FirstText(path); ok {
			if t := strings.TrimSpace(text); t != "" {
				return t
			}
		}
	}
	return f.Default
}

// PfSenseProfile — встроенный профиль pfSense config.xml.
//
// Структура взята из публично документированного формата pfSense.
// Совпадение с конкретной реальной выгрузкой не проверено: [УТОЧНИТЬ]
// при появлении санитайзненного образца. Профиль можно переопределить
// файлом, не меняя код.
func PfSenseProfile() Profile {
	return Profile{
		Name:      "pfsense-config-xml",
		Format:    "xml",
		RulesPath: "pfsense/filter/rule",
		ActionMap: map[string]string{
			"pass":   "accept",
			"block":  "drop",
			"reject": "drop",
		},
		Fields: map[string]Field{
			"descr":      {Paths: []string{"descr"}, Default: ""},
			"action":     {Paths: []string{"type"}},
			"protocol":   {Paths: []string{"protocol"}, Default: "tcp"},
			"ipprotocol": {Paths: []string{"ipprotocol"}, Default: "inet"},
			"interface":  {Paths: []string{"interface"}},
			"src_any":    {Present: "source/any"},
			"dst_any":    {Present: "destination/any"},
			"src_addr":   {Paths: []string{"source/address", "source/network"}},
			"dst_addr":   {Paths: []string{"destination/address", "destination/network"}},
			"src_port":   {Paths: []string{"source/port"}},
			"dst_port":   {Paths: []string{"destination/port"}},
			"log":        {Present: "log"},
			"disabled":   {Present: "disabled"},
		},
	}
}