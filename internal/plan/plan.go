// internal/plan/plan.go
// Package plan — формат плана агента: инварианты плана, детерминированный
// хеш и разрешение ссылок {"$ref":"МАРКЕР"}.
// Схему тел объектов/правил проверяют конвертер и сервер; здесь проверяются
// только инварианты плана: маркеры, лимиты имён, запрет включённых правил,
// порядок объявления и типы ссылок.
package plan

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// MarkerPrefix обязателен: по нему агент ищет уже созданные объекты в comment.
const MarkerPrefix = "IDECOAUTO:"

type Object struct {
	Marker string         `json:"marker"`
	Path   string         `json:"path"`
	Body   map[string]any `json:"body"`
}

type Rule struct {
	Marker string         `json:"marker"`
	Table  string         `json:"table"`
	Body   map[string]any `json:"body"`
}

type File struct {
	Name    string   `json:"name"`
	Objects []Object `json:"objects"`
	Rules   []Rule   `json:"rules"`
}

// Kind — категория алиаса для проверки типов ссылок.
type Kind int

const (
	KindUnknown Kind = iota // категория не определена — проверка не выполняется
	KindAny                 // спец-значение any: допустимо в любом поле
	KindAddress
	KindPort
	KindTime
)

func (k Kind) String() string {
	switch k {
	case KindAny:
		return "any"
	case KindAddress:
		return "address"
	case KindPort:
		return "port"
	case KindTime:
		return "time"
	}
	return "unknown"
}

// objectKinds — разрешённые пути создания объектов и их категория.
var objectKinds = map[string]Kind{
	"/aliases/ip_addresses":     KindAddress,
	"/aliases/ip_ranges":        KindAddress,
	"/aliases/networks":         KindAddress,
	"/aliases/domains":          KindAddress,
	"/aliases/ip_address_lists": KindAddress,
	"/aliases/lists/addresses":  KindAddress,
	"/aliases/ports":            KindPort,
	"/aliases/port_ranges":      KindPort,
	"/aliases/lists/ports":      KindPort,
	"/aliases/time_ranges":      KindTime,
	"/aliases/lists/times":      KindTime,
}

// listValuesKind — какая категория допустима в values списка.
var listValuesKind = map[string]Kind{
	"/aliases/lists/addresses": KindAddress,
	"/aliases/lists/ports":     KindPort,
	"/aliases/lists/times":     KindTime,
}

// ruleFieldKinds — категории полей правила FORWARD/INPUT.
var ruleFieldKinds = map[string]Kind{
	"sources.addresses":      KindAddress,
	"destinations.addresses": KindAddress,
	"source_ports":           KindPort,
	"destination_ports":      KindPort,
	"timetable":              KindTime,
}

// ruleActions — допустимые действия.
// reject подтверждён на живом устройстве (21.18.8 FSTEK): существующие
// правила FORWARD его используют. Прежнее ограничение accept|drop было
// ошибкой чтения доков, а не свойством API.
var ruleActions = map[string]bool{
	"accept": true,
	"drop":   true,
	"reject": true,
}

// KindOfID определяет категорию по префиксу идентификатора.
// Формат суффикса на реальном API различается по типам: у интерфейсов и зон
// ULID, у ip_address_list — последовательное число. Префикс общий.
func KindOfID(id string) Kind {
	if id == "any" {
		return KindAny
	}
	for _, p := range []string{"ip.id.", "ip_range.id.", "subnet.id.", "domain.id.",
		"address_list.id.", "ip_address_list.id.", "list_of_iplists.id.", "iplist."} {
		if strings.HasPrefix(id, p) {
			return KindAddress
		}
	}
	for _, p := range []string{"port.id.", "port_range.id.", "port_list.id."} {
		if strings.HasPrefix(id, p) {
			return KindPort
		}
	}
	for _, p := range []string{"time_range.id.", "time_list.id."} {
		if strings.HasPrefix(id, p) {
			return KindTime
		}
	}
	return KindUnknown
}

func compatible(want, got Kind) bool {
	return want == KindUnknown || got == KindUnknown || got == KindAny || want == got
}

// Load читает план, проверяет инварианты и возвращает детерминированный хеш.
// Хеш считается по НЕразрешённым телам: он не зависит от выданных сервером ID,
// поэтому бэкап-гейт переиспользует снимок между прогонами.
func Load(path string) (File, string, error) {
	var f File
	b, err := os.ReadFile(path)
	if err != nil {
		return f, "", err
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return f, "", fmt.Errorf("план не разобран: %w", err)
	}
	if err := Validate(f); err != nil {
		return f, "", err
	}
	return f, Hash(f), nil
}

// Canonical — стабильное представление для хеша: только objects и rules,
// ключи map сортируются encoding/json.
func Canonical(f File) []byte {
	b, _ := json.Marshal(struct {
		Objects []Object `json:"objects"`
		Rules   []Rule   `json:"rules"`
	}{f.Objects, f.Rules})
	return b
}

func Hash(f File) string {
	sum := sha256.Sum256(Canonical(f))
	return fmt.Sprintf("%x", sum)
}

func Validate(f File) error {
	if len(f.Objects) == 0 && len(f.Rules) == 0 {
		return fmt.Errorf("план пуст")
	}
	seen := map[string]bool{}
	for _, o := range f.Objects {
		if err := checkMarker(o.Marker, o.Body, seen); err != nil {
			return fmt.Errorf("объект %s: %w", o.Path, err)
		}
		if _, ok := objectKinds[o.Path]; !ok {
			return fmt.Errorf("объект %s: путь %q вне списка разрешённых", o.Marker, o.Path)
		}
		t, _ := o.Body["title"].(string)
		if n := len([]rune(t)); n < 1 || n > 42 {
			return fmt.Errorf("объект %s: title должен быть 1..42 символа, получено %d", o.Marker, n)
		}
	}
	for _, r := range f.Rules {
		if err := checkMarker(r.Marker, r.Body, seen); err != nil {
			return fmt.Errorf("правило %s: %w", r.Table, err)
		}
		if r.Table != "forward" && r.Table != "input" {
			return fmt.Errorf("правило %s: таблица %q вне разрешения агента", r.Marker, r.Table)
		}
		if v, ok := r.Body["enabled"].(bool); !ok || v {
			return fmt.Errorf("правило %s: агент создаёт только enabled=false", r.Marker)
		}
		if _, has := r.Body["id"]; has {
			return fmt.Errorf("правило %s: поле id не передаётся при создании", r.Marker)
		}
		a, _ := r.Body["action"].(string)
		if !ruleActions[a] {
			return fmt.Errorf("правило %s: action=%q не входит в accept|drop|reject", r.Marker, a)
		}
	}
	return nil
}

func checkMarker(marker string, body map[string]any, seen map[string]bool) error {
	if marker == "" {
		return fmt.Errorf("маркер пуст")
	}
	if !strings.HasPrefix(marker, MarkerPrefix) {
		return fmt.Errorf("маркер %q должен начинаться с %q", marker, MarkerPrefix)
	}
	if strings.ContainsAny(marker, " \t\r\n,;") {
		return fmt.Errorf("маркер %q не должен содержать пробелов и , ;", marker)
	}
	if seen[marker] {
		return fmt.Errorf("маркер повторяется: %q", marker)
	}
	seen[marker] = true
	c, _ := body["comment"].(string)
	if !strings.Contains(c, marker) {
		return fmt.Errorf("comment обязан содержать маркер %q", marker)
	}
	if len([]rune(c)) > 256 {
		return fmt.Errorf("comment длиннее 256 символов")
	}
	return nil
}

func ObjectPaths(f File) []string {
	set := map[string]bool{}
	for _, o := range f.Objects {
		set[o.Path] = true
	}
	return sortedSet(set)
}

func RuleTables(f File) []string {
	set := map[string]bool{}
	for _, r := range f.Rules {
		set[r.Table] = true
	}
	return sortedSet(set)
}

func sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Site — место ссылки: путь поля внутри тела и имя маркера.
type Site struct {
	Field  string
	Marker string
}

// Sites обходит тело и возвращает все ссылки с путями полей.
// Массивы не добавляют сегмент к пути: sources[].addresses → "sources.addresses".
func Sites(v any) []Site {
	var out []Site
	var walk func(any, string)
	walk = func(x any, field string) {
		switch t := x.(type) {
		case map[string]any:
			if len(t) == 1 {
				if s, ok := t["$ref"].(string); ok {
					out = append(out, Site{Field: field, Marker: s})
					return
				}
			}
			for _, k := range sortedKeys(t) {
				nested := k
				if field != "" {
					nested = field + "." + k
				}
				walk(t[k], nested)
			}
		case []any:
			for _, it := range t {
				walk(it, field)
			}
		}
	}
	walk(v, "")
	return out
}

func RefCount(f File) int {
	n := 0
	for _, o := range f.Objects {
		n += len(Sites(o.Body))
	}
	for _, r := range f.Rules {
		n += len(Sites(r.Body))
	}
	return n
}

// ValidateRefs проверяет порядок и типы ссылок до первой записи.
// Ссылка допустима, если маркер объявлен РАНЬШЕ в плане или уже есть на стенде.
// Ссылка вперёд и самоссылка — ошибка, а не автоматическая перестановка:
// порядок применения правил должен быть предсказуем.
func ValidateRefs(f File, existing map[string]string) error {
	known := map[string]bool{}
	kinds := map[string]Kind{}
	for m, id := range existing {
		known[m] = true
		kinds[m] = KindOfID(id)
	}
	for _, o := range f.Objects {
		want := listValuesKind[o.Path]
		for _, s := range Sites(o.Body) {
			if !known[s.Marker] {
				return fmt.Errorf("объект %s ссылается на %q: не объявлен раньше и не найден на стенде",
					o.Marker, s.Marker)
			}
			if !compatible(want, kinds[s.Marker]) {
				return fmt.Errorf("объект %s: values требует %s, а %q имеет тип %s",
					o.Marker, want, s.Marker, kinds[s.Marker])
			}
		}
		known[o.Marker] = true
		kinds[o.Marker] = objectKinds[o.Path]
	}
	for _, r := range f.Rules {
		for _, s := range Sites(r.Body) {
			if !known[s.Marker] {
				return fmt.Errorf("правило %s ссылается на неизвестный маркер %q", r.Marker, s.Marker)
			}
			want := ruleFieldKinds[s.Field]
			if !compatible(want, kinds[s.Marker]) {
				return fmt.Errorf("правило %s: поле %s требует %s, а %q имеет тип %s",
					r.Marker, s.Field, want, s.Marker, kinds[s.Marker])
			}
		}
	}
	return nil
}

func resolveValue(v any, resolved map[string]string) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 1 {
			if ref, ok := t["$ref"].(string); ok {
				id := resolved[ref]
				if id == "" {
					return nil, fmt.Errorf("ссылка %q не разрешена: объект не создан", ref)
				}
				return id, nil
			}
		}
		out := make(map[string]any, len(t))
		for _, k := range sortedKeys(t) {
			rv, err := resolveValue(t[k], resolved)
			if err != nil {
				return nil, err
			}
			out[k] = rv
		}
		return out, nil
	case []any:
		out := make([]any, 0, len(t))
		for _, it := range t {
			rv, err := resolveValue(it, resolved)
			if err != nil {
				return nil, err
			}
			out = append(out, rv)
		}
		return out, nil
	default:
		return v, nil
	}
}

// Resolve возвращает копию тела с подставленными ID. Исходный план не мутирует,
// поэтому хеш остаётся стабильным до и после разрешения ссылок.
func Resolve(body map[string]any, resolved map[string]string) (map[string]any, error) {
	v, err := resolveValue(body, resolved)
	if err != nil {
		return nil, err
	}
	out, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("тело перестало быть объектом после разрешения ссылок")
	}
	return out, nil
}