// Package journal — журнал идемпотентности применения плана.
// Ключ записи = идентичность объекта (kind + scope + name), НЕ содержимое.
// Хэш содержимого хранится отдельно: его изменение даёт ErrConflict,
// а не молчаливое создание второго объекта с тем же именем.
// Состояния: STARTED -> CREATED | FAILED | SKIPPED.
// STARTED без завершения блокирует автоматический повтор: операция могла
// пройти на устройстве, а ответ потеряться. Разрешается только сверкой.
// Журнал живёт в state/<target>/journal.json и переживает прогоны.
//
// Путь: internal/journal/journal.go
package journal

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Schema — версия формата файла журнала.
const Schema = "ideco-journal-v2"

// State — состояние операции.
type State string

const (
	StateStarted State = "STARTED"
	StateCreated State = "CREATED"
	StateFailed  State = "FAILED"
	StateSkipped State = "SKIPPED"
)

var (
	// ErrInFlight — операция начата, но не завершена; нужно решение человека.
	ErrInFlight = errors.New("journal: операция в состоянии STARTED, требуется сверка с устройством")
	// ErrConflict — объект уже создан, но содержимое изменилось.
	ErrConflict = errors.New("journal: объект уже создан с другим содержимым")
	// ErrUnknownKey — попытка завершить операцию, которой нет в журнале.
	ErrUnknownKey = errors.New("journal: неизвестный ключ операции")
)

// Decision — результат проверки перед выполнением операции.
type Decision int

const (
	Proceed Decision = iota
	AlreadyCreated
)

// Entry — одна операция плана.
type Entry struct {
	Key      string `json:"key"`
	Kind     string `json:"kind"`
	Scope    string `json:"scope,omitempty"`
	Name     string `json:"name"`
	Hash     string `json:"hash"`
	State    State  `json:"state"`
	RemoteID string `json:"remote_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Attempts int    `json:"attempts"`
}

type fileImage struct {
	Schema  string  `json:"schema"`
	Entries []Entry `json:"entries"`
}

// Journal — состояние прогона, привязанное к файлу.
type Journal struct {
	path    string
	entries map[string]Entry
	dirty   bool
	secrets []string
}

// TargetPath — путь журнала для целевого устройства.
func TargetPath(stateDir, target string) (string, error) {
	if target == "" || len(target) > 64 {
		return "", errors.New("journal: пустое или слишком длинное имя таргета")
	}
	for _, r := range target {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.'
		if !ok {
			return "", fmt.Errorf("journal: недопустимый символ в имени таргета %q", target)
		}
	}
	if target == "." || target == ".." {
		return "", errors.New("journal: недопустимое имя таргета")
	}
	return filepath.Join(stateDir, target, "journal.json"), nil
}

// Open — читает журнал или создаёт пустой. Значения секретов из окружения
// собираются один раз и вырезаются из текстов ошибок.
func Open(path string) (*Journal, error) {
	j := &Journal{
		path:    path,
		entries: map[string]Entry{},
		secrets: secretsFromEnv(),
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	var img fileImage
	if err := json.Unmarshal(data, &img); err != nil {
		return nil, fmt.Errorf("journal: повреждён %s: %w", path, err)
	}
	if img.Schema != Schema {
		return nil, fmt.Errorf("journal: неизвестная схема %q, ожидалась %s", img.Schema, Schema)
	}
	for _, e := range img.Entries {
		if e.Key == "" {
			return nil, errors.New("journal: запись без ключа")
		}
		if _, dup := j.entries[e.Key]; dup {
			return nil, fmt.Errorf("journal: дубликат ключа %s", e.Key)
		}
		j.entries[e.Key] = e
	}
	return j, nil
}

func secretsFromEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		i := strings.Index(kv, "=")
		if i <= 0 {
			continue
		}
		key, val := strings.ToUpper(kv[:i]), kv[i+1:]
		if len(val) < 6 {
			continue
		}
		for _, marker := range []string{"PASSWORD", "TOKEN", "SECRET", "KEY", "PASS"} {
			if strings.Contains(key, marker) {
				out = append(out, val)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// Key — идентичность объекта. scope задаёт область видимости (device-group,
// vsys, домен); пустой scope означает глобальный объект.
func Key(kind, scope, name string) string {
	h := sha256.New()
	h.Write([]byte(kind))
	h.Write([]byte{0})
	h.Write([]byte(scope))
	h.Write([]byte{0})
	h.Write([]byte(name))
	return hex.EncodeToString(h.Sum(nil))
}

// HashPayload — канонический хэш структуры (encoding/json сортирует ключи map).
func HashPayload(v any) (string, []byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", nil, err
	}
	data := bytes.TrimRight(buf.Bytes(), "\n")
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), data, nil
}

// Begin — проверяет, нужно ли выполнять операцию.
// AlreadyCreated означает «пропустить», ошибку — «остановиться и разобраться».
func (j *Journal) Begin(kind, scope, name string, payload []byte) (string, Decision, error) {
	key := Key(kind, scope, name)
	hash := hashOf(payload)
	e, ok := j.entries[key]
	if !ok {
		j.entries[key] = Entry{
			Key: key, Kind: kind, Scope: scope, Name: name, Hash: hash,
			State: StateStarted, Attempts: 1,
		}
		j.dirty = true
		return key, Proceed, nil
	}
	switch e.State {
	case StateCreated:
		if e.Hash != hash {
			return key, Proceed, fmt.Errorf("%w: %s/%s", ErrConflict, kind, label(scope, name))
		}
		return key, AlreadyCreated, nil
	case StateStarted:
		return key, Proceed, fmt.Errorf("%w: %s/%s", ErrInFlight, kind, label(scope, name))
	case StateSkipped:
		if e.Hash == hash {
			return key, AlreadyCreated, nil
		}
		// содержимое изменилось — переоцениваем поддержку агентом
		e.State, e.Hash, e.Reason = StateStarted, hash, ""
		e.Attempts++
		j.entries[key] = e
		j.dirty = true
		return key, Proceed, nil
	default: // FAILED — повтор разрешён, содержимое могло быть исправлено
		e.State, e.Hash, e.Reason = StateStarted, hash, ""
		e.Attempts++
		j.entries[key] = e
		j.dirty = true
		return key, Proceed, nil
	}
}

func label(scope, name string) string {
	if scope == "" {
		return name
	}
	return scope + "/" + name
}

// Resolve — снимает состояние STARTED по факту сверки с устройством.
// exists=true: объект найден, помечаем CREATED; false: не найден, FAILED (повтор возможен).
func (j *Journal) Resolve(key string, exists bool, remoteID string) error {
	e, ok := j.entries[key]
	if !ok {
		return ErrUnknownKey
	}
	if e.State != StateStarted {
		return fmt.Errorf("journal: сверка возможна только для STARTED, текущее %s", e.State)
	}
	if exists {
		e.State, e.RemoteID, e.Reason = StateCreated, remoteID, ""
	} else {
		e.State, e.Reason = StateFailed, "сверка: объект на устройстве не найден"
	}
	j.entries[key] = e
	j.dirty = true
	return nil
}

// Complete — операция подтверждена устройством.
func (j *Journal) Complete(key, remoteID string) error {
	e, ok := j.entries[key]
	if !ok {
		return ErrUnknownKey
	}
	e.State, e.RemoteID, e.Reason = StateCreated, remoteID, ""
	j.entries[key] = e
	j.dirty = true
	return nil
}

// Fail — операция не выполнена; текст ошибки очищается от секретов.
func (j *Journal) Fail(key, reason string) error {
	e, ok := j.entries[key]
	if !ok {
		return ErrUnknownKey
	}
	e.State, e.Reason = StateFailed, j.sanitize(reason)
	j.entries[key] = e
	j.dirty = true
	return nil
}

// Skip — объект сознательно не переносится (например, не поддерживается).
func (j *Journal) Skip(kind, scope, name, reason string, payload []byte) string {
	key := Key(kind, scope, name)
	j.entries[key] = Entry{
		Key: key, Kind: kind, Scope: scope, Name: name, Hash: hashOf(payload),
		State: StateSkipped, Reason: j.sanitize(reason), Attempts: 1,
	}
	j.dirty = true
	return key
}

func (j *Journal) sanitize(s string) string {
	for _, sec := range j.secrets {
		s = strings.ReplaceAll(s, sec, "REDACTED")
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

func hashOf(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Get — запись по ключу.
func (j *Journal) Get(key string) (Entry, bool) {
	e, ok := j.entries[key]
	return e, ok
}

// Entries — все записи, отсортированные по ключу.
func (j *Journal) Entries() []Entry {
	out := make([]Entry, 0, len(j.entries))
	for _, e := range j.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Key < out[k].Key })
	return out
}

// Counts — сводка по состояниям.
func (j *Journal) Counts() map[string]int {
	out := map[string]int{"total": len(j.entries)}
	for _, e := range j.entries {
		out[string(e.State)]++
	}
	return out
}

// InFlight — ключи незавершённых операций (для отчёта и блокировки прогона).
func (j *Journal) InFlight() []string {
	var out []string
	for _, e := range j.Entries() {
		if e.State == StateStarted {
			out = append(out, e.Key)
		}
	}
	return out
}

// Save — атомарная запись. Вызывать после каждой операции, а не в конце:
// иначе падение процесса оставит устройство изменённым, а журнал — пустым.
func (j *Journal) Save() error {
	if !j.dirty {
		return nil
	}
	img := fileImage{Schema: Schema, Entries: j.Entries()}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(img); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(j.path), 0o755); err != nil {
		return err
	}
	tmp := j.path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, j.path); err != nil {
		return err
	}
	j.dirty = false
	return nil
}