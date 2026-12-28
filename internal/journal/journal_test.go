// Тесты идемпотентности. После каждого перехода состояние проверяется явно,
// чтобы утверждения не расходились с фактической машиной состояний.
//
// Путь: internal/journal/journal_test.go
package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newJournal(t *testing.T) *Journal {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state", "lab", "journal.json")
	j, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return j
}

func mustState(t *testing.T, j *Journal, key string, want State) {
	t.Helper()
	e, ok := j.Get(key)
	if !ok {
		t.Fatalf("запись %s отсутствует", key)
	}
	if e.State != want {
		t.Fatalf("состояние %s: ожидалось %s, получено %s", key, want, e.State)
	}
}

func TestKeyIsIdentityNotContent(t *testing.T) {
	a := Key("firewall_rule", "dg1", "r1")
	b := Key("firewall_rule", "dg1", "r1")
	c := Key("firewall_rule", "dg2", "r1")
	d := Key("firewall_rule", "dg1", "r2")
	if a != b {
		t.Fatal("одинаковая идентичность должна давать одинаковый ключ")
	}
	if a == c {
		t.Fatal("разные области видимости должны давать разные ключи")
	}
	if a == d {
		t.Fatal("разные имена должны давать разные ключи")
	}
}

func TestHashPayloadSortsMapKeys(t *testing.T) {
	h1, _, err := HashPayload(map[string]int{"b": 2, "a": 1})
	if err != nil {
		t.Fatal(err)
	}
	h2, _, err := HashPayload(map[string]int{"a": 1, "b": 2})
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatal("порядок ключей map не должен влиять на хэш")
	}
}

func TestBeginThenCreatedThenSkip(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"name":"r1"}`)
	key, dec, err := j.Begin("firewall_rule", "", "r1", payload)
	if err != nil || dec != Proceed {
		t.Fatalf("первый вызов должен разрешать выполнение: dec=%v err=%v", dec, err)
	}
	mustState(t, j, key, StateStarted)
	if err := j.Complete(key, "remote-1"); err != nil {
		t.Fatal(err)
	}
	mustState(t, j, key, StateCreated)
	_, dec, err = j.Begin("firewall_rule", "", "r1", payload)
	if err != nil || dec != AlreadyCreated {
		t.Fatalf("повтор должен пропускаться: dec=%v err=%v", dec, err)
	}
	e, _ := j.Get(key)
	if e.RemoteID != "remote-1" {
		t.Fatalf("remote_id потерялся: %+v", e)
	}
}

func TestBeginConflictOnChangedContent(t *testing.T) {
	j := newJournal(t)
	key, _, _ := j.Begin("service", "", "s1", []byte(`{"port":80}`))
	if err := j.Complete(key, "id-1"); err != nil {
		t.Fatal(err)
	}
	mustState(t, j, key, StateCreated)
	got, _, err := j.Begin("service", "", "s1", []byte(`{"port":443}`))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("ожидался ErrConflict, получено %v", err)
	}
	if got != key {
		t.Fatal("конфликт должен указывать на тот же объект, а не создавать новый ключ")
	}
	if len(j.Entries()) != 1 {
		t.Fatalf("не должно появиться второй записи, получено %d", len(j.Entries()))
	}
	mustState(t, j, key, StateCreated)
}

func TestScopeSeparatesObjects(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"port":80}`)

	k1, dec, err := j.Begin("service", "dg1", "s1", payload)
	if err != nil || dec != Proceed {
		t.Fatalf("dg1 должен выполняться: dec=%v err=%v", dec, err)
	}
	if k1 == Key("service", "dg2", "s1") {
		t.Fatal("одноимённые объекты в разных областях не должны сливаться")
	}
	if err := j.Complete(k1, "a"); err != nil {
		t.Fatal(err)
	}
	mustState(t, j, k1, StateCreated)

	k2, dec, err := j.Begin("service", "dg2", "s1", payload)
	if err != nil || dec != Proceed {
		t.Fatalf("dg2 должен выполняться независимо: dec=%v err=%v", dec, err)
	}
	mustState(t, j, k2, StateStarted)
	if _, dec, err := j.Begin("service", "dg1", "s1", payload); err != nil || dec != AlreadyCreated {
		t.Fatalf("dg1 должен пропускаться: dec=%v err=%v", dec, err)
	}
	if len(j.Entries()) != 2 {
		t.Fatalf("ожидались две записи, получено %d", len(j.Entries()))
	}
}

func TestInFlightInOneScopeDoesNotBlockAnother(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"port":80}`)
	if _, _, err := j.Begin("service", "dg1", "s1", payload); err != nil {
		t.Fatal(err)
	}
	if _, dec, err := j.Begin("service", "dg2", "s1", payload); err != nil || dec != Proceed {
		t.Fatalf("зависшая операция в dg1 не должна блокировать dg2: dec=%v err=%v", dec, err)
	}
	if got := j.InFlight(); len(got) != 2 {
		t.Fatalf("ожидались две зависшие операции, получено %d", len(got))
	}
}

func TestInFlightBlocksRetry(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"n":1}`)
	key, _, _ := j.Begin("network_list", "", "n1", payload)
	mustState(t, j, key, StateStarted)
	if got := j.InFlight(); len(got) != 1 || got[0] != key {
		t.Fatalf("ожидалась одна зависшая операция, получено %v", got)
	}
	_, _, err := j.Begin("network_list", "", "n1", payload)
	if !errors.Is(err, ErrInFlight) {
		t.Fatalf("ожидался ErrInFlight, получено %v", err)
	}
	mustState(t, j, key, StateStarted)
}

func TestResolveFoundMarksCreated(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"n":1}`)
	key, _, _ := j.Begin("network_list", "", "n1", payload)
	mustState(t, j, key, StateStarted)

	if err := j.Resolve(key, true, "found-7"); err != nil {
		t.Fatal(err)
	}
	mustState(t, j, key, StateCreated)

	if _, dec, err := j.Begin("network_list", "", "n1", payload); err != nil || dec != AlreadyCreated {
		t.Fatalf("после сверки 'найден' повтор должен пропускаться: dec=%v err=%v", dec, err)
	}
	// Повторная сверка запрещена: состояние уже не STARTED.
	if err := j.Resolve(key, true, "again"); err == nil {
		t.Fatal("сверка должна быть запрещена в состоянии CREATED")
	}
}

func TestResolveNotFoundAllowsRetry(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"n":1}`)
	key, _, _ := j.Begin("network_list", "", "n2", payload)
	mustState(t, j, key, StateStarted)

	if err := j.Resolve(key, false, ""); err != nil {
		t.Fatal(err)
	}
	mustState(t, j, key, StateFailed)

	// В состоянии FAILED сверка запрещена.
	if err := j.Resolve(key, true, "late"); err == nil {
		t.Fatal("сверка должна быть запрещена в состоянии FAILED")
	}

	_, dec, err := j.Begin("network_list", "", "n2", payload)
	if err != nil || dec != Proceed {
		t.Fatalf("после сверки 'не найден' повтор должен разрешаться: dec=%v err=%v", dec, err)
	}
	mustState(t, j, key, StateStarted)
	e, _ := j.Get(key)
	if e.Attempts != 2 {
		t.Fatalf("счётчик попыток должен расти, получено %d", e.Attempts)
	}

	// Теперь состояние снова STARTED, и сверка допустима.
	if err := j.Resolve(key, true, "late"); err != nil {
		t.Fatalf("сверка в STARTED должна быть разрешена: %v", err)
	}
	mustState(t, j, key, StateCreated)
}

func TestResolveRejectsNonStarted(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"x":1}`)

	skipKey := j.Skip("service", "", "s-skip", "не поддерживается", payload)
	mustState(t, j, skipKey, StateSkipped)
	if err := j.Resolve(skipKey, true, "id"); err == nil {
		t.Fatal("сверка должна быть запрещена в состоянии SKIPPED")
	}

	failKey, _, _ := j.Begin("service", "", "s-fail", payload)
	if err := j.Fail(failKey, "reset"); err != nil {
		t.Fatal(err)
	}
	mustState(t, j, failKey, StateFailed)
	if err := j.Resolve(failKey, false, ""); err == nil {
		t.Fatal("сверка должна быть запрещена в состоянии FAILED")
	}

	if err := j.Resolve("no-such-key", true, "id"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("ожидался ErrUnknownKey, получено %v", err)
	}
}

func TestFailThenRetryAcceptsFixedContent(t *testing.T) {
	j := newJournal(t)
	key, _, _ := j.Begin("service", "", "s2", []byte(`{"p":1}`))
	if err := j.Fail(key, "connection reset"); err != nil {
		t.Fatal(err)
	}
	mustState(t, j, key, StateFailed)
	_, dec, err := j.Begin("service", "", "s2", []byte(`{"p":2}`))
	if err != nil || dec != Proceed {
		t.Fatalf("после FAILED повтор с исправленным содержимым разрешён: dec=%v err=%v", dec, err)
	}
	mustState(t, j, key, StateStarted)
	e, _ := j.Get(key)
	if e.Hash != hashOf([]byte(`{"p":2}`)) {
		t.Fatal("хэш должен обновиться на исправленное содержимое")
	}
}

func TestSkipIsTerminalForSameContent(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"ipv6":true}`)
	key := j.Skip("network_list", "", "v6net", "IPv6 не поддерживается агентом", payload)
	mustState(t, j, key, StateSkipped)
	if _, dec, err := j.Begin("network_list", "", "v6net", payload); err != nil || dec != AlreadyCreated {
		t.Fatalf("SKIPPED должен пропускаться: dec=%v err=%v", dec, err)
	}
	if _, dec, err := j.Begin("network_list", "", "v6net", []byte(`{"ipv4":true}`)); err != nil || dec != Proceed {
		t.Fatalf("изменённое содержимое должно переоцениваться: dec=%v err=%v", dec, err)
	}
	mustState(t, j, key, StateStarted)
}

func TestSaveLoadPreservesFields(t *testing.T) {
	j := newJournal(t)
	payload := []byte(`{"a":1}`)
	key, _, _ := j.Begin("firewall_rule", "dg1", "r9", payload)
	if err := j.Complete(key, "id-9"); err != nil {
		t.Fatal(err)
	}
	skipKey := j.Skip("service", "", "s9", "нет поддержки", []byte(`{"b":2}`))
	if err := j.Save(); err != nil {
		t.Fatal(err)
	}
	loaded, err := Open(j.path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries()) != 2 {
		t.Fatalf("ожидались 2 записи, получено %d", len(loaded.Entries()))
	}
	e, ok := loaded.Get(key)
	if !ok {
		t.Fatal("запись правила потеряна при перечитывании")
	}
	if e.Kind != "firewall_rule" || e.Scope != "dg1" || e.Name != "r9" {
		t.Fatalf("идентичность искажена: %+v", e)
	}
	if e.State != StateCreated || e.RemoteID != "id-9" || e.Hash != hashOf(payload) {
		t.Fatalf("состояние искажено: %+v", e)
	}
	s, ok := loaded.Get(skipKey)
	if !ok || s.State != StateSkipped || s.Reason != "нет поддержки" {
		t.Fatalf("запись пропуска искажена: %+v", s)
	}
}

func TestSaveIsDeterministic(t *testing.T) {
	build := func(dir string) []byte {
		path := filepath.Join(dir, "journal.json")
		j, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		key, _, _ := j.Begin("firewall_rule", "dg1", "r9", []byte(`{"a":1}`))
		if err := j.Complete(key, "id-9"); err != nil {
			t.Fatal(err)
		}
		j.Skip("service", "", "s9", "нет поддержки", []byte(`{"b":2}`))
		if err := j.Save(); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if !bytes.Equal(build(t.TempDir()), build(t.TempDir())) {
		t.Fatal("одинаковая последовательность операций должна давать идентичный файл")
	}
}

func TestOpenRejectsUnknownSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.json")
	if err := os.WriteFile(path, []byte(`{"schema":"ideco-journal-v1","entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("старая схема должна отвергаться явно, а не читаться молча")
	}
}

func TestSanitizeHidesEnvSecrets(t *testing.T) {
	t.Setenv("TEST_DEVICE_PASSWORD", "super-secret-value")
	j := newJournal(t)
	key, _, _ := j.Begin("service", "", "s3", []byte(`{}`))
	if err := j.Fail(key, "auth failed with super-secret-value"); err != nil {
		t.Fatal(err)
	}
	e, _ := j.Get(key)
	if strings.Contains(e.Reason, "super-secret-value") {
		t.Fatalf("секрет утёк в журнал: %q", e.Reason)
	}
	if !strings.Contains(e.Reason, "REDACTED") {
		t.Fatalf("ожидался плейсхолдер, получено %q", e.Reason)
	}
}

func TestTargetPathValidation(t *testing.T) {
	if _, err := TargetPath("state", "../escape"); err == nil {
		t.Fatal("имя с .. должно отклоняться")
	}
	if _, err := TargetPath("state", "a/b"); err == nil {
		t.Fatal("имя со слэшем должно отклоняться")
	}
	p, err := TargetPath("state", "lab-01")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.ToSlash(p) != "state/lab-01/journal.json" {
		t.Fatalf("неожиданный путь: %s", p)
	}
}