// internal/ideco/contract_test.go
// Контрактные тесты против фейкового сервера: реальные HTTPS-запросы по
// loopback, проверка соответствия тел спеке, запретов, журнала и бэкап-гейта.
package ideco

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"migrator-go/internal/idecomock"
)

func newPair(t *testing.T, apply bool) (*Client, *idecomock.Server, string, func()) {
	t.Helper()
	mock := idecomock.New()
	srv := httptest.NewTLSServer(mock)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := New(Config{
		BaseURL: srv.URL, Login: "tester", Password: "Str0ng!Passw0rd", // scan-ok: testovaya fikstura protiv lokalnogo httptest
		CAFile: caPath, OutDir: dir, Timeout: 10 * time.Second, Apply: apply,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, mock, dir, func() { c.Logout(); srv.Close() }
}

func readJournal(t *testing.T, dir string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "api_journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, ln := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal([]byte(ln), &ev); err != nil {
			t.Fatalf("журнал не разобран: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func TestLoginCookieLogout(t *testing.T) {
	c, mock, _, done := newPair(t, false)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatalf("login: %v", err)
	}
	var st struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.Get("/firewall/state", nil, &st); err != nil {
		t.Fatalf("state: %v", err)
	}
	recs := mock.Records()
	if recs[0].Method != "POST" || recs[0].Path != "/web/auth/login" {
		t.Fatalf("первый запрос должен быть POST /web/auth/login, получено %+v", recs[0])
	}
	if !strings.HasPrefix(recs[0].ContentType, "application/json") {
		t.Fatal("login без Content-Type: application/json")
	}
	var body map[string]any
	_ = json.Unmarshal([]byte(recs[0].Body), &body)
	if body["login"] != "tester" || body["rest_path"] != "/" {
		t.Fatalf("тело login не по спеке: %v", body)
	}
	if _, ok := body["password"]; !ok {
		t.Fatal("в теле login отсутствует password")
	}
	if !recs[1].HadCookie {
		t.Fatal("второй запрос ушёл без cookie")
	}
	c.Logout()
	if !mock.Called("DELETE", "/web/auth/login") {
		t.Fatal("logout не выполнен")
	}
}

func TestDryRunSendsNothing(t *testing.T) {
	c, mock, dir, done := newPair(t, false)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	before := mock.Count()
	err := c.Post("/aliases/ip_addresses",
		map[string]any{"title": "t", "comment": "", "value": "192.0.2.1"}, nil)
	var dr *DryRunError
	if !errors.As(err, &dr) {
		t.Fatalf("ожидался DryRunError, получено %v", err)
	}
	if mock.Count() != before {
		t.Fatal("dry-run отправил запрос на сервер")
	}
	if _, err := os.Stat(filepath.Join(dir, "api_journal.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry-run не должен создавать журнал")
	}
}

func TestForbiddenNeverReachServer(t *testing.T) {
	c, mock, _, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ method, path string }{
		{"GET", "/ipsec/devices"},
		{"GET", "/monitor_backend/snmp/settings"},
		{"GET", "/backup/settings"},
		{"GET", "/routing/ospf/auth_settings"},
		{"POST", "/routing/routes/recovery"},
		{"POST", "/sysupdate/iso-install"},
		{"DELETE", "/certs/runtime/example.com"},
		{"PATCH", "/firewall/state"},
		{"POST", "/api/unknown-endpoint"},
	}
	for _, tc := range cases {
		if err := c.Request(tc.method, tc.path, nil, nil, nil); err == nil {
			t.Fatalf("%s %s должен быть запрещён", tc.method, tc.path)
		}
		if mock.Called(tc.method, tc.path) {
			t.Fatalf("%s %s ДОШЁЛ до сервера", tc.method, tc.path)
		}
	}
}

func TestStatusHandling(t *testing.T) {
	for _, tc := range []struct {
		code  int
		check func(error) bool
	}{
		{302, func(e error) bool { return errors.Is(e, ErrRedirect) }},
		{401, func(e error) bool { return errors.Is(e, ErrUnauthorized) }},
		{542, func(e error) bool { var v *ValidationError; return errors.As(e, &v) }},
	} {
		c, mock, _, done := newPair(t, false)
		if err := c.Login(); err != nil {
			t.Fatal(err)
		}
		mock.ForceStatus = tc.code
		err := c.Get("/firewall/state", nil, nil)
		if !tc.check(err) {
			t.Fatalf("код %d: неверная обработка, err=%v", tc.code, err)
		}
		done()
	}
}

func TestIPListSpecValidation(t *testing.T) {
	c, _, _, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	var out struct {
		ID string `json:"id"`
	}
	err := c.Post("/aliases/ip_address_lists", map[string]any{
		"title": "PTMIG net 1", "comment": "IDECOAUTO:net:1",
		"values": []string{"198.51.100.0/24", "203.0.113.10"},
	}, &out)
	if err != nil {
		t.Fatalf("валидный список отклонён: %v", err)
	}
	if !strings.HasPrefix(out.ID, "ip_address_list.id.") {
		t.Fatalf("неожиданный формат id: %s", out.ID)
	}
	for _, v := range []string{"198.51.100.255/24", "203.0.113.1-203.0.113.9", "0.0.0.0", "2001:db8::1"} {
		err := c.Post("/aliases/ip_address_lists", map[string]any{
			"title": "bad", "comment": "", "values": []string{v},
		}, nil)
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("значение %q должно давать 542, получено %v", v, err)
		}
	}
}

func validRule() map[string]any {
	return map[string]any{
		"parent_id": "f3ffde22-a562-4f43-ac04-c40fcec6a88c",
		"enabled":   false, "logging": false, "protocol": "any",
		"sources":             []any{map[string]any{"addresses": []string{"any"}, "addresses_negate": false}},
		"source_ports":        []string{"any"},
		"incoming_interface":  "any",
		"destinations":        []any{map[string]any{"addresses": []string{"any"}, "addresses_negate": false}},
		"destination_ports":   []string{"any"},
		"outgoing_interface":  "any",
		"hip_profiles":        []string{},
		"hip_profiles_negate": false,
		"dpi_profile":         "", "dpi_enabled": false,
		"ips_profile": "", "ips_enabled": false,
		"timetable": []string{"any"},
		"comment":   "IDECOAUTO:rule:1", "action": "drop",
	}
}

func TestForwardRuleSpecValidation(t *testing.T) {
	c, mock, _, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := c.Post("/firewall/rules/forward", validRule(), &out); err != nil {
		t.Fatalf("валидное правило отклонено: %v", err)
	}
	var last idecomock.Record
	for _, r := range mock.Records() {
		if r.Method == "POST" && r.Path == "/firewall/rules/forward" {
			last = r
		}
	}
	var sent map[string]any
	_ = json.Unmarshal([]byte(last.Body), &sent)
	if sent["enabled"] != false {
		t.Fatal("правило должно создаваться выключенным")
	}
	if _, has := sent["id"]; has {
		t.Fatal("id не должен отправляться при создании")
	}
	broken := validRule()
	broken["ips_enabled"] = true
	err := c.Post("/firewall/rules/forward", broken, nil)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("ips_enabled=true с пустым профилем должен давать 542, получено %v", err)
	}
	badAction := validRule()
	badAction["action"] = "deny"
	err = c.Post("/firewall/rules/forward", badAction, nil)
	if !errors.As(err, &ve) {
		t.Fatalf("неизвестное действие должно отклоняться, получено %v", err)
	}
}

// TestRejectActionAccepted: reject подтверждён на живом устройстве 21.18.8 FSTEK.
func TestRejectActionAccepted(t *testing.T) {
	c, _, _, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"accept", "drop", "reject"} {
		r := validRule()
		r["action"] = a
		r["comment"] = "IDECOAUTO:rule:" + a
		var out struct {
			ID string `json:"id"`
		}
		if err := c.Post("/firewall/rules/forward", r, &out); err != nil {
			t.Fatalf("action=%s отклонён: %v", a, err)
		}
		if out.ID == "" {
			t.Fatalf("action=%s: сервер не вернул id", a)
		}
	}
}

func TestJournalStartThenResult(t *testing.T) {
	c, _, dir, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	if err := c.Post("/aliases/ip_addresses",
		map[string]any{"title": "j", "comment": "", "value": "192.0.2.5"}, nil); err != nil {
		t.Fatal(err)
	}
	ev := readJournal(t, dir)
	if len(ev) != 2 {
		t.Fatalf("ожидались START и RESULT, получено %d строк", len(ev))
	}
	if ev[0]["event"] != "START" || ev[1]["event"] != "RESULT" {
		t.Fatalf("неверный порядок событий: %v / %v", ev[0]["event"], ev[1]["event"])
	}
	if ev[0]["body_sha256"] != ev[1]["body_sha256"] || ev[0]["body_sha256"] == "" {
		t.Fatal("START и RESULT должны нести один и тот же хеш тела")
	}
	if ev[1]["resp_id"] != "ip.id.1" || ev[1]["status"] != float64(200) {
		t.Fatalf("неполный RESULT: %v", ev[1])
	}
	if _, has := ev[0]["status"]; has {
		t.Fatal("START не должен содержать status — запрос ещё не отправлен")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "api_journal.jsonl"))
	if strings.Contains(string(b), "Str0ng") {
		t.Fatal("в журнале оказался пароль")
	}
}

// TestJournalOnServerError: при отказе сервера START остаётся в журнале,
// RESULT фиксирует код отказа. Это след для ручного разбора.
func TestJournalOnServerError(t *testing.T) {
	c, mock, dir, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	mock.ForceStatus = 542
	err := c.Post("/aliases/ip_addresses",
		map[string]any{"title": "x", "comment": "", "value": "192.0.2.9"}, nil)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("ожидался 542, получено %v", err)
	}
	ev := readJournal(t, dir)
	if len(ev) != 2 || ev[0]["event"] != "START" || ev[1]["event"] != "RESULT" {
		t.Fatalf("журнал должен содержать START и RESULT, получено %v", ev)
	}
	if ev[1]["status"] != float64(542) {
		t.Fatalf("RESULT должен фиксировать 542, получено %v", ev[1]["status"])
	}
}

func TestBackupGate(t *testing.T) {
	c, _, _, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	hash := strings.Repeat("ab", 32)
	res, err := EnsureBackup(c, hash, dir)
	if err != nil {
		t.Fatalf("гейт бэкапа: %v", err)
	}
	if !res.MD5Verified || res.Reused || res.Size <= 0 {
		t.Fatalf("неожиданный результат гейта: %+v", res)
	}
	if res.MD5Variant != "raw" {
		t.Fatalf("на моке ожидается вариант raw, получено %q", res.MD5Variant)
	}
	if _, err := os.Stat(res.LocalPath); err != nil {
		t.Fatalf("локальный бэкап не сохранён: %v", err)
	}
	res2, err := EnsureBackup(c, hash, dir)
	if err != nil || !res2.Reused || !res2.MD5Verified {
		t.Fatalf("повторный гейт того же плана должен переиспользовать бэкап: %+v, %v", res2, err)
	}
	f, err := os.OpenFile(res.LocalPath, os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("tampered"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := EnsureBackup(c, hash, dir); !errors.Is(err, ErrBackupChecksum) {
		t.Fatalf("повреждённый файл должен давать ErrBackupChecksum, получено %v", err)
	}
}

func TestAliasesInventory(t *testing.T) {
	c, _, _, done := newPair(t, true)
	defer done()
	if err := c.Login(); err != nil {
		t.Fatal(err)
	}
	if err := c.Post("/aliases/ports",
		map[string]any{"title": "https", "comment": "", "value": 443}, nil); err != nil {
		t.Fatal(err)
	}
	var all []map[string]any
	if err := c.Get("/aliases/all", url.Values(nil), &all); err != nil {
		t.Fatal(err)
	}
	foundPort, foundProto := false, false
	for _, a := range all {
		if a["id"] == "port.id.1" {
			foundPort = true
		}
		if a["id"] == "protocol.tcp" {
			foundProto = true
		}
	}
	if !foundPort || !foundProto {
		t.Fatalf("инвентарь неполон: %+v", all)
	}
}
