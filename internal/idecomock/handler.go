// internal/idecomock/handler.go
// Фейковый Ideco для локальной проверки без стенда. Валидирует запросы по
// спеке и отвечает 542 при нарушении — проверяется соответствие докам.
// Пакет не импортирует ideco: цикл зависимостей исключён.
//
// Сверено с живым устройством 21.18.8 FSTEK:
//   action принимает accept|drop|reject (reject подтверждён существующими правилами);
//   hip_profiles_negate присутствует в схеме правила.
package idecomock

import (
	"crypto/md5"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// Record — один принятый запрос; порядок = порядок поступления.
type Record struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	RawQuery    string `json:"raw_query"`
	ContentType string `json:"content_type"`
	HadCookie   bool   `json:"had_cookie"`
	Body        string `json:"body"`
}

type Backup struct {
	ID                 string  `json:"id"`
	Comment            string  `json:"comment"`
	MD5                string  `json:"md5"`
	Size               int64   `json:"size"`
	Timestamp          float64 `json:"timestamp"`
	FastRestoreAllowed bool    `json:"fast_restore_allowed"`
	Version            struct {
		Major int `json:"major"`
		Minor int `json:"minor"`
		Build int `json:"build"`
	} `json:"version"`
}

type Server struct {
	mu        sync.Mutex
	cookie    string
	loginName string
	sessionN  int
	nextID    int
	ruleSeq   int
	records   []Record
	objects   map[string]map[string]any
	rules     map[string][]map[string]any
	backups   []Backup
	bodies    map[string][]byte
	// ForceStatus: если != 0, следующий запрос вернёт этот код.
	ForceStatus int
}

func New() *Server {
	return &Server{
		objects: map[string]map[string]any{},
		rules:   map[string][]map[string]any{},
		bodies:  map[string][]byte{},
	}
}

func (s *Server) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Record(nil), s.records...)
}

func (s *Server) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

// Called сообщает, доходил ли запрос до сервера (проверка запретов).
func (s *Server) Called(method, path string) bool {
	for _, r := range s.Records() {
		if r.Method == method && r.Path == path {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, msg string) {
	writeJSON(w, 542, map[string]any{"error": msg})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	s.records = append(s.records, Record{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		ContentType: r.Header.Get("Content-Type"),
		HadCookie:   r.Header.Get("Cookie") != "", Body: string(body),
	})
	forced := s.ForceStatus
	s.ForceStatus = 0
	s.mu.Unlock()

	if forced != 0 {
		w.WriteHeader(forced)
		return
	}
	if r.URL.Path == "/web/auth/login" {
		s.handleLogin(w, r, body)
		return
	}
	if !s.hasSession(r) {
		writeJSON(w, 401, map[string]any{"error": "no session"})
		return
	}
	if r.Method != http.MethodGet && len(body) > 0 &&
		!strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeJSON(w, 400, map[string]any{"error": "only JSON body is accepted"})
		return
	}
	s.route(w, r, body)
}

func (s *Server) hasSession(r *http.Request) bool {
	c, err := r.Cookie("insecure-ideco-session")
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cookie != "" && c.Value == s.cookie
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method == http.MethodDelete {
		s.mu.Lock()
		s.cookie = ""
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "insecure-ideco-session", Value: "", Path: "/", MaxAge: -1})
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	var in struct {
		Login    string `json:"login"`
		Password string `json:"password"`
		RestPath string `json:"rest_path"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		fail(w, "тело не JSON")
		return
	}
	if in.Login == "" || in.Password == "" || in.RestPath == "" {
		fail(w, "login/password/rest_path обязательны")
		return
	}
	s.mu.Lock()
	s.sessionN++
	s.cookie = fmt.Sprintf("mock-session-%d", s.sessionN)
	s.loginName = in.Login
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "insecure-ideco-session", Value: s.cookie, Path: "/"})
	w.WriteHeader(http.StatusOK)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request, body []byte) {
	p, m := r.URL.Path, r.Method
	switch {
	case p == "/system_management/version" && m == "GET":
		writeJSON(w, 200, map[string]any{"major": 23, "minor": 1, "build": 100,
			"timestamp": 1700000000, "vendor": "Ideco", "product": "UTM",
			"kind": "STANDARD", "release_type": "release"})
	case p == "/system_management/iso-info" && m == "GET":
		writeJSON(w, 200, map[string]any{"is_fstek": false, "product": "ngfw", "context_type": "classic"})
	case p == "/system_management/kind-type" && m == "GET":
		writeJSON(w, 200, map[string]any{"vendor": "Ideco", "product": "UTM", "kind": "STANDARD"})
	case p == "/system_management/change_sys_root" && m == "GET":
		writeJSON(w, 200, map[string]any{"previous_version": nil})
	case p == "/license/info" && m == "GET":
		writeJSON(w, 200, map[string]any{"registered": true, "license_type": "enterprise-demo",
			"modules": map[string]any{
				"suricata":            map[string]any{"available": true},
				"application_control": map[string]any{"available": true},
			}})
	case p == "/license/chat-info" && m == "GET":
		writeJSON(w, 200, map[string]any{"registered": true, "license_type": "enterprise-demo",
			"license_id": "MOCK-1", "version": 23})
	case p == "/central_console/settings" && m == "GET":
		writeJSON(w, 200, map[string]any{"cc_server": nil, "last_connect": 0, "last_sync": 0, "root_ca": nil})
	case p == "/monitor_backend/admin_sessions" && m == "GET":
		s.mu.Lock()
		login := s.loginName
		s.mu.Unlock()
		writeJSON(w, 200, []any{map[string]any{"id": "1", "login": login,
			"competence": []string{"admin_write", "admin_read"},
			"role_id": "predefined_admin_write", "access_method": "web"}})
	case p == "/vce/vces" && m == "GET":
		writeJSON(w, 200, []any{map[string]any{"id": "root", "name": "System",
			"enabled": true, "type": "ngfw", "vlan": nil, "virt_mgmt_addr": ""}})
	case p == "/vce/states" && m == "GET":
		writeJSON(w, 200, []any{map[string]any{"id": "root", "status": "active", "errors": []string{}}})
	case p == "/sysupdate/settings" && m == "GET":
		writeJSON(w, 200, map[string]any{"defer": -1, "day": 1, "hour": 0, "channel": "stable", "mtime": 0})
	case p == "/sysupdate/update" && m == "GET":
		writeJSON(w, 200, map[string]any{"is_available": false, "last_version": nil, "errors": []string{}})

	case p == "/firewall/state" && m == "GET":
		writeJSON(w, 200, map[string]any{"enabled": true})
	case p == "/firewall/settings" && m == "GET":
		writeJSON(w, 200, map[string]any{"automatic_snat_enabled": true,
			"log_mode": "selected", "forward_invalid_drop": true})
	case p == "/firewall/status" && m == "GET":
		writeJSON(w, 200, []any{
			map[string]any{"name": "rules-in-kernel", "status": "active", "msg": []string{}},
			map[string]any{"name": "auto-snat", "status": "active", "msg": []string{}}})
	case p == "/firewall/watch" && m == "GET":
		writeJSON(w, 200, map[string]any{"enabled": false})
	case p == "/firewall/checks_settings" && m == "GET":
		writeJSON(w, 200, map[string]any{"block_traffic": false})
	case (p == "/firewall/rules/forward" || p == "/firewall/rules/input") && m == "GET":
		table := strings.TrimPrefix(p, "/firewall/rules/")
		s.mu.Lock()
		out := append([]map[string]any(nil), s.rules[table]...)
		s.mu.Unlock()
		writeJSON(w, 200, out)
	case (p == "/firewall/rules/forward" || p == "/firewall/rules/input") && m == "POST":
		table := strings.TrimPrefix(p, "/firewall/rules/")
		s.createRule(w, r, body, table)

	case p == "/aliases/all" && m == "GET":
		s.aliasesAll(w)
	case m == "GET" && strings.HasPrefix(p, "/aliases/"):
		s.listObjects(w, p)
	case m == "POST" && strings.HasPrefix(p, "/aliases/"):
		s.createObject(w, p, body)
	case m == "PATCH" && strings.HasPrefix(p, "/aliases/ip_address_lists/"):
		s.patchIPList(w, p, body)

	case p == "/backup/backups" && m == "GET":
		s.mu.Lock()
		out := append([]Backup(nil), s.backups...)
		s.mu.Unlock()
		writeJSON(w, 200, out)
	case p == "/backup/backups" && m == "POST":
		s.createBackup(w, body)
	case strings.HasPrefix(p, "/backup/download/") && m == "GET":
		id := strings.TrimPrefix(p, "/backup/download/")
		s.mu.Lock()
		b, ok := s.bodies[id]
		s.mu.Unlock()
		if !ok {
			writeJSON(w, 404, map[string]any{"error": "backup not found"})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(200)
		_, _ = w.Write(b)

	case p == "/user_backend/users" && m == "GET":
		writeJSON(w, 200, []any{})
	case p == "/user_backend/groups" && m == "GET":
		writeJSON(w, 200, []any{})
	case p == "/audit_backend/logs" && m == "GET":
		writeJSON(w, 200, map[string]any{"meta": []any{}, "data": []any{}, "rows": 0})

	// Ловушки: клиент не должен сюда ходить.
	case p == "/ipsec/devices" && m == "GET":
		writeJSON(w, 200, map[string]any{"psk": "SHOULD-NOT-BE-READ", "utm_key": "PRIVATE-KEY"})
	case p == "/monitor_backend/snmp/settings" && m == "GET":
		writeJSON(w, 200, map[string]any{"community": "public", "password": "SECRET", "private_key": "SECRET"})
	case p == "/routing/routes/recovery" && m == "POST":
		writeJSON(w, 200, map[string]any{"id": "DANGER-EXECUTED"})
	case p == "/sysupdate/iso-install" && m == "POST":
		w.WriteHeader(200)
	case p == "/certs/runtime/example.com" && m == "DELETE":
		w.WriteHeader(200)

	default:
		writeJSON(w, 404, map[string]any{"error": "mock: метод не реализован", "path": p, "method": m})
	}
}

// ---------- алиасы ----------

var aliasTypeByPath = map[string]struct{ typ, prefix string }{
	"/aliases/ip_addresses":     {"ip", "ip.id"},
	"/aliases/ip_ranges":        {"ip_range", "ip_range.id"},
	"/aliases/networks":         {"subnet", "subnet.id"},
	"/aliases/domains":          {"domain", "domain.id"},
	"/aliases/ports":            {"port", "port.id"},
	"/aliases/port_ranges":      {"port_range", "port_range.id"},
	"/aliases/time_ranges":      {"time_range", "time_range.id"},
	"/aliases/ip_address_lists": {"ip_address_list", "ip_address_list.id"},
	"/aliases/lists/addresses":  {"address_list", "address_list.id"},
	"/aliases/lists/ports":      {"port_list", "port_list.id"},
	"/aliases/lists/times":      {"time_list", "time_list.id"},
}

func checkMeta(body map[string]any) (title, comment string, err error) {
	t, _ := body["title"].(string)
	c, _ := body["comment"].(string)
	if tl := len([]rune(t)); tl < 1 || tl > 42 {
		return "", "", errors.New("title: 1..42 символа")
	}
	if len([]rune(c)) > 256 {
		return "", "", errors.New("comment: не более 256 символов")
	}
	return t, c, nil
}

func (s *Server) addObject(typ, prefix, title, comment string, extra map[string]any) string {
	s.nextID++
	id := prefix + "." + strconv.Itoa(s.nextID)
	obj := map[string]any{"id": id, "type": typ, "title": title, "comment": comment}
	for k, v := range extra {
		obj[k] = v
	}
	s.objects[id] = obj
	return id
}

func (s *Server) aliasesAll(w http.ResponseWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []any{
		map[string]any{"id": "any", "type": "any", "title": "Любое значение"},
		map[string]any{"id": "protocol.tcp", "type": "protocol", "title": "TCP"},
		map[string]any{"id": "protocol.udp", "type": "protocol", "title": "UDP"},
		map[string]any{"id": "protocol.icmp", "type": "protocol", "title": "ICMP"},
		map[string]any{"id": "interface.local_any", "type": "auto", "title": "Локальные интерфейсы"},
		map[string]any{"id": "interface.external_any", "type": "auto", "title": "Внешние интерфейсы"},
	}
	ids := make([]string, 0, len(s.objects))
	for id := range s.objects {
		ids = append(ids, id)
	}
	sortStrings(ids)
	for _, id := range ids {
		out = append(out, s.objects[id])
	}
	writeJSON(w, 200, out)
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

func (s *Server) listObjects(w http.ResponseWriter, path string) {
	spec, ok := aliasTypeByPath[path]
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "mock: неизвестный тип объекта", "path": path})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []any{}
	ids := make([]string, 0, len(s.objects))
	for id := range s.objects {
		ids = append(ids, id)
	}
	sortStrings(ids)
	for _, id := range ids {
		if s.objects[id]["type"] == spec.typ {
			out = append(out, s.objects[id])
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) createObject(w http.ResponseWriter, path string, body []byte) {
	spec, ok := aliasTypeByPath[path]
	if !ok {
		writeJSON(w, 404, map[string]any{"error": "mock: неизвестный тип объекта", "path": path})
		return
	}
	var in map[string]any
	if err := json.Unmarshal(body, &in); err != nil {
		fail(w, "тело не JSON")
		return
	}
	title, comment, err := checkMeta(in)
	if err != nil {
		fail(w, err.Error())
		return
	}
	extra := map[string]any{}
	switch spec.typ {
	case "ip":
		v, _ := in["value"].(string)
		addr, err := netip.ParseAddr(v)
		if err != nil || !addr.Is4() {
			fail(w, "value: ожидается IPv4")
			return
		}
		extra["value"] = v
	case "subnet":
		v, _ := in["value"].(string)
		if err := checkCIDR(v); err != nil {
			fail(w, "value: "+err.Error())
			return
		}
		extra["value"] = v
	case "ip_range":
		start, _ := in["start"].(string)
		end, _ := in["end"].(string)
		if start == "" || end == "" {
			fail(w, "start/end обязательны")
			return
		}
		extra["start"], extra["end"] = start, end
	case "domain":
		v, _ := in["value"].(string)
		if v == "" {
			fail(w, "value обязателен")
			return
		}
		extra["value"] = v
	case "port":
		v, ok := in["value"].(float64)
		if !ok || v != float64(int(v)) || v < 1 || v > 65535 {
			fail(w, "value: порт 1..65535")
			return
		}
		extra["value"] = int(v)
	case "port_range":
		a, ok1 := in["start"].(float64)
		b, ok2 := in["end"].(float64)
		if !ok1 || !ok2 || a < 1 || b > 65535 || a > b {
			fail(w, "start/end: порты 1..65535, start<=end")
			return
		}
		extra["start"], extra["end"] = int(a), int(b)
	case "time_range":
		if _, ok := in["weekdays"].([]any); !ok {
			fail(w, "weekdays обязателен")
			return
		}
		extra["weekdays"] = in["weekdays"]
		extra["start"], extra["end"] = in["start"], in["end"]
	case "ip_address_list":
		values := toStrings(in["values"])
		if err := validateIPListValues(values); err != nil {
			fail(w, err.Error())
			return
		}
		extra["values"] = values
	case "address_list", "port_list", "time_list":
		values := toStrings(in["values"])
		if len(values) == 0 {
			fail(w, "values не может быть пустым")
			return
		}
		extra["values"] = values
	}
	s.mu.Lock()
	id := s.addObject(spec.typ, spec.prefix, title, comment, extra)
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) patchIPList(w http.ResponseWriter, path string, body []byte) {
	id := strings.TrimPrefix(path, "/aliases/ip_address_lists/")
	var in map[string]any
	if err := json.Unmarshal(body, &in); err != nil {
		fail(w, "тело не JSON")
		return
	}
	values := toStrings(in["values"])
	if err := validateIPListValues(values); err != nil {
		fail(w, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, ok := s.objects[id]
	if !ok || obj["type"] != "ip_address_list" {
		writeJSON(w, 404, map[string]any{"error": "объект не найден"})
		return
	}
	obj["values"] = values // PATCH заменяет values целиком — по спеке
	w.WriteHeader(200)
}

func toStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// validateIPListValues — только IPv4 и IPv4-CIDR; биты узла нулевые;
// без диапазонов, IPv6 и 0.0.0.0.
func validateIPListValues(values []string) error {
	if len(values) == 0 {
		return errors.New("values не может быть пустым")
	}
	for _, v := range values {
		if strings.Contains(v, "-") {
			return fmt.Errorf("диапазоны в Список IP-адресов не принимаются: %s", v)
		}
		if strings.Contains(v, "/") {
			if err := checkCIDR(v); err != nil {
				return fmt.Errorf("%s: %w", v, err)
			}
			continue
		}
		addr, err := netip.ParseAddr(v)
		if err != nil || !addr.Is4() || addr.IsUnspecified() {
			return fmt.Errorf("ожидается IPv4 без 0.0.0.0: %s", v)
		}
	}
	return nil
}

func checkCIDR(v string) error {
	pre, err := netip.ParsePrefix(v)
	if err != nil || !pre.Addr().Is4() {
		return errors.New("ожидается IPv4 CIDR")
	}
	if pre != pre.Masked() {
		return errors.New("биты адреса узла должны быть нулевыми")
	}
	if pre.Addr().IsUnspecified() {
		return errors.New("0.0.0.0 не принимается")
	}
	return nil
}

// ---------- правила FW ----------

var ruleRequired = []string{
	"parent_id", "enabled", "logging", "protocol", "sources", "source_ports",
	"incoming_interface", "destinations", "destination_ports", "outgoing_interface",
	"hip_profiles", "dpi_profile", "dpi_enabled", "ips_profile", "ips_enabled",
	"timetable", "comment", "action",
}

func validateRule(body map[string]any) error {
	if _, has := body["id"]; has {
		return errors.New("поле id не передаётся при создании")
	}
	for _, k := range ruleRequired {
		if _, ok := body[k]; !ok {
			return fmt.Errorf("отсутствует обязательное поле: %s", k)
		}
	}
	if c, _ := body["comment"].(string); len([]rune(c)) > 256 {
		return errors.New("comment: не более 256 символов")
	}
	switch body["action"] {
	case "accept", "drop", "reject":
	default:
		return fmt.Errorf("action: accept|drop|reject, получено %v", body["action"])
	}
	for _, side := range []string{"sources", "destinations"} {
		list, ok := body[side].([]any)
		if !ok || len(list) < 1 || len(list) > 2 {
			return fmt.Errorf("%s: требуется 1..2 списка адресов", side)
		}
		for _, it := range list {
			obj, ok := it.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: элемент должен быть объектом", side)
			}
			addrs, ok := obj["addresses"].([]any)
			if !ok || len(addrs) < 1 || len(addrs) > 200 {
				return fmt.Errorf("%s.addresses: 1..200 идентификаторов", side)
			}
			if _, ok := obj["addresses_negate"].(bool); !ok {
				return fmt.Errorf("%s.addresses_negate обязателен", side)
			}
		}
	}
	if on, _ := body["dpi_enabled"].(bool); on {
		if v, _ := body["dpi_profile"].(string); v == "" {
			return errors.New("dpi_profile не может быть пустым при dpi_enabled=true")
		}
	}
	if on, _ := body["ips_enabled"].(bool); on {
		if v, _ := body["ips_profile"].(string); v == "" {
			return errors.New("ips_profile не может быть пустым при ips_enabled=true")
		}
	}
	return nil
}

func (s *Server) createRule(w http.ResponseWriter, r *http.Request, body []byte, table string) {
	var in map[string]any
	if err := json.Unmarshal(body, &in); err != nil {
		fail(w, "тело не JSON")
		return
	}
	q := r.URL.Query()
	if q.Get("insert_after") != "" && q.Get("anchor_item_id") == "" {
		fail(w, "insert_after требует anchor_item_id")
		return
	}
	if err := validateRule(in); err != nil {
		fail(w, err.Error())
		return
	}
	s.mu.Lock()
	s.ruleSeq++
	id := strconv.Itoa(s.ruleSeq)
	in["id"] = id
	s.rules[table] = append(s.rules[table], in)
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"id": id})
}

// ---------- бэкапы ----------

func (s *Server) createBackup(w http.ResponseWriter, body []byte) {
	var in struct {
		Comment string `json:"comment"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		fail(w, "тело не JSON")
		return
	}
	if len([]rune(in.Comment)) > 255 {
		fail(w, "comment: не более 255 символов")
		return
	}
	payload := []byte("MOCK-BACKUP-TAR-CONTENT\n")
	sum := fmt.Sprintf("%x", md5.Sum(payload))
	s.mu.Lock()
	s.nextID++
	id := fmt.Sprintf("bk-%d", s.nextID)
	var b Backup
	b.ID, b.Comment, b.MD5 = id, in.Comment, sum
	b.Size = int64(len(payload))
	b.Timestamp = 1700000000
	b.FastRestoreAllowed = true
	b.Version.Major, b.Version.Minor, b.Version.Build = 23, 1, 100
	s.backups = append(s.backups, b)
	s.bodies[id] = payload
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"id": id})
}