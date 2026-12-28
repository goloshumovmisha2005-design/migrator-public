// internal/plan/plan_test.go
// Тесты инвариантов плана и резолвинга. Сеть не используется.
package plan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ruleBody(marker string) map[string]any {
	return map[string]any{
		"parent_id": "f3ffde22-a562-4f43-ac04-c40fcec6a88c",
		"enabled":   false, "logging": false, "protocol": "protocol.tcp",
		"sources":            []any{map[string]any{"addresses": []any{"any"}, "addresses_negate": false}},
		"source_ports":       []any{"any"},
		"incoming_interface": "any",
		"destinations":       []any{map[string]any{"addresses": []any{"any"}, "addresses_negate": false}},
		"destination_ports":  []any{"any"},
		"outgoing_interface": "any",
		"hip_profiles":       []any{},
		"hip_profiles_negate": false,
		"dpi_profile":         "", "dpi_enabled": false,
		"ips_profile": "", "ips_enabled": false,
		"timetable": []any{"any"},
		"comment":   marker + " test rule", "action": "accept",
	}
}

func obj(marker, path, title string, extra map[string]any) Object {
	body := map[string]any{"title": title, "comment": marker + " obj"}
	for k, v := range extra {
		body[k] = v
	}
	return Object{Marker: marker, Path: path, Body: body}
}

func ref(marker string) map[string]any { return map[string]any{"$ref": marker} }

func writePlan(t *testing.T, f File) string {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func basePlan() File {
	return File{
		Name: "t",
		Objects: []Object{
			obj("IDECOAUTO:t:ip-a", "/aliases/ip_addresses", "ip-a", map[string]any{"value": "192.0.2.1"}),
			obj("IDECOAUTO:t:port-a", "/aliases/ports", "port-a", map[string]any{"value": 443}),
		},
		Rules: []Rule{{Marker: "IDECOAUTO:t:rule-a", Table: "forward", Body: ruleBody("IDECOAUTO:t:rule-a")}},
	}
}

func TestLoadAndHash(t *testing.T) {
	f := basePlan()
	got, hash, err := Load(writePlan(t, f))
	if err != nil {
		t.Fatalf("валидный план отклонён: %v", err)
	}
	if len(hash) != 64 || got.Name != "t" {
		t.Fatalf("неожиданный результат: hash=%q name=%q", hash, got.Name)
	}
	if Hash(f) != hash {
		t.Fatal("хеш нестабилен для одного и того же плана")
	}
}

func TestHashIgnoresPlanName(t *testing.T) {
	a, b := basePlan(), basePlan()
	b.Name = "другое имя"
	if Hash(a) != Hash(b) {
		t.Fatal("имя плана не должно влиять на хеш: бэкап привязан к содержимому")
	}
}

func TestHashStableAcrossResolve(t *testing.T) {
	f := basePlan()
	f.Objects = append(f.Objects, obj("IDECOAUTO:t:grp", "/aliases/lists/addresses", "grp",
		map[string]any{"values": []any{ref("IDECOAUTO:t:ip-a")}}))
	before := Hash(f)
	resolved := map[string]string{"IDECOAUTO:t:ip-a": "ip.id.7"}
	for _, o := range f.Objects {
		if _, err := Resolve(o.Body, resolved); err != nil {
			t.Fatalf("resolve: %v", err)
		}
	}
	if Hash(f) != before {
		t.Fatal("Resolve мутировал план: хеш изменился, бэкап перестанет переиспользоваться")
	}
}

func TestResolveSubstitutes(t *testing.T) {
	body := map[string]any{"values": []any{ref("M1"), ref("M2")}, "comment": "c"}
	out, err := Resolve(body, map[string]string{"M1": "ip.id.1", "M2": "ip.id.2"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "$ref") {
		t.Fatalf("в разрешённом теле остался $ref: %s", b)
	}
	vals, ok := out["values"].([]any)
	if !ok || len(vals) != 2 || vals[0] != "ip.id.1" || vals[1] != "ip.id.2" {
		t.Fatalf("неверная подстановка: %v", out["values"])
	}
	if _, still := body["values"].([]any)[0].(map[string]any); !still {
		t.Fatal("исходное тело изменено")
	}
}

func TestResolveUnresolved(t *testing.T) {
	_, err := Resolve(map[string]any{"values": []any{ref("NOPE")}}, map[string]string{})
	if err == nil {
		t.Fatal("неразрешённая ссылка должна давать ошибку")
	}
}

// TestActionsAllowed: reject подтверждён на живом устройстве 21.18.8 FSTEK.
func TestActionsAllowed(t *testing.T) {
	for _, a := range []string{"accept", "drop", "reject"} {
		f := basePlan()
		f.Rules[0].Body["action"] = a
		if err := Validate(f); err != nil {
			t.Fatalf("action=%s отклонён: %v", a, err)
		}
	}
}

func TestMarkerInvariants(t *testing.T) {
	cases := []struct {
		name  string
		build func(*File)
	}{
		{"пустой маркер", func(f *File) { f.Objects[0].Marker = "" }},
		{"чужой префикс", func(f *File) { f.Objects[0].Marker = "OTHER:x" }},
		{"пробел в маркере", func(f *File) {
			f.Objects[0].Marker = "IDECOAUTO:t:ip a"
			f.Objects[0].Body["comment"] = "IDECOAUTO:t:ip a"
		}},
		{"дубль маркера", func(f *File) {
			f.Objects[1].Marker = f.Objects[0].Marker
			f.Objects[1].Body["comment"] = f.Objects[0].Marker
		}},
		{"comment без маркера", func(f *File) { f.Objects[0].Body["comment"] = "просто текст" }},
		{"comment длиннее 256", func(f *File) {
			f.Objects[0].Body["comment"] = f.Objects[0].Marker + " " + strings.Repeat("x", 250)
		}},
		{"title длиннее 42", func(f *File) { f.Objects[0].Body["title"] = strings.Repeat("t", 43) }},
		{"title пустой", func(f *File) { f.Objects[0].Body["title"] = "" }},
		{"путь вне allowlist", func(f *File) { f.Objects[0].Path = "/aliases/lists/iplists" }},
		{"правило включено", func(f *File) { f.Rules[0].Body["enabled"] = true }},
		{"enabled не bool", func(f *File) { f.Rules[0].Body["enabled"] = "false" }},
		{"таблица вне разрешения", func(f *File) { f.Rules[0].Table = "dnat" }},
		{"неизвестное действие", func(f *File) { f.Rules[0].Body["action"] = "deny" }},
		{"действие не строка", func(f *File) { f.Rules[0].Body["action"] = 1 }},
		{"id в теле правила", func(f *File) { f.Rules[0].Body["id"] = "5" }},
	}
	for _, tc := range cases {
		f := basePlan()
		tc.build(&f)
		if err := Validate(f); err == nil {
			t.Fatalf("%s: ожидалась ошибка валидации", tc.name)
		}
	}
}

func TestEmptyPlanRejected(t *testing.T) {
	if err := Validate(File{Name: "empty"}); err == nil {
		t.Fatal("пустой план должен отклоняться")
	}
}

func TestRefOrdering(t *testing.T) {
	f := basePlan()
	grp := obj("IDECOAUTO:t:grp", "/aliases/lists/addresses", "grp",
		map[string]any{"values": []any{ref("IDECOAUTO:t:ip-a")}})
	f.Objects = []Object{grp, f.Objects[0], f.Objects[1]}
	if err := ValidateRefs(f, nil); err == nil {
		t.Fatal("ссылка вперёд должна отклоняться")
	}
	f.Objects = []Object{f.Objects[1], f.Objects[2], grp}
	if err := ValidateRefs(f, nil); err != nil {
		t.Fatalf("корректный порядок отклонён: %v", err)
	}
}

func TestSelfAndUnknownRef(t *testing.T) {
	f := basePlan()
	self := obj("IDECOAUTO:t:self", "/aliases/lists/addresses", "self",
		map[string]any{"values": []any{ref("IDECOAUTO:t:self")}})
	f.Objects = append(f.Objects, self)
	if err := ValidateRefs(f, nil); err == nil {
		t.Fatal("самоссылка должна отклоняться")
	}
	g := basePlan()
	g.Rules[0].Body["destination_ports"] = []any{ref("IDECOAUTO:t:missing")}
	if err := ValidateRefs(g, nil); err == nil {
		t.Fatal("неизвестный маркер должен отклоняться")
	}
}

func TestRefKinds(t *testing.T) {
	f := basePlan()
	f.Rules[0].Body["destination_ports"] = []any{ref("IDECOAUTO:t:port-a")}
	f.Rules[0].Body["sources"] = []any{map[string]any{
		"addresses": []any{ref("IDECOAUTO:t:ip-a")}, "addresses_negate": false}}
	if err := ValidateRefs(f, nil); err != nil {
		t.Fatalf("корректные типы ссылок отклонены: %v", err)
	}
	bad := basePlan()
	bad.Rules[0].Body["destination_ports"] = []any{ref("IDECOAUTO:t:ip-a")}
	if err := ValidateRefs(bad, nil); err == nil {
		t.Fatal("адресный объект в destination_ports должен отклоняться")
	}
	badList := basePlan()
	badList.Objects = append(badList.Objects, obj("IDECOAUTO:t:pl", "/aliases/lists/ports", "pl",
		map[string]any{"values": []any{ref("IDECOAUTO:t:ip-a")}}))
	if err := ValidateRefs(badList, nil); err == nil {
		t.Fatal("адресный объект в lists/ports должен отклоняться")
	}
}

func TestExistingMarkerKindFromID(t *testing.T) {
	f := basePlan()
	f.Objects = nil
	f.Rules[0].Body["destination_ports"] = []any{ref("IDECOAUTO:prev:https")}
	existing := map[string]string{"IDECOAUTO:prev:https": "port.id.9"}
	if err := ValidateRefs(f, existing); err != nil {
		t.Fatalf("ссылка на объект прошлого плана отклонена: %v", err)
	}
	existing["IDECOAUTO:prev:https"] = "ip.id.9"
	if err := ValidateRefs(f, existing); err == nil {
		t.Fatal("тип существующего объекта должен определяться по префиксу ID")
	}
}

func TestSitesFieldPaths(t *testing.T) {
	body := ruleBody("IDECOAUTO:t:r")
	body["sources"] = []any{map[string]any{"addresses": []any{ref("A")}, "addresses_negate": false}}
	body["destination_ports"] = []any{ref("B")}
	body["timetable"] = []any{ref("C")}
	got := map[string]string{}
	for _, s := range Sites(body) {
		got[s.Marker] = s.Field
	}
	want := map[string]string{"A": "sources.addresses", "B": "destination_ports", "C": "timetable"}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("маркер %s: поле %q, ожидалось %q", k, got[k], v)
		}
	}
	if RefCount(File{Rules: []Rule{{Body: body}}}) != 3 {
		t.Fatal("RefCount считает неверно")
	}
}

func TestKindOfID(t *testing.T) {
	for id, want := range map[string]Kind{
		"any": KindAny, "ip.id.1": KindAddress, "subnet.id.2": KindAddress,
		"address_list.id.3": KindAddress, "ip_address_list.id.1": KindAddress,
		"port.id.5": KindPort, "port_list.id.6": KindPort,
		"time_range.id.7": KindTime, "time_list.id.8": KindTime,
		"user.id.9": KindUnknown, "protocol.tcp": KindUnknown,
		"interface.id.01M6P0KPFE981C66X5KXYD06AJ": KindUnknown,
		"zone.id.01M6P0J8BKCP3KQ21FEQFXHARQ":      KindUnknown,
	} {
		if got := KindOfID(id); got != want {
			t.Fatalf("%s: %s, ожидалось %s", id, got, want)
		}
	}
}