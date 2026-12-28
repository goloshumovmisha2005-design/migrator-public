// internal/ideco/registry.go
// Allowlist методов по спеке classic v23. Метод, которого здесь нет, запрещён.
// При нескольких совпадениях шаблонов выбирается наиболее строгий класс риска.
package ideco

import (
	"fmt"
	"strings"
)

type Risk int

const (
	RiskRead   Risk = iota // чтение без секретов
	RiskWrite              // создание/изменение прикладных объектов
	RiskDelete             // удаление: требует IDECO_APPLY=1 и IDECO_ALLOW_DELETE=1
	RiskDanger             // разрушительные/необратимые — запрещены всегда
	RiskSecret             // GET возвращает секреты — не читаем никогда
)

func (r Risk) String() string {
	switch r {
	case RiskRead:
		return "read"
	case RiskWrite:
		return "write"
	case RiskDelete:
		return "delete"
	case RiskDanger:
		return "danger"
	case RiskSecret:
		return "secret"
	}
	return "unknown"
}

type Op struct {
	Method  string
	Pattern string // "*" — один сегмент пути, "**" — один и более
	Risk    Risk
	Note    string
}

var ops = []Op{
	// --- сессия и система ---
	{"POST", "/web/auth/login", RiskRead, "сессия; при 2FA сервер вернёт 401"},
	{"DELETE", "/web/auth/login", RiskRead, "logout"},
	{"GET", "/system_management/version", RiskRead, "major.minor.build, kind"},
	{"GET", "/system_management/iso-info", RiskRead, "context_type classic|vpp"},
	{"GET", "/system_management/kind-type", RiskRead, ""},
	{"GET", "/system_management/checksum", RiskRead, "блокирующий вызов; только по необходимости"},
	{"GET", "/system_management/change_sys_root", RiskRead, "previous_version"},
	{"GET", "/license/info", RiskRead, "модули и сроки"},
	{"GET", "/license/chat-info", RiskRead, ""},
	{"GET", "/license/update-type", RiskRead, ""},
	{"GET", "/central_console/settings", RiskRead, "cc_server: управление из Center"},
	{"GET", "/monitor_backend/admin_sessions", RiskRead, "нужна competence admin_write"},
	{"GET", "/sysupdate/settings", RiskRead, "defer=-1: автообновление выключено"},
	{"GET", "/sysupdate/update", RiskRead, "доступность обновления"},
	{"GET", "/sysupdate/iso-upload", RiskRead, ""},

	// --- межсетевой экран: чтение ---
	{"GET", "/firewall/status", RiskRead, "rules-in-kernel, auto-snat"},
	{"GET", "/firewall/state", RiskRead, ""},
	{"GET", "/firewall/settings", RiskRead, "log_mode, auto-snat"},
	{"GET", "/firewall/watch", RiskRead, "счётчики"},
	{"GET", "/firewall/checks_settings", RiskRead, "block_traffic держим false"},
	{"GET", "/firewall/checks_packets", RiskRead, ""},
	{"GET", "/firewall/checks_result", RiskRead, "rule_id вида fwd.ngfw.N"},
	{"GET", "/firewall/counters/*", RiskRead, ""},
	{"GET", "/firewall/rules/*", RiskRead, "порядок в ответе = порядок применения"},

	// --- межсетевой экран: запись только в таблицы правил ---
	{"POST", "/firewall/rules/forward", RiskWrite, "создаём enabled=false"},
	{"POST", "/firewall/rules/input", RiskWrite, "риск отрезать себе доступ"},
	{"POST", "/firewall/rules/dnat", RiskWrite, ""},
	{"POST", "/firewall/rules/snat", RiskWrite, ""},
	{"POST", "/firewall/rules/log", RiskWrite, ""},
	{"PATCH", "/firewall/rules/*/*", RiskWrite, "включая /move"},
	{"DELETE", "/firewall/rules/*/*", RiskDelete, "только свои, по маркеру"},

	// --- глобальные переключатели МСЭ: только оператор ---
	{"PATCH", "/firewall/state", RiskDanger, "выключение всего МСЭ"},
	{"PATCH", "/firewall/settings", RiskDanger, "log_mode/auto-snat"},
	{"PATCH", "/firewall/watch", RiskDanger, ""},
	{"PATCH", "/firewall/checks_settings", RiskDanger, "block_traffic=true блокирует трафик"},
	{"PATCH", "/firewall/alg_nat_settings", RiskDanger, ""},
	{"PATCH", "/firewall/hw_settings", RiskDanger, ""},
	{"POST", "/firewall/checks_start", RiskDanger, ""},
	{"POST", "/firewall/checks_packets", RiskDanger, ""},
	{"PATCH", "/firewall/checks_packets/*", RiskDanger, ""},
	{"DELETE", "/firewall/checks_packets/*", RiskDanger, ""},
	{"POST", "/firewall/drop_rules", RiskDanger, ""},
	{"PATCH", "/firewall/drop_rules/*", RiskDanger, ""},
	{"DELETE", "/firewall/drop_rules/*", RiskDanger, ""},
	{"POST", "/firewall/hw_rules_*", RiskDanger, ""},
	{"PATCH", "/firewall/hw_rules_*/*", RiskDanger, ""},
	{"DELETE", "/firewall/hw_rules_*/*", RiskDanger, ""},

	// --- ACL ---
	{"GET", "/acl/rules", RiskRead, ""},
	{"GET", "/acl/acl-order", RiskRead, ""},
	{"GET", "/acl/acl-state", RiskRead, "default_action менять нельзя"},
	{"POST", "/acl/rules", RiskDanger, ""},
	{"PATCH", "/acl/**", RiskDanger, ""},
	{"DELETE", "/acl/rules/*", RiskDanger, ""},

	// --- объекты (алиасы) ---
	{"GET", "/aliases/**", RiskRead, "инвентарь; заголовок x-ideco-etag не передаём"},
	{"POST", "/aliases/ip_addresses", RiskWrite, "title<=42, comment<=256"},
	{"POST", "/aliases/ip_ranges", RiskWrite, ""},
	{"POST", "/aliases/networks", RiskWrite, "подсеть"},
	{"POST", "/aliases/domains", RiskWrite, ""},
	{"POST", "/aliases/ports", RiskWrite, ""},
	{"POST", "/aliases/port_ranges", RiskWrite, ""},
	{"POST", "/aliases/time_ranges", RiskWrite, ""},
	{"POST", "/aliases/ip_address_lists", RiskWrite, "только IPv4/CIDR; без диапазонов и 0.0.0.0"},
	{"POST", "/aliases/lists/addresses", RiskWrite, "список IP-объектов"},
	{"POST", "/aliases/lists/ports", RiskWrite, ""},
	{"POST", "/aliases/lists/times", RiskWrite, ""},
	{"POST", "/aliases/lists/iplists", RiskWrite, ""},
	{"PATCH", "/aliases/**", RiskWrite, "values списков заменяется целиком"},
	{"DELETE", "/aliases/**", RiskDelete, "только свои, по маркеру"},

	// --- профили безопасности ---
	{"GET", "/ips/**", RiskRead, "шаблон __DEFAULT_IPS_PROFILE_ID__"},
	{"POST", "/ips/profiles", RiskWrite, "name<=42, comment<=255"},
	{"POST", "/ips/profiles/*/copy", RiskWrite, ""},
	{"POST", "/ips/profiles/*/rules", RiskWrite, ""},
	{"POST", "/ips/profiles-create-with-rules", RiskWrite, ""},
	{"PATCH", "/ips/profiles/**", RiskWrite, ""},
	{"DELETE", "/ips/profiles/**", RiskDelete, ""},
	{"PATCH", "/ips/state", RiskDanger, ""},
	{"PATCH", "/ips/exception_policy", RiskDanger, ""},
	{"POST", "/ips/update", RiskDanger, ""},
	{"POST", "/ips/custom", RiskDanger, ""},
	{"POST", "/ips/custom_rules_file", RiskDanger, ""},
	{"PATCH", "/ips/custom/*", RiskDanger, ""},
	{"DELETE", "/ips/custom/*", RiskDanger, ""},
	{"POST", "/ips/nets", RiskDanger, ""},
	{"DELETE", "/ips/nets/*", RiskDanger, ""},
	{"GET", "/api/application_control/profiles", RiskRead, "id.l7.*"},
	{"POST", "/api/application_control/profiles", RiskWrite, ""},
	{"POST", "/api/application_control/profiles/*/copy", RiskWrite, ""},
	{"PATCH", "/api/application_control/profiles/*", RiskWrite, ""},
	{"DELETE", "/api/application_control/profiles/*", RiskDelete, ""},
	{"GET", "/av_backend/**", RiskRead, ""},
	{"POST", "/av_backend/profiles", RiskWrite, "в FW-правило не мапится"},
	{"POST", "/av_backend/profiles/*/copy", RiskWrite, ""},
	{"PATCH", "/av_backend/profiles/*", RiskWrite, ""},
	{"DELETE", "/av_backend/profiles/*", RiskDelete, ""},
	{"PATCH", "/av_backend/state", RiskDanger, ""},
	{"PATCH", "/av_backend/settings/**", RiskDanger, ""},
	{"PATCH", "/av_backend/profiles/default", RiskDanger, ""},
	{"GET", "/api/hip-profiles/**", RiskRead, ""},
	{"POST", "/api/hip-profiles/profiles", RiskWrite, ""},
	{"POST", "/api/hip-profiles/objects", RiskWrite, ""},
	{"PATCH", "/api/hip-profiles/**", RiskWrite, ""},
	{"DELETE", "/api/hip-profiles/**", RiskDelete, ""},

	// --- контент-фильтр ---
	{"GET", "/content-filter/**", RiskRead, ""},
	{"POST", "/content-filter/users_categories", RiskWrite, ""},
	{"PUT", "/content-filter/users_categories/*", RiskWrite, "urls заменяется целиком"},
	{"DELETE", "/content-filter/users_categories/*", RiskDelete, ""},
	{"POST", "/content-filter/rules", RiskWrite, ""},
	{"PATCH", "/content-filter/rules/*", RiskWrite, ""},
	{"DELETE", "/content-filter/rules/*", RiskDelete, ""},
	{"PATCH", "/content-filter/state", RiskDanger, ""},
	{"PATCH", "/content-filter/settings", RiskDanger, ""},
	{"PATCH", "/content-filter/morph_analysis/**", RiskDanger, ""},
	{"POST", "/content-filter/morph_analysis_dicts", RiskDanger, ""},
	{"PATCH", "/content-filter/morph_analysis_dicts/*", RiskDanger, ""},
	{"DELETE", "/content-filter/morph_analysis_dicts/*", RiskDanger, ""},
	{"GET", "/proxy_backend/safe_search", RiskRead, ""},
	{"PATCH", "/proxy_backend/safe_search", RiskDanger, ""},

	// --- журналы и верификация ---
	{"GET", "/audit_backend/logs", RiskRead, "только изменяющие запросы; секреты маскируются"},
	{"GET", "/logs_backend/logs", RiskRead, ""},
	{"GET", "/logs_backend/remote_syslog", RiskRead, ""},
	{"GET", "/reports/report/firewall/journal", RiskRead, "rule_id+table; серверного фильтра нет"},
	{"GET", "/reports/stats/urls", RiskRead, "fw_rule_id; две схемы ответа"},
	{"GET", "/reports/stats/urls_count", RiskRead, ""},
	{"GET", "/reports/stats/urls/*", RiskRead, ""},
	{"GET", "/reports/report/dns/journal", RiskRead, ""},
	{"GET", "/monitor_backend/ip_checker/*", RiskRead, "проверка вхождения адреса в объекты"},
	{"GET", "/waf/blocked", RiskRead, ""},
	{"GET", "/reports/traffic/sessions", RiskRead, ""},
	{"GET", "/monitor_backend/auth_sessions", RiskRead, "фильтрация только клиентская"},
	{"GET", "/user_cabinet_reports/auth_journal", RiskRead, ""},
	{"GET", "/reports/custom_smtp_settings", RiskSecret, "SMTP password открытым текстом"},
	{"POST", "/reports/send_test_email", RiskDanger, "реальная отправка письма"},
	{"PATCH", "/reports/custom_smtp_settings", RiskDanger, ""},
	{"POST", "/waf/unblock", RiskDanger, ""},
	{"DELETE", "/monitor_backend/admin_sessions/*", RiskDanger, "чужие сессии не трогаем"},
	{"PATCH", "/gather_stat/settings", RiskDanger, ""},
}

// match: "*" матчит один сегмент, "**" — один и более.
func match(pattern, path string) bool {
	pat := strings.Split(strings.Trim(pattern, "/"), "/")
	seg := strings.Split(strings.Trim(path, "/"), "/")
	var rec func(i, j int) bool
	rec = func(i, j int) bool {
		if i == len(pat) {
			return j == len(seg)
		}
		if pat[i] == "**" {
			for k := j + 1; k <= len(seg); k++ {
				if rec(i+1, k) {
					return true
				}
			}
			return false
		}
		if j == len(seg) {
			return false
		}
		if pat[i] != "*" && pat[i] != seg[j] {
			return false
		}
		return rec(i+1, j+1)
	}
	return rec(0, 0)
}

// Classify выбирает наиболее строгий класс среди совпавших шаблонов.
func Classify(method, path string) (Op, bool) {
	method = strings.ToUpper(method)
	best := Op{}
	found := false
	for _, o := range ops {
		if o.Method != method || !match(o.Pattern, path) {
			continue
		}
		if !found || o.Risk > best.Risk {
			best, found = o, true
		}
	}
	return best, found
}

func CheckPolicy(cfg Config, o Op) error {
	switch o.Risk {
	case RiskSecret:
		return fmt.Errorf("ЗАПРЕЩЕНО: %s %s возвращает секреты (%s)", o.Method, o.Pattern, o.Note)
	case RiskDanger:
		return fmt.Errorf("ЗАПРЕЩЕНО: %s %s — разрушительный метод (%s)", o.Method, o.Pattern, o.Note)
	case RiskDelete:
		if !cfg.Apply || !cfg.AllowDelete {
			return fmt.Errorf("удаление требует IDECO_APPLY=1 и IDECO_ALLOW_DELETE=1: %s %s", o.Method, o.Pattern)
		}
	case RiskWrite:
		if !cfg.Apply {
			return &DryRunError{Op: o}
		}
	}
	return nil
}