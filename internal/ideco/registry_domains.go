// internal/ideco/registry_domains.go
// Домены: VCE, учётные записи/группы, RADIUS, ЛК/Портал.
// Ловушка спеки: у пользователей enabled инвертирован (см. UserAccessDenied).
package ideco

func init() { ops = append(ops, domainOps...) }

var domainOps = []Op{
	// --- VCE: только чтение; запись меняет раскладку ресурсов хоста ---
	{"GET", "/vce/vces", RiskRead, "type=ngfw|vpp не меняется после создания; vlan=null — системный контекст"},
	{"GET", "/vce/states", RiskRead, "писать в контекст со статусом != active нельзя"},
	{"GET", "/vce/system_info", RiskRead, ""},
	{"POST", "/vce/**", RiskDanger, "резервирование CPU/RAM"},
	{"PATCH", "/vce/**", RiskDanger, "enabled=false останавливает контекст"},
	{"DELETE", "/vce/**", RiskDanger, "уничтожение контекста"},

	// --- учётные записи и группы ---
	{"GET", "/user_backend/users", RiskRead, "enabled=true = ЗАПРЕТ доступа; телефон — PII"},
	{"GET", "/user_backend/groups", RiskRead, "parent_id: порядок создания от корня"},
	{"POST", "/user_backend/users", RiskWrite, "поле пароля — psw; коллизия по login/name"},
	{"POST", "/user_backend/groups", RiskWrite, "коллизия имени в рамках родителя — 542"},
	{"POST", "/user_backend/device/users", RiskWrite, ""},
	{"PUT", "/user_backend/users/*", RiskWrite, "radius: только enabled/comment/name; ald/freeipa: ничего"},
	{"PUT", "/user_backend/groups/*", RiskWrite, ""},
	{"PUT", "/user_backend/change_password/*", RiskDanger, "смена пароля пользователя"},
	{"DELETE", "/user_backend/**", RiskDanger, "удаление учётки/группы рвёт ссылки в правилах"},

	// --- RADIUS: секреты в GET ---
	{"GET", "/api/admins-radius-auth/state", RiskRead, ""},
	{"GET", "/api/admins-radius-auth/settings", RiskSecret, "secret основного и резервного серверов"},
	{"PATCH", "/api/admins-radius-auth/**", RiskDanger, "меняет вход администраторов"},
	{"GET", "/api/radius-auth/settings-2fa", RiskSecret, "secret RADIUS 2FA"},
	{"PATCH", "/api/radius-auth/**", RiskDanger, ""},

	// --- ЛК / Портал ---
	{"GET", "/api/cabinet/rules", RiskRead, "deny требует пустых resources и two_factor=not_required"},
	{"GET", "/api/cabinet/resources", RiskRead, "host_key только SSH; trusted_ca только HTTPS"},
	{"GET", "/api/cabinet/settings", RiskRead, ""},
	{"GET", "/api/cabinet/speedtest", RiskRead, ""},
	{"GET", "/api/cabinet/two_factor_in_access_rules", RiskRead, ""},
	{"POST", "/api/cabinet/rules", RiskWrite, ""},
	{"PATCH", "/api/cabinet/rules/*", RiskWrite, "включая /move"},
	{"DELETE", "/api/cabinet/rules/*", RiskDelete, ""},
	{"POST", "/api/cabinet/resources", RiskWrite, ""},
	{"PATCH", "/api/cabinet/resources/*", RiskWrite, ""},
	{"DELETE", "/api/cabinet/resources/*", RiskDelete, ""},
	{"PATCH", "/api/cabinet/settings", RiskWrite, "оформление портала"},
	{"PATCH", "/api/cabinet/speedtest", RiskWrite, ""},

	// --- VPN-подключения ---
	{"GET", "/vpn_servers/**", RiskRead, ""},
	{"POST", "/vpn_servers/**", RiskDanger, ""},
	{"PATCH", "/vpn_servers/**", RiskDanger, ""},
	{"DELETE", "/vpn_servers/**", RiskDanger, ""},
	{"GET", "/agent_backend/**", RiskRead, ""},
	{"POST", "/agent_backend/**", RiskDanger, ""},
	{"PATCH", "/agent_backend/**", RiskDanger, ""},
	{"DELETE", "/agent_backend/**", RiskDanger, ""},

	// --- netflow ---
	{"GET", "/api/netflow-export/**", RiskRead, ""},
	{"PATCH", "/api/netflow-export/**", RiskDanger, ""},
}

// VCEWritable — можно ли писать в контекст: только тип наших спеков и рабочий статус.
func VCEWritable(vceType, status string) bool {
	return vceType == "ngfw" && status == "active"
}

// UserAccessDenied отражает инверсию поля enabled в /user_backend/users:
// true в ответе API означает, что доступ пользователю ЗАПРЕЩЁН.
func UserAccessDenied(enabled bool) bool { return enabled }