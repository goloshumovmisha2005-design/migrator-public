// internal/ideco/registry_safety.go
// Домен бэкапов и глобальные запреты. Реестр расширяется модулями через init:
// переменная ops инициализируется до любого init(), append безопасен.
package ideco

import "sort"

func init() { ops = append(ops, safetyOps...) }

var safetyOps = []Op{
	// --- бэкапы: единственный разрешённый write здесь — создание снимка ---
	{"GET", "/backup/backups", RiskRead, "md5 относится к data.tar"},
	{"GET", "/backup/download/*", RiskRead, "бинарное тело; только потоковая загрузка"},
	{"POST", "/backup/backups", RiskWrite, "comment<=255; гейт перед apply"},
	{"GET", "/backup/settings", RiskSecret, "пароли FTP/CIFS открытым текстом"},
	{"PATCH", "/backup/settings", RiskDanger, "расписание и учётки выгрузки"},
	{"POST", "/backup/upload", RiskDanger, "multipart backup_file"},
	{"POST", "/backup/backups/*/apply", RiskDanger, "полный откат конфигурации"},
	{"POST", "/backup/backups/*/apply/fast", RiskDanger, "мгновенный откат"},
	{"DELETE", "/backup/backups/*", RiskDanger, "удаление точки восстановления"},
	{"POST", "/system_management/change_sys_root", RiskDanger, "возврат предыдущей версии системы"},
	{"POST", "/system_management/checksum", RiskDanger, "перезапись эталона ФСТЭК"},
	{"POST", "/system_management/files_checksum", RiskDanger, ""},

	// --- обновления системы ---
	{"POST", "/sysupdate/**", RiskDanger, "обновление/ребут"},
	{"PATCH", "/sysupdate/**", RiskDanger, "канал/расписание"},
	{"PUT", "/sysupdate/**", RiskDanger, "загрузка ISO"},

	// --- сертификаты: ключи и root CA ---
	{"GET", "/certs/**", RiskRead, "публичные PEM"},
	{"POST", "/certs/**", RiskDanger, "загрузка ключей"},
	{"PUT", "/certs/**", RiskDanger, "замена сертификата/ключа, включая root CA"},
	{"DELETE", "/certs/**", RiskDanger, "DELETE runtime = перевыпуск, не удаление"},

	// --- лицензия и офлайн-обновления ---
	{"PUT", "/license/license-upload", RiskDanger, ""},
	{"POST", "/license/sync", RiskDanger, ""},
	{"PATCH", "/license/update-type", RiskDanger, ""},
	{"GET", "/license/license-get-offline-registration-url", RiskRead, ""},
	{"PUT", "/api/offline-update", RiskDanger, ""},
	{"PUT", "/content-filter/update_archive_upload", RiskDanger, ""},

	// --- почта, логи-выгрузка ---
	{"POST", "/mail/**", RiskDanger, "почта вне scope"},
	{"PUT", "/mail/**", RiskDanger, ""},
	{"PATCH", "/mail/**", RiskDanger, ""},
	{"DELETE", "/mail/**", RiskDanger, ""},
	{"PATCH", "/logs_backend/**", RiskDanger, ""},

	// --- сеть и интерфейсы: cp-роль — потеря доступа ---
	{"GET", "/l2manager/ports", RiskRead, ""},
	{"GET", "/l2manager/ports_macs", RiskRead, ""},
	{"GET", "/l2manager/get_mac/*", RiskRead, ""},
	{"GET", "/l2manager/connection_state", RiskRead, ""},
	{"GET", "/l2manager/connection_settings", RiskSecret, "пароли pppoe/l2tp/pptp в config"},
	{"POST", "/l2manager/**", RiskDanger, ""},
	{"PATCH", "/l2manager/**", RiskDanger, ""},
	{"DELETE", "/l2manager/**", RiskDanger, ""},

	// --- домены/каталоги: ввод в домен необратим для групп ---
	{"GET", "/ad_backend/**", RiskRead, "GET domains не содержит пароля"},
	{"GET", "/ald_backend/**", RiskRead, ""},
	{"POST", "/ad_backend/**", RiskDanger, "ввод в домен, пароль в теле"},
	{"PUT", "/ad_backend/**", RiskDanger, ""},
	{"DELETE", "/ad_backend/**", RiskDanger, "группы/пользователи станут локальными"},
	{"POST", "/ald_backend/**", RiskDanger, ""},
	{"PUT", "/ald_backend/**", RiskDanger, ""},
	{"DELETE", "/ald_backend/**", RiskDanger, ""},
	{"GET", "/api/ldap-filters", RiskRead, ""},
	{"POST", "/api/ldap-filters", RiskDanger, ""},
	{"PATCH", "/api/ldap-filters/*", RiskDanger, ""},
	{"DELETE", "/api/ldap-filters/*", RiskDanger, ""},

	// --- Ideco Center ---
	{"PATCH", "/central_console/**", RiskDanger, "переподключение к Center"},
	{"POST", "/central_console/**", RiskDanger, ""},
	{"DELETE", "/central_console/**", RiskDanger, "отключение от Center"},

	// --- администраторы ---
	{"GET", "/web/admins/**", RiskRead, ""},
	{"POST", "/web/admins/**", RiskDanger, "создание админов — вне агента"},
	{"PATCH", "/web/admins/**", RiskDanger, "смена пароля/отключение убивает сессии"},
	{"DELETE", "/web/admins/**", RiskDanger, "последнего локального удалить нельзя"},

	// --- маршрутизация ---
	// ВАЖНО: auth_settings отдаёт md5_auth.password открытым текстом.
	// Classify выбирает максимальный риск, поэтому Secret перебивает
	// общий GET /routing/** = Read. Без этой строки пароль OSPF попадёт
	// в снапшот инспектора.
	{"GET", "/routing/ospf/auth_settings", RiskSecret, "md5_auth.password открытым текстом"},
	{"GET", "/routing/**", RiskRead, ""},
	{"POST", "/routing/**", RiskDanger, "включая routes/recovery: гасит ВСЕ маршруты"},
	{"PATCH", "/routing/**", RiskDanger, ""},
	{"DELETE", "/routing/**", RiskDanger, ""},
	{"GET", "/balancer/**", RiskRead, ""},
	{"POST", "/balancer/**", RiskDanger, ""},
	{"PATCH", "/balancer/**", RiskDanger, ""},
	{"DELETE", "/balancer/**", RiskDanger, ""},

	// --- DNS/DDNS/DHCP/обнаружение ---
	{"GET", "/dns/status", RiskRead, ""},
	{"GET", "/dns/settings", RiskRead, ""},
	{"GET", "/dns/zones/**", RiskRead, ""},
	{"GET", "/dns/ddns/state", RiskRead, ""},
	{"GET", "/dns/ddns", RiskSecret, "service_password"},
	{"POST", "/dns/**", RiskDanger, ""},
	{"PATCH", "/dns/**", RiskDanger, ""},
	{"DELETE", "/dns/**", RiskDanger, ""},
	{"GET", "/dhcp_server/**", RiskRead, ""},
	{"POST", "/dhcp_server/**", RiskDanger, ""},
	{"PATCH", "/dhcp_server/**", RiskDanger, ""},
	{"DELETE", "/dhcp_server/**", RiskDanger, ""},
	{"GET", "/netscan_backend/**", RiskRead, ""},
	{"PATCH", "/netscan_backend/**", RiskDanger, ""},

	// --- IPsec: в GET — psk и приватный ключ; create_csr генерирует ключ ---
	{"GET", "/ipsec/**", RiskSecret, "psk и utm_key открытым текстом; create_csr генерирует ключ"},
	{"POST", "/ipsec/**", RiskDanger, ""},
	{"PATCH", "/ipsec/**", RiskDanger, ""},
	{"DELETE", "/ipsec/**", RiskDanger, ""},

	// --- SNMP/Zabbix ---
	{"GET", "/monitor_backend/snmp/state", RiskRead, ""},
	{"GET", "/monitor_backend/snmp/status", RiskRead, ""},
	{"GET", "/monitor_backend/snmp/settings", RiskSecret, "community/password/private_key"},
	{"PATCH", "/monitor_backend/snmp/**", RiskDanger, ""},
	{"GET", "/monitor_backend/zabbix_agent", RiskRead, ""},
	{"GET", "/monitor_backend/zabbix_agent/status", RiskRead, ""},
	{"PATCH", "/monitor_backend/zabbix_agent", RiskDanger, ""},

	// --- веб-аутентификация и авторизация пользователей ---
	{"GET", "/web_authd/control", RiskRead, ""},
	{"GET", "/web_authd/control/two_factor/settings", RiskSecret, "api_key/api_secret/key"},
	{"PUT", "/web_authd/**", RiskDanger, ""},
	{"PATCH", "/web_authd/**", RiskDanger, ""},
	{"DELETE", "/web_authd/**", RiskDanger, ""},
	{"GET", "/auth/settings/**", RiskRead, ""},
	{"GET", "/auth/rules", RiskRead, ""},
	{"GET", "/auth/net_rules", RiskRead, ""},
	{"GET", "/auth/status/**", RiskRead, ""},
	{"PATCH", "/auth/**", RiskDanger, ""},
	{"POST", "/auth/**", RiskDanger, ""},
	{"DELETE", "/auth/**", RiskDanger, ""},

	// --- прокси, обратный прокси, shaper ---
	{"GET", "/proxy_backend/**", RiskRead, ""},
	{"POST", "/proxy_backend/**", RiskDanger, ""},
	{"PUT", "/proxy_backend/**", RiskDanger, ""},
	{"PATCH", "/proxy_backend/**", RiskDanger, ""},
	{"DELETE", "/proxy_backend/**", RiskDanger, ""},
	{"GET", "/reverse_proxy_backend/**", RiskRead, ""},
	{"POST", "/reverse_proxy_backend/**", RiskDanger, ""},
	{"PATCH", "/reverse_proxy_backend/**", RiskDanger, ""},
	{"DELETE", "/reverse_proxy_backend/**", RiskDanger, ""},
	{"GET", "/api/shaper/**", RiskRead, ""},
	{"POST", "/api/shaper/**", RiskDanger, "вне scope миграции правил"},
	{"PATCH", "/api/shaper/**", RiskDanger, ""},
	{"DELETE", "/api/shaper/**", RiskDanger, ""},
}

// SecretOps — детерминированный список методов, которые нельзя читать.
func SecretOps() []Op { return byRisk(RiskSecret) }

// DangerousOps — детерминированный список запрещённых к вызову методов.
func DangerousOps() []Op { return byRisk(RiskDanger) }

// WritableOps — что агент может изменить при IDECO_APPLY=1.
func WritableOps() []Op {
	out := make([]Op, 0, 64)
	for _, o := range ops {
		if o.Risk == RiskWrite || o.Risk == RiskDelete {
			out = append(out, o)
		}
	}
	sortOps(out)
	return out
}

func byRisk(r Risk) []Op {
	out := make([]Op, 0, 64)
	for _, o := range ops {
		if o.Risk == r {
			out = append(out, o)
		}
	}
	sortOps(out)
	return out
}

func sortOps(a []Op) {
	sort.Slice(a, func(i, j int) bool {
		if a[i].Method != a[j].Method {
			return a[i].Method < a[j].Method
		}
		return a[i].Pattern < a[j].Pattern
	})
}