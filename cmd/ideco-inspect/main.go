// cmd/ideco-inspect/main.go
// Read-only разведка стенда. Ничего не создаёт и не меняет.
// Системные методы (версия, VCE) читаются системным клиентом: в режиме
// префикса /remote/<addr> они могут быть недоступны из контекста.
package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"migrator-go/internal/ideco"
)

type probe struct {
	Path  string `json:"path"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type ruleRef struct {
	ID       string `json:"id"`
	ParentID string `json:"parent_id"`
	Enabled  bool   `json:"enabled"`
	Action   string `json:"action"`
	Comment  string `json:"comment"`
}

func main() { os.Exit(run()) }

func run() int {
	cfg, err := ideco.LoadConfig()
	if err != nil {
		fmt.Println("CONFIG:", err)
		return 2
	}
	snap := map[string]any{"base_url": cfg.BaseURL, "vce_target": cfg.VCEAddr}
	var probes []probe
	var warnings []string

	// --- системный клиент: версия, редакция, контексты ---
	sysCfg := cfg
	sysCfg.VCEAddr = ""
	sys, err := ideco.New(sysCfg)
	if err != nil {
		fmt.Println("CLIENT:", err)
		return 2
	}
	if err := sys.Login(); err != nil {
		fmt.Println("LOGIN(system):", err)
		return 2
	}
	var ver struct {
		Major       int    `json:"major"`
		Minor       int    `json:"minor"`
		Build       int    `json:"build"`
		Kind        string `json:"kind"`
		Product     string `json:"product"`
		ReleaseType string `json:"release_type"`
	}
	if err := sys.Get("/system_management/version", nil, &ver); err != nil {
		sys.Logout()
		fmt.Println("FATAL /system_management/version:", err)
		return 2
	}
	var iso struct {
		IsFSTEK     bool   `json:"is_fstek"`
		Product     string `json:"product"`
		ContextType string `json:"context_type"`
	}
	if err := sys.Get("/system_management/iso-info", nil, &iso); err != nil {
		sys.Logout()
		fmt.Println("FATAL /system_management/iso-info:", err)
		return 2
	}
	snap["version"] = ver
	snap["iso"] = iso
	if iso.ContextType != "classic" {
		sys.Logout()
		fmt.Printf("FATAL: context_type=%q, загруженные спеки относятся к classic (v23)\n", iso.ContextType)
		return 2
	}
	if iso.IsFSTEK {
		warnings = append(warnings, "сборка ФСТЭК: POST /system_management/checksum запрещён политикой агента")
	}
	vces, err := readVCE(sys, cfg.VCEAddr, &probes)
	if err != nil {
		sys.Logout()
		fmt.Println("FATAL VCE:", err)
		return 2
	}
	snap["vce"] = vces
	sys.Logout()

	// --- рабочий клиент: конфигурация и библиотеки ---
	work, err := ideco.New(cfg)
	if err != nil {
		fmt.Println("CLIENT:", err)
		return 2
	}
	if err := work.Login(); err != nil {
		fmt.Println("LOGIN(work):", err)
		return 2
	}
	defer work.Logout()

	collectLicense(work, snap, &probes, &warnings)
	collectCenter(work, snap, &probes, &warnings)
	collectSessions(work, cfg.Login, snap, &probes, &warnings)
	collectUpdates(work, snap, &probes, &warnings)
	collectFirewall(work, snap, &probes, &warnings)
	collectAliases(work, snap, &probes)
	collectAccounts(work, snap, &probes)
	collectBackups(work, snap, &probes)
	var prev struct {
		PreviousVersion *ideco.ProductVersion `json:"previous_version"`
	}
	if try(work, "/system_management/change_sys_root", nil, &prev, &probes) {
		snap["previous_version_available"] = prev.PreviousVersion != nil
	}
	var audit map[string]any
	try(work, "/audit_backend/logs", ideco.ListQuery(1, 0, "date_time", "desc"), &audit, &probes)

	snap["probes"] = probes
	snap["warnings"] = warnings
	snap["envelope"] = map[string]any{
		"never_read":  ideco.SecretOps(),
		"never_write": ideco.DangerousOps(),
		"writable":    len(ideco.WritableOps()),
	}
	if err := writeJSON(filepath.Join(cfg.OutDir, "snapshot.json"), snap); err != nil {
		fmt.Println("WRITE:", err)
		return 2
	}
	fmt.Printf("version=%d.%d.%d kind=%s context=%s fstek=%t\n",
		ver.Major, ver.Minor, ver.Build, ver.Kind, iso.ContextType, iso.IsFSTEK)
	fmt.Printf("vce_contexts=%d target=%q\n", len(vces), cfg.VCEAddr)
	for _, p := range probes {
		if !p.OK {
			fmt.Printf("PROBE FAIL %s: %s\n", p.Path, p.Error)
		}
	}
	for _, w := range warnings {
		fmt.Println("WARN:", w)
	}
	fmt.Println("snapshot:", filepath.Join(cfg.OutDir, "snapshot.json"))
	fmt.Println("NO DEVICE CHANGES MADE")
	return 0
}

func clip(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

func try(c *ideco.Client, path string, q url.Values, out any, probes *[]probe) bool {
	err := c.Get(path, q, out)
	p := probe{Path: path, OK: err == nil}
	if err != nil {
		p.Error = clip(err.Error())
	}
	*probes = append(*probes, p)
	return err == nil
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readVCE(sys *ideco.Client, target string, probes *[]probe) ([]map[string]any, error) {
	var list []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Type    string `json:"type"`
		Enabled bool   `json:"enabled"`
		VLAN    *int   `json:"vlan"`
		Addr    string `json:"virt_mgmt_addr"`
	}
	if !try(sys, "/vce/vces", nil, &list, probes) {
		return nil, fmt.Errorf("не удалось получить список VCE")
	}
	var states []struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	try(sys, "/vce/states", nil, &states, probes)
	st := map[string]string{}
	for _, s := range states {
		st[s.ID] = s.Status
	}
	out := make([]map[string]any, 0, len(list))
	for _, v := range list {
		out = append(out, map[string]any{
			"id": v.ID, "name": v.Name, "type": v.Type, "enabled": v.Enabled,
			"status": st[v.ID], "system_context": v.VLAN == nil,
			"virt_mgmt_addr": v.Addr, "is_target": target != "" && v.Addr == target,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
	if target != "" {
		for _, e := range out {
			if !e["is_target"].(bool) {
				continue
			}
			if !ideco.VCEWritable(e["type"].(string), e["status"].(string)) {
				return out, fmt.Errorf("целевой VCE type=%q status=%q: запись запрещена",
					e["type"], e["status"])
			}
			return out, nil
		}
		return out, fmt.Errorf("VCE с virt_mgmt_addr=%q не найден", target)
	}
	return out, nil
}

func collectLicense(c *ideco.Client, snap map[string]any, probes *[]probe, warn *[]string) {
	var lic struct {
		Registered  bool   `json:"registered"`
		LicenseType string `json:"license_type"`
		Modules     map[string]struct {
			Available bool `json:"available"`
		} `json:"modules"`
	}
	if !try(c, "/license/info", nil, &lic, probes) {
		return
	}
	mods := map[string]bool{}
	for k, v := range lic.Modules {
		mods[k] = v.Available
	}
	snap["license"] = map[string]any{"registered": lic.Registered,
		"license_type": lic.LicenseType, "modules": mods}
	if !lic.Registered {
		*warn = append(*warn, "лицензия не зарегистрирована")
	}
	if !mods["suricata"] {
		*warn = append(*warn, "модуль suricata (IPS) недоступен по лицензии")
	}
}

func collectCenter(c *ideco.Client, snap map[string]any, probes *[]probe, warn *[]string) {
	var cc struct {
		CCServer *string `json:"cc_server"`
		LastSync int64   `json:"last_sync"`
		RootCA   *string `json:"root_ca"`
	}
	if !try(c, "/central_console/settings", nil, &cc, probes) {
		return
	}
	managed := cc.CCServer != nil && strings.TrimSpace(*cc.CCServer) != ""
	snap["center"] = map[string]any{"managed": managed, "last_sync": cc.LastSync,
		"root_ca_present": cc.RootCA != nil}
	if managed {
		*warn = append(*warn, "под управлением Ideco Center: предправила Center (fwd_b) срабатывают раньше локальных")
	}
}

func collectSessions(c *ideco.Client, login string, snap map[string]any, probes *[]probe, warn *[]string) {
	var s []struct {
		Login      string   `json:"login"`
		Competence []string `json:"competence"`
		RoleID     string   `json:"role_id"`
	}
	if !try(c, "/monitor_backend/admin_sessions", nil, &s, probes) {
		return
	}
	ours, write := 0, false
	role := ""
	others := map[string]bool{}
	for _, x := range s {
		if x.Login == login {
			ours++
			role = x.RoleID
			for _, cp := range x.Competence {
				if cp == "admin_write" {
					write = true
				}
			}
			continue
		}
		others[x.Login] = true
	}
	names := make([]string, 0, len(others))
	for k := range others {
		names = append(names, k)
	}
	sort.Strings(names)
	snap["sessions"] = map[string]any{"our_login": login, "our_sessions": ours,
		"our_role_id": role, "admin_write": write,
		"other_sessions": len(s) - ours, "other_logins": names}
	if !write {
		*warn = append(*warn, "у нашей сессии нет competence admin_write")
	}
	if len(names) > 0 {
		*warn = append(*warn, "активны чужие админ-сессии: "+strings.Join(names, ", "))
	}
}

func collectUpdates(c *ideco.Client, snap map[string]any, probes *[]probe, warn *[]string) {
	var st struct {
		Defer   int    `json:"defer"`
		Channel string `json:"channel"`
	}
	try(c, "/sysupdate/settings", nil, &st, probes)
	var up struct {
		IsAvailable bool `json:"is_available"`
	}
	try(c, "/sysupdate/update", nil, &up, probes)
	snap["updates"] = map[string]any{"defer": st.Defer, "channel": st.Channel,
		"update_available": up.IsAvailable}
	if up.IsAvailable && st.Defer != -1 {
		*warn = append(*warn, "доступно обновление и автообновление не отключено: риск прерывания прогона")
	}
}

func collectFirewall(c *ideco.Client, snap map[string]any, probes *[]probe, warn *[]string) {
	var state struct {
		Enabled bool `json:"enabled"`
	}
	try(c, "/firewall/state", nil, &state, probes)
	var settings struct {
		AutoSNAT    bool   `json:"automatic_snat_enabled"`
		LogMode     string `json:"log_mode"`
		InvalidDrop bool   `json:"forward_invalid_drop"`
	}
	try(c, "/firewall/settings", nil, &settings, probes)
	var checks struct {
		BlockTraffic bool `json:"block_traffic"`
	}
	try(c, "/firewall/checks_settings", nil, &checks, probes)
	var status []struct {
		Name   string   `json:"name"`
		Status string   `json:"status"`
		Msg    []string `json:"msg"`
	}
	try(c, "/firewall/status", nil, &status, probes)
	fw := map[string]any{
		"enabled": state.Enabled, "log_mode": settings.LogMode,
		"auto_snat": settings.AutoSNAT, "forward_invalid_drop": settings.InvalidDrop,
		"block_traffic": checks.BlockTraffic, "services": status,
	}
	for _, table := range []string{"forward", "input"} {
		var rules []ruleRef
		if try(c, "/firewall/rules/"+table, nil, &rules, probes) {
			fw[table+"_count"] = len(rules)
			fw[table+"_rules"] = rules // порядок сервера = порядок применения
		}
	}
	snap["firewall"] = fw
	if checks.BlockTraffic {
		*warn = append(*warn, "checks_settings.block_traffic=true: провал проверок блокирует трафик")
	}
	if !state.Enabled {
		*warn = append(*warn, "межсетевой экран выключен (firewall/state.enabled=false)")
	}
}

func collectAliases(c *ideco.Client, snap map[string]any, probes *[]probe) {
	var raw []map[string]any
	if !try(c, "/aliases/all", nil, &raw, probes) {
		return
	}
	byType := map[string]int{}
	refs := make([]map[string]string, 0, len(raw))
	for _, m := range raw {
		id, _ := m["id"].(string)
		typ, _ := m["type"].(string)
		title, _ := m["title"].(string)
		if id == "" {
			continue
		}
		byType[typ]++
		refs = append(refs, map[string]string{"id": id, "type": typ, "title": title})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i]["id"] < refs[j]["id"] })
	snap["aliases"] = map[string]any{"total": len(refs), "by_type": byType, "items": refs}
}

func collectAccounts(c *ideco.Client, snap map[string]any, probes *[]probe) {
	var users []struct {
		DomainType string `json:"domain_type"`
		Enabled    bool   `json:"enabled"`
	}
	if try(c, "/user_backend/users", nil, &users, probes) {
		byDomain := map[string]int{}
		denied := 0
		for _, u := range users {
			byDomain[u.DomainType]++
			if ideco.UserAccessDenied(u.Enabled) {
				denied++
			}
		}
		// PII (login, name, phone_number) в снапшот не попадает.
		snap["users"] = map[string]any{"total": len(users), "by_domain_type": byDomain,
			"access_denied_enabled_true": denied}
	}
	var groups []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		ParentID string `json:"parent_id"`
	}
	if try(c, "/user_backend/groups", nil, &groups, probes) {
		sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })
		snap["groups"] = map[string]any{"total": len(groups), "items": groups}
	}
}

func collectBackups(c *ideco.Client, snap map[string]any, probes *[]probe) {
	var list []ideco.Backup
	if !try(c, "/backup/backups", nil, &list, probes) {
		return
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	fast := 0
	for _, b := range list {
		if b.FastRestoreAllowed {
			fast++
		}
	}
	snap["backups"] = map[string]any{"total": len(list), "fast_restore_allowed": fast}
}