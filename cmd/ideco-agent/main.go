// cmd/ideco-agent/main.go
// Исполнитель плана: план → бэкап-гейт → объекты → правила FW.
// Инварианты плана, хеш и резолвинг ссылок вынесены в internal/plan.
// Правила создаются ТОЛЬКО с enabled=false; идемпотентность — по маркеру
// в comment; до первой записи требуется подтверждённый локальный бэкап.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"migrator-go/internal/ideco"
	"migrator-go/internal/plan"
)

type agentReport struct {
	Plan           string   `json:"plan"`
	PlanHash       string   `json:"plan_hash"`
	DryRun         bool     `json:"dry_run"`
	BackupID       string   `json:"backup_id,omitempty"`
	ObjectsCreated []string `json:"objects_created"`
	RulesCreated   []string `json:"rules_created"`
	ObjectsSkipped int      `json:"objects_skipped"`
	RulesSkipped   int      `json:"rules_skipped"`
	Warnings       []string `json:"warnings"`
}

func main() { os.Exit(run()) }

func run() int {
	planPath := flag.String("plan", "", "путь к плану JSON (обязательно)")
	apply := flag.Bool("apply", false, "выполнить запись (нужен также IDECO_APPLY=1)")
	one := flag.Bool("one", false, "с --apply: только первый невыполненный элемент")
	flag.Parse()
	if *planPath == "" {
		fmt.Println("PLAN: укажи -plan <файл>")
		return 2
	}
	cfg, err := ideco.LoadConfig()
	if err != nil {
		fmt.Println("CONFIG:", err)
		return 2
	}
	f, planHash, err := plan.Load(*planPath)
	if err != nil {
		fmt.Println("PLAN:", err)
		return 2
	}
	c, err := ideco.New(cfg)
	if err != nil {
		fmt.Println("CLIENT:", err)
		return 2
	}
	if err := c.Login(); err != nil {
		fmt.Println("LOGIN:", err)
		return 2
	}
	defer c.Logout()

	if err := preflight(c, cfg.Login); err != nil {
		fmt.Println("PREFLIGHT:", err)
		return 2
	}
	existingObjects, err := indexByMarker(c, plan.ObjectPaths(f))
	if err != nil {
		fmt.Println("STATE:", err)
		return 2
	}
	existingRules, err := indexRules(c, plan.RuleTables(f))
	if err != nil {
		fmt.Println("STATE:", err)
		return 2
	}
	if err := plan.ValidateRefs(f, existingObjects); err != nil {
		fmt.Println("REFS:", err)
		return 2
	}

	willWrite := *apply && cfg.Apply
	rep := agentReport{
		Plan: *planPath, PlanHash: planHash, DryRun: !willWrite,
		ObjectsCreated: []string{}, RulesCreated: []string{}, Warnings: []string{},
	}
	var pendingObjects []plan.Object
	for _, o := range f.Objects {
		if _, ok := existingObjects[o.Marker]; ok {
			rep.ObjectsSkipped++
			continue
		}
		pendingObjects = append(pendingObjects, o)
	}
	var pendingRules []plan.Rule
	for _, r := range f.Rules {
		if _, ok := existingRules[r.Marker]; ok {
			rep.RulesSkipped++
			continue
		}
		pendingRules = append(pendingRules, r)
	}
	fmt.Printf("PLAN %s hash=%s ссылок=%d\n", f.Name, planHash[:16], plan.RefCount(f))
	fmt.Printf("объекты: всего %d, на стенде %d, к созданию %d\n",
		len(f.Objects), rep.ObjectsSkipped, len(pendingObjects))
	fmt.Printf("правила: всего %d, на стенде %d, к созданию %d\n",
		len(f.Rules), rep.RulesSkipped, len(pendingRules))

	if !willWrite {
		fmt.Println("DRY RUN: записи не отправлены; для записи нужны -apply и IDECO_APPLY=1")
		return 0
	}
	if *one {
		if len(pendingObjects) > 0 {
			pendingObjects, pendingRules = pendingObjects[:1], nil
		} else if len(pendingRules) > 0 {
			pendingRules = pendingRules[:1]
		}
	}

	gate, err := ideco.EnsureBackup(c, planHash, filepath.Join(cfg.OutDir, "backups"))
	if err != nil {
		fmt.Println("BACKUP GATE:", err)
		return 2
	}
	rep.BackupID = gate.BackupID
	if !gate.FastRestoreAllowed {
		rep.Warnings = append(rep.Warnings, "fast_restore_allowed=false: мгновенный откат недоступен")
	}
	fmt.Printf("BACKUP OK id=%s md5_verified=%t reused=%t path=%s\n",
		gate.BackupID, gate.MD5Verified, gate.Reused, gate.LocalPath)

	resolved := make(map[string]string, len(existingObjects))
	for k, v := range existingObjects {
		resolved[k] = v
	}
	for _, o := range pendingObjects {
		body, err := plan.Resolve(o.Body, resolved)
		if err != nil {
			fmt.Printf("RESOLVE FAIL %s: %v\n", o.Marker, err)
			finish(cfg, rep)
			return 2
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := c.Post(o.Path, body, &out); err != nil {
			fmt.Printf("OBJECT FAIL %s %s: %v\n", o.Path, o.Marker, err)
			finish(cfg, rep)
			return 2
		}
		if err := verifyObject(c, o, out.ID); err != nil {
			fmt.Println("VERIFY FAIL:", err)
			finish(cfg, rep)
			return 2
		}
		resolved[o.Marker] = out.ID
		rep.ObjectsCreated = append(rep.ObjectsCreated, out.ID)
		fmt.Println("OBJECT OK", o.Path, out.ID, o.Marker)
	}

	var createdRuleIDs []string
	for _, r := range pendingRules {
		body, err := plan.Resolve(r.Body, resolved)
		if err != nil {
			fmt.Printf("RESOLVE FAIL %s: %v\n", r.Marker, err)
			finish(cfg, rep)
			return 2
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := c.Post("/firewall/rules/"+r.Table, body, &out); err != nil {
			fmt.Printf("RULE FAIL %s %s: %v\n", r.Table, r.Marker, err)
			finish(cfg, rep)
			return 2
		}
		createdRuleIDs = append(createdRuleIDs, out.ID)
		fmt.Println("RULE OK", r.Table, out.ID, r.Marker)
	}
	if err := verifyRuleOrder(c, plan.RuleTables(f), existingRules, pendingRules); err != nil {
		fmt.Println("ORDER FAIL:", err)
		finish(cfg, rep)
		return 2
	}
	rep.RulesCreated = append(rep.RulesCreated, createdRuleIDs...)
	finish(cfg, rep)
	fmt.Println("DONE: объекты и правила созданы ВЫКЛЮЧЕННЫМИ; включение — только вручную")
	return 0
}

// preflight проверяет редакцию контекста и права ИМЕННО нашей сессии.
func preflight(c *ideco.Client, login string) error {
	var iso struct {
		ContextType string `json:"context_type"`
	}
	if err := c.Get("/system_management/iso-info", nil, &iso); err != nil {
		return err
	}
	if iso.ContextType != "classic" {
		return fmt.Errorf("context_type=%q: спеки classic v23 неприменимы", iso.ContextType)
	}
	var sessions []struct {
		Login      string   `json:"login"`
		Competence []string `json:"competence"`
	}
	if err := c.Get("/monitor_backend/admin_sessions", nil, &sessions); err != nil {
		return err
	}
	found := false
	for _, s := range sessions {
		if s.Login != login {
			continue
		}
		found = true
		for _, cp := range s.Competence {
			if cp == "admin_write" {
				return nil
			}
		}
	}
	if !found {
		return fmt.Errorf("сессия %q не найдена в admin_sessions", login)
	}
	return fmt.Errorf("у сессии %q нет competence admin_write", login)
}

// collectMarkers вытаскивает маркеры из comment. Маркер не содержит пробелов
// (это проверяет plan.Validate), поэтому разбиение по пробелам однозначно.
func collectMarkers(comment string) map[string]bool {
	out := map[string]bool{}
	for _, tok := range strings.Fields(comment) {
		tok = strings.Trim(tok, ",.;")
		if strings.HasPrefix(tok, plan.MarkerPrefix) {
			out[tok] = true
		}
	}
	return out
}

func indexByMarker(c *ideco.Client, paths []string) (map[string]string, error) {
	out := map[string]string{}
	for _, p := range paths {
		var items []map[string]any
		if err := c.Get(p, nil, &items); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for _, it := range items {
			comment, _ := it["comment"].(string)
			id := fmt.Sprint(it["id"])
			for marker := range collectMarkers(comment) {
				if _, dup := out[marker]; dup {
					return nil, fmt.Errorf("%s: несколько объектов с маркером %q", p, marker)
				}
				out[marker] = id
			}
		}
	}
	return out, nil
}

func indexRules(c *ideco.Client, tables []string) (map[string]string, error) {
	out := map[string]string{}
	for _, t := range tables {
		var items []map[string]any
		if err := c.Get("/firewall/rules/"+t, nil, &items); err != nil {
			return nil, fmt.Errorf("%s: %w", t, err)
		}
		for _, it := range items {
			comment, _ := it["comment"].(string)
			id := fmt.Sprint(it["id"])
			for marker := range collectMarkers(comment) {
				if _, dup := out[marker]; dup {
					return nil, fmt.Errorf("%s: несколько правил с маркером %q", t, marker)
				}
				out[marker] = id
			}
		}
	}
	return out, nil
}

func verifyObject(c *ideco.Client, o plan.Object, id string) error {
	var items []map[string]any
	if err := c.Get(o.Path, nil, &items); err != nil {
		return err
	}
	for _, it := range items {
		if fmt.Sprint(it["id"]) == id {
			if comment, _ := it["comment"].(string); strings.Contains(comment, o.Marker) {
				return nil
			}
			return fmt.Errorf("%s id=%s: comment без маркера", o.Path, id)
		}
	}
	return fmt.Errorf("%s id=%s: объект не найден после создания", o.Path, id)
}

// verifyRuleOrder: созданные правила должны идти в таблице в порядке файла.
func verifyRuleOrder(c *ideco.Client, tables []string, existing map[string]string,
	pending []plan.Rule) error {
	if len(pending) == 0 {
		return nil
	}
	for _, t := range tables {
		var items []map[string]any
		if err := c.Get("/firewall/rules/"+t, nil, &items); err != nil {
			return err
		}
		posByID := map[string]int{}
		for i, it := range items {
			posByID[fmt.Sprint(it["id"])] = i
		}
		last := -1
		for _, r := range pending {
			if r.Table != t {
				continue
			}
			id := existing[r.Marker]
			if id == "" {
				for _, it := range items {
					if cm, _ := it["comment"].(string); strings.Contains(cm, r.Marker) {
						id = fmt.Sprint(it["id"])
						break
					}
				}
			}
			if id == "" {
				return fmt.Errorf("%s: правило %s не найдено после создания", t, r.Marker)
			}
			pos, ok := posByID[id]
			if !ok {
				return fmt.Errorf("%s: id=%s отсутствует в таблице", t, id)
			}
			if pos < last {
				return fmt.Errorf("%s: порядок нарушен (позиция %d после %d)", t, pos, last)
			}
			last = pos
		}
	}
	return nil
}

func finish(cfg ideco.Config, rep agentReport) {
	path := filepath.Join(cfg.OutDir, "agent_report.json")
	if err := os.MkdirAll(cfg.OutDir, 0o750); err != nil {
		fmt.Println("REPORT:", err)
		return
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Println("REPORT:", err)
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		fmt.Println("REPORT:", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		fmt.Println("REPORT:", err)
		return
	}
	fmt.Println("report:", path)
}