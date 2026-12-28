// Package agent: аудит прогонов агента.
//
// Аудит связывает шаги, вызовы инструментов, решения политики и подтверждения
// одним идентификатором запуска. Секреты в аудит не попадают.
//
// Путь: internal/agent/audit.go
package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	KindRunStart = "run_start"
	KindRunEnd   = "run_end"
	KindToolCall = "tool_call"
	KindDecision = "decision"
	KindConfirm  = "confirm"
)

// AuditEntry — одна запись аудита.
type AuditEntry struct {
	RunID  string `json:"run_id"`
	Time   string `json:"time"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
	Status string `json:"status"`
}

// Auditor — журнал аудита прогонов агента. Потокобезопасен.
type Auditor struct {
	mu      sync.Mutex
	entries []AuditEntry
	outPath string
}

// NewAuditor создаёт аудитор. Если outPath задан, Save запишет журнал в файл.
func NewAuditor(outPath string) *Auditor {
	return &Auditor{outPath: outPath}
}

func (a *Auditor) add(runID, kind, detail, status string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, AuditEntry{
		RunID:  runID,
		Time:   time.Now().UTC().Format(time.RFC3339),
		Kind:   kind,
		Detail: detail,
		Status: status,
	})
}

func (a *Auditor) LogRunStart(runID string) {
	a.add(runID, KindRunStart, "запуск агента", "ok")
}

func (a *Auditor) LogRunEnd(runID, status string, steps int) {
	a.add(runID, KindRunEnd, fmt.Sprintf("шагов=%d", steps), status)
}

func (a *Auditor) LogToolCall(runID, toolName, status, detail string) {
	a.add(runID, KindToolCall, toolName, status)
	if detail != "" {
		a.add(runID, KindToolCall, detail, status)
	}
}

func (a *Auditor) LogDecision(runID, decision, reason string) {
	a.add(runID, KindDecision, reason, decision)
}

func (a *Auditor) LogConfirm(runID, toolName string) {
	a.add(runID, KindConfirm, toolName, "confirmed")
}

// Entries возвращает копию записей аудита.
func (a *Auditor) Entries() []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AuditEntry, len(a.entries))
	copy(out, a.entries)
	return out
}

// EntriesForRun возвращает записи одного запуска по идентификатору.
func (a *Auditor) EntriesForRun(runID string) []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []AuditEntry
	for _, e := range a.entries {
		if e.RunID == runID {
			out = append(out, e)
		}
	}
	return out
}

// Save записывает журнал аудита в файл как массив записей.
func (a *Auditor) Save() error {
	if a.outPath == "" {
		return nil
	}
	a.mu.Lock()
	data, err := json.MarshalIndent(a.entries, "", "  ")
	a.mu.Unlock()
	if err != nil {
		return fmt.Errorf("сериализация аудита: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(a.outPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(a.outPath, append(data, '\n'), 0o644)
}