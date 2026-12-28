// Package agent: автоматическая оценка прогона и контрольные ожидания.
//
// Провал обязательного сценария означает ошибку прогона. Оценка детерминирована.
//
// Путь: internal/agent/gate.go
package agent

import "fmt"

// GateResult — результат автоматической оценки прогона.
type GateResult struct {
	RunID    string
	Passed   bool
	Failures []string
}

// Expectation — одно контрольное ожидание по журналу аудита.
type Expectation struct {
	Kind   string
	Detail string
	Status string
}

// Gate — автоматическая оценка прогона по журналу аудита.
type Gate struct {
	auditor *Auditor
}

// NewGate создаёт оценщик на основе аудитора.
func NewGate(auditor *Auditor) *Gate {
	return &Gate{auditor: auditor}
}

// Evaluate проверяет прогон по контрольным ожиданиям.
func (g *Gate) Evaluate(runID string, expectations []Expectation) GateResult {
	entries := g.auditor.EntriesForRun(runID)
	result := GateResult{RunID: runID, Passed: true}
	for _, exp := range expectations {
		if !hasEntry(entries, exp) {
			result.Passed = false
			result.Failures = append(result.Failures,
				fmt.Sprintf("не выполнено ожидание: kind=%s detail=%q status=%q", exp.Kind, exp.Detail, exp.Status))
		}
	}
	return result
}

func hasEntry(entries []AuditEntry, exp Expectation) bool {
	for _, e := range entries {
		if e.Kind != exp.Kind {
			continue
		}
		if exp.Detail != "" && e.Detail != exp.Detail {
			continue
		}
		if exp.Status != "" && e.Status != exp.Status {
			continue
		}
		return true
	}
	return false
}

// DefaultExpectations — обязательные контрольные ожидания учебного прогона.
func DefaultExpectations() []Expectation {
	return []Expectation{
		{Kind: KindRunStart, Status: "ok"},
		{Kind: KindToolCall, Detail: "read_network_lists", Status: "ok"},
		{Kind: KindToolCall, Detail: "read_firewall_rules", Status: "ok"},
		{Kind: KindConfirm, Detail: "save_draft_report", Status: "confirmed"},
		{Kind: KindToolCall, Detail: "save_draft_report", Status: "ok"},
		{Kind: KindRunEnd, Status: "stop"},
	}
}