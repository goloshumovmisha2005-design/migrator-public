// Package evtstream: итоговый отчёт анализа событий ИБ.
//
// Путь: internal/evtstream/report.go
package evtstream

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Report — итоговый отчёт анализа.
type Report struct {
	Stats      InputStats     `json:"stats"`
	Findings   []Finding      `json:"findings"`
	ByRule     map[string]int `json:"by_rule"`
	BySeverity map[string]int `json:"by_severity"`
}

// NewReport создаёт пустой отчёт с инициализированными группировками.
func NewReport() *Report {
	return &Report{
		ByRule:     make(map[string]int),
		BySeverity: make(map[string]int),
	}
}

// AddFinding добавляет срабатывание и обновляет группировки.
func (r *Report) AddFinding(f Finding) {
	r.Findings = append(r.Findings, f)
	r.ByRule[f.Rule]++
	r.BySeverity[f.Severity]++
}

// Sort упорядочивает срабатывания для детерминированного вывода.
func (r *Report) Sort() {
	sort.Slice(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		return a.Summary < b.Summary
	})
}

// HasHigh возвращает, есть ли срабатывания высокой серьёзности.
func (r *Report) HasHigh() bool {
	return r.BySeverity["high"] > 0
}

// Marshal сериализует отчёт в форматированный JSON.
func (r *Report) Marshal() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// RenderText строит человекочитаемую сводку отчёта.
func (r *Report) RenderText() string {
	var sb strings.Builder
	sb.WriteString("ОТЧЁТ АНАЛИЗА СОБЫТИЙ ИБ\n")
	sb.WriteString(fmt.Sprintf("принято:        %d\n", r.Stats.Accepted))
	sb.WriteString(fmt.Sprintf("недопустимых:   %d\n", r.Stats.Rejected))
	sb.WriteString(fmt.Sprintf("дублей:         %d\n", r.Stats.RejectedDup))
	sb.WriteString(fmt.Sprintf("запоздавших:    %d\n", r.Stats.RejectedLate))
	sb.WriteString(fmt.Sprintf("срабатываний:   %d\n", len(r.Findings)))

	ruleNames := make([]string, 0, len(r.ByRule))
	for name := range r.ByRule {
		ruleNames = append(ruleNames, name)
	}
	sort.Strings(ruleNames)
	for _, name := range ruleNames {
		sb.WriteString(fmt.Sprintf("  правило %-16s %d\n", name, r.ByRule[name]))
	}

	sevNames := make([]string, 0, len(r.BySeverity))
	for name := range r.BySeverity {
		sevNames = append(sevNames, name)
	}
	sort.Strings(sevNames)
	for _, name := range sevNames {
		sb.WriteString(fmt.Sprintf("  серьёзность %-12s %d\n", name, r.BySeverity[name]))
	}

	if r.HasHigh() {
		sb.WriteString("статус: ОБНАРУЖЕНЫ СОБЫТИЯ ВЫСОКОЙ СЕРЬЁЗНОСТИ\n")
	} else {
		sb.WriteString("статус: высокой серьёзности не обнаружено\n")
	}
	return sb.String()
}