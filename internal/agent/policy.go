// Package agent: политика проверки вызовов инструментов.
//
// Политика решает, разрешён ли вызов инструмента и требуется ли подтверждение
// оператора. Она не зависит от способа вызова: проверка одинаково работает
// при прямом вызове и при вызове через MCP.
//
// Путь: internal/agent/policy.go
package agent

import (
	"encoding/json"
	"fmt"
)

// Decision — решение политики по одному вызову инструмента.
type Decision struct {
	Allowed         bool
	RequiresConfirm bool
	Reason          string
}

// Policy — политика проверки вызовов инструментов.
type Policy struct {
	confirmRequired map[string]bool
}

// NewPolicy создаёт политику с требованиями проекта.
func NewPolicy() *Policy {
	return &Policy{
		confirmRequired: map[string]bool{
			"save_draft_report": true,
		},
	}
}

// Check проверяет вызов инструмента и возвращает решение.
func (p *Policy) Check(name string, argsJSON json.RawMessage) (Decision, error) {
	if name == "" {
		return Decision{Allowed: false, Reason: "пустое имя инструмента"},
			fmt.Errorf("пустое имя инструмента")
	}
	if len(argsJSON) > 0 && !json.Valid(argsJSON) {
		return Decision{Allowed: false, Reason: "аргументы не являются корректным JSON"},
			fmt.Errorf("аргументы инструмента %q не являются корректным JSON", name)
	}

	d := Decision{Allowed: true}
	if p.confirmRequired[name] {
		d.RequiresConfirm = true
		d.Reason = "инструмент записи требует подтверждения оператора"
	}
	return d, nil
}

// RequiresConfirm возвращает, требует ли инструмент подтверждения.
func (p *Policy) RequiresConfirm(name string) bool {
	return p.confirmRequired[name]
}