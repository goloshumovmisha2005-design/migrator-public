// Package agent: ограниченный агентный цикл безопасной автоматизации.
//
// Цикл отделяет провайдера от принятия решений и исполнения. Время, число
// шагов и число вызовов инструментов ограничены. Все события одного запуска
// связаны одним идентификатором.
//
// Путь: internal/agent/loop.go
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"migrator-go/internal/llm"
)

// Agent — безопасный агент автоматизации.
type Agent struct {
	provider llm.Provider
	registry *Registry
	policy   *Policy
	auditor  *Auditor
}

// NewAgent создаёт агента из готовых зависимостей.
func NewAgent(provider llm.Provider, registry *Registry, policy *Policy, auditor *Auditor) (*Agent, error) {
	if provider == nil {
		return nil, fmt.Errorf("не задан провайдер")
	}
	if registry == nil {
		return nil, fmt.Errorf("не задан реестр инструментов")
	}
	if policy == nil {
		return nil, fmt.Errorf("не задана политика")
	}
	if auditor == nil {
		return nil, fmt.Errorf("не задан аудит")
	}
	return &Agent{
		provider: provider,
		registry: registry,
		policy:   policy,
		auditor:  auditor,
	}, nil
}

// RunConfig — конфигурация одного запуска агента.
type RunConfig struct {
	Limits         llm.LoopLimits
	WorkArea       string
	DraftDir       string
	ConfirmedTools []string
}

// RunResult — результат одного запуска агента.
type RunResult struct {
	RunID      string
	Finish     llm.FinishReason
	Steps      int
	ToolCalls  int
	LastOutput string
	Elapsed    time.Duration
}

// Run выполняет один ограниченный запуск агента.
func (a *Agent) Run(ctx context.Context, systemPrompt, userInput string, cfg RunConfig) (RunResult, error) {
	runID := newRunID()
	limits := cfg.Limits
	if limits.MaxDuration <= 0 {
		limits = llm.DefaultLoopLimits()
	}

	ctx, cancel := context.WithTimeout(ctx, limits.MaxDuration)
	defer cancel()

	result := RunResult{RunID: runID}
	start := time.Now()
	toolCtx := &ToolContext{WorkArea: cfg.WorkArea, DraftDir: cfg.DraftDir}

	messages := []llm.Message{
		{Role: llm.RoleSystem, Content: systemPrompt},
		{Role: llm.RoleUser, Content: userInput},
	}

	a.auditor.LogRunStart(runID)

	for step := 0; step < limits.MaxSteps; step++ {
		result.Steps = step + 1

		if err := ctx.Err(); err != nil {
			result.Finish = llm.FinishCancelled
			result.Elapsed = time.Since(start)
			a.auditor.LogRunEnd(runID, "cancelled", result.Steps)
			return result, nil
		}

		req := llm.Request{
			Messages: messages,
			Tools:    a.registry.Schemas(),
		}
		resp, err := a.provider.Complete(ctx, req)
		if err != nil {
			result.Finish = llm.FinishError
			result.Elapsed = time.Since(start)
			a.auditor.LogRunEnd(runID, "provider_error", result.Steps)
			return result, fmt.Errorf("провайдер на шаге %d: %w", result.Steps, err)
		}

		if len(resp.ToolCalls) == 0 {
			result.LastOutput = resp.Content
			result.Finish = resp.FinishReason
			if result.Finish == "" {
				result.Finish = llm.FinishStop
			}
			result.Elapsed = time.Since(start)
			a.auditor.LogRunEnd(runID, string(result.Finish), result.Steps)
			return result, nil
		}

		messages = append(messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Content})

		for _, call := range resp.ToolCalls {
			result.ToolCalls++
			if result.ToolCalls > limits.MaxToolCall {
				result.Finish = llm.FinishLimit
				result.Elapsed = time.Since(start)
				a.auditor.LogRunEnd(runID, "tool_limit", result.Steps)
				return result, fmt.Errorf("исчерпан лимит вызовов инструментов %d", limits.MaxToolCall)
			}

			out, err := a.dispatchTool(runID, toolCtx, call, cfg.ConfirmedTools)
			if err != nil {
				errMsg, _ := json.Marshal(map[string]string{"error": err.Error()})
				messages = append(messages, llm.Message{
					Role: llm.RoleTool, Content: string(errMsg), ToolID: call.ID,
				})
				continue
			}
			messages = append(messages, llm.Message{
				Role: llm.RoleTool, Content: string(out), ToolID: call.ID,
			})
		}
	}

	result.Finish = llm.FinishLimit
	result.Elapsed = time.Since(start)
	a.auditor.LogRunEnd(runID, "step_limit", result.Steps)
	return result, nil
}

func (a *Agent) dispatchTool(runID string, toolCtx *ToolContext, call llm.ToolCall, confirmed []string) (json.RawMessage, error) {
	tool, ok := a.registry.Get(call.Name)
	if !ok {
		a.auditor.LogToolCall(runID, call.Name, "rejected_unknown", "")
		return nil, fmt.Errorf("неизвестный инструмент %q", call.Name)
	}

	decision, err := a.policy.Check(call.Name, call.ArgsJSON)
	if err != nil {
		a.auditor.LogDecision(runID, "rejected", err.Error())
		a.auditor.LogToolCall(runID, call.Name, "rejected_policy", err.Error())
		return nil, fmt.Errorf("политика отклонила вызов %q: %w", call.Name, err)
	}
	if decision.RequiresConfirm && !isConfirmed(call.Name, confirmed) {
		a.auditor.LogToolCall(runID, call.Name, "await_confirm", "")
		return nil, fmt.Errorf("инструмент %q требует подтверждения оператора для этого запуска", call.Name)
	}
	if decision.RequiresConfirm {
		a.auditor.LogConfirm(runID, call.Name)
	}

	out, err := tool.Execute(toolCtx, call.ArgsJSON)
	if err != nil {
		a.auditor.LogToolCall(runID, call.Name, "exec_error", err.Error())
		return nil, err
	}
	a.auditor.LogToolCall(runID, call.Name, "ok", "")
	return out, nil
}

func isConfirmed(name string, confirmed []string) bool {
	for _, c := range confirmed {
		if c == name {
			return true
		}
	}
	return false
}

func newRunID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("run-%d", time.Now().UnixNano())
	}
	return "run-" + hex.EncodeToString(b)
}