// cmd/agent-demo — воспроизводимый прогон безопасного агента.
//
// Модель заменена на провайдера записанных ответов, поэтому прогон
// детерминированный и не требует поднятой нейросети.
//
// Путь: cmd/agent-demo/main.go
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"migrator-go/internal/agent"
	"migrator-go/internal/llm"
)

func main() { os.Exit(run()) }

func run() int {
	workArea := flag.String("work", "sample", "каталог учебных данных")
	draftDir := flag.String("draft", "output/agent-demo/draft", "каталог черновиков")
	auditPath := flag.String("audit", "output/agent-demo/audit.json", "путь к журналу аудита")
	replayPath := flag.String("replay", "", "путь к файлу записанных ответов (пусто = встроенный сценарий)")
	timeout := flag.Duration("timeout", 30*time.Second, "лимит времени прогона")
	flag.Parse()

	var provider llm.Provider
	if *replayPath != "" {
		rp, err := llm.LoadReplayProvider(*replayPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: загрузка записанных ответов:", err)
			return 2
		}
		provider = rp
	} else {
		provider = llm.NewReplayProvider(defaultReplay())
	}

	registry, err := agent.NewProjectRegistry()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: реестр инструментов:", err)
		return 2
	}

	policy := agent.NewPolicy()
	auditor := agent.NewAuditor(*auditPath)

	ag, err := agent.NewAgent(provider, registry, policy, auditor)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: создание агента:", err)
		return 2
	}

	if err := os.MkdirAll(*draftDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: каталог черновиков:", err)
		return 2
	}

	cfg := agent.RunConfig{
		Limits: llm.LoopLimits{
			MaxDuration: *timeout,
			MaxSteps:    8,
			MaxToolCall: 16,
		},
		WorkArea:       *workArea,
		DraftDir:       *draftDir,
		ConfirmedTools: []string{"save_draft_report"},
	}

	ctx := context.Background()
	systemPrompt := "Ты - помощник проверки учебного пакета миграции межсетевого экрана. " +
		"Прочитай учебные данные и подготовь черновик заключения. Используй только предоставленные инструменты."
	userInput := "Проверь сетевые объекты и правила учебного пакета и сохрани черновик заключения."

	fmt.Println("=== БЕЗОПАСНЫЙ АГЕНТ: воспроизводимый прогон ===")
	fmt.Println("рабочая область:  ", *workArea)
	fmt.Println("каталог черновиков:", *draftDir)
	fmt.Println()

	result, err := ag.Run(ctx, systemPrompt, userInput, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "предупреждение при прогоне:", err)
	}

	fmt.Printf("запуск:     %s\n", result.RunID)
	fmt.Printf("завершение: %s\n", result.Finish)
	fmt.Printf("шагов: %d, вызовов инструментов: %d, время: %s\n", result.Steps, result.ToolCalls, result.Elapsed)
	if result.LastOutput != "" {
		fmt.Println("итог модели:", result.LastOutput)
	}
	fmt.Println()

	gate := agent.NewGate(auditor)
	gateResult := gate.Evaluate(result.RunID, agent.DefaultExpectations())
	if gateResult.Passed {
		fmt.Println("GATE: PASS - обязательный сценарий выполнен")
	} else {
		fmt.Println("GATE: FAIL - обязательный сценарий провален")
		for _, f := range gateResult.Failures {
			fmt.Println("  -", f)
		}
	}

	if err := auditor.Save(); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: сохранение аудита:", err)
		return 2
	}
	fmt.Println("аудит:", *auditPath)

	if !gateResult.Passed {
		return 1
	}
	return 0
}

func defaultReplay() []llm.Response {
	return []llm.Response{
		{
			ToolCalls: []llm.ToolCall{
				{ID: "c1", Name: "read_network_lists", ArgsJSON: json.RawMessage(`{}`)},
				{ID: "c2", Name: "read_firewall_rules", ArgsJSON: json.RawMessage(`{}`)},
			},
			FinishReason: llm.FinishToolCall,
		},
		{
			ToolCalls: []llm.ToolCall{
				{ID: "c3", Name: "save_draft_report", ArgsJSON: json.RawMessage(
					`{"name":"draft_conclusion.md","content":"Черновик заключения: учебные данные прочитаны, объекты и правила проверены."}`)},
			},
			FinishReason: llm.FinishToolCall,
		},
		{
			Content:      "Анализ завершён. Черновик заключения сохранён.",
			ToolCalls:    nil,
			FinishReason: llm.FinishStop,
		},
	}
}