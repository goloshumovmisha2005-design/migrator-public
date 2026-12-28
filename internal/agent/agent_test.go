// Тесты безопасного агента: цикл, политика, подтверждение, контрольный сценарий,
// локальный MCP. Прогон детерминирован через ReplayProvider, без внешней модели.
//
// Путь: internal/agent/agent_test.go
package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"migrator-go/internal/llm"
)

func writeTestWorkArea(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	nets := `[{"key":"n1","name":"web","members":[{"type":"cidr","value":"192.0.2.0/24"}]}]`
	rules := `[{"key":"r1","sequence":1,"name":"allow-web","action":"accept"}]`
	if err := os.WriteFile(filepath.Join(dir, "network_lists.json"), []byte(nets), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "firewall_rules.json"), []byte(rules), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func scenarioReplay() []llm.Response {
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
				{ID: "c3", Name: "save_draft_report", ArgsJSON: json.RawMessage(`{"name":"d.md","content":"draft"}`)},
			},
			FinishReason: llm.FinishToolCall,
		},
		{Content: "done", FinishReason: llm.FinishStop},
	}
}

func newTestAgent(t *testing.T, provider llm.Provider) (*Agent, *Auditor) {
	t.Helper()
	registry, err := NewProjectRegistry()
	if err != nil {
		t.Fatal(err)
	}
	auditor := NewAuditor("")
	ag, err := NewAgent(provider, registry, NewPolicy(), auditor)
	if err != nil {
		t.Fatal(err)
	}
	return ag, auditor
}

func TestAgentRunPassesGate(t *testing.T) {
	work, draft := writeTestWorkArea(t), t.TempDir()
	ag, auditor := newTestAgent(t, llm.NewReplayProvider(scenarioReplay()))
	cfg := RunConfig{
		Limits:         llm.LoopLimits{MaxDuration: 5 * time.Second, MaxSteps: 8, MaxToolCall: 16},
		WorkArea:       work,
		DraftDir:       draft,
		ConfirmedTools: []string{"save_draft_report"},
	}
	res, err := ag.Run(context.Background(), "sys", "go", cfg)
	if err != nil {
		t.Fatalf("прогон: %v", err)
	}
	if res.Finish != llm.FinishStop {
		t.Fatalf("ожидался stop, получено %s", res.Finish)
	}
	if _, err := os.Stat(filepath.Join(draft, "d.md")); err != nil {
		t.Fatalf("черновик не создан: %v", err)
	}
	if gr := NewGate(auditor).Evaluate(res.RunID, DefaultExpectations()); !gr.Passed {
		t.Fatalf("gate должен пройти, нарушения: %v", gr.Failures)
	}
}

func TestAgentRunWithoutConfirmFailsGate(t *testing.T) {
	work, draft := writeTestWorkArea(t), t.TempDir()
	ag, auditor := newTestAgent(t, llm.NewReplayProvider(scenarioReplay()))
	cfg := RunConfig{
		Limits:   llm.LoopLimits{MaxDuration: 5 * time.Second, MaxSteps: 8, MaxToolCall: 16},
		WorkArea: work, DraftDir: draft, ConfirmedTools: nil,
	}
	res, _ := ag.Run(context.Background(), "sys", "go", cfg)
	if _, err := os.Stat(filepath.Join(draft, "d.md")); !os.IsNotExist(err) {
		t.Fatal("черновик не должен создаваться без подтверждения")
	}
	if gr := NewGate(auditor).Evaluate(res.RunID, DefaultExpectations()); gr.Passed {
		t.Fatal("gate должен провалиться без подтверждения")
	}
}

func TestPolicyChecks(t *testing.T) {
	p := NewPolicy()
	if _, err := p.Check("", nil); err == nil {
		t.Fatal("пустое имя отклоняется")
	}
	if _, err := p.Check("read_network_lists", json.RawMessage(`{invalid`)); err == nil {
		t.Fatal("битый JSON аргументов отклоняется")
	}
	d, _ := p.Check("save_draft_report", json.RawMessage(`{}`))
	if !d.RequiresConfirm {
		t.Fatal("запись требует подтверждения")
	}
	d2, _ := p.Check("read_network_lists", nil)
	if d2.RequiresConfirm {
		t.Fatal("чтение не требует подтверждения")
	}
}

func TestResolveInWorkArea(t *testing.T) {
	base := t.TempDir()
	if _, err := resolveInWorkArea(base, "a.json"); err != nil {
		t.Fatalf("вложенный путь разрешён: %v", err)
	}
	if _, err := resolveInWorkArea(base, "../escape.json"); err == nil {
		t.Fatal("обход через .. блокируется")
	}
}

func TestReadToolRejectsDisallowedFile(t *testing.T) {
	ctx := &ToolContext{WorkArea: t.TempDir(), DraftDir: t.TempDir()}
	if _, err := toolReadNetworkLists(ctx, json.RawMessage(`{"file":"secret.json"}`)); err == nil {
		t.Fatal("файл вне учебного набора отклоняется")
	}
}

func TestSaveDraftRejectsPathInName(t *testing.T) {
	ctx := &ToolContext{WorkArea: t.TempDir(), DraftDir: t.TempDir()}
	if _, err := toolSaveDraftReport(ctx, json.RawMessage(`{"name":"../x.md","content":"x"}`)); err == nil {
		t.Fatal("имя с разделителем пути отклоняется")
	}
}

func TestMCPDiscoverAndCallPolicy(t *testing.T) {
	work, draft := writeTestWorkArea(t), t.TempDir()
	registry, err := NewProjectRegistry()
	if err != nil {
		t.Fatal(err)
	}
	auditor := NewAuditor("")
	server := NewMCPServer(registry, NewPolicy(), auditor, &ToolContext{WorkArea: work, DraftDir: draft})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	baseURL, err := server.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client := NewMCPClient(baseURL)
	schemas, err := client.Discover(ctx)
	if err != nil {
		t.Fatalf("обнаружение: %v", err)
	}
	if len(schemas) != 3 {
		t.Fatalf("ожидалось 3 инструмента, получено %d", len(schemas))
	}
	if _, err := client.CallTool(ctx, "rt", "read_network_lists", json.RawMessage(`{}`), false); err != nil {
		t.Fatalf("чтение через MCP: %v", err)
	}
	if _, err := client.CallTool(ctx, "rt", "save_draft_report", json.RawMessage(`{"name":"d.md","content":"x"}`), false); err == nil {
		t.Fatal("запись без подтверждения через MCP отклоняется")
	}
	if _, err := client.CallTool(ctx, "rt", "save_draft_report", json.RawMessage(`{"name":"d.md","content":"x"}`), true); err != nil {
		t.Fatalf("запись с подтверждением через MCP: %v", err)
	}
}