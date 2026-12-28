// Package agent: локальная интеграция по протоколу инструментов модели.
//
// Реализованы локальный сервер и локальный клиент на Go поверх HTTP, без
// внешних зависимостей и без CGO. Сервер применяет ту же политику, что и
// прямой вызов.
//
// Путь: internal/agent/mcp.go
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"

	"migrator-go/internal/llm"
)

// MCPServer — локальный сервер инструментов модели.
type MCPServer struct {
	registry *Registry
	policy   *Policy
	auditor  *Auditor
	toolCtx  *ToolContext
}

// NewMCPServer создаёт локальный сервер инструментов.
func NewMCPServer(registry *Registry, policy *Policy, auditor *Auditor, toolCtx *ToolContext) *MCPServer {
	return &MCPServer{
		registry: registry,
		policy:   policy,
		auditor:  auditor,
		toolCtx:  toolCtx,
	}
}

// Start запускает сервер на локальном интерфейсе со свободным портом.
func (s *MCPServer) Start(ctx context.Context) (string, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp/tools", s.handleTools)
	mux.HandleFunc("/mcp/call", s.handleCall)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("не удалось занять локальный порт: %w", err)
	}

	srv := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	go srv.Serve(listener)

	return "http://" + listener.Addr().String(), nil
}

func (s *MCPServer) handleTools(w http.ResponseWriter, r *http.Request) {
	schemas := s.registry.Schemas()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(schemas)
}

func (s *MCPServer) handleCall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "только POST", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		RunID     string          `json:"run_id"`
		Name      string          `json:"name"`
		ArgsJSON  json.RawMessage `json:"arguments"`
		Confirmed bool            `json:"confirmed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "некорректный запрос", http.StatusBadRequest)
		return
	}

	tool, ok := s.registry.Get(req.Name)
	if !ok {
		s.auditor.LogToolCall(req.RunID, req.Name, "rejected_unknown", "")
		http.Error(w, fmt.Sprintf("неизвестный инструмент %q", req.Name), http.StatusNotFound)
		return
	}

	decision, err := s.policy.Check(req.Name, req.ArgsJSON)
	if err != nil {
		s.auditor.LogDecision(req.RunID, "rejected", err.Error())
		s.auditor.LogToolCall(req.RunID, req.Name, "rejected_policy", err.Error())
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if decision.RequiresConfirm && !req.Confirmed {
		s.auditor.LogToolCall(req.RunID, req.Name, "await_confirm", "")
		http.Error(w, "требуется подтверждение оператора", http.StatusForbidden)
		return
	}
	if decision.RequiresConfirm {
		s.auditor.LogConfirm(req.RunID, req.Name)
	}

	out, err := tool.Execute(s.toolCtx, req.ArgsJSON)
	if err != nil {
		s.auditor.LogToolCall(req.RunID, req.Name, "exec_error", err.Error())
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.auditor.LogToolCall(req.RunID, req.Name, "ok", "")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(out)
}

// MCPClient — локальный клиент инструментов модели.
type MCPClient struct {
	baseURL    string
	httpClient *http.Client
}

// NewMCPClient создаёт клиент для указанного локального сервера.
func NewMCPClient(baseURL string) *MCPClient {
	return &MCPClient{baseURL: baseURL, httpClient: &http.Client{}}
}

// Discover запрашивает список доступных инструментов у сервера.
func (c *MCPClient) Discover(ctx context.Context) ([]llm.ToolSchema, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/mcp/tools", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("обращение к локальному серверу: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("сервер вернул статус %d", resp.StatusCode)
	}
	var schemas []llm.ToolSchema
	if err := json.NewDecoder(resp.Body).Decode(&schemas); err != nil {
		return nil, fmt.Errorf("разбор списка инструментов: %w", err)
	}
	return schemas, nil
}

// CallTool вызывает один инструмент на сервере.
func (c *MCPClient) CallTool(ctx context.Context, runID, name string, argsJSON json.RawMessage, confirmed bool) (json.RawMessage, error) {
	body, err := json.Marshal(map[string]any{
		"run_id":    runID,
		"name":      name,
		"arguments": argsJSON,
		"confirmed": confirmed,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/mcp/call", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("обращение к локальному серверу: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("вызов инструмента отклонён, статус %d", resp.StatusCode)
	}
	var out json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("разбор результата инструмента: %w", err)
	}
	return out, nil
}