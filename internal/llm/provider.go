// Package llm — подключение локальной нейросети как помощника нормализации.
//
// Принципы:
//   - провайдер отделён от принятия решений и исполнения;
//   - нейросеть работает только ДО нейтрального пакета (границы детерминизма);
//   - вывод провайдера — данные, а не команды: результат валидируется и
//     подтверждается оператором;
//   - секреты и адрес сервера берутся только из переменных окружения.
//
// Путь: internal/llm/provider.go
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// Role участника диалога.
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

// Message — одно сообщение в диалоге.
type Message struct {
	Role    Role   `json:"role"`
	Content string `json:"content"`
	ToolID  string `json:"tool_id,omitempty"`
}

// ToolSchema — формальная схема инструмента.
// Описывает вход и выход, чтобы приложение проверяло аргументы до вызова.
type ToolSchema struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputJSON   any    `json:"input_json"`
	OutputJSON  any    `json:"output_json"`
}

// ToolCall — запрос модели на вызов инструмента.
// Модель предлагает, приложение проверяет и решает.
type ToolCall struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	ArgsJSON json.RawMessage `json:"arguments"`
}

// Request — запрос к провайдеру.
type Request struct {
	Messages  []Message    `json:"messages"`
	Tools     []ToolSchema `json:"tools,omitempty"`
	MaxTokens int          `json:"max_tokens,omitempty"`
}

// FinishReason — причина завершения генерации.
type FinishReason string

const (
	FinishStop      FinishReason = "stop"
	FinishToolCall  FinishReason = "tool_call"
	FinishLimit     FinishReason = "limit"
	FinishCancelled FinishReason = "cancelled"
	FinishError     FinishReason = "error"
)

// Response — ответ провайдера.
type Response struct {
	Content      string       `json:"content"`
	ToolCalls    []ToolCall   `json:"tool_calls,omitempty"`
	FinishReason FinishReason `json:"finish_reason"`
}

// Provider — интерфейс провайдера модели.
// Отделяет источник ответов от логики принятия решений и исполнения.
// Все реализации должны уважать отмену через ctx.
type Provider interface {
	// Complete возвращает один ответ на запрос. Реализация не обязана
	// хранить состояние между вызовами; история передаётся в Request.
	Complete(ctx context.Context, req Request) (Response, error)
	// Name возвращает имя провайдера для журнала и отчёта.
	Name() string
}

// LocalHTTPProvider обращается к локальному серверу модели по HTTP.
// Адрес берётся из окружения, не хардкодится и не попадает в код.
type LocalHTTPProvider struct {
	baseURL    string
	httpClient *http.Client
}

// EnvLLMURL — переменная окружения с адресом локального сервера модели.
// Пример: MIGRATOR_LLM_URL=http://127.0.0.1:11434/v1
const EnvLLMURL = "MIGRATOR_LLM_URL"

// NewLocalHTTPProvider создаёт провайдера из окружения.
// Возвращает ошибку, если адрес не задан: секретов и умолчаний в коде нет.
func NewLocalHTTPProvider(timeout time.Duration) (*LocalHTTPProvider, error) {
	base := os.Getenv(EnvLLMURL)
	if base == "" {
		return nil, fmt.Errorf("не задана переменная окружения %s", EnvLLMURL)
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &LocalHTTPProvider{
		baseURL:    base,
		httpClient: &http.Client{Timeout: timeout},
	}, nil
}

// Name реализует Provider.
func (p *LocalHTTPProvider) Name() string { return "local-http" }

// Complete реализует Provider. Формат тела — OpenAI-совместимый /chat,
// но это соглашение [УТОЧНИТЬ] под конкретный локальный сервер.
func (p *LocalHTTPProvider) Complete(ctx context.Context, req Request) (Response, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return Response{FinishReason: FinishError}, fmt.Errorf("сериализация запроса: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat", bytes.NewReader(body))
	if err != nil {
		return Response{FinishReason: FinishError}, fmt.Errorf("создание запроса: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return Response{FinishReason: FinishError}, fmt.Errorf("обращение к локальному серверу: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Response{FinishReason: FinishError},
			fmt.Errorf("локальный сервер вернул статус %d", resp.StatusCode)
	}
	var out Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Response{FinishReason: FinishError}, fmt.Errorf("разбор ответа сервера: %w", err)
	}
	return out, nil
}

// ReplayProvider воспроизводит заранее записанные ответы по порядку.
// Это нужно для детерминированных прогонов и локальной демонстрации без
// реально поднятой модели.
type ReplayProvider struct {
	mu        sync.Mutex
	responses []Response
	index     int
}

// NewReplayProvider создаёт провайдера из записанных ответов.
// Когда ответы исчерпаны, Complete вернёт FinishLimit.
func NewReplayProvider(responses []Response) *ReplayProvider {
	return &ReplayProvider{responses: responses}
}

// LoadReplayProvider читает записанные ответы из файла.
// Формат — массив объектов с полями структуры Response.
func LoadReplayProvider(path string) (*ReplayProvider, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("чтение файла ответов: %w", err)
	}
	var responses []Response
	if err := json.Unmarshal(data, &responses); err != nil {
		return nil, fmt.Errorf("разбор файла ответов: %w", err)
	}
	return NewReplayProvider(responses), nil
}

// Name реализует Provider.
func (p *ReplayProvider) Name() string { return "replay" }

// Complete реализует Provider: отдаёт следующий записанный ответ.
// Уважает отмену: если контекст отменён, вернёт FinishCancelled.
func (p *ReplayProvider) Complete(ctx context.Context, req Request) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{FinishReason: FinishCancelled}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.index >= len(p.responses) {
		return Response{FinishReason: FinishLimit},
			fmt.Errorf("записанные ответы исчерпаны на шаге %d", p.index)
	}
	resp := p.responses[p.index]
	p.index++
	return resp, nil
}

// LoopLimits — пределы одного прогона.
type LoopLimits struct {
	MaxDuration time.Duration
	MaxSteps    int
	MaxToolCall int
}

// DefaultLoopLimits — разумные значения по умолчанию.
func DefaultLoopLimits() LoopLimits {
	return LoopLimits{
		MaxDuration: 60 * time.Second,
		MaxSteps:    8,
		MaxToolCall: 16,
	}
}