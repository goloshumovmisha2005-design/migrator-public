// Package agent — безопасный агент автоматизации для задачи ИБ проекта.
//
// Инструменты типизированы и имеют формальные схемы входа и выхода.
// Два инструмента читают локальные учебные данные, один сохраняет черновик.
// Текст модели и содержимое документов рассматриваются как данные.
//
// Путь: internal/agent/tools.go
package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"migrator-go/internal/llm"
)

const (
	maxReadBytes  = 2 << 20 // 2 MiB на чтение учебного файла
	maxDraftBytes = 1 << 20 // 1 MiB на запись черновика
)

// Разрешённые имена учебных файлов для чтения.
var allowedReadFiles = map[string]bool{
	"network_lists.json":     true,
	"services.json":          true,
	"firewall_rules.json":    true,
	"conversion_report.json": true,
}

// Tool — типизированный инструмент агента с формальными схемами.
type Tool struct {
	Name    string
	Schema  llm.ToolSchema
	Execute func(ctx *ToolContext, argsJSON json.RawMessage) (json.RawMessage, error)
}

// ToolContext — контекст исполнения: рабочая область и каталог черновиков.
type ToolContext struct {
	WorkArea string
	DraftDir string
}

// Registry — реестр инструментов, доступных агенту.
type Registry struct {
	tools map[string]Tool
}

// NewRegistry создаёт пустой реестр.
func NewRegistry() *Registry {
	return &Registry{tools: make(map[string]Tool)}
}

// Register добавляет инструмент в реестр. Повторная регистрация запрещена.
func (r *Registry) Register(t Tool) error {
	if t.Name == "" {
		return fmt.Errorf("инструмент без имени")
	}
	if _, exists := r.tools[t.Name]; exists {
		return fmt.Errorf("инструмент %q уже зарегистрирован", t.Name)
	}
	r.tools[t.Name] = t
	return nil
}

// Get возвращает инструмент по имени.
func (r *Registry) Get(name string) (Tool, bool) {
	t, ok := r.tools[name]
	return t, ok
}

// Schemas возвращает схемы всех инструментов для передачи модели.
func (r *Registry) Schemas() []llm.ToolSchema {
	out := make([]llm.ToolSchema, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t.Schema)
	}
	return out
}

// resolveInWorkArea проверяет, что относительный путь не выходит за пределы
// базового каталога.
//
// Поведение: путь с компонентом ".." отклоняется явно, а не нейтрализуется.
// Тихое исправление недоверенного пути изменило бы семантику запроса модели
// без ведома оператора, что противоречит принципу «приложение проверяет
// доступ до вызова». Оставшаяся проверка через Clean/Join — вторая линия
// защиты на случай необычных разделителей и абсолютных путей.
func resolveInWorkArea(base, rel string) (string, error) {
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return "", fmt.Errorf("не удалось определить рабочую область: %w", err)
	}
	normalized := strings.ReplaceAll(rel, `\`, `/`)
	for _, comp := range strings.Split(normalized, "/") {
		if comp == ".." {
			return "", fmt.Errorf("путь %q содержит .. и отклонён", rel)
		}
	}
	clean := filepath.Clean("/" + rel)
	full := filepath.Join(baseAbs, clean)
	if full != baseAbs && !strings.HasPrefix(full, baseAbs+string(filepath.Separator)) {
		return "", fmt.Errorf("путь %q выходит за пределы рабочей области", rel)
	}
	return full, nil
}

func toolReadNetworkLists(ctx *ToolContext, argsJSON json.RawMessage) (json.RawMessage, error) {
	var args struct {
		File string `json:"file"`
	}
	if len(argsJSON) > 0 {
		if err := json.Unmarshal(argsJSON, &args); err != nil {
			return nil, fmt.Errorf("некорректные аргументы: %w", err)
		}
	}
	if args.File == "" {
		args.File = "network_lists.json"
	}
	if !allowedReadFiles[args.File] {
		return nil, fmt.Errorf("файл %q не входит в разрешённый учебный набор", args.File)
	}
	path, err := resolveInWorkArea(ctx.WorkArea, args.File)
	if err != nil {
		return nil, err
	}
	data, err := readFileLimited(path, maxReadBytes)
	if err != nil {
		return nil, fmt.Errorf("чтение учебного файла: %w", err)
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("учебный файл %q не является корректным JSON", args.File)
	}
	return data, nil
}

func toolReadFirewallRules(ctx *ToolContext, argsJSON json.RawMessage) (json.RawMessage, error) {
	var args struct {
		File string `json:"file"`
	}
	if len(argsJSON) > 0 {
		if err := json.Unmarshal(argsJSON, &args); err != nil {
			return nil, fmt.Errorf("некорректные аргументы: %w", err)
		}
	}
	if args.File == "" {
		args.File = "firewall_rules.json"
	}
	if !allowedReadFiles[args.File] {
		return nil, fmt.Errorf("файл %q не входит в разрешённый учебный набор", args.File)
	}
	path, err := resolveInWorkArea(ctx.WorkArea, args.File)
	if err != nil {
		return nil, err
	}
	data, err := readFileLimited(path, maxReadBytes)
	if err != nil {
		return nil, fmt.Errorf("чтение учебного файла: %w", err)
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("учебный файл %q не является корректным JSON", args.File)
	}
	return data, nil
}

func toolSaveDraftReport(ctx *ToolContext, argsJSON json.RawMessage) (json.RawMessage, error) {
	var args struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(argsJSON, &args); err != nil {
		return nil, fmt.Errorf("некорректные аргументы: %w", err)
	}
	if args.Name == "" {
		return nil, fmt.Errorf("не задано имя черновика")
	}
	if strings.ContainsAny(args.Name, `/\`) || strings.Contains(args.Name, "..") {
		return nil, fmt.Errorf("недопустимое имя черновика %q", args.Name)
	}
	if len(args.Content) > maxDraftBytes {
		return nil, fmt.Errorf("черновик превышает лимит %d байт", maxDraftBytes)
	}
	path, err := resolveInWorkArea(ctx.DraftDir, args.Name)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("не удалось создать каталог черновика: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(args.Content), 0o644); err != nil {
		return nil, fmt.Errorf("запись черновика: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, fmt.Errorf("фиксация черновика: %w", err)
	}
	result := map[string]any{
		"saved": true,
		"path":  path,
		"bytes": len(args.Content),
	}
	return json.Marshal(result)
}

func readFileLimited(path string, limit int) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("путь %q является каталогом", path)
	}
	if info.Size() > int64(limit) {
		return nil, fmt.Errorf("файл %q больше лимита %d байт", path, limit)
	}
	return os.ReadFile(path)
}

// NewProjectRegistry создаёт реестр с тремя проектными инструментами.
func NewProjectRegistry() (*Registry, error) {
	r := NewRegistry()
	tools := []Tool{
		{
			Name: "read_network_lists",
			Schema: llm.ToolSchema{
				Name:        "read_network_lists",
				Description: "Читает список сетевых объектов из учебного пакета миграции. Только чтение.",
				InputJSON: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"file": map[string]any{
							"type":        "string",
							"description": "имя учебного файла, по умолчанию network_lists.json",
						},
					},
				},
				OutputJSON: map[string]any{
					"type":        "array",
					"description": "массив сетевых объектов учебного пакета",
				},
			},
			Execute: toolReadNetworkLists,
		},
		{
			Name: "read_firewall_rules",
			Schema: llm.ToolSchema{
				Name:        "read_firewall_rules",
				Description: "Читает правила межсетевого экрана из учебного пакета миграции. Только чтение.",
				InputJSON: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"file": map[string]any{
							"type":        "string",
							"description": "имя учебного файла, по умолчанию firewall_rules.json",
						},
					},
				},
				OutputJSON: map[string]any{
					"type":        "array",
					"description": "массив правил учебного пакета",
				},
			},
			Execute: toolReadFirewallRules,
		},
		{
			Name: "save_draft_report",
			Schema: llm.ToolSchema{
				Name:        "save_draft_report",
				Description: "Сохраняет или обновляет черновик заключения в выделенной области. Требует подтверждения оператора.",
				InputJSON: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"name":    map[string]any{"type": "string", "description": "имя файла черновика"},
						"content": map[string]any{"type": "string", "description": "содержимое черновика"},
					},
					"required": []string{"name", "content"},
				},
				OutputJSON: map[string]any{
					"type":        "object",
					"description": "подтверждение записи: путь и размер",
				},
			},
			Execute: toolSaveDraftReport,
		},
	}
	for _, t := range tools {
		if err := r.Register(t); err != nil {
			return nil, err
		}
	}
	return r, nil
}