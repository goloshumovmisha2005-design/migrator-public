// Package source — слой ИЗВЛЕЧЕНИЯ данных из файлов конфигураций.
// Слой не знает о вендорах (Check Point / Palo Alto / Ideco / PT):
// он превращает контейнер (xlsx, docx, xml, json, csv, text) в детерминированное
// промежуточное представление. Семантика — отдельный слой vendor.
//
// Путь: internal/source/model.go
package source

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// SchemaVersion — версия формата выгрузки экстрактора.
const SchemaVersion = "ngfw-extract-v1"

// Жёсткие лимиты: защита от zip-бомб, гигантских листов и глубоких деревьев.
const (
	MaxFileBytes = 64 << 20
	MaxZipEntry  = 32 << 20
	MaxSheetRows = 20000
	MaxSheetCols = 256
	MaxTextLines = 200000
	MaxTreeDepth = 64
	MaxIssues    = 200
)

// Issue — машинночитаемое предупреждение. Ничего не «исправляется молча».
type Issue struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Table — прямоугольная сетка «как в файле», без интерпретации смысла колонок.
type Table struct {
	Name   string     `json:"name"`
	Origin string     `json:"origin"`
	Rows   [][]string `json:"rows"`
}

// Node — унифицированное дерево для XML и JSON.
// XML: Name = local name элемента, Attrs = атрибуты, Value = текст узла.
// JSON: объект/массив помечены attrs["json_type"], массивы сохраняют порядок
// через attrs["index"], ключи объектов сортируются.
type Node struct {
	Name     string            `json:"name,omitempty"`
	Value    string            `json:"value,omitempty"`
	Attrs    map[string]string `json:"attrs,omitempty"`
	Children []*Node           `json:"children,omitempty"`
}

// SetAttr — безопасная установка атрибута.
func (n *Node) SetAttr(key, value string) {
	if n.Attrs == nil {
		n.Attrs = map[string]string{}
	}
	n.Attrs[key] = value
}

// Child — первый прямой потомок с указанным именем.
func (n *Node) Child(name string) *Node {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// ChildrenNamed — все прямые потомки с указанным именем, в порядке документа.
func (n *Node) ChildrenNamed(name string) []*Node {
	var out []*Node
	if n == nil {
		return out
	}
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// HasDescendant — поиск узла на любой глубине.
func (n *Node) HasDescendant(name string) bool {
	if n == nil {
		return false
	}
	for _, c := range n.Children {
		if c.Name == name || c.HasDescendant(name) {
			return true
		}
	}
	return false
}

// Document — результат разбора одного файла.
type Document struct {
	Path   string   `json:"path"`
	SHA256 string   `json:"sha256"`
	Bytes  int      `json:"bytes"`
	Format string   `json:"format"`
	Tables []Table  `json:"tables,omitempty"`
	Tree   *Node    `json:"tree,omitempty"`
	Lines  []string `json:"lines,omitempty"`
	Issues []Issue  `json:"issues,omitempty"`
}

// Warn — добавить предупреждение.
func (d *Document) Warn(code, detail string) {
	d.Issues = append(d.Issues, Issue{Code: code, Detail: detail})
}

// Warnf — добавить форматированное предупреждение.
func (d *Document) Warnf(code, format string, args ...any) {
	d.Warn(code, fmt.Sprintf(format, args...))
}

// Finalize — сортировка, дедупликация и ограничение списка предупреждений.
func (d *Document) Finalize() {
	sort.SliceStable(d.Issues, func(i, j int) bool {
		if d.Issues[i].Code != d.Issues[j].Code {
			return d.Issues[i].Code < d.Issues[j].Code
		}
		return d.Issues[i].Detail < d.Issues[j].Detail
	})
	uniq := make([]Issue, 0, len(d.Issues))
	for i, it := range d.Issues {
		if i > 0 && it == d.Issues[i-1] {
			continue
		}
		uniq = append(uniq, it)
	}
	if len(uniq) > MaxIssues {
		dropped := len(uniq) - MaxIssues
		uniq = append(uniq[:MaxIssues], Issue{
			Code:   "issues_truncated",
			Detail: strconv.Itoa(dropped),
		})
	}
	d.Issues = uniq
}

// Bundle — детерминированная выгрузка по всему каталогу.
type Bundle struct {
	Schema    string         `json:"schema"`
	Documents []Document     `json:"documents"`
	Counts    map[string]int `json:"counts"`
}

// NewBundle — сортирует документы по пути и считает сводку.
func NewBundle(docs []Document) Bundle {
	sort.Slice(docs, func(i, j int) bool { return docs[i].Path < docs[j].Path })
	counts := map[string]int{"documents": len(docs)}
	for i := range docs {
		docs[i].Finalize()
		counts["format:"+docs[i].Format]++
		counts["tables"] += len(docs[i].Tables)
		counts["lines"] += len(docs[i].Lines)
		counts["issues"] += len(docs[i].Issues)
		if len(docs[i].Issues) > 0 {
			counts["documents_with_issues"]++
		}
	}
	return Bundle{Schema: SchemaVersion, Documents: docs, Counts: counts}
}

// WriteJSON — атомарная запись без HTML-экранирования, с переводом строки в конце.
func WriteJSON(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Hash — sha256 содержимого в hex.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ColumnIndex — "AB12" -> 27 (0-based номер колонки).
func ColumnIndex(ref string) (int, bool) {
	n := 0
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		switch {
		case c >= 'A' && c <= 'Z':
			n = n*26 + int(c-'A') + 1
		case c >= 'a' && c <= 'z':
			n = n*26 + int(c-'a') + 1
		default:
			i = len(ref)
		}
	}
	if n == 0 {
		return 0, false
	}
	return n - 1, true
}

// NormalizeWhitespace — сворачивает пробелы, включая NBSP и узкие пробелы.
// Экстрактор его НЕ применяет к сырым значениям: это делает слой canon.
func NormalizeWhitespace(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', '\u00a0', '\u2007', '\u202f':
			return true
		}
		return false
	}), " ")
}