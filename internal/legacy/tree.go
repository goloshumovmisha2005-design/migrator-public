// Package legacy — разбор выгрузок сторонних МСЭ в нейтральный пакет.
//
// Граница ответственности: пакет извлекает структуру и нормализует её в тот же
// нейтральный пакет, который читает internal/intake/pt. Команды целевой
// платформы не строит и к устройствам не обращается.
//
// Дерево Node едино для XML и JSON. Сопоставление имён идёт без пространств
// имён: реальные выгрузки объявляют namespace, и структурные теги без него
// не матчат элементы. Массивы JSON прозрачны при обходе.
//
// Путь: internal/legacy/tree.go
package legacy

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Node — узел дерева разобранного источника.
// Для XML Name — локальное имя тега, Attrs — атрибуты.
// Для JSON Name — ключ объекта; у элементов массива Name пустой,
// Array=true стоит на самом массиве.
type Node struct {
	Name     string
	Text     string
	Attrs    map[string]string
	Children []*Node
	Array    bool
}

// ParseXML разбирает XML в дерево.
func ParseXML(data []byte) (*Node, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	root := &Node{Name: "#document"}
	stack := []*Node{root}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("legacy: xml не разобран: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &Node{Name: t.Name.Local, Attrs: make(map[string]string, len(t.Attr))}
			for _, a := range t.Attr {
				n.Attrs[a.Name.Local] = a.Value
			}
			parent := stack[len(stack)-1]
			parent.Children = append(parent.Children, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 1 {
				return nil, fmt.Errorf("legacy: xml: закрывающий тег без открывающего")
			}
			cur := stack[len(stack)-1]
			cur.Text = strings.TrimSpace(cur.Text)
			stack = stack[:len(stack)-1]
		case xml.CharData:
			cur := stack[len(stack)-1]
			cur.Text += string(t)
		}
	}
	if len(stack) != 1 {
		return nil, fmt.Errorf("legacy: xml: незакрытые элементы")
	}
	return root, nil
}

// ParseJSON разбирает ровно одно JSON-значение.
// Корнем становится само значение: если это объект, его ключи — дети корня,
// поэтому путь верхнего уровня читается без лишнего уровня вложенности.
func ParseJSON(data []byte) (*Node, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("legacy: json не разобран: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("legacy: json: ожидается ровно одно значение")
	}
	return jsonNode("#document", v), nil
}

func jsonNode(name string, v any) *Node {
	n := &Node{Name: name}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			n.Children = append(n.Children, jsonNode(k, t[k]))
		}
	case []any:
		n.Array = true
		for _, item := range t {
			n.Children = append(n.Children, jsonNode("", item))
		}
	case json.Number:
		n.Text = t.String()
	case string:
		n.Text = t
	case bool:
		n.Text = strconv.FormatBool(t)
	case nil:
		n.Text = ""
	default:
		n.Text = fmt.Sprint(t)
	}
	return n
}

// Select возвращает все узлы по пути через слэш. Массивы прозрачны.
func (n *Node) Select(path string) []*Node {
	cur := expandArrays([]*Node{n})
	for _, seg := range strings.Split(path, "/") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		var next []*Node
		for _, c := range cur {
			for _, ch := range c.Children {
				if ch.Name == seg {
					next = append(next, ch)
				}
			}
		}
		cur = expandArrays(next)
		if len(cur) == 0 {
			return nil
		}
	}
	return cur
}

func expandArrays(in []*Node) []*Node {
	out := make([]*Node, 0, len(in))
	for _, n := range in {
		if n.Array {
			out = append(out, expandArrays(n.Children)...)
			continue
		}
		out = append(out, n)
	}
	return out
}

// FirstText возвращает текст первого узла по пути.
func (n *Node) FirstText(path string) (string, bool) {
	found := n.Select(path)
	if len(found) == 0 {
		return "", false
	}
	return found[0].Text, true
}

// Has сообщает, существует ли узел по пути.
func (n *Node) Has(path string) bool {
	return len(n.Select(path)) > 0
}

// AttrValue возвращает атрибут узла.
func (n *Node) AttrValue(name string) string {
	if n.Attrs == nil {
		return ""
	}
	return n.Attrs[name]
}