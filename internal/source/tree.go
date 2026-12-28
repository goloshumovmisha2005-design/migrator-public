// Единое дерево для XML и JSON. Порядок элементов сохраняется,
// ключи объектов сортируются — вывод детерминирован.
//
// Путь: internal/source/tree.go
package source

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"sort"
	"strconv"
	"strings"
)

// buildXMLTree — потоковый разбор XML в Node.
// Текст УЖЕ перекодирован в UTF-8, поэтому CharsetReader — сквозной.
func buildXMLTree(text string, d *Document) *Node {
	dec := xml.NewDecoder(strings.NewReader(text))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	dec.Entity = xml.HTMLEntity
	root := &Node{Name: "#document"}
	stack := []*Node{root}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			d.Warn("xml_invalid", err.Error())
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) > MaxTreeDepth {
				d.Warn("xml_depth_limit", t.Name.Local)
				if err := dec.Skip(); err != nil {
					d.Warn("xml_skip_failed", err.Error())
				}
				continue
			}
			n := &Node{Name: t.Name.Local}
			for _, a := range t.Attr {
				if _, dup := n.Attrs[a.Name.Local]; dup {
					d.Warn("xml_attr_local_collision", t.Name.Local+"."+a.Name.Local)
					continue
				}
				n.SetAttr(a.Name.Local, a.Value)
			}
			parent := stack[len(stack)-1]
			parent.Children = append(parent.Children, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			cur := stack[len(stack)-1]
			cur.Value += string(t)
		}
	}
	pruneWhitespace(root)
	if len(root.Children) == 0 {
		d.Warn("xml_no_elements", "документ без элементов")
	}
	return root
}

// pruneWhitespace — убирает пробельный «мусор» смешанного содержимого.
// Значения листьев НЕ обрезаются: в DOCX пробелы внутри w:t значимы.
func pruneWhitespace(n *Node) {
	if len(n.Children) > 0 && strings.TrimSpace(n.Value) == "" {
		n.Value = ""
	}
	for _, c := range n.Children {
		pruneWhitespace(c)
	}
}

func parseJSON(d *Document, text string) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		if tryNDJSON(d, text) {
			return
		}
		d.Format = "json"
		d.Warn("json_invalid", err.Error())
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		if tryNDJSON(d, text) {
			return
		}
		d.Warn("json_trailing_data", "после первого JSON-значения есть ещё данные")
	}
	d.Format = "json"
	d.Tree = jsonNode("", value, 0, d)
}

// tryNDJSON — построчный JSON (частый вид выгрузок show-команд).
func tryNDJSON(d *Document, text string) bool {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	root := &Node{Name: "ndjson"}
	root.SetAttr("json_type", "array")
	n := 0
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(ln))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return false
		}
		if _, err := dec.Token(); err != io.EOF {
			return false
		}
		child := jsonNode("", v, 1, d)
		child.SetAttr("index", strconv.Itoa(n))
		root.Children = append(root.Children, child)
		n++
	}
	if n == 0 {
		return false
	}
	d.Format = "ndjson"
	d.Tree = root
	return true
}

func jsonNode(name string, value any, depth int, d *Document) *Node {
	n := &Node{Name: name}
	switch t := value.(type) {
	case map[string]any:
		n.SetAttr("json_type", "object")
		if depth >= MaxTreeDepth {
			d.Warn("json_depth_limit", name)
			return n
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			n.Children = append(n.Children, jsonNode(k, t[k], depth+1, d))
		}
	case []any:
		n.SetAttr("json_type", "array")
		if depth >= MaxTreeDepth {
			d.Warn("json_depth_limit", name)
			return n
		}
		for i, item := range t {
			child := jsonNode("", item, depth+1, d)
			child.SetAttr("index", strconv.Itoa(i))
			n.Children = append(n.Children, child)
		}
	case string:
		n.Value = t
	case json.Number:
		n.Value = t.String()
	case bool:
		n.Value = strconv.FormatBool(t)
	case nil:
		n.SetAttr("json_type", "null")
	default:
		d.Warn("json_unexpected_type", name)
	}
	return n
}