// XLSX и DOCX через archive/zip + encoding/xml, без внешних библиотек.
// Формулы: берётся кэшированное значение и ставится предупреждение.
// Даты: остаются серийными числами Excel, конвертация — слой canon.
//
// Путь: internal/source/ooxml.go
package source

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
)

type zipIndex map[string]*zip.File

func parseOOXML(d *Document, data []byte) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		d.Format = "zip"
		d.Warn("zip_unreadable", err.Error())
		return
	}
	idx := zipIndex{}
	for _, f := range zr.File {
		idx[f.Name] = f
	}
	switch {
	case idx["xl/workbook.xml"] != nil:
		d.Format = "xlsx"
		readWorkbook(d, idx)
	case idx["word/document.xml"] != nil:
		d.Format = "docx"
		readDocx(d, idx)
	default:
		d.Format = "zip"
		d.Warn("zip_unknown_profile", "нет xl/workbook.xml и word/document.xml")
	}
}

func entry(idx zipIndex, name string) ([]byte, error) {
	f := idx[name]
	if f == nil {
		return nil, fmt.Errorf("нет записи %s", name)
	}
	if f.UncompressedSize64 > MaxZipEntry {
		return nil, fmt.Errorf("запись %s слишком велика: %d байт", name, f.UncompressedSize64)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, MaxZipEntry+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxZipEntry {
		return nil, fmt.Errorf("запись %s превышает лимит %d байт", name, MaxZipEntry)
	}
	return b, nil
}

type siXML struct {
	T []string `xml:"t"`
	R []struct {
		T string `xml:"t"`
	} `xml:"r"`
}

func siText(si siXML) string {
	var b strings.Builder
	for _, t := range si.T {
		b.WriteString(t)
	}
	for _, r := range si.R {
		b.WriteString(r.T)
	}
	return b.String()
}

func readSharedStrings(d *Document, idx zipIndex) []string {
	raw, err := entry(idx, "xl/sharedStrings.xml")
	if err != nil {
		return nil
	}
	var sst struct {
		SI []siXML `xml:"si"`
	}
	if err := xml.Unmarshal(raw, &sst); err != nil {
		d.Warn("xlsx_shared_strings_invalid", err.Error())
		return nil
	}
	out := make([]string, 0, len(sst.SI))
	for _, si := range sst.SI {
		out = append(out, siText(si))
	}
	return out
}

// readDateStyles — индексы стилей, отображающих дату/время (эвристика по формату).
func readDateStyles(d *Document, idx zipIndex) map[int]bool {
	out := map[int]bool{}
	raw, err := entry(idx, "xl/styles.xml")
	if err != nil {
		return out
	}
	var st struct {
		Fmts []struct {
			ID   int    `xml:"numFmtId,attr"`
			Code string `xml:"formatCode,attr"`
		} `xml:"numFmts>numFmt"`
		Xfs []struct {
			ID int `xml:"numFmtId,attr"`
		} `xml:"cellXfs>xf"`
	}
	if err := xml.Unmarshal(raw, &st); err != nil {
		d.Warn("xlsx_styles_invalid", err.Error())
		return out
	}
	custom := map[int]bool{}
	for _, f := range st.Fmts {
		if strings.ContainsAny(strings.ToLower(f.Code), "ydhms") {
			custom[f.ID] = true
		}
	}
	for i, xf := range st.Xfs {
		builtin := (xf.ID >= 14 && xf.ID <= 22) || (xf.ID >= 45 && xf.ID <= 47)
		if builtin || custom[xf.ID] {
			out[i] = true
		}
	}
	return out
}

func resolveTarget(base, target string) string {
	if strings.HasPrefix(target, "/") {
		return strings.TrimPrefix(target, "/")
	}
	return path.Join(base, target)
}

func readWorkbook(d *Document, idx zipIndex) {
	shared := readSharedStrings(d, idx)
	dates := readDateStyles(d, idx)
	raw, err := entry(idx, "xl/workbook.xml")
	if err != nil {
		d.Warn("xlsx_workbook_missing", err.Error())
		return
	}
	var wb struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
			RID  string `xml:"id,attr"`
		} `xml:"sheets>sheet"`
	}
	if err := xml.Unmarshal(raw, &wb); err != nil {
		d.Warn("xlsx_workbook_invalid", err.Error())
		return
	}
	rels := map[string]string{}
	if rraw, err := entry(idx, "xl/_rels/workbook.xml.rels"); err == nil {
		var rr struct {
			R []struct {
				ID     string `xml:"Id,attr"`
				Target string `xml:"Target,attr"`
			} `xml:"Relationship"`
		}
		if err := xml.Unmarshal(rraw, &rr); err != nil {
			d.Warn("xlsx_rels_invalid", err.Error())
		}
		for _, r := range rr.R {
			rels[r.ID] = resolveTarget("xl", r.Target)
		}
	} else {
		d.Warn("xlsx_rels_missing", "нет workbook.xml.rels: листы не сопоставлены")
	}
	used := map[string]bool{}
	for _, s := range wb.Sheets {
		target := rels[s.RID]
		if target == "" {
			d.Warnf("xlsx_sheet_unresolved", "лист %q: rId=%s не найден", s.Name, s.RID)
			continue
		}
		sraw, err := entry(idx, target)
		if err != nil {
			d.Warn("xlsx_sheet_missing", s.Name+": "+err.Error())
			continue
		}
		used[target] = true
		readSheet(d, s.Name, target, sraw, shared, dates)
	}
	var orphan []string
	for name := range idx {
		if strings.HasPrefix(name, "xl/worksheets/") && strings.HasSuffix(name, ".xml") && !used[name] {
			orphan = append(orphan, name)
		}
	}
	sort.Strings(orphan)
	if len(orphan) > 0 {
		d.Warn("xlsx_sheets_not_in_workbook", strings.Join(orphan, ","))
	}
}

type cellXML struct {
	R  string `xml:"r,attr"`
	T  string `xml:"t,attr"`
	S  int    `xml:"s,attr"`
	V  string `xml:"v"`
	F  string `xml:"f"`
	IS siXML  `xml:"is"`
}

func cellValue(c cellXML, shared []string, d *Document, sheet string) string {
	switch c.T {
	case "s":
		i, err := strconv.Atoi(strings.TrimSpace(c.V))
		if err != nil || i < 0 || i >= len(shared) {
			d.Warnf("xlsx_shared_string_index", "%s: %s -> %q", sheet, c.R, c.V)
			return ""
		}
		return shared[i]
	case "inlineStr":
		return siText(c.IS)
	case "b":
		if c.V == "1" {
			return "TRUE"
		}
		return "FALSE"
	default:
		return c.V
	}
}

func readSheet(d *Document, name, origin string, raw []byte, shared []string, dates map[int]bool) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var rows [][]string
	var merges []string
	formulas, errCells, dateCells, nextRow := 0, 0, 0, 1
sheetLoop:
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			d.Warn("xlsx_sheet_invalid", name+": "+err.Error())
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "mergeCell":
			if len(merges) < 20 {
				for _, a := range se.Attr {
					if a.Name.Local == "ref" {
						merges = append(merges, a.Value)
					}
				}
			}
		case "row":
			var r struct {
				R int       `xml:"r,attr"`
				C []cellXML `xml:"c"`
			}
			if err := dec.DecodeElement(&r, &se); err != nil {
				d.Warn("xlsx_row_invalid", name+": "+err.Error())
				continue
			}
			num := r.R
			if num <= 0 {
				num = nextRow
			}
			nextRow = num + 1
			if num > MaxSheetRows {
				d.Warnf("xlsx_rows_truncated", "%s: лимит %d строк", name, MaxSheetRows)
				break sheetLoop
			}
			for len(rows) < num {
				rows = append(rows, []string{})
			}
			if len(rows[num-1]) > 0 {
				d.Warnf("xlsx_duplicate_row", "%s: строка %d встречается повторно", name, num)
			}
			line := []string{}
			for _, c := range r.C {
				col, ok := ColumnIndex(c.R)
				if !ok {
					col = len(line)
					d.Warnf("xlsx_cell_no_ref", "%s: ячейка без ссылки r", name)
				}
				if col >= MaxSheetCols {
					d.Warnf("xlsx_cols_truncated", "%s: лимит %d колонок", name, MaxSheetCols)
					continue
				}
				for len(line) <= col {
					line = append(line, "")
				}
				if c.F != "" {
					formulas++
				}
				if c.T == "e" {
					errCells++
				}
				if dates[c.S] && (c.T == "" || c.T == "n") {
					dateCells++
				}
				line[col] = cellValue(c, shared, d, name)
			}
			rows[num-1] = line
		}
	}
	if formulas > 0 {
		d.Warnf("xlsx_formula_cached", "%s: %d ячеек с формулой, взято кэшированное значение", name, formulas)
	}
	if errCells > 0 {
		d.Warnf("xlsx_error_cells", "%s: %d ячеек с ошибкой (#N/A и т.п.)", name, errCells)
	}
	if dateCells > 0 {
		d.Warnf("xlsx_serial_datetime", "%s: %d ячеек даты/времени как числа Excel", name, dateCells)
	}
	if len(merges) > 0 {
		d.Warn("xlsx_merged_cells", name+": "+strings.Join(merges, ","))
	}
	if len(rows) == 0 {
		d.Warn("xlsx_empty_sheet", name)
	}
	d.Tables = append(d.Tables, Table{Name: name, Origin: origin, Rows: rows})
}

func paraText(n *Node) string {
	var b strings.Builder
	var walk func(*Node)
	walk = func(x *Node) {
		switch x.Name {
		case "t":
			b.WriteString(x.Value)
		case "tab":
			b.WriteString("\t")
		case "br", "cr":
			b.WriteString(" ")
		}
		for _, c := range x.Children {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func readDocx(d *Document, idx zipIndex) {
	raw, err := entry(idx, "word/document.xml")
	if err != nil {
		d.Warn("docx_document_missing", err.Error())
		return
	}
	root := buildXMLTree(string(raw), d)
	doc := root.Child("document")
	if doc == nil {
		d.Warn("docx_root_missing", "нет w:document")
		return
	}
	body := doc.Child("body")
	if body == nil {
		d.Warn("docx_body_missing", "нет w:body")
		return
	}
	tables := 0
	for _, n := range body.Children {
		switch n.Name {
		case "p":
			d.Lines = append(d.Lines, paraText(n))
		case "tbl":
			tables++
			t := Table{Name: fmt.Sprintf("table_%02d", tables), Origin: "word/document.xml"}
			for _, tr := range n.ChildrenNamed("tr") {
				row := []string{}
				for _, tc := range tr.ChildrenNamed("tc") {
					var parts []string
					for _, p := range tc.ChildrenNamed("p") {
						parts = append(parts, paraText(p))
					}
					row = append(row, strings.Join(parts, " "))
					if pr := tc.Child("tcPr"); pr != nil {
						if pr.Child("gridSpan") != nil || pr.Child("vMerge") != nil {
							d.Warn("docx_merged_cells", t.Name+": объединённые ячейки, сетка неполная")
						}
					}
					if len(tc.ChildrenNamed("tbl")) > 0 {
						d.Warn("docx_nested_table", t.Name+": вложенная таблица не развёрнута")
					}
				}
				t.Rows = append(t.Rows, row)
			}
			d.Tables = append(d.Tables, t)
		}
	}
	if body.HasDescendant("ins") || body.HasDescendant("del") {
		d.Warn("docx_tracked_changes", "есть режим исправлений: принятый текст может отличаться от видимого")
	}
	if len(d.Lines) > MaxTextLines {
		d.Warnf("docx_lines_truncated", "оставлено %d абзацев", MaxTextLines)
		d.Lines = d.Lines[:MaxTextLines]
	}
	if len(d.Lines) == 0 && len(d.Tables) == 0 {
		d.Warn("docx_empty", "нет ни абзацев, ни таблиц")
	}
}