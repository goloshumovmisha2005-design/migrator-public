// Package source: разбор DOCX без сторонних зависимостей, токен-по-токену.
//
// Извлекаются параграфы (w:p) и таблицы (w:tbl -> w:tr -> w:tc), потому что
// основной вход первичной настройки — именно таблицы заказа (w:tbl), а
// свободные формулировки — параграфы (w:p). Сопоставление по Name.Local:
// реальный OOXML идёт в пространстве имён w:, структурные теги без ns его
// не матчат.
//
// Не извлекаются: форматирование, комментарии, колонтитулы, вложенные
// объекты, легаси .doc (только .docx). Вывод детерминирован.
//
// Путь: internal/source/docx.go
package source

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// ParseDOCX разбирает документ в детерминированный текст: параграфы через
// перевод строки, таблицы — строками с ячейками через табуляцию.
func ParseDOCX(data []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("некорректный DOCX (не zip): %w", err)
	}
	raw, ok := docxReadFile(zr, "word/document.xml")
	if !ok {
		return "", fmt.Errorf("в DOCX не найден word/document.xml")
	}

	var out strings.Builder
	var para bytes.Buffer
	var cell bytes.Buffer
	inP, inTc, inT := false, false, false
	var rowCells []string

	flushPara := func() {
		txt := strings.TrimSpace(para.String())
		if txt != "" {
			if out.Len() > 0 {
				out.WriteString("\n")
			}
			out.WriteString(txt)
		}
		para.Reset()
	}
	flushRow := func() {
		if len(rowCells) > 0 {
			if out.Len() > 0 {
				out.WriteString("\n")
			}
			out.WriteString(strings.Join(rowCells, "\t"))
		}
		rowCells = nil
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "tbl":
				out.WriteString("\n")
			case "tr":
				rowCells = nil
			case "tc":
				inTc = true
				cell.Reset()
			case "p":
				inP = true
				para.Reset()
			case "t":
				inT = true
			case "tab":
				if inTc {
					cell.WriteString("\t")
				} else if inP {
					para.WriteString("\t")
				}
			case "br":
				if inTc {
					cell.WriteString("\n")
				} else if inP {
					para.WriteString("\n")
				}
			}
		case xml.CharData:
			if inT {
				if inTc {
					cell.Write(t)
				} else if inP {
					para.Write(t)
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "p":
				if inTc {
					if para.Len() > 0 {
						if cell.Len() > 0 {
							cell.WriteString(" ")
						}
						cell.Write(para.Bytes())
						para.Reset()
					}
				} else {
					flushPara()
				}
				inP = false
			case "tc":
				rowCells = append(rowCells, strings.TrimSpace(cell.String()))
				inTc = false
				cell.Reset()
			case "tr":
				flushRow()
			case "tbl":
				flushRow()
				out.WriteString("\n")
			}
		}
	}
	flushPara()
	return strings.TrimSpace(out.String()), nil
}

func docxReadFile(zr *zip.Reader, name string) ([]byte, bool) {
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil, false
			}
			defer rc.Close()
			b, err := io.ReadAll(rc)
			if err != nil {
				return nil, false
			}
			return b, true
		}
	}
	return nil, false
}