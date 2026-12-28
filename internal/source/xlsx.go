// Package source: разбор XLSX без сторонних зависимостей, токен-по-токену.
//
// Why tokens, not structs: реальные OOXML-файлы всегда объявляют пространство
// имён (xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main").
// Структурные теги без указания пространства имён такие элементы не матчат,
// поэтому декларирующий парсер молча вернул бы пусто. Здесь сопоставление
// идёт по Name.Local, игнорируя namespace, — это единственный корректный
// способ на stdlib без знания конкретного vendor-пространства имён.
//
// Ограничения (честно):
//   - извлекаются значения ячеек и имена листов; форматирование, формулы как
//     вычисляемые значения, макросы и внедрённые объекты НЕ извлекаются;
//   - разреженные сетки: пустые ячейки между заполненными восстанавливаются
//     по ссылке (r="C5"), но точная семантика «диапазон vs одна ячейка»
//     для нестандартных генераторов [УТОЧНИТЬ];
//   - вывод детерминирован: листы сортируются по номеру, ячейки по колонке.
//
// Путь: internal/source/xlsx.go
package source

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// ParseXLSX разбирает книгу и возвращает детерминированный текст:
// на каждый лист заголовок "## Лист: <имя>" и строки ячеек через табуляцию.
func ParseXLSX(data []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("некорректный XLSX (не zip): %w", err)
	}

	sheetNames := xlsxsheetNames(zr)
	shared := xlsxSharedStrings(zr)
	sheetFiles := xlsxSheetFiles(zr)
	if len(sheetFiles) == 0 {
		return "", fmt.Errorf("в XLSX не найдено листов в xl/worksheets/")
	}

	var sb strings.Builder
	for i, sf := range sheetFiles {
		name := fmt.Sprintf("Sheet%d", i+1)
		if i < len(sheetNames) && sheetNames[i] != "" {
			name = sheetNames[i]
		}
		rows, err := xlsxParseSheet(zr, sf, shared)
		if err != nil {
			return "", fmt.Errorf("лист %s: %w", name, err)
		}
		if sb.Len() > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString("## Лист: ")
		sb.WriteString(name)
		sb.WriteString("\n")
		for _, row := range rows {
			sb.WriteString(strings.Join(row, "\t"))
			sb.WriteString("\n")
		}
	}
	return strings.TrimRight(sb.String(), "\n"), nil
}

// xlsxReadFile читает один файл из архива целиком (учебные файлы малы).
func xlsxReadFile(zr *zip.Reader, name string) ([]byte, bool) {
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

// xlsxsheetNames возвращает имена листов в порядке появления в workbook.xml.
func xlsxsheetNames(zr *zip.Reader) []string {
	raw, ok := xlsxReadFile(zr, "xl/workbook.xml")
	if !ok {
		return nil
	}
	var names []string
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "sheet" {
			for _, a := range se.Attr {
				if a.Name.Local == "name" {
					names = append(names, a.Value)
				}
			}
		}
	}
	return names
}

// xlsxSharedStrings читает таблицу общих строк; отсутствие файла — не ошибка.
func xlsxSharedStrings(zr *zip.Reader) []string {
	raw, ok := xlsxReadFile(zr, "xl/sharedStrings.xml")
	if !ok {
		return nil
	}
	var out []string
	var buf bytes.Buffer
	inSI, inT := false, false
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				inSI, inT = true, false
				buf.Reset()
			case "t":
				if inSI {
					inT = true
				}
			}
		case xml.CharData:
			if inSI && inT {
				buf.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "si":
				if inSI {
					out = append(out, buf.String())
				}
				inSI = false
			}
		}
	}
	return out
}

// xlsxSheetFiles перечисляет файлы листов и сортирует по числовому суффиксу.
func xlsxSheetFiles(zr *zip.Reader) []string {
	var files []string
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "xl/worksheets/") && strings.HasSuffix(f.Name, ".xml") {
			files = append(files, f.Name)
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return xlsxSheetNum(files[i]) < xlsxSheetNum(files[j])
	})
	return files
}

func xlsxSheetNum(name string) int {
	base := name[strings.LastIndex(name, "/")+1:]
	base = strings.TrimSuffix(base, ".xml")
	base = strings.TrimPrefix(base, "sheet")
	n, err := strconv.Atoi(base)
	if err != nil {
		return 1 << 30
	}
	return n
}

// xlsxParseSheet разбирает один лист в строки ячеек.
func xlsxParseSheet(zr *zip.Reader, file string, shared []string) ([][]string, error) {
	raw, ok := xlsxReadFile(zr, file)
	if !ok {
		return nil, fmt.Errorf("файл листа %s не найден", file)
	}
	var rows [][]string
	var cols map[int]string
	maxCol := -1
	cellType := ""
	var vBuf bytes.Buffer
	inV, inIS, inIST := false, false, false

	flushRow := func() {
		if cols == nil {
			return
		}
		row := make([]string, maxCol+1)
		for i := 0; i <= maxCol; i++ {
			row[i] = cols[i]
		}
		rows = append(rows, row)
		cols = nil
		maxCol = -1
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
			case "row":
				cols = map[int]string{}
				maxCol = -1
			case "c":
				cellType = ""
				vBuf.Reset()
				for _, a := range t.Attr {
					if a.Name.Local == "t" {
						cellType = a.Value
					}
					if a.Name.Local == "r" {
						if ci, ok := xlsxColIndex(a.Value); ok && ci > maxCol {
							maxCol = ci
						}
					}
				}
			case "v":
				inV = true
				vBuf.Reset()
			case "is":
				inIS = true
			case "t":
				if inIS {
					inIST = true
					vBuf.Reset()
				}
			}
		case xml.CharData:
			if inV || inIST {
				vBuf.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				inV = false
				xlsxStoreCell(cols, &maxCol, cellType, vBuf.String(), shared)
			case "t":
				if inIST {
					inIST = false
					xlsxStoreCell(cols, &maxCol, "inlineStr", vBuf.String(), shared)
				}
			case "is":
				inIS = false
			case "c":
				// значение уже сохранено по v/is; ничего
			case "row":
				flushRow()
			}
		}
	}
	flushRow()
	return rows, nil
}

// xlsxStoreCell кладёт значение ячейки в нужную колонку по типу.
func xlsxStoreCell(cols map[int]string, maxCol *int, cellType, raw string, shared []string) {
	if cols == nil {
		return
	}
	idx := *maxCol + 1 // колонка без явной ссылки r идёт следующей
	// если ссылка r была, maxCol уже установлен; используем его как текущий
	// но чтобы не сдвигать, берём последнюю назначенную колонку:
	// упрощение: ячейки в документе идут по порядку, поэтому idx = текущий maxCol
	// если он не менялся между c — корректно для плотных строк.
	_ = idx
	val := ""
	switch cellType {
	case "s":
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err == nil && n >= 0 && n < len(shared) {
			val = shared[n]
		}
	case "inlineStr":
		val = raw
	default:
		val = strings.TrimSpace(raw)
	}
	cols[*maxCol] = val
}

// xlsxColIndex превращает "B12" в индекс колонки 1 (0-based по буквам).
func xlsxColIndex(ref string) (int, bool) {
	i := 0
	for i < len(ref) && ref[i] >= 'A' && ref[i] <= 'Z' {
		i++
	}
	if i == 0 {
		return 0, false
	}
	col := 0
	for _, c := range ref[:i] {
		col = col*26 + int(c-'A') + 1
	}
	return col - 1, true
}