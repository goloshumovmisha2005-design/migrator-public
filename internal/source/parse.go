// Определение формата по содержимому (не по расширению), перекодировка,
// CSV и построчный текст. Никаких вендорных знаний.
//
// Путь: internal/source/parse.go
package source

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// blocked — форматы, которые сознательно не разбираются.
var blocked = map[string]string{
	"ole2":       "legacy .xls/.doc (BIFF/OLE2): нужен экспорт в .xlsx/.csv/.docx",
	"pdf":        "PDF не разбирается без внешних зависимостей: нужен исходный экспорт",
	"zip":        "неизвестный ZIP-контейнер (не xlsx и не docx)",
	"empty":      "пустой файл",
	"skipped":    "файл пропущен (размер, ссылка или ошибка чтения)",
	"unreadable": "файл не прочитан",
	"gzip":       "повреждённый или вложенный gzip",
}

// BlockedReason — причина отказа, если формат не поддержан.
func BlockedReason(format string) (string, bool) {
	r, ok := blocked[format]
	return r, ok
}

// Parse — разбор одного файла. rel — путь относительно корня набора.
func Parse(rel string, data []byte) Document {
	return parseDepth(rel, data, 0)
}

func parseDepth(rel string, data []byte, depth int) Document {
	d := Document{
		Path:   path.Clean(strings.ReplaceAll(rel, "\\", "/")),
		SHA256: Hash(data),
		Bytes:  len(data),
	}
	switch {
	case len(data) == 0:
		d.Format = "empty"
		d.Warn("empty_file", "нулевая длина")
	case bytes.HasPrefix(data, []byte("PK\x03\x04")), bytes.HasPrefix(data, []byte("PK\x05\x06")):
		parseOOXML(&d, data)
	case bytes.HasPrefix(data, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}):
		d.Format = "ole2"
		d.Warn("legacy_binary_unsupported", "OLE2: .xls/.doc требуется конвертировать вручную")
	case bytes.HasPrefix(data, []byte("%PDF")):
		d.Format = "pdf"
		d.Warn("pdf_unsupported", "текст PDF не является достоверным источником конфигурации")
	case bytes.HasPrefix(data, []byte{0x1F, 0x8B}):
		if depth >= 1 {
			d.Format = "gzip"
			d.Warn("gzip_nested", "вложенная архивация не поддерживается")
			break
		}
		raw, err := gunzip(data)
		if err != nil {
			d.Format = "gzip"
			d.Warn("gzip_broken", err.Error())
			break
		}
		inner := parseDepth(strings.TrimSuffix(d.Path, ".gz"), raw, depth+1)
		inner.Path, inner.SHA256, inner.Bytes = d.Path, d.SHA256, d.Bytes
		inner.Warnf("gzip_decompressed", "inner_bytes=%d", len(raw))
		return inner
	default:
		parseTextual(&d, data)
	}
	return d
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > MaxFileBytes {
		return nil, fmt.Errorf("распакованный поток больше %d байт", MaxFileBytes)
	}
	return out, nil
}

func parseTextual(d *Document, data []byte) {
	text := decodeText(d, data)
	ext := strings.ToLower(path.Ext(d.Path))
	head := strings.TrimLeft(text, " \t\r\n")
	switch {
	case ext == ".json" || ext == ".jsonl" || ext == ".ndjson" ||
		strings.HasPrefix(head, "{") || strings.HasPrefix(head, "["):
		parseJSON(d, text)
	case ext == ".xml" || strings.HasPrefix(head, "<"):
		d.Format = "xml"
		d.Tree = buildXMLTree(text, d)
	case ext == ".csv":
		parseCSV(d, text, ',')
	case ext == ".tsv":
		parseCSV(d, text, '\t')
	default:
		if sep, ok := sniffDelimiter(text); ok {
			parseCSV(d, text, sep)
			d.Warn("csv_delimiter_guessed", "разделитель определён эвристикой: "+string(sep))
			return
		}
		parseLines(d, text)
	}
}

func parseLines(d *Document, text string) {
	d.Format = "text"
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	if len(lines) > MaxTextLines {
		d.Warnf("text_truncated", "оставлено %d строк из %d", MaxTextLines, len(lines))
		lines = lines[:MaxTextLines]
	}
	d.Lines = lines
}

func parseCSV(d *Document, text string, sep rune) {
	newReader := func(lazy bool) *csv.Reader {
		r := csv.NewReader(strings.NewReader(text))
		r.Comma = sep
		r.FieldsPerRecord = -1
		r.TrimLeadingSpace = true
		r.LazyQuotes = lazy
		return r
	}
	rows, err := newReader(false).ReadAll()
	if err != nil {
		d.Warn("csv_strict_failed", err.Error())
		rows, err = newReader(true).ReadAll()
		if err != nil {
			d.Warn("csv_unparsable", err.Error())
			parseLines(d, text)
			return
		}
		d.Warn("csv_lazy_quotes", "кавычки восстановлены эвристикой; значения проверить вручную")
	}
	if len(rows) > MaxSheetRows {
		d.Warnf("csv_truncated", "оставлено %d строк из %d", MaxSheetRows, len(rows))
		rows = rows[:MaxSheetRows]
	}
	width, ragged := -1, 0
	for _, r := range rows {
		if width == -1 {
			width = len(r)
			continue
		}
		if len(r) != width {
			ragged++
		}
	}
	if ragged > 0 {
		d.Warnf("csv_ragged_rows", "%d строк с числом колонок != %d", ragged, width)
	}
	d.Format = "csv"
	d.Tables = []Table{{Name: "csv", Origin: d.Path, Rows: rows}}
}

// sniffDelimiter — ищет разделитель, дающий стабильное число полей.
func sniffDelimiter(text string) (rune, bool) {
	var sample []string
	for _, ln := range strings.Split(text, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		sample = append(sample, strings.TrimRight(ln, "\r"))
		if len(sample) == 20 {
			break
		}
	}
	if len(sample) < 2 {
		return 0, false
	}
	best, bestScore := rune(0), 0
	for _, sep := range []rune{';', '\t', ',', '|'} {
		counts := map[int]int{}
		for _, ln := range sample {
			counts[countOutsideQuotes(ln, sep)]++
		}
		for n, freq := range counts {
			if n >= 1 && freq > bestScore {
				best, bestScore = sep, freq
			}
		}
	}
	if bestScore < 2 || bestScore*2 < len(sample) {
		return 0, false
	}
	return best, true
}

func countOutsideQuotes(line string, sep rune) int {
	inQuotes, n := false, 0
	for _, r := range line {
		switch {
		case r == '"':
			inQuotes = !inQuotes
		case r == sep && !inQuotes:
			n++
		}
	}
	return n
}

// decodeText — BOM/UTF-16/UTF-8, иначе явное предположение CP1251.
func decodeText(d *Document, data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return string(data[3:])
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		d.Warn("encoding_utf16le", "источник в UTF-16LE")
		return decodeUTF16(d, data[2:], binary.LittleEndian)
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		d.Warn("encoding_utf16be", "источник в UTF-16BE")
		return decodeUTF16(d, data[2:], binary.BigEndian)
	case utf8.Valid(data):
		return string(data)
	default:
		d.Warn("encoding_cp1251_assumed", "байты не UTF-8; принято CP1251, проверить кириллицу")
		var b strings.Builder
		for _, c := range data {
			b.WriteRune(cp1251Rune(c))
		}
		return b.String()
	}
}

func decodeUTF16(d *Document, data []byte, order binary.ByteOrder) string {
	if len(data)%2 != 0 {
		d.Warn("encoding_utf16_odd", "нечётная длина UTF-16, последний байт отброшен")
		data = data[:len(data)-1]
	}
	u := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		u = append(u, order.Uint16(data[i:i+2]))
	}
	return string(utf16.Decode(u))
}

// cp1251High — таблица 0x80..0xBF; 0xC0..0xFF = А..я линейно.
var cp1251High = [64]rune{
	0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021,
	0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
	0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x0098, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
	0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7,
	0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
	0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7,
	0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457,
}

func cp1251Rune(c byte) rune {
	switch {
	case c < 0x80:
		return rune(c)
	case c < 0xC0:
		return cp1251High[c-0x80]
	default:
		return rune(0x0410) + rune(c-0xC0)
	}
}