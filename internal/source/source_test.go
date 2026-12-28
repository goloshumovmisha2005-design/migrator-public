// Тесты парсеров Office: генерируем минимальные XLSX/DOCX с реальными
// пространствами имён и проверяем извлечение. Это доказательство, что
// парсеры работают на настоящем OOXML, а не на «плоском» XML без namespace.
//
// Путь: internal/source/source_test.go
package source

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// buildXLSX собирает книгу с одним листом: общие строки + числовая ячейка.
// Пространство имён ставится намеренно, как в реальных файлах Excel.
func buildXLSX(t *testing.T) []byte {
	t.Helper()
	const ns = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`
	workbook := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook ` + ns + `><sheets><sheet name="Правила" sheetId="1"/></sheets></workbook>`
	sst := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst ` + ns + ` count="2" uniqueCount="2"><si><t>Сервер</t></si><si><t>192.0.2.1</t></si></sst>`
	sheet := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet ` + ns + `><sheetData>
<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
<row r="2"><c r="A2"><v>443</v></c></row>
</sheetData></worksheet>`
	return zipBytes(t, map[string]string{
		"[Content_Types].xml":      `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`,
		"xl/workbook.xml":          workbook,
		"xl/sharedStrings.xml":     sst,
		"xl/worksheets/sheet1.xml": sheet,
	})
}

// buildDOCX собирает документ с параграфом и таблицей (w: namespace).
func buildDOCX(t *testing.T) []byte {
	t.Helper()
	const w = `xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"`
	doc := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document ` + w + `><w:body>
<w:p><w:r><w:t>Разрешить доступ бухгалтерии к 1С</w:t></w:r></w:p>
<w:tbl>
  <w:tr><w:tc><w:p><w:r><w:t>Источник</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Назначение</w:t></w:r></w:p></w:tc></w:tr>
  <w:tr><w:tc><w:p><w:r><w:t>192.0.2.0/24</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>10.0.0.1</w:t></w:r></w:p></w:tc></w:tr>
</w:tbl>
</w:body></w:document>`
	return zipBytes(t, map[string]string{
		"[Content_Types].xml": `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`,
		"_rels/.rels":         `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>`,
		"word/document.xml":   doc,
	})
}

func zipBytes(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fw, err := zw.Create(n)
		if err != nil {
			t.Fatalf("создание %s в zip: %v", n, err)
		}
		if _, err := fw.Write([]byte(files[n])); err != nil {
			t.Fatalf("запись %s: %v", n, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("закрытие zip: %v", err)
	}
	return buf.Bytes()
}

func TestParseXLSXExtractsCellsAndSheetName(t *testing.T) {
	out, err := ParseXLSX(buildXLSX(t))
	if err != nil {
		t.Fatalf("ParseXLSX: %v", err)
	}
	for _, want := range []string{"Сервер", "192.0.2.1", "443", "Правила"} {
		if !strings.Contains(out, want) {
			t.Errorf("XLSX: в выводе нет %q\nполучено:\n%s", want, out)
		}
	}
}

func TestParseDOCXExtractsParagraphAndTable(t *testing.T) {
	out, err := ParseDOCX(buildDOCX(t))
	if err != nil {
		t.Fatalf("ParseDOCX: %v", err)
	}
	for _, want := range []string{"Разрешить доступ бухгалтерии к 1С", "Источник", "192.0.2.0/24", "10.0.0.1"} {
		if !strings.Contains(out, want) {
			t.Errorf("DOCX: в выводе нет %q\nполучено:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "\t") {
		t.Errorf("DOCX: таблица не отрендерена через табуляцию\n%s", out)
	}
}

func TestDetectOfficeByContent(t *testing.T) {
	if k, err := DetectOffice(buildXLSX(t)); err != nil || k != "xlsx" {
		t.Fatalf("DetectOffice xlsx: %q %v", k, err)
	}
	if k, err := DetectOffice(buildDOCX(t)); err != nil || k != "docx" {
		t.Fatalf("DetectOffice docx: %q %v", k, err)
	}
	if _, err := DetectOffice([]byte("не zip")); err == nil {
		t.Fatal("DetectOffice на мусоре должен давать ошибку")
	}
}

func TestParseOfficeDispatchAndWrongExt(t *testing.T) {
	if _, err := ParseOffice("k.xlsx", buildXLSX(t)); err != nil {
		t.Fatalf("диспетчер xlsx: %v", err)
	}
	if _, err := ParseOffice("k.docx", buildDOCX(t)); err != nil {
		t.Fatalf("диспетчер docx: %v", err)
	}
	if _, err := ParseOffice("k.txt", []byte("x")); err == nil {
		t.Fatal("неподдерживаемое расширение должно отклоняться")
	}
	if !SupportedOffice("a.XLSX") || SupportedOffice("a.pdf") {
		t.Fatal("SupportedOffice регистронезависим и точен по списку")
	}
}

func TestParseOfficeFileFromDisk(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "book.xlsx")
	if err := os.WriteFile(p, buildXLSX(t), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := ParseOfficeFile(p)
	if err != nil {
		t.Fatalf("ParseOfficeFile: %v", err)
	}
	if !strings.Contains(out, "Сервер") {
		t.Fatalf("из файла не извлечено содержимое: %s", out)
	}
}

func TestParsersDoNotPanicOnTruncatedZip(t *testing.T) {
	if _, err := ParseXLSX(buildXLSX(t)[:10]); err == nil {
		t.Log("короткий срез не дал ошибки — допустимо, если совпал заголовок")
	}
	if _, err := ParseDOCX([]byte("PK\x03\x04обрезок")); err == nil {
		t.Fatal("мусор вместо docx должен давать ошибку, а не панику")
	}
}