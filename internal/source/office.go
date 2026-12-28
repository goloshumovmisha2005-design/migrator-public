// Package source: диспетчер форматов Office и детект по содержимому.
//
// Расширение — эвристика для удобства; детект по содержимому — защита от
// неверного расширения. Оба не обращаются к сети и не читают секретов.
//
// Путь: internal/source/office.go
package source

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SupportedOffice возвращает true для расширений, которые умеет диспетчер.
func SupportedOffice(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".xlsx", ".xlsm", ".xltx", ".docx":
		return true
	default:
		return false
	}
}

// ParseOffice разбирает файл по расширению. Возвращает ошибку для
// неподдерживаемого расширения, чтобы вызывающий код отличал формат от сбоя.
func ParseOffice(name string, data []byte) (string, error) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".xlsx", ".xlsm", ".xltx":
		return ParseXLSX(data)
	case ".docx":
		return ParseDOCX(data)
	default:
		return "", fmt.Errorf("неподдерживаемый формат файла: %s", filepath.Ext(name))
	}
}

// ParseOfficeFile читает файл с диска и разбирает его как Office.
func ParseOfficeFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return ParseOffice(path, data)
}

// DetectOffice определяет формат по содержимому ZIP, а не по расширению.
func DetectOffice(data []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("файл не является контейнером Office (zip): %w", err)
	}
	hasWorkbook, hasDocument := false, false
	for _, f := range zr.File {
		if f.Name == "xl/workbook.xml" {
			hasWorkbook = true
		}
		if f.Name == "word/document.xml" {
			hasDocument = true
		}
	}
	switch {
	case hasWorkbook:
		return "xlsx", nil
	case hasDocument:
		return "docx", nil
	default:
		return "", fmt.Errorf("формат Office не распознан: отсутствуют обязательные файлы")
	}
}

// DetectOfficeFile определяет формат файла с диска по содержимому.
func DetectOfficeFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return DetectOffice(data)
}