// Единая точка разбора выгрузки стороннего МСЭ в нейтральный пакет.
//
// Зачем: выбор парсера и билдера по формату нужен и CLI (cmd/migconvert),
// и веб-интерфейсу. Держать его в package main нельзя: оттуда он недоступен.
// Здесь он становится частью библиотеки и проверяется тестами legacy.
//
// Зоны передаются явно: интерфейсы источника сопоставляются зонам, плюс
// зоны источника и назначения по умолчанию. Эвристик нет: без сопоставления
// пакет блокируется, а не переносится с подстановкой any.
//
// Путь: internal/legacy/dispatch.go
package legacy

import (
	"fmt"
	"strings"
)

// Форматы выгрузок, распознаваемые диспетчером.
const (
	FormatAuto       = "auto"
	FormatPfSense    = "pfsense"
	FormatCheckPoint = "checkpoint"
	FormatASA        = "asa"
	FormatFortiGate  = "fortigate"
)

// SupportedFormats возвращает список форматов для интерфейса и справки.
func SupportedFormats() []string {
	return []string{FormatPfSense, FormatCheckPoint, FormatASA, FormatFortiGate}
}

// DetectFormat определяет формат по содержимому, затем по расширению.
// Текстовые выгрузки ASA и FortiGate по содержимому различимы не всегда,
// поэтому для .conf/.txt формат требуется указывать явно.
func DetectFormat(data []byte, name string) (string, error) {
	head := strings.TrimSpace(string(data))
	lower := strings.ToLower(head)
	switch {
	case strings.HasPrefix(head, "<"):
		return FormatPfSense, nil
	case strings.HasPrefix(head, "{"), strings.HasPrefix(head, "["):
		return FormatCheckPoint, nil
	case strings.Contains(lower, "config firewall"):
		return FormatFortiGate, nil
	case strings.Contains(lower, "access-list"), strings.Contains(lower, "object network"):
		return FormatASA, nil
	}
	switch strings.ToLower(filepathExt(name)) {
	case ".xml":
		return FormatPfSense, nil
	case ".json":
		return FormatCheckPoint, nil
	case ".conf", ".txt", ".cfg":
		return "", fmt.Errorf("текстовая выгрузка: укажите формат asa или fortigate явно")
	}
	return "", fmt.Errorf("формат не распознан: укажите формат явно")
}

// filepathExt — локальная обёртка, чтобы не тянуть path/filepath в диспетчер.
func filepathExt(name string) string {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return ""
	}
	return name[i:]
}

// ConvertAuto разбирает выгрузку в нейтральный пакет по формату.
// Возвращает пакет, фактически использованный формат и ошибку.
//
// ifaces — сопоставление имён интерфейсов источника зонам.
// srcZone и dstZone — зоны по умолчанию для форматов, где зон в правиле нет.
func ConvertAuto(data []byte, format string, ifaces map[string]string, srcZone, dstZone string) (Package, string, error) {
	detected := format
	if detected == FormatAuto || detected == "" {
		d, err := DetectFormat(data, "")
		if err != nil {
			return Package{}, "", err
		}
		detected = d
	}

	switch detected {
	case FormatPfSense:
		prof := PfSenseProfile()
		root, err := prof.Parse(data)
		if err != nil {
			return Package{}, detected, err
		}
		raw, err := prof.Extract(root)
		if err != nil {
			return Package{}, detected, err
		}
		pkg, err := Build(raw, ZoneMapping{Interfaces: ifaces, DestZone: dstZone}, "pfsense-config-xml")
		return pkg, detected, err

	case FormatCheckPoint:
		root, err := ParseJSON(data)
		if err != nil {
			return Package{}, detected, err
		}
		pkg, err := BuildCheckPoint(root, CheckPointZones{SourceZone: srcZone, DestZone: dstZone},
			"checkpoint-show-policy-package")
		return pkg, detected, err

	case FormatASA:
		m, err := ParseASA(data)
		if err != nil {
			return Package{}, detected, err
		}
		pkg, err := BuildRefModel(m, RefZones{Interfaces: ifaces, DefaultSource: srcZone, DefaultDest: dstZone})
		return pkg, detected, err

	case FormatFortiGate:
		m, err := ParseFortiGate(data)
		if err != nil {
			return Package{}, detected, err
		}
		pkg, err := BuildRefModel(m, RefZones{Interfaces: ifaces, DefaultSource: srcZone, DefaultDest: dstZone})
		return pkg, detected, err

	default:
		return Package{}, detected, fmt.Errorf("неизвестный формат %q", format)
	}
}

// ParseIfaces разбирает строки вида "lan=Trusted" в карту сопоставления.
// Пустые строки и строки без '=' игнорируются, дубликаты берут последнее значение.
func ParseIfaces(lines []string) map[string]string {
	out := make(map[string]string)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.Index(line, "=")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:i])
		v := strings.TrimSpace(line[i+1:])
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}