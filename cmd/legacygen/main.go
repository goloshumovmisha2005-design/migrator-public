// cmd/legacygen — генератор синтетических выгрузок сторонних МСЭ.
//
// Реальные выгрузки содержат конфиденциальные данные и не передаются,
// поэтому проверка конвейера идёт на синтетике с адресами из RFC 5737.
// Вывод детерминирован: одинаковые флаги дают одинаковые байты.
//
// Путь: cmd/legacygen/main.go
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"migrator-go/internal/legacy"
)

func main() { os.Exit(run()) }

func run() int {
	out := flag.String("out", "output/legacy", "каталог вывода (не должен попадать в git)")
	format := flag.String("format", "all", "pfsense | checkpoint | asa | fortigate | all")
	rules := flag.Int("rules", 6, "число правил в каждой выгрузке")
	flag.Parse()

	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: каталог вывода:", err)
		return 2
	}

	type item struct {
		name string
		file string
		data []byte
	}
	var items []item

	add := func(name, file string, data []byte) {
		items = append(items, item{name: name, file: file, data: data})
	}

	switch *format {
	case "pfsense":
		add("pfsense", "pfsense.xml", legacy.GenPfSenseXML(legacy.GenOptions{RuleCount: *rules, WithAny: true}))
	case "checkpoint":
		add("checkpoint", "checkpoint.json", legacy.GenCheckPointJSON(legacy.CPGenOptions{RuleCount: *rules}))
	case "asa":
		add("asa", "asa.conf", legacy.GenASAConfig(legacy.TextGenOptions{RuleCount: *rules, WithAny: true}))
	case "fortigate":
		add("fortigate", "fortigate.conf", legacy.GenFortiGateConfig(legacy.TextGenOptions{RuleCount: *rules, WithAny: true}))
	case "all":
		add("pfsense", "pfsense.xml", legacy.GenPfSenseXML(legacy.GenOptions{RuleCount: *rules, WithAny: true}))
		add("checkpoint", "checkpoint.json", legacy.GenCheckPointJSON(legacy.CPGenOptions{RuleCount: *rules}))
		add("asa", "asa.conf", legacy.GenASAConfig(legacy.TextGenOptions{RuleCount: *rules, WithAny: true}))
		add("fortigate", "fortigate.conf", legacy.GenFortiGateConfig(legacy.TextGenOptions{RuleCount: *rules, WithAny: true}))
	default:
		fmt.Fprintf(os.Stderr, "ERROR: неизвестный формат %q\n", *format)
		return 2
	}

	for _, it := range items {
		path := filepath.Join(*out, it.file)
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, it.data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: запись:", err)
			return 2
		}
		if err := os.Rename(tmp, path); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: фиксация:", err)
			return 2
		}
		fmt.Printf("OK %-11s -> %s (%d байт)\n", it.name, path, len(it.data))
	}
	fmt.Printf("\nВыгрузок записано: %d в %s\n", len(items), *out)
	fmt.Println("Это синтетика. Совпадение с реальной выгрузкой вендора не доказано.")
	return 0
}