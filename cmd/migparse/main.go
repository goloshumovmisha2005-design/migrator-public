// CLI слоя извлечения: каталог файлов -> extract.json + report.json.
// Секретов нет; доступ к API целевых NGFW появится только в слое агента
// и будет читаться исключительно из переменных окружения.
//
// Путь: cmd/migparse/main.go
package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"migrator-go/internal/source"
)

type fileRef struct{ rel, abs string }

type blockedDoc struct {
	Path   string `json:"path"`
	Format string `json:"format"`
	Reason string `json:"reason"`
}

type report struct {
	Schema              string         `json:"schema"`
	Documents           int            `json:"documents"`
	Formats             map[string]int `json:"formats"`
	IssueCodes          map[string]int `json:"issue_codes"`
	Blocked             []blockedDoc   `json:"blocked"`
	DocumentsWithIssues []string       `json:"documents_with_issues"`
	Ready               bool           `json:"ready"`
}

func main() { os.Exit(run()) }

func run() int {
	in := flag.String("in", "inbox", "каталог с исходными файлами конфигураций")
	out := flag.String("out", "output/extract", "каталог результатов")
	maxBytes := flag.Int64("max-bytes", source.MaxFileBytes, "лимит размера одного файла")
	strict := flag.Bool("strict", false, "код возврата 2 при любых предупреждениях")
	flag.Parse()

	rootAbs, err := filepath.Abs(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}
	outAbs, err := filepath.Abs(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}
	if st, err := os.Stat(rootAbs); err != nil || !st.IsDir() {
		fmt.Fprintln(os.Stderr, "ERROR: каталог -in не найден:", rootAbs)
		return 2
	}

	files, skipped, err := collect(rootAbs, outAbs)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}
	docs := append([]source.Document{}, skipped...)
	for _, f := range files {
		st, err := os.Stat(f.abs)
		if err != nil {
			d := source.Document{Path: f.rel, Format: "unreadable"}
			d.Warn("stat_failed", err.Error())
			docs = append(docs, d)
			continue
		}
		if st.Size() > *maxBytes {
			d := source.Document{Path: f.rel, Format: "skipped", Bytes: int(st.Size())}
			d.Warnf("file_too_large", "%d байт > лимита %d", st.Size(), *maxBytes)
			docs = append(docs, d)
			continue
		}
		data, err := os.ReadFile(f.abs)
		if err != nil {
			d := source.Document{Path: f.rel, Format: "unreadable"}
			d.Warn("read_failed", err.Error())
			docs = append(docs, d)
			continue
		}
		docs = append(docs, source.Parse(f.rel, data))
	}

	bundle := source.NewBundle(docs)
	rep := buildReport(bundle)
	if err := source.WriteJSON(filepath.Join(outAbs, "extract.json"), bundle); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}
	if err := source.WriteJSON(filepath.Join(outAbs, "report.json"), rep); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}
	printSummary(rep, outAbs)
	if !rep.Ready || (*strict && len(rep.IssueCodes) > 0) {
		return 2
	}
	return 0
}

func collect(root, outAbs string) ([]fileRef, []source.Document, error) {
	var files []fileRef
	var skipped []source.Document
	err := filepath.WalkDir(root, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		if de.IsDir() {
			if abs == outAbs {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if de.Type()&os.ModeSymlink != 0 {
			d := source.Document{Path: rel, Format: "skipped"}
			d.Warn("symlink_skipped", "символические ссылки не читаются")
			skipped = append(skipped, d)
			return nil
		}
		if !de.Type().IsRegular() {
			d := source.Document{Path: rel, Format: "skipped"}
			d.Warn("irregular_file", "не обычный файл")
			skipped = append(skipped, d)
			return nil
		}
		files = append(files, fileRef{rel: rel, abs: p})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].Path < skipped[j].Path })
	return files, skipped, err
}

func buildReport(b source.Bundle) report {
	rep := report{
		Schema:              b.Schema,
		Documents:           len(b.Documents),
		Formats:             map[string]int{},
		IssueCodes:          map[string]int{},
		Blocked:             []blockedDoc{},
		DocumentsWithIssues: []string{},
	}
	for _, d := range b.Documents {
		rep.Formats[d.Format]++
		if reason, bad := source.BlockedReason(d.Format); bad {
			rep.Blocked = append(rep.Blocked, blockedDoc{Path: d.Path, Format: d.Format, Reason: reason})
		}
		if len(d.Issues) > 0 {
			rep.DocumentsWithIssues = append(rep.DocumentsWithIssues, d.Path)
		}
		for _, it := range d.Issues {
			rep.IssueCodes[it.Code]++
		}
	}
	sort.Slice(rep.Blocked, func(i, j int) bool { return rep.Blocked[i].Path < rep.Blocked[j].Path })
	sort.Strings(rep.DocumentsWithIssues)
	rep.Ready = len(rep.Blocked) == 0
	return rep
}

func printSummary(rep report, outAbs string) {
	fmt.Println("=== ИЗВЛЕЧЕНИЕ (без записи на устройства) ===")
	fmt.Println("документов:", rep.Documents)
	fmt.Println("форматы:")
	for _, k := range sortedKeys(rep.Formats) {
		fmt.Printf("  %-10s %d\n", k, rep.Formats[k])
	}
	if len(rep.IssueCodes) > 0 {
		fmt.Println("предупреждения:")
		for _, k := range sortedKeys(rep.IssueCodes) {
			fmt.Printf("  %-28s %d\n", k, rep.IssueCodes[k])
		}
	}
	if len(rep.Blocked) > 0 {
		fmt.Println("НЕ РАЗОБРАНО (нужна конвертация исходника):")
		for _, b := range rep.Blocked {
			fmt.Printf("  %s [%s] — %s\n", b.Path, b.Format, b.Reason)
		}
	}
	fmt.Println("результат:", filepath.Join(outAbs, "extract.json"))
	fmt.Println("отчёт:   ", filepath.Join(outAbs, "report.json"))
	if rep.Ready {
		fmt.Println("STATUS: EXTRACTED")
	} else {
		fmt.Println("STATUS: BLOCKED")
	}
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}