// cmd/evt-analyzer — точка входа анализатора событий ИБ (ДЗ №1).
//
// Код возврата: 0 — успешно, 1 — обнаружены события высокой серьёзности,
// 2 — инфраструктурная ошибка.
//
// Путь: cmd/evt-analyzer/main.go
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"migrator-go/internal/evtstream"
)

func main() { os.Exit(run()) }

func run() int {
	inputPath := flag.String("in", "", "файл событий в формате JSON Lines (пусто = стандартный ввод)")
	servicesPath := flag.String("services", "", "путь к services.json нейтрального пакета")
	reportPath := flag.String("report", "", "путь для записи JSON-отчёта (пусто = только текст)")
	workers := flag.Int("workers", 4, "число воркеров конвейера")
	queueSize := flag.Int("queue", 64, "размер ограниченной очереди на воркера")
	limit := flag.Int("limit", 0, "лимит обрабатываемых событий (0 = без лимита)")
	timeout := flag.Duration("timeout", 30*time.Second, "лимит времени прогона")
	flag.Parse()

	var intervals []evtstream.PortInterval
	if *servicesPath != "" {
		specs, err := evtstream.LoadApprovedPortSpecs(*servicesPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			return 2
		}
		intervals, err = evtstream.ParsePortSpecs(specs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: некорректные порты в", *servicesPath, ":", err)
			return 2
		}
	}

	factories := buildFactories(intervals)

	var reader io.Reader
	if *inputPath != "" {
		f, err := os.Open(*inputPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR:", err)
			return 2
		}
		defer f.Close()
		reader = f
	} else {
		reader = os.Stdin
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	p := evtstream.NewPipeline(evtstream.PipelineConfig{
		Workers:   *workers,
		QueueSize: *queueSize,
	}, factories)
	rep, err := p.Run(ctx, reader, *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}

	fmt.Print(rep.RenderText())
	if *reportPath != "" {
		data, err := rep.Marshal()
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: сериализация отчёта:", err)
			return 2
		}
		if err := os.WriteFile(*reportPath, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "ERROR: запись отчёта:", err)
			return 2
		}
		fmt.Println("отчёт:", *reportPath)
	}

	if rep.HasHigh() {
		return 1
	}
	return 0
}

func buildFactories(intervals []evtstream.PortInterval) []evtstream.RuleFactory {
	return []evtstream.RuleFactory{
		func() evtstream.Rule { return evtstream.NewPortScanRule(5, 60*time.Second) },
		func() evtstream.Rule { return evtstream.NewUnapprovedPortRuleFromIntervals(intervals) },
	}
}