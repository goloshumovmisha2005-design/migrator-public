// Package evtstream: конкурентный конвейер анализа событий ИБ.
//
// Путь: internal/evtstream/pipeline.go
package evtstream

import (
	"context"
	"fmt"
	"hash/fnv"
	"io"
	"sync"
	"time"
)

// PipelineConfig — параметры конкурентного конвейера.
type PipelineConfig struct {
	Workers   int
	QueueSize int
	MaxLate   time.Duration
}

func (c PipelineConfig) withDefaults() PipelineConfig {
	out := c
	if out.Workers <= 0 {
		out.Workers = 4
	}
	if out.QueueSize <= 0 {
		out.QueueSize = 64
	}
	return out
}

// Pipeline — конкурентный конвейер анализа событий.
type Pipeline struct {
	cfg       PipelineConfig
	factories []RuleFactory
}

// NewPipeline создаёт конвейер из конфигурации и фабрик правил.
func NewPipeline(cfg PipelineConfig, factories []RuleFactory) *Pipeline {
	return &Pipeline{cfg: cfg.withDefaults(), factories: factories}
}

// Run выполняет конкурентный анализ потока событий и возвращает отчёт.
func (p *Pipeline) Run(ctx context.Context, r io.Reader, limit int) (*Report, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	inputs := make([]chan Event, p.cfg.Workers)
	for i := range inputs {
		inputs[i] = make(chan Event, p.cfg.QueueSize)
	}
	findings := make(chan Finding, p.cfg.QueueSize)

	var wg sync.WaitGroup
	for i := 0; i < p.cfg.Workers; i++ {
		wg.Add(1)
		go p.worker(ctx, inputs[i], findings, &wg)
	}

	var collectMu sync.Mutex
	var collected []Finding
	collectDone := make(chan struct{})
	go func() {
		defer close(collectDone)
		for f := range findings {
			collectMu.Lock()
			collected = append(collected, f)
			collectMu.Unlock()
		}
	}()

	stats, readErr := ReadEvents(ctx, r, limit, p.cfg.MaxLate, func(e Event) error {
		idx := p.shardOf(e)
		select {
		case inputs[idx] <- e:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	for _, ch := range inputs {
		close(ch)
	}
	wg.Wait()
	close(findings)
	<-collectDone

	rep := NewReport()
	rep.Stats = stats
	collectMu.Lock()
	for _, f := range collected {
		rep.AddFinding(f)
	}
	collectMu.Unlock()
	rep.Sort()

	if readErr != nil && readErr != context.Canceled && readErr != context.DeadlineExceeded {
		return rep, fmt.Errorf("конвейер: %w", readErr)
	}
	return rep, nil
}

func (p *Pipeline) shardOf(e Event) int {
	h := fnv.New32a()
	h.Write([]byte(e.SrcIP))
	return int(h.Sum32()) % p.cfg.Workers
}

func (p *Pipeline) worker(ctx context.Context, in <-chan Event, out chan<- Finding, wg *sync.WaitGroup) {
	defer wg.Done()
	rules := make([]Rule, 0, len(p.factories))
	for _, f := range p.factories {
		rules = append(rules, f())
	}
	emit := func(f Finding) {
		select {
		case out <- f:
		case <-ctx.Done():
		}
	}
	for {
		select {
		case <-ctx.Done():
			flushRules(rules, emit)
			return
		case e, ok := <-in:
			if !ok {
				flushRules(rules, emit)
				return
			}
			for _, r := range rules {
				r.OnEvent(e, emit)
			}
		}
	}
}

func flushRules(rules []Rule, emit func(Finding)) {
	for _, r := range rules {
		r.Flush(emit)
	}
}