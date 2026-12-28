// Тесты конкурентного конвейера: обнаружение, детерминизм, отмена.
// Путь: internal/evtstream/pipeline_test.go
package evtstream

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func sampleEvents() string {
	lines := []string{
		`{"id":"e1","ts":"2026-12-27T10:00:00Z","source":"ngfw","src_ip":"203.0.113.9","dst_ip":"192.0.2.1","dst_port":21,"action":"deny","reason":"policy"}`,
		`{"id":"e2","ts":"2026-12-27T10:00:01Z","source":"ngfw","src_ip":"203.0.113.9","dst_ip":"192.0.2.1","dst_port":22,"action":"deny","reason":"policy"}`,
		`{"id":"e3","ts":"2026-12-27T10:00:02Z","source":"ngfw","src_ip":"203.0.113.9","dst_ip":"192.0.2.1","dst_port":23,"action":"deny","reason":"policy"}`,
		`{"id":"e4","ts":"2026-12-27T10:00:03Z","source":"ngfw","src_ip":"203.0.113.9","dst_ip":"192.0.2.1","dst_port":24,"action":"deny","reason":"policy"}`,
		`{"id":"e5","ts":"2026-12-27T10:00:04Z","source":"ngfw","src_ip":"203.0.113.9","dst_ip":"192.0.2.1","dst_port":25,"action":"deny","reason":"policy"}`,
		`{"id":"e6","ts":"2026-12-27T10:01:00Z","source":"ngfw","src_ip":"198.51.100.7","dst_ip":"192.0.2.2","dst_port":9999,"action":"allow","reason":""}`,
		`{"id":"e7","ts":"2026-12-27T10:01:05Z","source":"ngfw","src_ip":"198.51.100.7","dst_ip":"192.0.2.2","dst_port":443,"action":"allow","reason":""}`,
	}
	return strings.Join(lines, "\n")
}

func TestPipelineDetectsScanAndUnapproved(t *testing.T) {
	factories := DefaultRuleFactories([]int{443})
	p := NewPipeline(PipelineConfig{Workers: 3, QueueSize: 16}, factories)

	rep, err := p.Run(context.Background(), bytes.NewBufferString(sampleEvents()), 0)
	if err != nil {
		t.Fatalf("прогон: %v", err)
	}
	if rep.Stats.Accepted != 7 {
		t.Fatalf("ожидалось 7 событий, получено %d", rep.Stats.Accepted)
	}
	if rep.ByRule["port_scan"] != 1 {
		t.Fatalf("ожидалось одно срабатывание сканирования, получено %d", rep.ByRule["port_scan"])
	}
	if rep.ByRule["unapproved_port"] != 1 {
		t.Fatalf("ожидалось одно срабатывание неразрешённого порта, получено %d", rep.ByRule["unapproved_port"])
	}
	if !rep.HasHigh() {
		t.Fatal("сканирование портов должно давать высокую серьёзность")
	}
}

func TestPipelineDeterministic(t *testing.T) {
	factories := DefaultRuleFactories([]int{443})
	var first []byte
	for i := 0; i < 2; i++ {
		p := NewPipeline(PipelineConfig{Workers: 4, QueueSize: 8}, factories)
		rep, err := p.Run(context.Background(), bytes.NewBufferString(sampleEvents()), 0)
		if err != nil {
			t.Fatalf("прогон %d: %v", i, err)
		}
		data, err := rep.Marshal()
		if err != nil {
			t.Fatalf("сериализация %d: %v", i, err)
		}
		if i == 0 {
			first = data
			continue
		}
		if !bytes.Equal(first, data) {
			t.Fatal("отчёт должен быть детерминированным между прогонами")
		}
	}
}

func TestPipelineLimitStopsEarly(t *testing.T) {
	factories := DefaultRuleFactories([]int{443})
	p := NewPipeline(PipelineConfig{Workers: 2, QueueSize: 8}, factories)
	rep, err := p.Run(context.Background(), bytes.NewBufferString(sampleEvents()), 3)
	if err != nil {
		t.Fatalf("прогон с лимитом: %v", err)
	}
	if rep.Stats.Accepted != 3 {
		t.Fatalf("ожидалось 3 события по лимиту, получено %d", rep.Stats.Accepted)
	}
	if rep.ByRule["port_scan"] != 0 {
		t.Fatal("при лимите 3 события сканирование не должно сработать")
	}
}

func TestPipelineCancel(t *testing.T) {
	factories := DefaultRuleFactories([]int{443})
	p := NewPipeline(PipelineConfig{Workers: 2, QueueSize: 8}, factories)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.Run(ctx, bytes.NewBufferString(sampleEvents()), 0)
	if err != nil {
		t.Fatalf("прогон после отмены должен завершиться без ошибки, получено %v", err)
	}
}