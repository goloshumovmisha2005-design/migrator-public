// Package evtstream: правила анализа потока событий ИБ.
//
// Путь: internal/evtstream/rules.go
package evtstream

import (
	"fmt"
	"time"
)

// Finding — результат срабатывания правила.
type Finding struct {
	Rule     string  `json:"rule"`
	Severity string  `json:"severity"`
	Summary  string  `json:"summary"`
	Evidence []Event `json:"evidence"`
}

// Rule — правило анализа событий.
type Rule interface {
	Name() string
	OnEvent(e Event, emit func(Finding))
	Flush(emit func(Finding))
}

// RuleFactory создаёт новый экземпляр правила для одного воркера.
type RuleFactory func() Rule

// PortScanRule — правило сканирования портов.
type PortScanRule struct {
	Threshold int
	Window    time.Duration
	state     map[string]*scanState
}

type scanState struct {
	ports  map[int]bool
	first  time.Time
	events []Event
}

// NewPortScanRule создаёт правило сканирования портов.
func NewPortScanRule(threshold int, window time.Duration) *PortScanRule {
	return &PortScanRule{
		Threshold: threshold,
		Window:    window,
		state:     make(map[string]*scanState),
	}
}

func (r *PortScanRule) Name() string { return "port_scan" }

func (r *PortScanRule) OnEvent(e Event, emit func(Finding)) {
	if e.Action != "deny" {
		return
	}
	ts, err := e.ParsedTS()
	if err != nil {
		return
	}
	st, ok := r.state[e.SrcIP]
	if !ok {
		st = &scanState{ports: make(map[int]bool)}
		r.state[e.SrcIP] = st
	}
	if !st.first.IsZero() && ts.Sub(st.first) > r.Window {
		st.ports = make(map[int]bool)
		st.events = nil
		st.first = time.Time{}
	}
	if st.first.IsZero() {
		st.first = ts
	}
	st.ports[e.DstPort] = true
	st.events = append(st.events, e)

	if len(st.ports) >= r.Threshold {
		emit(Finding{
			Rule:     r.Name(),
			Severity: "high",
			Summary: fmt.Sprintf(
				"источник %s получил отказ на %d разных портов в окне наблюдения",
				e.SrcIP, len(st.ports)),
			Evidence: append([]Event(nil), st.events...),
		})
		st.ports = make(map[int]bool)
		st.events = nil
		st.first = time.Time{}
	}
}

func (r *PortScanRule) Flush(emit func(Finding)) {}

// UnapprovedPortRule — правило неразрешённого порта.
type UnapprovedPortRule struct {
	intervals []PortInterval
}

// NewUnapprovedPortRule создаёт правило из списка одиночных портов.
func NewUnapprovedPortRule(approvedPorts []int) *UnapprovedPortRule {
	ivs := make([]PortInterval, 0, len(approvedPorts))
	for _, p := range approvedPorts {
		ivs = append(ivs, PortInterval{Low: p, High: p})
	}
	return &UnapprovedPortRule{intervals: ivs}
}

// NewUnapprovedPortRuleFromIntervals создаёт правило из готовых интервалов.
func NewUnapprovedPortRuleFromIntervals(ivs []PortInterval) *UnapprovedPortRule {
	return &UnapprovedPortRule{intervals: ivs}
}

// NewUnapprovedPortRuleFromSpecs создаёт правило из строковых спецификаций.
func NewUnapprovedPortRuleFromSpecs(specs []string) (*UnapprovedPortRule, error) {
	ivs, err := ParsePortSpecs(specs)
	if err != nil {
		return nil, err
	}
	return &UnapprovedPortRule{intervals: ivs}, nil
}

func (r *UnapprovedPortRule) Name() string { return "unapproved_port" }

func (r *UnapprovedPortRule) isApproved(port int) bool {
	for _, iv := range r.intervals {
		if iv.Contains(port) {
			return true
		}
	}
	return false
}

func (r *UnapprovedPortRule) OnEvent(e Event, emit func(Finding)) {
	if e.Action != "allow" {
		return
	}
	if r.isApproved(e.DstPort) {
		return
	}
	emit(Finding{
		Rule:     r.Name(),
		Severity: "medium",
		Summary: fmt.Sprintf(
			"разрешённое событие на неразрешённый порт %d (%s -> %s)",
			e.DstPort, e.SrcIP, e.DstIP),
		Evidence: []Event{e},
	})
}

func (r *UnapprovedPortRule) Flush(emit func(Finding)) {}

// DefaultRuleFactories возвращает фабрики правил по теме проекта.
func DefaultRuleFactories(approvedPorts []int) []RuleFactory {
	return []RuleFactory{
		func() Rule { return NewPortScanRule(5, 60*time.Second) },
		func() Rule { return NewUnapprovedPortRule(approvedPorts) },
	}
}