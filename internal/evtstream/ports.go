// Package evtstream: разбор спецификаций портов нейтрального пакета.
//
// Путь: internal/evtstream/ports.go
package evtstream

import (
	"fmt"
	"strconv"
	"strings"
)

// PortInterval — интервал портов включительно.
type PortInterval struct {
	Low  int
	High int
}

// Contains проверяет вхождение порта в интервал.
func (iv PortInterval) Contains(p int) bool {
	return p >= iv.Low && p <= iv.High
}

// ParsePortSpec разбирает одну спецификацию порта в интервал.
func ParsePortSpec(spec string) (PortInterval, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return PortInterval{}, fmt.Errorf("пустая спецификация порта")
	}
	if i := strings.Index(spec, "-"); i >= 0 {
		lowStr := strings.TrimSpace(spec[:i])
		highStr := strings.TrimSpace(spec[i+1:])
		low, err := strconv.Atoi(lowStr)
		if err != nil {
			return PortInterval{}, fmt.Errorf("нижняя граница %q: %w", lowStr, err)
		}
		high, err := strconv.Atoi(highStr)
		if err != nil {
			return PortInterval{}, fmt.Errorf("верхняя граница %q: %w", highStr, err)
		}
		if low > high {
			return PortInterval{}, fmt.Errorf("интервал %q: нижняя граница больше верхней", spec)
		}
		if low < 0 || high > 65535 {
			return PortInterval{}, fmt.Errorf("интервал %q вне диапазона 0-65535", spec)
		}
		return PortInterval{Low: low, High: high}, nil
	}
	p, err := strconv.Atoi(spec)
	if err != nil {
		return PortInterval{}, fmt.Errorf("порт %q: %w", spec, err)
	}
	if p < 0 || p > 65535 {
		return PortInterval{}, fmt.Errorf("порт %q вне диапазона 0-65535", spec)
	}
	return PortInterval{Low: p, High: p}, nil
}

// ParsePortSpecs разбирает набор спецификаций в интервалы.
func ParsePortSpecs(specs []string) ([]PortInterval, error) {
	out := make([]PortInterval, 0, len(specs))
	for _, s := range specs {
		iv, err := ParsePortSpec(s)
		if err != nil {
			return nil, err
		}
		out = append(out, iv)
	}
	return out, nil
}