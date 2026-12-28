// Package evtstream — конкурентный анализатор потока событий ИБ.
//
// Дедупликация и обработка запоздавших событий выполняются централизованно
// в читателе, до распределения по воркерам. Благодаря этому результат
// детерминирован и не зависит от числа исполнителей.
//
// Путь: internal/evtstream/event.go
package evtstream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// Event — одно событие информационной безопасности.
type Event struct {
	ID      string `json:"id"`
	TS      string `json:"ts"`
	Source  string `json:"source"`
	SrcIP   string `json:"src_ip"`
	DstIP   string `json:"dst_ip"`
	DstPort int    `json:"dst_port"`
	Action  string `json:"action"`
	Reason  string `json:"reason"`
}

// ParsedTS возвращает время события в виде time.Time.
func (e Event) ParsedTS() (time.Time, error) {
	return time.Parse(time.RFC3339, e.TS)
}

// dedupKey возвращает ключ дедупликации: источник плюс идентификатор.
func (e Event) dedupKey() string {
	return e.Source + "\x00" + e.ID
}

// ParseEvent разбирает одну строку JSON в событие.
func ParseEvent(line []byte) (Event, error) {
	var e Event
	if err := json.Unmarshal(line, &e); err != nil {
		return Event{}, fmt.Errorf("разбор события: %w", err)
	}
	return e, nil
}

// InputStats — счётчики обработки входа.
type InputStats struct {
	Accepted     int
	Rejected     int
	RejectedLate int
	RejectedDup  int
}

// ReadEvents читает поток событий из ридера построчно (JSON Lines).
//
// Поведение при проблемах:
//   - запись с ошибкой формата считается недопустимой, обработка продолжается;
//   - дубль отбрасывается и учитывается, обработка продолжается;
//   - запоздавшее событие отбрасывается и учитывается, обработка продолжается;
//   - ошибка чтения из источника считается фатальной и останавливает прогон.
func ReadEvents(ctx context.Context, r io.Reader, limit int, maxLate time.Duration,
	fn func(Event) error) (InputStats, error) {

	sc := bufio.NewScanner(r)
	const maxLineBytes = 1 << 20
	sc.Buffer(make([]byte, 64*1024), maxLineBytes)

	var stats InputStats
	seen := make(map[string]bool)
	var latest time.Time

	for sc.Scan() {
		if err := ctx.Err(); err != nil {
			return stats, nil
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		e, err := ParseEvent(line)
		if err != nil {
			stats.Rejected++
			continue
		}

		ts, terr := e.ParsedTS()
		if terr != nil {
			stats.Rejected++
			continue
		}

		key := e.dedupKey()
		if seen[key] {
			stats.RejectedDup++
			continue
		}

		if maxLate > 0 && !latest.IsZero() && ts.Before(latest.Add(-maxLate)) {
			stats.RejectedLate++
			continue
		}

		seen[key] = true
		if ts.After(latest) {
			latest = ts
		}

		if err := fn(e); err != nil {
			return stats, err
		}
		stats.Accepted++
		if limit > 0 && stats.Accepted >= limit {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return stats, fmt.Errorf("чтение потока: %w", err)
	}
	return stats, nil
}