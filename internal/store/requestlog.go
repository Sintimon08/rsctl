package store

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rsctl/rsctl/internal/dataplane"
)

// RequestLog собирает сведения о последних входящих запросах.
//
// Задача непростая: метод вызывается с горячего пути, где может быть более ста
// тысяч обращений в секунду, а буфер на 200 записей защищён мьютексом. Если
// брать мьютекс на каждом запросе, борьба за него сама станет узким местом.
//
// Поэтому запись в буфер пропускается через временной шлюз: в буфер попадает
// не более одной записи за minInterval (по умолчанию 5 мс, то есть около
// 200 записей в секунду). Шлюз реализован на атомарном сравнении с обменом,
// поэтому в подавляющем большинстве вызовов путь состоит из одной атомарной
// загрузки и сравнения. Для дашборда, показывающего «последние запросы»,
// такая выборка полностью достаточна, а счётчики при этом остаются точными —
// они считаются отдельно и не зависят от этого шлюза.
type RequestLog struct {
	mu    sync.Mutex
	ring  []dataplane.RequestRecord
	idx   int
	count int

	// lastAt — момент последней записи в буфер, наносекунды Unix.
	lastAt      atomic.Int64
	minInterval int64

	// Подробный журнал каждого запроса (по умолчанию выключен).
	logger     *slog.Logger
	logEnabled bool
	logSample  int64
	seq        atomic.Int64
}

// RequestLogOptions — параметры создания журнала запросов.
type RequestLogOptions struct {
	// RingSize — сколько последних запросов хранить для дашборда.
	RingSize int
	// SampleIntervalMS — минимальный интервал между записями в буфер.
	SampleIntervalMS int
	// DetailedLog включает построчное журналирование запросов.
	DetailedLog bool
	// LogSample: 1 — писать каждый запрос, N — каждый N-й.
	LogSample int
	Logger    *slog.Logger
}

// NewRequestLog создаёт журнал запросов.
func NewRequestLog(o RequestLogOptions) *RequestLog {
	if o.RingSize <= 0 {
		o.RingSize = 200
	}
	if o.SampleIntervalMS <= 0 {
		o.SampleIntervalMS = 5
	}
	if o.LogSample < 1 {
		o.LogSample = 1
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &RequestLog{
		ring:        make([]dataplane.RequestRecord, o.RingSize),
		minInterval: int64(o.SampleIntervalMS) * int64(time.Millisecond),
		logger:      o.Logger,
		logEnabled:  o.DetailedLog,
		logSample:   int64(o.LogSample),
	}
}

// ObserveRequest вызывается data-plane для каждого обслуженного обращения.
func (r *RequestLog) ObserveRequest(rec dataplane.RequestRecord) {
	if r.logEnabled {
		n := r.seq.Add(1)
		if r.logSample <= 1 || n%r.logSample == 0 {
			r.logger.Info("запрос",
				"слушатель", rec.ListenerID,
				"протокол", rec.Proto,
				"источник", rec.Remote,
				"метод", rec.Method,
				"путь", rec.Path,
				"код", rec.Status,
				"маршрут", rec.RouteID,
				"байт_из", rec.BytesOut,
				"мс", rec.DurationMS,
			)
		}
	}

	// Временной шлюз: подавляющее большинство вызовов завершается здесь.
	now := rec.Time.UnixNano()
	if now == 0 {
		now = time.Now().UnixNano()
	}
	last := r.lastAt.Load()
	if now-last < r.minInterval {
		return
	}
	if !r.lastAt.CompareAndSwap(last, now) {
		// Другая горутина уже заняла этот слот — пропускаем.
		return
	}

	r.mu.Lock()
	r.ring[r.idx] = rec
	r.idx = (r.idx + 1) % len(r.ring)
	if r.count < len(r.ring) {
		r.count++
	}
	r.mu.Unlock()
}

// Recent возвращает последние n записей, новые первыми.
func (r *RequestLog) Recent(n int) []dataplane.RequestRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n <= 0 || n > r.count {
		n = r.count
	}
	out := make([]dataplane.RequestRecord, 0, n)
	for i := 0; i < n; i++ {
		pos := (r.idx - 1 - i + len(r.ring)*2) % len(r.ring)
		out = append(out, r.ring[pos])
	}
	return out
}

// Clear очищает буфер.
func (r *RequestLog) Clear() {
	r.mu.Lock()
	r.ring = make([]dataplane.RequestRecord, len(r.ring))
	r.idx, r.count = 0, 0
	r.mu.Unlock()
}
