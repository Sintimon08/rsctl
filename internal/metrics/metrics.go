// Package metrics реализует сбор статистики без блокировок.
//
// Ключевое требование: сервер является мишенью для нагрузочного тестирования,
// поэтому учёт метрик не должен становиться узким местом. Все счётчики —
// атомарные и «расшитые» (striped) по нескольким ячейкам, выровненным по
// строкам кэша, чтобы исключить false sharing между ядрами. Ни один мьютекс
// не берётся на горячем пути запроса.
package metrics

import (
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// shardCount — число ячеек счётчика. Степень двойки, чтобы индекс брался маской.
const shardCount = 16

// cacheLine — размер строки кэша на типичных x86-64/arm64.
const cacheLine = 64

// cell — атомарный int64, занимающий отдельную строку кэша.
type cell struct {
	v atomic.Int64
	_ [cacheLine - 8]byte
}

// Counter — расшитый атомарный счётчик.
//
// Add пишет в псевдослучайную ячейку, что размазывает конкуренцию между ядрами.
// Load суммирует ячейки; сумма точна в момент отсутствия конкурентных записей и
// «почти точна» под нагрузкой, чего для статистики достаточно.
type Counter struct {
	shards [shardCount]cell
}

// Add прибавляет n (может быть отрицательным — используется для gauge).
func (c *Counter) Add(n int64) {
	c.AddShard(Shard(), n)
}

// AddShard прибавляет n в заданную ячейку.
//
// Ячейка выбирается вызывающим и переиспользуется на все счётчики одного
// запроса. Так выбор делается один раз вместо двух десятков: на горячем пути
// мишени одно обращение обновляет счётчики слушателя, глобальные, маршрутные
// и три ячейки гистограммы, и Shard на каждое из них стоил заметно больше
// самого сложения.
func (c *Counter) AddShard(shard uint32, n int64) {
	c.shards[shard&(shardCount-1)].v.Add(n)
}

// Shard выбирает ячейку для записи.
//
// Псевдослучайный выбор размазывает конкуренцию между ядрами: попадание
// разных ядер в одну строку кэша тем реже, чем больше ячеек.
func Shard() uint32 { return rand.Uint32() }

// Inc прибавляет единицу.
func (c *Counter) Inc() { c.Add(1) }

// IncShard прибавляет единицу в заданную ячейку.
func (c *Counter) IncShard(shard uint32) { c.AddShard(shard, 1) }

// Dec вычитает единицу.
func (c *Counter) Dec() { c.Add(-1) }

// Load возвращает суммарное значение.
func (c *Counter) Load() int64 {
	var sum int64
	for i := range c.shards {
		sum += c.shards[i].v.Load()
	}
	return sum
}

// Reset обнуляет счётчик.
func (c *Counter) Reset() {
	for i := range c.shards {
		c.shards[i].v.Store(0)
	}
}

// latencyBoundsUS — верхние границы бакетов гистограммы латентности, микросекунды.
var latencyBoundsUS = [...]int64{
	100, 250, 500,
	1_000, 2_500, 5_000,
	10_000, 25_000, 50_000,
	100_000, 250_000, 500_000,
	1_000_000, 2_500_000, 5_000_000,
	10_000_000,
}

// bucketCount — число бакетов, включая переполнение (+Inf).
const bucketCount = len(latencyBoundsUS) + 1

// Histogram — гистограмма латентности с атомарными бакетами.
//
// Наблюдение стоит одну атомарную операцию на бакет плюс одну на сумму,
// поэтому пригодно для горячего пути.
type Histogram struct {
	buckets [bucketCount]cell
	sumUS   Counter
	count   Counter
}

// Observe регистрирует одно измерение длительности.
func (h *Histogram) Observe(d time.Duration) { h.ObserveShard(Shard(), d) }

// ObserveShard регистрирует измерение, записывая суммы в заданную ячейку.
func (h *Histogram) ObserveShard(shard uint32, d time.Duration) {
	us := d.Microseconds()
	idx := bucketIndex(us)
	h.buckets[idx].v.Add(1)
	h.sumUS.AddShard(shard, us)
	h.count.IncShard(shard)
}

// bucketIndex находит бакет двоичным поиском по границам.
func bucketIndex(us int64) int {
	lo, hi := 0, len(latencyBoundsUS)
	for lo < hi {
		mid := (lo + hi) / 2
		if us <= latencyBoundsUS[mid] {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

// Reset обнуляет гистограмму.
func (h *Histogram) Reset() {
	for i := range h.buckets {
		h.buckets[i].v.Store(0)
	}
	h.sumUS.Reset()
	h.count.Reset()
}

// HistogramSnapshot — слепок гистограммы для отдачи наружу.
type HistogramSnapshot struct {
	Count     int64   `json:"count"`
	MeanMS    float64 `json:"mean_ms"`
	P50MS     float64 `json:"p50_ms"`
	P90MS     float64 `json:"p90_ms"`
	P99MS     float64 `json:"p99_ms"`
	Buckets   []int64 `json:"buckets"`
	BoundsUS  []int64 `json:"bounds_us"`
	SumMicros int64   `json:"sum_micros"`
}

// Snapshot строит слепок гистограммы и приблизительные квантили.
func (h *Histogram) Snapshot() HistogramSnapshot {
	counts := make([]int64, bucketCount)
	var total int64
	for i := range h.buckets {
		counts[i] = h.buckets[i].v.Load()
		total += counts[i]
	}
	sum := h.sumUS.Load()
	s := HistogramSnapshot{
		Count:     total,
		Buckets:   counts,
		BoundsUS:  latencyBoundsUS[:],
		SumMicros: sum,
	}
	if total > 0 {
		s.MeanMS = float64(sum) / float64(total) / 1000
		s.P50MS = quantile(counts, total, 0.50)
		s.P90MS = quantile(counts, total, 0.90)
		s.P99MS = quantile(counts, total, 0.99)
	}
	return s
}

// quantile приблизительно оценивает квантиль по бакетам.
// Возвращает верхнюю границу бакета, в который попал искомый ранг, в миллисекундах.
func quantile(counts []int64, total int64, q float64) float64 {
	target := int64(float64(total) * q)
	var acc int64
	for i, c := range counts {
		acc += c
		if acc >= target {
			if i >= len(latencyBoundsUS) {
				// Бакет переполнения: нижней границей считаем последний порог.
				return float64(latencyBoundsUS[len(latencyBoundsUS)-1]) / 1000
			}
			return float64(latencyBoundsUS[i]) / 1000
		}
	}
	return 0
}

// Stats — набор счётчиков одного объекта наблюдения (слушателя, маршрута или всего сервера).
type Stats struct {
	Requests    Counter
	BytesIn     Counter
	BytesOut    Counter
	Errors      Counter
	ActiveConns Counter
	// AcceptedConns считает принятые соединения (TCP) или датаграммы (UDP/ICMP).
	AcceptedConns Counter
	// Status1xx..Status5xx — разбивка по классам кодов ответа (только HTTP).
	Status1xx Counter
	Status2xx Counter
	Status3xx Counter
	Status4xx Counter
	Status5xx Counter

	Latency Histogram
}

// ObserveStatus увеличивает счётчик соответствующего класса кода ответа.
func (s *Stats) ObserveStatus(code int) { s.ObserveStatusShard(Shard(), code) }

// ObserveStatusShard делает то же в заданную ячейку.
func (s *Stats) ObserveStatusShard(shard uint32, code int) {
	switch {
	case code < 200:
		s.Status1xx.IncShard(shard)
	case code < 300:
		s.Status2xx.IncShard(shard)
	case code < 400:
		s.Status3xx.IncShard(shard)
	case code < 500:
		s.Status4xx.IncShard(shard)
	default:
		s.Status5xx.IncShard(shard)
	}
}

// ObserveHTTP учитывает один обслуженный запрос целиком.
//
// Собран в один вызов намеренно: все счётчики одного запроса пишутся в общую
// ячейку, выбранную единожды.
func (s *Stats) ObserveHTTP(shard uint32, status int, bytesIn, bytesOut int64, d time.Duration) {
	s.Requests.IncShard(shard)
	s.BytesIn.AddShard(shard, bytesIn)
	s.BytesOut.AddShard(shard, bytesOut)
	s.ObserveStatusShard(shard, status)
	s.Latency.ObserveShard(shard, d)
	if status >= 500 {
		s.Errors.IncShard(shard)
	}
}

// Reset обнуляет все счётчики, кроме активных соединений
// (их обнулять нельзя — это gauge реально существующих коннектов).
func (s *Stats) Reset() {
	s.Requests.Reset()
	s.BytesIn.Reset()
	s.BytesOut.Reset()
	s.Errors.Reset()
	s.AcceptedConns.Reset()
	s.Status1xx.Reset()
	s.Status2xx.Reset()
	s.Status3xx.Reset()
	s.Status4xx.Reset()
	s.Status5xx.Reset()
	s.Latency.Reset()
}

// StatsSnapshot — слепок счётчиков для JSON-ответа.
type StatsSnapshot struct {
	Requests      int64             `json:"requests"`
	BytesIn       int64             `json:"bytes_in"`
	BytesOut      int64             `json:"bytes_out"`
	Errors        int64             `json:"errors"`
	ActiveConns   int64             `json:"active_conns"`
	AcceptedConns int64             `json:"accepted_conns"`
	Status1xx     int64             `json:"status_1xx"`
	Status2xx     int64             `json:"status_2xx"`
	Status3xx     int64             `json:"status_3xx"`
	Status4xx     int64             `json:"status_4xx"`
	Status5xx     int64             `json:"status_5xx"`
	Latency       HistogramSnapshot `json:"latency"`
}

// Snapshot строит слепок счётчиков.
func (s *Stats) Snapshot() StatsSnapshot {
	return StatsSnapshot{
		Requests:      s.Requests.Load(),
		BytesIn:       s.BytesIn.Load(),
		BytesOut:      s.BytesOut.Load(),
		Errors:        s.Errors.Load(),
		ActiveConns:   s.ActiveConns.Load(),
		AcceptedConns: s.AcceptedConns.Load(),
		Status1xx:     s.Status1xx.Load(),
		Status2xx:     s.Status2xx.Load(),
		Status3xx:     s.Status3xx.Load(),
		Status4xx:     s.Status4xx.Load(),
		Status5xx:     s.Status5xx.Load(),
		Latency:       s.Latency.Snapshot(),
	}
}

// historyPoint — одна точка временного ряда для графика на дашборде.
type historyPoint struct {
	TS       int64 `json:"ts"`
	Requests int64 `json:"requests"`
	Errors   int64 `json:"errors"`
	BytesOut int64 `json:"bytes_out"`
}

// historyLen — сколько секундных точек храним (10 минут).
const historyLen = 600

// Registry — реестр всех метрик сервера.
//
// Горячий путь получает *Stats один раз при старте слушателя и дальше работает
// с указателем, поэтому обращений к мапе и блокировок в обработчике запроса нет.
type Registry struct {
	Global Stats
	// Health — счётчики запросов к проверкам здоровья, отдельно от боевых.
	//
	// Разделение обязательно для сверки «сколько отправил генератор — сколько
	// обслужили мишени»: проверки здоровья делает балансировщик, а не
	// генератор, и в общем счётчике они выглядели бы как расхождение,
	// растущее пропорционально длительности прогона.
	Health Stats

	mu        sync.RWMutex
	listeners map[string]*Stats
	routes    map[string]*Stats

	// Кольцевой буфер истории для графика.
	histMu  sync.Mutex
	history []historyPoint
	histIdx int
	histCnt int

	// Предыдущие значения для расчёта дельт (только в горутине сэмплера).
	prevRequests int64
	prevErrors   int64
	prevBytesOut int64

	// Текущий мгновенный RPS, обновляется сэмплером.
	rps       atomic.Int64
	errRate   atomic.Int64 // ошибок в секунду
	startedAt time.Time
}

// NewRegistry создаёт реестр метрик.
func NewRegistry() *Registry {
	return &Registry{
		listeners: make(map[string]*Stats),
		routes:    make(map[string]*Stats),
		history:   make([]historyPoint, historyLen),
		startedAt: time.Now(),
	}
}

// Listener возвращает (создавая при необходимости) счётчики слушателя.
func (r *Registry) Listener(id string) *Stats {
	r.mu.RLock()
	s, ok := r.listeners[id]
	r.mu.RUnlock()
	if ok {
		return s
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.listeners[id]; ok {
		return s
	}
	s = &Stats{}
	r.listeners[id] = s
	return s
}

// Route возвращает (создавая при необходимости) счётчики маршрута.
func (r *Registry) Route(id string) *Stats {
	r.mu.RLock()
	s, ok := r.routes[id]
	r.mu.RUnlock()
	if ok {
		return s
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.routes[id]; ok {
		return s
	}
	s = &Stats{}
	r.routes[id] = s
	return s
}

// DropListener удаляет счётчики слушателя (при удалении слушателя).
func (r *Registry) DropListener(id string) {
	r.mu.Lock()
	delete(r.listeners, id)
	r.mu.Unlock()
}

// DropRoute удаляет счётчики маршрута.
func (r *Registry) DropRoute(id string) {
	r.mu.Lock()
	delete(r.routes, id)
	r.mu.Unlock()
}

// ListenerIDs возвращает отсортированный список идентификаторов слушателей с метриками.
func (r *Registry) ListenerIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.listeners))
	for id := range r.listeners {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// RouteIDs возвращает отсортированный список идентификаторов маршрутов с метриками.
func (r *Registry) RouteIDs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.routes))
	for id := range r.routes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Reset обнуляет все счётчики и историю.
func (r *Registry) Reset() {
	r.Global.Reset()
	r.Health.Reset()
	r.mu.RLock()
	for _, s := range r.listeners {
		s.Reset()
	}
	for _, s := range r.routes {
		s.Reset()
	}
	r.mu.RUnlock()

	r.histMu.Lock()
	r.history = make([]historyPoint, historyLen)
	r.histIdx, r.histCnt = 0, 0
	r.histMu.Unlock()

	r.prevRequests, r.prevErrors, r.prevBytesOut = r.Global.Requests.Load(), r.Global.Errors.Load(), r.Global.BytesOut.Load()
	r.rps.Store(0)
	r.errRate.Store(0)
}

// RPS возвращает текущее число запросов в секунду.
func (r *Registry) RPS() int64 { return r.rps.Load() }

// ErrorsPerSec возвращает текущее число ошибок в секунду.
func (r *Registry) ErrorsPerSec() int64 { return r.errRate.Load() }

// Uptime возвращает время работы реестра (фактически — сервера).
func (r *Registry) Uptime() time.Duration { return time.Since(r.startedAt) }

// Sample снимает секундный срез. Вызывается сэмплером раз в секунду.
func (r *Registry) Sample() {
	req := r.Global.Requests.Load()
	errs := r.Global.Errors.Load()
	out := r.Global.BytesOut.Load()

	dReq := req - r.prevRequests
	dErr := errs - r.prevErrors
	dOut := out - r.prevBytesOut
	if dReq < 0 {
		dReq = 0
	}
	if dErr < 0 {
		dErr = 0
	}
	if dOut < 0 {
		dOut = 0
	}
	r.prevRequests, r.prevErrors, r.prevBytesOut = req, errs, out
	r.rps.Store(dReq)
	r.errRate.Store(dErr)

	r.histMu.Lock()
	r.history[r.histIdx] = historyPoint{
		TS:       time.Now().Unix(),
		Requests: dReq,
		Errors:   dErr,
		BytesOut: dOut,
	}
	r.histIdx = (r.histIdx + 1) % historyLen
	if r.histCnt < historyLen {
		r.histCnt++
	}
	r.histMu.Unlock()
}

// History возвращает последние n секундных точек в хронологическом порядке.
func (r *Registry) History(n int) []historyPoint {
	r.histMu.Lock()
	defer r.histMu.Unlock()
	if n <= 0 || n > r.histCnt {
		n = r.histCnt
	}
	out := make([]historyPoint, 0, n)
	// Идём назад от последней записанной точки.
	start := (r.histIdx - n + historyLen) % historyLen
	for i := 0; i < n; i++ {
		out = append(out, r.history[(start+i)%historyLen])
	}
	return out
}

// StartSampler запускает фоновый сэмплер, снимающий срез раз в секунду.
// Останавливается при закрытии done.
func (r *Registry) StartSampler(done <-chan struct{}) {
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				r.Sample()
			}
		}
	}()
}
