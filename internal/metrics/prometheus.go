package metrics

import (
	"bufio"
	"io"
	"strconv"
	"strings"
	"sync"
)

// Collector — источник дополнительных метрик (Vault, сертификаты и т.п.).
// Реализация просто дописывает строки в формате экспозиции Prometheus.
type Collector func(w *Writer)

// Writer — тонкая обёртка над bufio.Writer с помощниками для формата Prometheus.
type Writer struct {
	bw *bufio.Writer
}

// Help пишет строку HELP.
func (w *Writer) Help(name, help string) {
	w.bw.WriteString("# HELP ")
	w.bw.WriteString(name)
	w.bw.WriteByte(' ')
	w.bw.WriteString(help)
	w.bw.WriteByte('\n')
}

// Type пишет строку TYPE.
func (w *Writer) Type(name, typ string) {
	w.bw.WriteString("# TYPE ")
	w.bw.WriteString(name)
	w.bw.WriteByte(' ')
	w.bw.WriteString(typ)
	w.bw.WriteByte('\n')
}

// Label — пара «имя-значение» метки.
type Label struct {
	Name  string
	Value string
}

// escapeLabel экранирует значение метки по правилам формата экспозиции.
func escapeLabel(s string) string {
	if !strings.ContainsAny(s, `\"`+"\n") {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(s)
}

// Metric пишет одно значение метрики с метками.
func (w *Writer) Metric(name string, labels []Label, value string) {
	w.bw.WriteString(name)
	if len(labels) > 0 {
		w.bw.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				w.bw.WriteByte(',')
			}
			w.bw.WriteString(l.Name)
			w.bw.WriteString(`="`)
			w.bw.WriteString(escapeLabel(l.Value))
			w.bw.WriteByte('"')
		}
		w.bw.WriteByte('}')
	}
	w.bw.WriteByte(' ')
	w.bw.WriteString(value)
	w.bw.WriteByte('\n')
}

// Int пишет целочисленное значение метрики.
func (w *Writer) Int(name string, labels []Label, v int64) {
	w.Metric(name, labels, strconv.FormatInt(v, 10))
}

// Float пишет вещественное значение метрики.
func (w *Writer) Float(name string, labels []Label, v float64) {
	w.Metric(name, labels, strconv.FormatFloat(v, 'g', -1, 64))
}

var collectorsMu sync.RWMutex
var collectors []Collector

// RegisterCollector добавляет источник дополнительных метрик.
func RegisterCollector(c Collector) {
	collectorsMu.Lock()
	collectors = append(collectors, c)
	collectorsMu.Unlock()
}

// WritePrometheus пишет все метрики в формате экспозиции Prometheus.
func (r *Registry) WritePrometheus(out io.Writer) error {
	bw := bufio.NewWriterSize(out, 32*1024)
	w := &Writer{bw: bw}

	g := r.Global.Snapshot()

	w.Help("rsctl_uptime_seconds", "Время работы сервера в секундах.")
	w.Type("rsctl_uptime_seconds", "gauge")
	w.Float("rsctl_uptime_seconds", nil, r.Uptime().Seconds())

	w.Help("rsctl_requests_per_second", "Текущее число запросов в секунду (скользящий срез за 1 с).")
	w.Type("rsctl_requests_per_second", "gauge")
	w.Int("rsctl_requests_per_second", nil, r.RPS())

	w.Help("rsctl_requests_total", "Суммарное число обработанных запросов.")
	w.Type("rsctl_requests_total", "counter")
	w.Int("rsctl_requests_total", nil, g.Requests)

	w.Help("rsctl_errors_total", "Суммарное число ошибок обработки.")
	w.Type("rsctl_errors_total", "counter")
	w.Int("rsctl_errors_total", nil, g.Errors)

	w.Help("rsctl_bytes_in_total", "Суммарно принято байт.")
	w.Type("rsctl_bytes_in_total", "counter")
	w.Int("rsctl_bytes_in_total", nil, g.BytesIn)

	w.Help("rsctl_bytes_out_total", "Суммарно отправлено байт.")
	w.Type("rsctl_bytes_out_total", "counter")
	w.Int("rsctl_bytes_out_total", nil, g.BytesOut)

	w.Help("rsctl_active_connections", "Число активных соединений.")
	w.Type("rsctl_active_connections", "gauge")
	w.Int("rsctl_active_connections", nil, g.ActiveConns)

	// Разбивка по слушателям.
	w.Help("rsctl_listener_requests_total", "Число запросов по слушателям.")
	w.Type("rsctl_listener_requests_total", "counter")
	ids := r.ListenerIDs()
	snaps := make(map[string]StatsSnapshot, len(ids))
	for _, id := range ids {
		s := r.Listener(id).Snapshot()
		snaps[id] = s
		w.Int("rsctl_listener_requests_total", []Label{{"listener", id}}, s.Requests)
	}

	w.Help("rsctl_listener_active_connections", "Активные соединения по слушателям.")
	w.Type("rsctl_listener_active_connections", "gauge")
	for _, id := range ids {
		w.Int("rsctl_listener_active_connections", []Label{{"listener", id}}, snaps[id].ActiveConns)
	}

	w.Help("rsctl_listener_bytes_out_total", "Отправлено байт по слушателям.")
	w.Type("rsctl_listener_bytes_out_total", "counter")
	for _, id := range ids {
		w.Int("rsctl_listener_bytes_out_total", []Label{{"listener", id}}, snaps[id].BytesOut)
	}

	// Классы кодов ответа.
	w.Help("rsctl_responses_total", "Число ответов по классам кодов.")
	w.Type("rsctl_responses_total", "counter")
	classes := []struct {
		name string
		val  func(StatsSnapshot) int64
	}{
		{"1xx", func(s StatsSnapshot) int64 { return s.Status1xx }},
		{"2xx", func(s StatsSnapshot) int64 { return s.Status2xx }},
		{"3xx", func(s StatsSnapshot) int64 { return s.Status3xx }},
		{"4xx", func(s StatsSnapshot) int64 { return s.Status4xx }},
		{"5xx", func(s StatsSnapshot) int64 { return s.Status5xx }},
	}
	for _, c := range classes {
		w.Int("rsctl_responses_total", []Label{{"class", c.name}}, c.val(g))
	}

	// Гистограмма латентности в формате Prometheus (кумулятивные бакеты).
	w.Help("rsctl_request_duration_seconds", "Распределение времени обработки запроса.")
	w.Type("rsctl_request_duration_seconds", "histogram")
	var cum int64
	for i, b := range g.Latency.Buckets {
		cum += b
		var le string
		if i >= len(g.Latency.BoundsUS) {
			le = "+Inf"
		} else {
			le = strconv.FormatFloat(float64(g.Latency.BoundsUS[i])/1e6, 'g', -1, 64)
		}
		w.Int("rsctl_request_duration_seconds_bucket", []Label{{"le", le}}, cum)
	}
	w.Float("rsctl_request_duration_seconds_sum", nil, float64(g.Latency.SumMicros)/1e6)
	w.Int("rsctl_request_duration_seconds_count", nil, g.Latency.Count)

	// Дополнительные источники метрик (Vault, сроки сертификатов и пр.).
	collectorsMu.RLock()
	cs := make([]Collector, len(collectors))
	copy(cs, collectors)
	collectorsMu.RUnlock()
	for _, c := range cs {
		c(w)
	}

	return bw.Flush()
}
