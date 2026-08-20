package metrics

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCounterConcurrentAccuracy проверяет, что расшитый счётчик не теряет
// инкременты при конкурентной записи. Это существенно: счётчики пишутся
// с горячего пути одновременно всеми ядрами.
func TestCounterConcurrentAccuracy(t *testing.T) {
	var c Counter
	const goroutines, perGoroutine = 32, 5000

	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perGoroutine; j++ {
				c.Inc()
			}
		}()
	}
	wg.Wait()

	want := int64(goroutines * perGoroutine)
	if got := c.Load(); got != want {
		t.Errorf("счётчик потерял инкременты: получено %d, ожидалось %d", got, want)
	}
}

// TestCounterHandlesDecrement проверяет работу счётчика как gauge.
func TestCounterHandlesDecrement(t *testing.T) {
	var c Counter
	for i := 0; i < 100; i++ {
		c.Inc()
	}
	for i := 0; i < 40; i++ {
		c.Dec()
	}
	if got := c.Load(); got != 60 {
		t.Errorf("получено %d, ожидалось 60", got)
	}
	c.Reset()
	if got := c.Load(); got != 0 {
		t.Errorf("после сброса ожидался ноль, получено %d", got)
	}
}

// TestBucketIndex проверяет попадание измерений в нужные бакеты.
func TestBucketIndex(t *testing.T) {
	cases := []struct {
		us   int64
		want int
	}{
		{0, 0},                                 // меньше первой границы 100 мкс
		{100, 0},                               // ровно на границе — включительно
		{101, 1},                               // следующий бакет
		{10_000_000, len(latencyBoundsUS) - 1}, // ровно последняя граница
		{99_000_000, len(latencyBoundsUS)},     // переполнение
	}
	for _, c := range cases {
		if got := bucketIndex(c.us); got != c.want {
			t.Errorf("bucketIndex(%d) = %d, ожидалось %d", c.us, got, c.want)
		}
	}
}

// TestHistogramQuantiles проверяет оценку квантилей.
func TestHistogramQuantiles(t *testing.T) {
	var h Histogram
	// 98 быстрых измерений и два медленных: 99-й по порядку уже попадает
	// в медленный бакет, поэтому p99 обязан его отразить.
	// (При 99 быстрых и одном медленном p99 остался бы малым — и это было бы
	// верно: девяносто девятый из ста результатов действительно быстрый.)
	for i := 0; i < 98; i++ {
		h.Observe(50 * time.Microsecond)
	}
	h.Observe(2 * time.Second)
	h.Observe(2 * time.Second)

	s := h.Snapshot()
	if s.Count != 100 {
		t.Fatalf("ожидалось 100 измерений, получено %d", s.Count)
	}
	if s.P50MS > 0.2 {
		t.Errorf("p50 должен остаться малым, получено %.3f мс", s.P50MS)
	}
	if s.P99MS < 100 {
		t.Errorf("p99 должен отражать медленное измерение, получено %.3f мс", s.P99MS)
	}
	if s.MeanMS <= 0 {
		t.Error("среднее должно быть положительным")
	}

	h.Reset()
	if h.Snapshot().Count != 0 {
		t.Error("после сброса гистограмма должна быть пустой")
	}
}

// TestStatsObserveStatus проверяет разбивку по классам кодов ответа.
func TestStatsObserveStatus(t *testing.T) {
	var s Stats
	for _, code := range []int{100, 200, 201, 301, 404, 418, 500, 503} {
		s.ObserveStatus(code)
	}
	snap := s.Snapshot()
	if snap.Status1xx != 1 || snap.Status2xx != 2 || snap.Status3xx != 1 ||
		snap.Status4xx != 2 || snap.Status5xx != 2 {
		t.Errorf("неверная разбивка по классам: %+v", snap)
	}
}

// TestResetKeepsActiveConnections проверяет, что обнуление счётчиков не
// затрагивает число активных соединений: это показатель реально открытых
// коннектов, и обнулять его нельзя — значение стало бы отрицательным
// при закрытии уже учтённых соединений.
func TestResetKeepsActiveConnections(t *testing.T) {
	var s Stats
	s.ActiveConns.Add(7)
	s.Requests.Add(100)

	s.Reset()

	if s.Requests.Load() != 0 {
		t.Error("счётчик запросов должен обнуляться")
	}
	if got := s.ActiveConns.Load(); got != 7 {
		t.Errorf("активные соединения не должны обнуляться, получено %d", got)
	}
}

// TestRegistryReturnsStableStats проверяет, что реестр отдаёт один и тот же
// указатель — горячий путь получает его однажды и дальше не обращается к мапе.
func TestRegistryReturnsStableStats(t *testing.T) {
	r := NewRegistry()
	a := r.Listener("web")
	b := r.Listener("web")
	if a != b {
		t.Error("повторный запрос счётчиков слушателя должен давать тот же указатель")
	}
	a.Requests.Inc()
	if b.Requests.Load() != 1 {
		t.Error("счётчики должны быть общими")
	}

	r.DropListener("web")
	if c := r.Listener("web"); c == a {
		t.Error("после удаления должен создаваться новый набор счётчиков")
	}
}

// TestHistoryOrder проверяет, что история отдаётся в хронологическом порядке.
func TestHistoryOrder(t *testing.T) {
	r := NewRegistry()
	for i := 1; i <= 5; i++ {
		r.Global.Requests.Add(int64(i * 10))
		r.Sample()
	}
	h := r.History(5)
	if len(h) != 5 {
		t.Fatalf("ожидалось 5 точек, получено %d", len(h))
	}
	// Дельты должны возрастать: 10, 20, 30, 40, 50.
	for i := 1; i < len(h); i++ {
		if h[i].Requests <= h[i-1].Requests {
			t.Errorf("точки истории не в хронологическом порядке: %v", h)
			break
		}
	}
}

// TestPrometheusExposition проверяет формат экспозиции метрик.
func TestPrometheusExposition(t *testing.T) {
	r := NewRegistry()
	r.Global.Requests.Add(5)
	r.Global.ObserveStatus(200)
	r.Global.Latency.Observe(time.Millisecond)
	r.Listener("web").Requests.Add(3)

	var sb strings.Builder
	if err := r.WritePrometheus(&sb); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	out := sb.String()

	for _, needle := range []string{
		"# HELP rsctl_requests_total",
		"# TYPE rsctl_requests_total counter",
		"rsctl_requests_total 5",
		`rsctl_listener_requests_total{listener="web"} 3`,
		`rsctl_responses_total{class="2xx"} 1`,
		`rsctl_request_duration_seconds_bucket{le="+Inf"}`,
		"rsctl_request_duration_seconds_count 1",
	} {
		if !strings.Contains(out, needle) {
			t.Errorf("в экспозиции нет строки %q", needle)
		}
	}
}

// TestEscapeLabel проверяет экранирование значений меток.
func TestEscapeLabel(t *testing.T) {
	cases := map[string]string{
		"обычный":       "обычный",
		`с "кавычками"`: `с \"кавычками\"`,
		`со \слэшем`:    `со \\слэшем`,
		"с\nпереводом":  `с\nпереводом`,
	}
	for in, want := range cases {
		if got := escapeLabel(in); got != want {
			t.Errorf("escapeLabel(%q) = %q, ожидалось %q", in, got, want)
		}
	}
}
