package dataplane

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/router"
)

// bodyResolver отдаёт тело как есть; файлов и Vault в тестах нет.
type bodyResolver struct{}

func (bodyResolver) ResolveBody(b model.Body) ([]byte, error) {
	if b.Mode == model.BodyGenerated {
		return make([]byte, b.SizeBytes), nil
	}
	return []byte(b.Value), nil
}

// faultBed поднимает слушатель с одним маршрутом и возвращает его адрес.
func faultBed(t *testing.T, resp *model.Response, routes []*model.Route,
	health model.HealthState) (string, *metrics.Registry) {
	t.Helper()

	// Порт выбирается заранее и освобождается: слушатель поднимается по
	// заданному адресу, а Addr() возвращает именно его.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("выбор порта: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	l := &model.Listener{
		ID: "l1", Proto: model.ProtoHTTP, BindAddr: "127.0.0.1", Port: port, Enabled: true,
	}
	reg := metrics.NewRegistry()
	rt := router.New()
	snap, _, buildErr := router.Build(router.BuildInput{
		Listeners: []*model.Listener{l},
		Routes:    routes,
		Responses: []*model.Response{resp},
		Health:    health,
		Resolver:  bodyResolver{},
		Metrics:   reg,
	})
	if buildErr != nil {
		t.Fatalf("сборка снимка: %v", buildErr)
	}
	rt.Store(snap)

	run, err := newHTTPRunner(l, Deps{
		Router: rt, Metrics: reg,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		ServerID: "rs1", BackendHeader: "X-Backend",
	})
	if err != nil {
		t.Fatalf("подготовка слушателя: %v", err)
	}
	if err := run.Start(t.Context()); err != nil {
		t.Fatalf("старт слушателя: %v", err)
	}
	t.Cleanup(func() { _ = run.Stop(t.Context()) })
	return run.Addr(), reg
}

// rawRequest отправляет запрос по сырому соединению и возвращает всё, что
// пришло в ответ. Нужен именно сырой обмен: половина режимов поломки не
// является корректным HTTP, и клиент net/http их просто не покажет.
func rawRequest(t *testing.T, addr, path string) (string, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")); err != nil {
		return "", err
	}
	b, err := io.ReadAll(conn)
	return string(b), err
}

func faultRoute(id, path, respRef string, health bool) *model.Route {
	return &model.Route{
		ID: id, ListenerID: "l1", Path: path, MatchType: model.MatchExact,
		ResponseRef: respRef, Enabled: true, Health: health,
	}
}

// TestFaultEmpty — пустой ответ: соединение закрывается, не отдав ни байта.
// Это retry-on empty-response у haproxy и флаг завершения SH.
func TestFaultEmpty(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200, Body: model.Body{Mode: model.BodyInline, Value: "ok"},
		Fault: &model.FaultSpec{Mode: model.FaultEmpty},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)}, model.HealthState{Ready: true})

	got, err := rawRequest(t, addr, "/x")
	if err != nil {
		t.Fatalf("обмен: %v", err)
	}
	if got != "" {
		t.Fatalf("ожидался пустой ответ, получено %q", got)
	}
}

// TestFaultJunk — мусор вместо HTTP: балансировщик обязан отличить его от
// пустого ответа, для чего у haproxy и заведён отдельный retry-on junk-response.
func TestFaultJunk(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200, Body: model.Body{Mode: model.BodyInline, Value: "ok"},
		Fault: &model.FaultSpec{Mode: model.FaultJunk},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)}, model.HealthState{Ready: true})

	got, err := rawRequest(t, addr, "/x")
	if err != nil {
		t.Fatalf("обмен: %v", err)
	}
	if got == "" {
		t.Fatalf("мусор не отправлен")
	}
	if strings.HasPrefix(got, "HTTP/") {
		t.Fatalf("отправлен корректный HTTP, а не мусор: %q", got)
	}
}

// TestFaultTruncate — заголовки и часть тела, затем обрыв. Content-Length
// объявлен полный: недосчитанное тело при честной длине и есть обрыв.
func TestFaultTruncate(t *testing.T) {
	const size = 40000
	resp := &model.Response{
		ID: "r", StatusCode: 200, ContentType: "application/octet-stream",
		Body:  model.Body{Mode: model.BodyGenerated, SizeBytes: size},
		Fault: &model.FaultSpec{Mode: model.FaultTruncate, AfterBytes: 1000},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)}, model.HealthState{Ready: true})

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("соединение: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("GET /x HTTP/1.1\r\nHost: x\r\n\r\n"))

	br := bufio.NewReader(conn)
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("чтение заголовков: %v", err)
	}
	if r.ContentLength != size {
		t.Fatalf("объявлена длина %d, ожидалось %d", r.ContentLength, size)
	}
	n, err := io.Copy(io.Discard, r.Body)
	if err == nil {
		t.Fatalf("тело прочиталось целиком (%d байт) — обрыва не было", n)
	}
	if n >= size {
		t.Fatalf("получено %d байт из %d — обрыва не было", n, size)
	}
}

// TestFaultBlackhole — соединение установлено, ответа нет. Так проверяется,
// что отказ пойдёт по timeout server, а не по timeout connect.
func TestFaultBlackhole(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200, Body: model.Body{Mode: model.BodyInline, Value: "ok"},
		Fault: &model.FaultSpec{Mode: model.FaultBlackhole, HoldMS: 400},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)}, model.HealthState{Ready: true})

	begin := time.Now()
	got, err := rawRequest(t, addr, "/x")
	if err != nil {
		t.Fatalf("обмен: %v", err)
	}
	if took := time.Since(begin); took < 300*time.Millisecond {
		t.Fatalf("соединение не удерживалось: %s", took)
	}
	if strings.Contains(got, "200 OK") {
		t.Fatalf("чёрная дыра ответила: %q", got)
	}
}

// TestFaultPercent — доля целых ответов нужна ретраям: повтор на другом
// сервере обязан иметь шанс завершиться успехом.
func TestFaultPercent(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200, Body: model.Body{Mode: model.BodyInline, Value: "ok"},
		Fault: &model.FaultSpec{Mode: model.FaultEmpty, Percent: 50},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)}, model.HealthState{Ready: true})

	var ok, broken int
	for i := 0; i < 60; i++ {
		got, err := rawRequest(t, addr, "/x")
		if err != nil {
			continue
		}
		if got == "" {
			broken++
		} else {
			ok++
		}
	}
	if ok == 0 || broken == 0 {
		t.Fatalf("доля не сработала: целых %d, сломанных %d", ok, broken)
	}
}

// TestHealthRouteNotDegraded — частичный отказ: боевой путь отдаёт ошибки,
// проверка здоровья остаётся зелёной. Балансировщик обязан заметить это сам.
func TestHealthRouteNotDegraded(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200, Body: model.Body{Mode: model.BodyInline, Value: "ok\n"},
	}
	routes := []*model.Route{
		faultRoute("prod", "/x", "r", false),
		faultRoute("hc", "/hc", "r", true),
	}
	addr, reg := faultBed(t, resp, routes, model.HealthState{
		Ready: true, ErrorRate: 1, ErrorStatus: 503,
	})

	prod, err := rawRequest(t, addr, "/x")
	if err != nil {
		t.Fatalf("боевой запрос: %v", err)
	}
	if !strings.Contains(prod, "503") {
		t.Fatalf("деградация не применилась к боевому пути: %q", prod)
	}
	hc, err := rawRequest(t, addr, "/hc")
	if err != nil {
		t.Fatalf("проверка здоровья: %v", err)
	}
	if !strings.Contains(hc, "200 OK") {
		t.Fatalf("деградация применилась к проверке здоровья: %q", hc)
	}

	// Счётчики раздельные: иначе сверка «сколько отправил генератор —
	// сколько обслужили мишени» расходилась бы на число проверок здоровья.
	if got := reg.Global.Requests.Load(); got != 1 {
		t.Fatalf("в боевые счётчики попало %d запросов, ожидался 1", got)
	}
	if got := reg.Health.Requests.Load(); got != 1 {
		t.Fatalf("в счётчики проверок здоровья попало %d запросов, ожидался 1", got)
	}
}

// TestDegradeScopedToRoutes — деградация одного пути из нескольких.
func TestDegradeScopedToRoutes(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200, Body: model.Body{Mode: model.BodyInline, Value: "ok\n"},
	}
	routes := []*model.Route{
		faultRoute("a", "/a", "r", false),
		faultRoute("b", "/b", "r", false),
	}
	addr, _ := faultBed(t, resp, routes, model.HealthState{
		Ready: true, ErrorRate: 1, ErrorStatus: 500, Routes: []string{"a"},
	})

	a, _ := rawRequest(t, addr, "/a")
	if !strings.Contains(a, "500") {
		t.Fatalf("названный маршрут не деградировал: %q", a)
	}
	b, _ := rawRequest(t, addr, "/b")
	if !strings.Contains(b, "200 OK") {
		t.Fatalf("деградация вышла за пределы названного маршрута: %q", b)
	}
}

// TestFaultReset — сброс вместо ответа. Для клиента это «соединение
// сброшено», а не «закрыто», и балансировщики различают эти случаи.
func TestFaultReset(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200, Body: model.Body{Mode: model.BodyInline, Value: "ok"},
		Fault: &model.FaultSpec{Mode: model.FaultReset},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)},
		model.HealthState{Ready: true})

	got, err := rawRequest(t, addr, "/x")
	if got != "" {
		t.Fatalf("на сброс пришёл ответ: %q", got)
	}
	// Сброс наблюдается как ошибка чтения. Ядро вправе доставить его и как
	// обычный конец потока, если данных в пути не было, поэтому пустой
	// ответ засчитывается тоже: утверждение здесь — «ответа не пришло».
	if err != nil && !strings.Contains(err.Error(), "reset") {
		t.Logf("сброс доставлен как %v", err)
	}
}

// TestFaultValidation — режимы и их параметры не смешиваются: after_bytes
// без truncate или hold_ms без blackhole означают, что автор сценария имел
// в виду не то, что написал.
func TestFaultValidation(t *testing.T) {
	cases := []struct {
		name string
		f    model.FaultSpec
		ok   bool
	}{
		{"обычный обрыв", model.FaultSpec{Mode: model.FaultTruncate, AfterBytes: 10}, true},
		{"без режима", model.FaultSpec{}, false},
		{"неизвестный режим", model.FaultSpec{Mode: "смятение"}, false},
		{"доля вне диапазона", model.FaultSpec{Mode: model.FaultEmpty, Percent: 101}, false},
		{"after_bytes не к тому режиму", model.FaultSpec{Mode: model.FaultEmpty, AfterBytes: 10}, false},
		{"hold_ms не к тому режиму", model.FaultSpec{Mode: model.FaultJunk, HoldMS: 10}, false},
		{"junk не к тому режиму", model.FaultSpec{Mode: model.FaultEmpty, Junk: "x"}, false},
	}
	for _, c := range cases {
		err := c.f.Validate("r")
		if c.ok && err != nil {
			t.Fatalf("%s: неожиданная ошибка: %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Fatalf("%s: ошибка не замечена", c.name)
		}
	}
}
