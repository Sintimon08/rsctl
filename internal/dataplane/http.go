package dataplane

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/textproto"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/payload"
	"github.com/rsctl/rsctl/internal/router"
)

// Встроенные health-эндпоинты.
//
// Они обрабатываются после пользовательских маршрутов, поэтому их можно
// переопределить, но раньше ответа по умолчанию, чтобы тот их не затенял.
const (
	pathHealthz = "/healthz"
	pathLivez   = "/livez"
	pathReadyz  = "/readyz"
)

// httpRunner обслуживает слушатель HTTP-семейства.
type httpRunner struct {
	listener *model.Listener
	deps     Deps
	proto    model.Proto
	addr     string

	stats  *metrics.Stats
	global *metrics.Stats
	// health — счётчики запросов к проверкам здоровья, отдельно от боевых.
	health *metrics.Stats
	holder *certstore.Holder
	// tlsCfg — готовая конфигурация TLS; nil для открытых слушателей.
	tlsCfg *tls.Config

	// backendHeaderKey и backendHeaderVal — заголовок с идентификатором
	// мишени, приведённый к каноническому виду один раз при создании.
	// Пусты, если идентификатор не задан.
	backendHeaderKey string
	backendHeaderVal []string

	mu        sync.Mutex
	servers   []*http.Server
	rawListen []net.Listener
	wg        sync.WaitGroup
	started   bool
}

// newHTTPRunner готовит слушатель HTTP/HTTPS/H2C.
func newHTTPRunner(l *model.Listener, deps Deps) (*httpRunner, error) {
	r := &httpRunner{
		listener: l,
		deps:     deps,
		proto:    l.Proto,
		addr:     l.Addr(),
		stats:    deps.Metrics.Listener(l.ID),
		global:   &deps.Metrics.Global,
		health:   &deps.Metrics.Health,
	}
	if deps.BackendHeader != "" && deps.ServerID != "" {
		r.backendHeaderKey = textproto.CanonicalMIMEHeaderKey(deps.BackendHeader)
		r.backendHeaderVal = []string{deps.ServerID}
	}
	if r.useTLS() {
		r.holder = ensureCerts(deps.Certs, l.TLSRef)
		if r.holder == nil {
			return nil, fmt.Errorf("слушатель %s: не удалось получить держатель сертификата %q", l.ID, l.TLSRef)
		}
		cfg, err := r.buildListenerTLS()
		if err != nil {
			return nil, err
		}
		r.tlsCfg = cfg
	}
	return r, nil
}

// buildListenerTLS собирает конфигурацию TLS слушателя из его описаний.
//
// Основная конфигурация задаёт версии, шифры и проверку клиента;
// дополнительные добавляют сертификаты, выбираемые по SNI.
func (h *httpRunner) buildListenerTLS() (*tls.Config, error) {
	spec := h.tlsSpec(h.listener.TLSRef)
	variants := []tlsVariant{{spec: spec, holder: h.holder}}
	for _, ref := range h.listener.TLSRefs {
		if ref == h.listener.TLSRef {
			continue
		}
		holder := ensureCerts(h.deps.Certs, ref)
		if holder == nil {
			return nil, fmt.Errorf("слушатель %s: нет держателя сертификата %q", h.listener.ID, ref)
		}
		variants = append(variants, tlsVariant{spec: h.tlsSpec(ref), holder: holder})
	}
	return buildTLSConfig(h.listener, variants)
}

// tlsSpec достаёт описание конфигурации, подставляя пустое при отсутствии.
//
// Пустое описание равнозначно поведению по умолчанию: TLS 1.2, ALPN h2 и
// http/1.1, без проверки клиента. Отказывать здесь нельзя — держатель
// сертификата может существовать и без описания, например до первой загрузки
// состояния.
func (h *httpRunner) tlsSpec(id string) *model.TLSConfig {
	if h.deps.TLSSpec != nil {
		if spec := h.deps.TLSSpec(id); spec != nil {
			return spec
		}
	}
	return &model.TLSConfig{ID: id}
}

// useTLS сообщает, обслуживается ли слушатель поверх TLS.
//
// Для https это безусловно, для grpc — по наличию ссылки на сертификат:
// балансировщики проверяют бэкенды и открытым gRPC, и защищённым, и стенд
// обязан уметь и то, и другое.
func (h *httpRunner) useTLS() bool {
	if h.proto == model.ProtoHTTPS {
		return true
	}
	return h.proto == model.ProtoGRPC && h.listener.TLSRef != ""
}

func (h *httpRunner) ID() string         { return h.listener.ID }
func (h *httpRunner) Proto() model.Proto { return h.proto }
func (h *httpRunner) Addr() string       { return h.addr }

// Start поднимает сокеты и запускает обслуживание.
//
// Сокеты открываются синхронно: если порт занят, вызывающий получит ошибку
// сразу и сможет вернуть её в API, а не узнать о проблеме из журнала.
func (h *httpRunner) Start(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.started {
		return nil
	}

	n := acceptorCount(h.deps.Perf)
	// Несколько сокетов на один порт имеют смысл только с SO_REUSEPORT.
	perf := h.deps.Perf
	handler := h.buildHandler()

	var opened []net.Listener
	cleanup := func() {
		for _, ln := range opened {
			ln.Close()
		}
	}

	for i := 0; i < n; i++ {
		ln, err := listenTCP(ctx, h.addr, perf.ReusePort)
		if err != nil {
			cleanup()
			return fmt.Errorf("слушатель %s: не удалось открыть %s: %w", h.listener.ID, h.addr, err)
		}
		opened = append(opened, proxyWrap(ln, h.listener, h.deps))
	}

	for _, ln := range opened {
		srv := h.buildServer(handler)
		h.servers = append(h.servers, srv)
		h.rawListen = append(h.rawListen, ln)

		h.wg.Add(1)
		go func(s *http.Server, l net.Listener) {
			defer h.wg.Done()
			var err error
			if h.useTLS() {
				// Сертификат и ключ берутся из держателя через GetCertificate,
				// поэтому файлы здесь не указываются.
				err = s.ServeTLS(l, "", "")
			} else {
				err = s.Serve(l)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				h.deps.Log.Error("слушатель завершился с ошибкой",
					"слушатель", h.listener.ID, "адрес", h.addr, "ошибка", err)
			}
		}(srv, ln)
	}

	h.started = true
	h.deps.Log.Info("слушатель запущен",
		"слушатель", h.listener.ID, "протокол", string(h.proto),
		"адрес", h.addr, "сокетов", n,
		"proxy_protocol", string(h.listener.ProxyProtocol))
	return nil
}

// buildServer собирает http.Server с настроенными таймаутами.
func (h *httpRunner) buildServer(handler http.Handler) *http.Server {
	perf := h.deps.Perf
	srv := &http.Server{
		Handler:           handler,
		ReadTimeout:       timeoutOr(h.listener.ReadTimeoutMS, perf.ReadTimeoutMS),
		WriteTimeout:      timeoutOr(h.listener.WriteTimeoutMS, perf.WriteTimeoutMS),
		IdleTimeout:       timeoutOr(h.listener.IdleTimeoutMS, perf.IdleTimeoutMS),
		ReadHeaderTimeout: timeoutOr(0, perf.ReadHeaderTimeoutMS),
		MaxHeaderBytes:    perf.MaxHeaderBytes,
		// Журнал ошибок сервера направляем в никуда: под нагрузочным тестом
		// шумные сообщения о разорванных клиентом соединениях бесполезны и дороги.
		ErrorLog: nil,
	}
	if perf.DisableKeepAlive {
		srv.SetKeepAlivesEnabled(false)
	}

	// Учёт активных соединений ведётся хуком состояния соединения.
	srv.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			h.stats.ActiveConns.Inc()
			h.global.ActiveConns.Inc()
			h.stats.AcceptedConns.Inc()
		case http.StateHijacked, http.StateClosed:
			h.stats.ActiveConns.Dec()
			h.global.ActiveConns.Dec()
		}
	}

	if h.useTLS() {
		srv.TLSConfig = h.tlsCfg.Clone()
		// Явно включаем поддержку HTTP/2 поверх TLS.
		if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
			h.deps.Log.Warn("не удалось настроить HTTP/2", "слушатель", h.listener.ID, "ошибка", err)
		}
	}
	return srv
}

// buildHandler возвращает обработчик, при необходимости обёрнутый в h2c.
func (h *httpRunner) buildHandler() http.Handler {
	var handler http.Handler = http.HandlerFunc(h.serve)
	// h2c — HTTP/2 без TLS: поддерживает и prior knowledge, и Upgrade.
	// gRPC требует HTTP/2 всегда, поэтому без TLS он обслуживается так же.
	if h.proto == model.ProtoH2C || (h.proto == model.ProtoGRPC && !h.useTLS()) {
		handler = h2c.NewHandler(handler, &http2.Server{})
	}
	return handler
}

// Stop корректно останавливает слушатель, дожидаясь дренажа соединений.
func (h *httpRunner) Stop(ctx context.Context) error {
	h.mu.Lock()
	servers := h.servers
	h.servers = nil
	h.rawListen = nil
	h.started = false
	h.mu.Unlock()

	if len(servers) == 0 {
		return nil
	}

	grace := time.Duration(h.deps.Perf.ShutdownGraceMS) * time.Millisecond
	if grace <= 0 {
		grace = 5 * time.Second
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, grace)
	defer cancel()

	var firstErr error
	for _, s := range servers {
		if err := s.Shutdown(shutdownCtx); err != nil {
			// По истечении отведённого времени закрываем принудительно,
			// иначе зависшее соединение заблокировало бы освобождение порта.
			_ = s.Close()
			if firstErr == nil && !errors.Is(err, context.DeadlineExceeded) {
				firstErr = err
			}
		}
	}
	h.wg.Wait()
	h.deps.Log.Info("слушатель остановлен", "слушатель", h.listener.ID, "адрес", h.addr)
	return firstErr
}

// respWriterPool переиспользует перехватчики ответа.
//
// Перехватчик живёт ровно один запрос, но попадает в интерфейс, поэтому
// уезжает в кучу: при сотне тысяч запросов в секунду это сто тысяч мелких
// объектов в секунду на сборщик мусора и ничего больше.
var respWriterPool = sync.Pool{New: func() any { return new(respWriter) }}

// respWriter перехватывает код ответа и объём переданных данных.
type respWriter struct {
	http.ResponseWriter
	status  int
	written int64
}

func (w *respWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *respWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.written += int64(n)
	return n, err
}

// Flush пробрасывает сброс буфера, если нижележащий писатель это умеет.
func (w *respWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// serve — горячий путь обработки HTTP-запроса.
//
// Здесь нет ни одной блокировки: снимок маршрутов читается атомарно, счётчики
// атомарные, тело ответа уже материализовано на этапе сборки снимка.
func (h *httpRunner) serve(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	snap := h.deps.Router.Load()

	rw := respWriterPool.Get().(*respWriter)
	rw.ResponseWriter, rw.status, rw.written = w, 0, 0
	// Ссылка на нижележащий писатель снимается: иначе пул удерживал бы
	// соединение и его буферы до следующего запроса.
	defer func() {
		rw.ResponseWriter = nil
		respWriterPool.Put(rw)
	}()
	path := r.URL.Path

	// Идентификатор бэкенда проставляется до любой ветки обработки, включая
	// встроенные проверки здоровья и вызовы gRPC. Это единственный способ для
	// клиента узнать, какая именно мишень его обслужила, и он должен работать
	// одинаково на всех ответах, иначе распределение считалось бы по части
	// трафика.
	hdr0 := rw.Header()
	if h.backendHeaderKey != "" {
		hdr0[h.backendHeaderKey] = h.backendHeaderVal
	}

	// Дата ставится своя, посекундно кэшированная.
	//
	// Иначе её на каждый ответ форматирует стандартная библиотека: разбор
	// раскладки и перевод времени в текст стоили 2.6% всего процессорного
	// времени мишени. Секундной точности требует и сам заголовок — в HTTP
	// у него нет долей секунды.
	hdr0["Date"] = cachedDate()

	var (
		routeID  string
		rtStats  *metrics.Stats
		resp     *router.CompiledResponse
		isHealth bool
	)

	// 0. Вызовы gRPC обслуживаются отдельным путём: у них своя кадрировка,
	// свои коды завершения и потоковый метод, к обычным маршрутам сводимые
	// только ценой потери смысла.
	if h.proto == model.ProtoGRPC && isGRPCRequest(r) {
		h.serveGRPC(rw, r, snap)
		h.finishGRPC(rw, r, start)
		return
	}

	// 1. Пользовательские маршруты имеют наивысший приоритет.
	if rt := snap.LookupRoute(h.listener.ID, r.Method, path); rt != nil {
		resp = rt.Response
		routeID = rt.ID
		rtStats = rt.Stats
		isHealth = rt.Health
		h.applyResponse(rw, r, snap, resp, routeID, isHealth)
	} else if path == pathHealthz || path == pathLivez || path == pathReadyz {
		// 2. Встроенные health-эндпоинты.
		isHealth = true
		h.serveBuiltinHealth(rw, path, snap)
	} else {
		// 3. Ответ по умолчанию.
		resp = snap.DefaultResponse(h.listener.ID)
		h.applyResponse(rw, r, snap, resp, "", false)
	}

	// Учёт результатов.
	dur := time.Since(start)
	status := rw.status
	if status == 0 {
		status = http.StatusOK
	}
	bytesIn := r.ContentLength
	if bytesIn < 0 {
		bytesIn = 0
	}

	// Проверки здоровья считаются отдельно от боевого трафика. Их делает
	// балансировщик, а не генератор, поэтому в общем счётчике они выглядели
	// бы как расхождение при сверке, растущее вместе с длительностью
	// прогона. Разбивка по маршруту при этом ведётся всегда: сколько раз
	// балансировщик спросил о здоровье — самостоятельная величина, по
	// которой видны и inter, и fall, и rise.
	agg := h.stats
	total := h.global
	if isHealth {
		agg, total = h.health, h.health
	}

	// Ячейка расшитых счётчиков выбирается один раз на запрос: их тут два
	// десятка, и выбор на каждый обходился дороже самого сложения.
	shard := metrics.Shard()

	if agg != total {
		agg.ObserveHTTP(shard, status, bytesIn, rw.written, dur)
	}
	total.ObserveHTTP(shard, status, bytesIn, rw.written, dur)

	if rtStats != nil {
		rtStats.Requests.IncShard(shard)
		rtStats.ObserveStatusShard(shard, status)
		rtStats.BytesOut.AddShard(shard, rw.written)
		rtStats.Latency.ObserveShard(shard, dur)
	}

	if obs := h.deps.Observer; obs != nil {
		obs.ObserveRequest(RequestRecord{
			Time:       start,
			ListenerID: h.listener.ID,
			Proto:      protoLabel(r),
			Remote:     r.RemoteAddr,
			Method:     r.Method,
			Path:       path,
			Status:     status,
			RouteID:    routeID,
			BytesIn:    bytesIn,
			BytesOut:   rw.written,
			DurationMS: float64(dur.Microseconds()) / 1000,
		})
	}
}

// finishGRPC учитывает результат вызова gRPC в статистике.
//
// Отдельный учёт нужен потому, что транспортный код HTTP у gRPC всегда 200:
// по обычной разбивке классов ответов неработающий сервис выглядел бы
// сплошным успехом. Здесь в статистику попадает код завершения самого gRPC.
func (h *httpRunner) finishGRPC(rw *respWriter, r *http.Request, start time.Time) {
	dur := time.Since(start)

	bytesIn := r.ContentLength
	if bytesIn < 0 {
		bytesIn = 0
	}

	// Отображение кода gRPC на класс HTTP: ноль — успех, всё остальное —
	// отказ на стороне сервера. Так счётчик ошибок и метрики Prometheus
	// продолжают означать ровно то же, что и для прочих протоколов.
	status := http.StatusOK
	if v := rw.Header().Get("Grpc-Status"); v != "" && v != "0" {
		status = http.StatusServiceUnavailable
	}

	h.stats.Requests.Inc()
	h.stats.BytesIn.Add(bytesIn)
	h.stats.BytesOut.Add(rw.written)
	h.stats.ObserveStatus(status)
	h.stats.Latency.Observe(dur)

	h.global.Requests.Inc()
	h.global.BytesIn.Add(bytesIn)
	h.global.BytesOut.Add(rw.written)
	h.global.ObserveStatus(status)
	h.global.Latency.Observe(dur)

	if status >= 500 {
		h.stats.Errors.Inc()
		h.global.Errors.Inc()
	}

	if obs := h.deps.Observer; obs != nil {
		obs.ObserveRequest(RequestRecord{
			Time:       start,
			ListenerID: h.listener.ID,
			Proto:      "grpc",
			Remote:     r.RemoteAddr,
			Method:     r.Method,
			Path:       r.URL.Path,
			Status:     status,
			BytesIn:    bytesIn,
			BytesOut:   rw.written,
			DurationMS: float64(dur.Microseconds()) / 1000,
		})
	}
}

// serveBuiltinHealth обслуживает встроенные проверки состояния.
//
// /healthz и /livez отвечают, что процесс жив. /readyz отражает управляемый
// признак готовности: переключив его через API, можно проверить, как
// балансировщик выводит бэкенд из ротации, не останавливая сам сервис.
func (h *httpRunner) serveBuiltinHealth(w *respWriter, path string, snap *router.Snapshot) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")

	if path == pathReadyz && !snap.Health.Ready {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("not ready\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok\n"))
}

// applyResponse отдаёт клиенту подготовленный ответ с учётом эмуляции деградации.
//
// routeID и isHealth нужны деградации: она действует на боевые маршруты и не
// действует на проверки здоровья. Именно так воспроизводится частичный отказ
// — боевой путь отдаёт ошибки, health остаётся зелёным, — который
// балансировщик обязан заметить сам, по `observe layer7`, а не по проверке.
func (h *httpRunner) applyResponse(w *respWriter, r *http.Request, snap *router.Snapshot,
	resp *router.CompiledResponse, routeID string, isHealth bool) {

	health := snap.Health
	degrades := health.DegradesRoute(routeID, isHealth)

	// Эмуляция повышенной латентности бэкенда.
	if degrades && health.ExtraLatencyMS > 0 {
		sleepFor(time.Duration(health.ExtraLatencyMS) * time.Millisecond)
	}

	// Эмуляция доли ошибочных ответов.
	if degrades && health.ErrorRate > 0 && rand.Float64() < health.ErrorRate {
		code := health.ErrorStatus
		if code == 0 {
			code = http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(code)
		w.Write([]byte("injected failure\n"))
		return
	}

	// Поломка ответа проверяется до заголовков: половина её режимов вообще
	// не доходит до записи чего-либо осмысленного.
	if f := responseFault(resp); f != nil && f.Fires(rand.IntN(100)) {
		h.applyFault(w, r, resp, f)
		return
	}

	if resp == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("404 not found\n"))
		return
	}

	// Собственная задержка ответа плюс случайный разброс.
	if d := responseDelay(resp); d > 0 {
		sleepFor(d)
	}

	// Кука выдаётся до записи заголовков и одинаково для эха и обычного
	// ответа: балансировщик правит её независимо от того, что в теле.
	if c := resp.SessionCookie; c != nil {
		applySessionCookie(w, r, c, h.deps.ServerID)
	}

	// Апгрейд до WebSocket заменяет ответ целиком и не возвращается из
	// обработчика до конца соединения.
	if resp.WebSocket != nil {
		h.serveWebSocket(w, r, resp.WebSocket)
		return
	}

	// Эхо запроса заменяет тело целиком: смысл в том, чтобы вернуть
	// клиенту то, что дошло, а не то, что задумано ответом.
	if resp.Echo != nil {
		h.writeEcho(w, r, resp)
		return
	}

	hdr := w.Header()
	// Заголовки неизменного ответа собраны при компиляции снимка: имена уже
	// канонические, значения уже в срезах, поэтому здесь остаётся
	// присваивание вместо Set с приведением имени и созданием среза.
	// Явная длина попадает оттуда же: она позволяет клиенту переиспользовать
	// соединение и избавляет от chunked-кодирования.
	if fx := resp.FixedHeaders; fx != nil {
		for k, v := range fx {
			hdr[k] = v
		}
	} else {
		if resp.ContentType != "" {
			hdr.Set("Content-Type", resp.ContentType)
		}
		for _, kv := range resp.Headers {
			hdr.Set(kv.Name, kv.Value)
		}
		switch {
		case resp.Stream != nil && resp.StreamSize > 0:
			hdr.Set("Content-Length", strconv.FormatInt(resp.StreamSize, 10))
		case len(resp.Body) > 0:
			hdr.Set("Content-Length", strconv.Itoa(len(resp.Body)))
		}
	}

	w.WriteHeader(resp.StatusCode)

	// Для HEAD и кодов без тела содержимое не отправляется.
	if r.Method == http.MethodHead || !bodyAllowed(resp.StatusCode) {
		return
	}
	if resp.Stream != nil {
		streamBody(r.Context(), w, resp)
		return
	}
	if len(resp.Body) > 0 {
		w.Write(resp.Body)
	}
}

// streamBody отдаёт вычисляемое тело кусками с ограничением скорости.
//
// Ограничение скорости стоит на стороне мишени, а не клиента, потому что
// проверяется именно поведение балансировщика под длинной передачей: она
// обязана прожить достаточно, чтобы под ней успели вывести бэкенд или
// перезагрузить конфигурацию.
func streamBody(ctx context.Context, w http.ResponseWriter, resp *router.CompiledResponse) {
	chunk := resp.Stream.ChunkBytes
	if chunk <= 0 {
		chunk = 64 << 10
	}
	buf := make([]byte, chunk)
	flusher, _ := w.(http.Flusher)

	limit := resp.StreamSize
	if stall := resp.Stream.StallAfterBytes; stall > 0 && stall < limit {
		// Обрыв посреди тела: код ответа уже отправлен, поменять его нельзя,
		// поэтому клиент получает не 504, а недосчитанное тело.
		limit = stall
	}

	start := time.Now()
	var sent int64
	for sent < limit {
		if ctx.Err() != nil {
			return
		}
		n := int64(chunk)
		if rest := limit - sent; rest < n {
			n = rest
		}
		payload.Fill(buf[:n], sent, resp.StreamSeed)
		if _, err := w.Write(buf[:n]); err != nil {
			return
		}
		sent += n
		if flusher != nil {
			flusher.Flush()
		}

		// Темп выдерживается по общему объёму, а не по паузе между кусками:
		// так накопленная погрешность не уводит скорость от заданной.
		if rate := resp.Stream.RateBytesPerSec; rate > 0 {
			want := time.Duration(float64(sent) / float64(rate) * float64(time.Second))
			if sleep := want - time.Since(start); sleep > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(sleep):
				}
			}
		}
	}
}

// responseDelay вычисляет итоговую задержку с учётом джиттера.
func responseDelay(resp *router.CompiledResponse) time.Duration {
	d := time.Duration(resp.DelayMS) * time.Millisecond
	if resp.DelayJitterMS > 0 {
		d += time.Duration(rand.IntN(resp.DelayJitterMS)) * time.Millisecond
	}
	return d
}

// sleepFor выдерживает паузу.
func sleepFor(d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	<-t.C
	t.Stop()
}

// bodyAllowed сообщает, допускает ли код ответа наличие тела.
func bodyAllowed(status int) bool {
	switch {
	case status >= 100 && status < 200:
		return false
	case status == http.StatusNoContent, status == http.StatusNotModified:
		return false
	}
	return true
}

// protoLabel возвращает версию протокола запроса для журнала.
func protoLabel(r *http.Request) string {
	if r.TLS != nil {
		return r.Proto + "+tls"
	}
	return r.Proto
}

// dateCache хранит заголовок Date, пересобираемый не чаще раза в секунду.
//
// Значение отдаётся готовым срезом, который кладут прямо в карту заголовков:
// так стандартная библиотека не форматирует дату сама, а копия среза никому
// не нужна — его содержимое не меняется, пока не сменится секунда, а тогда
// создаётся новый срез, и уже отданные остаются целыми.
var dateCache atomic.Pointer[dateEntry]

type dateEntry struct {
	sec   int64
	value []string
}

// cachedDate возвращает текущее значение заголовка Date.
func cachedDate() []string {
	now := time.Now()
	sec := now.Unix()
	if e := dateCache.Load(); e != nil && e.sec == sec {
		return e.value
	}
	e := &dateEntry{sec: sec, value: []string{now.UTC().Format(http.TimeFormat)}}
	dateCache.Store(e)
	return e.value
}
