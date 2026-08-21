package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
)

// tcpRunner обслуживает сырой TCP-порт.
//
// Режимы поведения подобраны под задачи проверки балансировщика:
//   - echo   — вернуть присланное (проверка сквозной передачи данных);
//   - fixed  — ответить заданной строкой (имитация баннера сервиса);
//   - drain  — принять и молчать (проверка таймаутов балансировщика);
//   - reject — сразу закрыть соединение (имитация отказа бэкенда).
type tcpRunner struct {
	listener *model.Listener
	deps     Deps
	stats    *metrics.Stats
	global   *metrics.Stats

	mu      sync.Mutex
	lns     []net.Listener
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
}

func newTCPRunner(l *model.Listener, deps Deps) *tcpRunner {
	return &tcpRunner{
		listener: l,
		deps:     deps,
		stats:    deps.Metrics.Listener(l.ID),
		global:   &deps.Metrics.Global,
		conns:    make(map[net.Conn]struct{}),
	}
}

func (t *tcpRunner) ID() string         { return t.listener.ID }
func (t *tcpRunner) Proto() model.Proto { return model.ProtoTCP }
func (t *tcpRunner) Addr() string       { return t.listener.Addr() }

// Start открывает сокеты и запускает циклы приёма соединений.
func (t *tcpRunner) Start(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.started {
		return nil
	}

	runCtx, cancel := context.WithCancel(context.Background())
	t.cancel = cancel

	n := acceptorCount(t.deps.Perf)
	var opened []net.Listener
	for i := 0; i < n; i++ {
		ln, err := listenTCP(ctx, t.listener.Addr(), t.deps.Perf.ReusePort)
		if err != nil {
			for _, o := range opened {
				o.Close()
			}
			cancel()
			return err
		}
		opened = append(opened, proxyWrap(ln, t.listener, t.deps))
	}
	t.lns = opened

	for _, ln := range opened {
		t.wg.Add(1)
		go func(l net.Listener) {
			defer t.wg.Done()
			t.acceptLoop(runCtx, l)
		}(ln)
	}

	t.started = true
	t.deps.Log.Info("слушатель запущен",
		"слушатель", t.listener.ID, "протокол", "tcp",
		"адрес", t.listener.Addr(), "режим", t.mode(), "сокетов", n,
		"proxy_protocol", string(t.listener.ProxyProtocol))
	return nil
}

// mode возвращает действующий режим обработки.
func (t *tcpRunner) mode() model.TCPMode {
	if t.listener.TCPMode == "" {
		return model.TCPEcho
	}
	return t.listener.TCPMode
}

// acceptLoop принимает соединения до остановки слушателя.
func (t *tcpRunner) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Временные ошибки приёма не должны ронять цикл:
			// под нагрузкой это обычно исчерпание дескрипторов.
			t.stats.Errors.Inc()
			t.global.Errors.Inc()
			time.Sleep(5 * time.Millisecond)
			continue
		}

		t.stats.AcceptedConns.Inc()
		t.stats.ActiveConns.Inc()
		t.global.ActiveConns.Inc()

		t.trackConn(conn, true)
		t.wg.Add(1)
		go func(c net.Conn) {
			defer t.wg.Done()
			defer func() {
				c.Close()
				t.trackConn(c, false)
				t.stats.ActiveConns.Dec()
				t.global.ActiveConns.Dec()
			}()
			t.handle(ctx, c)
		}(conn)
	}
}

// trackConn ведёт реестр активных соединений, чтобы принудительно закрыть их
// при остановке, если дренаж не уложился в отведённое время.
func (t *tcpRunner) trackConn(c net.Conn, add bool) {
	t.connMu.Lock()
	if add {
		t.conns[c] = struct{}{}
	} else {
		delete(t.conns, c)
	}
	t.connMu.Unlock()
}

// handle обслуживает одно соединение согласно выбранному режиму.
func (t *tcpRunner) handle(ctx context.Context, c net.Conn) {
	start := time.Now()
	mode := t.mode()

	// Имитация потери: часть соединений просто отбрасывается.
	if t.listener.DropPercent > 0 && rand.IntN(100) < t.listener.DropPercent {
		t.record(c, start, 0, 0, "отброшено (drop_percent)")
		return
	}
	if d := time.Duration(t.listener.DelayMS) * time.Millisecond; d > 0 {
		sleepFor(d)
	}

	if mode == model.TCPReject {
		t.record(c, start, 0, 0, "соединение отклонено")
		return
	}

	idle := timeoutOr(t.listener.IdleTimeoutMS, t.deps.Perf.IdleTimeoutMS)
	if idle <= 0 {
		idle = 60 * time.Second
	}

	// Протокольные проверки здоровья обслуживаются отдельно: у каждой свой
	// порядок обмена, и свести их к циклу «прочитал — ответил тем же» нельзя.
	// SMTP и MySQL, например, здороваются первыми, а Redis и LDAP отвечают
	// только на запрос.
	if protoModes()[mode] {
		in, out, err := t.serveProtocol(c, mode, idle)
		t.stats.BytesIn.Add(in)
		t.global.BytesIn.Add(in)
		t.stats.BytesOut.Add(out)
		t.global.BytesOut.Add(out)
		if err != nil && !errors.Is(err, io.EOF) && !isTimeout(err) {
			t.stats.Errors.Inc()
			t.global.Errors.Inc()
		}
		t.record(c, start, in, out, string(mode))
		return
	}

	var in, out int64
	buf := make([]byte, 32*1024)

	for {
		if ctx.Err() != nil {
			break
		}
		_ = c.SetReadDeadline(time.Now().Add(idle))
		n, err := c.Read(buf)
		if n > 0 {
			in += int64(n)
			t.stats.BytesIn.Add(int64(n))
			t.global.BytesIn.Add(int64(n))

			switch mode {
			case model.TCPEcho:
				_ = c.SetWriteDeadline(time.Now().Add(idle))
				w, wErr := c.Write(buf[:n])
				out += int64(w)
				t.stats.BytesOut.Add(int64(w))
				t.global.BytesOut.Add(int64(w))
				if wErr != nil {
					err = wErr
				}
			case model.TCPFixed:
				_ = c.SetWriteDeadline(time.Now().Add(idle))
				w, wErr := c.Write([]byte(t.listener.FixedReply))
				out += int64(w)
				t.stats.BytesOut.Add(int64(w))
				t.global.BytesOut.Add(int64(w))
				if wErr == nil {
					// Фиксированный ответ отдаётся один раз, затем соединение закрывается.
					t.record(c, start, in, out, "фиксированный ответ")
					return
				}
				err = wErr
			case model.TCPDrain:
				// Данные принимаются и никуда не отправляются.
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && !isTimeout(err) {
				t.stats.Errors.Inc()
				t.global.Errors.Inc()
			}
			break
		}
	}

	t.record(c, start, in, out, string(mode))
}

// serveProtocol обслуживает одну протокольную проверку здоровья.
func (t *tcpRunner) serveProtocol(c net.Conn, mode model.TCPMode, idle time.Duration) (int64, int64, error) {
	switch mode {
	case model.TCPSMTP:
		return serveSMTP(c, t.deps.ServerID, idle)
	case model.TCPRedis:
		return serveRedis(c, idle)
	case model.TCPMySQL:
		return serveMySQL(c, t.deps.ServerID, idle)
	case model.TCPPgSQL:
		return servePostgres(c, idle)
	case model.TCPLDAP:
		return serveLDAP(c, idle)
	case model.TCPAgent:
		// Значение читается в момент подключения, а не при старте: агент
		// затем и нужен, чтобы менять состояние бэкенда на лету.
		return serveAgent(c, t.deps.Router.Load().Health.Agent)
	}
	return 0, 0, fmt.Errorf("неизвестный протокольный режим %q", mode)
}

// record фиксирует обслуженное соединение в счётчиках и наблюдателе.
func (t *tcpRunner) record(c net.Conn, start time.Time, in, out int64, note string) {
	dur := time.Since(start)
	t.stats.Requests.Inc()
	t.stats.Latency.Observe(dur)
	t.global.Requests.Inc()
	t.global.Latency.Observe(dur)

	if obs := t.deps.Observer; obs != nil {
		obs.ObserveRequest(RequestRecord{
			Time:       start,
			ListenerID: t.listener.ID,
			Proto:      "tcp",
			Remote:     remoteAddr(c),
			BytesIn:    in,
			BytesOut:   out,
			DurationMS: float64(dur.Microseconds()) / 1000,
			Note:       note,
		})
	}
}

// Stop закрывает сокеты и дожидается завершения обработчиков.
func (t *tcpRunner) Stop(ctx context.Context) error {
	t.mu.Lock()
	lns := t.lns
	t.lns = nil
	cancel := t.cancel
	t.started = false
	t.mu.Unlock()

	if len(lns) == 0 {
		return nil
	}
	for _, ln := range lns {
		ln.Close()
	}
	if cancel != nil {
		cancel()
	}

	grace := time.Duration(t.deps.Perf.ShutdownGraceMS) * time.Millisecond
	if grace <= 0 {
		grace = 5 * time.Second
	}

	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(grace):
		// Дренаж не уложился в отведённое время — закрываем соединения принудительно,
		// иначе порт не освободится и повторное открытие завершится ошибкой.
		t.connMu.Lock()
		for c := range t.conns {
			c.Close()
		}
		t.connMu.Unlock()
		<-done
	}

	t.deps.Log.Info("слушатель остановлен", "слушатель", t.listener.ID, "протокол", "tcp")
	return nil
}

// isTimeout сообщает, является ли ошибка истечением срока ожидания.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// remoteAddr безопасно извлекает адрес источника.
func remoteAddr(c net.Conn) string {
	if c == nil {
		return ""
	}
	if a := c.RemoteAddr(); a != nil {
		return a.String()
	}
	return ""
}
