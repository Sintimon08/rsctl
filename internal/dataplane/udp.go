package dataplane

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
)

// udpRunner обслуживает UDP-порт.
//
// Режимы:
//   - echo      — вернуть датаграмму отправителю;
//   - fixed     — ответить заданной строкой;
//   - blackhole — принять и не отвечать (проверка реакции на молчание).
type udpRunner struct {
	listener *model.Listener
	deps     Deps
	stats    *metrics.Stats
	global   *metrics.Stats

	mu      sync.Mutex
	conns   []net.PacketConn
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func newUDPRunner(l *model.Listener, deps Deps) *udpRunner {
	return &udpRunner{
		listener: l,
		deps:     deps,
		stats:    deps.Metrics.Listener(l.ID),
		global:   &deps.Metrics.Global,
	}
}

func (u *udpRunner) ID() string         { return u.listener.ID }
func (u *udpRunner) Proto() model.Proto { return model.ProtoUDP }
func (u *udpRunner) Addr() string       { return u.listener.Addr() }

// localIPOf возвращает адрес, который мишень называет своим в ответе DNS.
func localIPOf(pc net.PacketConn) net.IP {
	if a, ok := pc.LocalAddr().(*net.UDPAddr); ok && a.IP != nil && !a.IP.IsUnspecified() {
		return a.IP
	}
	return net.IPv4(127, 0, 0, 1)
}

func (u *udpRunner) mode() model.UDPMode {
	if u.listener.UDPMode == "" {
		return model.UDPEcho
	}
	return u.listener.UDPMode
}

// Start открывает UDP-сокеты и запускает циклы чтения.
func (u *udpRunner) Start(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.started {
		return nil
	}

	runCtx, cancel := context.WithCancel(context.Background())
	u.cancel = cancel

	n := acceptorCount(u.deps.Perf)
	var opened []net.PacketConn
	for i := 0; i < n; i++ {
		pc, err := listenUDP(ctx, u.listener.Addr(), u.deps.Perf.ReusePort)
		if err != nil {
			for _, o := range opened {
				o.Close()
			}
			cancel()
			return err
		}
		opened = append(opened, pc)
	}
	u.conns = opened

	for _, pc := range opened {
		u.wg.Add(1)
		go func(c net.PacketConn) {
			defer u.wg.Done()
			u.readLoop(runCtx, c)
		}(pc)
	}

	u.started = true
	u.deps.Log.Info("слушатель запущен",
		"слушатель", u.listener.ID, "протокол", "udp",
		"адрес", u.listener.Addr(), "режим", u.mode(), "сокетов", n)
	return nil
}

// readLoop принимает датаграммы до остановки.
func (u *udpRunner) readLoop(ctx context.Context, pc net.PacketConn) {
	// Максимальный размер полезной нагрузки UDP.
	buf := make([]byte, 65535)
	mode := u.mode()
	fixed := []byte(u.listener.FixedReply)

	for {
		if ctx.Err() != nil {
			return
		}
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if isTimeout(err) {
				continue
			}
			u.stats.Errors.Inc()
			u.global.Errors.Inc()
			continue
		}

		start := time.Now()
		u.stats.AcceptedConns.Inc()
		u.stats.Requests.Inc()
		u.stats.BytesIn.Add(int64(n))
		u.global.Requests.Inc()
		u.global.BytesIn.Add(int64(n))

		// Имитация потери пакетов.
		if u.listener.DropPercent > 0 && rand.IntN(100) < u.listener.DropPercent {
			u.observe(start, addr, int64(n), 0, "отброшено (drop_percent)")
			continue
		}
		if d := time.Duration(u.listener.DelayMS) * time.Millisecond; d > 0 {
			sleepFor(d)
		}

		var out int64
		switch mode {
		case model.UDPEcho:
			// Копируем полезную нагрузку: буфер будет переиспользован следующим чтением.
			payload := make([]byte, n)
			copy(payload, buf[:n])
			w, wErr := pc.WriteTo(payload, addr)
			out = int64(w)
			if wErr != nil {
				u.stats.Errors.Inc()
				u.global.Errors.Inc()
			}
		case model.UDPDNS:
			// Секция вопроса копируется из запроса: резолвер отбрасывает
			// ответ, не совпавший с его вопросом, и без копирования
			// проверка выглядела бы как отсутствие ответа.
			reply, err := serveDNS(buf[:n], localIPOf(pc))
			if err != nil {
				u.stats.Errors.Inc()
				u.global.Errors.Inc()
				break
			}
			w, wErr := pc.WriteTo(reply, addr)
			out = int64(w)
			if wErr != nil {
				u.stats.Errors.Inc()
				u.global.Errors.Inc()
			}
		case model.UDPFixed:
			if len(fixed) > 0 {
				w, wErr := pc.WriteTo(fixed, addr)
				out = int64(w)
				if wErr != nil {
					u.stats.Errors.Inc()
					u.global.Errors.Inc()
				}
			}
		case model.UDPBlackhole:
			// Ответ не отправляется.
		}

		if out > 0 {
			u.stats.BytesOut.Add(out)
			u.global.BytesOut.Add(out)
		}
		dur := time.Since(start)
		u.stats.Latency.Observe(dur)
		u.global.Latency.Observe(dur)
		u.observe(start, addr, int64(n), out, string(mode))
	}
}

// observe передаёт сведения о датаграмме наблюдателю.
func (u *udpRunner) observe(start time.Time, addr net.Addr, in, out int64, note string) {
	obs := u.deps.Observer
	if obs == nil {
		return
	}
	remote := ""
	if addr != nil {
		remote = addr.String()
	}
	obs.ObserveRequest(RequestRecord{
		Time:       start,
		ListenerID: u.listener.ID,
		Proto:      "udp",
		Remote:     remote,
		BytesIn:    in,
		BytesOut:   out,
		DurationMS: float64(time.Since(start).Microseconds()) / 1000,
		Note:       note,
	})
}

// Stop закрывает сокеты и дожидается завершения циклов чтения.
func (u *udpRunner) Stop(ctx context.Context) error {
	u.mu.Lock()
	conns := u.conns
	u.conns = nil
	cancel := u.cancel
	u.started = false
	u.mu.Unlock()

	if len(conns) == 0 {
		return nil
	}
	if cancel != nil {
		cancel()
	}
	for _, c := range conns {
		c.Close()
	}
	u.wg.Wait()
	u.deps.Log.Info("слушатель остановлен", "слушатель", u.listener.ID, "протокол", "udp")
	return nil
}
