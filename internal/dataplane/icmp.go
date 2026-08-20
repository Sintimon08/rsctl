package dataplane

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
)

// icmpRunner отвечает на ICMP echo request (ping).
//
// Требования к правам: работа с ICMP требует сырого сокета, то есть
// CAP_NET_RAW. В systemd-юните это выдаётся директивой
// AmbientCapabilities=CAP_NET_RAW, что позволяет обойтись без запуска от root.
//
// Важная особенность окружения: ядро Linux по умолчанию само отвечает на ping.
// Поэтому, пока не выставлен sysctl net.ipv4.icmp_echo_ignore_all=1, на один
// запрос придут два ответа — от ядра и от RSctl, а эмуляция потерь и задержек
// работать не будет: ядро ответит в любом случае. Об этом сказано в README.
type icmpRunner struct {
	listener *model.Listener
	deps     Deps
	stats    *metrics.Stats
	global   *metrics.Stats

	mu      sync.Mutex
	conn    *icmp.PacketConn
	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func newICMPRunner(l *model.Listener, deps Deps) *icmpRunner {
	return &icmpRunner{
		listener: l,
		deps:     deps,
		stats:    deps.Metrics.Listener(l.ID),
		global:   &deps.Metrics.Global,
	}
}

func (i *icmpRunner) ID() string         { return i.listener.ID }
func (i *icmpRunner) Proto() model.Proto { return model.ProtoICMP }

// Addr возвращает адрес прослушивания. Портов у ICMP нет.
func (i *icmpRunner) Addr() string {
	if i.listener.BindAddr == "" {
		return "0.0.0.0 (icmp)"
	}
	return i.listener.BindAddr + " (icmp)"
}

// Start открывает сырой ICMP-сокет.
func (i *icmpRunner) Start(ctx context.Context) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.started {
		return nil
	}

	bind := i.listener.BindAddr
	if bind == "" {
		bind = "0.0.0.0"
	}

	conn, err := icmp.ListenPacket("ip4:icmp", bind)
	if err != nil {
		if os.IsPermission(err) || errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("слушатель %s: недостаточно прав для сырого ICMP-сокета: %w; "+
				"выдайте процессу CAP_NET_RAW (в systemd — AmbientCapabilities=CAP_NET_RAW)", i.listener.ID, err)
		}
		return fmt.Errorf("слушатель %s: не удалось открыть ICMP-сокет на %s: %w", i.listener.ID, bind, err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	i.conn = conn
	i.cancel = cancel
	i.started = true

	i.wg.Add(1)
	go func() {
		defer i.wg.Done()
		i.readLoop(runCtx, conn)
	}()

	i.deps.Log.Info("слушатель запущен",
		"слушатель", i.listener.ID, "протокол", "icmp", "адрес", bind)
	i.deps.Log.Info("напоминание по ICMP: чтобы отвечал только RSctl, а не ядро, " +
		"установите sysctl net.ipv4.icmp_echo_ignore_all=1")
	return nil
}

// readLoop принимает ICMP-сообщения и отвечает на echo request.
func (i *icmpRunner) readLoop(ctx context.Context, conn *icmp.PacketConn) {
	buf := make([]byte, 1500)

	for {
		if ctx.Err() != nil {
			return
		}
		// Небольшой срок ожидания позволяет регулярно проверять отмену контекста.
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if isTimeout(err) {
				continue
			}
			i.stats.Errors.Inc()
			i.global.Errors.Inc()
			continue
		}

		msg, err := icmp.ParseMessage(ipv4.ICMPTypeEchoReply.Protocol(), buf[:n])
		if err != nil {
			continue
		}
		// Отвечаем только на запросы эха; собственные ответы игнорируем.
		if msg.Type != ipv4.ICMPTypeEcho {
			continue
		}
		echo, ok := msg.Body.(*icmp.Echo)
		if !ok {
			continue
		}

		start := time.Now()
		i.stats.AcceptedConns.Inc()
		i.stats.Requests.Inc()
		i.stats.BytesIn.Add(int64(n))
		i.global.Requests.Inc()
		i.global.BytesIn.Add(int64(n))

		// Эмуляция потерь.
		if i.listener.DropPercent > 0 && rand.IntN(100) < i.listener.DropPercent {
			i.observe(start, peer, int64(n), 0, "отброшено (drop_percent)")
			continue
		}
		// Эмуляция задержки отклика.
		if d := time.Duration(i.listener.DelayMS) * time.Millisecond; d > 0 {
			sleepFor(d)
		}

		reply := icmp.Message{
			Type: ipv4.ICMPTypeEchoReply,
			Code: 0,
			// Идентификатор, номер и полезная нагрузка копируются из запроса,
			// иначе ping не сопоставит ответ со своим запросом.
			Body: &icmp.Echo{ID: echo.ID, Seq: echo.Seq, Data: echo.Data},
		}
		wb, err := reply.Marshal(nil)
		if err != nil {
			i.stats.Errors.Inc()
			i.global.Errors.Inc()
			continue
		}
		w, err := conn.WriteTo(wb, peer)
		if err != nil {
			i.stats.Errors.Inc()
			i.global.Errors.Inc()
		}
		i.stats.BytesOut.Add(int64(w))
		i.global.BytesOut.Add(int64(w))

		dur := time.Since(start)
		i.stats.Latency.Observe(dur)
		i.global.Latency.Observe(dur)
		i.observe(start, peer, int64(n), int64(w), "echo reply")
	}
}

// observe передаёт сведения об обработанном пакете наблюдателю.
func (i *icmpRunner) observe(start time.Time, peer net.Addr, in, out int64, note string) {
	obs := i.deps.Observer
	if obs == nil {
		return
	}
	remote := ""
	if peer != nil {
		remote = peer.String()
	}
	obs.ObserveRequest(RequestRecord{
		Time:       start,
		ListenerID: i.listener.ID,
		Proto:      "icmp",
		Remote:     remote,
		BytesIn:    in,
		BytesOut:   out,
		DurationMS: float64(time.Since(start).Microseconds()) / 1000,
		Note:       note,
	})
}

// Stop закрывает ICMP-сокет.
func (i *icmpRunner) Stop(ctx context.Context) error {
	i.mu.Lock()
	conn := i.conn
	cancel := i.cancel
	i.conn = nil
	i.started = false
	i.mu.Unlock()

	if conn == nil {
		return nil
	}
	if cancel != nil {
		cancel()
	}
	conn.Close()
	i.wg.Wait()
	i.deps.Log.Info("слушатель остановлен", "слушатель", i.listener.ID, "протокол", "icmp")
	return nil
}
