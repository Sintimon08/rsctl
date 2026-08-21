// Package dataplane реализует приём трафика: слушатели HTTP/HTTPS/HTTP2,
// сырые TCP и UDP, а также ответчик ICMP.
//
// Все слушатели подчиняются одному интерфейсу Runner и управляются реестром,
// который поднимает и гасит их без перезапуска процесса. Горячий путь обработки
// не берёт блокировок: маршруты читаются из неизменяемого снимка, сертификаты —
// из атомарного держателя, счётчики атомарные.
package dataplane

import (
	"context"
	"log/slog"
	"net"
	"runtime"
	"syscall"
	"time"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/config"
	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/router"
)

// RequestRecord описывает одно обслуженное обращение.
// Используется для кольцевого буфера последних запросов и подробного журнала.
type RequestRecord struct {
	Time       time.Time `json:"time"`
	ListenerID string    `json:"listener_id"`
	Proto      string    `json:"proto"`
	Remote     string    `json:"remote"`
	Method     string    `json:"method,omitempty"`
	Path       string    `json:"path,omitempty"`
	Status     int       `json:"status,omitempty"`
	RouteID    string    `json:"route_id,omitempty"`
	BytesIn    int64     `json:"bytes_in"`
	BytesOut   int64     `json:"bytes_out"`
	DurationMS float64   `json:"duration_ms"`
	// Note содержит краткое пояснение для неHTTP-протоколов (например, режим TCP).
	Note string `json:"note,omitempty"`
}

// Observer принимает сведения об обслуженных обращениях.
// Реализация обязана быть быстрой и неблокирующей: она вызывается с горячего пути.
type Observer interface {
	ObserveRequest(RequestRecord)
}

// Deps — общие зависимости слушателей.
type Deps struct {
	Router   *router.Router
	Metrics  *metrics.Registry
	Certs    *certstore.Store
	Log      *slog.Logger
	Perf     config.PerfConfig
	Observer Observer

	// ServerID — как экземпляр называет себя в ответах.
	ServerID string
	// BackendHeader — имя заголовка с ServerID; пусто выключает его.
	BackendHeader string

	// TLSSpec отдаёт описание TLS-конфигурации по её идентификатору.
	//
	// Держателя сертификата слушателю мало: границы версий, набор шифров,
	// проверка клиентского сертификата и выбор по SNI живут в описании, а не
	// в самом сертификате. Колбэк, а не карта, потому что описания меняются
	// на лету вместе с остальным состоянием.
	TLSSpec func(id string) *model.TLSConfig
}

// Runner — единый интерфейс управляемого слушателя.
type Runner interface {
	// ID возвращает идентификатор слушателя.
	ID() string
	// Proto возвращает протокол.
	Proto() model.Proto
	// Addr возвращает адрес прослушивания в человекочитаемом виде.
	Addr() string
	// Start начинает приём трафика. Метод не блокирующий:
	// он поднимает сокет синхронно (чтобы ошибка bind вернулась вызывающему),
	// а обслуживание уводит в фоновые горутины.
	Start(ctx context.Context) error
	// Stop корректно останавливает слушатель, дожидаясь дренажа соединений.
	Stop(ctx context.Context) error
}

// New создаёт слушатель по описанию.
func New(l *model.Listener, deps Deps) (Runner, error) {
	switch l.Proto {
	case model.ProtoHTTP, model.ProtoHTTPS, model.ProtoH2C, model.ProtoGRPC:
		// gRPC обслуживается тем же стеком: это HTTP/2 с особой кадрировкой
		// тела. Отдельный слушатель дублировал бы работу с сокетами, TLS,
		// статистикой и корректной остановкой.
		return newHTTPRunner(l, deps)
	case model.ProtoTCP:
		return newTCPRunner(l, deps), nil
	case model.ProtoUDP:
		return newUDPRunner(l, deps), nil
	case model.ProtoICMP:
		return newICMPRunner(l, deps), nil
	default:
		return nil, model.Proto(l.Proto).Valid()
	}
}

// acceptorCount возвращает число параллельных сокетов для слушателя.
func acceptorCount(perf config.PerfConfig) int {
	if !perf.ReusePort || !reusePortSupported {
		return 1
	}
	n := perf.AcceptorsPerListener
	if n <= 0 {
		n = runtime.NumCPU()
	}
	if n < 1 {
		n = 1
	}
	// Больше сокетов, чем ядер, пользы не приносит, а память расходует.
	if max := runtime.NumCPU() * 2; n > max {
		n = max
	}
	return n
}

// listenConfig собирает net.ListenConfig с нужными опциями сокета.
func listenConfig(reuse bool) *net.ListenConfig {
	lc := &net.ListenConfig{}
	if reuse && reusePortSupported {
		lc.Control = func(network, address string, c syscall.RawConn) error {
			return setReusePort(network, address, c)
		}
	}
	return lc
}

// listenTCP открывает TCP-сокет.
func listenTCP(ctx context.Context, addr string, reuse bool) (net.Listener, error) {
	return listenConfig(reuse).Listen(ctx, "tcp", addr)
}

// listenUDP открывает UDP-сокет.
func listenUDP(ctx context.Context, addr string, reuse bool) (net.PacketConn, error) {
	return listenConfig(reuse).ListenPacket(ctx, "udp", addr)
}

// timeoutOr возвращает значение слушателя, а при нуле — значение из общей конфигурации.
func timeoutOr(listenerMS, defaultMS int) time.Duration {
	if listenerMS > 0 {
		return time.Duration(listenerMS) * time.Millisecond
	}
	if defaultMS > 0 {
		return time.Duration(defaultMS) * time.Millisecond
	}
	return 0
}

// ensureCerts возвращает держатель сертификата для слушателя.
func ensureCerts(store *certstore.Store, ref string) *certstore.Holder {
	if store == nil {
		return nil
	}
	return store.Holder(ref)
}
