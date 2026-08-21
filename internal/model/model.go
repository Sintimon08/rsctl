// Package model содержит доменные типы RSctl: слушатели, маршруты, ответы,
// TLS-конфигурации. Типы намеренно просты и сериализуемы в JSON/YAML и не содержат
// логики выполнения — она живёт в engine/dataplane.
package model

import (
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Proto — протокол слушателя.
type Proto string

const (
	// ProtoHTTP — plaintext HTTP/1.1.
	ProtoHTTP Proto = "http"
	// ProtoHTTPS — TLS, ALPN согласует h2 и http/1.1 (то есть HTTP/2 работает здесь).
	ProtoHTTPS Proto = "https"
	// ProtoH2C — plaintext HTTP/2 без TLS (prior knowledge + upgrade).
	ProtoH2C Proto = "h2c"
	// ProtoTCP — сырой TCP-слушатель.
	ProtoTCP Proto = "tcp"
	// ProtoUDP — UDP-слушатель.
	ProtoUDP Proto = "udp"
	// ProtoICMP — ответчик на ICMP echo (портов не имеет).
	ProtoICMP Proto = "icmp"
	// ProtoGRPC — gRPC поверх HTTP/2 с сервисом grpc.health.v1.Health.
	// Без TLS работает как h2c, с tls_ref — поверх TLS с ALPN h2.
	ProtoGRPC Proto = "grpc"
)

// IsHTTPFamily сообщает, обслуживается ли протокол HTTP-стеком.
func (p Proto) IsHTTPFamily() bool {
	switch p {
	case ProtoHTTP, ProtoHTTPS, ProtoH2C, ProtoGRPC:
		return true
	}
	return false
}

// NeedsTLS сообщает, требуется ли слушателю TLS-конфигурация.
func (p Proto) NeedsTLS() bool { return p == ProtoHTTPS }

// UsesPort сообщает, осмыслено ли для протокола понятие порта.
func (p Proto) UsesPort() bool { return p != ProtoICMP }

// Valid проверяет, что протокол известен и поддержан в текущей версии.
func (p Proto) Valid() error {
	switch p {
	case ProtoHTTP, ProtoHTTPS, ProtoH2C, ProtoTCP, ProtoUDP, ProtoICMP, ProtoGRPC:
		return nil
	default:
		return fmt.Errorf("неизвестный протокол %q", p)
	}
}

// MatchType — способ сопоставления пути в маршруте.
type MatchType string

const (
	MatchExact  MatchType = "exact"
	MatchPrefix MatchType = "prefix"
	MatchRegex  MatchType = "regex"
)

// BodyMode — источник тела ответа.
type BodyMode string

const (
	// BodyInline — тело хранится прямо в описании ответа.
	BodyInline BodyMode = "inline"
	// BodyFile — тело читается из файла на диске.
	BodyFile BodyMode = "file"
	// BodyVault — тело берётся из Vault KV по ключу.
	BodyVault BodyMode = "vault"
	// BodyGenerated — тело генерируется заданного размера (для тестов пропускной способности).
	BodyGenerated BodyMode = "generated"
)

// FaultMode — способ сломать ответ.
//
// Всё, что нельзя выразить кодом ответа. Балансировщик различает эти случаи
// по-разному: haproxy отвечает на них 502 с разными флагами завершения
// (`SH` на пустой ответ, `SD` на обрыв тела), а `retry-on empty-response`
// и `junk-response` вообще существуют только ради двух из них.
type FaultMode string

const (
	// FaultEmpty закрывает соединение, не отправив ни байта.
	// Это `empty-response` у haproxy и флаг завершения SH.
	FaultEmpty FaultMode = "empty"
	// FaultJunk отправляет не-HTTP байты и закрывает соединение.
	// Это `junk-response`: балансировщик обязан отличить его от пустого.
	FaultJunk FaultMode = "junk"
	// FaultTruncate отдаёт заголовки и часть тела, затем рвёт соединение.
	//
	// Отличается от stall_after_bytes тем, что соединение именно рвётся, а
	// не замолкает: у первого исход — ошибка чтения, у второго — зависание
	// до клиентского таймаута, и это разные болезни.
	FaultTruncate FaultMode = "truncate"
	// FaultBlackhole принимает соединение и молчит.
	//
	// Так проверяются `timeout connect` против `timeout server`: соединение
	// установлено, значит отказ будет по второму, а не по первому.
	FaultBlackhole FaultMode = "blackhole"
	// FaultReset отвечает сбросом соединения (RST) вместо ответа.
	FaultReset FaultMode = "reset"
)

// FaultSpec описывает, как именно ответ ломается.
type FaultSpec struct {
	Mode FaultMode `json:"mode" yaml:"mode"`
	// Percent — доля запросов, на которых срабатывает поломка, 0..100.
	// Ноль означает сто процентов.
	//
	// Доля, а не «всегда», нужна ретраям: чтобы проверить, что повтор на
	// другом сервере даёт клиенту успех, часть ответов обязана быть целой.
	Percent int `json:"percent,omitempty" yaml:"percent,omitempty"`
	// AfterBytes — сколько байт тела отдать до обрыва в режиме truncate.
	AfterBytes int64 `json:"after_bytes,omitempty" yaml:"after_bytes,omitempty"`
	// HoldMS — сколько держать соединение в режиме blackhole; ноль означает
	// «до конца запроса», то есть до клиентского таймаута.
	HoldMS int `json:"hold_ms,omitempty" yaml:"hold_ms,omitempty"`
	// Junk — что именно отправить в режиме junk; пусто означает образец
	// по умолчанию, заведомо непохожий на HTTP.
	Junk string `json:"junk,omitempty" yaml:"junk,omitempty"`
}

// Validate проверяет описание поломки.
func (f *FaultSpec) Validate(id string) error {
	switch f.Mode {
	case FaultEmpty, FaultJunk, FaultTruncate, FaultBlackhole, FaultReset:
	case "":
		return fmt.Errorf("response %s: у fault не задан mode", id)
	default:
		return fmt.Errorf("response %s: неизвестный режим поломки %q", id, f.Mode)
	}
	if f.Percent < 0 || f.Percent > 100 {
		return fmt.Errorf("response %s: fault.percent должен быть в диапазоне 0..100", id)
	}
	if f.AfterBytes < 0 {
		return fmt.Errorf("response %s: fault.after_bytes не может быть отрицательным", id)
	}
	if f.HoldMS < 0 {
		return fmt.Errorf("response %s: fault.hold_ms не может быть отрицательным", id)
	}
	if f.Mode != FaultTruncate && f.AfterBytes > 0 {
		return fmt.Errorf("response %s: fault.after_bytes осмысленно только при mode: truncate", id)
	}
	if f.Mode != FaultBlackhole && f.HoldMS > 0 {
		return fmt.Errorf("response %s: fault.hold_ms осмысленно только при mode: blackhole", id)
	}
	if f.Mode != FaultJunk && f.Junk != "" {
		return fmt.Errorf("response %s: fault.junk осмысленно только при mode: junk", id)
	}
	return nil
}

// Fires решает, сработает ли поломка на очередном запросе.
func (f *FaultSpec) Fires(roll int) bool {
	if f == nil {
		return false
	}
	if f.Percent <= 0 || f.Percent >= 100 {
		return true
	}
	return roll < f.Percent
}

// TLSSource — откуда берётся сертификат.
type TLSSource string

const (
	TLSStatic     TLSSource = "static"
	TLSVaultKV    TLSSource = "vault_kv"
	TLSVaultPKI   TLSSource = "vault_pki"
	TLSSelfSigned TLSSource = "self_signed"
)

// TCPMode — поведение сырого TCP-слушателя.
type TCPMode string

const (
	// TCPEcho возвращает присланные байты обратно.
	TCPEcho TCPMode = "echo"
	// TCPFixed отвечает заданной строкой и закрывает соединение.
	TCPFixed TCPMode = "fixed"
	// TCPDrain принимает данные и молчит (чёрная дыра).
	TCPDrain TCPMode = "drain"
	// TCPReject немедленно закрывает соединение после accept.
	TCPReject TCPMode = "reject"

	// Протокольные проверки здоровья.
	//
	// Балансировщики умеют проверять бэкенд не только запросом HTTP.
	// Проверить такую настройку можно только тем, что мишень отвечает на
	// её собственном протоколе: иначе бэкенд просто никогда не входит в
	// ротацию, и отличить «проверка настроена неверно» от «мишень не умеет»
	// невозможно.

	// TCPSMTP отвечает приветствием 220 и подтверждает команды — smtpchk.
	TCPSMTP TCPMode = "smtp"
	// TCPRedis отвечает +PONG на любую команду — redis-check.
	TCPRedis TCPMode = "redis"
	// TCPMySQL отправляет начальный пакет рукопожатия — mysql-check.
	TCPMySQL TCPMode = "mysql"
	// TCPPgSQL подтверждает подключение без пароля — pgsql-check.
	TCPPgSQL TCPMode = "pgsql"
	// TCPLDAP подтверждает анонимный bind — ldap-check.
	TCPLDAP TCPMode = "ldap"
	// TCPAgent отдаёт строку агента и закрывает соединение — agent-check.
	//
	// Значение берётся из управляемого состояния и меняется прямо во время
	// прогона: в этом весь смысл агента — менять вес и состояние бэкенда
	// без перезагрузки конфигурации балансировщика.
	TCPAgent TCPMode = "agent"
)

// UDPMode — поведение UDP-слушателя.
type UDPMode string

const (
	UDPEcho      UDPMode = "echo"
	UDPFixed     UDPMode = "fixed"
	UDPBlackhole UDPMode = "blackhole"
	// UDPDNS отвечает на запрос записью A, копируя секцию вопроса.
	//
	// Копирование обязательно: резолвер отбрасывает ответ, не совпавший с
	// его вопросом, и без этого проверка выглядела бы как отсутствие ответа.
	UDPDNS UDPMode = "dns"
)

// ProxyMode — режим приёма PROXY protocol на слушателе.
//
// Балансировщик, работающий на четвёртом уровне, подменяет адрес источника
// своим. Без PROXY protocol мишень видит адрес балансировщика вместо адреса
// клиента, и любая проверка, опирающаяся на источник (алгоритмы `source`,
// `stick on src`, разбор распределения по клиентам), считается по одному
// адресу вместо сотни — то есть врёт.
type ProxyMode string

const (
	// ProxyOff — заголовок не ожидается и не разбирается. Значение по умолчанию:
	// включённый приём на порту, куда пришёл обычный клиент, разорвал бы связь.
	ProxyOff ProxyMode = "off"
	// ProxyOptional — заголовок разбирается, если он есть. Соединение без
	// заголовка обслуживается как обычное. Соответствует `accept-proxy` на
	// порту, куда ходят и балансировщик, и проверки здоровья напрямую.
	ProxyOptional ProxyMode = "optional"
	// ProxyRequired — соединение без корректного заголовка закрывается.
	// Так проверяется, что балансировщик действительно настроен на send-proxy.
	ProxyRequired ProxyMode = "required"
)

// Valid проверяет, что режим известен.
func (m ProxyMode) Valid() error {
	switch m {
	case "", ProxyOff, ProxyOptional, ProxyRequired:
		return nil
	default:
		return fmt.Errorf("неизвестный режим proxy_protocol %q (ожидается off, optional или required)", m)
	}
}

// Enabled сообщает, нужно ли разбирать заголовок.
func (m ProxyMode) Enabled() bool { return m == ProxyOptional || m == ProxyRequired }

// Listener описывает один слушатель (открытый порт).
type Listener struct {
	ID       string `json:"id" yaml:"id"`
	Name     string `json:"name,omitempty" yaml:"name,omitempty"`
	Proto    Proto  `json:"proto" yaml:"proto"`
	BindAddr string `json:"bind_addr" yaml:"bind_addr"`
	Port     int    `json:"port" yaml:"port"`
	Enabled  bool   `json:"enabled" yaml:"enabled"`

	// TLSRef — идентификатор TLSConfig, обязателен для https.
	TLSRef string `json:"tls_ref,omitempty" yaml:"tls_ref,omitempty"`
	// TLSRefs — дополнительные конфигурации, выбираемые по SNI.
	//
	// Так проверяются `crt-list` и `strict-sni` у haproxy: разные имена
	// обязаны получать разные сертификаты, а имя без своего сертификата —
	// либо запасной, либо отказ рукопожатия.
	TLSRefs []string `json:"tls_refs,omitempty" yaml:"tls_refs,omitempty"`
	// StrictSNI отказывает в рукопожатии, если имя не совпало ни с одним
	// сертификатом, вместо предъявления запасного.
	StrictSNI bool `json:"strict_sni,omitempty" yaml:"strict_sni,omitempty"`

	// DefaultResponseRef — ответ по умолчанию, если ни один маршрут не совпал (HTTP-семейство).
	DefaultResponseRef string `json:"default_response_ref,omitempty" yaml:"default_response_ref,omitempty"`

	// Параметры сырых протоколов.
	TCPMode     TCPMode `json:"tcp_mode,omitempty" yaml:"tcp_mode,omitempty"`
	UDPMode     UDPMode `json:"udp_mode,omitempty" yaml:"udp_mode,omitempty"`
	FixedReply  string  `json:"fixed_reply,omitempty" yaml:"fixed_reply,omitempty"`
	DropPercent int     `json:"drop_percent,omitempty" yaml:"drop_percent,omitempty"`
	DelayMS     int     `json:"delay_ms,omitempty" yaml:"delay_ms,omitempty"`

	// ProxyProtocol — приём PROXY protocol v1/v2 перед полезной нагрузкой.
	// Пусто равнозначно off. Применим только к протоколам поверх TCP.
	ProxyProtocol ProxyMode `json:"proxy_protocol,omitempty" yaml:"proxy_protocol,omitempty"`

	// Таймауты HTTP-сервера; 0 — взять значение из глобальной конфигурации.
	ReadTimeoutMS  int `json:"read_timeout_ms,omitempty" yaml:"read_timeout_ms,omitempty"`
	WriteTimeoutMS int `json:"write_timeout_ms,omitempty" yaml:"write_timeout_ms,omitempty"`
	IdleTimeoutMS  int `json:"idle_timeout_ms,omitempty" yaml:"idle_timeout_ms,omitempty"`

	CreatedAt time.Time `json:"created_at" yaml:"created_at"`
}

// Addr возвращает адрес для bind в формате host:port.
func (l *Listener) Addr() string {
	host := l.BindAddr
	if host == "" {
		host = "0.0.0.0"
	}
	return net.JoinHostPort(host, strconv.Itoa(l.Port))
}

// Validate проверяет внутреннюю консистентность слушателя.
func (l *Listener) Validate() error {
	if l.ID == "" {
		return fmt.Errorf("listener: пустой id")
	}
	if err := l.Proto.Valid(); err != nil {
		return fmt.Errorf("listener %s: %w", l.ID, err)
	}
	if l.Proto.UsesPort() {
		if l.Port < 1 || l.Port > 65535 {
			return fmt.Errorf("listener %s: порт %d вне диапазона 1..65535", l.ID, l.Port)
		}
	}
	if l.BindAddr != "" && l.BindAddr != "0.0.0.0" && l.BindAddr != "::" {
		if net.ParseIP(l.BindAddr) == nil {
			return fmt.Errorf("listener %s: bind_addr %q не является IP-адресом", l.ID, l.BindAddr)
		}
	}
	if l.Proto.NeedsTLS() && l.TLSRef == "" {
		return fmt.Errorf("listener %s: для протокола https обязателен tls_ref", l.ID)
	}
	if l.DropPercent < 0 || l.DropPercent > 100 {
		return fmt.Errorf("listener %s: drop_percent должен быть в диапазоне 0..100", l.ID)
	}
	if err := l.ProxyProtocol.Valid(); err != nil {
		return fmt.Errorf("listener %s: %w", l.ID, err)
	}
	// PROXY protocol описан поверх потока, а не датаграмм: для UDP и ICMP
	// заголовок разбирать негде, и молчаливое игнорирование настройки скрыло бы
	// ошибку конфигурации до самого прогона.
	if l.ProxyProtocol.Enabled() && !l.Proto.IsHTTPFamily() && l.Proto != ProtoTCP {
		return fmt.Errorf("listener %s: proxy_protocol поддержан только для протоколов поверх TCP, а не для %q", l.ID, l.Proto)
	}
	switch l.Proto {
	case ProtoTCP:
		switch l.TCPMode {
		case "", TCPEcho, TCPFixed, TCPDrain, TCPReject,
			TCPSMTP, TCPRedis, TCPMySQL, TCPPgSQL, TCPLDAP, TCPAgent:
		default:
			return fmt.Errorf("listener %s: неизвестный tcp_mode %q", l.ID, l.TCPMode)
		}
	case ProtoUDP:
		switch l.UDPMode {
		case "", UDPEcho, UDPFixed, UDPBlackhole, UDPDNS:
		default:
			return fmt.Errorf("listener %s: неизвестный udp_mode %q", l.ID, l.UDPMode)
		}
	}
	return nil
}

// Header — пара заголовка ответа.
type Header struct {
	Name  string `json:"name" yaml:"name"`
	Value string `json:"value" yaml:"value"`
}

// Body описывает источник тела ответа.
type Body struct {
	Mode BodyMode `json:"mode" yaml:"mode"`
	// Value интерпретируется в зависимости от Mode:
	// inline — само тело; file — путь; vault — ключ в KV content_prefix.
	Value string `json:"value,omitempty" yaml:"value,omitempty"`
	// SizeBytes используется при Mode == generated.
	SizeBytes int `json:"size_bytes,omitempty" yaml:"size_bytes,omitempty"`
	// Seed задаёт детерминированное содержимое при Mode == generated.
	//
	// Нужен длинным передачам: клиент проверяет целостность пятигигабайтной
	// загрузки, ничего не храня и не зная заранее контрольной суммы —
	// он вычисляет те же байты из того же числа. Ноль означает постоянный
	// узнаваемый образец, как было раньше.
	Seed int64 `json:"seed,omitempty" yaml:"seed,omitempty"`
}

// Response описывает, что именно вернуть клиенту.
type Response struct {
	ID          string   `json:"id" yaml:"id"`
	Name        string   `json:"name,omitempty" yaml:"name,omitempty"`
	StatusCode  int      `json:"status_code" yaml:"status_code"`
	ContentType string   `json:"content_type,omitempty" yaml:"content_type,omitempty"`
	Headers     []Header `json:"headers,omitempty" yaml:"headers,omitempty"`
	Body        Body     `json:"body" yaml:"body"`

	// Искусственная задержка ответа: фиксированная часть плюс случайный джиттер.
	DelayMS       int `json:"delay_ms,omitempty" yaml:"delay_ms,omitempty"`
	DelayJitterMS int `json:"delay_jitter_ms,omitempty" yaml:"delay_jitter_ms,omitempty"`

	// WebSocket превращает ответ в апгрейд до WebSocket с удержанием.
	//
	// Апгрейженное соединение — единственное, на котором наблюдается
	// `timeout tunnel` у haproxy: это тайм-аут, управляющий обеими сторонами
	// сразу, и до апгрейда его попросту нет.
	WebSocket *WebSocketSpec `json:"websocket,omitempty" yaml:"websocket,omitempty"`

	// Echo возвращает клиенту описание его собственного запроса.
	//
	// Единственный способ увидеть, что дошло до бэкенда: заголовки после
	// правки, адрес источника после PROXY protocol, имя из SNI, параметры
	// рукопожатия, клиентский сертификат. Без него `option forwardfor`,
	// `originalto` и правка заголовков не проверяются вовсе.
	Echo *EchoSpec `json:"echo,omitempty" yaml:"echo,omitempty"`

	// SessionCookie заставляет мишень выдавать собственную сессионную куку.
	//
	// Без неё не включаются `cookie rewrite` и `cookie prefix` у haproxy —
	// им нечего переписывать, — а `stick store-response` нечего запоминать.
	SessionCookie *SessionCookieSpec `json:"session_cookie,omitempty" yaml:"session_cookie,omitempty"`

	// Fault ломает ответ способом, который нельзя выразить кодом.
	//
	// Пустой ответ, мусор вместо HTTP, обрыв тела, молчание, сброс — каждый
	// из них балансировщик обрабатывает по-своему, и без них непроверяемы
	// ни retry-on, ни половина таймаутов.
	Fault *FaultSpec `json:"fault,omitempty" yaml:"fault,omitempty"`

	// Stream включает потоковую отдачу тела.
	//
	// Без неё тело материализуется целиком при сборке снимка конфигурации, и
	// ответ в несколько гигабайт лёг бы в память. А именно такой ответ и
	// нужен, чтобы проверить мягкий вывод бэкенда: соединение должно жить
	// достаточно долго, чтобы под ним успело что-то произойти.
	Stream *StreamSpec `json:"stream,omitempty" yaml:"stream,omitempty"`

	CreatedAt time.Time `json:"created_at" yaml:"created_at"`
}

// WebSocketSpec описывает поведение апгрейженного соединения.
type WebSocketSpec struct {
	// IntervalMS — как часто отправлять кадр; ноль означает молчание.
	//
	// Молчание — не вырожденный случай, а отдельный: `timeout tunnel`
	// в чистом виде проверяется именно тишиной, а периодические кадры
	// показывают, что тайм-аут сбрасывается активностью.
	IntervalMS int `json:"interval_ms,omitempty" yaml:"interval_ms,omitempty"`
	// Message — содержимое кадра; пусто означает идентификатор сервера.
	Message string `json:"message,omitempty" yaml:"message,omitempty"`
}

// Validate проверяет описание WebSocket.
func (w *WebSocketSpec) Validate(id string) error {
	if w.IntervalMS < 0 {
		return fmt.Errorf("response %s: interval_ms не может быть отрицательным", id)
	}
	return nil
}

// EchoSpec описывает, насколько подробно мишень описывает запрос.
type EchoSpec struct {
	// Level — basic (метод, путь, адрес источника), headers (плюс заголовки)
	// или full (плюс параметры TLS и клиентский сертификат).
	Level string `json:"level,omitempty" yaml:"level,omitempty"`
	// RevealHeaders — чувствительные заголовки, которые всё же показать.
	//
	// По умолчанию Authorization, Cookie и Proxy-Authorization заменяются
	// пометкой: эхо запроса возвращает всё, что прислал клиент, и на стенде
	// с настоящими учётными данными это была бы утечка. Показать их можно,
	// но только назвав поимённо.
	RevealHeaders []string `json:"reveal_headers,omitempty" yaml:"reveal_headers,omitempty"`
}

// Validate проверяет описание эха.
func (e *EchoSpec) Validate(id string) error {
	switch e.Level {
	case "", "basic", "headers", "full":
	default:
		return fmt.Errorf("response %s: неизвестный уровень эха %q; "+
			"допустимы basic, headers и full", id, e.Level)
	}
	return nil
}

// LevelOr возвращает уровень подробности, приводя пустой к headers.
func (e *EchoSpec) LevelOr() string {
	if e.Level == "" {
		return "headers"
	}
	return e.Level
}

// Reveals сообщает, показывать ли чувствительный заголовок целиком.
func (e *EchoSpec) Reveals(name string) bool {
	for _, n := range e.RevealHeaders {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// SessionCookieSpec описывает сессионную куку мишени.
type SessionCookieSpec struct {
	// Name — имя куки; пусто означает RSCTLID.
	Name string `json:"name,omitempty" yaml:"name,omitempty"`
	// Value — значение; пусто означает идентификатор сервера.
	//
	// Идентификатор по умолчанию не случаен: балансировщик с `cookie
	// <name> insert indirect` подменяет значение своим, и увидеть подмену
	// можно, только зная, что было до неё.
	Value string `json:"value,omitempty" yaml:"value,omitempty"`
	Path  string `json:"path,omitempty" yaml:"path,omitempty"`
	// MaxAgeSeconds — время жизни; ноль означает сессионную куку.
	MaxAgeSeconds int `json:"max_age_seconds,omitempty" yaml:"max_age_seconds,omitempty"`
	// HTTPOnly и Secure нужны проверке одноимённых модификаторов haproxy.
	HTTPOnly bool `json:"http_only,omitempty" yaml:"http_only,omitempty"`
	Secure   bool `json:"secure,omitempty" yaml:"secure,omitempty"`
	// Domain и SameSite — для полноты набора атрибутов.
	Domain   string `json:"domain,omitempty" yaml:"domain,omitempty"`
	SameSite string `json:"same_site,omitempty" yaml:"same_site,omitempty"`
	// OnlyIfAbsent выдаёт куку только тогда, когда клиент её не прислал.
	//
	// Так ведёт себя настоящее приложение, и только так наблюдаема разница
	// между `insert` и `rewrite`: во втором случае балансировщик правит уже
	// выданную мишенью куку, а выдаётся она один раз.
	OnlyIfAbsent bool `json:"only_if_absent,omitempty" yaml:"only_if_absent,omitempty"`
}

// Validate проверяет описание куки.
func (c *SessionCookieSpec) Validate(id string) error {
	if strings.ContainsAny(c.NameOr(), " ;,=") {
		return fmt.Errorf("response %s: имя куки %q содержит недопустимые символы", id, c.NameOr())
	}
	if c.MaxAgeSeconds < 0 {
		return fmt.Errorf("response %s: max_age_seconds не может быть отрицательным", id)
	}
	switch strings.ToLower(c.SameSite) {
	case "", "lax", "strict", "none":
	default:
		return fmt.Errorf("response %s: same_site должен быть lax, strict или none", id)
	}
	return nil
}

// NameOr возвращает имя куки, подставляя значение по умолчанию.
func (c *SessionCookieSpec) NameOr() string {
	if c.Name == "" {
		return "RSCTLID"
	}
	return c.Name
}

// StreamSpec описывает потоковую отдачу тела.
type StreamSpec struct {
	// RateBytesPerSec ограничивает скорость отдачи; ноль означает «как можно быстрее».
	RateBytesPerSec int64 `json:"rate_bytes_per_sec,omitempty" yaml:"rate_bytes_per_sec,omitempty"`
	// ChunkBytes — размер куска; ноль означает значение по умолчанию.
	ChunkBytes int `json:"chunk_bytes,omitempty" yaml:"chunk_bytes,omitempty"`
	// StallAfterBytes обрывает поток, отдав указанное число байт.
	//
	// Так воспроизводится истечение timeout server в фазе данных: код ответа
	// уже отправлен и поменять его нельзя, поэтому клиент получает не 504,
	// а оборванное тело. Это принципиально другой исход, и различать их
	// стенд обязан.
	StallAfterBytes int64 `json:"stall_after_bytes,omitempty" yaml:"stall_after_bytes,omitempty"`
}

// Validate проверяет описание потоковой отдачи.
func (s *StreamSpec) Validate(id string) error {
	if s.RateBytesPerSec < 0 {
		return fmt.Errorf("response %s: rate_bytes_per_sec не может быть отрицательным", id)
	}
	if s.ChunkBytes < 0 {
		return fmt.Errorf("response %s: chunk_bytes не может быть отрицательным", id)
	}
	if s.ChunkBytes > 8<<20 {
		return fmt.Errorf("response %s: chunk_bytes больше восьми мегабайт лишён смысла", id)
	}
	if s.StallAfterBytes < 0 {
		return fmt.Errorf("response %s: stall_after_bytes не может быть отрицательным", id)
	}
	return nil
}

// Validate проверяет описание ответа.
func (r *Response) Validate() error {
	if r.ID == "" {
		return fmt.Errorf("response: пустой id")
	}
	if r.StatusCode < 100 || r.StatusCode > 599 {
		return fmt.Errorf("response %s: код ответа %d вне диапазона 100..599", r.ID, r.StatusCode)
	}
	switch r.Body.Mode {
	case "", BodyInline, BodyFile, BodyVault:
	case BodyGenerated:
		if r.Body.SizeBytes < 0 {
			return fmt.Errorf("response %s: size_bytes не может быть отрицательным", r.ID)
		}
		// Предел защищает от случайного OOM: тело без потоковой отдачи
		// материализуется целиком. При stream его нет — содержимое
		// вычисляется на лету и в памяти не задерживается.
		const maxGenerated = 256 << 20 // 256 МиБ
		if r.Stream == nil && r.Body.SizeBytes > maxGenerated {
			return fmt.Errorf("response %s: size_bytes %d превышает предел %d; "+
				"для больших тел включите stream", r.ID, r.Body.SizeBytes, maxGenerated)
		}
	default:
		return fmt.Errorf("response %s: неизвестный режим тела %q", r.ID, r.Body.Mode)
	}
	if r.DelayMS < 0 || r.DelayJitterMS < 0 {
		return fmt.Errorf("response %s: задержка не может быть отрицательной", r.ID)
	}
	for _, h := range r.Headers {
		if strings.TrimSpace(h.Name) == "" {
			return fmt.Errorf("response %s: пустое имя заголовка", r.ID)
		}
	}
	if r.Fault != nil {
		if err := r.Fault.Validate(r.ID); err != nil {
			return err
		}
	}
	if r.Echo != nil {
		if err := r.Echo.Validate(r.ID); err != nil {
			return err
		}
	}
	if r.WebSocket != nil {
		if err := r.WebSocket.Validate(r.ID); err != nil {
			return err
		}
		if r.Echo != nil || r.Fault != nil || r.Stream != nil {
			return fmt.Errorf("response %s: websocket несовместим с echo, fault и stream — "+
				"после апгрейда обычного ответа уже нет", r.ID)
		}
	}
	if r.SessionCookie != nil {
		if err := r.SessionCookie.Validate(r.ID); err != nil {
			return err
		}
	}
	if r.Stream != nil {
		if err := r.Stream.Validate(r.ID); err != nil {
			return err
		}
		if r.Body.Mode != BodyGenerated {
			return fmt.Errorf("response %s: потоковая отдача осмысленна только "+
				"для body.mode=generated", r.ID)
		}
	}
	return nil
}

// Route связывает входящий запрос с ответом.
type Route struct {
	ID string `json:"id" yaml:"id"`
	// ListenerID пуст для глобального маршрута (действует на всех HTTP-слушателях).
	ListenerID string `json:"listener_id,omitempty" yaml:"listener_id,omitempty"`
	// Method пуст — совпадает с любым методом.
	Method      string    `json:"method,omitempty" yaml:"method,omitempty"`
	Path        string    `json:"path" yaml:"path"`
	MatchType   MatchType `json:"match_type" yaml:"match_type"`
	ResponseRef string    `json:"response_ref" yaml:"response_ref"`
	// Priority: больше — важнее. При равенстве приоритета выигрывает более специфичное совпадение.
	Priority int `json:"priority,omitempty" yaml:"priority,omitempty"`
	// Health помечает маршрут как проверку здоровья.
	//
	// Даёт две вещи, которых нельзя добиться обычным маршрутом. Во-первых,
	// счётчики такого маршрута не смешиваются с боевыми: сверка «сколько
	// отправил генератор — сколько обслужили мишени» иначе всегда расходилась
	// бы на число проверок здоровья, а их делает балансировщик, а не
	// генератор. Во-вторых, деградация на него не действует — именно так
	// воспроизводится частичный отказ: боевой путь отдаёт ошибки, health
	// остаётся зелёным, и балансировщик обязан заметить это сам.
	Health    bool      `json:"health,omitempty" yaml:"health,omitempty"`
	Enabled   bool      `json:"enabled" yaml:"enabled"`
	CreatedAt time.Time `json:"created_at" yaml:"created_at"`
}

// Validate проверяет маршрут.
func (r *Route) Validate() error {
	if r.ID == "" {
		return fmt.Errorf("route: пустой id")
	}
	if r.Path == "" {
		return fmt.Errorf("route %s: пустой путь", r.ID)
	}
	switch r.MatchType {
	case MatchExact, MatchPrefix:
	case MatchRegex:
		if _, err := regexp.Compile(r.Path); err != nil {
			return fmt.Errorf("route %s: некорректное регулярное выражение: %w", r.ID, err)
		}
	default:
		return fmt.Errorf("route %s: неизвестный match_type %q", r.ID, r.MatchType)
	}
	if r.ResponseRef == "" {
		return fmt.Errorf("route %s: не задан response_ref", r.ID)
	}
	if r.Method != "" && strings.ToUpper(r.Method) != r.Method {
		return fmt.Errorf("route %s: метод должен быть в верхнем регистре", r.ID)
	}
	return nil
}

// TLSConfig описывает источник и параметры TLS-сертификата.
type TLSConfig struct {
	ID     string    `json:"id" yaml:"id"`
	Name   string    `json:"name,omitempty" yaml:"name,omitempty"`
	Source TLSSource `json:"source" yaml:"source"`

	// Для source == static: PEM прямо в конфиге (в persist не сохраняется, если пришло из Vault).
	CertPEM string `json:"cert_pem,omitempty" yaml:"cert_pem,omitempty"`
	KeyPEM  string `json:"key_pem,omitempty" yaml:"key_pem,omitempty"`

	// Для source == vault_kv: путь внутри KV-mount.
	VaultKVPath string `json:"vault_kv_path,omitempty" yaml:"vault_kv_path,omitempty"`

	// Для source == vault_pki / self_signed.
	CommonName string   `json:"common_name,omitempty" yaml:"common_name,omitempty"`
	AltNames   []string `json:"alt_names,omitempty" yaml:"alt_names,omitempty"`
	IPSans     []string `json:"ip_sans,omitempty" yaml:"ip_sans,omitempty"`
	TTL        string   `json:"ttl,omitempty" yaml:"ttl,omitempty"`

	MinVersion string   `json:"min_version,omitempty" yaml:"min_version,omitempty"` // "1.2" | "1.3"
	MaxVersion string   `json:"max_version,omitempty" yaml:"max_version,omitempty"` // "1.2" | "1.3"
	ALPN       []string `json:"alpn,omitempty" yaml:"alpn,omitempty"`
	// CipherSuites ограничивает набор шифров для TLS 1.2 именами Go.
	//
	// Нужен негативным тестам: `ciphers` у haproxy проверяется тем, что
	// стороны не договорились, а не тем, что договорились.
	CipherSuites []string `json:"cipher_suites,omitempty" yaml:"cipher_suites,omitempty"`

	// ClientAuth — проверка клиентского сертификата: none, optional
	// или required.
	//
	// Различать optional и required обязательно: у haproxy это `verify
	// optional` против `verify required`, и разница видна только тем, что
	// клиент без сертификата в первом случае обслуживается, а во втором нет.
	ClientAuth string `json:"client_auth,omitempty" yaml:"client_auth,omitempty"`
	// ClientCAPEM — PEM корней, которым доверяет проверка клиента.
	ClientCAPEM string `json:"client_ca_pem,omitempty" yaml:"client_ca_pem,omitempty"`
	// ClientCAFile — путь к тем же корням на диске.
	ClientCAFile string `json:"client_ca_file,omitempty" yaml:"client_ca_file,omitempty"`

	// SNI — имена, для которых предъявляется этот сертификат.
	//
	// Пусто означает «для любого имени». Несколько конфигураций на одном
	// слушателе выбираются по этому полю — так проверяются `crt-list`
	// и `strict-sni`.
	SNI []string `json:"sni,omitempty" yaml:"sni,omitempty"`

	CreatedAt time.Time `json:"created_at" yaml:"created_at"`
}

// Validate проверяет TLS-конфигурацию.
func (t *TLSConfig) Validate() error {
	if t.ID == "" {
		return fmt.Errorf("tls: пустой id")
	}
	switch t.Source {
	case TLSStatic:
		if t.CertPEM == "" || t.KeyPEM == "" {
			return fmt.Errorf("tls %s: для source=static нужны cert_pem и key_pem", t.ID)
		}
	case TLSVaultKV:
		if t.VaultKVPath == "" {
			return fmt.Errorf("tls %s: для source=vault_kv нужен vault_kv_path", t.ID)
		}
	case TLSVaultPKI:
		if t.CommonName == "" {
			return fmt.Errorf("tls %s: для source=vault_pki нужен common_name", t.ID)
		}
	case TLSSelfSigned:
		if t.CommonName == "" {
			return fmt.Errorf("tls %s: для source=self_signed нужен common_name", t.ID)
		}
	default:
		return fmt.Errorf("tls %s: неизвестный source %q", t.ID, t.Source)
	}
	switch t.MinVersion {
	case "", "1.2", "1.3":
	default:
		return fmt.Errorf("tls %s: min_version должен быть 1.2 или 1.3", t.ID)
	}
	switch t.MaxVersion {
	case "", "1.2", "1.3":
	default:
		return fmt.Errorf("tls %s: max_version должен быть 1.2 или 1.3", t.ID)
	}
	if t.MinVersion == "1.3" && t.MaxVersion == "1.2" {
		return fmt.Errorf("tls %s: min_version выше max_version", t.ID)
	}
	switch t.ClientAuth {
	case "", "none", "optional", "required":
	default:
		return fmt.Errorf("tls %s: client_auth должен быть none, optional или required", t.ID)
	}
	if t.NeedsClientCA() && t.ClientCAPEM == "" && t.ClientCAFile == "" {
		return fmt.Errorf("tls %s: client_auth=%s требует client_ca_pem или client_ca_file — "+
			"иначе проверять сертификат не по чему", t.ID, t.ClientAuth)
	}
	for _, name := range t.CipherSuites {
		if _, ok := CipherByName(name); !ok {
			return fmt.Errorf("tls %s: неизвестный шифр %q", t.ID, name)
		}
	}
	for _, ip := range t.IPSans {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("tls %s: ip_san %q не является IP-адресом", t.ID, ip)
		}
	}
	return nil
}

// HealthState описывает искусственно управляемое состояние «здоровья» бэкенда.
// Используется, чтобы проверять реакцию балансировщика на деградацию и отказ.
type HealthState struct {
	Ready bool `json:"ready" yaml:"ready"`
	// ExtraLatencyMS добавляется ко всем HTTP-ответам.
	ExtraLatencyMS int `json:"extra_latency_ms" yaml:"extra_latency_ms"`
	// ErrorRate — доля запросов (0..1), на которые вернётся ErrorStatus.
	ErrorRate float64 `json:"error_rate" yaml:"error_rate"`
	// ErrorStatus — код, возвращаемый при срабатывании ErrorRate.
	ErrorStatus int `json:"error_status" yaml:"error_status"`
	// Agent — строка, которую отдаёт порт агента: ready, drain, maint,
	// 50%, maxconn:30 и подобные.
	//
	// Живёт здесь, а не в описании слушателя, потому что смысл агента —
	// меняться во время прогона: балансировщик обязан подхватить новое
	// значение без перезагрузки конфигурации.
	Agent string `json:"agent,omitempty" yaml:"agent,omitempty"`
	// Routes ограничивает деградацию перечисленными маршрутами.
	//
	// Пустой список означает «все боевые маршруты»; маршруты с признаком
	// health не деградируют никогда. Ограничение нужно, когда отказать
	// должен один путь из нескольких: у haproxy этому соответствует
	// `observe layer7` с `on-error`, срабатывающий по боевому трафику при
	// зелёной проверке здоровья.
	Routes []string `json:"routes,omitempty" yaml:"routes,omitempty"`
}

// Validate проверяет параметры деградации.
func (h *HealthState) Validate() error {
	if h.ExtraLatencyMS < 0 {
		return fmt.Errorf("health: extra_latency_ms не может быть отрицательным")
	}
	if h.ErrorRate < 0 || h.ErrorRate > 1 {
		return fmt.Errorf("health: error_rate должен быть в диапазоне 0..1")
	}
	if h.ErrorStatus != 0 && (h.ErrorStatus < 100 || h.ErrorStatus > 599) {
		return fmt.Errorf("health: error_status %d вне диапазона 100..599", h.ErrorStatus)
	}
	for _, id := range h.Routes {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("health: пустой идентификатор маршрута в routes")
		}
	}
	return nil
}

// DegradesRoute сообщает, действует ли деградация на маршрут.
func (h *HealthState) DegradesRoute(id string, isHealth bool) bool {
	if isHealth {
		return false
	}
	if len(h.Routes) == 0 {
		return true
	}
	for _, r := range h.Routes {
		if r == id {
			return true
		}
	}
	return false
}

// NeedsClientCA сообщает, нужна ли проверке клиентских сертификатов цепочка.
func (t *TLSConfig) NeedsClientCA() bool {
	return t.ClientAuth == "optional" || t.ClientAuth == "required"
}

// MatchesSNI сообщает, предъявляется ли этот сертификат для имени.
//
// Пустой список означает «для любого имени»: конфигурация без SNI — это
// обычный единственный сертификат слушателя.
func (t *TLSConfig) MatchesSNI(name string) bool {
	if len(t.SNI) == 0 {
		return true
	}
	for _, pattern := range t.SNI {
		if matchHostPattern(pattern, name) {
			return true
		}
	}
	return false
}

// matchHostPattern сравнивает имя с образцом, допуская ведущую звёздочку.
func matchHostPattern(pattern, name string) bool {
	pattern = strings.ToLower(pattern)
	name = strings.ToLower(name)
	if pattern == name {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	// Звёздочка покрывает ровно одну метку: *.example.org подходит к
	// a.example.org, но не к a.b.example.org — так же, как у haproxy.
	suffix := pattern[1:]
	if !strings.HasSuffix(name, suffix) {
		return false
	}
	head := name[:len(name)-len(suffix)]
	return head != "" && !strings.Contains(head, ".")
}

// CipherByName переводит имя шифра в его код.
//
// Список ограничен тем, что предлагает Go: договориться о шифре, которого нет
// в реализации, всё равно нельзя, а молча принять неизвестное имя значило бы
// сделать негативный тест ложноположительным.
func CipherByName(name string) (uint16, bool) {
	for _, c := range tls.CipherSuites() {
		if strings.EqualFold(c.Name, name) {
			return c.ID, true
		}
	}
	for _, c := range tls.InsecureCipherSuites() {
		if strings.EqualFold(c.Name, name) {
			return c.ID, true
		}
	}
	return 0, false
}

// Snapshot — полный слепок управляемого состояния сервера.
// Используется для экспорта конфигурации и для persist на диск.
type Snapshot struct {
	Listeners []*Listener  `json:"listeners" yaml:"listeners"`
	Routes    []*Route     `json:"routes" yaml:"routes"`
	Responses []*Response  `json:"responses" yaml:"responses"`
	TLS       []*TLSConfig `json:"tls" yaml:"tls"`
	Health    HealthState  `json:"health" yaml:"health"`
}
