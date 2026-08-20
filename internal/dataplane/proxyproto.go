package dataplane

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rsctl/rsctl/internal/model"
)

// Приём PROXY protocol версий 1 и 2.
//
// Заголовок передаётся балансировщиком первым же байтом соединения, до TLS и до
// полезной нагрузки. Разбор поэтому живёт на уровне net.Conn: обёртка над
// сокетом подменяет адрес источника, и всё, что лежит выше — HTTP-сервер,
// TLS, сырой TCP, статистика, журнал запросов — получает настоящий адрес
// клиента, ничего не зная про сам протокол.
//
// Разбор ленивый: заголовок читается при первом обращении к данным или к
// адресу, а не в цикле приёма соединений. Медленный клиент задерживает только
// собственную горутину, а не accept — иначе одного такого клиента хватило бы,
// чтобы застопорить приём на всём порту.

const (
	// proxyV1MaxLen — предельная длина строки v1 вместе с CRLF по спецификации.
	proxyV1MaxLen = 107

	// proxyV2MaxBody ограничивает адресный блок v2.
	//
	// Поле длины в заголовке шестнадцатибитное, то есть отправитель вправе
	// заявить 64 КиБ. Осмысленные адресные блоки не превышают двух сотен байт,
	// остальное — необязательные TLV. Верить заявленной длине и выделять под
	// неё память на каждое соединение значит дать дешёвый способ занять память
	// мишени, поэтому предел свой.
	proxyV2MaxBody = 4096

	// proxyBufSize — размер буфера предчтения.
	//
	// Больше не нужно: самый длинный заголовок v1 — 107 байт, постоянная часть
	// v2 — 16. После разбора буфер участвует только как посредник, и крупные
	// чтения bufio отдаёт напрямую в буфер вызывающего, минуя свой.
	proxyBufSize = 256

	// defaultProxyHeaderTimeout — сколько ждать заголовок, если предел не задан.
	defaultProxyHeaderTimeout = 3 * time.Second
)

// proxyV2Sig — двенадцатибайтная сигнатура версии 2.
var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// proxyV1Prefix — начало текстового заголовка версии 1.
var proxyV1Prefix = []byte("PROXY ")

// errNoProxyHeader означает, что соединение начинается не с заголовка PROXY.
// Для режима optional это нормальный исход, для required — отказ.
var errNoProxyHeader = errors.New("заголовок PROXY отсутствует")

// proxyListener оборачивает сокет разбором PROXY protocol.
type proxyListener struct {
	net.Listener
	mode     model.ProxyMode
	timeout  time.Duration
	onReject func(error)
}

// wrapProxyListener включает разбор заголовка, если режим этого требует.
// В режиме off возвращается исходный слушатель: обёртка не должна стоить
// ничего тем, кто ею не пользуется.
func wrapProxyListener(ln net.Listener, mode model.ProxyMode, timeout time.Duration, onReject func(error)) net.Listener {
	if !mode.Enabled() {
		return ln
	}
	if timeout <= 0 {
		timeout = defaultProxyHeaderTimeout
	}
	return &proxyListener{Listener: ln, mode: mode, timeout: timeout, onReject: onReject}
}

// Accept принимает соединение и оборачивает его отложенным разбором.
func (l *proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyConn{
		Conn:     c,
		br:       bufio.NewReaderSize(c, proxyBufSize),
		mode:     l.mode,
		timeout:  l.timeout,
		onReject: l.onReject,
	}, nil
}

// proxyWrap оборачивает сокет слушателя разбором PROXY protocol по его описанию.
//
// Отклонённые соединения попадают в счётчик ошибок слушателя: без него
// неверно настроенный send-proxy на балансировщике выглядел бы как молчание
// мишени, а не как отказ.
func proxyWrap(ln net.Listener, l *model.Listener, deps Deps) net.Listener {
	if !l.ProxyProtocol.Enabled() {
		return ln
	}
	stats := deps.Metrics.Listener(l.ID)
	global := &deps.Metrics.Global
	timeout := time.Duration(deps.Perf.ProxyHeaderTimeoutMS) * time.Millisecond
	return wrapProxyListener(ln, l.ProxyProtocol, timeout, func(err error) {
		stats.Errors.Inc()
		global.Errors.Inc()
		// Уровень отладки намеренно: на порту в режиме required каждое
		// соединение мимо балансировщика давало бы строку в журнале, и под
		// сканированием портов журнал стоил бы дороже самой нагрузки.
		deps.Log.Debug("соединение отклонено разбором PROXY protocol",
			"слушатель", l.ID, "ошибка", err)
	})
}

// proxyConn — соединение, у которого адрес источника берётся из заголовка.
type proxyConn struct {
	net.Conn
	br       *bufio.Reader
	mode     model.ProxyMode
	timeout  time.Duration
	onReject func(error)

	// deadline хранит последний срок чтения, выставленный вызывающим, в
	// наносекундах Unix; ноль означает «без срока». Разбор заголовка ставит
	// собственный предел и обязан вернуть чужой в исходное состояние: иначе
	// сброс в ноль снял бы таймаут, на который рассчитывает вышележащий код.
	deadline atomic.Int64

	once sync.Once
	src  net.Addr
	dst  net.Addr
	err  error
}

// header разбирает заголовок ровно один раз.
//
// Отвергнутое соединение закрывается здесь же. Иначе вышележащий код узнал бы
// об отказе как об ошибке чтения и попытался ответить: net/http на такую
// ошибку отдаёт 400, то есть порт в режиме required отвечал бы клиенту вместо
// того, чтобы его не пускать.
func (c *proxyConn) header() error {
	c.once.Do(func() {
		c.err = c.readHeader()
		if c.err != nil {
			_ = c.Conn.Close()
			if c.onReject != nil {
				c.onReject(c.err)
			}
		}
	})
	return c.err
}

// readHeader читает и применяет заголовок.
func (c *proxyConn) readHeader() error {
	if c.timeout > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
		defer func() { _ = c.Conn.SetReadDeadline(c.restoreDeadline()) }()
	}

	src, dst, err := parseProxyHeader(c.br)
	switch {
	case err == nil:
		c.src, c.dst = src, dst
		return nil
	case errors.Is(err, errNoProxyHeader):
		// Соединение без заголовка: в optional обслуживается как обычное,
		// в required отвергается — ради этого режим и существует.
		if c.mode == model.ProxyRequired {
			return fmt.Errorf("proxy protocol: %w, а режим required его требует", err)
		}
		return nil
	default:
		// Начало заголовка распознано, а дальше он оказался битым. Это уже не
		// «обычный клиент», а неисправный отправитель, и обслуживать такое
		// соединение нельзя ни в одном из режимов: полезная нагрузка за
		// испорченным заголовком всё равно не разберётся.
		return err
	}
}

// restoreDeadline возвращает срок чтения, выставленный вызывающим.
func (c *proxyConn) restoreDeadline() time.Time {
	ns := c.deadline.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// storeDeadline запоминает срок, выставленный вызывающим.
func (c *proxyConn) storeDeadline(t time.Time) {
	if t.IsZero() {
		c.deadline.Store(0)
		return
	}
	c.deadline.Store(t.UnixNano())
}

func (c *proxyConn) Read(b []byte) (int, error) {
	if err := c.header(); err != nil {
		return 0, err
	}
	return c.br.Read(b)
}

// RemoteAddr возвращает адрес клиента из заголовка.
//
// Именно этот метод чаще всего и запускает разбор: net/http запрашивает адрес
// в самом начале обслуживания соединения, до первого чтения запроса.
func (c *proxyConn) RemoteAddr() net.Addr {
	if err := c.header(); err != nil || c.src == nil {
		return c.Conn.RemoteAddr()
	}
	return c.src
}

// LocalAddr возвращает адрес назначения из заголовка.
//
// Это адрес, на который клиент пришёл к балансировщику, а не адрес мишени.
// Подмена сделана намеренно: без неё нельзя отличить, через какой из
// фронтендов балансировщика пришло соединение.
func (c *proxyConn) LocalAddr() net.Addr {
	if err := c.header(); err != nil || c.dst == nil {
		return c.Conn.LocalAddr()
	}
	return c.dst
}

func (c *proxyConn) SetDeadline(t time.Time) error {
	c.storeDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *proxyConn) SetReadDeadline(t time.Time) error {
	c.storeDeadline(t)
	return c.Conn.SetReadDeadline(t)
}

// parseProxyHeader разбирает заголовок любой из двух версий.
//
// Возвращает адреса источника и назначения. Пара nil означает, что заголовок
// корректен, но адресов не несёт: это `PROXY UNKNOWN` в v1 и команда LOCAL в
// v2 — так балансировщик обозначает собственные соединения, например проверки
// здоровья. Подменять адрес в этом случае нечем и не нужно.
func parseProxyHeader(br *bufio.Reader) (src, dst net.Addr, err error) {
	switch version, err := detectProxyVersion(br); {
	case err != nil:
		return nil, nil, err
	case version == 1:
		return parseProxyV1(br)
	default:
		return parseProxyV2(br)
	}
}

// detectProxyVersion определяет версию заголовка, не потребляя байты.
//
// Байты запрашиваются по одному: сигнатуры версий расходятся уже на первом,
// поэтому обычному клиенту хватит одного лишнего байта в буфере, а не
// двенадцати. Ждать двенадцать было бы ошибкой в режиме optional — клиент
// сырого TCP вправе прислать один байт и ждать ответа.
func detectProxyVersion(br *bufio.Reader) (int, error) {
	for n := 1; n <= len(proxyV2Sig); n++ {
		got, err := br.Peek(n)
		if err != nil {
			return 0, errNoProxyHeader
		}
		switch {
		case bytes.HasPrefix(proxyV2Sig, got):
			if n == len(proxyV2Sig) {
				return 2, nil
			}
		case n <= len(proxyV1Prefix) && bytes.HasPrefix(proxyV1Prefix, got):
			if n == len(proxyV1Prefix) {
				return 1, nil
			}
		default:
			return 0, errNoProxyHeader
		}
	}
	return 0, errNoProxyHeader
}

// parseProxyV1 разбирает текстовую строку вида
// "PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n".
func parseProxyV1(br *bufio.Reader) (net.Addr, net.Addr, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, nil, fmt.Errorf("proxy protocol v1: строка длиннее %d байт", proxyV1MaxLen)
		}
		return nil, nil, fmt.Errorf("proxy protocol v1: не удалось прочитать строку: %w", err)
	}
	if len(line) > proxyV1MaxLen {
		return nil, nil, fmt.Errorf("proxy protocol v1: строка длиной %d байт при пределе %d", len(line), proxyV1MaxLen)
	}
	if !bytes.HasSuffix(line, []byte("\r\n")) {
		return nil, nil, errors.New("proxy protocol v1: строка не завершена CRLF")
	}

	fields := bytes.Split(line[:len(line)-2], []byte(" "))
	if len(fields) < 2 {
		return nil, nil, errors.New("proxy protocol v1: слишком мало полей")
	}

	family := string(fields[1])
	if family == "UNKNOWN" {
		// Отправитель сообщил, что адрес ему неизвестен. Остальные поля по
		// спецификации следует игнорировать.
		return nil, nil, nil
	}

	var wantIPv6 bool
	switch family {
	case "TCP4":
	case "TCP6":
		wantIPv6 = true
	default:
		return nil, nil, fmt.Errorf("proxy protocol v1: неизвестное семейство %q", family)
	}
	if len(fields) != 6 {
		return nil, nil, fmt.Errorf("proxy protocol v1: ожидалось 6 полей, получено %d", len(fields))
	}

	srcIP, err := parseProxyIP(fields[2], wantIPv6)
	if err != nil {
		return nil, nil, fmt.Errorf("proxy protocol v1: адрес источника: %w", err)
	}
	dstIP, err := parseProxyIP(fields[3], wantIPv6)
	if err != nil {
		return nil, nil, fmt.Errorf("proxy protocol v1: адрес назначения: %w", err)
	}
	srcPort, err := parseProxyPort(fields[4])
	if err != nil {
		return nil, nil, fmt.Errorf("proxy protocol v1: порт источника: %w", err)
	}
	dstPort, err := parseProxyPort(fields[5])
	if err != nil {
		return nil, nil, fmt.Errorf("proxy protocol v1: порт назначения: %w", err)
	}

	return &net.TCPAddr{IP: srcIP, Port: srcPort}, &net.TCPAddr{IP: dstIP, Port: dstPort}, nil
}

// parseProxyIP разбирает адрес и проверяет, что он той версии, о которой
// заявлено в поле семейства: иначе "TCP4" с адресом IPv6 прошёл бы молча.
func parseProxyIP(b []byte, wantIPv6 bool) (net.IP, error) {
	ip := net.ParseIP(string(b))
	if ip == nil {
		return nil, fmt.Errorf("%q не является IP-адресом", string(b))
	}
	if isIPv6 := ip.To4() == nil; isIPv6 != wantIPv6 {
		return nil, fmt.Errorf("%q не соответствует заявленному семейству", string(b))
	}
	return ip, nil
}

// parseProxyPort разбирает номер порта.
func parseProxyPort(b []byte) (int, error) {
	// Спецификация запрещает ведущие нули, и strconv их пропустил бы.
	if len(b) > 1 && b[0] == '0' {
		return 0, fmt.Errorf("%q содержит ведущий ноль", string(b))
	}
	p, err := strconv.Atoi(string(b))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("%q вне диапазона 1..65535", string(b))
	}
	return p, nil
}

// parseProxyV2 разбирает двоичный заголовок версии 2.
func parseProxyV2(br *bufio.Reader) (net.Addr, net.Addr, error) {
	var head [16]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return nil, nil, fmt.Errorf("proxy protocol v2: не удалось прочитать заголовок: %w", err)
	}

	if v := head[12] >> 4; v != 2 {
		return nil, nil, fmt.Errorf("proxy protocol v2: версия %d вместо 2", v)
	}
	command := head[12] & 0x0F
	family := head[13] >> 4
	transport := head[13] & 0x0F
	length := int(binary.BigEndian.Uint16(head[14:16]))

	if length > proxyV2MaxBody {
		return nil, nil, fmt.Errorf("proxy protocol v2: адресный блок %d байт при пределе %d", length, proxyV2MaxBody)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, nil, fmt.Errorf("proxy protocol v2: не удалось прочитать адресный блок: %w", err)
	}

	switch command {
	case 0x00:
		// LOCAL: соединение установлено самим балансировщиком, адрес брать
		// неоткуда и не нужно — это его собственные проверки здоровья.
		return nil, nil, nil
	case 0x01:
	default:
		return nil, nil, fmt.Errorf("proxy protocol v2: неизвестная команда %d", command)
	}

	// Длина адреса зависит от семейства; TLV за адресами просто отбрасываются.
	var ipLen int
	switch family {
	case 0x01:
		ipLen = 4
	case 0x02:
		ipLen = 16
	default:
		// UNSPEC и UNIX адресов IP не несут.
		return nil, nil, nil
	}
	need := ipLen*2 + 4
	if len(body) < need {
		return nil, nil, fmt.Errorf("proxy protocol v2: адресный блок %d байт, нужно не меньше %d", len(body), need)
	}

	srcIP := net.IP(append([]byte(nil), body[:ipLen]...))
	dstIP := net.IP(append([]byte(nil), body[ipLen:ipLen*2]...))
	srcPort := int(binary.BigEndian.Uint16(body[ipLen*2 : ipLen*2+2]))
	dstPort := int(binary.BigEndian.Uint16(body[ipLen*2+2 : ipLen*2+4]))

	// DGRAM оставлен ради полноты разбора: слушатели поверх UDP заголовок не
	// принимают, но встретить такой заголовок на потоковом сокете можно.
	if transport == 0x02 {
		return &net.UDPAddr{IP: srcIP, Port: srcPort}, &net.UDPAddr{IP: dstIP, Port: dstPort}, nil
	}
	return &net.TCPAddr{IP: srcIP, Port: srcPort}, &net.TCPAddr{IP: dstIP, Port: dstPort}, nil
}
