package dataplane

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rsctl/rsctl/internal/config"
	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/router"
)

// bufOf собирает читатель поверх готовых байт заголовка.
func bufOf(s string) *bufio.Reader { return bufio.NewReaderSize(strings.NewReader(s), proxyBufSize) }

// TestParseProxyV1 проверяет разбор текстового заголовка.
//
// Строка v1 — единственная часть протокола, которую пишут руками в конфигурации
// стенда, поэтому ошибиться в ней проще всего: перепутанные семейство и адрес
// или лишний пробел должны отвергаться, а не молча давать неверный источник.
func TestParseProxyV1(t *testing.T) {
	cases := []struct {
		name string
		in   string
		src  string
		dst  string
		bad  bool
	}{
		{name: "tcp4", in: "PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n",
			src: "192.0.2.1:56324", dst: "198.51.100.2:443"},
		{name: "tcp6", in: "PROXY TCP6 2001:db8::1 2001:db8::2 1234 443\r\n",
			src: "[2001:db8::1]:1234", dst: "[2001:db8::2]:443"},
		// UNKNOWN — корректный заголовок без адресов: остальные поля по
		// спецификации игнорируются, подменять источник нечем.
		{name: "unknown", in: "PROXY UNKNOWN\r\n"},
		{name: "unknown с хвостом", in: "PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n"},

		{name: "семейство не совпадает с адресом", in: "PROXY TCP4 2001:db8::1 198.51.100.2 1 2\r\n", bad: true},
		{name: "порт вне диапазона", in: "PROXY TCP4 192.0.2.1 198.51.100.2 0 443\r\n", bad: true},
		{name: "ведущий ноль в порту", in: "PROXY TCP4 192.0.2.1 198.51.100.2 0443 443\r\n", bad: true},
		{name: "мало полей", in: "PROXY TCP4 192.0.2.1 198.51.100.2 443\r\n", bad: true},
		{name: "перевод строки без возврата каретки", in: "PROXY TCP4 192.0.2.1 198.51.100.2 1 2\n", bad: true},
		{name: "адрес не разбирается", in: "PROXY TCP4 не.адрес 198.51.100.2 1 2\r\n", bad: true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src, dst, err := parseProxyHeader(bufOf(c.in))
			if c.bad {
				if err == nil {
					t.Fatalf("битый заголовок принят: src=%v dst=%v", src, dst)
				}
				return
			}
			if err != nil {
				t.Fatalf("заголовок отвергнут: %v", err)
			}
			if c.src == "" {
				if src != nil || dst != nil {
					t.Fatalf("ожидались пустые адреса, получено %v и %v", src, dst)
				}
				return
			}
			if src.String() != c.src || dst.String() != c.dst {
				t.Errorf("получено %s и %s, ожидалось %s и %s", src, dst, c.src, c.dst)
			}
		})
	}
}

// TestParseProxyV1TooLong проверяет предел длины строки.
func TestParseProxyV1TooLong(t *testing.T) {
	long := "PROXY TCP4 192.0.2.1 198.51.100.2 " + strings.Repeat("1", proxyV1MaxLen) + " 443\r\n"
	if _, _, err := parseProxyHeader(bufOf(long)); err == nil {
		t.Error("строка длиннее предела должна отвергаться")
	}
}

// proxyV2Header собирает двоичный заголовок версии 2.
func proxyV2Header(command, family, transport byte, body []byte) []byte {
	out := make([]byte, 0, 16+len(body))
	out = append(out, proxyV2Sig...)
	out = append(out, 0x20|command, family<<4|transport)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

// v2Body собирает адресный блок из пары адресов и портов.
func v2Body(src, dst net.IP, sport, dport uint16, ipLen int) []byte {
	out := make([]byte, 0, ipLen*2+4)
	if ipLen == 4 {
		out = append(out, src.To4()...)
		out = append(out, dst.To4()...)
	} else {
		out = append(out, src.To16()...)
		out = append(out, dst.To16()...)
	}
	out = binary.BigEndian.AppendUint16(out, sport)
	return binary.BigEndian.AppendUint16(out, dport)
}

// TestParseProxyV2 проверяет разбор двоичного заголовка.
//
// Версию 2 отправляет haproxy с `send-proxy-v2`, и именно она встречается на
// реальных стендах чаще текстовой.
func TestParseProxyV2(t *testing.T) {
	inet := proxyV2Header(0x01, 0x01, 0x01, v2Body(net.ParseIP("192.0.2.7"), net.ParseIP("198.51.100.9"), 4242, 8443, 4))
	src, dst, err := parseProxyHeader(bufOf(string(inet)))
	if err != nil {
		t.Fatalf("INET отвергнут: %v", err)
	}
	if src.String() != "192.0.2.7:4242" || dst.String() != "198.51.100.9:8443" {
		t.Errorf("получено %s и %s", src, dst)
	}

	inet6 := proxyV2Header(0x01, 0x02, 0x01, v2Body(net.ParseIP("2001:db8::7"), net.ParseIP("2001:db8::9"), 4242, 8443, 16))
	src, _, err = parseProxyHeader(bufOf(string(inet6)))
	if err != nil {
		t.Fatalf("INET6 отвергнут: %v", err)
	}
	if src.String() != "[2001:db8::7]:4242" {
		t.Errorf("получено %s", src)
	}

	// TLV за адресами отбрасываются: отправитель вправе добавить туда что угодно.
	withTLV := proxyV2Header(0x01, 0x01, 0x01, append(v2Body(net.ParseIP("192.0.2.7"), net.ParseIP("198.51.100.9"), 1, 2, 4), 0x03, 0x00, 0x04, 'a', 'b', 'c', 'd'))
	if src, _, err = parseProxyHeader(bufOf(string(withTLV))); err != nil || src.String() != "192.0.2.7:1" {
		t.Errorf("заголовок с TLV: %v, %v", src, err)
	}

	// LOCAL — соединение самого балансировщика (обычно проверка здоровья):
	// заголовок корректен, но адреса брать неоткуда.
	local := proxyV2Header(0x00, 0x00, 0x00, nil)
	if src, dst, err = parseProxyHeader(bufOf(string(local))); err != nil || src != nil || dst != nil {
		t.Errorf("LOCAL: %v, %v, %v", src, dst, err)
	}

	bad := []struct {
		name string
		in   []byte
	}{
		{"неизвестная версия", append(append([]byte{}, proxyV2Sig...), 0x31, 0x11, 0x00, 0x00)},
		{"неизвестная команда", proxyV2Header(0x07, 0x01, 0x01, nil)},
		{"адресный блок короче семейства", proxyV2Header(0x01, 0x01, 0x01, []byte{1, 2, 3})},
		{"обрезанный адресный блок", proxyV2Header(0x01, 0x01, 0x01, nil)[:14]},
	}
	for _, c := range bad {
		if _, _, err := parseProxyHeader(bufOf(string(c.in))); err == nil {
			t.Errorf("%s: заголовок принят", c.name)
		}
	}
}

// TestParseProxyV2OversizedBody проверяет, что заявленная длина не приводит
// к выделению памяти по требованию отправителя.
func TestParseProxyV2OversizedBody(t *testing.T) {
	head := append([]byte{}, proxyV2Sig...)
	head = append(head, 0x21, 0x11)
	head = binary.BigEndian.AppendUint16(head, uint16(proxyV2MaxBody+1))
	if _, _, err := parseProxyHeader(bufOf(string(head))); err == nil {
		t.Error("адресный блок сверх предела должен отвергаться")
	}
}

// TestDetectProxyVersion проверяет, что обычный трафик распознаётся как
// «заголовка нет», не дожидаясь двенадцати байт сигнатуры.
func TestDetectProxyVersion(t *testing.T) {
	for _, s := range []string{"GET / HTTP/1.1\r\n", "P", "PROX!", "\r\n\r\n\x00\r\nQUI!", "\x16\x03\x01"} {
		if _, err := detectProxyVersion(bufOf(s)); err == nil {
			t.Errorf("%q распознан как заголовок PROXY", s)
		}
	}
}

// proxyPipe поднимает пару соединений и оборачивает серверную сторону.
func proxyPipe(t *testing.T, mode model.ProxyMode, timeout time.Duration) (client net.Conn, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("слушатель: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	wrapped := wrapProxyListener(ln, mode, timeout, nil)
	type accepted struct {
		c   net.Conn
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := wrapped.Accept()
		ch <- accepted{c, err}
	}()

	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("соединение: %v", err)
	}
	t.Cleanup(func() { client.Close() })

	got := <-ch
	if got.err != nil {
		t.Fatalf("приём: %v", got.err)
	}
	t.Cleanup(func() { got.c.Close() })
	return client, got.c
}

// TestProxyConnSubstitutesAddr проверяет подмену адреса на живом соединении.
func TestProxyConnSubstitutesAddr(t *testing.T) {
	client, server := proxyPipe(t, model.ProxyOptional, time.Second)

	if _, err := client.Write([]byte("PROXY TCP4 203.0.113.5 198.51.100.2 40000 443\r\nполезная нагрузка")); err != nil {
		t.Fatalf("запись: %v", err)
	}

	// Адрес запрашивается до первого чтения — так делает net/http.
	if got := server.RemoteAddr().String(); got != "203.0.113.5:40000" {
		t.Errorf("источник %s вместо адреса из заголовка", got)
	}
	if got := server.LocalAddr().String(); got != "198.51.100.2:443" {
		t.Errorf("назначение %s вместо адреса из заголовка", got)
	}

	buf := make([]byte, len("полезная нагрузка"))
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatalf("чтение: %v", err)
	}
	if string(buf) != "полезная нагрузка" {
		t.Errorf("получено %q", buf)
	}
}

// TestProxyOptionalPassthrough проверяет, что соединение без заголовка в
// режиме optional обслуживается как обычное и ни одного байта не теряет.
func TestProxyOptionalPassthrough(t *testing.T) {
	client, server := proxyPipe(t, model.ProxyOptional, time.Second)

	if _, err := client.Write([]byte("GET / HTTP/1.1\r\n")); err != nil {
		t.Fatalf("запись: %v", err)
	}
	buf := make([]byte, len("GET / HTTP/1.1\r\n"))
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatalf("чтение: %v", err)
	}
	if string(buf) != "GET / HTTP/1.1\r\n" {
		t.Errorf("получено %q", buf)
	}
	if got, want := server.RemoteAddr().String(), client.LocalAddr().String(); got != want {
		t.Errorf("источник %s, ожидался настоящий адрес %s", got, want)
	}
}

// TestProxyRequiredRejects проверяет, что в режиме required соединение без
// заголовка не обслуживается: ради этой проверки режим и существует.
func TestProxyRequiredRejects(t *testing.T) {
	client, server := proxyPipe(t, model.ProxyRequired, time.Second)

	if _, err := client.Write([]byte("GET / HTTP/1.1\r\n")); err != nil {
		t.Fatalf("запись: %v", err)
	}
	if _, err := server.Read(make([]byte, 16)); err == nil {
		t.Fatal("соединение без заголовка обслужено в режиме required")
	}
	// Адрес при отказе остаётся настоящим: в журнал должно попасть, кто пришёл.
	if got, want := server.RemoteAddr().String(), client.LocalAddr().String(); got != want {
		t.Errorf("источник %s, ожидался %s", got, want)
	}
}

// TestProxyHeaderTimeout проверяет предел на чтение заголовка.
//
// Без него клиент, открывший соединение и замолчавший, держал бы горутину и
// дескриптор до общего таймаута чтения.
func TestProxyHeaderTimeout(t *testing.T) {
	_, server := proxyPipe(t, model.ProxyRequired, 100*time.Millisecond)

	start := time.Now()
	if _, err := server.Read(make([]byte, 16)); err == nil {
		t.Fatal("молчащий клиент обслужен")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("предел не сработал: ожидание %s", el)
	}
}

// TestProxyRestoresDeadline проверяет, что разбор заголовка возвращает срок
// чтения, выставленный вызывающим.
//
// Сырой TCP-слушатель ставит срок перед каждым чтением; если бы разбор сбрасывал
// его в ноль, первое чтение осталось бы вовсе без таймаута.
func TestProxyRestoresDeadline(t *testing.T) {
	client, server := proxyPipe(t, model.ProxyOptional, 5*time.Second)

	if err := server.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatalf("срок: %v", err)
	}
	if _, err := client.Write([]byte("PROXY TCP4 203.0.113.5 198.51.100.2 40000 443\r\n")); err != nil {
		t.Fatalf("запись: %v", err)
	}

	start := time.Now()
	if _, err := server.Read(make([]byte, 16)); err == nil {
		t.Fatal("чтение без данных завершилось успехом")
	} else if !isTimeout(err) {
		t.Fatalf("ожидался таймаут, получено %v", err)
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("сработал предел заголовка вместо срока вызывающего: %s", el)
	}
}

// noopResolver отдаёт тела ответов как есть: маршруты в тесте не нужны.
type noopResolver struct{}

func (noopResolver) ResolveBody(b model.Body) ([]byte, error) { return []byte(b.Value), nil }

// recorder собирает записи об обслуженных обращениях.
type recorder struct{ last chan RequestRecord }

func (r *recorder) ObserveRequest(rec RequestRecord) {
	select {
	case r.last <- rec:
	default:
	}
}

// TestProxyHTTPListener — сквозная проверка: заголовок PROXY, разобранный на
// уровне сокета, должен дойти до журнала запросов как адрес источника.
//
// Ради этого этап и делался: балансировщик за `send-proxy-v2` не должен
// превращать сотню клиентов в один адрес в статистике мишени.
func TestProxyHTTPListener(t *testing.T) {
	l := &model.Listener{
		ID: "l-proxy", Proto: model.ProtoHTTP, BindAddr: "127.0.0.1", Port: 0,
		Enabled: true, ProxyProtocol: model.ProxyRequired,
	}
	reg := metrics.NewRegistry()
	snap, _, err := router.Build(router.BuildInput{
		Listeners: []*model.Listener{l},
		Health:    model.HealthState{Ready: true},
		Resolver:  noopResolver{},
		Metrics:   reg,
	})
	if err != nil {
		t.Fatalf("снимок маршрутизации: %v", err)
	}
	rt := router.New()
	rt.Store(snap)

	rec := &recorder{last: make(chan RequestRecord, 1)}
	run, err := newHTTPRunner(l, Deps{
		Router:   rt,
		Metrics:  reg,
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Perf:     config.PerfConfig{ProxyHeaderTimeoutMS: 1000, ShutdownGraceMS: 500},
		Observer: rec,
	})
	if err != nil {
		t.Fatalf("слушатель: %v", err)
	}
	if err := run.Start(context.Background()); err != nil {
		t.Fatalf("запуск: %v", err)
	}
	defer run.Stop(context.Background())

	addr := run.rawListen[0].Addr().String()

	// 1. Обращение с заголовком: источник в журнале — из заголовка.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("соединение: %v", err)
	}
	defer c.Close()

	header := proxyV2Header(0x01, 0x01, 0x01, v2Body(net.ParseIP("203.0.113.77"), net.ParseIP("198.51.100.2"), 51234, 80, 4))
	req := append(header, []byte("GET /healthz HTTP/1.1\r\nHost: rsctl\r\nConnection: close\r\n\r\n")...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("запрос: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("ответ: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("код ответа %d", resp.StatusCode)
	}

	select {
	case got := <-rec.last:
		if got.Remote != "203.0.113.77:51234" {
			t.Errorf("в журнале источник %q вместо адреса из заголовка", got.Remote)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("запись о запросе не появилась")
	}

	// 2. Обращение без заголовка на том же порту: режим required обязан
	// закрыть соединение, а не обслужить его.
	plain, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("соединение: %v", err)
	}
	defer plain.Close()
	if _, err := plain.Write([]byte("GET /healthz HTTP/1.1\r\nHost: rsctl\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatalf("запрос: %v", err)
	}
	plain.SetReadDeadline(time.Now().Add(2 * time.Second))
	if b, err := io.ReadAll(plain); err == nil && bytes.Contains(b, []byte("HTTP/1.1")) {
		t.Errorf("запрос без заголовка обслужен: %q", b)
	}
}
