package dataplane

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/rsctl/rsctl/internal/model"
)

// Протокольные проверки здоровья.
//
// Балансировщики умеют проверять бэкенд не только запросом HTTP: `smtpchk`,
// `redis-check`, `mysql-check`, `pgsql-check` и `ldap-check` говорят с ним на
// его собственном протоколе. Проверить такую настройку можно только тем, что
// мишень на этом протоколе отвечает — иначе бэкенд просто никогда не входит
// в ротацию, и отличить «проверка настроена неверно» от «мишень не умеет»
// невозможно.
//
// Реализации намеренно минимальны: воспроизводится ровно то, что читает
// проверяющий, и ни байтом больше. Полноценный сервер здесь был бы и лишним
// трудом, и лишней поверхностью для ошибок.

// serveSMTP отвечает приветствием и подтверждает команды.
//
// Проверка `smtpchk` ждёт код 220 при подключении и код 250 в ответ на HELO.
func serveSMTP(c net.Conn, serverID string, idle time.Duration) (int64, int64, error) {
	var in, out int64
	n, err := c.Write([]byte("220 " + hostToken(serverID) + " ESMTP rsctl\r\n"))
	out += int64(n)
	if err != nil {
		return in, out, err
	}

	br := bufio.NewReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(idle))
		line, err := br.ReadString('\n')
		in += int64(len(line))
		if err != nil {
			return in, out, err
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		var reply string
		switch {
		case strings.HasPrefix(cmd, "QUIT"):
			reply = "221 " + hostToken(serverID) + " closing\r\n"
		case strings.HasPrefix(cmd, "EHLO"):
			// Многострочный ответ: проверяющий обязан дочитать до строки без
			// дефиса, и на этом ломаются наивные реализации проверок.
			reply = "250-" + hostToken(serverID) + "\r\n250 PIPELINING\r\n"
		default:
			reply = "250 ok\r\n"
		}
		n, err := c.Write([]byte(reply))
		out += int64(n)
		if err != nil {
			return in, out, err
		}
		if strings.HasPrefix(cmd, "QUIT") {
			return in, out, nil
		}
	}
}

// serveRedis отвечает +PONG на любую команду.
//
// Проверка `redis-check` шлёт PING и ждёт именно +PONG: любой другой ответ,
// включая -ERR, означает для неё отказ.
func serveRedis(c net.Conn, idle time.Duration) (int64, int64, error) {
	var in, out int64
	buf := make([]byte, 512)
	for {
		_ = c.SetReadDeadline(time.Now().Add(idle))
		n, err := c.Read(buf)
		in += int64(n)
		if n > 0 {
			w, wErr := c.Write([]byte("+PONG\r\n"))
			out += int64(w)
			if wErr != nil {
				return in, out, wErr
			}
		}
		if err != nil {
			return in, out, err
		}
	}
}

// serveMySQL отправляет приветствие сервера.
//
// Проверка `mysql-check` без пользователя ограничивается тем, что читает
// начальный пакет рукопожатия и убеждается, что это не пакет ошибки.
func serveMySQL(c net.Conn, serverID string, idle time.Duration) (int64, int64, error) {
	body := mysqlGreeting(serverID)
	pkt := make([]byte, 0, 4+len(body))
	pkt = append(pkt, byte(len(body)), byte(len(body)>>8), byte(len(body)>>16), 0)
	pkt = append(pkt, body...)

	n, err := c.Write(pkt)
	if err != nil {
		return 0, int64(n), err
	}
	// Дальше проверяющий либо закрывает соединение, либо шлёт пакет
	// авторизации. Отвечать на него незачем: проверка уже состоялась.
	in := drainUntilClose(c, idle)
	return in, int64(n), nil
}

// mysqlGreeting собирает тело начального пакета протокола MySQL версии 10.
func mysqlGreeting(serverID string) []byte {
	out := []byte{10} // версия протокола
	out = append(out, []byte("8.0.0-rsctl-"+hostToken(serverID))...)
	out = append(out, 0)
	out = append(out, 1, 0, 0, 0)                             // идентификатор соединения
	out = append(out, 'r', 's', 'c', 't', 'l', 'x', 'x', 'x') // первая часть соли
	out = append(out, 0)
	out = append(out, 0x0F, 0x80) // флаги возможностей, младшие два байта
	out = append(out, 33)         // кодировка utf8
	out = append(out, 2, 0)       // флаги состояния
	out = append(out, 0x00, 0x00) // флаги возможностей, старшие два байта
	out = append(out, 21)         // длина соли
	out = append(out, make([]byte, 10)...)
	out = append(out, []byte("rsctlsalt12")...)
	out = append(out, 0)
	return out
}

// servePostgres подтверждает подключение без пароля.
//
// Проверка `pgsql-check` шлёт стартовый пакет и ждёт сообщение авторизации
// с нулевым кодом, то есть «пароль не нужен».
func servePostgres(c net.Conn, idle time.Duration) (int64, int64, error) {
	var in, out int64
	_ = c.SetReadDeadline(time.Now().Add(idle))

	// Стартовый пакет начинается с длины и не имеет кода сообщения.
	var head [4]byte
	if _, err := readFull(c, head[:]); err != nil {
		return in, out, err
	}
	in += 4
	n := int(binary.BigEndian.Uint32(head[:]))
	if n < 4 || n > 1<<16 {
		return in, out, fmt.Errorf("pgsql: неправдоподобная длина стартового пакета %d", n)
	}
	body := make([]byte, n-4)
	if _, err := readFull(c, body); err != nil {
		return in, out, err
	}
	in += int64(len(body))

	// AuthenticationOk: код R, длина 8, нулевой тип авторизации.
	reply := []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}
	// ReadyForQuery: код Z, длина 5, состояние I (вне транзакции).
	reply = append(reply, 'Z', 0, 0, 0, 5, 'I')

	w, err := c.Write(reply)
	out += int64(w)
	if err != nil {
		return in, out, err
	}
	in += drainUntilClose(c, idle)
	return in, out, nil
}

// serveLDAP подтверждает анонимный bind.
//
// Проверка `ldap-check` шлёт bindRequest и ждёт bindResponse с кодом успеха.
// Ответ фиксирован: идентификатор сообщения у проверки всегда единица.
func serveLDAP(c net.Conn, idle time.Duration) (int64, int64, error) {
	var in, out int64
	_ = c.SetReadDeadline(time.Now().Add(idle))

	buf := make([]byte, 512)
	n, err := c.Read(buf)
	in += int64(n)
	if n == 0 {
		return in, out, err
	}

	// LDAPMessage { messageID 1, bindResponse { success, "", "" } }
	reply := []byte{
		0x30, 0x0C, // SEQUENCE, длина 12
		0x02, 0x01, 0x01, // INTEGER messageID = 1
		0x61, 0x07, // [APPLICATION 1] bindResponse, длина 7
		0x0A, 0x01, 0x00, // ENUMERATED resultCode = success
		0x04, 0x00, // OCTET STRING matchedDN = ""
		0x04, 0x00, // OCTET STRING diagnosticMessage = ""
	}
	w, wErr := c.Write(reply)
	out += int64(w)
	if wErr != nil {
		return in, out, wErr
	}
	in += drainUntilClose(c, idle)
	return in, out, nil
}

// serveAgent отдаёт строку агента и закрывает соединение.
//
// Проверка `agent-check` читает одну строку и меняет по ней вес, состояние
// или предел соединений — без перезагрузки конфигурации. Значение берётся из
// управляемого состояния, поэтому меняется прямо во время прогона: в этом
// весь смысл агента.
func serveAgent(c net.Conn, value string) (int64, int64, error) {
	if value == "" {
		value = "ready"
	}
	n, err := c.Write([]byte(value + "\n"))
	return 0, int64(n), err
}

// serveDNS отвечает на запрос записью A.
//
// Ответ собирается из самого запроса: секция вопроса копируется как есть,
// иначе резолвер отбросит ответ как не относящийся к его запросу.
func serveDNS(req []byte, ip net.IP) ([]byte, error) {
	if len(req) < 12 {
		return nil, fmt.Errorf("dns: запрос короче заголовка")
	}
	// Конец секции вопроса: имя заканчивается нулевым байтом, за ним тип и класс.
	pos := 12
	for pos < len(req) && req[pos] != 0 {
		l := int(req[pos])
		if l > 63 {
			return nil, fmt.Errorf("dns: сжатие имён в запросе не поддержано")
		}
		pos += l + 1
	}
	pos++ // нулевой байт
	if pos+4 > len(req) {
		return nil, fmt.Errorf("dns: усечённая секция вопроса")
	}
	qEnd := pos + 4
	nameStart := 12

	out := make([]byte, 0, qEnd+16)
	out = append(out, req[0], req[1]) // идентификатор запроса
	out = append(out, 0x81, 0x80)     // ответ, рекурсия доступна, без ошибки
	out = append(out, 0x00, 0x01)     // вопросов 1
	out = append(out, 0x00, 0x01)     // ответов 1
	out = append(out, 0x00, 0x00, 0x00, 0x00)
	out = append(out, req[nameStart:qEnd]...)

	// Ответ: указатель на имя вопроса, тип A, класс IN, TTL 30, четыре байта адреса.
	out = append(out, 0xC0, 0x0C)
	out = append(out, 0x00, 0x01, 0x00, 0x01)
	out = append(out, 0x00, 0x00, 0x00, 0x1E)
	out = append(out, 0x00, 0x04)
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IPv4(127, 0, 0, 1).To4()
	}
	out = append(out, v4...)
	return out, nil
}

// drainUntilClose дочитывает остаток и возвращает число прочитанных байт.
func drainUntilClose(c net.Conn, idle time.Duration) int64 {
	var in int64
	buf := make([]byte, 4096)
	for {
		_ = c.SetReadDeadline(time.Now().Add(idle))
		n, err := c.Read(buf)
		in += int64(n)
		if err != nil {
			return in
		}
	}
}

// readFull читает ровно len(p) байт.
func readFull(c net.Conn, p []byte) (int, error) {
	got := 0
	for got < len(p) {
		n, err := c.Read(p[got:])
		got += n
		if err != nil {
			return got, err
		}
	}
	return got, nil
}

// hostToken делает из идентификатора сервера пригодное для протокола имя.
func hostToken(id string) string {
	if id == "" {
		return "rsctl"
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			return r
		}
		return '-'
	}, id)
}

// protoModes перечисляет режимы, реализующие протокольные проверки.
func protoModes() map[model.TCPMode]bool {
	return map[model.TCPMode]bool{
		model.TCPSMTP:  true,
		model.TCPRedis: true,
		model.TCPMySQL: true,
		model.TCPPgSQL: true,
		model.TCPLDAP:  true,
		model.TCPAgent: true,
	}
}
