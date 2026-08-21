package dataplane

import (
	"bufio"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// pipeConn поднимает пару соединений и запускает обработчик на серверной.
func pipeConn(t *testing.T, serve func(net.Conn)) net.Conn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("слушатель: %v", err)
	}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		serve(c)
		_ = ln.Close()
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("соединение: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

// TestSMTPGreeting — проверка smtpchk ждёт 220 при подключении и 250 на HELO.
func TestSMTPGreeting(t *testing.T) {
	c := pipeConn(t, func(s net.Conn) { _, _, _ = serveSMTP(s, "rs1", time.Second) })
	br := bufio.NewReader(c)

	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "220 ") {
		t.Fatalf("приветствие %q, %v", line, err)
	}
	if _, err := c.Write([]byte("HELO tester\r\n")); err != nil {
		t.Fatalf("запись: %v", err)
	}
	line, _ = br.ReadString('\n')
	if !strings.HasPrefix(line, "250 ") {
		t.Fatalf("ответ на HELO: %q", line)
	}
	_, _ = c.Write([]byte("QUIT\r\n"))
	line, _ = br.ReadString('\n')
	if !strings.HasPrefix(line, "221 ") {
		t.Fatalf("ответ на QUIT: %q", line)
	}
}

// TestSMTPMultilineEHLO — многострочный ответ: проверяющий обязан дочитать до
// строки без дефиса, и на этом ломаются наивные реализации.
func TestSMTPMultilineEHLO(t *testing.T) {
	c := pipeConn(t, func(s net.Conn) { _, _, _ = serveSMTP(s, "rs1", time.Second) })
	br := bufio.NewReader(c)
	_, _ = br.ReadString('\n')

	_, _ = c.Write([]byte("EHLO tester\r\n"))
	first, _ := br.ReadString('\n')
	if !strings.HasPrefix(first, "250-") {
		t.Fatalf("первая строка ответа: %q", first)
	}
	last, _ := br.ReadString('\n')
	if !strings.HasPrefix(last, "250 ") {
		t.Fatalf("последняя строка ответа: %q", last)
	}
}

// TestRedisPong — проверка redis-check ждёт именно +PONG: любой другой
// ответ, включая -ERR, означает для неё отказ.
func TestRedisPong(t *testing.T) {
	c := pipeConn(t, func(s net.Conn) { _, _, _ = serveRedis(s, time.Second) })
	_, _ = c.Write([]byte("PING\r\n"))

	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("чтение: %v", err)
	}
	if string(buf[:n]) != "+PONG\r\n" {
		t.Fatalf("ответ %q", buf[:n])
	}
}

// TestMySQLGreeting — mysql-check читает начальный пакет и убеждается, что
// это не пакет ошибки: первый байт тела обязан быть версией протокола, а не
// кодом 0xFF.
func TestMySQLGreeting(t *testing.T) {
	c := pipeConn(t, func(s net.Conn) { _, _, _ = serveMySQL(s, "rs1", time.Second) })

	head := make([]byte, 4)
	if _, err := readFull(c, head); err != nil {
		t.Fatalf("заголовок пакета: %v", err)
	}
	n := int(head[0]) | int(head[1])<<8 | int(head[2])<<16
	if n <= 0 || n > 4096 {
		t.Fatalf("длина пакета %d", n)
	}
	body := make([]byte, n)
	if _, err := readFull(c, body); err != nil {
		t.Fatalf("тело пакета: %v", err)
	}
	if body[0] != 10 {
		t.Fatalf("версия протокола %d, ожидалась 10", body[0])
	}
	if !strings.Contains(string(body), "rs1") {
		t.Fatalf("мишень не назвала себя в приветствии")
	}
}

// TestPostgresAuthOk — pgsql-check ждёт сообщение авторизации с нулевым
// кодом, то есть «пароль не нужен».
func TestPostgresAuthOk(t *testing.T) {
	c := pipeConn(t, func(s net.Conn) { _, _, _ = servePostgres(s, time.Second) })

	// Стартовый пакет: длина, версия протокола, пустой список параметров.
	startup := make([]byte, 0, 12)
	startup = binary.BigEndian.AppendUint32(startup, 9)
	startup = binary.BigEndian.AppendUint32(startup, 196608)
	startup = append(startup, 0)
	if _, err := c.Write(startup); err != nil {
		t.Fatalf("запись: %v", err)
	}

	reply := make([]byte, 9)
	if _, err := readFull(c, reply); err != nil {
		t.Fatalf("чтение: %v", err)
	}
	if reply[0] != 'R' {
		t.Fatalf("код сообщения %q, ожидался R", reply[0])
	}
	if binary.BigEndian.Uint32(reply[5:9]) != 0 {
		t.Fatalf("тип авторизации не нулевой")
	}
}

// TestLDAPBindSuccess — ldap-check ждёт bindResponse с кодом успеха.
func TestLDAPBindSuccess(t *testing.T) {
	c := pipeConn(t, func(s net.Conn) { _, _, _ = serveLDAP(s, time.Second) })
	// Анонимный bindRequest с идентификатором сообщения 1.
	_, _ = c.Write([]byte{0x30, 0x0C, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00})

	buf := make([]byte, 32)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("чтение: %v", err)
	}
	if n < 10 || buf[0] != 0x30 || buf[5] != 0x61 {
		t.Fatalf("ответ не похож на bindResponse: % x", buf[:n])
	}
	// resultCode лежит сразу за тегом ENUMERATED и его длиной.
	if buf[7] != 0x0A || buf[9] != 0x00 {
		t.Fatalf("код результата не «успех»: % x", buf[:n])
	}
}

// TestAgentValue — агент отдаёт одну строку и закрывает соединение; значение
// берётся из управляемого состояния, потому и меняется на лету.
func TestAgentValue(t *testing.T) {
	c := pipeConn(t, func(s net.Conn) { _, _, _ = serveAgent(s, "50%") })
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || line != "50%\n" {
		t.Fatalf("строка агента %q, %v", line, err)
	}

	// Пустое значение означает «готов»: молчание агент-проверка трактует
	// как отказ, и отдавать пустую строку было бы хуже, чем не отвечать.
	c2 := pipeConn(t, func(s net.Conn) { _, _, _ = serveAgent(s, "") })
	line, _ = bufio.NewReader(c2).ReadString('\n')
	if line != "ready\n" {
		t.Fatalf("значение по умолчанию %q", line)
	}
}

// TestDNSAnswer — секция вопроса копируется из запроса: резолвер отбрасывает
// ответ, не совпавший с его вопросом.
func TestDNSAnswer(t *testing.T) {
	// Запрос A-записи для «rs.test».
	req := []byte{
		0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		2, 'r', 's', 4, 't', 'e', 's', 't', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	out, err := serveDNS(req, net.ParseIP("10.0.0.9"))
	if err != nil {
		t.Fatalf("ответ: %v", err)
	}
	if out[0] != 0xAB || out[1] != 0xCD {
		t.Fatalf("идентификатор запроса не скопирован")
	}
	if out[2]&0x80 == 0 {
		t.Fatalf("флаг ответа не выставлен")
	}
	if binary.BigEndian.Uint16(out[6:8]) != 1 {
		t.Fatalf("число ответов не равно единице")
	}
	if string(out[12:12+len(req)-16]) != string(req[12:len(req)-4]) {
		t.Fatalf("секция вопроса не совпала")
	}
	ip := out[len(out)-4:]
	if net.IP(ip).String() != "10.0.0.9" {
		t.Fatalf("адрес в ответе %v", net.IP(ip))
	}

	if _, err := serveDNS([]byte{1, 2, 3}, nil); err == nil {
		t.Fatalf("короткий запрос принят")
	}
}
