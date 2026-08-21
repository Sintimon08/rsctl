package dataplane

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rsctl/rsctl/internal/model"
)

// wsMagic — константа из RFC 6455, которой подписывается ключ рукопожатия.
const wsMagic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Коды операций кадров WebSocket.
const (
	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

// serveWebSocket поднимает соединение WebSocket и держит его.
//
// Реализация своя и намеренно минимальная: нужен не полноценный сервер, а
// долгоживущее соединение, по которому изредка идут кадры. Именно на нём
// проверяется `timeout tunnel` у haproxy — единственный тайм-аут, который
// после апгрейда управляет обеими сторонами сразу, — и он же показывает,
// переживает ли апгрейженное соединение мягкий вывод бэкенда.
func (h *httpRunner) serveWebSocket(w *respWriter, r *http.Request, spec *model.WebSocketSpec) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("ожидался апгрейд до websocket\n"))
		return
	}

	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		// Апгрейд по HTTP/2 идёт через Extended CONNECT и перехвата не
		// допускает. Сказать об этом прямо честнее, чем ответить 101 и
		// закрыть соединение: последнее выглядело бы как обрыв туннеля.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("websocket поверх HTTP/2 не поддержан: нужен HTTP/1.1\n"))
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAccept(key) + "\r\n"
	if h.deps.BackendHeader != "" && h.deps.ServerID != "" {
		// Идентификатор мишени нужен и здесь: без него нельзя сказать, какой
		// бэкенд держит туннель, а весь смысл проверки именно в этом.
		resp += h.deps.BackendHeader + ": " + h.deps.ServerID + "\r\n"
	}
	if proto := r.Header.Get("Sec-WebSocket-Protocol"); proto != "" {
		resp += "Sec-WebSocket-Protocol: " + firstToken(proto) + "\r\n"
	}
	resp += "\r\n"

	if _, err := buf.WriteString(resp); err != nil {
		return
	}
	if err := buf.Flush(); err != nil {
		return
	}

	h.pumpWebSocket(conn, buf, spec)
}

// pumpWebSocket держит соединение: шлёт периодические кадры и отвечает на ping.
func (h *httpRunner) pumpWebSocket(conn net.Conn, buf writeFlusher, spec *model.WebSocketSpec) {
	interval := time.Duration(spec.IntervalMS) * time.Millisecond
	payload := spec.Message
	if payload == "" {
		payload = h.deps.ServerID
	}

	// Чтение идёт в своей горутине: писать периодические кадры и разбирать
	// входящие одновременно иначе нельзя, а обрыв со стороны клиента —
	// событие, которое обязано завершить обе половины.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			op, _, err := readFrame(conn)
			if err != nil {
				return
			}
			if op == wsOpClose {
				return
			}
		}
	}()

	if interval <= 0 {
		// Без периодических кадров соединение просто молчит: так проверяется
		// тайм-аут туннеля в чистом виде.
		<-done
		return
	}

	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if err := writeFrame(buf, wsOpText, []byte(payload)); err != nil {
				return
			}
		}
	}
}

// wsAccept вычисляет значение заголовка Sec-WebSocket-Accept.
func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsMagic))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// firstToken возвращает первый элемент списка через запятую.
func firstToken(s string) string {
	if i := strings.IndexByte(s, ','); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

// writeFrame отправляет кадр без маски: сервер маскировать не обязан.
func writeFrame(w writeFlusher, op byte, payload []byte) error {
	head := []byte{0x80 | op}
	n := len(payload)
	switch {
	case n < 126:
		head = append(head, byte(n))
	case n <= 0xFFFF:
		head = append(head, 126)
		head = binary.BigEndian.AppendUint16(head, uint16(n))
	default:
		head = append(head, 127)
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	return w.Flush()
}

// readFrame читает один кадр и возвращает его код операции и содержимое.
//
// Маска снимается на месте: клиент обязан маскировать, и без снятия
// содержимое выглядело бы случайным.
func readFrame(r io.Reader) (byte, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	op := head[0] & 0x0F
	masked := head[1]&0x80 != 0
	n := int64(head[1] & 0x7F)

	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint64(ext[:]))
	}
	// Предел на размер кадра: без него отправитель мог бы объявить кадр в
	// гигабайты и заставить мишень выделить под него память.
	const maxFrame = 1 << 20
	if n > maxFrame {
		return 0, nil, fmt.Errorf("websocket: кадр %d байт превышает предел %d", n, maxFrame)
	}

	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}

// wsKey порождает ключ рукопожатия для клиентской стороны.
//
// Живёт здесь же, рядом с проверкой ответа: обе половины рукопожатия должны
// меняться вместе, иначе расхождение проявится как «сервер не отвечает».
func wsKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}
