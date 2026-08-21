package dataplane

import (
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/payload"
	"github.com/rsctl/rsctl/internal/router"
)

// defaultJunk — что отправляется вместо HTTP-ответа в режиме junk.
//
// Первые байты обязаны быть заведомо непохожи на строку статуса: балансировщик
// должен опознать мусор сразу, а не разобрать его как ответ с кодом 0.
const defaultJunk = "\x00\x01\x02NOT-HTTP\r\nэто не ответ\r\n\x03\x04"

// responseFault достаёт описание поломки из ответа.
func responseFault(resp *router.CompiledResponse) *model.FaultSpec {
	if resp == nil {
		return nil
	}
	return resp.Fault
}

// applyFault ломает ответ выбранным способом.
//
// Все режимы работают через перехват соединения: обычный http.ResponseWriter
// не умеет ни промолчать, ни отправить мусор, ни оборвать поток — он всегда
// допишет корректный ответ, хотя бы пустой с кодом 200. Перехват возвращает
// голое соединение, и дальше поведение задаётся байтами и моментом закрытия.
func (h *httpRunner) applyFault(w *respWriter, r *http.Request,
	resp *router.CompiledResponse, f *model.FaultSpec) {

	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		// HTTP/2 перехват не поддерживает. Отвечаем 502 и говорим об этом
		// прямо: молчаливая подмена режима поломки на обычный ответ сделала
		// бы результат теста ложноположительным.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte("режим поломки требует HTTP/1.1: перехват соединения недоступен\n"))
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	switch f.Mode {
	case model.FaultBlackhole:
		// Соединение установлено, ответа нет. Так проверяется, что отказ
		// пойдёт по timeout server, а не по timeout connect. Перехват нужен
		// затем, чтобы сервер не дописал за нас пустой ответ с кодом 200 —
		// а он бы дописал, и чёрная дыра перестала бы быть чёрной.
		if hold := time.Duration(f.HoldMS) * time.Millisecond; hold > 0 {
			select {
			case <-r.Context().Done():
			case <-time.After(hold):
			}
			break
		}
		// Без заданного срока держим, пока не уйдёт клиент: чтение вернётся
		// его закрытием или его же таймаутом.
		var one [1]byte
		_, _ = conn.Read(one[:])

	case model.FaultEmpty:
		// Ни байта: haproxy засчитывает это как empty-response и завершает
		// сессию с флагом SH.

	case model.FaultReset:
		// Сброс вместо закрытия: ядро отправит RST, если у сокета нулевой
		// linger. Для клиента это «соединение сброшено», а не «закрыто», и
		// балансировщики различают эти случаи.
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}

	case model.FaultJunk:
		junk := f.Junk
		if junk == "" {
			junk = defaultJunk
		}
		_, _ = buf.WriteString(junk)
		_ = buf.Flush()

	case model.FaultTruncate:
		h.writeTruncated(conn, buf, resp, f)
	}
}

// writeTruncated отдаёт корректные заголовки и часть тела, затем рвёт связь.
//
// Отличается от stall_after_bytes тем, что соединение именно рвётся: у
// первого исход — ошибка чтения у клиента, у второго — зависание до его
// собственного таймаута. Балансировщик показывает разные флаги завершения, и
// смешивать их нельзя.
func (h *httpRunner) writeTruncated(conn net.Conn, buf writeFlusher,
	resp *router.CompiledResponse, f *model.FaultSpec) {

	status := http.StatusOK
	total := int64(0)
	ct := "application/octet-stream"
	var seed uint64
	if resp != nil {
		status = resp.StatusCode
		if resp.ContentType != "" {
			ct = resp.ContentType
		}
		switch {
		case resp.Stream != nil:
			total, seed = resp.StreamSize, resp.StreamSeed
		default:
			total = int64(len(resp.Body))
		}
	}

	// Объявленная длина обязана быть полной: недосчитанное тело при честном
	// Content-Length — это и есть обрыв, который клиент должен заметить.
	// Объявить меньшую длину значило бы отдать корректный короткий ответ.
	_, _ = buf.WriteString("HTTP/1.1 " + statusLine(status) + "\r\n")
	_, _ = buf.WriteString("Content-Type: " + ct + "\r\n")
	_, _ = buf.WriteString("Content-Length: " + strconv.FormatInt(total, 10) + "\r\n")
	if h.deps.BackendHeader != "" && h.deps.ServerID != "" {
		_, _ = buf.WriteString(h.deps.BackendHeader + ": " + h.deps.ServerID + "\r\n")
	}
	if resp != nil {
		for _, kv := range resp.Headers {
			_, _ = buf.WriteString(kv.Name + ": " + kv.Value + "\r\n")
		}
	}
	_, _ = buf.WriteString("\r\n")

	send := f.AfterBytes
	if send <= 0 || send > total {
		send = total / 2
	}

	if resp != nil && resp.Stream == nil && len(resp.Body) > 0 {
		_, _ = buf.Write(resp.Body[:send])
	} else {
		chunk := make([]byte, 32<<10)
		var sent int64
		for sent < send {
			n := int64(len(chunk))
			if left := send - sent; left < n {
				n = left
			}
			payload.Fill(chunk[:n], sent, seed)
			if _, err := buf.Write(chunk[:n]); err != nil {
				return
			}
			sent += n
		}
	}
	_ = buf.Flush()

	// Обрыв, а не аккуратное закрытие: клиент обязан получить ошибку чтения,
	// а не корректный конец потока на половине объявленной длины.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
}

// writeFlusher — то, что умеет буферизованный писатель перехваченного
// соединения. Интерфейс объявлен здесь, чтобы не тащить bufio в сигнатуры.
type writeFlusher interface {
	Write([]byte) (int, error)
	WriteString(string) (int, error)
	Flush() error
}

// statusLine возвращает строку статуса вида «503 Service Unavailable».
func statusLine(code int) string {
	text := http.StatusText(code)
	if text == "" {
		text = "Status"
	}
	return strconv.Itoa(code) + " " + text
}
