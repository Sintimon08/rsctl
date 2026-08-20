package dataplane

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/rsctl/rsctl/internal/router"
)

// Реализация сервиса grpc.health.v1.Health.
//
// Библиотека google.golang.org/grpc сюда сознательно не берётся. Причин две.
// Первая: она тянет обширное дерево зависимостей (телеметрия, xDS, обнаружение
// сервисов), что противоречит требованию собирать один статический бинарник.
// Вторая: мишень нагрузочного стенда должна отвечать с минимальными
// накладными расходами, иначе измеряется она, а не балансировщик.
//
// gRPC поверх HTTP/2 — тонкий слой над обычным запросом:
//   • POST на /пакет.Сервис/Метод с content-type: application/grpc;
//   • тело кадрируется как [1 байт признака сжатия][4 байта длины][сообщение];
//   • код завершения приходит в трейлере grpc-status.
//
// Сообщения health-протокола содержат по одному полю, поэтому их кодирование
// и разбор занимают несколько десятков строк. То же самое, зеркально,
// реализовано в клиенте RSgen — так обе стороны стенда остаются без тяжёлых
// зависимостей.

// maxGRPCMessage ограничивает размер принимаемого сообщения.
// Запрос health-протокола — это несколько десятков байт; предел защищает от
// попытки прислать в мишень поток данных под видом проверки здоровья.
const maxGRPCMessage = 64 << 10

// Пути методов сервиса проверки здоровья.
const (
	grpcHealthCheck = "/grpc.health.v1.Health/Check"
	grpcHealthWatch = "/grpc.health.v1.Health/Watch"
)

// Значения grpc.health.v1.HealthCheckResponse.ServingStatus.
const (
	servingUnknown    = 0
	servingServing    = 1
	servingNotServing = 2
)

// Коды завершения gRPC, которыми пользуется сервис.
const (
	grpcCodeOK            = 0
	grpcCodeInvalidArg    = 3
	grpcCodeUnimplemented = 12
)

// isGRPCRequest сообщает, что запрос адресован сервису gRPC.
func isGRPCRequest(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc")
}

// serveGRPC обслуживает вызов gRPC.
//
// Возвращает код состояния, попадающий в статистику: транспортный код HTTP
// здесь всегда 200, и без отдельного значения разбивка по классам ответов
// показывала бы сплошной успех даже при неработающем сервисе.
func (h *httpRunner) serveGRPC(w *respWriter, r *http.Request, snap *router.Snapshot) {
	switch r.URL.Path {
	case grpcHealthCheck:
		h.grpcCheck(w, r, snap)
	case grpcHealthWatch:
		h.grpcWatch(w, r, snap)
	default:
		// Неизвестный метод — штатный ответ протокола, а не ошибка транспорта.
		writeGRPCStatus(w, grpcCodeUnimplemented, "метод "+r.URL.Path+" не реализован")
	}
}

// servingStatus переводит состояние сервера в код health-протокола.
//
// Деградация учитывается наравне с готовностью: если доля ошибок доведена до
// единицы, сервер отвечать перестал, и честно сообщать SERVING он не вправе —
// иначе балансировщик не увёл бы с него трафик, а тест проверял бы не то.
func servingStatus(snap *router.Snapshot) int {
	if !snap.Health.Ready {
		return servingNotServing
	}
	if snap.Health.ErrorRate >= 1 {
		return servingNotServing
	}
	return servingServing
}

// grpcCheck отвечает на унарный вызов Check.
func (h *httpRunner) grpcCheck(w *respWriter, r *http.Request, snap *router.Snapshot) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxGRPCMessage))
	if err != nil {
		writeGRPCStatus(w, grpcCodeInvalidArg, "не удалось прочитать запрос: "+err.Error())
		return
	}
	msg, err := unframeGRPC(body)
	if err != nil {
		writeGRPCStatus(w, grpcCodeInvalidArg, err.Error())
		return
	}
	// Имя сервиса разбирается, хотя мишень и не различает сервисы: повреждённое
	// сообщение должно давать понятный код, а не молчаливый SERVING. Клиент,
	// у которого сломана кадрировка, иначе решил бы, что всё в порядке.
	if _, err := decodeHealthRequest(msg); err != nil {
		writeGRPCStatus(w, grpcCodeInvalidArg, err.Error())
		return
	}

	// Искусственная задержка применяется и здесь: иначе проверка здоровья
	// оставалась бы быстрой при деградированном сервере, и балансировщик не
	// заметил бы её по таймауту health-проверки.
	if d := snap.Health.ExtraLatencyMS; d > 0 {
		time.Sleep(time.Duration(d) * time.Millisecond)
	}

	status := servingStatus(snap)
	writeGRPCMessage(w, encodeHealthResponse(status), grpcCodeOK, "")
}

// grpcWatch обслуживает потоковый вызов Watch.
//
// Клиент получает текущее состояние сразу и затем каждое его изменение.
// Именно так работают health-проверки балансировщиков, умеющих gRPC: они
// держат один поток вместо периодических опросов, и переход в NOT_SERVING
// доходит до них мгновенно, а не в следующем интервале.
func (h *httpRunner) grpcWatch(w *respWriter, r *http.Request, snap *router.Snapshot) {
	flusher, ok := w.ResponseWriter.(http.Flusher)
	if !ok {
		writeGRPCStatus(w, grpcCodeUnimplemented, "потоковая передача не поддерживается")
		return
	}

	hdr := w.Header()
	hdr.Set("Content-Type", "application/grpc")
	hdr.Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(http.StatusOK)

	last := servingStatus(snap)
	w.Write(frameGRPC(encodeHealthResponse(last)))
	flusher.Flush()

	// Опрос снимка вместо подписки: снимок подменяется атомарно, а опрос
	// раз в четверть секунды стоит дешевле, чем механизм оповещения, который
	// пришлось бы протянуть через всю плоскость данных.
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
		}

		cur := servingStatus(h.deps.Router.Load())
		if cur == last {
			continue
		}
		last = cur
		if _, err := w.Write(frameGRPC(encodeHealthResponse(cur))); err != nil {
			return
		}
		flusher.Flush()
	}
}

// writeGRPCMessage отправляет одно сообщение и код завершения.
func writeGRPCMessage(w *respWriter, msg []byte, code int, text string) {
	hdr := w.Header()
	hdr.Set("Content-Type", "application/grpc")
	hdr.Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(http.StatusOK)
	w.Write(frameGRPC(msg))
	// Код завершения уходит трейлером: заголовки уже отправлены вместе с телом.
	w.Header().Set("Grpc-Status", fmt.Sprintf("%d", code))
	if text != "" {
		w.Header().Set("Grpc-Message", grpcEscapeMessage(text))
	}
}

// writeGRPCStatus отвечает одним лишь кодом завершения, без тела.
func writeGRPCStatus(w *respWriter, code int, text string) {
	hdr := w.Header()
	hdr.Set("Content-Type", "application/grpc")
	hdr.Set("Grpc-Status", fmt.Sprintf("%d", code))
	if text != "" {
		hdr.Set("Grpc-Message", grpcEscapeMessage(text))
	}
	w.WriteHeader(http.StatusOK)
}

// grpcEscapeMessage приводит сообщение к виду, допустимому в заголовке HTTP/2.
//
// Значения заголовков ограничены печатным ASCII, а сообщения здесь на русском,
// поэтому применяется процентное кодирование, предусмотренное протоколом.
func grpcEscapeMessage(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c < 0x7F && c != '%' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// encodeHealthResponse кодирует HealthCheckResponse{ ServingStatus status = 1 }.
func encodeHealthResponse(status int) []byte {
	// Значение по умолчанию в proto3 не кодируется вовсе.
	if status == servingUnknown {
		return nil
	}
	return []byte{0x08, byte(status)}
}

// decodeHealthRequest извлекает имя сервиса из HealthCheckRequest.
// Пустое имя означает состояние сервера целиком.
func decodeHealthRequest(b []byte) (string, error) {
	for len(b) > 0 {
		tag, n := readVarint(b)
		if n <= 0 {
			return "", fmt.Errorf("повреждённое сообщение: не читается тег")
		}
		b = b[n:]
		field, wire := tag>>3, tag&7
		switch wire {
		case 2:
			l, m := readVarint(b)
			if m <= 0 || int(l) > len(b)-m {
				return "", fmt.Errorf("повреждённое сообщение: некорректная длина")
			}
			val := b[m : m+int(l)]
			b = b[m+int(l):]
			if field == 1 {
				return string(val), nil
			}
		case 0:
			_, m := readVarint(b)
			if m <= 0 {
				return "", fmt.Errorf("повреждённое сообщение")
			}
			b = b[m:]
		case 5:
			if len(b) < 4 {
				return "", fmt.Errorf("повреждённое сообщение")
			}
			b = b[4:]
		case 1:
			if len(b) < 8 {
				return "", fmt.Errorf("повреждённое сообщение")
			}
			b = b[8:]
		default:
			return "", fmt.Errorf("неподдерживаемый тип поля %d", wire)
		}
	}
	return "", nil
}

// readVarint читает число в формате varint.
func readVarint(b []byte) (uint64, int) {
	var v uint64
	var shift uint
	for i := 0; i < len(b); i++ {
		if i > 9 {
			return 0, -1
		}
		c := b[i]
		v |= uint64(c&0x7F) << shift
		if c < 0x80 {
			return v, i + 1
		}
		shift += 7
	}
	return 0, -1
}

// frameGRPC оборачивает сообщение в кадр gRPC.
func frameGRPC(msg []byte) []byte {
	out := make([]byte, 5+len(msg))
	out[0] = 0 // без сжатия
	binary.BigEndian.PutUint32(out[1:5], uint32(len(msg)))
	copy(out[5:], msg)
	return out
}

// unframeGRPC извлекает первое сообщение из потока кадров.
func unframeGRPC(b []byte) ([]byte, error) {
	if len(b) < 5 {
		return nil, fmt.Errorf("кадр короче заголовка")
	}
	if b[0] != 0 {
		return nil, fmt.Errorf("сжатые сообщения не поддерживаются")
	}
	l := binary.BigEndian.Uint32(b[1:5])
	if int(l) > len(b)-5 {
		return nil, fmt.Errorf("кадр обрезан: заявлено %d байт, доступно %d", l, len(b)-5)
	}
	return b[5 : 5+l], nil
}
