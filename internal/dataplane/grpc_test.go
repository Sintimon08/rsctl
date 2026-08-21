package dataplane

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/payload"
	"github.com/rsctl/rsctl/internal/router"
)

// TestHealthCodec проверяет кодирование и разбор сообщений health-протокола.
// Обе стороны стенда реализуют его вручную, поэтому расхождение в кодировке
// проявилось бы как «сервис не отвечает», что уводит поиск не туда.
func TestHealthCodec(t *testing.T) {
	// Ответ SERVING: поле 1, varint, значение 1.
	if got := encodeHealthResponse(servingServing); len(got) != 2 || got[0] != 0x08 || got[1] != 1 {
		t.Errorf("SERVING закодирован как % x", got)
	}
	// Значение по умолчанию в proto3 не кодируется вовсе.
	if got := encodeHealthResponse(servingUnknown); len(got) != 0 {
		t.Errorf("UNKNOWN не должен кодироваться, получено % x", got)
	}
	if got := encodeHealthResponse(servingNotServing); got[1] != 2 {
		t.Errorf("NOT_SERVING закодирован как % x", got)
	}
}

// TestDecodeHealthRequest проверяет разбор имени сервиса.
func TestDecodeHealthRequest(t *testing.T) {
	// Пустое сообщение означает запрос состояния сервера целиком.
	if got, err := decodeHealthRequest(nil); err != nil || got != "" {
		t.Errorf("получено %q, %v", got, err)
	}

	name := "grpc.health.v1.Health"
	msg := append([]byte{0x0A, byte(len(name))}, name...)
	got, err := decodeHealthRequest(msg)
	if err != nil || got != name {
		t.Errorf("получено %q, %v", got, err)
	}

	// Заявленная длина больше доступной — повреждённое сообщение.
	if _, err := decodeHealthRequest([]byte{0x0A, 0x7F, 'a'}); err == nil {
		t.Error("обрезанное сообщение должно отвергаться")
	}
	// Неизвестный тип поля.
	if _, err := decodeHealthRequest([]byte{0x0F}); err == nil {
		t.Error("неподдерживаемый тип поля должен отвергаться")
	}
}

// TestGRPCFraming проверяет кадрирование.
func TestGRPCFraming(t *testing.T) {
	for _, msg := range [][]byte{nil, {0x08, 0x01}, make([]byte, 5000)} {
		out, err := unframeGRPC(frameGRPC(msg))
		if err != nil {
			t.Fatalf("длина %d: %v", len(msg), err)
		}
		if len(out) != len(msg) {
			t.Errorf("длина %d: получено %d байт", len(msg), len(out))
		}
	}
	if _, err := unframeGRPC([]byte{0, 0}); err == nil {
		t.Error("кадр короче заголовка должен отвергаться")
	}
	if _, err := unframeGRPC([]byte{1, 0, 0, 0, 0}); err == nil {
		t.Error("сжатый кадр должен отвергаться явно")
	}
	if _, err := unframeGRPC([]byte{0, 0, 0, 0x10, 0x00}); err == nil {
		t.Error("кадр с завышенной длиной должен отвергаться")
	}
}

// TestVarintRoundTrip проверяет чтение чисел переменной длины.
func TestVarintRoundTrip(t *testing.T) {
	cases := map[uint64][]byte{
		0:     {0x00},
		1:     {0x01},
		127:   {0x7F},
		128:   {0x80, 0x01},
		300:   {0xAC, 0x02},
		16384: {0x80, 0x80, 0x01},
	}
	for want, enc := range cases {
		got, n := readVarint(enc)
		if got != want || n != len(enc) {
			t.Errorf("% x: получено %d за %d байт", enc, got, n)
		}
	}
	if _, n := readVarint([]byte{0x80}); n != -1 {
		t.Error("незавершённый varint должен отвергаться")
	}
}

// TestGRPCEscapeMessage — сообщения на русском обязаны проходить через
// заголовок HTTP/2, где допустим только печатный ASCII.
func TestGRPCEscapeMessage(t *testing.T) {
	got := grpcEscapeMessage("сервис не готов")
	for i := 0; i < len(got); i++ {
		if got[i] < 0x20 || got[i] >= 0x7F {
			t.Fatalf("остался непечатный байт %#x в %q", got[i], got)
		}
	}
	if grpcEscapeMessage("ok") != "ok" {
		t.Error("печатный ASCII менять не следует")
	}
}

// TestStreamBody — потоковая отдача должна давать ровно заданный объём с
// заданным содержимым и держать заданную скорость.
func TestStreamBody(t *testing.T) {
	const size = 512 << 10
	const rate = 2 << 20 // 2 МиБ/с — четверть секунды на этот объём

	resp := &router.CompiledResponse{
		StatusCode: 200,
		StreamSize: size,
		StreamSeed: 12345,
		Stream:     &model.StreamSpec{RateBytesPerSec: rate, ChunkBytes: 32 << 10},
	}

	rec := httptest.NewRecorder()
	start := time.Now()
	streamBody(context.Background(), rec, resp)
	took := time.Since(start)

	body := rec.Body.Bytes()
	if len(body) != size {
		t.Fatalf("отдано %d байт вместо %d", len(body), size)
	}
	if off := payload.Equal(body, 0, 12345); off != -1 {
		t.Fatalf("содержимое разошлось на смещении %d", off)
	}
	// Скорость выдержана: без ограничения этот объём ушёл бы мгновенно.
	if took < 150*time.Millisecond {
		t.Fatalf("поток занял %v — ограничение скорости не сработало", took)
	}
}

// TestStreamBodyStall — обрыв посреди тела: код ответа уже отправлен, поэтому
// клиент получает не 504, а недосчитанное тело. Различать эти исходы стенд
// обязан, иначе timeout server в фазе данных неотличим от него же в фазе
// заголовков.
func TestStreamBodyStall(t *testing.T) {
	resp := &router.CompiledResponse{
		StatusCode: 200,
		StreamSize: 100000,
		StreamSeed: 1,
		Stream:     &model.StreamSpec{ChunkBytes: 4096, StallAfterBytes: 20000},
	}
	rec := httptest.NewRecorder()
	streamBody(context.Background(), rec, resp)
	if got := rec.Body.Len(); got != 20000 {
		t.Fatalf("отдано %d байт вместо 20000", got)
	}
}

// TestStreamBodyStopsOnCancel — оборванное клиентом соединение не должно
// заставлять мишень досылать гигабайты в никуда.
func TestStreamBodyStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	resp := &router.CompiledResponse{
		StatusCode: 200,
		StreamSize: 1 << 30,
		Stream:     &model.StreamSpec{ChunkBytes: 4096},
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { streamBody(ctx, rec, resp); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("поток не остановился после отмены")
	}
}
