package dataplane

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/model"
)

// TestEchoReturnsRequest — эхо запроса: единственный способ увидеть, что
// дошло до бэкенда после правки заголовков и PROXY protocol.
func TestEchoReturnsRequest(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200,
		Body: model.Body{Mode: model.BodyInline, Value: "неважно"},
		Echo: &model.EchoSpec{Level: "headers"},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)},
		model.HealthState{Ready: true})

	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/x?a=1", nil)
	req.Header.Set("X-Forwarded-For", "10.0.0.7")
	req.Header.Set("Authorization", "Bearer секрет")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("запрос: %v", err)
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(r.Body)

	var got echoReply
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("эхо не разобралось: %v (%s)", err, body)
	}
	if got.Method != "GET" || got.Path != "/x" || got.Query != "a=1" {
		t.Fatalf("запрос описан неверно: %+v", got)
	}
	if got.ServerID != "rs1" {
		t.Fatalf("мишень не назвала себя: %q", got.ServerID)
	}
	if got.Headers["X-Forwarded-For"] != "10.0.0.7" {
		t.Fatalf("заголовок не вернулся: %+v", got.Headers)
	}
	// Эхо возвращает всё, что прислал клиент; на стенде с настоящими
	// учётными данными показ Authorization был бы утечкой через обычный GET.
	if got.Headers["Authorization"] != hiddenMark {
		t.Fatalf("чувствительный заголовок показан: %q", got.Headers["Authorization"])
	}
}

// TestEchoRevealsNamedHeader — скрытие снимается только поимённо.
func TestEchoRevealsNamedHeader(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200,
		Body: model.Body{Mode: model.BodyInline, Value: ""},
		Echo: &model.EchoSpec{Level: "headers", RevealHeaders: []string{"authorization"}},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)},
		model.HealthState{Ready: true})

	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/x", nil)
	req.Header.Set("Authorization", "Bearer видно")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("запрос: %v", err)
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(r.Body)

	var got echoReply
	_ = json.Unmarshal(body, &got)
	if got.Headers["Authorization"] != "Bearer видно" {
		t.Fatalf("названный заголовок не показан: %q", got.Headers["Authorization"])
	}
}

// TestEchoBasicHidesHeaders — уровень basic не возвращает заголовков вовсе.
func TestEchoBasicHidesHeaders(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200,
		Body: model.Body{Mode: model.BodyInline, Value: ""},
		Echo: &model.EchoSpec{Level: "basic"},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)},
		model.HealthState{Ready: true})

	r, err := http.Get("http://" + addr + "/x")
	if err != nil {
		t.Fatalf("запрос: %v", err)
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(r.Body)

	var got echoReply
	_ = json.Unmarshal(body, &got)
	if len(got.Headers) != 0 {
		t.Fatalf("уровень basic вернул заголовки: %+v", got.Headers)
	}
	if got.Remote == "" {
		t.Fatalf("адрес источника не вернулся")
	}
}

// TestSessionCookieIssued — без собственной куки мишени не включаются
// cookie rewrite и prefix: балансировщику нечего переписывать.
func TestSessionCookieIssued(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200,
		Body: model.Body{Mode: model.BodyInline, Value: "ok"},
		SessionCookie: &model.SessionCookieSpec{
			Name: "SERVERID", HTTPOnly: true, Path: "/",
		},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)},
		model.HealthState{Ready: true})

	r, err := http.Get("http://" + addr + "/x")
	if err != nil {
		t.Fatalf("запрос: %v", err)
	}
	defer r.Body.Close()

	var found *http.Cookie
	for _, c := range r.Cookies() {
		if c.Name == "SERVERID" {
			found = c
		}
	}
	if found == nil {
		t.Fatalf("кука не выдана: %v", r.Header.Values("Set-Cookie"))
	}
	// Значение по умолчанию — идентификатор сервера: увидеть подмену
	// балансировщиком можно, только зная, что было до неё.
	if found.Value != "rs1" {
		t.Fatalf("значение куки %q, ожидался идентификатор сервера", found.Value)
	}
	if !found.HttpOnly {
		t.Fatalf("атрибут HttpOnly потерян")
	}
}

// TestSessionCookieOnlyIfAbsent — так ведёт себя настоящее приложение, и
// только так наблюдаема разница между insert и rewrite.
func TestSessionCookieOnlyIfAbsent(t *testing.T) {
	resp := &model.Response{
		ID: "r", StatusCode: 200,
		Body: model.Body{Mode: model.BodyInline, Value: "ok"},
		SessionCookie: &model.SessionCookieSpec{
			Name: "SERVERID", OnlyIfAbsent: true,
		},
	}
	addr, _ := faultBed(t, resp, []*model.Route{faultRoute("rt", "/x", "r", false)},
		model.HealthState{Ready: true})

	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/x", nil)
	req.AddCookie(&http.Cookie{Name: "SERVERID", Value: "уже есть"})
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("запрос: %v", err)
	}
	defer r.Body.Close()
	if len(r.Cookies()) != 0 {
		t.Fatalf("кука выдана повторно: %v", r.Cookies())
	}
}

// selfSigned выпускает самоподписанную пару для тестов TLS.
func selfSigned(t *testing.T, cn string, isCA bool) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ключ: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("сертификат: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("пара: %v", err)
	}
	return pair, certPEM
}

// TestSNISelectsCertificate — разные имена обязаны получать разные
// сертификаты: на этом строятся crt-list и strict-sni.
func TestSNISelectsCertificate(t *testing.T) {
	a, _ := selfSigned(t, "a.example", false)
	b, _ := selfSigned(t, "b.example", false)

	specA := &model.TLSConfig{ID: "a", SNI: []string{"a.example"}}
	specB := &model.TLSConfig{ID: "b", SNI: []string{"b.example"}}
	l := &model.Listener{ID: "l1", StrictSNI: true}

	cfg, err := buildTLSConfig(l, []tlsVariant{
		{spec: specA, holder: holderWith(t, a)},
		{spec: specB, holder: holderWith(t, b)},
	})
	if err != nil {
		t.Fatalf("сборка: %v", err)
	}

	got, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "b.example"})
	if err != nil {
		t.Fatalf("выбор по SNI: %v", err)
	}
	leaf, _ := x509.ParseCertificate(got.Certificate[0])
	if leaf.Subject.CommonName != "b.example" {
		t.Fatalf("выбран сертификат %q", leaf.Subject.CommonName)
	}

	// strict-sni: имя без своего сертификата обязано получить отказ
	// рукопожатия, а не запасной сертификат. Предъявить запасной значило бы
	// проверить прямо противоположное.
	if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "нет.example"}); err == nil {
		t.Fatalf("strict_sni предъявил запасной сертификат")
	}
}

// TestClientAuthModes — optional и required различаются ровно тем, что
// клиент без сертификата в первом случае обслуживается, а во втором нет.
func TestClientAuthModes(t *testing.T) {
	srv, _ := selfSigned(t, "server", false)
	_, caPEM := selfSigned(t, "ca", true)

	for _, mode := range []string{"optional", "required"} {
		spec := &model.TLSConfig{ID: "t", ClientAuth: mode, ClientCAPEM: string(caPEM)}
		cfg, err := buildTLSConfig(&model.Listener{ID: "l"}, []tlsVariant{
			{spec: spec, holder: holderWith(t, srv)},
		})
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		want := tls.VerifyClientCertIfGiven
		if mode == "required" {
			want = tls.RequireAndVerifyClientCert
		}
		if cfg.ClientAuth != want {
			t.Fatalf("%s: получено %v, ожидалось %v", mode, cfg.ClientAuth, want)
		}
		if cfg.ClientCAs == nil {
			t.Fatalf("%s: цепочка доверия не загружена", mode)
		}
	}

	// Без цепочки проверять сертификат не по чему, и такая конфигурация
	// отвергается: молча пропускать любой сертификат хуже, чем не проверять.
	bad := &model.TLSConfig{ID: "t", Source: model.TLSSelfSigned, CommonName: "x", ClientAuth: "required"}
	if err := bad.Validate(); err == nil {
		t.Fatalf("client_auth без client_ca принят")
	}
}

// TestTLSVersionAndCiphers — границы версий и набор шифров задаются
// описанием, а не подставляются молча.
func TestTLSVersionAndCiphers(t *testing.T) {
	srv, _ := selfSigned(t, "server", false)
	spec := &model.TLSConfig{
		ID: "t", MinVersion: "1.3", ALPN: []string{"http/1.1"},
	}
	cfg, err := buildTLSConfig(&model.Listener{ID: "l"}, []tlsVariant{
		{spec: spec, holder: holderWith(t, srv)},
	})
	if err != nil {
		t.Fatalf("сборка: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("min_version не применился: %x", cfg.MinVersion)
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("alpn не применился: %v", cfg.NextProtos)
	}

	withCipher := &model.TLSConfig{
		ID: "t", MaxVersion: "1.2",
		CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
	}
	cfg, err = buildTLSConfig(&model.Listener{ID: "l"}, []tlsVariant{
		{spec: withCipher, holder: holderWith(t, srv)},
	})
	if err != nil {
		t.Fatalf("сборка с шифром: %v", err)
	}
	if len(cfg.CipherSuites) != 1 {
		t.Fatalf("набор шифров не применился: %v", cfg.CipherSuites)
	}

	// Неизвестное имя шифра отвергается: договориться о шифре, которого нет
	// в реализации, нельзя, а молча его проигнорировать значило бы сделать
	// негативный тест ложноположительным.
	bad := &model.TLSConfig{ID: "t", Source: model.TLSSelfSigned, CommonName: "x",
		CipherSuites: []string{"TLS_НЕТ_ТАКОГО"}}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "шифр") {
		t.Fatalf("неизвестный шифр принят: %v", err)
	}
}

// holderWith возвращает держатель с готовым сертификатом.
func holderWith(t *testing.T, cert tls.Certificate) *certstore.Holder {
	t.Helper()
	h := certstore.NewHolder("t")
	h.Set(&certstore.Entry{Cert: &cert, NotAfter: time.Now().Add(time.Hour)})
	return h
}
