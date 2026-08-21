package dataplane

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/router"
)

// sensitiveHeaders — заголовки, которые эхо по умолчанию не показывает.
//
// Эхо возвращает клиенту всё, что тот прислал, и на стенде с настоящими
// учётными данными это была бы утечка через обычный GET. Показать их можно,
// но только назвав поимённо в reveal_headers.
var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
}

// hiddenMark ставится вместо значения скрытого заголовка.
//
// Не пустая строка: отличать «заголовка не было» от «заголовок скрыт»
// обязательно — на первом строятся проверки правки заголовков.
const hiddenMark = "<скрыто>"

// echoReply — описание запроса, каким его увидела мишень.
//
// Поля именованы по-английски намеренно: это данные для машинного разбора на
// стороне генератора, а не текст для человека.
type echoReply struct {
	ServerID string `json:"server_id,omitempty"`
	Method   string `json:"method"`
	Path     string `json:"path"`
	Query    string `json:"query,omitempty"`
	Proto    string `json:"proto"`
	Host     string `json:"host,omitempty"`
	// Remote — адрес источника, каким его видит мишень.
	//
	// После PROXY protocol это адрес настоящего клиента, а не балансировщика:
	// именно этим и проверяется, что `send-proxy` работает.
	Remote     string            `json:"remote"`
	Local      string            `json:"local,omitempty"`
	BodyBytes  int64             `json:"body_bytes"`
	Headers    map[string]string `json:"headers,omitempty"`
	HeaderKeys []string          `json:"header_order,omitempty"`
	TLS        *echoTLS          `json:"tls,omitempty"`
}

// echoTLS — параметры рукопожатия.
type echoTLS struct {
	Version    string    `json:"version"`
	Cipher     string    `json:"cipher"`
	ALPN       string    `json:"alpn,omitempty"`
	SNI        string    `json:"sni,omitempty"`
	Resumed    bool      `json:"resumed"`
	ClientCert *echoCert `json:"client_cert,omitempty"`
}

// echoCert — предъявленный клиентом сертификат.
type echoCert struct {
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	// Fingerprint — SHA-256 от DER, шестнадцатеричный.
	//
	// Отпечаток, а не серийный номер: он не зависит от того, кто выпустил
	// сертификат, и им же проверяется горячая замена — смена отпечатка и
	// есть наблюдаемое событие.
	Fingerprint string `json:"fingerprint"`
}

// writeEcho отдаёт описание запроса.
func (h *httpRunner) writeEcho(w *respWriter, r *http.Request, resp *router.CompiledResponse) {
	spec := resp.Echo
	level := spec.LevelOr()

	reply := echoReply{
		ServerID:  h.deps.ServerID,
		Method:    r.Method,
		Path:      r.URL.Path,
		Query:     r.URL.RawQuery,
		Proto:     r.Proto,
		Host:      r.Host,
		Remote:    r.RemoteAddr,
		BodyBytes: drainBody(r),
	}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		reply.Local = a.String()
	}

	if level == "headers" || level == "full" {
		reply.Headers = make(map[string]string, len(r.Header))
		reply.HeaderKeys = make([]string, 0, len(r.Header))
		for name, values := range r.Header {
			reply.HeaderKeys = append(reply.HeaderKeys, name)
			v := strings.Join(values, ", ")
			if sensitiveHeaders[strings.ToLower(name)] && !spec.Reveals(name) {
				v = hiddenMark
			}
			reply.Headers[name] = v
		}
		// Порядок заголовков стабилен, чтобы ответы двух мишеней можно было
		// сравнить побайтово.
		sort.Strings(reply.HeaderKeys)
	}

	if level == "full" && r.TLS != nil {
		reply.TLS = describeTLS(r.TLS)
	}

	body, err := json.Marshal(reply)
	if err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("не удалось собрать эхо запроса\n"))
		return
	}

	hdr := w.Header()
	hdr.Set("Content-Type", "application/json; charset=utf-8")
	for _, kv := range resp.Headers {
		hdr.Set(kv.Name, kv.Value)
	}
	hdr.Set("Content-Length", itoaLen(len(body)))
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

// describeTLS собирает параметры рукопожатия.
func describeTLS(st *tls.ConnectionState) *echoTLS {
	out := &echoTLS{
		Version: tlsVersionName(st.Version),
		Cipher:  tls.CipherSuiteName(st.CipherSuite),
		ALPN:    st.NegotiatedProtocol,
		SNI:     st.ServerName,
		Resumed: st.DidResume,
	}
	if len(st.PeerCertificates) > 0 {
		c := st.PeerCertificates[0]
		sum := sha256.Sum256(c.Raw)
		out.ClientCert = &echoCert{
			Subject:     c.Subject.String(),
			Issuer:      c.Issuer.String(),
			Fingerprint: hex.EncodeToString(sum[:]),
		}
	}
	return out
}

// tlsVersionName переводит код версии в имя.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return "неизвестно"
}

// drainBody вычитывает тело запроса и возвращает его размер.
//
// Вычитать обязательно: без этого соединение не вернётся в пул, и проверка
// keep-alive на эхо-маршруте показывала бы новое соединение на каждый запрос.
func drainBody(r *http.Request) int64 {
	if r.Body == nil {
		return 0
	}
	var n int64
	buf := make([]byte, 32<<10)
	for {
		k, err := r.Body.Read(buf)
		n += int64(k)
		if err != nil {
			break
		}
	}
	return n
}

// applySessionCookie выдаёт собственную сессионную куку мишени.
func applySessionCookie(w http.ResponseWriter, r *http.Request, spec *model.SessionCookieSpec, serverID string) {
	if spec.OnlyIfAbsent {
		if _, err := r.Cookie(spec.NameOr()); err == nil {
			return
		}
	}
	value := spec.Value
	if value == "" {
		value = serverID
	}
	c := &http.Cookie{
		Name:     spec.NameOr(),
		Value:    value,
		Path:     spec.Path,
		Domain:   spec.Domain,
		MaxAge:   spec.MaxAgeSeconds,
		HttpOnly: spec.HTTPOnly,
		Secure:   spec.Secure,
	}
	if c.Path == "" {
		c.Path = "/"
	}
	switch strings.ToLower(spec.SameSite) {
	case "lax":
		c.SameSite = http.SameSiteLaxMode
	case "strict":
		c.SameSite = http.SameSiteStrictMode
	case "none":
		c.SameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, c)
}

// itoaLen переводит длину тела в строку.
func itoaLen(n int) string { return strconv.Itoa(n) }
