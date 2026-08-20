// Package certstore хранит TLS-сертификаты и позволяет подменять их на лету.
//
// Главная идея: сертификат отдаётся через колбэк tls.Config.GetCertificate,
// а внутри держателя лежит atomic.Pointer. Замена сертификата — это одна
// атомарная запись указателя. Активные соединения не рвутся, слушатель не
// перезапускается: новые TLS-рукопожатия просто начинают использовать новый
// сертификат. Именно это позволяет ротировать сертификаты из Vault PKI
// посреди нагрузочного теста, не создавая ложного «отказа бэкенда».
package certstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Entry — версия сертификата вместе с метаданными о происхождении.
type Entry struct {
	Cert *tls.Certificate
	// NotAfter — момент истечения сертификата.
	NotAfter time.Time
	// NotBefore — момент начала действия.
	NotBefore time.Time
	// LeaseID — идентификатор аренды Vault (для vault_pki), пуст для остальных источников.
	LeaseID string
	// LeaseTTL — TTL аренды на момент выдачи.
	LeaseTTL time.Duration
	// IssuedAt — когда сертификат был получен/загружен.
	IssuedAt time.Time
	// Source — откуда получен (static / vault_kv / vault_pki / self_signed).
	Source string
	// Serial — серийный номер, удобен для наблюдения за фактом ротации.
	Serial string
}

// Holder хранит текущую версию сертификата с атомарной подменой.
type Holder struct {
	id  string
	cur atomic.Pointer[Entry]

	// rotations считает число успешных замен — полезно для метрик и тестов.
	rotations atomic.Int64
	// lastError хранит текст последней ошибки обновления (для статуса в UI).
	lastErrMu sync.RWMutex
	lastErr   string
	lastErrAt time.Time
}

// NewHolder создаёт пустой держатель.
func NewHolder(id string) *Holder { return &Holder{id: id} }

// ID возвращает идентификатор TLS-конфигурации.
func (h *Holder) ID() string { return h.id }

// Set атомарно заменяет текущий сертификат.
func (h *Holder) Set(e *Entry) {
	prev := h.cur.Load()
	h.cur.Store(e)
	if prev != nil {
		h.rotations.Add(1)
	}
	h.clearError()
}

// Current возвращает текущую запись (может быть nil, если сертификат ещё не загружен).
func (h *Holder) Current() *Entry { return h.cur.Load() }

// Rotations возвращает число выполненных замен.
func (h *Holder) Rotations() int64 { return h.rotations.Load() }

// SetError фиксирует ошибку обновления, не трогая текущий сертификат.
// Старый сертификат продолжает обслуживать соединения до истечения срока.
func (h *Holder) SetError(err error) {
	h.lastErrMu.Lock()
	h.lastErr = err.Error()
	h.lastErrAt = time.Now()
	h.lastErrMu.Unlock()
}

func (h *Holder) clearError() {
	h.lastErrMu.Lock()
	h.lastErr = ""
	h.lastErrAt = time.Time{}
	h.lastErrMu.Unlock()
}

// LastError возвращает последнюю ошибку обновления и время её возникновения.
func (h *Holder) LastError() (string, time.Time) {
	h.lastErrMu.RLock()
	defer h.lastErrMu.RUnlock()
	return h.lastErr, h.lastErrAt
}

// GetCertificate — колбэк для tls.Config. Это горячий путь: одна атомарная загрузка.
func (h *Holder) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	e := h.cur.Load()
	if e == nil {
		return nil, fmt.Errorf("certstore: для %q сертификат ещё не загружен", h.id)
	}
	return e.Cert, nil
}

// Store — реестр держателей сертификатов по идентификатору TLS-конфигурации.
type Store struct {
	mu      sync.RWMutex
	holders map[string]*Holder
}

// NewStore создаёт пустой реестр.
func NewStore() *Store {
	return &Store{holders: make(map[string]*Holder)}
}

// Holder возвращает держатель, создавая его при необходимости.
func (s *Store) Holder(id string) *Holder {
	s.mu.RLock()
	h, ok := s.holders[id]
	s.mu.RUnlock()
	if ok {
		return h
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.holders[id]; ok {
		return h
	}
	h = NewHolder(id)
	s.holders[id] = h
	return h
}

// Lookup возвращает держатель, если он существует.
func (s *Store) Lookup(id string) (*Holder, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	h, ok := s.holders[id]
	return h, ok
}

// Delete удаляет держатель.
func (s *Store) Delete(id string) {
	s.mu.Lock()
	delete(s.holders, id)
	s.mu.Unlock()
}

// IDs возвращает отсортированный список идентификаторов.
func (s *Store) IDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.holders))
	for id := range s.holders {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// All возвращает копию списка держателей.
func (s *Store) All() []*Holder {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Holder, 0, len(s.holders))
	for _, h := range s.holders {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// EntryFromPEM собирает Entry из PEM-пар сертификата и ключа.
func EntryFromPEM(certPEM, keyPEM, source string) (*Entry, error) {
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("разбор пары сертификат/ключ: %w", err)
	}
	// Разбираем лист, чтобы знать сроки действия и серийный номер.
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("разбор сертификата: %w", err)
	}
	cert.Leaf = leaf
	return &Entry{
		Cert:      &cert,
		NotAfter:  leaf.NotAfter,
		NotBefore: leaf.NotBefore,
		IssuedAt:  time.Now(),
		Source:    source,
		Serial:    leaf.SerialNumber.String(),
	}, nil
}

// GenerateSelfSigned выпускает самоподписанный сертификат.
// Нужен для лабораторных стендов, где Vault недоступен, и как аварийный запасной вариант.
func GenerateSelfSigned(commonName string, altNames []string, ipSans []string, ttl time.Duration) (certPEM, keyPEM string, err error) {
	if ttl <= 0 {
		ttl = 365 * 24 * time.Hour
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("генерация ключа: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("генерация серийного номера: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"RSctl self-signed"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		// В SAN попадают только имена, представимые в IA5String (ASCII).
		// Поле Subject.CommonName допускает UTF-8, а расширение SAN — нет:
		// имя вроде «сервер.локально» привело бы к отказу выпуска целиком.
		// Такие имена сохраняются в Subject, но в SAN не добавляются.
		DNSNames: asciiDNSNames(append([]string{commonName}, altNames...)),
	}
	for _, ip := range ipSans {
		if parsed := net.ParseIP(ip); parsed != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, parsed)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", fmt.Errorf("выпуск сертификата: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("сериализация ключа: %w", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, nil
}

// asciiDNSNames отбирает имена, пригодные для расширения SAN.
//
// Имена с символами вне ASCII отбрасываются: x509 кодирует SAN как IA5String,
// и попытка поместить туда, например, кириллицу приводит к ошибке выпуска.
// Отбрасывание отдельного имени предпочтительнее отказа выпустить сертификат:
// слушатель должен подняться, пусть и с неполным набором альтернативных имён.
func asciiDNSNames(names []string) []string {
	out := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if n == "" || seen[n] || !isASCIIPrintable(n) {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// isASCIIPrintable сообщает, состоит ли строка только из печатаемых ASCII-символов.
func isASCIIPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// TLSConfig собирает *tls.Config, отдающий сертификат из держателя.
// minVersion — "1.2" или "1.3" (пусто = 1.2), alpn — список протоколов ALPN.
func TLSConfig(h *Holder, minVersion string, alpn []string) *tls.Config {
	mv := uint16(tls.VersionTLS12)
	if minVersion == "1.3" {
		mv = tls.VersionTLS13
	}
	if len(alpn) == 0 {
		// По умолчанию согласуем HTTP/2 и HTTP/1.1 — так HTTPS-слушатель
		// автоматически обслуживает и HTTP/2.
		alpn = []string{"h2", "http/1.1"}
	}
	return &tls.Config{
		GetCertificate: h.GetCertificate,
		MinVersion:     mv,
		NextProtos:     alpn,
	}
}
