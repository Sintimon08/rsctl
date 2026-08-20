// Package auth реализует доступ к управляющей плоскости: сессии веб-панели,
// защиту от подбора пароля и ограничение частоты управляющих вызовов.
//
// Разделение способов доступа намеренное: веб-панель работает по сессии в
// защищённой cookie с проверкой CSRF, а программный доступ — по bearer-токену.
// Токен не даёт войти в панель, сессия не подходит для API-клиента.
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

// Session — активная сессия администратора.
type Session struct {
	ID        string    `json:"-"`
	Username  string    `json:"username"`
	CSRF      string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Expired сообщает, истекла ли сессия.
func (s *Session) Expired() bool { return time.Now().After(s.ExpiresAt) }

// SessionStore хранит активные сессии в памяти.
//
// Хранение в памяти выбрано сознательно: перезапуск сервиса должен
// аннулировать все сессии, а сам сервис — оставаться бесстоковым на диске.
type SessionStore struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	ttl      time.Duration
}

// NewSessionStore создаёт хранилище сессий.
func NewSessionStore(ttl time.Duration) *SessionStore {
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	return &SessionStore{sessions: map[string]*Session{}, ttl: ttl}
}

// Create заводит новую сессию.
func (s *SessionStore) Create(username string) (*Session, error) {
	id, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken(24)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	sess := &Session{
		ID:        id,
		Username:  username,
		CSRF:      csrf,
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}
	s.mu.Lock()
	s.sessions[id] = sess
	s.mu.Unlock()
	return sess, nil
}

// Get возвращает действующую сессию по идентификатору.
func (s *SessionStore) Get(id string) (*Session, bool) {
	if id == "" {
		return nil, false
	}
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if sess.Expired() {
		s.Delete(id)
		return nil, false
	}
	return sess, true
}

// Delete удаляет сессию.
func (s *SessionStore) Delete(id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}

// DeleteAll удаляет все сессии. Используется при смене учётных данных.
func (s *SessionStore) DeleteAll() {
	s.mu.Lock()
	s.sessions = map[string]*Session{}
	s.mu.Unlock()
}

// Count возвращает число активных сессий.
func (s *SessionStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// StartCleanup запускает периодическую очистку истёкших сессий.
func (s *SessionStore) StartCleanup(done <-chan struct{}) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				now := time.Now()
				s.mu.Lock()
				for id, sess := range s.sessions {
					if now.After(sess.ExpiresAt) {
						delete(s.sessions, id)
					}
				}
				s.mu.Unlock()
			}
		}
	}()
}

// loginRecord — состояние попыток входа с одного источника.
type loginRecord struct {
	failures    int
	blockedTill time.Time
}

// bucket — окно счётчика частоты запросов.
type bucket struct {
	count      int
	windowFrom time.Time
}

// Guard объединяет защиту от подбора пароля и ограничение частоты вызовов.
type Guard struct {
	mu sync.Mutex

	logins      map[string]*loginRecord
	maxFailures int
	lockout     time.Duration

	buckets   map[string]*bucket
	rateLimit int
}

// NewGuard создаёт защиту доступа.
// maxFailures ≤ 0 отключает блокировку, rateLimitPerMin ≤ 0 — ограничение частоты.
func NewGuard(maxFailures int, lockout time.Duration, rateLimitPerMin int) *Guard {
	return &Guard{
		logins:      map[string]*loginRecord{},
		buckets:     map[string]*bucket{},
		maxFailures: maxFailures,
		lockout:     lockout,
		rateLimit:   rateLimitPerMin,
	}
}

// LoginBlocked сообщает, заблокирован ли источник, и сколько осталось ждать.
func (g *Guard) LoginBlocked(key string) (bool, time.Duration) {
	if g.maxFailures <= 0 {
		return false, 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.logins[key]
	if !ok {
		return false, 0
	}
	if time.Now().Before(rec.blockedTill) {
		return true, time.Until(rec.blockedTill)
	}
	return false, 0
}

// RecordLoginFailure учитывает неудачную попытку входа.
func (g *Guard) RecordLoginFailure(key string) {
	if g.maxFailures <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.logins[key]
	if !ok {
		rec = &loginRecord{}
		g.logins[key] = rec
	}
	rec.failures++
	if rec.failures >= g.maxFailures {
		rec.blockedTill = time.Now().Add(g.lockout)
		rec.failures = 0
	}
}

// RecordLoginSuccess сбрасывает счётчик неудач.
func (g *Guard) RecordLoginSuccess(key string) {
	g.mu.Lock()
	delete(g.logins, key)
	g.mu.Unlock()
}

// AllowRequest проверяет ограничение частоты управляющих вызовов.
//
// Реализовано простым окном в одну минуту: для управляющей плоскости, где
// обращений единицы в секунду, этого достаточно, а стоимость — один мьютекс
// на вызов, что на data-plane никак не влияет.
func (g *Guard) AllowRequest(key string) bool {
	if g.rateLimit <= 0 {
		return true
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.buckets[key]
	if !ok || now.Sub(b.windowFrom) >= time.Minute {
		g.buckets[key] = &bucket{count: 1, windowFrom: now}
		return true
	}
	if b.count >= g.rateLimit {
		return false
	}
	b.count++
	return true
}

// StartCleanup запускает периодическую очистку устаревших записей.
func (g *Guard) StartCleanup(done <-chan struct{}) {
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				now := time.Now()
				g.mu.Lock()
				for k, rec := range g.logins {
					if rec.failures == 0 && now.After(rec.blockedTill) {
						delete(g.logins, k)
					}
				}
				for k, b := range g.buckets {
					if now.Sub(b.windowFrom) >= 2*time.Minute {
						delete(g.buckets, k)
					}
				}
				g.mu.Unlock()
			}
		}
	}()
}

// ClientKey возвращает ключ источника запроса для счётчиков.
// Используется адрес соединения: заголовкам вроде X-Forwarded-For доверять
// нельзя, так как их подделывает сам клиент.
func ClientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// randomToken генерирует случайную строку заданной длины в байтах.
func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("генерация случайного значения: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// SessionCookieName — имя cookie сессии.
const SessionCookieName = "rsctl_session"

// SetSessionCookie устанавливает cookie сессии.
//
// HttpOnly закрывает доступ из скриптов, SameSite=Strict защищает от
// межсайтовых запросов, Secure выставляется, когда панель работает по HTTPS.
func SetSessionCookie(w http.ResponseWriter, sess *Session, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		Expires:  sess.ExpiresAt,
	})
}

// ClearSessionCookie удаляет cookie сессии.
func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}
