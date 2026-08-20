// Package api реализует управляющий REST-интерфейс и обслуживает админ-панель.
//
// Ключевой принцип: панель является обычным клиентом этого же API. Никаких
// «скрытых» операций, доступных только из интерфейса, не существует — что
// можно сделать мышкой, то можно сделать и вызовом API, и наоборот.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/rsctl/rsctl/internal/controlplane/auth"
	"github.com/rsctl/rsctl/internal/engine"
	"github.com/rsctl/rsctl/internal/store"
)

// Version — версия сервиса, подставляется при сборке.
var Version = "dev"

// Server обслуживает управляющую плоскость.
type Server struct {
	eng      *engine.Engine
	log      *slog.Logger
	sessions *auth.SessionStore
	guard    *auth.Guard
	ui       http.Handler
	secure   bool

	mux *http.ServeMux
}

// Options — параметры создания управляющего сервера.
type Options struct {
	Engine *engine.Engine
	Log    *slog.Logger
	// Secure сообщает, работает ли управляющая плоскость по HTTPS.
	// От этого зависит флаг Secure у cookie сессии.
	Secure bool
	// UI — обработчик статики админ-панели.
	UI http.Handler
}

// New создаёт управляющий сервер и регистрирует маршруты.
func New(o Options) *Server {
	cfg := o.Engine.Config()
	log := o.Log
	if log == nil {
		log = slog.Default()
	}

	s := &Server{
		eng:      o.Engine,
		log:      log,
		sessions: auth.NewSessionStore(cfg.Admin.SessionTTLDuration()),
		guard: auth.NewGuard(
			cfg.Admin.MaxLoginAttempts,
			cfg.Admin.LockoutDurationParsed(),
			cfg.Admin.APIRateLimitPerMin,
		),
		ui:     o.UI,
		secure: o.Secure,
		mux:    http.NewServeMux(),
	}
	s.routes()
	return s
}

// Sessions возвращает хранилище сессий (нужно для фоновой очистки).
func (s *Server) Sessions() *auth.SessionStore { return s.sessions }

// Guard возвращает защиту доступа (нужна для фоновой очистки).
func (s *Server) Guard() *auth.Guard { return s.guard }

// Handler возвращает готовый обработчик управляющей плоскости.
func (s *Server) Handler() http.Handler {
	return s.withCommon(s.mux)
}

// routes регистрирует все маршруты управляющего интерфейса.
func (s *Server) routes() {
	m := s.mux

	// --- Открытые эндпоинты ---
	m.HandleFunc("GET /healthz", s.handleControlHealth)
	m.HandleFunc("GET /api/v1/version", s.handleVersion)
	m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	m.HandleFunc("GET /api/v1/auth/session", s.handleSession)

	// --- Слушатели ---
	m.Handle("GET /api/v1/listeners", s.auth(s.handleListListeners))
	m.Handle("POST /api/v1/listeners", s.authWrite(s.handleCreateListener))
	m.Handle("GET /api/v1/listeners/{id}", s.auth(s.handleGetListener))
	m.Handle("PATCH /api/v1/listeners/{id}", s.authWrite(s.handlePatchListener))
	m.Handle("DELETE /api/v1/listeners/{id}", s.authWrite(s.handleDeleteListener))
	m.Handle("POST /api/v1/listeners/{id}/enable", s.authWrite(s.handleEnableListener))
	m.Handle("POST /api/v1/listeners/{id}/disable", s.authWrite(s.handleDisableListener))

	// --- Маршруты ---
	m.Handle("GET /api/v1/routes", s.auth(s.handleListRoutes))
	m.Handle("POST /api/v1/routes", s.authWrite(s.handleCreateRoute))
	m.Handle("GET /api/v1/routes/{id}", s.auth(s.handleGetRoute))
	m.Handle("PATCH /api/v1/routes/{id}", s.authWrite(s.handlePatchRoute))
	m.Handle("DELETE /api/v1/routes/{id}", s.authWrite(s.handleDeleteRoute))

	// --- Ответы ---
	m.Handle("GET /api/v1/responses", s.auth(s.handleListResponses))
	m.Handle("POST /api/v1/responses", s.authWrite(s.handleCreateResponse))
	m.Handle("GET /api/v1/responses/{id}", s.auth(s.handleGetResponse))
	m.Handle("PATCH /api/v1/responses/{id}", s.authWrite(s.handlePatchResponse))
	m.Handle("DELETE /api/v1/responses/{id}", s.authWrite(s.handleDeleteResponse))
	m.Handle("PUT /api/v1/responses/{id}/body", s.authWrite(s.handleSetResponseBody))

	// --- TLS ---
	m.Handle("GET /api/v1/tls", s.auth(s.handleListTLS))
	m.Handle("POST /api/v1/tls", s.authWrite(s.handleCreateTLS))
	m.Handle("PATCH /api/v1/tls/{id}", s.authWrite(s.handlePatchTLS))
	m.Handle("DELETE /api/v1/tls/{id}", s.authWrite(s.handleDeleteTLS))
	m.Handle("POST /api/v1/tls/{id}/rotate", s.authWrite(s.handleRotateTLS))

	// --- Vault ---
	m.Handle("GET /api/v1/vault/status", s.auth(s.handleVaultStatus))
	m.Handle("GET /api/v1/vault/leases", s.auth(s.handleVaultLeases))
	m.Handle("POST /api/v1/vault/refresh", s.authWrite(s.handleVaultRefresh))
	m.Handle("POST /api/v1/vault/reauth", s.authWrite(s.handleVaultReauth))

	// --- Управление «здоровьем» ---
	m.Handle("GET /api/v1/health", s.auth(s.handleGetHealth))
	m.Handle("POST /api/v1/health/ready", s.authWrite(s.handleSetReady))
	m.Handle("POST /api/v1/health/degrade", s.authWrite(s.handleSetDegrade))

	// --- Статистика ---
	m.Handle("GET /api/v1/stats", s.auth(s.handleStats))
	m.Handle("GET /api/v1/stats/listeners/{id}", s.auth(s.handleListenerStats))
	m.Handle("GET /api/v1/stats/requests", s.auth(s.handleRecentRequests))
	m.Handle("GET /api/v1/stats/stream", s.auth(s.handleStatsStream))
	m.Handle("POST /api/v1/stats/reset", s.authWrite(s.handleResetStats))

	// --- Конфигурация и обслуживание ---
	m.Handle("GET /api/v1/config", s.auth(s.handleGetConfig))
	m.Handle("PUT /api/v1/config", s.authWrite(s.handlePutConfig))
	m.Handle("POST /api/v1/config/save", s.authWrite(s.handleSaveConfig))
	m.Handle("GET /api/v1/audit", s.auth(s.handleAudit))

	// --- Мультисервер: задел на будущее ---
	m.Handle("GET /api/v1/servers", s.auth(s.handleServersNotImplemented))
	m.Handle("POST /api/v1/servers", s.authWrite(s.handleServersNotImplemented))

	// --- Метрики Prometheus ---
	m.Handle("GET /metrics", s.auth(s.handleMetrics))

	// --- Админ-панель ---
	if s.ui != nil {
		m.Handle("GET /", s.ui)
	}
}

// withCommon добавляет общие заголовки безопасности и ограничение частоты.
func (s *Server) withCommon(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// Панель полностью самодостаточна: внешние источники запрещены.
		h.Set("Content-Security-Policy",
			"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		if s.secure {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		// Ограничение частоты применяется только к управляющим вызовам.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if !s.guard.AllowRequest(auth.ClientKey(r)) {
				w.Header().Set("Retry-After", "60")
				s.writeError(w, http.StatusTooManyRequests, "превышено ограничение частоты управляющих вызовов")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// principal описывает, кто выполняет вызов.
type principal struct {
	// Kind: "session" или "token".
	Kind    string
	Name    string
	Session *auth.Session
}

// authenticate определяет вызывающего по заголовку или cookie.
func (s *Server) authenticate(r *http.Request) (*principal, bool) {
	// 1. Bearer-токен для программного доступа.
	if h := r.Header.Get("Authorization"); h != "" {
		const prefix = "Bearer "
		if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
			token := strings.TrimSpace(h[len(prefix):])
			if s.eng.VerifyAPIToken(token) {
				return &principal{Kind: "token", Name: "api-token"}, true
			}
			return nil, false
		}
	}
	// 2. Сессия веб-панели.
	c, err := r.Cookie(auth.SessionCookieName)
	if err != nil {
		return nil, false
	}
	sess, ok := s.sessions.Get(c.Value)
	if !ok {
		return nil, false
	}
	return &principal{Kind: "session", Name: sess.Username, Session: sess}, true
}

// auth — обёртка для читающих эндпоинтов.
func (s *Server) auth(h func(http.ResponseWriter, *http.Request, *principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			s.writeError(w, http.StatusUnauthorized, "требуется аутентификация: bearer-токен или сессия панели")
			return
		}
		h(w, r, p)
	})
}

// authWrite — обёртка для изменяющих эндпоинтов: добавляет проверку CSRF.
//
// Проверка нужна только для сессий: cookie браузер отправляет автоматически,
// поэтому без дополнительного заголовка сторонний сайт мог бы выполнить
// изменяющий запрос от имени администратора. Для bearer-токена такой проблемы
// нет — заголовок Authorization браузер сам не подставляет.
func (s *Server) authWrite(h func(http.ResponseWriter, *http.Request, *principal)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			s.writeError(w, http.StatusUnauthorized, "требуется аутентификация: bearer-токен или сессия панели")
			return
		}
		if p.Kind == "session" {
			got := r.Header.Get("X-CSRF-Token")
			if got == "" || got != p.Session.CSRF {
				s.writeError(w, http.StatusForbidden, "отсутствует или неверен заголовок X-CSRF-Token")
				return
			}
		}
		h(w, r, p)
	})
}

// ---------- Вспомогательные функции ответа ----------

// writeJSON отправляет ответ в формате JSON.
func (s *Server) writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	if v == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		s.log.Debug("не удалось записать ответ", "ошибка", err)
	}
}

// errorBody — стандартное тело ошибки.
type errorBody struct {
	Error string `json:"error"`
}

// writeError отправляет ошибку в формате JSON.
func (s *Server) writeError(w http.ResponseWriter, code int, msg string) {
	s.writeJSON(w, code, errorBody{Error: msg})
}

// fail сопоставляет доменную ошибку с кодом HTTP.
func (s *Server) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, engine.ErrNotFound):
		s.writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, engine.ErrConflict):
		s.writeError(w, http.StatusConflict, err.Error())
	default:
		// Прочие ошибки — как правило, неверные входные данные или занятый порт.
		s.writeError(w, http.StatusBadRequest, err.Error())
	}
}

// decode разбирает тело запроса как JSON.
func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		s.writeError(w, http.StatusBadRequest, fmt.Sprintf("некорректное тело запроса: %v", err))
		return false
	}
	return true
}

// record добавляет запись в журнал аудита.
func (s *Server) record(r *http.Request, p *principal, action, target string, err error, detail string) {
	e := store.AuditEntry{
		Time:   time.Now(),
		Actor:  p.Name,
		Remote: auth.ClientKey(r),
		Action: action,
		Target: target,
		Result: "ok",
		Detail: detail,
	}
	if err != nil {
		e.Result = "error"
		if e.Detail != "" {
			e.Detail += "; "
		}
		e.Detail += err.Error()
	}
	s.eng.Audit().Record(e)
}

// ---------- Простейшие обработчики ----------

// handleControlHealth отвечает на проверку живости самой управляющей плоскости.
func (s *Server) handleControlHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok\n"))
}

// versionInfo — сведения о сборке и состоянии сервиса.
type versionInfo struct {
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	UptimeSec int64     `json:"uptime_seconds"`
	VaultMode string    `json:"vault_mode"`
	Warnings  []string  `json:"warnings,omitempty"`
}

// handleVersion возвращает сведения о сборке.
func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	st := s.eng.Vault().Status()
	s.writeJSON(w, http.StatusOK, versionInfo{
		Version:   Version,
		StartedAt: s.eng.StartedAt(),
		UptimeSec: int64(time.Since(s.eng.StartedAt()).Seconds()),
		VaultMode: string(st.State),
		Warnings:  s.eng.Warnings(),
	})
}

// handleServersNotImplemented — заглушка мультисерверного управления.
//
// Раздел присутствует в API и панели как задел: модель данных и маршруты уже
// определены, реализация контроллера и агентов запланирована на следующую версию.
func (s *Server) handleServersNotImplemented(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeError(w, http.StatusNotImplemented,
		"управление несколькими серверами запланировано на следующую версию: "+
			"схема API и раздел панели уже заложены, контроллер и агенты пока не реализованы")
}

// handleMetrics отдаёт метрики в формате Prometheus.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, p *principal) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if err := s.eng.Metrics().WritePrometheus(w); err != nil {
		s.log.Debug("не удалось записать метрики", "ошибка", err)
	}
}
