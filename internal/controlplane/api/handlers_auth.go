package api

import (
	"fmt"
	"net/http"
	"time"

	"github.com/rsctl/rsctl/internal/controlplane/auth"
	"github.com/rsctl/rsctl/internal/store"
)

// loginRequest — тело запроса на вход в панель.
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// sessionResponse — сведения о текущей сессии.
//
// CSRF-токен возвращается в теле, а не в cookie: скрипт панели читает его
// отсюда и подставляет в заголовок изменяющих запросов.
type sessionResponse struct {
	Authenticated bool      `json:"authenticated"`
	Username      string    `json:"username,omitempty"`
	CSRFToken     string    `json:"csrf_token,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
}

// handleLogin выполняет вход администратора в панель.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	key := auth.ClientKey(r)

	if blocked, wait := s.guard.LoginBlocked(key); blocked {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(wait.Seconds())+1))
		s.writeError(w, http.StatusTooManyRequests,
			fmt.Sprintf("слишком много неудачных попыток входа, повторите через %s", wait.Round(time.Second)))
		return
	}

	var req loginRequest
	if !s.decode(w, r, &req) {
		return
	}

	if !s.eng.HasAdminCredentials() {
		s.writeError(w, http.StatusServiceUnavailable,
			"учётные данные администратора не заданы: задайте admin.password_hash в конфигурации, "+
				"переменную RSCTL_ADMIN_PASSWORD или секрет в Vault")
		return
	}

	if !s.eng.VerifyAdminPassword(req.Username, req.Password) {
		s.guard.RecordLoginFailure(key)
		s.eng.Audit().Record(store.AuditEntry{
			Actor: req.Username, Remote: key, Action: "login",
			Result: "error", Detail: "неверные учётные данные",
		})
		// Одинаковый ответ для неизвестного пользователя и неверного пароля:
		// иначе перебор позволил бы выяснить существование учётной записи.
		s.writeError(w, http.StatusUnauthorized, "неверное имя пользователя или пароль")
		return
	}

	s.guard.RecordLoginSuccess(key)
	sess, err := s.sessions.Create(req.Username)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "не удалось создать сессию")
		return
	}
	auth.SetSessionCookie(w, sess, s.secure)

	s.eng.Audit().Record(store.AuditEntry{
		Actor: req.Username, Remote: key, Action: "login", Result: "ok",
	})
	s.writeJSON(w, http.StatusOK, sessionResponse{
		Authenticated: true,
		Username:      sess.Username,
		CSRFToken:     sess.CSRF,
		ExpiresAt:     sess.ExpiresAt,
	})
}

// handleLogout завершает сессию.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		if sess, ok := s.sessions.Get(c.Value); ok {
			s.eng.Audit().Record(store.AuditEntry{
				Actor: sess.Username, Remote: auth.ClientKey(r), Action: "logout", Result: "ok",
			})
		}
		s.sessions.Delete(c.Value)
	}
	auth.ClearSessionCookie(w, s.secure)
	s.writeJSON(w, http.StatusOK, sessionResponse{Authenticated: false})
}

// handleSession сообщает состояние текущей сессии.
// Панель вызывает его при загрузке, чтобы понять, нужен ли вход.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(auth.SessionCookieName)
	if err != nil {
		s.writeJSON(w, http.StatusOK, sessionResponse{Authenticated: false})
		return
	}
	sess, ok := s.sessions.Get(c.Value)
	if !ok {
		s.writeJSON(w, http.StatusOK, sessionResponse{Authenticated: false})
		return
	}
	s.writeJSON(w, http.StatusOK, sessionResponse{
		Authenticated: true,
		Username:      sess.Username,
		CSRFToken:     sess.CSRF,
		ExpiresAt:     sess.ExpiresAt,
	})
}
