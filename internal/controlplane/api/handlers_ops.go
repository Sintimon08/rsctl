package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/rsctl/rsctl/internal/config"
	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
)

// timeUntilSeconds возвращает число секунд до момента t, но не меньше нуля.
func timeUntilSeconds(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	d := int64(time.Until(t).Seconds())
	if d < 0 {
		return 0
	}
	return d
}

// ---------- Vault ----------

// handleVaultStatus возвращает состояние интеграции с Vault.
// Значения секретов сюда не попадают — только метаданные.
func (s *Server) handleVaultStatus(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, s.eng.Vault().Status())
}

// handleVaultLeases возвращает сведения об арендах (выпущенных сертификатах).
func (s *Server) handleVaultLeases(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, s.eng.Vault().Status().Leases)
}

// handleVaultRefresh инициирует немедленное перечитывание секретов.
func (s *Server) handleVaultRefresh(w http.ResponseWriter, r *http.Request, p *principal) {
	st := s.eng.Vault().Status()
	if !st.Enabled {
		s.writeError(w, http.StatusConflict, "интеграция с Vault выключена в конфигурации")
		return
	}
	s.eng.Vault().Refresh()
	s.record(r, p, "vault.refresh", "", nil, "")
	// Чтение выполняется в фоне, поэтому отвечаем «принято».
	s.writeJSON(w, http.StatusAccepted, map[string]string{
		"status": "запрошено перечитывание секретов; результат смотрите в /api/v1/vault/status",
	})
}

// handleVaultReauth инициирует повторный вход в Vault.
func (s *Server) handleVaultReauth(w http.ResponseWriter, r *http.Request, p *principal) {
	st := s.eng.Vault().Status()
	if !st.Enabled {
		s.writeError(w, http.StatusConflict, "интеграция с Vault выключена в конфигурации")
		return
	}
	s.eng.Vault().TriggerReauth()
	s.record(r, p, "vault.reauth", "", nil, "")
	s.writeJSON(w, http.StatusAccepted, map[string]string{
		"status": "запрошена повторная аутентификация; результат смотрите в /api/v1/vault/status",
	})
}

// ---------- Статистика ----------

// statsResponse — сводная статистика сервера.
type statsResponse struct {
	UptimeSeconds int64                 `json:"uptime_seconds"`
	RPS           int64                 `json:"rps"`
	ErrorsPerSec  int64                 `json:"errors_per_sec"`
	Global        metrics.StatsSnapshot `json:"global"`
	// HealthChecks — счётчики запросов к проверкам здоровья, отдельно от
	// боевых: их делает балансировщик, а не генератор, и в общем счётчике
	// они выглядели бы как расхождение при сверке.
	HealthChecks metrics.StatsSnapshot            `json:"health_checks"`
	Listeners    map[string]metrics.StatsSnapshot `json:"listeners"`
	Routes       map[string]metrics.StatsSnapshot `json:"routes"`
	Health       model.HealthState                `json:"health"`
	VaultState   string                           `json:"vault_state"`
	OpenPorts    []portInfo                       `json:"open_ports"`
}

// portInfo — краткое описание открытого порта для дашборда.
type portInfo struct {
	ListenerID string `json:"listener_id"`
	Proto      string `json:"proto"`
	Address    string `json:"address"`
	Running    bool   `json:"running"`
	Enabled    bool   `json:"enabled"`
	Requests   int64  `json:"requests"`
	Active     int64  `json:"active_conns"`
}

// buildStats собирает сводку статистики.
func (s *Server) buildStats() statsResponse {
	reg := s.eng.Metrics()
	out := statsResponse{
		UptimeSeconds: int64(time.Since(s.eng.StartedAt()).Seconds()),
		RPS:           reg.RPS(),
		ErrorsPerSec:  reg.ErrorsPerSec(),
		Global:        reg.Global.Snapshot(),
		HealthChecks:  reg.Health.Snapshot(),
		Listeners:     map[string]metrics.StatsSnapshot{},
		Routes:        map[string]metrics.StatsSnapshot{},
		Health:        s.eng.Health(),
		VaultState:    string(s.eng.Vault().Status().State),
	}
	for _, id := range reg.ListenerIDs() {
		out.Listeners[id] = reg.Listener(id).Snapshot()
	}
	for _, id := range reg.RouteIDs() {
		out.Routes[id] = reg.Route(id).Snapshot()
	}
	for _, l := range s.eng.Listeners() {
		st := out.Listeners[l.ID]
		out.OpenPorts = append(out.OpenPorts, portInfo{
			ListenerID: l.ID,
			Proto:      string(l.Proto),
			Address:    l.Address,
			Running:    l.Running,
			Enabled:    l.Enabled,
			Requests:   st.Requests,
			Active:     st.ActiveConns,
		})
	}
	return out
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, s.buildStats())
}

func (s *Server) handleListenerStats(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	if _, err := s.eng.GetListener(id); err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, s.eng.Metrics().Listener(id).Snapshot())
}

func (s *Server) handleRecentRequests(w http.ResponseWriter, r *http.Request, p *principal) {
	n := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			n = parsed
		}
	}
	s.writeJSON(w, http.StatusOK, s.eng.RequestLog().Recent(n))
}

func (s *Server) handleResetStats(w http.ResponseWriter, r *http.Request, p *principal) {
	s.eng.ResetStats()
	s.record(r, p, "stats.reset", "", nil, "")
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "счётчики обнулены"})
}

// streamPayload — кадр потока живой статистики.
type streamPayload struct {
	Stats   statsResponse `json:"stats"`
	History any           `json:"history"`
	Vault   any           `json:"vault"`
	Time    time.Time     `json:"time"`
}

// handleStatsStream отдаёт живую статистику по протоколу Server-Sent Events.
//
// SSE выбран вместо WebSocket намеренно: поток односторонний (сервер → панель),
// а SSE обходится средствами стандартной библиотеки, не добавляя зависимостей
// и не требуя обработки рукопожатия и пинг-понга.
func (s *Server) handleStatsStream(w http.ResponseWriter, r *http.Request, p *principal) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.writeError(w, http.StatusInternalServerError, "потоковая передача не поддерживается")
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	// Отключаем буферизацию на промежуточных прокси.
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	interval := time.Second
	if v := r.URL.Query().Get("interval_ms"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms >= 200 && ms <= 60000 {
			interval = time.Duration(ms) * time.Millisecond
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	send := func() bool {
		payload := streamPayload{
			Stats:   s.buildStats(),
			History: s.eng.Metrics().History(120),
			Vault:   s.eng.Vault().Status(),
			Time:    time.Now(),
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	// Первый кадр отправляется немедленно, чтобы панель не ждала целый интервал.
	if !send() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if !send() {
				return
			}
		}
	}
}

// ---------- Конфигурация и аудит ----------

// configResponse — экспорт конфигурации и состояния.
type configResponse struct {
	Config *config.Config `json:"config"`
	State  model.Snapshot `json:"state"`
}

// handleGetConfig возвращает конфигурацию без секретов и текущее состояние.
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, configResponse{
		// Redacted вырезает хэш пароля, хэши токенов и материал ключей.
		Config: s.eng.Config().Redacted(),
		State:  s.eng.Snapshot(),
	})
}

// handlePutConfig применяет состояние целиком.
func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request, p *principal) {
	var snap model.Snapshot
	if !s.decode(w, r, &snap) {
		return
	}
	err := s.eng.ApplySnapshot(r.Context(), snap)
	s.record(r, p, "config.apply", "", err,
		fmt.Sprintf("слушателей: %d, маршрутов: %d, ответов: %d",
			len(snap.Listeners), len(snap.Routes), len(snap.Responses)))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, s.eng.Snapshot())
}

// saveRequest — параметры сохранения конфигурации.
type saveRequest struct {
	Path string `json:"path,omitempty"`
}

// handleSaveConfig сохраняет текущее состояние в файл конфигурации.
func (s *Server) handleSaveConfig(w http.ResponseWriter, r *http.Request, p *principal) {
	var req saveRequest
	// Тело необязательно.
	if r.ContentLength > 0 {
		if !s.decode(w, r, &req) {
			return
		}
	}
	path := req.Path
	if path == "" {
		path = s.eng.Config().Path()
	}
	if path == "" {
		s.writeError(w, http.StatusBadRequest,
			"путь для сохранения не задан: сервис запущен без файла конфигурации, укажите path в теле запроса")
		return
	}
	err := s.eng.SaveConfig(path)
	s.record(r, p, "config.save", path, err, "")
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{
		"status": "сохранено",
		"path":   path,
		"note":   "секреты в файл не записаны",
	})
}

// handleAudit возвращает журнал управляющих действий.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, p *principal) {
	n := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			n = parsed
		}
	}
	s.writeJSON(w, http.StatusOK, s.eng.Audit().Recent(n))
}
