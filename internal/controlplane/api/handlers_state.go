package api

import (
	"net/http"

	"github.com/rsctl/rsctl/internal/model"
)

// ---------- Слушатели ----------

// listenerPatch — частичное изменение слушателя.
// Указатели позволяют отличить «поле не передано» от «передано нулевое значение».
type listenerPatch struct {
	Name               *string        `json:"name,omitempty"`
	BindAddr           *string        `json:"bind_addr,omitempty"`
	Port               *int           `json:"port,omitempty"`
	Enabled            *bool          `json:"enabled,omitempty"`
	TLSRef             *string        `json:"tls_ref,omitempty"`
	DefaultResponseRef *string        `json:"default_response_ref,omitempty"`
	TCPMode            *model.TCPMode `json:"tcp_mode,omitempty"`
	UDPMode            *model.UDPMode `json:"udp_mode,omitempty"`
	FixedReply         *string        `json:"fixed_reply,omitempty"`
	DropPercent        *int           `json:"drop_percent,omitempty"`
	DelayMS            *int           `json:"delay_ms,omitempty"`
	ReadTimeoutMS      *int           `json:"read_timeout_ms,omitempty"`
	WriteTimeoutMS     *int           `json:"write_timeout_ms,omitempty"`
	IdleTimeoutMS      *int           `json:"idle_timeout_ms,omitempty"`
	Proto              *model.Proto   `json:"proto,omitempty"`
}

// apply переносит заданные поля в слушатель.
func (p listenerPatch) apply(l *model.Listener) {
	if p.Name != nil {
		l.Name = *p.Name
	}
	if p.Proto != nil {
		l.Proto = *p.Proto
	}
	if p.BindAddr != nil {
		l.BindAddr = *p.BindAddr
	}
	if p.Port != nil {
		l.Port = *p.Port
	}
	if p.Enabled != nil {
		l.Enabled = *p.Enabled
	}
	if p.TLSRef != nil {
		l.TLSRef = *p.TLSRef
	}
	if p.DefaultResponseRef != nil {
		l.DefaultResponseRef = *p.DefaultResponseRef
	}
	if p.TCPMode != nil {
		l.TCPMode = *p.TCPMode
	}
	if p.UDPMode != nil {
		l.UDPMode = *p.UDPMode
	}
	if p.FixedReply != nil {
		l.FixedReply = *p.FixedReply
	}
	if p.DropPercent != nil {
		l.DropPercent = *p.DropPercent
	}
	if p.DelayMS != nil {
		l.DelayMS = *p.DelayMS
	}
	if p.ReadTimeoutMS != nil {
		l.ReadTimeoutMS = *p.ReadTimeoutMS
	}
	if p.WriteTimeoutMS != nil {
		l.WriteTimeoutMS = *p.WriteTimeoutMS
	}
	if p.IdleTimeoutMS != nil {
		l.IdleTimeoutMS = *p.IdleTimeoutMS
	}
}

func (s *Server) handleListListeners(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, s.eng.Listeners())
}

func (s *Server) handleGetListener(w http.ResponseWriter, r *http.Request, p *principal) {
	v, err := s.eng.GetListener(r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleCreateListener(w http.ResponseWriter, r *http.Request, p *principal) {
	var l model.Listener
	if !s.decode(w, r, &l) {
		return
	}
	err := s.eng.CreateListener(r.Context(), &l)
	s.record(r, p, "listener.create", l.ID, err, string(l.Proto)+" "+l.Addr())
	if err != nil {
		s.fail(w, err)
		return
	}
	v, _ := s.eng.GetListener(l.ID)
	s.writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handlePatchListener(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	var patch listenerPatch
	if !s.decode(w, r, &patch) {
		return
	}
	err := s.eng.UpdateListener(r.Context(), id, patch.apply)
	s.record(r, p, "listener.update", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	v, _ := s.eng.GetListener(id)
	s.writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleDeleteListener(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	err := s.eng.DeleteListener(r.Context(), id)
	s.record(r, p, "listener.delete", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "удалён"})
}

func (s *Server) handleEnableListener(w http.ResponseWriter, r *http.Request, p *principal) {
	s.setListenerEnabled(w, r, p, true)
}

func (s *Server) handleDisableListener(w http.ResponseWriter, r *http.Request, p *principal) {
	s.setListenerEnabled(w, r, p, false)
}

func (s *Server) setListenerEnabled(w http.ResponseWriter, r *http.Request, p *principal, enabled bool) {
	id := r.PathValue("id")
	action := "listener.disable"
	if enabled {
		action = "listener.enable"
	}
	err := s.eng.SetListenerEnabled(r.Context(), id, enabled)
	s.record(r, p, action, id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	v, _ := s.eng.GetListener(id)
	s.writeJSON(w, http.StatusOK, v)
}

// ---------- Маршруты ----------

type routePatch struct {
	ListenerID  *string          `json:"listener_id,omitempty"`
	Method      *string          `json:"method,omitempty"`
	Path        *string          `json:"path,omitempty"`
	MatchType   *model.MatchType `json:"match_type,omitempty"`
	ResponseRef *string          `json:"response_ref,omitempty"`
	Priority    *int             `json:"priority,omitempty"`
	Enabled     *bool            `json:"enabled,omitempty"`
}

func (p routePatch) apply(r *model.Route) {
	if p.ListenerID != nil {
		r.ListenerID = *p.ListenerID
	}
	if p.Method != nil {
		r.Method = *p.Method
	}
	if p.Path != nil {
		r.Path = *p.Path
	}
	if p.MatchType != nil {
		r.MatchType = *p.MatchType
	}
	if p.ResponseRef != nil {
		r.ResponseRef = *p.ResponseRef
	}
	if p.Priority != nil {
		r.Priority = *p.Priority
	}
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
}

func (s *Server) handleListRoutes(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, s.eng.Routes())
}

func (s *Server) handleGetRoute(w http.ResponseWriter, r *http.Request, p *principal) {
	rt, err := s.eng.GetRoute(r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, rt)
}

func (s *Server) handleCreateRoute(w http.ResponseWriter, r *http.Request, p *principal) {
	var rt model.Route
	if !s.decode(w, r, &rt) {
		return
	}
	err := s.eng.CreateRoute(r.Context(), &rt)
	s.record(r, p, "route.create", rt.ID, err, rt.Path)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusCreated, rt)
}

func (s *Server) handlePatchRoute(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	var patch routePatch
	if !s.decode(w, r, &patch) {
		return
	}
	err := s.eng.UpdateRoute(r.Context(), id, patch.apply)
	s.record(r, p, "route.update", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	rt, _ := s.eng.GetRoute(id)
	s.writeJSON(w, http.StatusOK, rt)
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	err := s.eng.DeleteRoute(r.Context(), id)
	s.record(r, p, "route.delete", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "удалён"})
}

// ---------- Ответы ----------

type responsePatch struct {
	Name          *string         `json:"name,omitempty"`
	StatusCode    *int            `json:"status_code,omitempty"`
	ContentType   *string         `json:"content_type,omitempty"`
	Headers       *[]model.Header `json:"headers,omitempty"`
	Body          *model.Body     `json:"body,omitempty"`
	DelayMS       *int            `json:"delay_ms,omitempty"`
	DelayJitterMS *int            `json:"delay_jitter_ms,omitempty"`
}

func (p responsePatch) apply(r *model.Response) {
	if p.Name != nil {
		r.Name = *p.Name
	}
	if p.StatusCode != nil {
		r.StatusCode = *p.StatusCode
	}
	if p.ContentType != nil {
		r.ContentType = *p.ContentType
	}
	if p.Headers != nil {
		r.Headers = *p.Headers
	}
	if p.Body != nil {
		r.Body = *p.Body
	}
	if p.DelayMS != nil {
		r.DelayMS = *p.DelayMS
	}
	if p.DelayJitterMS != nil {
		r.DelayJitterMS = *p.DelayJitterMS
	}
}

func (s *Server) handleListResponses(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, s.eng.Responses())
}

func (s *Server) handleGetResponse(w http.ResponseWriter, r *http.Request, p *principal) {
	resp, err := s.eng.GetResponse(r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateResponse(w http.ResponseWriter, r *http.Request, p *principal) {
	var resp model.Response
	if !s.decode(w, r, &resp) {
		return
	}
	err := s.eng.CreateResponse(r.Context(), &resp)
	s.record(r, p, "response.create", resp.ID, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handlePatchResponse(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	var patch responsePatch
	if !s.decode(w, r, &patch) {
		return
	}
	err := s.eng.UpdateResponse(r.Context(), id, patch.apply)
	s.record(r, p, "response.update", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	resp, _ := s.eng.GetResponse(id)
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteResponse(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	err := s.eng.DeleteResponse(r.Context(), id)
	s.record(r, p, "response.delete", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "удалён"})
}

// setBodyRequest — быстрая подмена содержимого ответа.
type setBodyRequest struct {
	Body        model.Body `json:"body"`
	ContentType string     `json:"content_type,omitempty"`
}

func (s *Server) handleSetResponseBody(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	var req setBodyRequest
	if !s.decode(w, r, &req) {
		return
	}
	if req.Body.Mode == "" {
		req.Body.Mode = model.BodyInline
	}
	err := s.eng.SetResponseBody(r.Context(), id, req.Body, req.ContentType)
	s.record(r, p, "response.set_body", id, err, string(req.Body.Mode))
	if err != nil {
		s.fail(w, err)
		return
	}
	resp, _ := s.eng.GetResponse(id)
	s.writeJSON(w, http.StatusOK, resp)
}

// ---------- TLS ----------

type tlsPatch struct {
	Name        *string          `json:"name,omitempty"`
	Source      *model.TLSSource `json:"source,omitempty"`
	CertPEM     *string          `json:"cert_pem,omitempty"`
	KeyPEM      *string          `json:"key_pem,omitempty"`
	VaultKVPath *string          `json:"vault_kv_path,omitempty"`
	CommonName  *string          `json:"common_name,omitempty"`
	AltNames    *[]string        `json:"alt_names,omitempty"`
	IPSans      *[]string        `json:"ip_sans,omitempty"`
	TTL         *string          `json:"ttl,omitempty"`
	MinVersion  *string          `json:"min_version,omitempty"`
	ALPN        *[]string        `json:"alpn,omitempty"`
}

func (p tlsPatch) apply(t *model.TLSConfig) {
	if p.Name != nil {
		t.Name = *p.Name
	}
	if p.Source != nil {
		t.Source = *p.Source
	}
	if p.CertPEM != nil {
		t.CertPEM = *p.CertPEM
	}
	if p.KeyPEM != nil {
		t.KeyPEM = *p.KeyPEM
	}
	if p.VaultKVPath != nil {
		t.VaultKVPath = *p.VaultKVPath
	}
	if p.CommonName != nil {
		t.CommonName = *p.CommonName
	}
	if p.AltNames != nil {
		t.AltNames = *p.AltNames
	}
	if p.IPSans != nil {
		t.IPSans = *p.IPSans
	}
	if p.TTL != nil {
		t.TTL = *p.TTL
	}
	if p.MinVersion != nil {
		t.MinVersion = *p.MinVersion
	}
	if p.ALPN != nil {
		t.ALPN = *p.ALPN
	}
}

// tlsView — TLS-конфигурация вместе с состоянием текущего сертификата.
type tlsView struct {
	*model.TLSConfig
	HasCert   bool   `json:"has_cert"`
	Serial    string `json:"serial,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	TTLSec    int64  `json:"ttl_seconds"`
	Rotations int64  `json:"rotations"`
	CertFrom  string `json:"cert_source,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

func (s *Server) handleListTLS(w http.ResponseWriter, r *http.Request, p *principal) {
	cfgs := s.eng.TLSConfigs()
	out := make([]tlsView, 0, len(cfgs))
	for _, c := range cfgs {
		v := tlsView{TLSConfig: c}
		if h, ok := s.eng.Certs().Lookup(c.ID); ok {
			if cur := h.Current(); cur != nil {
				v.HasCert = true
				v.Serial = cur.Serial
				v.NotAfter = cur.NotAfter.Format("2006-01-02T15:04:05Z07:00")
				v.TTLSec = int64(timeUntilSeconds(cur.NotAfter))
				v.CertFrom = cur.Source
			}
			v.Rotations = h.Rotations()
			if msg, _ := h.LastError(); msg != "" {
				v.LastError = msg
			}
		}
		out = append(out, v)
	}
	s.writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateTLS(w http.ResponseWriter, r *http.Request, p *principal) {
	var t model.TLSConfig
	if !s.decode(w, r, &t) {
		return
	}
	err := s.eng.CreateTLS(r.Context(), &t)
	// В журнал аудита попадает только источник и имя — материал ключа не логируется.
	s.record(r, p, "tls.create", t.ID, err, string(t.Source))
	if err != nil {
		s.fail(w, err)
		return
	}
	t.CertPEM, t.KeyPEM = "", ""
	s.writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handlePatchTLS(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	var patch tlsPatch
	if !s.decode(w, r, &patch) {
		return
	}
	err := s.eng.UpdateTLS(r.Context(), id, patch.apply)
	s.record(r, p, "tls.update", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "обновлено"})
}

func (s *Server) handleDeleteTLS(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	err := s.eng.DeleteTLS(r.Context(), id)
	s.record(r, p, "tls.delete", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "удалено"})
}

func (s *Server) handleRotateTLS(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	err := s.eng.RotateTLS(r.Context(), id)
	s.record(r, p, "tls.rotate", id, err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "сертификат перевыпущен"})
}

// ---------- Управление «здоровьем» ----------

func (s *Server) handleGetHealth(w http.ResponseWriter, r *http.Request, p *principal) {
	s.writeJSON(w, http.StatusOK, s.eng.Health())
}

type readyRequest struct {
	Ready bool `json:"ready"`
}

func (s *Server) handleSetReady(w http.ResponseWriter, r *http.Request, p *principal) {
	var req readyRequest
	if !s.decode(w, r, &req) {
		return
	}
	err := s.eng.SetHealth(r.Context(), func(h *model.HealthState) { h.Ready = req.Ready })
	detail := "готов"
	if !req.Ready {
		detail = "не готов"
	}
	s.record(r, p, "health.ready", "", err, detail)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, s.eng.Health())
}

type degradeRequest struct {
	ExtraLatencyMS *int     `json:"extra_latency_ms,omitempty"`
	ErrorRate      *float64 `json:"error_rate,omitempty"`
	ErrorStatus    *int     `json:"error_status,omitempty"`
	// Routes ограничивает деградацию перечисленными маршрутами.
	// Пустой непустой список сбрасывает ограничение: передать нужно
	// именно [], а отсутствие поля оставляет прежнее значение.
	Routes *[]string `json:"routes,omitempty"`
	// Agent — строка, которую отдаёт порт агента: ready, drain, maint,
	// 50%, maxconn:30. Меняется на лету — в этом весь смысл агента.
	Agent *string `json:"agent,omitempty"`
}

func (s *Server) handleSetDegrade(w http.ResponseWriter, r *http.Request, p *principal) {
	var req degradeRequest
	if !s.decode(w, r, &req) {
		return
	}
	err := s.eng.SetHealth(r.Context(), func(h *model.HealthState) {
		if req.ExtraLatencyMS != nil {
			h.ExtraLatencyMS = *req.ExtraLatencyMS
		}
		if req.ErrorRate != nil {
			h.ErrorRate = *req.ErrorRate
		}
		if req.ErrorStatus != nil {
			h.ErrorStatus = *req.ErrorStatus
		}
		if req.Routes != nil {
			h.Routes = append([]string(nil), (*req.Routes)...)
		}
		if req.Agent != nil {
			h.Agent = *req.Agent
		}
	})
	s.record(r, p, "health.degrade", "", err, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, s.eng.Health())
}
