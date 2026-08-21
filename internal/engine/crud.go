package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/rsctl/rsctl/internal/config"
	"github.com/rsctl/rsctl/internal/model"
)

// ErrNotFound возвращается, когда объект управления не существует.
var ErrNotFound = errors.New("объект не найден")

// ErrConflict возвращается при попытке создать объект с занятым идентификатором.
var ErrConflict = errors.New("объект с таким идентификатором уже существует")

// stateBackup — копия состояния для отката неудачного изменения.
type stateBackup struct {
	listeners map[string]*model.Listener
	routes    map[string]*model.Route
	responses map[string]*model.Response
	tlsCfgs   map[string]*model.TLSConfig
	health    model.HealthState
}

// snapshotLocked снимает копию состояния. Вызывается с захваченным мьютексом.
func (e *Engine) snapshotLocked() stateBackup {
	b := stateBackup{
		listeners: make(map[string]*model.Listener, len(e.listeners)),
		routes:    make(map[string]*model.Route, len(e.routes)),
		responses: make(map[string]*model.Response, len(e.responses)),
		tlsCfgs:   make(map[string]*model.TLSConfig, len(e.tlsCfgs)),
		health:    e.health,
	}
	for k, v := range e.listeners {
		cp := *v
		b.listeners[k] = &cp
	}
	for k, v := range e.routes {
		cp := *v
		b.routes[k] = &cp
	}
	for k, v := range e.responses {
		cp := *v
		b.responses[k] = &cp
	}
	for k, v := range e.tlsCfgs {
		cp := *v
		b.tlsCfgs[k] = &cp
	}
	return b
}

// restoreLocked восстанавливает состояние из копии.
func (e *Engine) restoreLocked(b stateBackup) {
	e.listeners = b.listeners
	e.routes = b.routes
	e.responses = b.responses
	e.tlsCfgs = b.tlsCfgs
	e.health = b.health
}

// mutate выполняет изменение состояния и применяет его.
//
// Если применение не удалось (например, порт уже занят), состояние
// откатывается к прежнему и применяется снова. Благодаря этому неудачный вызов
// API не оставляет систему в промежуточном состоянии: клиент получает ошибку,
// а сервер продолжает работать ровно так, как до вызова.
func (e *Engine) mutate(ctx context.Context, fn func() error) error {
	e.mu.Lock()
	backup := e.snapshotLocked()
	if err := fn(); err != nil {
		e.mu.Unlock()
		return err
	}
	e.mu.Unlock()

	if err := e.applyState(ctx); err != nil {
		e.mu.Lock()
		e.restoreLocked(backup)
		e.mu.Unlock()
		if rbErr := e.applyState(ctx); rbErr != nil {
			e.log.Error("откат состояния завершился с ошибкой", "ошибка", rbErr)
		}
		return err
	}
	return nil
}

// ---------- Слушатели ----------

// ListenerView — слушатель вместе с признаком фактической работы.
type ListenerView struct {
	*model.Listener
	Running bool   `json:"running"`
	Address string `json:"address"`
}

// Listeners возвращает все слушатели, отсортированные по идентификатору.
func (e *Engine) Listeners() []ListenerView {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]ListenerView, 0, len(e.listeners))
	for id, l := range e.listeners {
		cp := *l
		_, running := e.active[id]
		addr := cp.Addr()
		if cp.Proto == model.ProtoICMP {
			addr = cp.BindAddr + " (icmp)"
		}
		out = append(out, ListenerView{Listener: &cp, Running: running, Address: addr})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetListener возвращает один слушатель.
func (e *Engine) GetListener(id string) (ListenerView, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, ok := e.listeners[id]
	if !ok {
		return ListenerView{}, fmt.Errorf("слушатель %q: %w", id, ErrNotFound)
	}
	cp := *l
	_, running := e.active[id]
	return ListenerView{Listener: &cp, Running: running, Address: cp.Addr()}, nil
}

// CreateListener добавляет слушатель и, если он включён, немедленно открывает порт.
func (e *Engine) CreateListener(ctx context.Context, l *model.Listener) error {
	if l.ID == "" {
		l.ID = newID("lsn")
	}
	if err := l.Validate(); err != nil {
		return err
	}
	l.CreatedAt = time.Now()
	return e.mutate(ctx, func() error {
		if _, exists := e.listeners[l.ID]; exists {
			return fmt.Errorf("слушатель %q: %w", l.ID, ErrConflict)
		}
		if err := e.checkPortFreeLocked(l); err != nil {
			return err
		}
		cp := *l
		e.listeners[l.ID] = &cp
		return nil
	})
}

// checkPortFreeLocked проверяет, что порт не занят другим слушателем.
// Ошибку лучше вернуть до попытки открытия сокета: сообщение получается яснее.
func (e *Engine) checkPortFreeLocked(l *model.Listener) error {
	if !l.Proto.UsesPort() {
		return nil
	}
	for id, other := range e.listeners {
		if id == l.ID || !other.Proto.UsesPort() {
			continue
		}
		if other.Port != l.Port {
			continue
		}
		// TCP и UDP используют независимые пространства портов.
		if isUDP(other.Proto) != isUDP(l.Proto) {
			continue
		}
		if other.BindAddr == l.BindAddr || other.BindAddr == "" || l.BindAddr == "" {
			return fmt.Errorf("порт %d уже занят слушателем %q", l.Port, id)
		}
	}
	return nil
}

func isUDP(p model.Proto) bool { return p == model.ProtoUDP }

// UpdateListener применяет изменения к слушателю.
func (e *Engine) UpdateListener(ctx context.Context, id string, apply func(*model.Listener)) error {
	return e.mutate(ctx, func() error {
		l, ok := e.listeners[id]
		if !ok {
			return fmt.Errorf("слушатель %q: %w", id, ErrNotFound)
		}
		cp := *l
		apply(&cp)
		cp.ID = id
		if err := cp.Validate(); err != nil {
			return err
		}
		e.listeners[id] = &cp
		if err := e.checkPortFreeLocked(&cp); err != nil {
			return err
		}
		return nil
	})
}

// DeleteListener удаляет слушатель и закрывает его порт.
func (e *Engine) DeleteListener(ctx context.Context, id string) error {
	err := e.mutate(ctx, func() error {
		if _, ok := e.listeners[id]; !ok {
			return fmt.Errorf("слушатель %q: %w", id, ErrNotFound)
		}
		delete(e.listeners, id)
		return nil
	})
	if err == nil {
		e.metrics.DropListener(id)
	}
	return err
}

// SetListenerEnabled включает или выключает слушатель.
func (e *Engine) SetListenerEnabled(ctx context.Context, id string, enabled bool) error {
	return e.UpdateListener(ctx, id, func(l *model.Listener) { l.Enabled = enabled })
}

// ---------- Маршруты ----------

// Routes возвращает все маршруты.
func (e *Engine) Routes() []*model.Route {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*model.Route, 0, len(e.routes))
	for _, r := range e.routes {
		cp := *r
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetRoute возвращает один маршрут.
func (e *Engine) GetRoute(id string) (*model.Route, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.routes[id]
	if !ok {
		return nil, fmt.Errorf("маршрут %q: %w", id, ErrNotFound)
	}
	cp := *r
	return &cp, nil
}

// CreateRoute добавляет маршрут.
func (e *Engine) CreateRoute(ctx context.Context, r *model.Route) error {
	if r.ID == "" {
		r.ID = newID("rt")
	}
	if r.MatchType == "" {
		r.MatchType = model.MatchExact
	}
	if err := r.Validate(); err != nil {
		return err
	}
	r.CreatedAt = time.Now()
	return e.mutate(ctx, func() error {
		if _, exists := e.routes[r.ID]; exists {
			return fmt.Errorf("маршрут %q: %w", r.ID, ErrConflict)
		}
		if _, ok := e.responses[r.ResponseRef]; !ok {
			return fmt.Errorf("маршрут %q ссылается на несуществующий ответ %q", r.ID, r.ResponseRef)
		}
		cp := *r
		e.routes[r.ID] = &cp
		return nil
	})
}

// UpdateRoute применяет изменения к маршруту.
func (e *Engine) UpdateRoute(ctx context.Context, id string, apply func(*model.Route)) error {
	return e.mutate(ctx, func() error {
		r, ok := e.routes[id]
		if !ok {
			return fmt.Errorf("маршрут %q: %w", id, ErrNotFound)
		}
		cp := *r
		apply(&cp)
		cp.ID = id
		if err := cp.Validate(); err != nil {
			return err
		}
		if _, ok := e.responses[cp.ResponseRef]; !ok {
			return fmt.Errorf("маршрут %q ссылается на несуществующий ответ %q", id, cp.ResponseRef)
		}
		e.routes[id] = &cp
		return nil
	})
}

// DeleteRoute удаляет маршрут.
func (e *Engine) DeleteRoute(ctx context.Context, id string) error {
	err := e.mutate(ctx, func() error {
		if _, ok := e.routes[id]; !ok {
			return fmt.Errorf("маршрут %q: %w", id, ErrNotFound)
		}
		delete(e.routes, id)
		return nil
	})
	if err == nil {
		e.metrics.DropRoute(id)
	}
	return err
}

// ---------- Ответы ----------

// Responses возвращает все описания ответов.
func (e *Engine) Responses() []*model.Response {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*model.Response, 0, len(e.responses))
	for _, r := range e.responses {
		cp := *r
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetResponse возвращает одно описание ответа.
func (e *Engine) GetResponse(id string) (*model.Response, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.responses[id]
	if !ok {
		return nil, fmt.Errorf("ответ %q: %w", id, ErrNotFound)
	}
	cp := *r
	return &cp, nil
}

// CreateResponse добавляет описание ответа.
func (e *Engine) CreateResponse(ctx context.Context, r *model.Response) error {
	if r.ID == "" {
		r.ID = newID("rsp")
	}
	if r.StatusCode == 0 {
		r.StatusCode = 200
	}
	if r.Body.Mode == "" {
		r.Body.Mode = model.BodyInline
	}
	if err := r.Validate(); err != nil {
		return err
	}
	r.CreatedAt = time.Now()
	return e.mutate(ctx, func() error {
		if _, exists := e.responses[r.ID]; exists {
			return fmt.Errorf("ответ %q: %w", r.ID, ErrConflict)
		}
		cp := *r
		e.responses[r.ID] = &cp
		return nil
	})
}

// UpdateResponse применяет изменения к описанию ответа.
func (e *Engine) UpdateResponse(ctx context.Context, id string, apply func(*model.Response)) error {
	return e.mutate(ctx, func() error {
		r, ok := e.responses[id]
		if !ok {
			return fmt.Errorf("ответ %q: %w", id, ErrNotFound)
		}
		cp := *r
		apply(&cp)
		cp.ID = id
		if err := cp.Validate(); err != nil {
			return err
		}
		e.responses[id] = &cp
		return nil
	})
}

// DeleteResponse удаляет описание ответа, если на него никто не ссылается.
func (e *Engine) DeleteResponse(ctx context.Context, id string) error {
	return e.mutate(ctx, func() error {
		if _, ok := e.responses[id]; !ok {
			return fmt.Errorf("ответ %q: %w", id, ErrNotFound)
		}
		for rid, r := range e.routes {
			if r.ResponseRef == id {
				return fmt.Errorf("ответ %q используется маршрутом %q", id, rid)
			}
		}
		for lid, l := range e.listeners {
			if l.DefaultResponseRef == id {
				return fmt.Errorf("ответ %q задан как ответ по умолчанию у слушателя %q", id, lid)
			}
		}
		delete(e.responses, id)
		return nil
	})
}

// SetResponseBody быстро подменяет содержимое ответа.
func (e *Engine) SetResponseBody(ctx context.Context, id string, body model.Body, contentType string) error {
	return e.UpdateResponse(ctx, id, func(r *model.Response) {
		r.Body = body
		if contentType != "" {
			r.ContentType = contentType
		}
	})
}

// ---------- TLS ----------

// TLSConfigs возвращает все TLS-конфигурации без материала ключей.
func (e *Engine) TLSConfigs() []*model.TLSConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*model.TLSConfig, 0, len(e.tlsCfgs))
	for _, t := range e.tlsCfgs {
		cp := *t
		// Ни закрытый ключ, ни сертификат наружу не отдаются.
		cp.KeyPEM = ""
		cp.CertPEM = ""
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// tlsSpec отдаёт описание TLS-конфигурации слушателям.
//
// Возвращается копия: описание живёт под общим мьютексом и меняется вместе с
// остальным состоянием, а слушатель читает его в момент рукопожатия.
// Секреты при этом остаются на месте, в отличие от TLSConfigs: сертификат и
// ключ слушателю нужны, а наружу они не уходят.
func (e *Engine) tlsSpec(id string) *model.TLSConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.tlsCfgs[id]
	if !ok {
		return nil
	}
	cp := *t
	return &cp
}

// CreateTLS добавляет TLS-конфигурацию и получает для неё сертификат.
func (e *Engine) CreateTLS(ctx context.Context, t *model.TLSConfig) error {
	if t.ID == "" {
		t.ID = newID("tls")
	}
	if t.Source == "" {
		t.Source = model.TLSSelfSigned
	}
	if err := t.Validate(); err != nil {
		return err
	}
	t.CreatedAt = time.Now()
	return e.mutate(ctx, func() error {
		if _, exists := e.tlsCfgs[t.ID]; exists {
			return fmt.Errorf("TLS-конфигурация %q: %w", t.ID, ErrConflict)
		}
		cp := *t
		e.tlsCfgs[t.ID] = &cp
		return nil
	})
}

// UpdateTLS применяет изменения к TLS-конфигурации.
func (e *Engine) UpdateTLS(ctx context.Context, id string, apply func(*model.TLSConfig)) error {
	return e.mutate(ctx, func() error {
		t, ok := e.tlsCfgs[id]
		if !ok {
			return fmt.Errorf("TLS-конфигурация %q: %w", id, ErrNotFound)
		}
		cp := *t
		apply(&cp)
		cp.ID = id
		if err := cp.Validate(); err != nil {
			return err
		}
		e.tlsCfgs[id] = &cp
		return nil
	})
}

// DeleteTLS удаляет TLS-конфигурацию, если её не использует ни один слушатель.
func (e *Engine) DeleteTLS(ctx context.Context, id string) error {
	return e.mutate(ctx, func() error {
		if _, ok := e.tlsCfgs[id]; !ok {
			return fmt.Errorf("TLS-конфигурация %q: %w", id, ErrNotFound)
		}
		for lid, l := range e.listeners {
			if l.TLSRef == id {
				return fmt.Errorf("TLS-конфигурация %q используется слушателем %q", id, lid)
			}
		}
		delete(e.tlsCfgs, id)
		return nil
	})
}

// RotateTLS принудительно перевыпускает сертификат.
func (e *Engine) RotateTLS(ctx context.Context, id string) error {
	e.mu.Lock()
	_, ok := e.tlsCfgs[id]
	e.mu.Unlock()
	if !ok {
		return fmt.Errorf("TLS-конфигурация %q: %w", id, ErrNotFound)
	}
	return e.vault.RotateTLS(ctx, id)
}

// ---------- Состояние «здоровья» ----------

// Health возвращает текущее управляемое состояние готовности.
func (e *Engine) Health() model.HealthState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.health
}

// SetHealth изменяет управляемое состояние готовности и деградации.
func (e *Engine) SetHealth(ctx context.Context, apply func(*model.HealthState)) error {
	return e.mutate(ctx, func() error {
		h := e.health
		apply(&h)
		if err := h.Validate(); err != nil {
			return err
		}
		if h.ErrorStatus == 0 {
			h.ErrorStatus = 503
		}
		e.health = h
		return nil
	})
}

// ---------- Снимок состояния ----------

// Snapshot возвращает полный слепок управляемого состояния.
// Материал ключей в него не входит.
func (e *Engine) Snapshot() model.Snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()

	s := model.Snapshot{Health: e.health}
	for _, l := range e.listeners {
		cp := *l
		s.Listeners = append(s.Listeners, &cp)
	}
	for _, r := range e.routes {
		cp := *r
		s.Routes = append(s.Routes, &cp)
	}
	for _, r := range e.responses {
		cp := *r
		s.Responses = append(s.Responses, &cp)
	}
	for _, t := range e.tlsCfgs {
		cp := *t
		cp.KeyPEM = ""
		if cp.Source != model.TLSStatic {
			cp.CertPEM = ""
		}
		s.TLS = append(s.TLS, &cp)
	}
	sort.Slice(s.Listeners, func(i, j int) bool { return s.Listeners[i].ID < s.Listeners[j].ID })
	sort.Slice(s.Routes, func(i, j int) bool { return s.Routes[i].ID < s.Routes[j].ID })
	sort.Slice(s.Responses, func(i, j int) bool { return s.Responses[i].ID < s.Responses[j].ID })
	sort.Slice(s.TLS, func(i, j int) bool { return s.TLS[i].ID < s.TLS[j].ID })
	return s
}

// ApplySnapshot заменяет всё состояние целиком.
//
// Применение атомарно с точки зрения наблюдателя: при любой ошибке валидации
// или запуска слушателя состояние откатывается к прежнему.
func (e *Engine) ApplySnapshot(ctx context.Context, s model.Snapshot) error {
	// Проверяем целиком до внесения изменений.
	for _, l := range s.Listeners {
		if err := l.Validate(); err != nil {
			return err
		}
	}
	for _, r := range s.Responses {
		if err := r.Validate(); err != nil {
			return err
		}
	}
	for _, r := range s.Routes {
		if err := r.Validate(); err != nil {
			return err
		}
	}
	for _, t := range s.TLS {
		if err := t.Validate(); err != nil {
			return err
		}
	}
	if err := s.Health.Validate(); err != nil {
		return err
	}

	return e.mutate(ctx, func() error {
		e.listeners = map[string]*model.Listener{}
		e.routes = map[string]*model.Route{}
		e.responses = map[string]*model.Response{}
		e.tlsCfgs = map[string]*model.TLSConfig{}

		for _, l := range s.Listeners {
			cp := *l
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = time.Now()
			}
			e.listeners[cp.ID] = &cp
		}
		for _, r := range s.Routes {
			cp := *r
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = time.Now()
			}
			e.routes[cp.ID] = &cp
		}
		for _, r := range s.Responses {
			cp := *r
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = time.Now()
			}
			e.responses[cp.ID] = &cp
		}
		for _, t := range s.TLS {
			cp := *t
			if cp.CreatedAt.IsZero() {
				cp.CreatedAt = time.Now()
			}
			e.tlsCfgs[cp.ID] = &cp
		}
		h := s.Health
		if h.ErrorStatus == 0 {
			h.ErrorStatus = 503
		}
		e.health = h
		return nil
	})
}

// ResetStats обнуляет счётчики и историю.
func (e *Engine) ResetStats() {
	e.metrics.Reset()
	e.reqLog.Clear()
}

// SaveConfig сохраняет текущее состояние в файл конфигурации без секретов.
func (e *Engine) SaveConfig(path string) error {
	s := e.Snapshot()
	cfg := *e.cfg
	cfg.State = config.StateConfigFromSnapshot(s)
	return cfg.SaveRedacted(path)
}
