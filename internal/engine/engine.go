// Package engine связывает воедино состояние управления, реестр слушателей,
// маршрутизацию, метрики и подсистему секретов.
//
// Разделение обязанностей: движок владеет изменяемым состоянием и защищает его
// мьютексом, но этот мьютекс берётся только на управляющем пути (вызовы API).
// Data-plane читает результат работы движка — неизменяемый снимок маршрутов и
// атомарный держатель сертификатов — и блокировок не берёт вовсе.
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/config"
	"github.com/rsctl/rsctl/internal/dataplane"
	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/router"
	"github.com/rsctl/rsctl/internal/secret"
	"github.com/rsctl/rsctl/internal/store"
	"github.com/rsctl/rsctl/internal/vault"
)

// activeListener — работающий слушатель вместе с отпечатком конфигурации,
// по которому определяется необходимость перезапуска.
type activeListener struct {
	runner      dataplane.Runner
	fingerprint string
}

// Engine — ядро управления сервером.
type Engine struct {
	cfg *config.Config
	log *slog.Logger

	router  *router.Router
	metrics *metrics.Registry
	certs   *certstore.Store
	vault   *vault.Manager
	audit   *store.Audit
	reqLog  *store.RequestLog

	// mu защищает изменяемое состояние управления.
	mu        sync.Mutex
	listeners map[string]*model.Listener
	routes    map[string]*model.Route
	responses map[string]*model.Response
	tlsCfgs   map[string]*model.TLSConfig
	health    model.HealthState
	active    map[string]*activeListener

	// secrets — действующий набор секретов, читается проверкой доступа.
	secrets atomic.Pointer[vault.Secrets]

	// warnings — предупреждения последней сборки снимка маршрутов.
	warnMu   sync.RWMutex
	warnings []string

	// secretUpdates разгружает обратный вызов Vault: обработка идёт в
	// отдельной горутине, поэтому вызывающая сторона не может заблокироваться
	// на мьютексе движка.
	secretUpdates chan vault.Secrets

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	startedAt time.Time
}

// New создаёт движок по конфигурации.
func New(cfg *config.Config, log *slog.Logger) (*Engine, error) {
	if log == nil {
		log = slog.Default()
	}

	audit, err := store.NewAudit(cfg.Logging.AuditFile, cfg.Logging.AuditRing)
	if err != nil {
		// Невозможность вести файл аудита не должна мешать запуску сервиса:
		// журнал в памяти продолжит работать.
		log.Warn("не удалось открыть файл журнала аудита, ведётся только журнал в памяти", "ошибка", err)
		audit, _ = store.NewAudit("", cfg.Logging.AuditRing)
	}

	reqLog := store.NewRequestLog(store.RequestLogOptions{
		RingSize:    cfg.Logging.RecentRequests,
		DetailedLog: cfg.Logging.RequestLog,
		LogSample:   cfg.Logging.RequestLogSample,
		Logger:      log,
	})

	e := &Engine{
		cfg:           cfg,
		log:           log,
		router:        router.New(),
		metrics:       metrics.NewRegistry(),
		certs:         certstore.NewStore(),
		audit:         audit,
		reqLog:        reqLog,
		listeners:     map[string]*model.Listener{},
		routes:        map[string]*model.Route{},
		responses:     map[string]*model.Response{},
		tlsCfgs:       map[string]*model.TLSConfig{},
		active:        map[string]*activeListener{},
		secretUpdates: make(chan vault.Secrets, 8),
		startedAt:     time.Now(),
	}

	// Резервные значения секретов формируются из конфигурации и окружения.
	fallback := vault.Secrets{
		AdminUsername:     cfg.Admin.Username,
		AdminPasswordHash: cfg.Admin.PasswordHash,
		APITokenHashes:    append([]string(nil), cfg.Admin.APITokenHashes...),
		Content:           map[string]string{},
		Source:            "fallback",
		FetchedAt:         time.Now(),
	}
	e.secrets.Store(&fallback)

	e.vault = vault.New(cfg.Vault, log, e.certs, fallback)
	e.vault.OnUpdate(func(s vault.Secrets) {
		// Никакой работы в вызывающей горутине: только постановка в очередь.
		select {
		case e.secretUpdates <- s:
		default:
			// Очередь занята — актуальное значение всё равно придёт следующим обновлением.
		}
	})

	// Метрики Vault и сертификатов добавляются в общую экспозицию.
	metrics.RegisterCollector(e.vault.Collect)

	// Загружаем стартовое состояние из конфигурации.
	for _, l := range cfg.State.Listeners {
		cp := *l
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = time.Now()
		}
		e.listeners[cp.ID] = &cp
	}
	for _, r := range cfg.State.Routes {
		cp := *r
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = time.Now()
		}
		e.routes[cp.ID] = &cp
	}
	for _, r := range cfg.State.Responses {
		cp := *r
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = time.Now()
		}
		e.responses[cp.ID] = &cp
	}
	for _, t := range cfg.State.TLS {
		cp := *t
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = time.Now()
		}
		e.tlsCfgs[cp.ID] = &cp
	}
	if cfg.State.Health != nil {
		e.health = *cfg.State.Health
	} else {
		e.health = model.HealthState{Ready: true, ErrorStatus: 503}
	}

	return e, nil
}

// Start поднимает подсистему секретов, сертификаты и все включённые слушатели.
func (e *Engine) Start(parent context.Context) error {
	e.ctx, e.cancel = context.WithCancel(parent)

	// 1. Секреты и сертификаты — до слушателей, так как HTTPS зависит от них.
	if err := e.vault.Start(e.ctx); err != nil {
		return err
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.consumeSecretUpdates(e.ctx)
	}()

	// 2. Сэмплер метрик для графиков и мгновенного RPS.
	e.metrics.StartSampler(e.ctx.Done())

	// 3. Применяем состояние: сертификаты, маршруты, слушатели.
	if err := e.applyState(e.ctx); err != nil {
		return err
	}

	e.audit.Record(store.AuditEntry{
		Actor: "system", Action: "start", Result: "ok",
		Detail: fmt.Sprintf("слушателей: %d, маршрутов: %d", len(e.listeners), len(e.routes)),
	})
	return nil
}

// Stop останавливает все слушатели и фоновые процессы.
func (e *Engine) Stop(ctx context.Context) error {
	e.mu.Lock()
	active := make([]*activeListener, 0, len(e.active))
	for _, a := range e.active {
		active = append(active, a)
	}
	e.active = map[string]*activeListener{}
	e.mu.Unlock()

	// Слушатели гасятся параллельно: последовательная остановка десятков
	// портов с дренажом заняла бы недопустимо много времени.
	var wg sync.WaitGroup
	for _, a := range active {
		wg.Add(1)
		go func(al *activeListener) {
			defer wg.Done()
			if err := al.runner.Stop(ctx); err != nil {
				e.log.Warn("ошибка при остановке слушателя", "слушатель", al.runner.ID(), "ошибка", err)
			}
		}(a)
	}
	wg.Wait()

	if e.cancel != nil {
		e.cancel()
	}
	e.wg.Wait()
	e.vault.Stop()

	e.audit.Record(store.AuditEntry{Actor: "system", Action: "stop", Result: "ok"})
	return e.audit.Close()
}

// consumeSecretUpdates применяет обновления секретов вне горутины Vault.
func (e *Engine) consumeSecretUpdates(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case s := <-e.secretUpdates:
			cp := s
			e.secrets.Store(&cp)
			// Содержимое тел ответов могло измениться — пересобираем снимок маршрутов.
			if err := e.rebuildRoutes(); err != nil {
				e.log.Error("не удалось пересобрать маршруты после обновления секретов", "ошибка", err)
			}
		}
	}
}

// Secrets возвращает действующий набор секретов.
func (e *Engine) Secrets() vault.Secrets {
	if s := e.secrets.Load(); s != nil {
		return *s
	}
	return vault.Secrets{}
}

// Vault даёт доступ к менеджеру секретов (для эндпоинтов статуса и управления).
func (e *Engine) Vault() *vault.Manager { return e.vault }

// Metrics возвращает реестр метрик.
func (e *Engine) Metrics() *metrics.Registry { return e.metrics }

// Audit возвращает журнал управляющих действий.
func (e *Engine) Audit() *store.Audit { return e.audit }

// RequestLog возвращает журнал последних запросов.
func (e *Engine) RequestLog() *store.RequestLog { return e.reqLog }

// Certs возвращает реестр держателей сертификатов.
func (e *Engine) Certs() *certstore.Store { return e.certs }

// Config возвращает конфигурацию сервиса.
func (e *Engine) Config() *config.Config { return e.cfg }

// StartedAt возвращает момент запуска.
func (e *Engine) StartedAt() time.Time { return e.startedAt }

// Warnings возвращает предупреждения последней сборки маршрутов.
func (e *Engine) Warnings() []string {
	e.warnMu.RLock()
	defer e.warnMu.RUnlock()
	return append([]string(nil), e.warnings...)
}

// ResolveBody материализует тело ответа. Реализует router.BodyResolver.
//
// Вызывается только при сборке снимка маршрутов, то есть на управляющем пути.
// На горячем пути тело уже готово в виде байтов.
func (e *Engine) ResolveBody(b model.Body) ([]byte, error) {
	switch b.Mode {
	case "", model.BodyInline:
		return []byte(b.Value), nil

	case model.BodyFile:
		if b.Value == "" {
			return nil, fmt.Errorf("не задан путь к файлу")
		}
		data, err := os.ReadFile(b.Value)
		if err != nil {
			return nil, fmt.Errorf("чтение файла %s: %w", b.Value, err)
		}
		return data, nil

	case model.BodyVault:
		if b.Value == "" {
			return nil, fmt.Errorf("не задан ключ в Vault")
		}
		v, ok := e.vault.Content(b.Value)
		if !ok {
			return nil, fmt.Errorf("ключ %q отсутствует в кэше Vault", b.Value)
		}
		return []byte(v), nil

	case model.BodyGenerated:
		return generateBody(b.SizeBytes), nil

	default:
		return nil, fmt.Errorf("неизвестный режим тела %q", b.Mode)
	}
}

// generateBody создаёт тело заданного размера.
// Используется для измерения пропускной способности: содержимое не важно,
// важен объём.
func generateBody(size int) []byte {
	if size <= 0 {
		return nil
	}
	const pattern = "RSCTL-PAYLOAD-0123456789ABCDEF"
	buf := make([]byte, size)
	p := []byte(pattern)
	for i := 0; i < size; i += len(p) {
		copy(buf[i:], p)
	}
	return buf
}

// applyState приводит фактическое состояние в соответствие с желаемым.
//
// Порядок важен: сначала сертификаты (от них зависят HTTPS-слушатели),
// затем снимок маршрутов, затем сверка набора слушателей.
func (e *Engine) applyState(ctx context.Context) error {
	if err := e.provisionTLS(ctx); err != nil {
		return err
	}
	if err := e.rebuildRoutes(); err != nil {
		return err
	}
	return e.reconcileListeners(ctx)
}

// provisionTLS передаёт менеджеру секретов актуальный набор TLS-конфигураций.
func (e *Engine) provisionTLS(ctx context.Context) error {
	e.mu.Lock()
	list := make([]*model.TLSConfig, 0, len(e.tlsCfgs))
	for _, t := range e.tlsCfgs {
		cp := *t
		list = append(list, &cp)
	}
	e.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return e.vault.SetTLSConfigs(ctx, list)
}

// rebuildRoutes собирает и атомарно устанавливает новый снимок маршрутизации.
func (e *Engine) rebuildRoutes() error {
	e.mu.Lock()
	listeners := make([]*model.Listener, 0, len(e.listeners))
	for _, l := range e.listeners {
		listeners = append(listeners, l)
	}
	routes := make([]*model.Route, 0, len(e.routes))
	for _, r := range e.routes {
		routes = append(routes, r)
	}
	responses := make([]*model.Response, 0, len(e.responses))
	for _, r := range e.responses {
		responses = append(responses, r)
	}
	health := e.health
	e.mu.Unlock()

	snap, warnings, err := router.Build(router.BuildInput{
		Listeners: listeners,
		Routes:    routes,
		Responses: responses,
		Health:    health,
		Resolver:  e,
		Metrics:   e.metrics,
	})
	if err != nil {
		return err
	}

	e.warnMu.Lock()
	e.warnings = warnings
	e.warnMu.Unlock()
	for _, w := range warnings {
		e.log.Warn("сборка маршрутов", "предупреждение", w)
	}

	// Единственная атомарная запись — и весь data-plane немедленно начинает
	// работать по новой таблице, не прерывая обслуживание.
	e.router.Store(snap)
	return nil
}

// listenerFingerprint возвращает отпечаток параметров, влияющих на сокет.
// Изменение отпечатка означает необходимость перезапуска слушателя.
func listenerFingerprint(l *model.Listener) string {
	type fp struct {
		Proto                   model.Proto
		Bind                    string
		Port                    int
		TLSRef                  string
		TCPMode                 model.TCPMode
		UDPMode                 model.UDPMode
		FixedReply              string
		DropPercent, DelayMS    int
		ReadTO, WriteTO, IdleTO int
	}
	b, _ := json.Marshal(fp{
		Proto: l.Proto, Bind: l.BindAddr, Port: l.Port, TLSRef: l.TLSRef,
		TCPMode: l.TCPMode, UDPMode: l.UDPMode, FixedReply: l.FixedReply,
		DropPercent: l.DropPercent, DelayMS: l.DelayMS,
		ReadTO: l.ReadTimeoutMS, WriteTO: l.WriteTimeoutMS, IdleTO: l.IdleTimeoutMS,
	})
	return string(b)
}

// reconcileListeners поднимает, гасит и перезапускает слушатели так,
// чтобы фактическое состояние совпало с желаемым.
func (e *Engine) reconcileListeners(ctx context.Context) error {
	e.mu.Lock()
	desired := make(map[string]*model.Listener, len(e.listeners))
	for id, l := range e.listeners {
		cp := *l
		desired[id] = &cp
	}
	current := make(map[string]*activeListener, len(e.active))
	for id, a := range e.active {
		current[id] = a
	}
	e.mu.Unlock()

	// 1. Гасим лишнее: удалённые, выключенные и изменившиеся.
	for id, a := range current {
		l, ok := desired[id]
		needStop := !ok || !l.Enabled || listenerFingerprint(l) != a.fingerprint
		if !needStop {
			continue
		}
		if err := a.runner.Stop(ctx); err != nil {
			e.log.Warn("ошибка при остановке слушателя", "слушатель", id, "ошибка", err)
		}
		e.mu.Lock()
		delete(e.active, id)
		e.mu.Unlock()
		delete(current, id)
	}

	// 2. Поднимаем недостающее — в детерминированном порядке,
	// чтобы поведение при ошибке было воспроизводимым.
	ids := make([]string, 0, len(desired))
	for id := range desired {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	var firstErr error
	for _, id := range ids {
		l := desired[id]
		if !l.Enabled {
			continue
		}
		if _, running := current[id]; running {
			continue
		}
		if err := e.startListener(ctx, l); err != nil {
			e.log.Error("не удалось запустить слушатель", "слушатель", id, "ошибка", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// startListener создаёт и запускает один слушатель.
func (e *Engine) startListener(ctx context.Context, l *model.Listener) error {
	deps := dataplane.Deps{
		Router:        e.router,
		Metrics:       e.metrics,
		Certs:         e.certs,
		Log:           e.log,
		Perf:          e.cfg.Performance,
		Observer:      e.reqLog,
		ServerID:      e.cfg.ServerID,
		BackendHeader: e.cfg.BackendHeader,
		TLSSpec:       e.tlsSpec,
	}
	runner, err := dataplane.New(l, deps)
	if err != nil {
		return err
	}
	if err := runner.Start(ctx); err != nil {
		return err
	}
	e.mu.Lock()
	e.active[l.ID] = &activeListener{runner: runner, fingerprint: listenerFingerprint(l)}
	e.mu.Unlock()
	return nil
}

// ListenerRunning сообщает, работает ли слушатель в данный момент.
func (e *Engine) ListenerRunning(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.active[id]
	return ok
}

// VerifyAPIToken проверяет bearer-токен по действующему набору секретов.
func (e *Engine) VerifyAPIToken(token string) bool {
	if token == "" {
		return false
	}
	h := secret.HashToken(token)
	s := e.Secrets()
	for _, known := range s.APITokenHashes {
		if secret.EqualConstantTime(h, known) {
			return true
		}
	}
	return false
}

// VerifyAdminPassword проверяет учётные данные администратора панели.
func (e *Engine) VerifyAdminPassword(username, password string) bool {
	s := e.Secrets()
	if s.AdminUsername == "" || s.AdminPasswordHash == "" {
		return false
	}
	if !secret.EqualConstantTime(username, s.AdminUsername) {
		// Пароль всё равно проверяем, чтобы время ответа не выдавало
		// существование учётной записи.
		secret.VerifyPassword(s.AdminPasswordHash, password)
		return false
	}
	return secret.VerifyPassword(s.AdminPasswordHash, password)
}

// HasAdminCredentials сообщает, заданы ли учётные данные администратора.
func (e *Engine) HasAdminCredentials() bool {
	s := e.Secrets()
	return s.AdminUsername != "" && s.AdminPasswordHash != ""
}

// HasAPITokens сообщает, задан ли хотя бы один токен API.
func (e *Engine) HasAPITokens() bool {
	return len(e.Secrets().APITokenHashes) > 0
}
