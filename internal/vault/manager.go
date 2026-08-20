package vault

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/config"
	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
)

// tlsTarget — зарегистрированная TLS-конфигурация вместе с индивидуальным
// сдвигом момента ротации.
type tlsTarget struct {
	cfg    *model.TLSConfig
	jitter float64
}

// Manager управляет секретами и сертификатами.
//
// Это единственная точка, откуда происходит обращение к Vault. Data-plane к
// нему не обращается никогда: он читает готовые значения из кэша и атомарного
// держателя сертификатов.
type Manager struct {
	cfg    config.VaultConfig
	log    *slog.Logger
	client *vaultapi.Client
	certs  *certstore.Store
	cache  *Cache

	// fallback — резервные значения из конфигурации и окружения.
	// Применяются, если Vault выключен или недоступен.
	fallback Secrets

	mu      sync.RWMutex
	status  Status
	targets map[string]*tlsTarget

	authed    atomic.Bool
	renewCnt  atomic.Int64
	reauthCnt atomic.Int64
	refrCnt   atomic.Int64

	reauthCh  chan struct{}
	refreshCh chan struct{}

	onUpdateMu sync.RWMutex
	onUpdate   func(Secrets)

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	started bool

	// firstOnce/firstCh однократно сообщают результат первой попытки входа,
	// чтобы Start мог отличить рабочий Vault от недоступного.
	firstOnce *sync.Once
	firstCh   chan<- error
}

// New создаёт менеджер секретов.
//
// fallback задаёт значения, используемые при выключенном или недоступном Vault.
func New(cfg config.VaultConfig, log *slog.Logger, certs *certstore.Store, fallback Secrets) *Manager {
	if log == nil {
		log = slog.Default()
	}
	m := &Manager{
		cfg:       cfg,
		log:       log.With("подсистема", "vault"),
		certs:     certs,
		cache:     NewCache(),
		fallback:  fallback.Clone(),
		targets:   map[string]*tlsTarget{},
		reauthCh:  make(chan struct{}, 1),
		refreshCh: make(chan struct{}, 1),
	}
	if m.fallback.Content == nil {
		m.fallback.Content = map[string]string{}
	}
	m.fallback.Source = "fallback"
	m.status = Status{
		Enabled:    cfg.Enabled,
		Mode:       cfg.Mode,
		State:      StateDisabled,
		Address:    cfg.Address,
		Namespace:  cfg.Namespace,
		AuthMethod: authMethod(cfg),
	}
	return m
}

// OnUpdate регистрирует обработчик, вызываемый при обновлении набора секретов.
func (m *Manager) OnUpdate(fn func(Secrets)) {
	m.onUpdateMu.Lock()
	m.onUpdate = fn
	m.onUpdateMu.Unlock()
}

// Start запускает фоновые процессы менеджера.
//
// В режиме optional неудача подключения к Vault не мешает старту: сервис
// поднимется на резервных значениях, а подключение будет восстанавливаться в
// фоне. В режиме strict неудача возвращается как ошибка запуска.
func (m *Manager) Start(parent context.Context) error {
	m.ctx, m.cancel = context.WithCancel(parent)
	m.started = true

	if !m.cfg.Enabled {
		m.log.Info("интеграция с Vault выключена, используются резервные значения")
		m.setState(StateDisabled)
		m.applySecrets(m.fallback)
		m.startRotator()
		return nil
	}

	if m.cfg.TLSSkipVerify {
		m.log.Warn("ВНИМАНИЕ: проверка TLS-сертификата Vault отключена (vault.tls_skip_verify=true). " +
			"Это допустимо только в лабораторной сети и делает соединение уязвимым к подмене.")
	}

	cl, err := newClient(m.cfg)
	if err != nil {
		if m.cfg.IsStrict() {
			return fmt.Errorf("vault: %w", err)
		}
		m.log.Error("не удалось создать клиент Vault, работаем на резервных значениях", "ошибка", err)
		m.setError(err)
		m.applySecrets(m.fallback)
		m.startRotator()
		return nil
	}
	m.client = cl

	// Пока Vault не ответил, действуют резервные значения — сервис уже работоспособен.
	m.applySecrets(m.fallback)

	first := make(chan error, 1)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.runTokenLifecycleWithSignal(m.ctx, first)
	}()

	// Ждём результат первой попытки входа ограниченное время.
	waitFor := m.cfg.RequestTimeoutDuration() + 5*time.Second
	select {
	case err := <-first:
		if err != nil {
			if m.cfg.IsStrict() {
				m.cancel()
				return fmt.Errorf("vault: первичная аутентификация не удалась (режим strict): %w", err)
			}
			m.log.Warn("первичная аутентификация в Vault не удалась, продолжаем на резервных значениях",
				"ошибка", err)
		}
	case <-time.After(waitFor):
		if m.cfg.IsStrict() {
			m.cancel()
			return fmt.Errorf("vault: превышено время ожидания первичной аутентификации (режим strict)")
		}
		m.log.Warn("Vault не ответил вовремя, продолжаем на резервных значениях; подключение будет восстановлено в фоне")
	}

	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.runRefresher(m.ctx)
	}()
	m.startRotator()
	return nil
}

// startRotator поднимает фоновую ротацию сертификатов.
func (m *Manager) startRotator() {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.runRotator(m.ctx)
	}()
}

// runTokenLifecycleWithSignal оборачивает жизненный цикл токена, сообщая
// результат первой попытки входа в канал first.
func (m *Manager) runTokenLifecycleWithSignal(ctx context.Context, first chan<- error) {
	m.firstOnce = &sync.Once{}
	m.firstCh = first
	m.runTokenLifecycle(ctx)
	// Если цикл завершился, не успев сообщить результат, разблокируем ожидающего.
	m.signalFirst(context.Canceled)
}

// signalFirst однократно сообщает результат первой попытки аутентификации.
func (m *Manager) signalFirst(err error) {
	if m.firstOnce == nil || m.firstCh == nil {
		return
	}
	m.firstOnce.Do(func() {
		select {
		case m.firstCh <- err:
		default:
		}
	})
}

// Stop останавливает фоновые процессы и дожидается их завершения.
func (m *Manager) Stop() {
	if !m.started {
		return
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.wg.Wait()
}

// runRefresher периодически перечитывает секреты из KV.
func (m *Manager) runRefresher(ctx context.Context) {
	base := m.cfg.RefreshIntervalDuration()
	timer := time.NewTimer(withJitter(base))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.refreshCh:
			m.refreshAll(ctx)
		case <-timer.C:
			m.refreshAll(ctx)
		}
		// Джиттер на каждом круге разводит обращения нескольких экземпляров во времени.
		timer.Reset(withJitter(base))
	}
}

// Refresh просит немедленно перечитать секреты. Вызов неблокирующий.
func (m *Manager) Refresh() {
	select {
	case m.refreshCh <- struct{}{}:
	default:
	}
}

// refreshAll читает секреты и обновляет кэш и сертификаты.
func (m *Manager) refreshAll(ctx context.Context) {
	if !m.cfg.Enabled || !m.authenticated() {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, m.cfg.RequestTimeoutDuration())
	defer cancel()

	secrets, statuses, err := m.fetchSecrets(reqCtx)
	m.mu.Lock()
	m.status.KV = statuses
	m.mu.Unlock()

	if err != nil {
		m.setError(err)
		m.log.Warn("не удалось прочитать секреты из Vault, действуют прежние значения", "ошибка", err)
		return
	}

	m.refrCnt.Add(1)
	merged := mergeSecrets(m.fallback, secrets)
	m.applySecrets(merged)
	m.mu.Lock()
	m.status.LastSyncAt = time.Now()
	m.status.LastError = ""
	m.status.UsingFallback = false
	m.mu.Unlock()
	m.setState(StateOK)

	// Сертификаты из Vault тоже могли измениться.
	m.reprovisionVaultBacked(reqCtx)
}

// reprovisionVaultBacked обновляет сертификаты, источником которых является KV.
// Сертификаты PKI обновляются ротатором по сроку, а не при каждом refresh.
func (m *Manager) reprovisionVaultBacked(ctx context.Context) {
	for _, t := range m.tlsTargets() {
		if t.cfg.Source != model.TLSVaultKV {
			continue
		}
		if err := m.provision(ctx, t.cfg, false); err != nil {
			m.log.Error("не удалось обновить сертификат из KV", "tls", t.cfg.ID, "ошибка", err)
		}
	}
}

// applySecrets сохраняет набор в кэш и уведомляет подписчика.
func (m *Manager) applySecrets(s Secrets) {
	m.cache.Set(s)
	m.onUpdateMu.RLock()
	fn := m.onUpdate
	m.onUpdateMu.RUnlock()
	if fn != nil {
		fn(s.Clone())
	}
}

// mergeSecrets накладывает значения из Vault поверх резервных.
// Пустое значение из Vault не затирает заданное резервное — так частично
// заполненное хранилище не приводит к потере доступа к панели.
func mergeSecrets(base, overlay Secrets) Secrets {
	out := base.Clone()
	out.Source = overlay.Source
	out.FetchedAt = overlay.FetchedAt
	if overlay.AdminUsername != "" {
		out.AdminUsername = overlay.AdminUsername
	}
	if overlay.AdminPasswordHash != "" {
		out.AdminPasswordHash = overlay.AdminPasswordHash
	}
	if len(overlay.APITokenHashes) > 0 {
		// Токены из Vault полностью заменяют резервные: иначе отозванный
		// в Vault токен продолжал бы работать из-за старой записи в конфиге.
		out.APITokenHashes = append([]string(nil), overlay.APITokenHashes...)
	}
	if out.Content == nil {
		out.Content = map[string]string{}
	}
	for k, v := range overlay.Content {
		out.Content[k] = v
	}
	return out
}

// Secrets возвращает действующий набор секретов.
func (m *Manager) Secrets() Secrets {
	if s, ok := m.cache.Get(); ok {
		return s
	}
	return m.fallback.Clone()
}

// Content возвращает содержимое по ключу из кэша Vault.
func (m *Manager) Content(key string) (string, bool) {
	return m.cache.Content(key)
}

// SetFallback заменяет резервный набор значений (например, после правки конфигурации).
func (m *Manager) SetFallback(s Secrets) {
	m.mu.Lock()
	m.fallback = s.Clone()
	m.fallback.Source = "fallback"
	if m.fallback.Content == nil {
		m.fallback.Content = map[string]string{}
	}
	m.mu.Unlock()
	if !m.cfg.Enabled || !m.authenticated() {
		m.applySecrets(m.fallbackCopy())
	}
}

func (m *Manager) fallbackCopy() Secrets {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.fallback.Clone()
}

// authenticated сообщает, есть ли действующий токен Vault.
func (m *Manager) authenticated() bool { return m.authed.Load() }

// onAuthenticated фиксирует успешный вход.
func (m *Manager) onAuthenticated(s *vaultapi.Secret) {
	m.authed.Store(true)
	m.reauthCnt.Add(1)
	ttl := time.Duration(s.Auth.LeaseDuration) * time.Second

	m.mu.Lock()
	m.status.Authenticated = true
	m.status.TokenTTL = int64(ttl.Seconds())
	m.status.Renewable = s.Auth.Renewable
	if ttl > 0 {
		m.status.TokenExpires = time.Now().Add(ttl)
	}
	m.status.LastError = ""
	m.mu.Unlock()

	m.setState(StateOK)
	m.signalFirst(nil)
}

// onTokenRenewed обновляет статус после успешного продления.
func (m *Manager) onTokenRenewed(r *vaultapi.RenewOutput) {
	m.renewCnt.Add(1)
	if r == nil || r.Secret == nil || r.Secret.Auth == nil {
		return
	}
	ttl := time.Duration(r.Secret.Auth.LeaseDuration) * time.Second
	m.mu.Lock()
	m.status.TokenTTL = int64(ttl.Seconds())
	if ttl > 0 {
		m.status.TokenExpires = time.Now().Add(ttl)
	}
	m.mu.Unlock()
	m.log.Debug("токен Vault продлён", "ttl_сек", int64(ttl.Seconds()))
}

// setAuthFailed фиксирует неудачу аутентификации.
func (m *Manager) setAuthFailed(err error) {
	m.authed.Store(false)
	m.mu.Lock()
	m.status.Authenticated = false
	m.status.UsingFallback = true
	m.mu.Unlock()
	m.setError(err)
	// Есть ли пригодные значения? Если кэш пуст и резерв пуст — состояние down.
	if _, ok := m.cache.Get(); ok {
		m.setState(StateDegraded)
	} else {
		m.setState(StateDown)
	}
	m.signalFirst(err)
}

// setError записывает последнюю ошибку в статус.
func (m *Manager) setError(err error) {
	if err == nil {
		return
	}
	m.mu.Lock()
	m.status.LastError = err.Error()
	m.status.LastErrorAt = time.Now()
	m.mu.Unlock()
}

// setState меняет обобщённое состояние.
func (m *Manager) setState(s State) {
	m.mu.Lock()
	m.status.State = s
	m.mu.Unlock()
}

// SetTLSConfigs синхронизирует набор TLS-конфигураций с текущим состоянием.
//
// Для новых конфигураций выпускается или загружается сертификат, удалённые
// снимаются с обслуживания. Ошибка возвращается только если сертификат
// невозможно получить вообще никаким способом.
func (m *Manager) SetTLSConfigs(ctx context.Context, list []*model.TLSConfig) error {
	desired := make(map[string]*model.TLSConfig, len(list))
	for _, t := range list {
		desired[t.ID] = t
	}

	m.mu.Lock()
	// Убираем то, чего больше нет.
	for id := range m.targets {
		if _, ok := desired[id]; !ok {
			delete(m.targets, id)
			m.certs.Delete(id)
		}
	}
	// Добавляем и обновляем.
	var toProvision []*model.TLSConfig
	for id, cfg := range desired {
		prev, existed := m.targets[id]
		jitter := 0.0
		if m.cfg.PKI.RotateJitterRatio > 0 {
			jitter = (rand.Float64()*2 - 1) * m.cfg.PKI.RotateJitterRatio
		}
		if existed {
			jitter = prev.jitter
		}
		m.targets[id] = &tlsTarget{cfg: cfg, jitter: jitter}
		if !existed || tlsConfigChanged(prev.cfg, cfg) {
			toProvision = append(toProvision, cfg)
		}
	}
	m.mu.Unlock()

	sort.Slice(toProvision, func(i, j int) bool { return toProvision[i].ID < toProvision[j].ID })
	for _, cfg := range toProvision {
		if err := m.provision(ctx, cfg, false); err != nil {
			return err
		}
	}
	return nil
}

// tlsConfigChanged сравнивает существенные для выпуска поля.
func tlsConfigChanged(a, b *model.TLSConfig) bool {
	if a == nil || b == nil {
		return true
	}
	if a.Source != b.Source || a.CommonName != b.CommonName || a.TTL != b.TTL ||
		a.VaultKVPath != b.VaultKVPath || a.CertPEM != b.CertPEM || a.KeyPEM != b.KeyPEM {
		return true
	}
	if len(a.AltNames) != len(b.AltNames) || len(a.IPSans) != len(b.IPSans) {
		return true
	}
	for i := range a.AltNames {
		if a.AltNames[i] != b.AltNames[i] {
			return true
		}
	}
	for i := range a.IPSans {
		if a.IPSans[i] != b.IPSans[i] {
			return true
		}
	}
	return false
}

// RotateTLS принудительно перевыпускает сертификат.
func (m *Manager) RotateTLS(ctx context.Context, id string) error {
	m.mu.RLock()
	t, ok := m.targets[id]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("TLS-конфигурация %q не найдена", id)
	}
	if t.cfg.Source == model.TLSVaultPKI || t.cfg.Source == model.TLSVaultKV {
		if !m.authenticated() {
			return fmt.Errorf("перевыпуск невозможен: нет действующего подключения к Vault")
		}
	}
	return m.provision(ctx, t.cfg, true)
}

// tlsTargets возвращает копию списка целей.
func (m *Manager) tlsTargets() []*tlsTarget {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*tlsTarget, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].cfg.ID < out[j].cfg.ID })
	return out
}

// recordTLSMeta — точка расширения для учёта метаданных выпуска.
// Сведения об аренде читаются напрямую из держателя, поэтому здесь только журнал.
func (m *Manager) recordTLSMeta(id string, e *certstore.Entry) {
	m.log.Debug("сертификат обновлён", "tls", id, "источник", e.Source,
		"действителен_до", e.NotAfter.Format(time.RFC3339))
}

// Status возвращает текущее состояние интеграции.
// Значения секретов в статус не попадают — только метаданные.
func (m *Manager) Status() Status {
	m.mu.RLock()
	st := m.status
	st.KV = append([]KVEntryStatus(nil), m.status.KV...)
	m.mu.RUnlock()

	st.RenewCount = m.renewCnt.Load()
	st.ReauthCount = m.reauthCnt.Load()
	st.RefreshCount = m.refrCnt.Load()
	st.Authenticated = m.authenticated()

	if st.TokenExpires.IsZero() {
		st.TokenTTL = 0
	} else {
		st.TokenTTL = int64(time.Until(st.TokenExpires).Seconds())
		if st.TokenTTL < 0 {
			st.TokenTTL = 0
		}
	}

	// Сведения об арендах собираем из держателей сертификатов.
	for _, t := range m.tlsTargets() {
		h, ok := m.certs.Lookup(t.cfg.ID)
		if !ok {
			continue
		}
		cur := h.Current()
		li := LeaseInfo{Kind: "pki-cert", Ref: t.cfg.ID, Rotations: h.Rotations()}
		if msg, _ := h.LastError(); msg != "" {
			li.LastError = msg
		}
		if cur != nil {
			li.LeaseID = cur.LeaseID
			li.IssuedAt = cur.IssuedAt
			li.ExpiresAt = cur.NotAfter
			li.Serial = cur.Serial
			li.TTLSeconds = int64(time.Until(cur.NotAfter).Seconds())
			if li.TTLSeconds < 0 {
				li.TTLSeconds = 0
			}
		}
		st.Leases = append(st.Leases, li)
	}

	if !m.cfg.Enabled {
		st.State = StateDisabled
		st.UsingFallback = true
	}
	return st
}

// Collect добавляет метрики Vault в экспозицию Prometheus.
func (m *Manager) Collect(w *metrics.Writer) {
	st := m.Status()

	w.Help("rsctl_vault_up", "1, если Vault доступен и аутентификация действует.")
	w.Type("rsctl_vault_up", "gauge")
	up := int64(0)
	if st.Authenticated {
		up = 1
	}
	w.Int("rsctl_vault_up", nil, up)

	w.Help("rsctl_vault_token_ttl_seconds", "Остаток времени жизни токена Vault.")
	w.Type("rsctl_vault_token_ttl_seconds", "gauge")
	w.Int("rsctl_vault_token_ttl_seconds", nil, st.TokenTTL)

	w.Help("rsctl_vault_token_renewals_total", "Число успешных продлений токена.")
	w.Type("rsctl_vault_token_renewals_total", "counter")
	w.Int("rsctl_vault_token_renewals_total", nil, st.RenewCount)

	w.Help("rsctl_vault_reauth_total", "Число выполненных входов в Vault.")
	w.Type("rsctl_vault_reauth_total", "counter")
	w.Int("rsctl_vault_reauth_total", nil, st.ReauthCount)

	w.Help("rsctl_vault_secret_refresh_total", "Число успешных перечитываний секретов.")
	w.Type("rsctl_vault_secret_refresh_total", "counter")
	w.Int("rsctl_vault_secret_refresh_total", nil, st.RefreshCount)

	// Срок действия сертификатов — основа для оповещений о неудавшейся ротации.
	w.Help("rsctl_tls_cert_expiry_seconds", "Остаток срока действия TLS-сертификата.")
	w.Type("rsctl_tls_cert_expiry_seconds", "gauge")
	for _, l := range st.Leases {
		w.Int("rsctl_tls_cert_expiry_seconds", []metrics.Label{{Name: "tls", Value: l.Ref}}, l.TTLSeconds)
	}

	w.Help("rsctl_tls_cert_rotations_total", "Число выполненных ротаций сертификата.")
	w.Type("rsctl_tls_cert_rotations_total", "counter")
	for _, l := range st.Leases {
		w.Int("rsctl_tls_cert_rotations_total", []metrics.Label{{Name: "tls", Value: l.Ref}}, l.Rotations)
	}
}
