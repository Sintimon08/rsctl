package vault

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/model"
)

// issuePKICert выпускает сертификат через PKI-движок Vault.
//
// Возвращается готовая запись certstore.Entry вместе со сведениями об аренде,
// чтобы ротатор мог отслеживать срок жизни.
func (m *Manager) issuePKICert(ctx context.Context, t *model.TLSConfig) (*certstore.Entry, error) {
	if m.client == nil {
		return nil, fmt.Errorf("клиент Vault не инициализирован")
	}
	path := fmt.Sprintf("%s/issue/%s", strings.Trim(m.cfg.PKI.Mount, "/"), strings.Trim(m.cfg.PKI.Role, "/"))

	data := map[string]any{
		"common_name": t.CommonName,
	}
	if len(t.AltNames) > 0 {
		data["alt_names"] = strings.Join(t.AltNames, ",")
	}
	if len(t.IPSans) > 0 {
		data["ip_sans"] = strings.Join(t.IPSans, ",")
	}
	if t.TTL != "" {
		data["ttl"] = t.TTL
	}

	sec, err := m.client.Logical().WriteWithContext(ctx, path, data)
	if err != nil {
		return nil, fmt.Errorf("выпуск сертификата по пути %s: %w", path, err)
	}
	if sec == nil || sec.Data == nil {
		return nil, fmt.Errorf("выпуск сертификата по пути %s: пустой ответ Vault", path)
	}

	certPEM := stringField(sec.Data, "certificate")
	keyPEM := stringField(sec.Data, "private_key")
	if certPEM == "" || keyPEM == "" {
		return nil, fmt.Errorf("ответ Vault не содержит сертификат или ключ")
	}

	// Присоединяем цепочку: без неё клиенты, не знающие промежуточный CA,
	// не смогут построить путь доверия.
	if chain, ok := sec.Data["ca_chain"]; ok {
		for _, c := range toStringSlice(chain) {
			if c != "" && c != certPEM {
				certPEM += "\n" + c
			}
		}
	} else if ca := stringField(sec.Data, "issuing_ca"); ca != "" && ca != certPEM {
		certPEM += "\n" + ca
	}

	entry, err := certstore.EntryFromPEM(certPEM, keyPEM, string(model.TLSVaultPKI))
	if err != nil {
		return nil, err
	}
	entry.LeaseID = sec.LeaseID
	entry.LeaseTTL = time.Duration(sec.LeaseDuration) * time.Second
	if serial := stringField(sec.Data, "serial_number"); serial != "" {
		entry.Serial = serial
	}
	return entry, nil
}

// loadKVCert читает пару сертификат/ключ из KV.
// Поддерживаются имена полей certificate/private_key и cert/key.
func (m *Manager) loadKVCert(ctx context.Context, t *model.TLSConfig) (*certstore.Entry, error) {
	if m.client == nil {
		return nil, fmt.Errorf("клиент Vault не инициализирован")
	}
	sec, err := m.client.KVv2(m.cfg.KV.Mount).Get(ctx, t.VaultKVPath)
	if err != nil {
		return nil, fmt.Errorf("чтение сертификата из %s: %w", joinKV(m.cfg.KV.Mount, t.VaultKVPath), err)
	}
	certPEM := stringField(sec.Data, "certificate")
	if certPEM == "" {
		certPEM = stringField(sec.Data, "cert")
	}
	keyPEM := stringField(sec.Data, "private_key")
	if keyPEM == "" {
		keyPEM = stringField(sec.Data, "key")
	}
	if certPEM == "" || keyPEM == "" {
		return nil, fmt.Errorf("в секрете %s нет полей certificate/private_key", joinKV(m.cfg.KV.Mount, t.VaultKVPath))
	}
	if chain := stringField(sec.Data, "ca_chain"); chain != "" {
		certPEM += "\n" + chain
	}
	return certstore.EntryFromPEM(certPEM, keyPEM, string(model.TLSVaultKV))
}

// provision получает сертификат для одной TLS-конфигурации.
//
// Стратегия отказоустойчивости продумана специально под роль мишени
// нагрузочного тестирования:
//
//  1. Если источник — Vault и Vault доступен, берём сертификат оттуда.
//  2. Если Vault недоступен, но сертификат уже был получен ранее, оставляем
//     действующий: он продолжает обслуживать соединения до истечения срока.
//  3. Если сертификата ещё нет и режим optional — выпускаем самоподписанный,
//     чтобы слушатель всё-таки поднялся. В режиме strict это ошибка.
func (m *Manager) provision(ctx context.Context, t *model.TLSConfig, force bool) error {
	holder := m.certs.Holder(t.ID)

	var (
		entry *certstore.Entry
		err   error
	)

	switch t.Source {
	case model.TLSStatic:
		entry, err = certstore.EntryFromPEM(t.CertPEM, t.KeyPEM, string(model.TLSStatic))

	case model.TLSSelfSigned:
		entry, err = m.makeSelfSigned(t)

	case model.TLSVaultKV:
		if !m.authenticated() {
			err = fmt.Errorf("Vault недоступен")
		} else {
			entry, err = m.loadKVCert(ctx, t)
		}

	case model.TLSVaultPKI:
		if !m.authenticated() {
			err = fmt.Errorf("Vault недоступен")
		} else {
			entry, err = m.issuePKICert(ctx, t)
		}

	default:
		return fmt.Errorf("tls %s: неизвестный источник %q", t.ID, t.Source)
	}

	if err == nil {
		holder.Set(entry)
		m.recordTLSMeta(t.ID, entry)
		if force {
			m.log.Info("сертификат перевыпущен",
				"tls", t.ID, "источник", string(t.Source),
				"серийный_номер", entry.Serial, "действителен_до", entry.NotAfter.Format(time.RFC3339))
		}
		return nil
	}

	// Ветка деградации.
	holder.SetError(err)

	if cur := holder.Current(); cur != nil {
		m.log.Warn("не удалось обновить сертификат, продолжаем работать с действующим",
			"tls", t.ID, "ошибка", err, "действителен_до", cur.NotAfter.Format(time.RFC3339))
		return nil
	}

	if m.cfg.IsStrict() {
		return fmt.Errorf("tls %s: %w (режим vault.mode=strict запрещает запасной вариант)", t.ID, err)
	}

	// Аварийный самоподписанный сертификат: слушатель должен подняться.
	fallback, fbErr := m.makeSelfSigned(t)
	if fbErr != nil {
		return fmt.Errorf("tls %s: %w; запасной самоподписанный сертификат также не удался: %v", t.ID, err, fbErr)
	}
	fallback.Source = "self_signed_fallback"
	holder.Set(fallback)
	holder.SetError(err)
	m.recordTLSMeta(t.ID, fallback)
	m.log.Warn("сертификат из Vault недоступен, выпущен временный самоподписанный",
		"tls", t.ID, "ошибка", err,
		"внимание", "клиенты, проверяющие цепочку доверия, будут отвергать это соединение")
	return nil
}

// makeSelfSigned выпускает самоподписанный сертификат по описанию TLS-конфигурации.
func (m *Manager) makeSelfSigned(t *model.TLSConfig) (*certstore.Entry, error) {
	cn := t.CommonName
	if cn == "" {
		cn = "rsctl.local"
	}
	ttl := 90 * 24 * time.Hour
	if t.TTL != "" {
		if d, err := time.ParseDuration(t.TTL); err == nil && d > 0 {
			ttl = d
		}
	}
	certPEM, keyPEM, err := certstore.GenerateSelfSigned(cn, t.AltNames, t.IPSans, ttl)
	if err != nil {
		return nil, err
	}
	return certstore.EntryFromPEM(certPEM, keyPEM, string(model.TLSSelfSigned))
}

// shouldRotate решает, пора ли перевыпускать сертификат.
//
// Решение принимается по фактическому сроку действия сертификата, а не по TTL
// аренды: это надёжнее, так как переживает перезапуск процесса и рассинхронизацию
// с Vault. Порог — доля прожитого срока (по умолчанию две трети) плюс
// индивидуальный случайный сдвиг, чтобы экземпляры не ротировались синхронно.
func shouldRotate(e *certstore.Entry, ratio, jitter float64) bool {
	if e == nil {
		return true
	}
	total := e.NotAfter.Sub(e.NotBefore)
	if total <= 0 {
		return true
	}
	threshold := ratio + jitter
	if threshold < 0.05 {
		threshold = 0.05
	}
	if threshold > 0.95 {
		threshold = 0.95
	}
	elapsed := time.Since(e.NotBefore)
	return float64(elapsed)/float64(total) >= threshold
}

// runRotator — фоновый цикл проверки сроков действия сертификатов.
//
// Работает независимо от обработки запросов: перевыпуск и подмена происходят
// в этой горутине, а data-plane лишь читает атомарный указатель. Поэтому
// ротация не создаёт ни пауз, ни разрывов активных соединений.
func (m *Manager) runRotator(ctx context.Context) {
	interval := m.cfg.PKI.MinCheckIntervalDuration()
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.rotateDue(ctx)
		}
	}
}

// rotateDue перевыпускает все сертификаты, у которых подошёл срок.
func (m *Manager) rotateDue(ctx context.Context) {
	for _, tgt := range m.tlsTargets() {
		// Ротации подлежат только динамические источники.
		if tgt.cfg.Source != model.TLSVaultPKI && tgt.cfg.Source != model.TLSVaultKV {
			continue
		}
		holder, ok := m.certs.Lookup(tgt.cfg.ID)
		if !ok {
			continue
		}
		cur := holder.Current()
		// Запасной самоподписанный сертификат пытаемся заменить настоящим при первой возможности.
		needsUpgrade := cur != nil && cur.Source == "self_signed_fallback" && m.authenticated()
		if !needsUpgrade && !shouldRotate(cur, m.cfg.PKI.RotateAtRatio, tgt.jitter) {
			continue
		}
		if err := m.provision(ctx, tgt.cfg, true); err != nil {
			m.log.Error("ротация сертификата не удалась", "tls", tgt.cfg.ID, "ошибка", err)
		}
	}
}

// toStringSlice приводит значение из ответа Vault к списку строк.
func toStringSlice(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, it := range t {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{t}
	default:
		return nil
	}
}
