package vault

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/auth/approle"
)

// login выполняет аутентификацию и устанавливает токен в клиенте.
//
// Для AppRole secret_id читается из выбранного источника при каждом логине.
// Это существенно: если брокер (Ansible/Terraform/CI) обновил файл с
// response-wrapped secret_id, повторный логин подхватит свежее значение,
// а не будет вечно пытаться использовать израсходованный одноразовый токен.
func (m *Manager) login(ctx context.Context) (*vaultapi.Secret, error) {
	method := authMethod(m.cfg)

	switch method {
	case "token":
		tok, err := readStaticToken(m.cfg.Auth)
		if err != nil {
			return nil, fmt.Errorf("получение статического токена: %w", err)
		}
		m.client.SetToken(tok)
		// Проверяем токен и узнаём его TTL.
		s, err := m.client.Auth().Token().LookupSelfWithContext(ctx)
		if err != nil {
			return nil, fmt.Errorf("проверка статического токена: %w", err)
		}
		return tokenLookupToSecret(s, tok), nil

	case "approle":
		material, err := readSecretIDMaterial(m.cfg.Auth)
		if err != nil {
			return nil, fmt.Errorf("получение secret_id: %w", err)
		}
		var opts []approle.LoginOption
		if m.cfg.Auth.Wrapped {
			// Клиент сам развернёт response-wrapped токен и достанет из него secret_id.
			opts = append(opts, approle.WithWrappingToken())
		}
		auth, err := approle.NewAppRoleAuth(
			m.cfg.Auth.RoleID,
			&approle.SecretID{FromString: material},
			opts...,
		)
		if err != nil {
			return nil, fmt.Errorf("подготовка AppRole-аутентификации: %w", err)
		}
		s, err := m.client.Auth().Login(ctx, auth)
		if err != nil {
			return nil, fmt.Errorf("вход по AppRole: %w", err)
		}
		if s == nil || s.Auth == nil || s.Auth.ClientToken == "" {
			return nil, fmt.Errorf("вход по AppRole: Vault не вернул токен")
		}
		return s, nil

	default:
		return nil, fmt.Errorf("неподдерживаемый метод аутентификации %q", method)
	}
}

// tokenLookupToSecret превращает ответ lookup-self в структуру, пригодную для
// LifetimeWatcher: у статического токена нет Auth-блока после логина.
func tokenLookupToSecret(s *vaultapi.Secret, token string) *vaultapi.Secret {
	out := &vaultapi.Secret{Auth: &vaultapi.SecretAuth{ClientToken: token}}
	if s == nil || s.Data == nil {
		return out
	}
	if v, ok := s.Data["ttl"]; ok {
		out.Auth.LeaseDuration = int(toInt64(v))
	}
	if v, ok := s.Data["renewable"]; ok {
		b, _ := v.(bool)
		out.Auth.Renewable = b
	}
	return out
}

// runTokenLifecycle держит токен живым на всём протяжении работы сервиса.
//
// Пока токен продлеваем, его обновляет LifetimeWatcher. Когда продление больше
// невозможно (исчерпан max_ttl, токен отозван, Vault недоступен), выполняется
// повторный логин с экспоненциальной задержкой и джиттером — джиттер нужен,
// чтобы несколько экземпляров RSctl не били в Vault синхронно.
func (m *Manager) runTokenLifecycle(ctx context.Context) {
	const (
		backoffBase = time.Second
		backoffMax  = 5 * time.Minute
	)
	backoff := backoffBase

	for {
		if ctx.Err() != nil {
			return
		}

		authSecret, err := m.login(ctx)
		if err != nil {
			m.setAuthFailed(err)
			m.log.Warn("не удалось аутентифицироваться в Vault, повтор по таймауту",
				"ошибка", err, "повтор_через", backoff.Round(time.Second))
			if !sleepCtx(ctx, withJitter(backoff)) {
				return
			}
			backoff = nextBackoff(backoff, backoffMax)
			continue
		}

		backoff = backoffBase
		m.onAuthenticated(authSecret)
		m.log.Info("аутентификация в Vault выполнена",
			"метод", authMethod(m.cfg),
			"ttl_сек", authSecret.Auth.LeaseDuration,
			"продлеваемый", authSecret.Auth.Renewable)

		// Первичная загрузка секретов сразу после успешного входа.
		m.refreshAll(ctx)

		if !authSecret.Auth.Renewable {
			// Непродлеваемый токен: ждём истечения и логинимся заново.
			ttl := time.Duration(authSecret.Auth.LeaseDuration) * time.Second
			if ttl <= 0 {
				ttl = 30 * time.Minute
			}
			wait := time.Duration(float64(ttl) * 0.8)
			m.log.Info("токен Vault не продлеваем, повторный вход по расписанию", "через", wait.Round(time.Second))
			select {
			case <-ctx.Done():
				return
			case <-m.reauthCh:
				continue
			case <-time.After(wait):
				continue
			}
		}

		if reauth := m.watchToken(ctx, authSecret); !reauth {
			return
		}
	}
}

// watchToken продлевает токен через LifetimeWatcher.
// Возвращает true, если нужно выполнить повторный логин, и false при остановке.
func (m *Manager) watchToken(ctx context.Context, authSecret *vaultapi.Secret) bool {
	watcher, err := m.client.NewLifetimeWatcher(&vaultapi.LifetimeWatcherInput{Secret: authSecret})
	if err != nil {
		m.log.Warn("не удалось создать наблюдатель за временем жизни токена", "ошибка", err)
		return true
	}
	go watcher.Start()
	defer watcher.Stop()

	for {
		select {
		case <-ctx.Done():
			return false

		case <-m.reauthCh:
			m.log.Info("получен запрос на принудительную переаутентификацию в Vault")
			return true

		case err := <-watcher.DoneCh():
			// Наблюдатель завершился: продление больше невозможно.
			if err != nil {
				m.log.Warn("продление токена Vault прекращено, требуется повторный вход", "ошибка", err)
				m.setError(fmt.Errorf("продление токена прекращено: %w", err))
			} else {
				m.log.Info("срок жизни токена Vault исчерпан, выполняется повторный вход")
			}
			return true

		case renewal := <-watcher.RenewCh():
			m.onTokenRenewed(renewal)
		}
	}
}

// TriggerReauth просит менеджер выполнить повторный вход в Vault.
// Вызов неблокирующий: если запрос уже стоит в очереди, новый отбрасывается.
func (m *Manager) TriggerReauth() {
	select {
	case m.reauthCh <- struct{}{}:
	default:
	}
}

// nextBackoff удваивает задержку, не превышая максимум.
func nextBackoff(cur, max time.Duration) time.Duration {
	next := cur * 2
	if next > max {
		return max
	}
	return next
}

// withJitter добавляет к задержке случайный разброс ±20 %.
func withJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	delta := float64(d) * 0.2
	off := (rand.Float64()*2 - 1) * delta
	res := time.Duration(float64(d) + off)
	if res < 0 {
		return 0
	}
	return res
}

// sleepCtx спит указанное время. Возвращает false, если контекст отменён.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// toInt64 приводит значение из JSON-ответа Vault к int64.
// Vault возвращает числа как json.Number, поэтому нужен аккуратный разбор.
func toInt64(v any) int64 {
	switch t := v.(type) {
	case int:
		return int64(t)
	case int64:
		return t
	case float64:
		return int64(t)
	case string:
		var n int64
		_, err := fmt.Sscanf(strings.TrimSpace(t), "%d", &n)
		if err != nil {
			return 0
		}
		return n
	default:
		// json.Number реализует fmt.Stringer.
		if s, ok := v.(fmt.Stringer); ok {
			var n int64
			if _, err := fmt.Sscanf(s.String(), "%d", &n); err == nil {
				return n
			}
		}
		return 0
	}
}
