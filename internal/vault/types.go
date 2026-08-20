// Package vault реализует интеграцию с HashiCorp Vault.
//
// Устройство и гарантии:
//
//   - Используется официальный клиент github.com/hashicorp/vault/api.
//     Экспериментальный vault-client-go сознательно не применяется: он до сих
//     пор в статусе beta с пометкой «не использовать в production», а
//     автопродление токенов и аренд в нём не реализовано.
//
//   - Аутентификация — AppRole. role_id секретом не является и живёт в конфиге,
//     secret_id приходит через systemd-credential, файл или переменную окружения
//     и может быть response-wrapped.
//
//   - Ни одно обращение к Vault не происходит синхронно в обработчике запроса.
//     Всё чтение и продление живёт в фоновых горутинах, а data-plane читает
//     готовые значения из кэша. Недоступность Vault не влияет на пропускную
//     способность сервера.
//
//   - Значения секретов никогда не попадают в логи, аудит, ответы API и UI:
//     наружу отдаются только метаданные — путь, версия, TTL, время обновления.
package vault

import (
	"sync"
	"time"
)

// State — обобщённое состояние интеграции.
type State string

const (
	// StateDisabled — интеграция выключена в конфигурации.
	StateDisabled State = "disabled"
	// StateOK — Vault доступен, секреты актуальны.
	StateOK State = "ok"
	// StateDegraded — Vault недоступен, но сервис работает на кэше или резервных значениях.
	StateDegraded State = "degraded"
	// StateDown — Vault недоступен и пригодных значений нет.
	StateDown State = "down"
)

// LeaseInfo — сведения об одной аренде (обычно выпущенный сертификат).
type LeaseInfo struct {
	// Kind — тип аренды: "pki-cert".
	Kind string `json:"kind"`
	// Ref — идентификатор объекта RSctl, к которому относится аренда.
	Ref string `json:"ref"`
	// LeaseID — идентификатор аренды в Vault.
	LeaseID string `json:"lease_id"`
	// IssuedAt — момент выдачи.
	IssuedAt time.Time `json:"issued_at"`
	// ExpiresAt — момент истечения.
	ExpiresAt time.Time `json:"expires_at"`
	// TTLSeconds — сколько осталось до истечения.
	TTLSeconds int64 `json:"ttl_seconds"`
	// Serial — серийный номер сертификата, позволяет увидеть факт ротации.
	Serial string `json:"serial"`
	// Rotations — сколько раз объект уже ротировался.
	Rotations int64 `json:"rotations"`
	// LastError — последняя ошибка обновления, если была.
	LastError string `json:"last_error,omitempty"`
}

// KVEntryStatus — метаданные одного прочитанного секрета KV.
// Значение секрета здесь принципиально отсутствует.
type KVEntryStatus struct {
	Path      string    `json:"path"`
	Version   int       `json:"version"`
	FetchedAt time.Time `json:"fetched_at"`
	Keys      []string  `json:"keys"`
	Error     string    `json:"error,omitempty"`
}

// Status — публичное состояние интеграции для API и админ-панели.
type Status struct {
	Enabled   bool   `json:"enabled"`
	Mode      string `json:"mode"`
	State     State  `json:"state"`
	Address   string `json:"address"`
	Namespace string `json:"namespace,omitempty"`

	AuthMethod    string    `json:"auth_method"`
	Authenticated bool      `json:"authenticated"`
	TokenTTL      int64     `json:"token_ttl_seconds"`
	TokenExpires  time.Time `json:"token_expires_at,omitempty"`
	Renewable     bool      `json:"token_renewable"`

	LastSyncAt  time.Time `json:"last_sync_at,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitempty"`

	RenewCount   int64 `json:"renew_count"`
	ReauthCount  int64 `json:"reauth_count"`
	RefreshCount int64 `json:"refresh_count"`

	Leases []LeaseInfo     `json:"leases"`
	KV     []KVEntryStatus `json:"kv"`

	// UsingFallback сообщает, что действующие значения взяты не из Vault,
	// а из резервного источника (конфиг/окружение).
	UsingFallback bool `json:"using_fallback"`
}

// Secrets — набор секретов приложения, полученных из Vault.
//
// Пароль хранится только в виде хэша; токены — только в виде хэшей.
// Открытые значения не сохраняются нигде за пределами момента проверки.
type Secrets struct {
	AdminUsername     string
	AdminPasswordHash string
	APITokenHashes    []string
	// Content — произвольные значения для тел ответов, ключ → содержимое.
	Content map[string]string
	// Source описывает происхождение: "vault" или "fallback".
	Source string
	// FetchedAt — момент получения.
	FetchedAt time.Time
}

// Clone возвращает глубокую копию набора секретов.
func (s Secrets) Clone() Secrets {
	cp := s
	if s.APITokenHashes != nil {
		cp.APITokenHashes = append([]string(nil), s.APITokenHashes...)
	}
	if s.Content != nil {
		cp.Content = make(map[string]string, len(s.Content))
		for k, v := range s.Content {
			cp.Content[k] = v
		}
	}
	return cp
}

// Cache хранит последние успешно полученные значения.
//
// Смысл кэша: если Vault станет недоступен уже после старта, сервер продолжает
// работать на последних известных корректных значениях, а не падает. Для мишени
// нагрузочного тестирования это обязательное свойство — иначе кратковременная
// недоступность хранилища секретов выглядела бы как отказ бэкенда.
type Cache struct {
	mu      sync.RWMutex
	secrets Secrets
	valid   bool
}

// NewCache создаёт пустой кэш.
func NewCache() *Cache { return &Cache{} }

// Set сохраняет новый набор секретов.
func (c *Cache) Set(s Secrets) {
	c.mu.Lock()
	c.secrets = s.Clone()
	c.valid = true
	c.mu.Unlock()
}

// Get возвращает последний известный набор и признак его наличия.
func (c *Cache) Get() (Secrets, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.valid {
		return Secrets{}, false
	}
	return c.secrets.Clone(), true
}

// Content возвращает значение контента по ключу.
func (c *Cache) Content(key string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.valid {
		return "", false
	}
	v, ok := c.secrets.Content[key]
	return v, ok
}
