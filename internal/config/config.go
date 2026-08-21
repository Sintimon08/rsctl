// Package config описывает конфигурацию RSctl, её загрузку из YAML,
// значения по умолчанию, наложение переменных окружения и валидацию.
//
// Принцип обращения с секретами: файл конфигурации не обязан их содержать.
// Приоритет источников — Vault, затем systemd-credentials, затем переменные
// окружения, и только затем значения из файла. При сохранении конфигурации
// на диск все секреты вырезаются (см. Redacted).
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/secret"
)

// Config — корневая конфигурация сервиса.
type Config struct {
	// ServerID — как этот экземпляр называет себя в ответах.
	//
	// Значение уходит клиенту заголовком BackendHeader и служит единственным
	// способом узнать, какой именно бэкенд обслужил запрос. Без него
	// генератор нагрузки не может посчитать распределение, а значит и
	// проверить работу балансировщика — то есть теряется смысл стенда.
	ServerID string `json:"server_id" yaml:"server_id"`

	// BackendHeader — имя заголовка с ServerID. Пустое значение выключает
	// его добавление; по умолчанию X-Backend — то же соглашение, что
	// используется в RSgen по умолчанию.
	BackendHeader string `json:"backend_header" yaml:"backend_header"`

	// DataDir — каталог для персистентного состояния и журналов.
	DataDir string `json:"data_dir" yaml:"data_dir"`

	Control     ControlConfig `json:"control" yaml:"control"`
	Admin       AdminConfig   `json:"admin" yaml:"admin"`
	Vault       VaultConfig   `json:"vault" yaml:"vault"`
	Performance PerfConfig    `json:"performance" yaml:"performance"`
	Logging     LoggingConfig `json:"logging" yaml:"logging"`

	// State — стартовое состояние data-plane.
	State StateConfig `json:"state" yaml:"state"`

	// path запоминает, откуда конфигурация была загружена.
	path string `yaml:"-"`
}

// ControlConfig — параметры управляющей плоскости (API и админ-панель).
//
// По умолчанию слушает только петлевой интерфейс: управляющий порт намеренно
// отделён от тестового трафика, чтобы нагрузка не влияла на управление,
// а управление не было доступно из нагрузочной сети.
type ControlConfig struct {
	BindAddr string `json:"bind_addr" yaml:"bind_addr"`
	Port     int    `json:"port" yaml:"port"`

	// TLSEnabled включает HTTPS для управляющей плоскости.
	TLSEnabled bool `json:"tls_enabled" yaml:"tls_enabled"`
	// TLSCertFile/TLSKeyFile — статические файлы сертификата.
	// Если пусты и TLSEnabled=true, будет выпущен самоподписанный сертификат.
	TLSCertFile string `json:"tls_cert_file" yaml:"tls_cert_file"`
	TLSKeyFile  string `json:"tls_key_file" yaml:"tls_key_file"`
	// TLSVaultRef — идентификатор TLS-конфигурации из state.tls,
	// если сертификат управляющей плоскости берётся из Vault.
	TLSVaultRef string `json:"tls_vault_ref" yaml:"tls_vault_ref"`

	// TrustedProxies — список CIDR, которым доверяем заголовку X-Forwarded-For.
	TrustedProxies []string `json:"trusted_proxies" yaml:"trusted_proxies"`
}

// AdminConfig — учётные данные и параметры доступа.
type AdminConfig struct {
	Username string `json:"username" yaml:"username"`
	// PasswordHash — хэш в формате пакета secret. Основной способ задать пароль в файле.
	PasswordHash string `json:"password_hash" yaml:"password_hash"`
	// Password — пароль открытым текстом. Допустим только для лабораторных стендов;
	// при загрузке немедленно хэшируется, а поле очищается.
	Password string `json:"password" yaml:"password"`

	// APITokens — bearer-токены открытым текстом (лаборатория). Хэшируются при загрузке.
	APITokens []string `json:"api_tokens" yaml:"api_tokens"`
	// APITokenHashes — предвычисленные SHA-256 хэши токенов.
	APITokenHashes []string `json:"api_token_hashes" yaml:"api_token_hashes"`

	SessionTTL string `json:"session_ttl" yaml:"session_ttl"`
	// MaxLoginAttempts — число неудачных попыток до временной блокировки источника.
	MaxLoginAttempts int    `json:"max_login_attempts" yaml:"max_login_attempts"`
	LockoutDuration  string `json:"lockout_duration" yaml:"lockout_duration"`
	// APIRateLimitPerMin ограничивает частоту управляющих вызовов с одного адреса.
	APIRateLimitPerMin int `json:"api_rate_limit_per_min" yaml:"api_rate_limit_per_min"`
}

// SessionTTLDuration возвращает разобранное время жизни сессии.
func (a AdminConfig) SessionTTLDuration() time.Duration {
	d, err := time.ParseDuration(a.SessionTTL)
	if err != nil || d <= 0 {
		return 8 * time.Hour
	}
	return d
}

// LockoutDurationParsed возвращает разобранное время блокировки.
func (a AdminConfig) LockoutDurationParsed() time.Duration {
	d, err := time.ParseDuration(a.LockoutDuration)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

// VaultConfig — параметры интеграции с HashiCorp Vault.
type VaultConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// Mode: optional — при недоступности Vault сервис стартует на резервных значениях;
	// strict — без Vault старт запрещён.
	Mode string `json:"mode" yaml:"mode"`

	Address   string `json:"address" yaml:"address"`
	Namespace string `json:"namespace" yaml:"namespace"`
	CACert    string `json:"ca_cert" yaml:"ca_cert"`
	// TLSSkipVerify отключает проверку сертификата Vault. Только для лаборатории.
	TLSSkipVerify bool `json:"tls_skip_verify" yaml:"tls_skip_verify"`

	Auth VaultAuthConfig `json:"auth" yaml:"auth"`
	KV   VaultKVConfig   `json:"kv" yaml:"kv"`
	PKI  VaultPKIConfig  `json:"pki" yaml:"pki"`

	// RefreshInterval — период фонового перечитывания KV.
	RefreshInterval string `json:"refresh_interval" yaml:"refresh_interval"`
	// RequestTimeout — таймаут одного обращения к Vault.
	RequestTimeout string `json:"request_timeout" yaml:"request_timeout"`
}

// IsStrict сообщает, запрещён ли старт без Vault.
func (v VaultConfig) IsStrict() bool { return strings.EqualFold(v.Mode, "strict") }

// RefreshIntervalDuration возвращает период обновления KV.
func (v VaultConfig) RefreshIntervalDuration() time.Duration {
	d, err := time.ParseDuration(v.RefreshInterval)
	if err != nil || d <= 0 {
		return 5 * time.Minute
	}
	return d
}

// RequestTimeoutDuration возвращает таймаут обращения к Vault.
func (v VaultConfig) RequestTimeoutDuration() time.Duration {
	d, err := time.ParseDuration(v.RequestTimeout)
	if err != nil || d <= 0 {
		return 15 * time.Second
	}
	return d
}

// VaultAuthConfig — параметры аутентификации в Vault.
type VaultAuthConfig struct {
	// Method: approle (по умолчанию) или token.
	Method string `json:"method" yaml:"method"`

	// RoleID не является секретом и может храниться в файле конфигурации.
	RoleID string `json:"role_id" yaml:"role_id"`

	// SecretIDSource: systemd_credential | file | env.
	SecretIDSource string `json:"secret_id_source" yaml:"secret_id_source"`
	// SecretIDRef интерпретируется в зависимости от источника:
	// имя credential, путь к файлу или имя переменной окружения.
	SecretIDRef string `json:"secret_id_ref" yaml:"secret_id_ref"`
	// Wrapped: secret_id приходит в виде response-wrapped токена и требует разворачивания.
	Wrapped bool `json:"wrapped" yaml:"wrapped"`

	// TokenSource используется при Method == token: env | file.
	TokenSource string `json:"token_source" yaml:"token_source"`
	TokenRef    string `json:"token_ref" yaml:"token_ref"`
}

// VaultKVConfig — расположение секретов в KV v2.
type VaultKVConfig struct {
	Mount         string `json:"mount" yaml:"mount"`
	APITokensPath string `json:"api_tokens_path" yaml:"api_tokens_path"`
	AdminPath     string `json:"admin_path" yaml:"admin_path"`
	ContentPrefix string `json:"content_prefix" yaml:"content_prefix"`
}

// VaultPKIConfig — параметры выпуска сертификатов.
type VaultPKIConfig struct {
	Mount string `json:"mount" yaml:"mount"`
	Role  string `json:"role" yaml:"role"`
	// RotateAtRatio — доля TTL, по достижении которой сертификат перевыпускается.
	// 0.66 означает перевыпуск примерно на двух третях срока жизни.
	RotateAtRatio float64 `json:"rotate_at_ratio" yaml:"rotate_at_ratio"`
	// RotateJitterRatio задаёт случайный разброс момента ротации,
	// чтобы несколько экземпляров не обращались к Vault одновременно.
	RotateJitterRatio float64 `json:"rotate_jitter_ratio" yaml:"rotate_jitter_ratio"`
	// MinCheckInterval — минимальный период между проверками срока действия.
	MinCheckInterval string `json:"min_check_interval" yaml:"min_check_interval"`
}

// MinCheckIntervalDuration возвращает минимальный период проверки сертификатов.
func (p VaultPKIConfig) MinCheckIntervalDuration() time.Duration {
	d, err := time.ParseDuration(p.MinCheckInterval)
	if err != nil || d <= 0 {
		return 30 * time.Second
	}
	return d
}

// PerfConfig — параметры производительности data-plane.
type PerfConfig struct {
	// GOMAXPROCS: 0 — оставить значение среды выполнения.
	GOMAXPROCS int `json:"gomaxprocs" yaml:"gomaxprocs"`
	// ReusePort включает SO_REUSEPORT: несколько сокетов на один порт,
	// что даёт распределение accept по ядрам.
	ReusePort bool `json:"reuse_port" yaml:"reuse_port"`
	// AcceptorsPerListener — число параллельных сокетов при ReusePort.
	AcceptorsPerListener int `json:"acceptors_per_listener" yaml:"acceptors_per_listener"`

	ReadTimeoutMS       int `json:"read_timeout_ms" yaml:"read_timeout_ms"`
	WriteTimeoutMS      int `json:"write_timeout_ms" yaml:"write_timeout_ms"`
	IdleTimeoutMS       int `json:"idle_timeout_ms" yaml:"idle_timeout_ms"`
	ReadHeaderTimeoutMS int `json:"read_header_timeout_ms" yaml:"read_header_timeout_ms"`
	MaxHeaderBytes      int `json:"max_header_bytes" yaml:"max_header_bytes"`
	// DisableKeepAlive выключает keep-alive (для отдельных сценариев тестирования).
	DisableKeepAlive bool `json:"disable_keep_alive" yaml:"disable_keep_alive"`
	// ShutdownGraceMS — сколько ждать дренажа соединений при остановке слушателя.
	ShutdownGraceMS int `json:"shutdown_grace_ms" yaml:"shutdown_grace_ms"`
	// ProxyHeaderTimeoutMS — предел на чтение заголовка PROXY protocol.
	//
	// Отсчитывается от приёма соединения. Без него клиент, открывший
	// соединение и замолчавший, держал бы горутину и дескриптор до общего
	// таймаута чтения, который на порту с длинными запросами измеряется
	// минутами.
	ProxyHeaderTimeoutMS int `json:"proxy_header_timeout_ms" yaml:"proxy_header_timeout_ms"`
}

// LoggingConfig — параметры журналирования.
type LoggingConfig struct {
	Level string `json:"level" yaml:"level"`
	// RequestLog включает подробный журнал каждого входящего запроса.
	// Под нагрузкой это дорого, поэтому по умолчанию выключено.
	RequestLog bool `json:"request_log" yaml:"request_log"`
	// RequestLogSample: 1 — писать каждый запрос, N — каждый N-й.
	RequestLogSample int `json:"request_log_sample" yaml:"request_log_sample"`
	// RecentRequests — размер кольцевого буфера последних запросов для дашборда.
	RecentRequests int `json:"recent_requests" yaml:"recent_requests"`
	// AuditFile — путь к журналу управляющих действий; пусто — только в памяти.
	AuditFile string `json:"audit_file" yaml:"audit_file"`
	// AuditRing — размер кольцевого буфера аудита в памяти.
	AuditRing int `json:"audit_ring" yaml:"audit_ring"`
}

// StateConfig — стартовое состояние data-plane.
type StateConfig struct {
	Listeners []*model.Listener  `json:"listeners" yaml:"listeners"`
	Routes    []*model.Route     `json:"routes" yaml:"routes"`
	Responses []*model.Response  `json:"responses" yaml:"responses"`
	TLS       []*model.TLSConfig `json:"tls" yaml:"tls"`
	Health    *model.HealthState `json:"health" yaml:"health"`
}

// Default возвращает конфигурацию со всеми значениями по умолчанию.
func Default() *Config {
	// Имя узла как значение по умолчанию: на стенде из нескольких мишеней
	// они и различаются именами машин, а безымянный бэкенд сделал бы
	// распределение неразличимым.
	host, _ := os.Hostname()
	if host == "" {
		host = "rsctl"
	}
	return &Config{
		ServerID:      host,
		BackendHeader: "X-Backend",
		DataDir:       "/var/lib/rsctl",
		Control: ControlConfig{
			BindAddr:   "127.0.0.1",
			Port:       8443,
			TLSEnabled: true,
		},
		Admin: AdminConfig{
			Username:           "admin",
			SessionTTL:         "8h",
			MaxLoginAttempts:   5,
			LockoutDuration:    "5m",
			APIRateLimitPerMin: 600,
		},
		Vault: VaultConfig{
			Enabled: false,
			Mode:    "optional",
			Auth: VaultAuthConfig{
				Method:         "approle",
				SecretIDSource: "systemd_credential",
				SecretIDRef:    "vault_secret_id",
			},
			KV: VaultKVConfig{
				Mount:         "kv",
				APITokensPath: "rsctl/api-tokens",
				AdminPath:     "rsctl/admin",
				ContentPrefix: "rsctl/content",
			},
			PKI: VaultPKIConfig{
				Mount:             "pki",
				Role:              "rsctl-role",
				RotateAtRatio:     0.66,
				RotateJitterRatio: 0.05,
				MinCheckInterval:  "30s",
			},
			RefreshInterval: "5m",
			RequestTimeout:  "15s",
		},
		Performance: PerfConfig{
			GOMAXPROCS:           0,
			ReusePort:            true,
			AcceptorsPerListener: 0, // 0 — по числу ядер
			// Пределы на чтение тела и запись ответа по умолчанию сняты.
			//
			// Каждый из них заставляет стандартную библиотеку ставить срок на
			// сокет перед каждым запросом, а это системный вызов на ровном
			// месте: замер показал 3.4% процессорного времени мишени и около
			// полутора тысяч запросов в секунду из пятидесяти. Мишень
			// нагрузочного стенда не имеет права быть узким местом, поэтому
			// цена признана несоразмерной.
			//
			// Защита при этом остаётся: ReadHeaderTimeout закрывает медленную
			// отправку заголовков, то есть slowloris, а IdleTimeout забирает
			// простаивающие соединения. Без пределов остаются чтение тела и
			// запись ответа — то, чем злоупотребляет медленный читатель.
			// Кому это важно, задаёт read_timeout_ms и write_timeout_ms явно,
			// хоть на весь сервер, хоть на отдельный слушатель.
			ReadTimeoutMS:        0,
			WriteTimeoutMS:       0,
			IdleTimeoutMS:        90000,
			ReadHeaderTimeoutMS:  5000,
			MaxHeaderBytes:       1 << 20,
			ShutdownGraceMS:      5000,
			ProxyHeaderTimeoutMS: 3000,
		},
		Logging: LoggingConfig{
			Level:            "info",
			RequestLog:       false,
			RequestLogSample: 1,
			RecentRequests:   200,
			AuditRing:        1000,
		},
		State: StateConfig{},
	}
}

// Load читает конфигурацию из файла, накладывает значения по умолчанию,
// затем переменные окружения, и проверяет результат.
//
// Если path пуст, возвращается конфигурация по умолчанию с наложенным окружением.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("чтение конфигурации %s: %w", path, err)
		}
		// Декодируем поверх значений по умолчанию: незаданные поля сохранят их.
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("разбор конфигурации %s: %w", path, err)
		}
		cfg.path = path
	}
	applyEnv(cfg)
	if err := normalize(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Path возвращает путь, из которого была загружена конфигурация.
func (c *Config) Path() string { return c.path }

// SetPath задаёт путь для последующего сохранения.
func (c *Config) SetPath(p string) { c.path = p }

// applyEnv накладывает переменные окружения. Секреты приходят преимущественно отсюда.
func applyEnv(c *Config) {
	if v := os.Getenv("RSCTL_DATA_DIR"); v != "" {
		c.DataDir = v
	}
	if v := os.Getenv("RSCTL_CONTROL_BIND"); v != "" {
		c.Control.BindAddr = v
	}
	if v := os.Getenv("RSCTL_CONTROL_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			c.Control.Port = p
		}
	}
	if v := os.Getenv("RSCTL_ADMIN_USERNAME"); v != "" {
		c.Admin.Username = v
	}
	if v := os.Getenv("RSCTL_ADMIN_PASSWORD_HASH"); v != "" {
		c.Admin.PasswordHash = v
	}
	if v := os.Getenv("RSCTL_ADMIN_PASSWORD"); v != "" {
		c.Admin.Password = v
	}
	if v := os.Getenv("RSCTL_API_TOKEN"); v != "" {
		c.Admin.APITokens = append(c.Admin.APITokens, v)
	}
	if v := os.Getenv("RSCTL_API_TOKENS"); v != "" {
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				c.Admin.APITokens = append(c.Admin.APITokens, t)
			}
		}
	}

	// Стандартные переменные Vault имеют приоритет над файлом:
	// именно их выставляет systemd-юнит.
	if v := os.Getenv("VAULT_ADDR"); v != "" {
		c.Vault.Address = v
		if !c.Vault.Enabled && os.Getenv("RSCTL_VAULT_ENABLED") == "" {
			// Наличие VAULT_ADDR — явный признак намерения использовать Vault.
			c.Vault.Enabled = true
		}
	}
	if v := os.Getenv("VAULT_NAMESPACE"); v != "" {
		c.Vault.Namespace = v
	}
	if v := os.Getenv("VAULT_CACERT"); v != "" {
		c.Vault.CACert = v
	}
	if v := os.Getenv("RSCTL_VAULT_ENABLED"); v != "" {
		c.Vault.Enabled = isTrue(v)
	}
	if v := os.Getenv("RSCTL_VAULT_MODE"); v != "" {
		c.Vault.Mode = v
	}
	if v := os.Getenv("RSCTL_VAULT_ROLE_ID"); v != "" {
		c.Vault.Auth.RoleID = v
	}
	if v := os.Getenv("RSCTL_LOG_LEVEL"); v != "" {
		c.Logging.Level = v
	}
}

func isTrue(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// normalize приводит конфигурацию к каноническому виду:
// хэширует пароль и токены, заданные открытым текстом, и подставляет умолчания.
func normalize(c *Config) error {
	if c.Admin.Password != "" {
		h, err := secret.HashPassword(c.Admin.Password)
		if err != nil {
			return fmt.Errorf("хэширование пароля администратора: %w", err)
		}
		c.Admin.PasswordHash = h
		// Открытый пароль немедленно забываем, чтобы он не утёк в persist или в логи.
		c.Admin.Password = ""
	}
	for _, t := range c.Admin.APITokens {
		if t == "" {
			continue
		}
		c.Admin.APITokenHashes = append(c.Admin.APITokenHashes, secret.HashToken(t))
	}
	c.Admin.APITokens = nil

	if c.Logging.RequestLogSample < 1 {
		c.Logging.RequestLogSample = 1
	}
	if c.Logging.RecentRequests <= 0 {
		c.Logging.RecentRequests = 200
	}
	if c.Logging.AuditRing <= 0 {
		c.Logging.AuditRing = 1000
	}
	if c.Vault.PKI.RotateAtRatio <= 0 || c.Vault.PKI.RotateAtRatio >= 1 {
		c.Vault.PKI.RotateAtRatio = 0.66
	}
	if c.Vault.PKI.RotateJitterRatio < 0 || c.Vault.PKI.RotateJitterRatio >= 0.5 {
		c.Vault.PKI.RotateJitterRatio = 0.05
	}
	if c.Performance.ShutdownGraceMS <= 0 {
		c.Performance.ShutdownGraceMS = 5000
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/rsctl"
	}
	if c.Logging.AuditFile == "" {
		c.Logging.AuditFile = filepath.Join(c.DataDir, "audit.log")
	}
	if c.State.Health == nil {
		c.State.Health = &model.HealthState{Ready: true, ErrorStatus: 503}
	}
	if c.State.Health.ErrorStatus == 0 {
		c.State.Health.ErrorStatus = 503
	}
	return nil
}

// Validate проверяет согласованность конфигурации.
func (c *Config) Validate() error {
	if c.Control.Port < 1 || c.Control.Port > 65535 {
		return fmt.Errorf("control.port %d вне диапазона 1..65535", c.Control.Port)
	}
	if c.Admin.Username == "" {
		return fmt.Errorf("admin.username не может быть пустым")
	}
	if c.Admin.PasswordHash != "" && !secret.ValidHashFormat(c.Admin.PasswordHash) {
		return fmt.Errorf("admin.password_hash имеет неизвестный формат (ожидается pbkdf2-sha256$...)")
	}
	if c.Vault.Enabled {
		if c.Vault.Address == "" {
			return fmt.Errorf("vault.address обязателен при vault.enabled=true")
		}
		switch strings.ToLower(c.Vault.Mode) {
		case "", "optional", "strict":
		default:
			return fmt.Errorf("vault.mode должен быть optional или strict, получено %q", c.Vault.Mode)
		}
		switch strings.ToLower(c.Vault.Auth.Method) {
		case "", "approle":
			if c.Vault.Auth.RoleID == "" {
				return fmt.Errorf("vault.auth.role_id обязателен для метода approle")
			}
			switch c.Vault.Auth.SecretIDSource {
			case "", "systemd_credential", "file", "env":
			default:
				return fmt.Errorf("vault.auth.secret_id_source: неизвестное значение %q", c.Vault.Auth.SecretIDSource)
			}
		case "token":
			switch c.Vault.Auth.TokenSource {
			case "", "env", "file":
			default:
				return fmt.Errorf("vault.auth.token_source: неизвестное значение %q", c.Vault.Auth.TokenSource)
			}
		default:
			return fmt.Errorf("vault.auth.method: неизвестное значение %q", c.Vault.Auth.Method)
		}
	}
	seenListener := map[string]bool{}
	for _, l := range c.State.Listeners {
		if err := l.Validate(); err != nil {
			return err
		}
		if seenListener[l.ID] {
			return fmt.Errorf("дублирующийся id слушателя %q", l.ID)
		}
		seenListener[l.ID] = true
	}
	seenResp := map[string]bool{}
	for _, r := range c.State.Responses {
		if err := r.Validate(); err != nil {
			return err
		}
		if seenResp[r.ID] {
			return fmt.Errorf("дублирующийся id ответа %q", r.ID)
		}
		seenResp[r.ID] = true
	}
	seenRoute := map[string]bool{}
	for _, r := range c.State.Routes {
		if err := r.Validate(); err != nil {
			return err
		}
		if seenRoute[r.ID] {
			return fmt.Errorf("дублирующийся id маршрута %q", r.ID)
		}
		seenRoute[r.ID] = true
	}
	seenTLS := map[string]bool{}
	for _, t := range c.State.TLS {
		if err := t.Validate(); err != nil {
			return err
		}
		if seenTLS[t.ID] {
			return fmt.Errorf("дублирующийся id TLS-конфигурации %q", t.ID)
		}
		seenTLS[t.ID] = true
	}
	if c.State.Health != nil {
		if err := c.State.Health.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Redacted возвращает копию конфигурации, пригодную для сохранения на диск
// и для отдачи через API: все секретные значения вырезаны.
//
// Вырезаются: хэш пароля, хэши токенов, PEM-содержимое сертификатов и ключей.
// Это гарантирует, что POST /config/save не запишет секреты в файл,
// а GET /config не покажет их в ответе.
func (c *Config) Redacted() *Config {
	cp := *c

	cp.Admin.Password = ""
	cp.Admin.PasswordHash = ""
	cp.Admin.APITokens = nil
	cp.Admin.APITokenHashes = nil

	cp.State.TLS = make([]*model.TLSConfig, 0, len(c.State.TLS))
	for _, t := range c.State.TLS {
		t2 := *t
		// Материал ключа не покидает память процесса ни при каких обстоятельствах.
		t2.KeyPEM = ""
		if t2.Source != model.TLSStatic {
			// Для нестатических источников сертификат восстанавливается из Vault,
			// хранить его копию в файле незачем.
			t2.CertPEM = ""
		}
		cp.State.TLS = append(cp.State.TLS, &t2)
	}
	return &cp
}

// Marshal сериализует конфигурацию в YAML.
func (c *Config) Marshal() ([]byte, error) {
	var sb strings.Builder
	sb.WriteString("# Конфигурация RSctl. Сгенерировано автоматически.\n")
	sb.WriteString("# Секреты в этот файл не записываются: они приходят из Vault,\n")
	sb.WriteString("# systemd-credentials или переменных окружения.\n")
	body, err := yaml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("сериализация конфигурации: %w", err)
	}
	sb.Write(body)
	return []byte(sb.String()), nil
}

// SaveRedacted атомарно сохраняет конфигурацию без секретов по указанному пути.
// Если path пуст, используется путь, из которого конфигурация была загружена.
func (c *Config) SaveRedacted(path string) error {
	if path == "" {
		path = c.path
	}
	if path == "" {
		return fmt.Errorf("не задан путь для сохранения конфигурации")
	}
	data, err := c.Redacted().Marshal()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rsctl-config-*.yaml")
	if err != nil {
		return fmt.Errorf("создание временного файла: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("запись конфигурации: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("сброс на диск: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("закрытие временного файла: %w", err)
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return fmt.Errorf("установка прав: %w", err)
	}
	// Переименование в пределах каталога атомарно: конфигурация не окажется
	// повреждённой, даже если процесс упадёт в момент записи.
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("замена файла конфигурации: %w", err)
	}
	return nil
}

// StateConfigFromSnapshot превращает слепок состояния движка в секцию конфигурации.
// Используется при сохранении текущего состояния на диск (POST /config/save).
func StateConfigFromSnapshot(s model.Snapshot) StateConfig {
	h := s.Health
	return StateConfig{
		Listeners: s.Listeners,
		Routes:    s.Routes,
		Responses: s.Responses,
		TLS:       s.TLS,
		Health:    &h,
	}
}
