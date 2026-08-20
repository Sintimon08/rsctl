package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/secret"
)

// TestPlainPasswordIsHashedAndForgotten проверяет, что пароль открытым текстом
// превращается в хэш при загрузке, а исходное значение не остаётся в структуре.
func TestPlainPasswordIsHashedAndForgotten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	os.WriteFile(path, []byte(`
admin:
  username: admin
  password: открытый-пароль
  api_tokens: ["токен-один", "токен-два"]
`), 0o600)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.Admin.Password != "" {
		t.Error("открытый пароль должен очищаться после хэширования")
	}
	if !secret.ValidHashFormat(cfg.Admin.PasswordHash) {
		t.Errorf("ожидался корректный хэш, получено %q", cfg.Admin.PasswordHash)
	}
	if !secret.VerifyPassword(cfg.Admin.PasswordHash, "открытый-пароль") {
		t.Error("хэш должен проверяться исходным паролем")
	}
	if cfg.Admin.APITokens != nil {
		t.Error("открытые токены должны очищаться после хэширования")
	}
	if len(cfg.Admin.APITokenHashes) != 2 {
		t.Fatalf("ожидалось два хэша токенов, получено %d", len(cfg.Admin.APITokenHashes))
	}
	if cfg.Admin.APITokenHashes[0] != secret.HashToken("токен-один") {
		t.Error("хэш токена вычислен неверно")
	}
}

// TestRedactedRemovesAllSecrets — ключевая проверка: экспорт конфигурации и
// сохранение на диск не должны содержать ни одного секрета.
func TestRedactedRemovesAllSecrets(t *testing.T) {
	cfg := Default()
	cfg.Admin.PasswordHash = "pbkdf2-sha256$1$c2FsdA$aGFzaA"
	cfg.Admin.Password = "открытый"
	cfg.Admin.APITokenHashes = []string{"хэш-токена"}
	cfg.Admin.APITokens = []string{"открытый-токен"}
	cfg.State.TLS = []*model.TLSConfig{
		{ID: "static", Source: model.TLSStatic, CertPEM: "СЕРТИФИКАТ", KeyPEM: "-----BEGIN PRIVATE KEY-----"},
		{ID: "pki", Source: model.TLSVaultPKI, CommonName: "x", CertPEM: "СЕРТИФИКАТ", KeyPEM: "КЛЮЧ"},
	}

	r := cfg.Redacted()

	if r.Admin.PasswordHash != "" || r.Admin.Password != "" {
		t.Error("пароль и его хэш должны быть вырезаны")
	}
	if r.Admin.APITokenHashes != nil || r.Admin.APITokens != nil {
		t.Error("токены должны быть вырезаны")
	}
	for _, tl := range r.State.TLS {
		if tl.KeyPEM != "" {
			t.Errorf("закрытый ключ %s не должен покидать процесс", tl.ID)
		}
	}
	if r.State.TLS[1].CertPEM != "" {
		t.Error("сертификат из Vault не нужно дублировать в файле — он восстанавливается из хранилища")
	}

	// Исходная конфигурация не должна пострадать.
	if cfg.Admin.PasswordHash == "" || cfg.State.TLS[0].KeyPEM == "" {
		t.Error("Redacted не должен изменять исходную конфигурацию")
	}

	// Итоговый YAML не должен содержать секретов ни в каком виде.
	data, err := r.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, needle := range []string{"pbkdf2-sha256", "открытый", "хэш-токена", "PRIVATE KEY", "КЛЮЧ"} {
		if strings.Contains(string(data), needle) {
			t.Errorf("в сериализованной конфигурации найден секрет %q", needle)
		}
	}
}

// TestSaveRedactedIsAtomicAndClean проверяет сохранение на диск.
func TestSaveRedactedIsAtomicAndClean(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.yaml")

	cfg := Default()
	cfg.Admin.PasswordHash = "pbkdf2-sha256$1$c2FsdA$aGFzaA"
	cfg.Control.TLSEnabled = false // явно ложное значение должно сохраниться

	if err := cfg.SaveRedacted(path); err != nil {
		t.Fatalf("SaveRedacted: %v", err)
	}

	data, _ := os.ReadFile(path)
	s := string(data)
	if strings.Contains(s, "pbkdf2-sha256") {
		t.Error("хэш пароля попал в сохранённый файл")
	}
	if !strings.Contains(s, "tls_enabled: false") {
		t.Error("ложное булево значение должно записываться явно, иначе при перечитывании " +
			"подставится значение по умолчанию и поведение молча изменится")
	}
	// Временные файлы не должны оставаться в каталоге.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".rsctl-config-") {
			t.Errorf("остался временный файл %s", e.Name())
		}
	}
}

// TestValidateRejectsBadInput проверяет отклонение некорректной конфигурации.
func TestValidateRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{"порт вне диапазона", func(c *Config) { c.Control.Port = 70000 }},
		{"пустое имя администратора", func(c *Config) { c.Admin.Username = "" }},
		{"хэш пароля неизвестного формата", func(c *Config) { c.Admin.PasswordHash = "bcrypt$..." }},
		{"Vault без адреса", func(c *Config) { c.Vault.Enabled = true; c.Vault.Address = "" }},
		{"неизвестный режим Vault", func(c *Config) {
			c.Vault.Enabled = true
			c.Vault.Address = "https://v"
			c.Vault.Mode = "чтотоещё"
			c.Vault.Auth.RoleID = "r"
		}},
		{"AppRole без role_id", func(c *Config) {
			c.Vault.Enabled = true
			c.Vault.Address = "https://v"
		}},
		{"дублирующийся id слушателя", func(c *Config) {
			c.State.Listeners = []*model.Listener{
				{ID: "a", Proto: model.ProtoHTTP, Port: 1},
				{ID: "a", Proto: model.ProtoHTTP, Port: 2},
			}
		}},
		{"https без ссылки на TLS", func(c *Config) {
			c.State.Listeners = []*model.Listener{{ID: "a", Proto: model.ProtoHTTPS, Port: 443}}
		}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := Default()
			c.mut(cfg)
			if err := cfg.Validate(); err == nil {
				t.Error("ожидалась ошибка валидации, её не было")
			}
		})
	}
}

// TestEnvOverrides проверяет, что переменные окружения перекрывают файл.
func TestEnvOverrides(t *testing.T) {
	t.Setenv("RSCTL_ADMIN_USERNAME", "из-окружения")
	t.Setenv("RSCTL_API_TOKEN", "токен-из-окружения")
	t.Setenv("RSCTL_CONTROL_PORT", "19999")

	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	os.WriteFile(path, []byte("admin:\n  username: из-файла\ncontrol:\n  port: 1234\n"), 0o600)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Admin.Username != "из-окружения" {
		t.Errorf("окружение должно перекрывать файл, получено %q", cfg.Admin.Username)
	}
	if cfg.Control.Port != 19999 {
		t.Errorf("порт из окружения не применён: %d", cfg.Control.Port)
	}
	if len(cfg.Admin.APITokenHashes) != 1 ||
		cfg.Admin.APITokenHashes[0] != secret.HashToken("токен-из-окружения") {
		t.Error("токен из окружения не захэширован и не применён")
	}
}

// TestVaultAddrEnablesIntegration проверяет, что наличие VAULT_ADDR включает
// интеграцию — это ожидаемое поведение, когда переменную выставляет unit-файл.
func TestVaultAddrEnablesIntegration(t *testing.T) {
	t.Setenv("VAULT_ADDR", "https://vault.example:8200")
	t.Setenv("RSCTL_VAULT_ROLE_ID", "роль")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Vault.Enabled {
		t.Error("VAULT_ADDR должен включать интеграцию с Vault")
	}
	if cfg.Vault.Address != "https://vault.example:8200" {
		t.Errorf("адрес Vault не применён: %q", cfg.Vault.Address)
	}
	if cfg.Vault.IsStrict() {
		t.Error("по умолчанию режим должен быть optional: мишень обязана подниматься всегда")
	}
}

// TestDefaultsAreSane проверяет ключевые значения по умолчанию.
func TestDefaultsAreSane(t *testing.T) {
	c := Default()
	if c.Control.BindAddr != "127.0.0.1" {
		t.Error("управляющая плоскость по умолчанию должна слушать только петлевой интерфейс")
	}
	if !c.Control.TLSEnabled {
		t.Error("TLS управляющей плоскости должен быть включён по умолчанию")
	}
	if c.Vault.IsStrict() {
		t.Error("режим Vault по умолчанию должен быть optional")
	}
	if c.Logging.RequestLog {
		t.Error("подробный журнал запросов по умолчанию должен быть выключен — он дорог под нагрузкой")
	}
	if c.Vault.PKI.RotateAtRatio <= 0 || c.Vault.PKI.RotateAtRatio >= 1 {
		t.Errorf("порог ротации вне разумных границ: %v", c.Vault.PKI.RotateAtRatio)
	}
}
