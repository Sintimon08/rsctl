package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/rsctl/rsctl/internal/config"
)

// newClient создаёт клиент Vault по конфигурации.
//
// TLS проверяется всегда, кроме явного tls_skip_verify — тот сопровождается
// громким предупреждением в журнале на стороне вызывающего кода.
func newClient(cfg config.VaultConfig) (*vaultapi.Client, error) {
	apiCfg := vaultapi.DefaultConfig()
	if apiCfg.Error != nil {
		return nil, fmt.Errorf("конфигурация клиента Vault: %w", apiCfg.Error)
	}
	if cfg.Address != "" {
		apiCfg.Address = cfg.Address
	}
	apiCfg.Timeout = cfg.RequestTimeoutDuration()

	tlsCfg := &vaultapi.TLSConfig{
		Insecure: cfg.TLSSkipVerify,
	}
	if cfg.CACert != "" {
		tlsCfg.CACert = cfg.CACert
	}
	if err := apiCfg.ConfigureTLS(tlsCfg); err != nil {
		return nil, fmt.Errorf("настройка TLS для Vault: %w", err)
	}

	cl, err := vaultapi.NewClient(apiCfg)
	if err != nil {
		return nil, fmt.Errorf("создание клиента Vault: %w", err)
	}
	if cfg.Namespace != "" {
		// Пространства имён поддерживаются только в Vault Enterprise.
		cl.SetNamespace(cfg.Namespace)
	}
	// Клиент не должен наследовать VAULT_TOKEN из окружения при AppRole:
	// токен будет получен логином, иначе можно случайно работать под чужим токеном.
	if strings.EqualFold(authMethod(cfg), "approle") {
		cl.ClearToken()
	}
	return cl, nil
}

// authMethod возвращает нормализованное имя метода аутентификации.
func authMethod(cfg config.VaultConfig) string {
	m := strings.ToLower(strings.TrimSpace(cfg.Auth.Method))
	if m == "" {
		return "approle"
	}
	return m
}

// readSecretIDMaterial читает значение secret_id из заданного источника.
//
// Возвращаемое значение может быть как самим secret_id, так и
// response-wrapped токеном — это определяется флагом auth.wrapped.
func readSecretIDMaterial(a config.VaultAuthConfig) (string, error) {
	source := a.SecretIDSource
	if source == "" {
		source = "systemd_credential"
	}
	ref := a.SecretIDRef

	switch source {
	case "systemd_credential":
		if ref == "" {
			ref = "vault_secret_id"
		}
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return "", fmt.Errorf("secret_id_source=systemd_credential, но переменная CREDENTIALS_DIRECTORY не задана " +
				"(проверьте директиву LoadCredential= в unit-файле; вне systemd используйте source=file или env)")
		}
		return readTrimmedFile(filepath.Join(dir, ref))

	case "file":
		if ref == "" {
			return "", fmt.Errorf("secret_id_source=file требует указания secret_id_ref (путь к файлу)")
		}
		return readTrimmedFile(ref)

	case "env":
		name := ref
		if name == "" {
			name = "RSCTL_VAULT_SECRET_ID"
		}
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			return "", fmt.Errorf("переменная окружения %s пуста или не задана", name)
		}
		return v, nil

	default:
		return "", fmt.Errorf("неизвестный secret_id_source %q", source)
	}
}

// readTrimmedFile читает файл и обрезает пробельные символы.
// Содержимое файла — секрет, поэтому в сообщениях об ошибке фигурирует только путь.
func readTrimmedFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("чтение %s: %w", path, err)
	}
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return "", fmt.Errorf("файл %s пуст", path)
	}
	return v, nil
}

// readStaticToken читает статический токен Vault (метод auth.method=token).
func readStaticToken(a config.VaultAuthConfig) (string, error) {
	source := a.TokenSource
	if source == "" {
		source = "env"
	}
	switch source {
	case "env":
		name := a.TokenRef
		if name == "" {
			name = "VAULT_TOKEN"
		}
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			return "", fmt.Errorf("переменная окружения %s пуста или не задана", name)
		}
		return v, nil
	case "file":
		if a.TokenRef == "" {
			return "", fmt.Errorf("token_source=file требует указания token_ref")
		}
		return readTrimmedFile(a.TokenRef)
	default:
		return "", fmt.Errorf("неизвестный token_source %q", source)
	}
}
