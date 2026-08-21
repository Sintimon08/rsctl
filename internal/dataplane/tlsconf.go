package dataplane

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/model"
)

// tlsVariant — один сертификат слушателя вместе с именами, для которых он
// предъявляется.
type tlsVariant struct {
	spec   *model.TLSConfig
	holder *certstore.Holder
}

// buildTLSConfig собирает конфигурацию TLS слушателя.
//
// Отдельная функция, потому что здесь сходятся четыре независимых вещи:
// выбор сертификата по SNI, границы версий, набор шифров и проверка
// клиентского сертификата. Каждая из них проверяется своим тестом стенда, и
// каждая должна работать независимо от остальных.
func buildTLSConfig(l *model.Listener, variants []tlsVariant) (*tls.Config, error) {
	if len(variants) == 0 {
		return nil, fmt.Errorf("слушатель %s: не задано ни одной конфигурации TLS", l.ID)
	}
	primary := variants[0]

	cfg := &tls.Config{
		MinVersion: tlsVersion(primary.spec.MinVersion, tls.VersionTLS12),
		NextProtos: alpnOr(primary.spec),
	}
	if primary.spec.MaxVersion != "" {
		cfg.MaxVersion = tlsVersion(primary.spec.MaxVersion, tls.VersionTLS13)
	}
	if ids := cipherIDs(primary.spec.CipherSuites); len(ids) > 0 {
		cfg.CipherSuites = ids
	}

	// Выбор по SNI идёт через колбэк, а не через список сертификатов: они
	// живут в держателях и подменяются на лету, поэтому решать, какой
	// предъявить, можно только в момент рукопожатия.
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		for _, v := range variants {
			if v.spec.MatchesSNI(hello.ServerName) {
				return v.holder.GetCertificate(hello)
			}
		}
		if l.StrictSNI {
			// Отказ рукопожатия — это и есть наблюдаемое поведение
			// strict-sni. Предъявить запасной сертификат значило бы
			// проверить прямо противоположное.
			return nil, fmt.Errorf("слушатель %s: нет сертификата для имени %q",
				l.ID, hello.ServerName)
		}
		return primary.holder.GetCertificate(hello)
	}

	if err := applyClientAuth(cfg, primary.spec); err != nil {
		return nil, fmt.Errorf("слушатель %s: %w", l.ID, err)
	}
	return cfg, nil
}

// applyClientAuth настраивает проверку клиентского сертификата.
func applyClientAuth(cfg *tls.Config, spec *model.TLSConfig) error {
	switch spec.ClientAuth {
	case "", "none":
		return nil
	case "optional":
		// Именно VerifyIfGiven, а не RequestClientCert: сертификат
		// необязателен, но предъявленный обязан быть настоящим. Иначе
		// «optional» означало бы «не проверяем вовсе», и отличить его от
		// отключённой проверки было бы нечем.
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	case "required":
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	default:
		return fmt.Errorf("неизвестный client_auth %q", spec.ClientAuth)
	}

	pem, err := clientCAPEM(spec)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("не удалось разобрать ни одного сертификата из client_ca")
	}
	cfg.ClientCAs = pool
	return nil
}

// clientCAPEM читает цепочку доверия для проверки клиента.
func clientCAPEM(spec *model.TLSConfig) ([]byte, error) {
	if spec.ClientCAPEM != "" {
		return []byte(spec.ClientCAPEM), nil
	}
	if spec.ClientCAFile == "" {
		return nil, fmt.Errorf("не задан ни client_ca_pem, ни client_ca_file")
	}
	b, err := os.ReadFile(spec.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("чтение client_ca_file: %w", err)
	}
	return b, nil
}

// tlsVersion переводит строку версии в константу.
func tlsVersion(s string, def uint16) uint16 {
	switch s {
	case "1.2":
		return tls.VersionTLS12
	case "1.3":
		return tls.VersionTLS13
	}
	return def
}

// alpnOr возвращает список ALPN, подставляя значение по умолчанию.
func alpnOr(spec *model.TLSConfig) []string {
	if len(spec.ALPN) > 0 {
		return spec.ALPN
	}
	// По умолчанию согласуем HTTP/2 и HTTP/1.1: так HTTPS-слушатель
	// автоматически обслуживает и HTTP/2.
	return []string{"h2", "http/1.1"}
}

// cipherIDs переводит имена шифров в коды, пропуская неизвестные.
// Неизвестные отсекаются проверкой конфигурации, здесь они уже невозможны.
func cipherIDs(names []string) []uint16 {
	out := make([]uint16, 0, len(names))
	for _, n := range names {
		if id, ok := model.CipherByName(n); ok {
			out = append(out, id)
		}
	}
	return out
}
