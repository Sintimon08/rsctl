// Команда rsctl — управляемый сервер-мишень для нагрузочного тестирования
// балансировщика нагрузки.
//
// Запускается как служба systemd. Управляющая плоскость (REST API и
// админ-панель) слушает отдельный порт, отделённый от тестового трафика.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rsctl/rsctl/internal/certstore"
	"github.com/rsctl/rsctl/internal/config"
	"github.com/rsctl/rsctl/internal/controlplane/api"
	"github.com/rsctl/rsctl/internal/controlplane/ui"
	"github.com/rsctl/rsctl/internal/engine"
	"github.com/rsctl/rsctl/internal/model"
	"github.com/rsctl/rsctl/internal/secret"
)

// version подставляется при сборке через -ldflags.
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "rsctl: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		cfgPath   = flag.String("config", "", "путь к файлу конфигурации YAML")
		showVer   = flag.Bool("version", false, "показать версию и выйти")
		checkOnly = flag.Bool("check", false, "проверить конфигурацию и выйти")
		hashPw    = flag.String("hash-password", "", "вычислить хэш пароля и выйти")
		genToken  = flag.Bool("gen-token", false, "сгенерировать API-токен и его хэш, затем выйти")
	)
	flag.Usage = usage
	flag.Parse()

	api.Version = version

	switch {
	case *showVer:
		fmt.Printf("rsctl %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return nil

	case *hashPw != "":
		h, err := secret.HashPassword(*hashPw)
		if err != nil {
			return err
		}
		fmt.Println(h)
		fmt.Fprintln(os.Stderr, "\nПоместите значение в admin.password_hash или в переменную RSCTL_ADMIN_PASSWORD_HASH.")
		return nil

	case *genToken:
		t, err := secret.NewToken()
		if err != nil {
			return err
		}
		fmt.Println("токен:", t)
		fmt.Println("хэш:  ", secret.HashToken(t))
		fmt.Fprintln(os.Stderr, "\nТокен показан один раз: сохраните его. "+
			"В конфигурацию или в Vault помещайте хэш (admin.api_token_hashes / поле token_hashes).")
		return nil
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *checkOnly {
		fmt.Println("конфигурация корректна")
		return nil
	}

	log := newLogger(cfg.Logging.Level)
	slog.SetDefault(log)

	if cfg.Performance.GOMAXPROCS > 0 {
		runtime.GOMAXPROCS(cfg.Performance.GOMAXPROCS)
	}
	log.Info("запуск rsctl",
		"версия", version,
		"go", runtime.Version(),
		"ядер", runtime.NumCPU(),
		"gomaxprocs", runtime.GOMAXPROCS(0))

	warnIfNoCredentials(cfg, log)

	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		log.Warn("не удалось создать каталог данных", "путь", cfg.DataDir, "ошибка", err)
	}

	eng, err := engine.New(cfg, log)
	if err != nil {
		return err
	}

	// Контекст жизни процесса отменяется по сигналу завершения.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := eng.Start(ctx); err != nil {
		return fmt.Errorf("запуск движка: %w", err)
	}

	srv, err := buildControlServer(cfg, eng, log)
	if err != nil {
		_ = eng.Stop(context.Background())
		return err
	}

	// Обработка SIGHUP: перечитать конфигурацию и секреты без перезапуска.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go handleReload(ctx, hup, cfg, eng, log)

	errCh := make(chan error, 1)
	go func() {
		addr := net.JoinHostPort(cfg.Control.BindAddr, strconv.Itoa(cfg.Control.Port))
		scheme := "http"
		if cfg.Control.TLSEnabled {
			scheme = "https"
		}
		log.Info("управляющая плоскость доступна",
			"адрес", fmt.Sprintf("%s://%s", scheme, addr),
			"панель", fmt.Sprintf("%s://%s/", scheme, addr))

		var serveErr error
		if cfg.Control.TLSEnabled {
			serveErr = srv.ListenAndServeTLS("", "")
		} else {
			log.Warn("управляющая плоскость работает без TLS (control.tls_enabled=false); " +
				"допустимо только на петлевом интерфейсе")
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
	}()

	select {
	case <-ctx.Done():
		log.Info("получен сигнал завершения, начинается корректная остановка")
	case err := <-errCh:
		log.Error("управляющая плоскость завершилась с ошибкой", "ошибка", err)
		stop()
	}

	// Корректная остановка: сначала перестаём принимать управляющие вызовы,
	// затем гасим слушатели трафика с дренажом соединений.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Warn("управляющая плоскость остановлена принудительно", "ошибка", err)
	}
	if err := eng.Stop(shutdownCtx); err != nil {
		log.Warn("ошибка при остановке движка", "ошибка", err)
	}
	log.Info("rsctl остановлен")
	return nil
}

// usage печатает справку по запуску.
func usage() {
	fmt.Fprintf(os.Stderr, `rsctl — управляемый сервер-мишень для нагрузочного тестирования.

Использование:
  rsctl --config /etc/rsctl/config.yaml
  rsctl --check --config /etc/rsctl/config.yaml
  rsctl --hash-password 'пароль'
  rsctl --gen-token
  rsctl --version

Параметры:
`)
	flag.PrintDefaults()
	fmt.Fprintf(os.Stderr, `
Переменные окружения:
  RSCTL_ADMIN_PASSWORD_HASH   хэш пароля администратора панели
  RSCTL_ADMIN_PASSWORD        пароль открытым текстом (хэшируется при запуске)
  RSCTL_API_TOKEN(S)          bearer-токены API через запятую
  RSCTL_VAULT_SECRET_ID       secret_id для AppRole, если источник env
  VAULT_ADDR, VAULT_CACERT, VAULT_NAMESPACE   стандартные переменные Vault

Сигналы:
  SIGTERM, SIGINT   корректная остановка с дренажом соединений
  SIGHUP            перечитать конфигурацию и секреты без перезапуска
`)
}

// newLogger настраивает структурированный журнал.
func newLogger(level string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn", "warning":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	// Текстовый формат читаем в journalctl без дополнительных инструментов.
	h := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lv})
	return slog.New(h)
}

// warnIfNoCredentials предупреждает об отсутствии способов доступа.
//
// Это не ошибка запуска: секреты могут прийти из Vault уже после старта.
// Но молча оставлять панель недоступной было бы неправильно.
func warnIfNoCredentials(cfg *config.Config, log *slog.Logger) {
	if cfg.Admin.PasswordHash == "" && !cfg.Vault.Enabled {
		log.Warn("пароль администратора не задан и Vault выключен: вход в панель будет невозможен",
			"как_исправить", "rsctl --hash-password '…' и admin.password_hash, либо RSCTL_ADMIN_PASSWORD")
	}
	if len(cfg.Admin.APITokenHashes) == 0 && !cfg.Vault.Enabled {
		log.Warn("токены API не заданы и Vault выключен: программный доступ будет недоступен",
			"как_исправить", "rsctl --gen-token и admin.api_token_hashes, либо RSCTL_API_TOKEN")
	}
}

// buildControlServer собирает HTTP-сервер управляющей плоскости.
func buildControlServer(cfg *config.Config, eng *engine.Engine, log *slog.Logger) (*http.Server, error) {
	apiSrv := api.New(api.Options{
		Engine: eng,
		Log:    log,
		Secure: cfg.Control.TLSEnabled,
		UI:     ui.Handler(),
	})

	done := make(chan struct{})
	apiSrv.Sessions().StartCleanup(done)
	apiSrv.Guard().StartCleanup(done)

	addr := net.JoinHostPort(cfg.Control.BindAddr, strconv.Itoa(cfg.Control.Port))
	srv := &http.Server{
		Addr:              addr,
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		// Поток живой статистики держит соединение открытым сколь угодно долго,
		// поэтому WriteTimeout для управляющей плоскости не задаётся.
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	if !cfg.Control.TLSEnabled {
		return srv, nil
	}

	tlsCfg, err := controlTLS(cfg, eng, log)
	if err != nil {
		return nil, err
	}
	srv.TLSConfig = tlsCfg
	return srv, nil
}

// controlTLS готовит TLS-конфигурацию управляющей плоскости.
//
// Источник сертификата выбирается по конфигурации: файлы на диске,
// TLS-конфигурация из Vault или самоподписанный сертификат для лаборатории.
func controlTLS(cfg *config.Config, eng *engine.Engine, log *slog.Logger) (*tls.Config, error) {
	store := eng.Certs()

	// 1. Сертификат из Vault по ссылке на объект TLS.
	if ref := cfg.Control.TLSVaultRef; ref != "" {
		h, ok := store.Lookup(ref)
		if !ok {
			return nil, fmt.Errorf("control.tls_vault_ref указывает на отсутствующую TLS-конфигурацию %q", ref)
		}
		log.Info("сертификат управляющей плоскости берётся из общей TLS-конфигурации", "tls", ref)
		return certstore.TLSConfig(h, "1.2", []string{"h2", "http/1.1"}), nil
	}

	holder := store.Holder("__control__")

	// 2. Файлы на диске.
	if cfg.Control.TLSCertFile != "" && cfg.Control.TLSKeyFile != "" {
		certPEM, err := os.ReadFile(cfg.Control.TLSCertFile)
		if err != nil {
			return nil, fmt.Errorf("чтение сертификата управляющей плоскости: %w", err)
		}
		keyPEM, err := os.ReadFile(cfg.Control.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("чтение ключа управляющей плоскости: %w", err)
		}
		entry, err := certstore.EntryFromPEM(string(certPEM), string(keyPEM), "static")
		if err != nil {
			return nil, fmt.Errorf("сертификат управляющей плоскости: %w", err)
		}
		holder.Set(entry)
		log.Info("сертификат управляющей плоскости загружен из файлов",
			"действителен_до", entry.NotAfter.Format(time.RFC3339))
		return certstore.TLSConfig(holder, "1.2", []string{"h2", "http/1.1"}), nil
	}

	// 3. Самоподписанный сертификат.
	certPEM, keyPEM, err := certstore.GenerateSelfSigned(
		"rsctl-control", []string{"localhost"}, []string{"127.0.0.1"}, 365*24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("выпуск самоподписанного сертификата: %w", err)
	}
	entry, err := certstore.EntryFromPEM(certPEM, keyPEM, "self_signed")
	if err != nil {
		return nil, err
	}
	holder.Set(entry)
	log.Warn("для управляющей плоскости выпущен самоподписанный сертификат; " +
		"браузер предупредит о недоверенном соединении. Задайте control.tls_cert_file/tls_key_file " +
		"или control.tls_vault_ref, чтобы использовать настоящий сертификат")
	return certstore.TLSConfig(holder, "1.2", []string{"h2", "http/1.1"}), nil
}

// handleReload обрабатывает SIGHUP: перечитывает файл конфигурации и секреты.
//
// Перечитывается только состояние data-plane (слушатели, маршруты, ответы, TLS)
// и запрашивается обновление секретов. Параметры управляющей плоскости —
// адрес, порт, её собственный сертификат — при этом не меняются: их смена
// требует перезапуска сокета, и делать это по сигналу небезопасно.
func handleReload(ctx context.Context, hup <-chan os.Signal, cfg *config.Config, eng *engine.Engine, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			log.Info("получен SIGHUP: перечитывание конфигурации и секретов")

			eng.Vault().Refresh()

			path := cfg.Path()
			if path == "" {
				log.Info("файл конфигурации не задан, обновлены только секреты")
				continue
			}
			fresh, err := config.Load(path)
			if err != nil {
				log.Error("не удалось перечитать конфигурацию, действует прежняя", "ошибка", err)
				continue
			}
			snap := snapshotFromState(fresh.State)
			if err := eng.ApplySnapshot(ctx, snap); err != nil {
				log.Error("не удалось применить перечитанную конфигурацию, действует прежняя", "ошибка", err)
				continue
			}
			log.Info("конфигурация применена",
				"слушателей", len(snap.Listeners), "маршрутов", len(snap.Routes))
		}
	}
}

// snapshotFromState превращает секцию state конфигурации в слепок состояния.
func snapshotFromState(s config.StateConfig) model.Snapshot {
	snap := model.Snapshot{
		Listeners: s.Listeners,
		Routes:    s.Routes,
		Responses: s.Responses,
		TLS:       s.TLS,
	}
	if s.Health != nil {
		snap.Health = *s.Health
	} else {
		snap.Health = model.HealthState{Ready: true, ErrorStatus: 503}
	}
	return snap
}
