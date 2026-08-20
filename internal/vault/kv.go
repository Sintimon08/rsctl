package vault

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	vaultapi "github.com/hashicorp/vault/api"

	"github.com/rsctl/rsctl/internal/secret"
)

// Ожидаемая схема секретов в KV v2 (пути настраиваются в конфигурации):
//
//	<mount>/<admin_path>          — учётная запись администратора панели:
//	                                 username, password_hash (или password)
//	<mount>/<api_tokens_path>     — bearer-токены API:
//	                                 tokens (список или строка через запятую)
//	                                 либо token_hashes (уже вычисленные SHA-256)
//	<mount>/<content_prefix>/<k>  — содержимое для тел ответов:
//	                                 body (или content)
//
// Токены и пароль приводятся к хэшам сразу после чтения: открытые значения
// не сохраняются ни в кэше, ни в статусе, ни в журнале.

// fetchSecrets читает весь набор секретов приложения из KV.
//
// Частичная неудача не считается фатальной: если, например, недоступен только
// каталог с контентом, остальные секреты всё равно применяются, а по
// проблемному пути в статус попадает запись с текстом ошибки.
func (m *Manager) fetchSecrets(ctx context.Context) (Secrets, []KVEntryStatus, error) {
	kv := m.client.KVv2(m.cfg.KV.Mount)
	out := Secrets{
		Content:   map[string]string{},
		Source:    "vault",
		FetchedAt: time.Now(),
	}
	var statuses []KVEntryStatus
	var firstErr error

	// 1. Учётная запись администратора.
	if p := m.cfg.KV.AdminPath; p != "" {
		st := KVEntryStatus{Path: joinKV(m.cfg.KV.Mount, p), FetchedAt: time.Now()}
		sec, err := kv.Get(ctx, p)
		switch {
		case err != nil:
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = fmt.Errorf("чтение %s: %w", st.Path, err)
			}
		default:
			st.Version = versionOf(sec)
			st.Keys = sortedKeys(sec.Data)
			if u := stringField(sec.Data, "username"); u != "" {
				out.AdminUsername = u
			}
			if h := stringField(sec.Data, "password_hash"); h != "" {
				if !secret.ValidHashFormat(h) {
					st.Error = "password_hash имеет неизвестный формат, значение проигнорировано"
				} else {
					out.AdminPasswordHash = h
				}
			} else if pw := stringField(sec.Data, "password"); pw != "" {
				// Пароль открытым текстом в Vault допустим, но хэшируем немедленно
				// и наружу отдаём только хэш.
				h, hErr := secret.HashPassword(pw)
				if hErr != nil {
					st.Error = "не удалось захэшировать пароль: " + hErr.Error()
				} else {
					out.AdminPasswordHash = h
				}
			}
		}
		statuses = append(statuses, st)
	}

	// 2. Bearer-токены API.
	if p := m.cfg.KV.APITokensPath; p != "" {
		st := KVEntryStatus{Path: joinKV(m.cfg.KV.Mount, p), FetchedAt: time.Now()}
		sec, err := kv.Get(ctx, p)
		switch {
		case err != nil:
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = fmt.Errorf("чтение %s: %w", st.Path, err)
			}
		default:
			st.Version = versionOf(sec)
			st.Keys = sortedKeys(sec.Data)
			// Готовые хэши имеют приоритет: так открытый токен вообще не попадает в Vault.
			for _, h := range listField(sec.Data, "token_hashes") {
				out.APITokenHashes = append(out.APITokenHashes, strings.ToLower(strings.TrimSpace(h)))
			}
			for _, t := range listField(sec.Data, "tokens") {
				if t = strings.TrimSpace(t); t != "" {
					out.APITokenHashes = append(out.APITokenHashes, secret.HashToken(t))
				}
			}
		}
		statuses = append(statuses, st)
	}

	// 3. Содержимое для тел ответов.
	if p := m.cfg.KV.ContentPrefix; p != "" {
		keys, err := m.listKV(ctx, p)
		st := KVEntryStatus{Path: joinKV(m.cfg.KV.Mount, p) + "/*", FetchedAt: time.Now()}
		if err != nil {
			st.Error = err.Error()
			statuses = append(statuses, st)
			// Отсутствие каталога контента — штатная ситуация, не ошибка запуска.
		} else {
			st.Keys = keys
			for _, k := range keys {
				full := strings.TrimSuffix(p, "/") + "/" + k
				sec, gErr := kv.Get(ctx, full)
				if gErr != nil {
					if st.Error == "" {
						st.Error = fmt.Sprintf("ключ %s: %v", k, gErr)
					}
					continue
				}
				body := stringField(sec.Data, "body")
				if body == "" {
					body = stringField(sec.Data, "content")
				}
				out.Content[k] = body
			}
			statuses = append(statuses, st)
		}
	}

	return out, statuses, firstErr
}

// listKV перечисляет ключи по префиксу в KV v2.
// Список читается из пространства metadata, как того требует KV второй версии.
func (m *Manager) listKV(ctx context.Context, prefix string) ([]string, error) {
	path := fmt.Sprintf("%s/metadata/%s", strings.Trim(m.cfg.KV.Mount, "/"), strings.Trim(prefix, "/"))
	sec, err := m.client.Logical().ListWithContext(ctx, path)
	if err != nil {
		return nil, fmt.Errorf("перечисление %s: %w", path, err)
	}
	if sec == nil || sec.Data == nil {
		return nil, nil
	}
	raw, ok := sec.Data["keys"]
	if !ok {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, nil
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, _ := it.(string)
		// Вложенные каталоги (оканчиваются на "/") пропускаем: контент плоский.
		if s == "" || strings.HasSuffix(s, "/") {
			continue
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

// joinKV собирает человекочитаемый путь для отображения в статусе.
func joinKV(mount, path string) string {
	return strings.Trim(mount, "/") + "/" + strings.Trim(path, "/")
}

// versionOf извлекает номер версии секрета KV v2.
func versionOf(s *vaultapi.KVSecret) int {
	if s == nil || s.VersionMetadata == nil {
		return 0
	}
	return s.VersionMetadata.Version
}

// sortedKeys возвращает отсортированные имена полей секрета.
// Возвращаются только имена — значения наружу не отдаются никогда.
func sortedKeys(data map[string]any) []string {
	out := make([]string, 0, len(data))
	for k := range data {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// stringField достаёт строковое поле из данных секрета.
func stringField(data map[string]any, key string) string {
	if data == nil {
		return ""
	}
	v, ok := data[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

// listField достаёт из поля список строк.
// Поддерживаются и настоящий список, и строка со значениями через запятую.
func listField(data map[string]any, key string) []string {
	if data == nil {
		return nil
	}
	v, ok := data[key]
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case string:
		var out []string
		for _, part := range strings.Split(t, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	case []any:
		var out []string
		for _, it := range t {
			if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case []string:
		return t
	default:
		return nil
	}
}
