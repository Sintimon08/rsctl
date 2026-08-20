// Политика Vault для сервиса RSctl.
//
// Принцип наименьших привилегий: сервису разрешено только читать свои секреты,
// выпускать сертификаты по одной роли PKI и продлевать собственный токен.
// Ни записи в KV, ни доступа к чужим путям, ни управления самим Vault.
//
// Установка:
//   vault policy write rsctl deploy/vault-policy.hcl
//
// Создание роли AppRole:
//   vault write auth/approle/role/rsctl \
//       token_policies=rsctl \
//       token_ttl=1h \
//       token_max_ttl=24h \
//       secret_id_ttl=24h \
//       secret_id_num_uses=0
//
// Получение role_id (не секрет, кладётся в config.yaml):
//   vault read -field=role_id auth/approle/role/rsctl/role-id
//
// Выдача secret_id с response-wrapping (рекомендуется):
//   vault write -wrap-ttl=120s -f auth/approle/role/rsctl/secret-id
// Полученный wrapping-токен положите в /etc/rsctl/vault_secret_id,
// а в конфигурации укажите auth.wrapped: true.

// --- Секреты приложения (KV v2) ---
// Пути в KV v2 содержат сегмент data/ для значений.
path "kv/data/rsctl/*" {
  capabilities = ["read"]
}

// Перечисление ключей каталога с содержимым требует доступа к metadata.
path "kv/metadata/rsctl/*" {
  capabilities = ["read", "list"]
}

// --- Выпуск TLS-сертификатов ---
// Разрешена ровно одна роль. Ограничения на допустимые CN и SAN
// задаются в самой роли PKI, а не здесь.
path "pki/issue/rsctl-role" {
  capabilities = ["update"]
}

// Чтение сертификата CA — чтобы отдавать клиентам полную цепочку.
path "pki/cert/ca" {
  capabilities = ["read"]
}

// --- Управление собственным токеном ---
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

// --- Управление собственными арендами ---
path "sys/leases/renew" {
  capabilities = ["update"]
}

path "sys/leases/revoke" {
  capabilities = ["update"]
}

// --- Разворачивание response-wrapped значений ---
// Нужно, если secret_id доставляется в обёрнутом виде.
path "sys/wrapping/unwrap" {
  capabilities = ["update"]
}

// ============================================================
// Ожидаемая схема секретов (создаётся администратором Vault)
// ============================================================
//
// Учётная запись администратора панели:
//   vault kv put kv/rsctl/admin \
//       username=admin \
//       password_hash="$(rsctl --hash-password 'пароль')"
//
//   Допустимо и поле password= с открытым паролем — RSctl захэширует его
//   сразу после чтения и наружу отдаст только хэш. Но password_hash надёжнее.
//
// Токены API:
//   vault kv put kv/rsctl/api-tokens token_hashes="<sha256>,<sha256>"
//
//   Хэш вычисляется командой rsctl --gen-token, которая печатает пару
//   «токен + хэш». В Vault кладётся только хэш: сам токен нигде не хранится.
//   Поле tokens= с открытыми значениями тоже поддерживается, но менее безопасно.
//
// Содержимое для тел ответов:
//   vault kv put kv/rsctl/content/homepage body="<html>…</html>"
//
//   Ключ homepage затем указывается в ответе как body.mode=vault, body.value=homepage.
//
// Готовая пара сертификат/ключ (альтернатива выпуску через PKI):
//   vault kv put kv/rsctl/tls/web certificate=@cert.pem private_key=@key.pem
