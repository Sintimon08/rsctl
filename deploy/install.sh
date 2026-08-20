#!/usr/bin/env bash
#
# Установка RSctl как службы systemd.
#
# Скрипт идемпотентен: повторный запуск обновляет бинарник и unit-файл,
# но не перезаписывает уже существующую конфигурацию.
#
# Использование:
#   sudo ./deploy/install.sh                 # установить или обновить
#   sudo ./deploy/install.sh --uninstall     # удалить службу (данные сохраняются)

set -euo pipefail

BIN_SRC="${BIN_SRC:-bin/rsctl}"
BIN_DST="/usr/local/bin/rsctl"
CFG_DIR="/etc/rsctl"
CFG_FILE="$CFG_DIR/config.yaml"
DATA_DIR="/var/lib/rsctl"
DOC_DIR="/usr/share/doc/rsctl"
UNIT="/etc/systemd/system/rsctl.service"
SVC_USER="rsctl"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m==>\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "требуются права root (запустите через sudo)"

# ---------------------------------------------------------------- удаление
if [[ "${1:-}" == "--uninstall" ]]; then
  info "Остановка и отключение службы"
  systemctl disable --now rsctl.service 2>/dev/null || true
  rm -f "$UNIT" "$BIN_DST"
  systemctl daemon-reload
  info "Служба удалена."
  warn "Конфигурация ($CFG_DIR) и данные ($DATA_DIR) сохранены. Удалите вручную, если нужно."
  exit 0
fi

# ---------------------------------------------------------------- установка
[[ -f "$BIN_SRC" ]] || die "не найден бинарник $BIN_SRC — соберите его командой make build"

info "Создание системного пользователя $SVC_USER"
if ! id -u "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
else
  echo "    пользователь уже существует"
fi

info "Каталоги"
install -d -m 0755 "$CFG_DIR"
install -d -m 0750 -o "$SVC_USER" -g "$SVC_USER" "$DATA_DIR"
install -d -m 0755 "$DOC_DIR"

info "Установка бинарника в $BIN_DST"
# Остановим службу перед заменой файла: иначе текст программы занят.
WAS_ACTIVE=0
if systemctl is-active --quiet rsctl.service 2>/dev/null; then
  WAS_ACTIVE=1
  systemctl stop rsctl.service
fi
install -m 0755 "$BIN_SRC" "$BIN_DST"

# CAP_NET_RAW и CAP_NET_BIND_SERVICE выдаются через systemd (AmbientCapabilities),
# поэтому setcap на файл не требуется — так права не «прилипают» к бинарнику.

info "Конфигурация"
if [[ -f "$CFG_FILE" ]]; then
  echo "    $CFG_FILE уже существует — не трогаем"
else
  if [[ -f config.example.yaml ]]; then
    install -m 0640 -o root -g "$SVC_USER" config.example.yaml "$CFG_FILE"
    echo "    создан $CFG_FILE из примера"
  else
    die "не найден config.example.yaml"
  fi

  # Пароль администратора генерируется при первой установке,
  # чтобы служба не осталась с пустыми учётными данными.
  GEN_PW="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | head -c 20)"
  PW_HASH="$("$BIN_DST" --hash-password "$GEN_PW")"
  TOKEN_OUT="$("$BIN_DST" --gen-token 2>/dev/null)"
  API_TOKEN="$(echo "$TOKEN_OUT" | awk '/^токен:/{print $2}')"
  API_HASH="$(echo "$TOKEN_OUT" | awk '/^хэш:/{print $2}')"

  # Вписываем хэши в конфигурацию (сами секреты в файл не попадают).
  python3 - "$CFG_FILE" "$PW_HASH" "$API_HASH" <<'PY' 2>/dev/null || \
    warn "не удалось автоматически вписать учётные данные — задайте их вручную"
import sys, re
path, pw, tok = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path).read()
s = re.sub(r'(\n  password_hash:).*', r'\1 "%s"' % pw, s, count=1)
s = re.sub(r'(\n  api_token_hashes:).*', r'\1 ["%s"]' % tok, s, count=1)
open(path, 'w').write(s)
PY

  chmod 0640 "$CFG_FILE"; chown root:"$SVC_USER" "$CFG_FILE"

  cat <<EOF

  ┌──────────────────────────────────────────────────────────────┐
  │  СГЕНЕРИРОВАННЫЕ УЧЁТНЫЕ ДАННЫЕ — сохраните их сейчас        │
  │  Повторно они показаны не будут.                             │
  └──────────────────────────────────────────────────────────────┘

    Панель:      https://127.0.0.1:8443/
    Пользователь: admin
    Пароль:       $GEN_PW

    Токен API:    $API_TOKEN

  В конфигурацию записаны только хэши этих значений.

EOF
fi

info "Документация"
[[ -f README.md ]] && install -m 0644 README.md "$DOC_DIR/README.md" || true
[[ -f deploy/vault-policy.hcl ]] && install -m 0644 deploy/vault-policy.hcl "$DOC_DIR/vault-policy.hcl" || true

info "Установка unit-файла"
install -m 0644 deploy/rsctl.service "$UNIT"
systemctl daemon-reload

info "Проверка конфигурации"
if ! "$BIN_DST" --check --config "$CFG_FILE"; then
  die "конфигурация не прошла проверку — служба не запущена"
fi

info "Включение автозапуска"
systemctl enable rsctl.service >/dev/null
if [[ $WAS_ACTIVE -eq 1 ]]; then
  systemctl start rsctl.service
  info "Служба перезапущена с обновлённым бинарником"
else
  systemctl start rsctl.service
fi

sleep 1
if systemctl is-active --quiet rsctl.service; then
  info "Готово. Служба работает и будет запускаться автоматически."
  echo
  echo "  Состояние:  systemctl status rsctl"
  echo "  Журнал:     journalctl -u rsctl -f"
  echo "  Панель:     https://<адрес>:8443/"
  echo
  echo "  По умолчанию управляющий порт слушает только 127.0.0.1."
  echo "  Чтобы открыть панель извне, измените control.bind_addr в $CFG_FILE"
  echo "  и обязательно ограничьте доступ файрволом."
else
  warn "Служба не запустилась. Смотрите: journalctl -u rsctl -n 50"
  exit 1
fi
