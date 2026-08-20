#!/usr/bin/env bash
#
# Локальный запуск RSctl с демонстрационными данными.
#
# Поднимает сервер с наполненной конфигурацией, запускает фоновый трафик и
# открывает панель в браузере. Останавливается по Ctrl+C — вместе с трафиком.
#
#   ./demo/run-demo.sh              обычный запуск
#   ./demo/run-demo.sh --no-traffic без генератора трафика
#   ./demo/run-demo.sh --rps 800    другая интенсивность
#
# Ничего в системе не меняет: всё живёт в каталоге проекта.

set -uo pipefail
cd "$(dirname "$0")/.."

PANEL_URL="http://127.0.0.1:8443/"
WITH_TRAFFIC=1
RPS=250

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-traffic) WITH_TRAFFIC=0; shift ;;
    --rps) RPS="$2"; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "неизвестный параметр: $1"; exit 1 ;;
  esac
done

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mОшибка:\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- выбор бинарника
pick_binary() {
  if [[ -x bin/rsctl ]]; then echo bin/rsctl; return; fi

  local os arch cand
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
  esac
  cand="dist/rsctl-${os}-${arch}"
  if [[ -x "$cand" ]]; then echo "$cand"; return; fi

  # Собрать, если есть Go.
  if command -v go >/dev/null 2>&1; then
    info "Готового бинарника нет — собираю из исходников" >&2
    if [[ ! -f go.sum ]]; then
      info "Первая сборка: загружаю зависимости (go mod tidy)" >&2
      go mod tidy >&2 || die "не удалось загрузить зависимости"
    fi
    make build >&2 || die "сборка не удалась"
    echo bin/rsctl
    return
  fi
  die "не найден подходящий бинарник ($cand) и не установлен Go"
}

BIN="$(pick_binary)"
info "Используется: $BIN"

# ---------------------------------------------------------------- проверка портов
BUSY=()
for p in 8443 8080 8081 8444 9090 9091 9092; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then exec 3<&-; BUSY+=("$p"); fi
done
if [[ ${#BUSY[@]} -gt 0 ]]; then
  die "порты уже заняты: ${BUSY[*]}. Освободите их или поправьте demo/demo-config.yaml"
fi

mkdir -p demo/.data

# ---------------------------------------------------------------- запуск
cleanup() {
  echo
  info "Останавливаю…"
  [[ -n "${TRAFFIC_PID:-}" ]] && kill "$TRAFFIC_PID" 2>/dev/null
  [[ -n "${SRV_PID:-}" ]] && kill -TERM "$SRV_PID" 2>/dev/null
  # Даём серверу корректно завершиться с дренажом соединений.
  for _ in $(seq 1 40); do
    kill -0 "${SRV_PID:-0}" 2>/dev/null || break
    sleep 0.25
  done
  info "Готово. Журнал остался в demo/.data/server.log"
  exit 0
}
trap cleanup INT TERM

info "Проверяю конфигурацию"
"$BIN" --check --config demo/demo-config.yaml || die "конфигурация отвергнута"

info "Запускаю сервер"
"$BIN" --config demo/demo-config.yaml > demo/.data/server.log 2>&1 &
SRV_PID=$!

for _ in $(seq 1 40); do
  curl -s -o /dev/null --max-time 1 "$PANEL_URL" && break
  sleep 0.25
done
if ! curl -s -o /dev/null --max-time 2 "$PANEL_URL"; then
  echo; cat demo/.data/server.log; die "сервер не поднялся"
fi

# ---------------------------------------------------------------- трафик
if [[ $WITH_TRAFFIC -eq 1 ]]; then
  if command -v python3 >/dev/null 2>&1; then
    info "Запускаю фоновый трафик (~$RPS запросов/с)"
    python3 demo/traffic.py --rps "$RPS" > demo/.data/traffic.log 2>&1 &
    TRAFFIC_PID=$!
  else
    warn "python3 не найден — дашборд будет показывать нули. Запустите --no-traffic, чтобы не видеть это сообщение"
  fi
fi

# ---------------------------------------------------------------- итог
cat <<EOF

  ┌────────────────────────────────────────────────────────────┐
  │  Панель RSctl                                              │
  └────────────────────────────────────────────────────────────┘

    Адрес:        $PANEL_URL
    Пользователь: admin
    Пароль:       demo
    Токен API:    demo-token

  Что посмотреть:

    Дашборд     живой график, открытые порты, коды ответов
    Слушатели   кнопка «Открыть» у выключенного порта canary (8082)
    Ответы      «Быстрая правка содержимого» → id: home → сохранить,
                затем обновить http://127.0.0.1:8080/ — изменится сразу
    TLS         «Перевыпустить» у web-tls: серийный номер сменится,
                а соединения не прервутся
    Здоровье    «Уронить» → curl -i http://127.0.0.1:8080/readyz вернёт 503,
                а обычный трафик продолжит идти
    Запросы     лента последних обращений
    Аудит       все действия, что вы сделаете в панели

  Тестовый трафик обслуживают:
    http://127.0.0.1:8080   https://127.0.0.1:8444 (самоподписанный)
    http://127.0.0.1:8081 (h2c)   tcp 9090, 9092   udp 9091

  Остановка — Ctrl+C.

EOF

# Пытаемся открыть браузер, но не считаем неудачу ошибкой.
if command -v open >/dev/null 2>&1; then open "$PANEL_URL" 2>/dev/null || true
elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$PANEL_URL" 2>/dev/null || true
fi

# Ждём, пока сервер работает.
wait "$SRV_PID"
cleanup
