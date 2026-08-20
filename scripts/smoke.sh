#!/usr/bin/env bash
#
# Проверка работоспособности RSctl на локальной машине.
#
# Поднимает временный экземпляр на непривилегированных портах, прогоняет
# сквозной сценарий и гасит его. Ничего не устанавливает и не трогает
# системную конфигурацию.
#
#   ./scripts/smoke.sh

set -uo pipefail

BIN="${BIN:-bin/rsctl}"
WORK="$(mktemp -d /tmp/rsctl-smoke.XXXXXX)"
CTRL_PORT=${CTRL_PORT:-18443}
HTTP_PORT=${HTTP_PORT:-18080}
TCP_PORT=${TCP_PORT:-18090}
UDP_PORT=${UDP_PORT:-18091}
API="https://127.0.0.1:$CTRL_PORT/api/v1"

PASS=0; FAIL=0
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
bad()  { printf '  \033[31m✗\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
step() { printf '\n\033[1;34m%s\033[0m\n' "$*"; }

cleanup() {
  [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null
  wait "${SRV_PID:-}" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT

[[ -x "$BIN" ]] || { echo "не найден $BIN — соберите: make build"; exit 1; }

# Проверяем, что нужные порты свободны.
for p in $CTRL_PORT $HTTP_PORT $TCP_PORT $UDP_PORT; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
    exec 3<&-; echo "порт $p занят — задайте другой через переменные окружения"; exit 1
  fi
done

TOKEN="smoke-$(head -c 12 /dev/urandom | base64 | tr -d '/+=')"
HASH="$("$BIN" --hash-password 'smoke-pass')"

cat > "$WORK/config.yaml" <<EOF
data_dir: $WORK
control: {bind_addr: 127.0.0.1, port: $CTRL_PORT, tls_enabled: true}
admin:
  username: admin
  password_hash: "$HASH"
  api_tokens: ["$TOKEN"]
vault: {enabled: false}
logging: {level: info}
state:
  responses:
    - {id: home, status_code: 200, body: {mode: inline, value: "SMOKE-OK"}}
    - {id: teapot, status_code: 418, body: {mode: inline, value: "teapot"}}
  listeners:
    - {id: web,  proto: http, bind_addr: 127.0.0.1, port: $HTTP_PORT, enabled: true, default_response_ref: home}
    - {id: tcp1, proto: tcp,  bind_addr: 127.0.0.1, port: $TCP_PORT,  enabled: true, tcp_mode: echo}
    - {id: udp1, proto: udp,  bind_addr: 127.0.0.1, port: $UDP_PORT,  enabled: true, udp_mode: echo}
  routes:
    - {id: tea, path: /tea, match_type: exact, response_ref: teapot, enabled: true}
  health: {ready: true}
EOF

step "Проверка конфигурации"
"$BIN" --check --config "$WORK/config.yaml" >/dev/null && ok "конфигурация корректна" || bad "конфигурация отвергнута"

step "Запуск"
"$BIN" --config "$WORK/config.yaml" > "$WORK/server.log" 2>&1 &
SRV_PID=$!
for i in $(seq 1 40); do
  curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$HTTP_PORT/healthz" && break
  sleep 0.25
done
curl -s --max-time 2 "http://127.0.0.1:$HTTP_PORT/healthz" | grep -q ok \
  && ok "сервис поднялся" || { bad "сервис не поднялся"; cat "$WORK/server.log"; exit 1; }

CURL=(curl -sk --max-time 5 -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")

step "Data-plane"
[[ "$(curl -s --max-time 3 "http://127.0.0.1:$HTTP_PORT/")" == "SMOKE-OK" ]] \
  && ok "ответ по умолчанию" || bad "ответ по умолчанию"
[[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/tea")" == "418" ]] \
  && ok "маршрут с нестандартным кодом (418)" || bad "маршрут /tea"
[[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/readyz")" == "200" ]] \
  && ok "/readyz отвечает 200" || bad "/readyz"

step "Сырые протоколы"
if command -v python3 >/dev/null; then
  R=$(python3 -c "
import socket
s=socket.create_connection(('127.0.0.1',$TCP_PORT),timeout=3); s.sendall(b'ping'); print(s.recv(64).decode()); s.close()" 2>/dev/null)
  [[ "$R" == "ping" ]] && ok "TCP echo" || bad "TCP echo (получено: '$R')"
  R=$(python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b'ping',('127.0.0.1',$UDP_PORT)); print(s.recv(64).decode())" 2>/dev/null)
  [[ "$R" == "ping" ]] && ok "UDP echo" || bad "UDP echo (получено: '$R')"
else
  echo "  python3 отсутствует — проверки TCP/UDP пропущены"
fi

step "Доступ к API"
[[ "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$API/listeners")" == "401" ]] \
  && ok "без токена доступ закрыт" || bad "без токена доступ открыт"
[[ "$("${CURL[@]}" -o /dev/null -w '%{http_code}' "$API/listeners")" == "200" ]] \
  && ok "с токеном доступ есть" || bad "токен не принят"

step "Управление портами на лету"
CODE=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/listeners" \
  -d "{\"id\":\"extra\",\"proto\":\"http\",\"bind_addr\":\"127.0.0.1\",\"port\":$((HTTP_PORT+5)),\"enabled\":true,\"default_response_ref\":\"teapot\"}")
[[ "$CODE" == "201" ]] && ok "порт открыт вызовом API" || bad "не удалось открыть порт (код $CODE)"
sleep 0.5
[[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$((HTTP_PORT+5))/")" == "418" ]] \
  && ok "новый порт отвечает" || bad "новый порт не отвечает"

CODE=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/listeners" \
  -d "{\"id\":\"dup\",\"proto\":\"http\",\"bind_addr\":\"127.0.0.1\",\"port\":$((HTTP_PORT+5)),\"enabled\":true}")
[[ "$CODE" == "400" ]] && ok "конфликт порта отклонён" || bad "конфликт порта не обнаружен (код $CODE)"
[[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$((HTTP_PORT+5))/")" == "418" ]] \
  && ok "после отказа прежний порт цел (откат сработал)" || bad "откат состояния не сработал"

"${CURL[@]}" -o /dev/null -X POST "$API/listeners/extra/disable"
sleep 0.6
curl -s --max-time 2 -o /dev/null "http://127.0.0.1:$((HTTP_PORT+5))/" \
  && bad "порт не закрылся" || ok "порт закрыт вызовом API"

step "Смена содержимого на лету"
"${CURL[@]}" -o /dev/null -X PUT "$API/responses/home/body" \
  -d '{"body":{"mode":"inline","value":"CHANGED"}}'
sleep 0.3
[[ "$(curl -s --max-time 3 "http://127.0.0.1:$HTTP_PORT/")" == "CHANGED" ]] \
  && ok "содержимое обновилось без перезапуска" || bad "содержимое не обновилось"

step "Имитация отказа и деградации"
"${CURL[@]}" -o /dev/null -X POST "$API/health/ready" -d '{"ready":false}'
sleep 0.3
[[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/readyz")" == "503" ]] \
  && ok "/readyz отвечает 503 после «падения»" || bad "/readyz не отреагировал"
[[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/")" == "200" ]] \
  && ok "обычный трафик продолжает обслуживаться" || bad "обычный трафик нарушен"
"${CURL[@]}" -o /dev/null -X POST "$API/health/ready" -d '{"ready":true}'

"${CURL[@]}" -o /dev/null -X POST "$API/health/degrade" -d '{"error_rate":1.0,"error_status":503}'
sleep 0.3
[[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/")" == "503" ]] \
  && ok "внедрение ошибок работает" || bad "внедрение ошибок не сработало"
"${CURL[@]}" -o /dev/null -X POST "$API/health/degrade" -d '{"error_rate":0}'

step "TLS и горячая ротация"
"${CURL[@]}" -o /dev/null -X POST "$API/tls" \
  -d '{"id":"t1","source":"self_signed","common_name":"smoke.local","ip_sans":["127.0.0.1"],"ttl":"24h"}'
"${CURL[@]}" -o /dev/null -X POST "$API/listeners" \
  -d "{\"id\":\"sec\",\"proto\":\"https\",\"bind_addr\":\"127.0.0.1\",\"port\":$((HTTP_PORT+6)),\"enabled\":true,\"tls_ref\":\"t1\",\"default_response_ref\":\"home\"}"
sleep 0.6
V=$(curl -sk --http2 -o /dev/null -w '%{http_version}' --max-time 5 "https://127.0.0.1:$((HTTP_PORT+6))/")
[[ "$V" == "2" ]] && ok "HTTP/2 согласован через ALPN" || bad "HTTP/2 не согласован (версия $V)"

S1=$("${CURL[@]}" "$API/tls" | grep -o '"serial":"[0-9]*"' | head -1)
"${CURL[@]}" -o /dev/null -X POST "$API/tls/t1/rotate"
S2=$("${CURL[@]}" "$API/tls" | grep -o '"serial":"[0-9]*"' | head -1)
[[ "$S1" != "$S2" ]] && ok "сертификат перевыпущен" || bad "сертификат не изменился"
[[ "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://127.0.0.1:$((HTTP_PORT+6))/")" == "200" ]] \
  && ok "слушатель продолжает работать после ротации" || bad "слушатель сломался после ротации"

step "Панель, метрики, аудит"
CJ="$WORK/cookies"
CSRF=$(curl -sk -c "$CJ" --max-time 5 -H "Content-Type: application/json" -X POST "$API/auth/login" \
  -d '{"username":"admin","password":"smoke-pass"}' | grep -o '"csrf_token":"[^"]*"' | cut -d'"' -f4)
[[ -n "$CSRF" ]] && ok "вход в панель логином и паролем" || bad "вход в панель"
[[ "$(curl -sk -b "$CJ" -o /dev/null -w '%{http_code}' --max-time 5 -X POST "$API/stats/reset")" == "403" ]] \
  && ok "запись без CSRF-заголовка отклонена" || bad "CSRF-защита не работает"
[[ "$(curl -sk -b "$CJ" -H "X-CSRF-Token: $CSRF" -o /dev/null -w '%{http_code}' --max-time 5 -X POST "$API/stats/reset")" == "200" ]] \
  && ok "запись с CSRF-заголовком принята" || bad "запись с CSRF отклонена"
[[ "$(curl -sk --max-time 5 -H "Content-Type: application/json" -X POST "$API/auth/login" \
      -d '{"username":"admin","password":"wrong"}' -o /dev/null -w '%{http_code}')" == "401" ]] \
  && ok "неверный пароль отклонён" || bad "неверный пароль принят"

curl -sk -o /dev/null -w '' --max-time 5 -H "Authorization: Bearer $TOKEN" "https://127.0.0.1:$CTRL_PORT/metrics"
"${CURL[@]}" "https://127.0.0.1:$CTRL_PORT/metrics" | grep -q "^rsctl_requests_total" \
  && ok "метрики Prometheus отдаются" || bad "метрики недоступны"
"${CURL[@]}" "$API/audit?limit=5" | grep -q "listener.create" \
  && ok "аудит фиксирует действия" || bad "аудит пуст"

step "Секреты не утекают наружу"
EXPORT=$("${CURL[@]}" "$API/config")
if echo "$EXPORT" | grep -qE "$TOKEN|pbkdf2-sha256|PRIVATE KEY|smoke-pass"; then
  bad "в экспорте конфигурации найден секрет"
else
  ok "в экспорте конфигурации секретов нет"
fi

step "Корректная остановка"
kill -TERM "$SRV_PID"
for i in $(seq 1 60); do kill -0 "$SRV_PID" 2>/dev/null || break; sleep 0.25; done
kill -0 "$SRV_PID" 2>/dev/null && bad "процесс не завершился" || ok "процесс завершился по SIGTERM"
grep -q "rsctl остановлен" "$WORK/server.log" && ok "остановка прошла штатно" || bad "нет записи о штатной остановке"
SRV_PID=""

printf '\n\033[1m Итог: успешно %d, неудачно %d\033[0m\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]] || { echo; echo "Журнал сервера:"; tail -30 "$WORK/server.log"; }
exit $((FAIL > 0))
