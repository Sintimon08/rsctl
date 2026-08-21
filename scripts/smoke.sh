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
GRPC_PORT=${GRPC_PORT:-18095}
SMTP_PORT=${SMTP_PORT:-18096}
REDIS_PORT=${REDIS_PORT:-18097}
AGENT_PORT=${AGENT_PORT:-18098}
DNS_PORT=${DNS_PORT:-18099}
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
for p in $CTRL_PORT $HTTP_PORT $TCP_PORT $UDP_PORT $GRPC_PORT $SMTP_PORT $REDIS_PORT $AGENT_PORT $DNS_PORT; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
    exec 3<&-; echo "порт $p занят — задайте другой через переменные окружения"; exit 1
  fi
done

TOKEN="smoke-$(head -c 12 /dev/urandom | base64 | tr -d '/+=')"
HASH="$("$BIN" --hash-password 'smoke-pass')"

cat > "$WORK/config.yaml" <<EOF
data_dir: $WORK
server_id: smoke-rs1
backend_header: X-Backend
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
    - {id: healthy, status_code: 200, body: {mode: inline, value: "healthy"}}
    - {id: echoed, status_code: 200, body: {mode: inline, value: ""}, echo: {level: full}}
    - {id: cookied, status_code: 200, body: {mode: inline, value: "ok"}, session_cookie: {name: SERVERID, http_only: true, only_if_absent: true}}
    - {id: tunnel, status_code: 200, body: {mode: inline, value: ""}, websocket: {interval_ms: 300}}
    - {id: broken-empty, status_code: 200, body: {mode: inline, value: ""}, fault: {mode: empty}}
    - {id: broken-junk, status_code: 200, body: {mode: inline, value: ""}, fault: {mode: junk}}
    - {id: broken-hole, status_code: 200, body: {mode: inline, value: ""}, fault: {mode: blackhole, hold_ms: 1500}}
  listeners:
    - {id: web,  proto: http, bind_addr: 127.0.0.1, port: $HTTP_PORT, enabled: true, default_response_ref: home}
    - {id: tcp1, proto: tcp,  bind_addr: 127.0.0.1, port: $TCP_PORT,  enabled: true, tcp_mode: echo}
    - {id: udp1, proto: udp,  bind_addr: 127.0.0.1, port: $UDP_PORT,  enabled: true, udp_mode: echo}
    - {id: grpc1, proto: grpc, bind_addr: 127.0.0.1, port: $GRPC_PORT, enabled: true}
    - {id: smtp1, proto: tcp, bind_addr: 127.0.0.1, port: $SMTP_PORT, enabled: true, tcp_mode: smtp}
    - {id: redis1, proto: tcp, bind_addr: 127.0.0.1, port: $REDIS_PORT, enabled: true, tcp_mode: redis}
    - {id: agent1, proto: tcp, bind_addr: 127.0.0.1, port: $AGENT_PORT, enabled: true, tcp_mode: agent}
    - {id: dns1, proto: udp, bind_addr: 127.0.0.1, port: $DNS_PORT, enabled: true, udp_mode: dns}
  routes:
    - {id: tea, path: /tea, match_type: exact, response_ref: teapot, enabled: true}
    - {id: hc, path: /hc, match_type: exact, response_ref: healthy, health: true, enabled: true}
    - {id: echo, path: /echo, match_type: exact, response_ref: echoed, enabled: true}
    - {id: cookie, path: /cookie, match_type: exact, response_ref: cookied, enabled: true}
    - {id: ws, path: /ws, match_type: exact, response_ref: tunnel, enabled: true}
    - {id: bad-empty, path: /bad/empty, match_type: exact, response_ref: broken-empty, enabled: true}
    - {id: bad-junk, path: /bad/junk, match_type: exact, response_ref: broken-junk, enabled: true}
    - {id: bad-hole, path: /bad/hole, match_type: exact, response_ref: broken-hole, enabled: true}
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

step "Эхо запроса и сессионная кука"
E=$(curl -s --max-time 3 -H 'X-Forwarded-For: 10.0.0.7' -H 'Authorization: Bearer секрет' \
  "http://127.0.0.1:$HTTP_PORT/echo?a=1")
[[ "$(echo "$E" | python3 -c "import json,sys; print(json.load(sys.stdin)['headers']['X-Forwarded-For'])")" == "10.0.0.7" ]] \
  && ok "эхо вернуло заголовок" || bad "эхо не вернуло заголовок ($E)"
# Эхо возвращает всё, что прислал клиент: на стенде с настоящими учётными
# данными показ Authorization был бы утечкой через обычный GET.
[[ "$(echo "$E" | python3 -c "import json,sys; print(json.load(sys.stdin)['headers']['Authorization'])")" == "<скрыто>" ]] \
  && ok "чувствительный заголовок скрыт" || bad "чувствительный заголовок показан"
[[ "$(echo "$E" | python3 -c "import json,sys; print(json.load(sys.stdin)['server_id'])")" == "smoke-rs1" ]] \
  && ok "эхо назвало мишень" || bad "эхо не назвало мишень"

C=$(curl -s -D - -o /dev/null --max-time 3 "http://127.0.0.1:$HTTP_PORT/cookie" | grep -i '^set-cookie:')
echo "$C" | grep -qi "SERVERID=smoke-rs1" \
  && ok "сессионная кука выдана со значением сервера" || bad "сессионная кука не выдана ($C)"
echo "$C" | grep -qi "HttpOnly" \
  && ok "атрибуты куки сохранены" || bad "атрибут HttpOnly потерян"
# only_if_absent: повторно кука не выдаётся — так ведёт себя приложение, и
# только так наблюдаема разница между insert и rewrite.
C2=$(curl -s -D - -o /dev/null --max-time 3 -H 'Cookie: SERVERID=already' \
  "http://127.0.0.1:$HTTP_PORT/cookie" | grep -ci '^set-cookie:')
[[ "$C2" == "0" ]] && ok "кука не выдаётся повторно" || bad "кука выдана повторно"

step "Протокольные проверки здоровья"
if command -v python3 >/dev/null; then
  # smtpchk: код 220 при подключении и 250 в ответ на HELO.
  R=$(python3 -c "
import socket
s=socket.create_connection(('127.0.0.1',$SMTP_PORT),timeout=3)
greet=s.recv(128).decode()
s.sendall(b'HELO t\r\n'); helo=s.recv(128).decode()
s.close(); print(greet[:3], helo[:3])" 2>/dev/null)
  [[ "$R" == "220 250" ]] && ok "SMTP: приветствие и ответ на HELO" || bad "SMTP (получено: '$R')"

  # redis-check ждёт именно +PONG: любой другой ответ означает отказ.
  R=$(python3 -c "
import socket
s=socket.create_connection(('127.0.0.1',$REDIS_PORT),timeout=3)
s.sendall(b'PING\r\n'); print(s.recv(64).decode().strip()); s.close()" 2>/dev/null)
  [[ "$R" == "+PONG" ]] && ok "Redis: +PONG" || bad "Redis (получено: '$R')"

  # agent-check читает одну строку и меняет по ней вес без перезагрузки.
  "${CURL[@]}" -X POST -d '{"agent":"50%"}' "$API/health/degrade" >/dev/null
  R=$(python3 -c "
import socket
s=socket.create_connection(('127.0.0.1',$AGENT_PORT),timeout=3)
print(s.recv(64).decode().strip()); s.close()" 2>/dev/null)
  [[ "$R" == "50%" ]] && ok "агент отдаёт заданное значение" || bad "агент (получено: '$R')"
  # Значение меняется на лету — в этом весь его смысл.
  "${CURL[@]}" -X POST -d '{"agent":"drain"}' "$API/health/degrade" >/dev/null
  R=$(python3 -c "
import socket
s=socket.create_connection(('127.0.0.1',$AGENT_PORT),timeout=3)
print(s.recv(64).decode().strip()); s.close()" 2>/dev/null)
  [[ "$R" == "drain" ]] && ok "значение агента меняется без перезапуска" || bad "агент не переключился (получено: '$R')"

  # DNS: секция вопроса копируется из запроса, иначе резолвер отбросит ответ.
  R=$(python3 -c "
import socket
q=bytes([0xAB,0xCD,1,0,0,1,0,0,0,0,0,0])+bytes([2])+b'rs'+bytes([4])+b'test'+bytes([0,0,1,0,1])
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(q,('127.0.0.1',$DNS_PORT)); a=s.recv(512)
print(a[0]==0xAB and a[1]==0xCD, (a[2]&0x80)!=0, a[7]==1)" 2>/dev/null)
  [[ "$R" == "True True True" ]] && ok "DNS: ответ соответствует вопросу" || bad "DNS (получено: '$R')"
else
  echo "  python3 отсутствует — протокольные проверки пропущены"
fi

step "WebSocket"
if command -v python3 >/dev/null; then
  R=$(python3 -c "
import socket,base64,os,hashlib
key=base64.b64encode(os.urandom(16)).decode()
s=socket.create_connection(('127.0.0.1',$HTTP_PORT),timeout=3)
s.sendall(('GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
           'Sec-WebSocket-Key: '+key+'\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
head=b''
while b'\r\n\r\n' not in head: head+=s.recv(1)
want=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
ok101=b'101' in head.split(b'\r\n')[0]
okacc=want.encode() in head
frame=s.recv(64); s.close()
print(ok101, okacc, len(frame)>2)" 2>/dev/null)
  [[ "$R" == "True True True" ]] && ok "апгрейд и периодический кадр" || bad "WebSocket (получено: '$R')"
fi

step "Плохие ответы"
# Пустой ответ: curl обязан сообщить об отсутствии ответа, а не о коде.
curl -s --max-time 3 "http://127.0.0.1:$HTTP_PORT/bad/empty" >/dev/null 2>&1
[[ $? -ne 0 ]] && ok "пустой ответ не выглядит успешным" || bad "пустой ответ засчитан успешным"
# Мусор вместо HTTP: клиент обязан не разобрать его как ответ.
curl -s --max-time 3 "http://127.0.0.1:$HTTP_PORT/bad/junk" >/dev/null 2>&1
[[ $? -ne 0 ]] && ok "мусор не разбирается как HTTP" || bad "мусор разобран как HTTP"
# Чёрная дыра: соединение установлено, ответа нет — отказ по таймауту чтения,
# а не по таймауту соединения.
T0=$(date +%s%N)
curl -s -o /dev/null --max-time 3 "http://127.0.0.1:$HTTP_PORT/bad/hole" 2>/dev/null
T1=$(date +%s%N)
[[ $(( (T1-T0)/1000000 )) -ge 1200 ]] \
  && ok "чёрная дыра держит соединение молча" || bad "чёрная дыра ответила слишком быстро"

step "Частичный отказ: боевой путь и проверка здоровья"
"${CURL[@]}" -X POST -d '{"error_rate":1,"error_status":503}' "$API/health/degrade" >/dev/null
[[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$HTTP_PORT/tea")" == "503" ]] \
  && ok "боевой путь деградировал" || bad "боевой путь не деградировал"
[[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$HTTP_PORT/hc")" == "200" ]] \
  && ok "проверка здоровья осталась зелёной" || bad "деградация задела проверку здоровья"
HC=$("${CURL[@]}" "$API/stats" | python3 -c "import json,sys; print(json.load(sys.stdin)['health_checks']['requests'])")
[[ "$HC" -ge 1 ]] \
  && ok "запросы к проверке здоровья считаются отдельно" || bad "счётчик проверок здоровья пуст ($HC)"
"${CURL[@]}" -X POST -d '{"error_rate":0}' "$API/health/degrade" >/dev/null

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

step "Идентификация мишени"
# Заголовок X-Backend — единственный способ для клиента узнать, какая мишень
# его обслужила. На нём держится вся проверка распределения в RSgen.
[[ "$(curl -s -o /dev/null -w '%header{x-backend}' "http://127.0.0.1:$HTTP_PORT/")" == "smoke-rs1" ]] \
  && ok "X-Backend на ответе по умолчанию" || bad "X-Backend на ответе по умолчанию"
[[ "$(curl -s -o /dev/null -w '%header{x-backend}' "http://127.0.0.1:$HTTP_PORT/tea")" == "smoke-rs1" ]] \
  && ok "X-Backend на пользовательском маршруте" || bad "X-Backend на маршруте"
[[ "$(curl -s -o /dev/null -w '%header{x-backend}' "http://127.0.0.1:$HTTP_PORT/readyz")" == "smoke-rs1" ]] \
  && ok "X-Backend на встроенном health" || bad "X-Backend на health"

step "gRPC health"
# Проверяем сервис grpc.health.v1.Health минимальным клиентом: кадр gRPC
# поверх h2c, тело — пустое сообщение (состояние сервера целиком).
grpc_check() {
  python3 - "$GRPC_PORT" <<'PYEOF'
import socket, struct, sys

port = int(sys.argv[1])

def hpack(name, value):
    # Литеральное поле без индексации: имена и значения без Хаффмана.
    out = bytearray(b"\x00")
    out.append(len(name)); out += name.encode()
    out.append(len(value)); out += value.encode()
    return bytes(out)

def frame(typ, flags, sid, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([typ, flags]) + struct.pack(">I", sid) + payload

s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
s.sendall(frame(0x4, 0, 0, b""))

hdrs = (hpack(":method", "POST") + hpack(":scheme", "http")
        + hpack(":path", "/grpc.health.v1.Health/Check") + hpack(":authority", "127.0.0.1")
        + hpack("content-type", "application/grpc") + hpack("te", "trailers"))
s.sendall(frame(0x1, 0x4, 1, hdrs))
s.sendall(frame(0x0, 0x1, 1, b"\x00\x00\x00\x00\x00"))

# Кадры разбираются по-настоящему: искать байты ответа в общем потоке нельзя,
# те же значения встречаются в заголовках HPACK, и проверка была бы шаткой.
buf = b""
body = b""
s.settimeout(5)
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
        while len(buf) >= 9:
            ln = int.from_bytes(buf[0:3], "big")
            typ = buf[3]
            sid = int.from_bytes(buf[5:9], "big") & 0x7FFFFFFF
            if len(buf) < 9 + ln:
                break
            payload = buf[9:9 + ln]
            buf = buf[9 + ln:]
            if typ == 0x0 and sid == 1:      # DATA
                body += payload
        if body:
            break
except socket.timeout:
    pass

status = None
if len(body) >= 5:
    n = int.from_bytes(body[1:5], "big")
    msg = body[5:5 + n]
    status = 0                                # proto3: пустое поле = UNKNOWN
    if len(msg) >= 2 and msg[0] == 0x08:
        status = msg[1]

print({0: "UNKNOWN", 1: "SERVING", 2: "NOT_SERVING"}.get(status, "NONE"))
PYEOF
}
[[ "$(grpc_check)" == "SERVING" ]] \
  && ok "gRPC Check отвечает SERVING" || bad "gRPC Check не ответил SERVING"

"${CURL[@]}" -X POST "$API/health/ready" -d '{"ready":false}' >/dev/null
sleep 0.3
[[ "$(grpc_check)" == "NOT_SERVING" ]] \
  && ok "снятие готовности переводит gRPC в NOT_SERVING" || bad "gRPC не заметил снятия готовности"
"${CURL[@]}" -X POST "$API/health/ready" -d '{"ready":true}' >/dev/null
sleep 0.3
[[ "$(grpc_check)" == "SERVING" ]] \
  && ok "возврат готовности виден в gRPC" || bad "gRPC не заметил возврата готовности"

"${CURL[@]}" "$API/stats" | grep -q '"requests"' \
  && ok "вызовы gRPC учтены в статистике" || bad "статистика gRPC недоступна"

step "PROXY protocol"

# Балансировщик четвёртого уровня подменяет адрес источника своим. Проверяем,
# что заголовок разбирается и настоящий адрес клиента доходит до журнала
# запросов: без этого сотня клиентов за балансировщиком выглядит как один.
PP_PORT=$((HTTP_PORT+7))
CODE=$("${CURL[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/listeners" \
  -d "{\"id\":\"pp\",\"proto\":\"http\",\"bind_addr\":\"127.0.0.1\",\"port\":$PP_PORT,\"enabled\":true,\"default_response_ref\":\"home\",\"proxy_protocol\":\"required\"}")
[[ "$CODE" == "201" || "$CODE" == "200" ]] \
  && ok "слушатель с proxy_protocol=required создан" || bad "слушатель с proxy_protocol не создан (код $CODE)"

# Клиент пишет заголовок v2 вручную: отдельного инструмента для этого нет,
# а формат достаточно прост, чтобы собрать его в четыре строки.
pp_request() {
  python3 - "$1" <<PYEOF 2>/dev/null
import socket, struct, sys
version = sys.argv[1]
if version == "v2":
    body = socket.inet_aton("203.0.113.77") + socket.inet_aton("198.51.100.2") + struct.pack("!HH", 51234, 80)
    head = b"\x0d\x0a\x0d\x0a\x00\x0d\x0aQUIT\x0a" + bytes([0x21, 0x11]) + struct.pack("!H", len(body)) + body
elif version == "v1":
    head = b"PROXY TCP4 203.0.113.78 198.51.100.2 51235 80\r\n"
else:
    head = b""
s = socket.create_connection(("127.0.0.1", $PP_PORT), timeout=3)
s.sendall(head + b"GET / HTTP/1.1\r\nHost: rsctl\r\nConnection: close\r\n\r\n")
data = b""
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
except OSError:
    pass
s.close()
print(data.split(b"\r\n")[0].decode() if data else "ЗАКРЫТО")
PYEOF
}

[[ "$(pp_request v2)" == "HTTP/1.1 200 OK" ]] \
  && ok "запрос с заголовком v2 обслужен" || bad "запрос с заголовком v2 не обслужен"
[[ "$(pp_request v1)" == "HTTP/1.1 200 OK" ]] \
  && ok "запрос с заголовком v1 обслужен" || bad "запрос с заголовком v1 не обслужен"
# Без заголовка на порту required соединение обязано закрыться, а не получить
# ответ: иначе неверно настроенный send-proxy остался бы незамеченным.
[[ "$(pp_request none)" == "ЗАКРЫТО" ]] \
  && ok "запрос без заголовка отвергнут" || bad "запрос без заголовка обслужен"

REQS=$("${CURL[@]}" "$API/stats/requests")
echo "$REQS" | grep -q '203.0.113.77:51234' \
  && ok "адрес из заголовка v2 виден в журнале запросов" || bad "в журнале запросов нет адреса из заголовка v2"
echo "$REQS" | grep -q '203.0.113.78:51235' \
  && ok "адрес из заголовка v1 виден в журнале запросов" || bad "в журнале запросов нет адреса из заголовка v1"

"${CURL[@]}" -o /dev/null -X DELETE "$API/listeners/pp"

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
