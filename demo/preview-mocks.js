/* ============================================================================
   Слой временных данных для превью панели RSctl.

   Подменяет fetch и EventSource, чтобы панель работала без сервера. Весь
   остальной код панели — тот же самый, что вшит в бинарник: превью показывает
   настоящий интерфейс, а не его перерисовку.

   Изменения, которые вы делаете в превью, применяются к этим данным по-настоящему:
   открытие и закрытие портов, правка содержимого, ротация сертификата,
   переключение готовности — всё отражается в состоянии и в ленте аудита.
   ========================================================================== */
(function () {
  "use strict";

  const T0 = Date.now();
  const BOOT = T0 - (47 * 60 + 12) * 1000;          // работает 47 минут
  const iso = (ms) => new Date(ms).toISOString();

  /* ------------------------------------------------------------------ состояние */
  const S = {
    csrf: "preview-csrf-token",
    user: "admin",

    listeners: [
      { id: "web", name: "Основной HTTP", proto: "http", bind_addr: "0.0.0.0", port: 8080,
        enabled: true, running: true, default_response_ref: "home", created_at: iso(BOOT) },
      { id: "web-tls", name: "HTTPS с HTTP/2", proto: "https", bind_addr: "0.0.0.0", port: 8444,
        enabled: true, running: true, tls_ref: "web-tls", default_response_ref: "home", created_at: iso(BOOT) },
      { id: "web-h2c", name: "HTTP/2 без TLS", proto: "h2c", bind_addr: "0.0.0.0", port: 8081,
        enabled: true, running: true, default_response_ref: "json-api", created_at: iso(BOOT) },
      { id: "tcp-echo", name: "TCP echo", proto: "tcp", bind_addr: "0.0.0.0", port: 9090,
        enabled: true, running: true, tcp_mode: "echo", created_at: iso(BOOT) },
      { id: "tcp-banner", name: "TCP с баннером", proto: "tcp", bind_addr: "0.0.0.0", port: 9092,
        enabled: true, running: true, tcp_mode: "fixed", fixed_reply: "RSCTL-BANNER v1\n", created_at: iso(BOOT) },
      { id: "udp-echo", name: "UDP echo", proto: "udp", bind_addr: "0.0.0.0", port: 9091,
        enabled: true, running: true, udp_mode: "echo", created_at: iso(BOOT) },
      { id: "icmp", name: "Ответы на ping", proto: "icmp", bind_addr: "0.0.0.0", port: 0,
        enabled: true, running: true, drop_percent: 0, created_at: iso(BOOT) },
      { id: "canary", name: "Запасной порт", proto: "http", bind_addr: "0.0.0.0", port: 8082,
        enabled: false, running: false, default_response_ref: "teapot", created_at: iso(BOOT) },
    ],

    routes: [
      { id: "root", path: "/", match_type: "exact", response_ref: "home", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "health", path: "/status", match_type: "exact", response_ref: "ok", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "api", path: "/api/", match_type: "prefix", response_ref: "json-api", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "big", listener_id: "web", path: "/payload/1m", match_type: "exact", response_ref: "payload-1m", priority: 10, enabled: true, created_at: iso(BOOT) },
      { id: "payload", path: "/payload", match_type: "exact", response_ref: "payload-64k", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "slow", path: "/slow", match_type: "exact", response_ref: "slow", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "fail", path: "/fail", match_type: "exact", response_ref: "unavailable", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "tea", method: "GET", path: "/tea", match_type: "exact", response_ref: "teapot", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "old", path: "/old", match_type: "exact", response_ref: "redirect", priority: 0, enabled: true, created_at: iso(BOOT) },
      { id: "regex-v1", path: "^/v1/.*", match_type: "regex", response_ref: "json-api", priority: 5, enabled: false, created_at: iso(BOOT) },
    ],

    responses: [
      { id: "home", name: "Главная страница", status_code: 200, content_type: "text/html; charset=utf-8",
        body: { mode: "inline", value: "<!DOCTYPE html>\n<html lang=\"ru\">\n<head><meta charset=\"utf-8\"><title>RSctl</title></head>\n<body>\n  <h1>RSctl</h1>\n  <p>Управляемая мишень работает.</p>\n</body>\n</html>" },
        delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "ok", name: "Короткий OK", status_code: 200, content_type: "text/plain; charset=utf-8",
        body: { mode: "inline", value: "OK\n" }, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "json-api", name: "Ответ API", status_code: 200, content_type: "application/json",
        headers: [{ name: "X-Backend", value: "rsctl-01" }, { name: "X-Region", value: "eu-central" }],
        body: { mode: "inline", value: "{\"status\":\"ok\",\"backend\":\"rsctl-01\"}" },
        delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "payload-64k", name: "Нагрузка 64 КиБ", status_code: 200, content_type: "application/octet-stream",
        body: { mode: "generated", size_bytes: 65536 }, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "payload-1m", name: "Нагрузка 1 МиБ", status_code: 200, content_type: "application/octet-stream",
        body: { mode: "generated", size_bytes: 1048576 }, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "slow", name: "Медленный бэкенд", status_code: 200, content_type: "text/plain; charset=utf-8",
        body: { mode: "inline", value: "ответ с задержкой\n" }, delay_ms: 250, delay_jitter_ms: 150, created_at: iso(BOOT) },
      { id: "homepage-vault", name: "Страница из Vault", status_code: 200, content_type: "text/html; charset=utf-8",
        body: { mode: "vault", value: "homepage" }, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "unavailable", name: "Сервис недоступен", status_code: 503, content_type: "text/plain; charset=utf-8",
        body: { mode: "inline", value: "service unavailable\n" }, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "teapot", name: "Чайник", status_code: 418, content_type: "text/plain; charset=utf-8",
        body: { mode: "inline", value: "I am a teapot\n" }, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
      { id: "redirect", name: "Перенаправление", status_code: 302,
        headers: [{ name: "Location", value: "/" }],
        body: { mode: "inline", value: "" }, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(BOOT) },
    ],

    tls: [
      { id: "web-tls", name: "Внешний HTTPS", source: "vault_pki", common_name: "rsctl-01.test.local",
        alt_names: ["rsctl-01", "target.test.local"], ip_sans: ["10.0.4.15"], ttl: "72h",
        min_version: "1.2", alpn: ["h2", "http/1.1"], created_at: iso(BOOT),
        has_cert: true, cert_source: "vault_pki", rotations: 3,
        serial: "5c:8f:21:a4:9d:03:7e:11", not_after: iso(T0 + 26 * 3600 * 1000), ttl_seconds: 26 * 3600 },
      { id: "internal-tls", name: "Внутренний контур", source: "vault_pki", common_name: "internal.test.local",
        ip_sans: ["10.0.4.15"], ttl: "24h", min_version: "1.3", created_at: iso(BOOT),
        has_cert: true, cert_source: "vault_pki", rotations: 11,
        serial: "2a:11:e0:77:c4:8b:39:5f", not_after: iso(T0 + 5 * 3600 * 1000), ttl_seconds: 5 * 3600 },
      { id: "legacy-tls", name: "Старый сертификат из KV", source: "vault_kv", vault_kv_path: "rsctl/tls/legacy",
        common_name: "legacy.test.local", min_version: "1.2", created_at: iso(BOOT),
        has_cert: true, cert_source: "self_signed_fallback", rotations: 0,
        serial: "9f:04:bc:12:55:aa:71:2e", not_after: iso(T0 + 41 * 60 * 1000), ttl_seconds: 41 * 60,
        last_error: "чтение сертификата из kv/rsctl/tls/legacy: permission denied — действует временный самоподписанный" },
    ],

    health: { ready: true, extra_latency_ms: 0, error_rate: 0, error_status: 503 },

    vault: {
      enabled: true, mode: "optional", state: "ok",
      address: "https://vault.internal:8200", namespace: "",
      auth_method: "approle", authenticated: true,
      token_expires_at: iso(T0 + 41 * 60 * 1000), token_renewable: true,
      last_sync_at: iso(T0 - 96 * 1000), last_error: "",
      renew_count: 47, reauth_count: 2, refresh_count: 9,
      using_fallback: false,
      kv: [
        { path: "kv/rsctl/admin", version: 3, fetched_at: iso(T0 - 96 * 1000), keys: ["password_hash", "username"] },
        { path: "kv/rsctl/api-tokens", version: 7, fetched_at: iso(T0 - 96 * 1000), keys: ["token_hashes"] },
        { path: "kv/rsctl/content/*", version: 0, fetched_at: iso(T0 - 96 * 1000), keys: ["homepage", "maintenance"] },
        { path: "kv/rsctl/tls/legacy", version: 1, fetched_at: iso(T0 - 96 * 1000), keys: [],
          error: "permission denied" },
      ],
    },

    audit: [
      { time: iso(T0 - 96 * 1000), actor: "api-token", remote: "10.0.4.9", action: "vault.refresh", target: "", result: "ok", detail: "" },
      { time: iso(T0 - 8 * 60 * 1000), actor: "admin", remote: "10.0.4.9", action: "health.degrade", target: "", result: "ok", detail: "" },
      { time: iso(T0 - 14 * 60 * 1000), actor: "admin", remote: "10.0.4.9", action: "tls.rotate", target: "internal-tls", result: "ok", detail: "" },
      { time: iso(T0 - 19 * 60 * 1000), actor: "api-token", remote: "10.0.4.22", action: "response.set_body", target: "home", result: "ok", detail: "inline" },
      { time: iso(T0 - 23 * 60 * 1000), actor: "api-token", remote: "10.0.4.22", action: "listener.create", target: "web-h2c", result: "ok", detail: "h2c 0.0.0.0:8081" },
      { time: iso(T0 - 25 * 60 * 1000), actor: "api-token", remote: "10.0.4.22", action: "listener.create", target: "dup", result: "error", detail: "порт 8080 уже занят слушателем \"web\"" },
      { time: iso(T0 - 31 * 60 * 1000), actor: "admin", remote: "10.0.4.9", action: "login", target: "", result: "ok", detail: "" },
      { time: iso(T0 - 31 * 60 * 1000 - 4000), actor: "admin", remote: "10.0.4.9", action: "login", target: "", result: "error", detail: "неверные учётные данные" },
      { time: iso(BOOT), actor: "system", remote: "", action: "start", target: "", result: "ok", detail: "слушателей: 8, маршрутов: 10" },
    ],

    // Накопительные счётчики; растут на каждом такте.
    tot: {
      requests: 67_412_338, bytes_in: 4_913_220_114, bytes_out: 91_774_002_551,
      errors: 1_012_884, active: 1184, accepted: 2_204_119,
      s1: 0, s2: 62_806_190, s3: 1_348_246, s4: 2_245_018, s5: 1_012_884,
    },
    perListener: {
      "web": 41_902_118, "web-tls": 14_338_902, "web-h2c": 8_921_004,
      "tcp-echo": 1_402_881, "tcp-banner": 611_402, "udp-echo": 214_881,
      "icmp": 21_150, "canary": 0,
    },
    activeByListener: { "web": 712, "web-tls": 348, "web-h2c": 124, "tcp-echo": 0, "tcp-banner": 0, "udp-echo": 0, "icmp": 0, "canary": 0 },
    history: [],
    rps: 24_100,
    statsResetAt: null,
  };

  /* Заполняем историю за последние две минуты. */
  (function seedHistory() {
    const n = 120;
    for (let i = n; i > 0; i--) {
      const t = Math.floor((T0 - i * 1000) / 1000);
      const wave = Math.sin(i / 11) * 3400 + Math.sin(i / 3.7) * 900;
      const r = Math.max(0, Math.round(24100 - wave + (Math.random() - 0.5) * 1200));
      S.history.push({ ts: t, requests: r, errors: Math.round(r * 0.015), bytes_out: r * 1360 });
    }
  })();

  /* ------------------------------------------------------------------ движение цифр */
  let tick = 0;
  function advance() {
    tick++;
    const wave = Math.sin(tick / 11) * 3400 + Math.sin(tick / 3.7) * 900;
    let rps = Math.max(0, Math.round(24100 + wave + (Math.random() - 0.5) * 1400));

    // Управляемая деградация влияет на картину так же, как в настоящем сервере.
    const errRate = S.health.error_rate || 0;
    if (S.health.extra_latency_ms > 0) rps = Math.round(rps * 0.55);

    const errs = Math.round(rps * (0.015 + errRate));
    S.rps = rps;
    S.tot.requests += rps;
    S.tot.errors += errs;
    S.tot.s5 += errs;
    S.tot.s2 += Math.round(rps * 0.93) - Math.round(rps * errRate);
    S.tot.s3 += Math.round(rps * 0.02);
    S.tot.s4 += Math.round(rps * 0.035);
    S.tot.bytes_out += rps * 1360;
    S.tot.bytes_in += rps * 72;
    S.tot.active = Math.max(0, 1184 + Math.round(Math.sin(tick / 9) * 260 + (Math.random() - 0.5) * 90));

    for (const l of S.listeners) {
      if (!l.running) continue;
      const share = l.proto === "http" ? 0.62 : l.proto === "https" ? 0.21 : l.proto === "h2c" ? 0.13 : 0.013;
      S.perListener[l.id] = (S.perListener[l.id] || 0) + Math.round(rps * share);
    }

    S.history.push({
      ts: Math.floor(Date.now() / 1000),
      requests: rps, errors: errs, bytes_out: rps * 1360,
    });
    if (S.history.length > 600) S.history.shift();

    // TTL токена Vault убывает; по исчерпании — «продление».
    const ttl = Math.floor((new Date(S.vault.token_expires_at) - Date.now()) / 1000);
    if (ttl <= 0) {
      S.vault.token_expires_at = iso(Date.now() + 60 * 60 * 1000);
      S.vault.renew_count++;
    }
  }
  setInterval(advance, 1000);

  /* ------------------------------------------------------------------ сборка ответов */
  const uptime = () => Math.floor((Date.now() - BOOT) / 1000);

  function latency() {
    const slow = S.health.extra_latency_ms || 0;
    return {
      count: S.tot.requests,
      mean_ms: 0.18 + slow, p50_ms: 0.12 + slow, p90_ms: 0.44 + slow, p99_ms: 1.8 + slow,
      buckets: [], bounds_us: [], sum_micros: 0,
    };
  }

  function listenerStats(id) {
    const req = S.perListener[id] || 0;
    return {
      requests: req, bytes_in: req * 72, bytes_out: req * 1360,
      errors: Math.round(req * 0.015), active_conns: S.activeByListener[id] || 0,
      accepted_conns: Math.round(req / 32),
      status_1xx: 0, status_2xx: Math.round(req * 0.93), status_3xx: Math.round(req * 0.02),
      status_4xx: Math.round(req * 0.035), status_5xx: Math.round(req * 0.015),
      latency: latency(),
    };
  }

  function buildStats() {
    const t = S.tot;
    const byL = {};
    for (const l of S.listeners) byL[l.id] = listenerStats(l.id);
    return {
      uptime_seconds: uptime(),
      rps: S.rps,
      errors_per_sec: Math.round(S.rps * (0.015 + (S.health.error_rate || 0))),
      global: {
        requests: t.requests, bytes_in: t.bytes_in, bytes_out: t.bytes_out,
        errors: t.errors, active_conns: t.active, accepted_conns: t.accepted,
        status_1xx: t.s1, status_2xx: t.s2, status_3xx: t.s3, status_4xx: t.s4, status_5xx: t.s5,
        latency: latency(),
      },
      listeners: byL,
      routes: {},
      health: S.health,
      vault_state: S.vault.state,
      open_ports: S.listeners.map((l) => ({
        listener_id: l.id, proto: l.proto,
        address: l.proto === "icmp" ? l.bind_addr + " (icmp)" : l.bind_addr + ":" + l.port,
        running: l.running, enabled: l.enabled,
        requests: S.perListener[l.id] || 0,
        active_conns: S.activeByListener[l.id] || 0,
      })),
    };
  }

  function vaultStatus() {
    const v = S.vault;
    const ttl = Math.max(0, Math.floor((new Date(v.token_expires_at) - Date.now()) / 1000));
    return Object.assign({}, v, {
      token_ttl_seconds: ttl,
      leases: S.tls.map((t) => ({
        kind: "pki-cert", ref: t.id, lease_id: "pki/issue/rsctl-role/" + t.id,
        issued_at: t.issued_at || iso(BOOT), expires_at: t.not_after,
        ttl_seconds: Math.max(0, Math.floor((new Date(t.not_after) - Date.now()) / 1000)),
        serial: t.serial, rotations: t.rotations,
        last_error: t.last_error || "",
      })),
    });
  }

  const PATHS = ["/", "/status", "/api/users", "/api/orders", "/payload", "/tea", "/fail", "/old", "/slow"];
  const CODES = { "/": 200, "/status": 200, "/api/users": 200, "/api/orders": 200, "/payload": 200, "/tea": 418, "/fail": 503, "/old": 302, "/slow": 200 };
  const PROTOS = [["web", "HTTP/1.1"], ["web-tls", "HTTP/2.0+tls"], ["web-h2c", "HTTP/2.0"]];

  function recentRequests(limit) {
    const out = [];
    const n = Math.min(limit || 100, 140);
    for (let i = 0; i < n; i++) {
      const roll = Math.random();
      if (roll < 0.08) {
        // Записи по сырым протоколам вперемешку с HTTP.
        const raw = roll < 0.04 ? ["tcp-echo", "tcp", "echo"] : ["udp-echo", "udp", "echo"];
        out.push({
          time: iso(Date.now() - i * 640 - Math.random() * 400),
          listener_id: raw[0], proto: raw[1],
          remote: "10.0.4." + (20 + (i % 40)) + ":" + (41000 + i),
          method: "", path: "", status: 0, route_id: "",
          bytes_in: 64, bytes_out: 64,
          duration_ms: +(0.04 + Math.random() * 0.2).toFixed(3),
          note: raw[2],
        });
        continue;
      }
      const p = PATHS[Math.floor(Math.random() * PATHS.length)];
      const pr = PROTOS[Math.floor(Math.random() * PROTOS.length)];
      const isSlow = p === "/slow";
      out.push({
        time: iso(Date.now() - i * 640 - Math.random() * 400),
        listener_id: pr[0], proto: pr[1],
        remote: "10.0.4." + (20 + (i % 40)) + ":" + (41000 + i),
        method: "GET", path: p, status: CODES[p],
        route_id: p === "/" ? "root" : p.replace(/^\//, "").split("/")[0],
        bytes_in: 0, bytes_out: p === "/payload" ? 65536 : 38 + Math.floor(Math.random() * 400),
        duration_ms: isSlow ? +(250 + Math.random() * 150).toFixed(2) : +(0.06 + Math.random() * 0.6).toFixed(3),
        note: "",
      });
    }
    return out;
  }

  /* ------------------------------------------------------------------ журнал аудита */
  function audit(action, target, detail, result) {
    S.audit.unshift({
      time: iso(Date.now()), actor: S.user, remote: "127.0.0.1",
      action: action, target: target || "", result: result || "ok", detail: detail || "",
    });
    if (S.audit.length > 300) S.audit.pop();
  }

  const rndId = (p) => p + "-" + Math.random().toString(16).slice(2, 10);

  /* ------------------------------------------------------------------ маршрутизация запросов */
  function handle(method, path, body) {
    const j = body ? JSON.parse(body) : null;
    const seg = path.split("?")[0].split("/").filter(Boolean); // api,v1,...
    const p = seg.slice(2);                                     // без api/v1
    const q = new URLSearchParams((path.split("?")[1] || ""));

    const find = (arr, id) => arr.find((x) => x.id === id);
    const err = (code, msg) => ({ status: code, body: { error: msg } });
    const ok = (b, code) => ({ status: code || 200, body: b });

    /* --- аутентификация --- */
    if (p[0] === "auth") {
      if (p[1] === "session") return ok({ authenticated: true, username: S.user, csrf_token: S.csrf, expires_at: iso(Date.now() + 8 * 3600 * 1000) });
      if (p[1] === "login") {
        if (!j || !j.username) return err(401, "неверное имя пользователя или пароль");
        S.user = j.username;
        audit("login", "", "");
        return ok({ authenticated: true, username: S.user, csrf_token: S.csrf, expires_at: iso(Date.now() + 8 * 3600 * 1000) });
      }
      if (p[1] === "logout") { audit("logout", "", ""); return ok({ authenticated: false }); }
    }

    if (p[0] === "version") {
      return ok({
        version: "0.1.0-preview", started_at: iso(BOOT), uptime_seconds: uptime(),
        vault_mode: S.vault.state,
        warnings: ["ответ legacy-tls: сертификат из Vault недоступен, действует временный самоподписанный"],
      });
    }

    /* --- слушатели --- */
    if (p[0] === "listeners") {
      if (!p[1]) {
        if (method === "GET") {
          return ok(S.listeners.map((l) => Object.assign({}, l, {
            address: l.proto === "icmp" ? l.bind_addr + " (icmp)" : l.bind_addr + ":" + l.port,
          })));
        }
        if (method === "POST") {
          if (!j.proto) return err(400, "не задан протокол");
          const sameSpace = (a, b) => (a === "udp") === (b === "udp");
          if (S.listeners.some((l) => l.port === j.port && sameSpace(l.proto, j.proto))) {
            const busy = S.listeners.find((l) => l.port === j.port);
            audit("listener.create", j.id || "", "", "error");
            return err(400, "порт " + j.port + " уже занят слушателем \"" + busy.id + "\"");
          }
          const l = Object.assign({
            id: j.id || rndId("lsn"), enabled: true, running: true,
            bind_addr: j.bind_addr || "0.0.0.0", created_at: iso(Date.now()),
          }, j);
          l.running = !!l.enabled;
          S.listeners.push(l);
          S.perListener[l.id] = 0;
          S.activeByListener[l.id] = 0;
          audit("listener.create", l.id, l.proto + " " + l.bind_addr + ":" + l.port);
          return ok(Object.assign({}, l, { address: l.bind_addr + ":" + l.port }), 201);
        }
      } else {
        const l = find(S.listeners, p[1]);
        if (!l) return err(404, "слушатель \"" + p[1] + "\": объект не найден");
        if (p[2] === "enable" || p[2] === "disable") {
          l.enabled = p[2] === "enable";
          l.running = l.enabled;
          audit("listener." + p[2], l.id, "");
          return ok(Object.assign({}, l, { address: l.bind_addr + ":" + l.port }));
        }
        if (method === "GET") return ok(Object.assign({}, l, { address: l.bind_addr + ":" + l.port }));
        if (method === "PATCH") { Object.assign(l, j); l.running = !!l.enabled; audit("listener.update", l.id, ""); return ok(l); }
        if (method === "DELETE") {
          S.listeners = S.listeners.filter((x) => x.id !== p[1]);
          audit("listener.delete", p[1], "");
          return ok({ status: "удалён" });
        }
      }
    }

    /* --- маршруты --- */
    if (p[0] === "routes") {
      if (!p[1]) {
        if (method === "GET") return ok(S.routes);
        if (method === "POST") {
          if (!find(S.responses, j.response_ref)) {
            audit("route.create", j.id || "", "", "error");
            return err(400, "маршрут ссылается на несуществующий ответ \"" + (j.response_ref || "") + "\"");
          }
          const r = Object.assign({ id: j.id || rndId("rt"), enabled: true, priority: 0, created_at: iso(Date.now()) }, j);
          S.routes.push(r);
          audit("route.create", r.id, r.path);
          return ok(r, 201);
        }
      } else {
        const r = find(S.routes, p[1]);
        if (!r) return err(404, "маршрут \"" + p[1] + "\": объект не найден");
        if (method === "GET") return ok(r);
        if (method === "PATCH") { Object.assign(r, j); audit("route.update", r.id, ""); return ok(r); }
        if (method === "DELETE") {
          S.routes = S.routes.filter((x) => x.id !== p[1]);
          audit("route.delete", p[1], "");
          return ok({ status: "удалён" });
        }
      }
    }

    /* --- ответы --- */
    if (p[0] === "responses") {
      if (!p[1]) {
        if (method === "GET") return ok(S.responses);
        if (method === "POST") {
          const r = Object.assign({ id: j.id || rndId("rsp"), status_code: 200, delay_ms: 0, delay_jitter_ms: 0, created_at: iso(Date.now()) }, j);
          S.responses.push(r);
          audit("response.create", r.id, "");
          return ok(r, 201);
        }
      } else {
        const r = find(S.responses, p[1]);
        if (!r) return err(404, "ответ \"" + p[1] + "\": объект не найден");
        if (p[2] === "body" && method === "PUT") {
          r.body = j.body;
          if (j.content_type) r.content_type = j.content_type;
          audit("response.set_body", r.id, j.body && j.body.mode);
          return ok(r);
        }
        if (method === "GET") return ok(r);
        if (method === "PATCH") { Object.assign(r, j); audit("response.update", r.id, ""); return ok(r); }
        if (method === "DELETE") {
          const used = S.routes.find((x) => x.response_ref === p[1]);
          if (used) { audit("response.delete", p[1], "", "error"); return err(400, "ответ \"" + p[1] + "\" используется маршрутом \"" + used.id + "\""); }
          S.responses = S.responses.filter((x) => x.id !== p[1]);
          audit("response.delete", p[1], "");
          return ok({ status: "удалён" });
        }
      }
    }

    /* --- TLS --- */
    if (p[0] === "tls") {
      if (!p[1]) {
        if (method === "GET") return ok(S.tls);
        if (method === "POST") {
          const t = Object.assign({
            id: j.id || rndId("tls"), created_at: iso(Date.now()), rotations: 0, has_cert: true,
            cert_source: j.source || "self_signed",
            serial: Array.from({ length: 8 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0")).join(":"),
            not_after: iso(Date.now() + 72 * 3600 * 1000), ttl_seconds: 72 * 3600,
          }, j);
          S.tls.push(t);
          audit("tls.create", t.id, t.source);
          return ok(t, 201);
        }
      } else {
        const t = find(S.tls, p[1]);
        if (!t) return err(404, "TLS-конфигурация \"" + p[1] + "\": объект не найдена");
        if (p[2] === "rotate") {
          t.serial = Array.from({ length: 8 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0")).join(":");
          t.rotations++;
          t.issued_at = iso(Date.now());
          const hours = t.id === "internal-tls" ? 24 : 72;
          t.not_after = iso(Date.now() + hours * 3600 * 1000);
          t.ttl_seconds = hours * 3600;
          t.cert_source = t.source;
          delete t.last_error;
          audit("tls.rotate", t.id, "");
          return ok({ status: "сертификат перевыпущен" });
        }
        if (method === "PATCH") { Object.assign(t, j); audit("tls.update", t.id, ""); return ok({ status: "обновлено" }); }
        if (method === "DELETE") {
          const used = S.listeners.find((l) => l.tls_ref === p[1]);
          if (used) { audit("tls.delete", p[1], "", "error"); return err(400, "TLS-конфигурация \"" + p[1] + "\" используется слушателем \"" + used.id + "\""); }
          S.tls = S.tls.filter((x) => x.id !== p[1]);
          audit("tls.delete", p[1], "");
          return ok({ status: "удалено" });
        }
      }
    }

    /* --- Vault --- */
    if (p[0] === "vault") {
      if (p[1] === "status") return ok(vaultStatus());
      if (p[1] === "leases") return ok(vaultStatus().leases);
      if (p[1] === "refresh") {
        S.vault.refresh_count++;
        S.vault.last_sync_at = iso(Date.now());
        S.vault.kv.forEach((k) => { k.fetched_at = iso(Date.now()); });
        audit("vault.refresh", "", "");
        return ok({ status: "запрошено перечитывание секретов" }, 202);
      }
      if (p[1] === "reauth") {
        S.vault.reauth_count++;
        S.vault.token_expires_at = iso(Date.now() + 60 * 60 * 1000);
        audit("vault.reauth", "", "");
        return ok({ status: "запрошена повторная аутентификация" }, 202);
      }
    }

    /* --- здоровье --- */
    if (p[0] === "health") {
      if (!p[1] && method === "GET") return ok(S.health);
      if (p[1] === "ready") {
        S.health.ready = !!j.ready;
        audit("health.ready", "", j.ready ? "готов" : "не готов");
        return ok(S.health);
      }
      if (p[1] === "degrade") {
        if (j.extra_latency_ms !== undefined) S.health.extra_latency_ms = j.extra_latency_ms;
        if (j.error_rate !== undefined) S.health.error_rate = j.error_rate;
        if (j.error_status !== undefined) S.health.error_status = j.error_status;
        audit("health.degrade", "", "");
        return ok(S.health);
      }
    }

    /* --- статистика --- */
    if (p[0] === "stats") {
      if (!p[1]) return ok(buildStats());
      if (p[1] === "requests") return ok(recentRequests(+q.get("limit") || 100));
      if (p[1] === "listeners" && p[2]) return ok(listenerStats(p[2]));
      if (p[1] === "reset") {
        S.tot = { requests: 0, bytes_in: 0, bytes_out: 0, errors: 0, active: S.tot.active, accepted: 0, s1: 0, s2: 0, s3: 0, s4: 0, s5: 0 };
        for (const k in S.perListener) S.perListener[k] = 0;
        S.history = [];
        audit("stats.reset", "", "");
        return ok({ status: "счётчики обнулены" });
      }
    }

    /* --- конфигурация и аудит --- */
    if (p[0] === "config") {
      if (p[1] === "save") { audit("config.save", "/etc/rsctl/config.yaml", ""); return ok({ status: "сохранено", path: "/etc/rsctl/config.yaml", note: "секреты в файл не записаны" }); }
      if (method === "GET") {
        return ok({
          config: {
            data_dir: "/var/lib/rsctl",
            control: { bind_addr: "127.0.0.1", port: 8443, tls_enabled: true },
            admin: { username: "admin", session_ttl: "8h", max_login_attempts: 5 },
            vault: { enabled: true, mode: "optional", address: S.vault.address },
          },
          state: { listeners: S.listeners, routes: S.routes, responses: S.responses, tls: S.tls, health: S.health },
        });
      }
    }
    if (p[0] === "audit") return ok(S.audit.slice(0, +q.get("limit") || 200));

    /* --- мультисервер --- */
    if (p[0] === "servers") {
      return err(501, "управление несколькими серверами запланировано на следующую версию: схема API и раздел панели уже заложены, контроллер и агенты пока не реализованы");
    }

    return err(404, "неизвестный эндпоинт: " + path);
  }

  /* ------------------------------------------------------------------ подмена fetch */
  const realFetch = window.fetch ? window.fetch.bind(window) : null;

  window.fetch = function (url, opts) {
    opts = opts || {};
    const u = String(url);
    if (u.indexOf("/api/v1") === -1) {
      return realFetch ? realFetch(url, opts) : Promise.reject(new Error("нет сети"));
    }
    let res;
    try {
      res = handle(opts.method || "GET", u, opts.body);
    } catch (e) {
      res = { status: 500, body: { error: "ошибка превью: " + e.message } };
    }
    const text = JSON.stringify(res.body);
    // Небольшая задержка, чтобы интерфейс вёл себя как с настоящей сетью.
    return new Promise((resolve) => setTimeout(() => resolve({
      ok: res.status >= 200 && res.status < 300,
      status: res.status,
      text: () => Promise.resolve(text),
      json: () => Promise.resolve(JSON.parse(text)),
    }), 40 + Math.random() * 60));
  };

  /* ------------------------------------------------------------------ подмена EventSource */
  window.EventSource = function (url) {
    const self = this;
    self.onmessage = null;
    self.onerror = null;
    const send = function () {
      if (typeof self.onmessage !== "function") return;
      self.onmessage({
        data: JSON.stringify({
          stats: buildStats(),
          history: S.history.slice(-120),
          vault: vaultStatus(),
          time: iso(Date.now()),
        }),
      });
    };
    setTimeout(send, 60);
    self._timer = setInterval(send, 1000);
    self.close = function () { clearInterval(self._timer); };
  };
})();
