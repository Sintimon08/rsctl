#!/usr/bin/env python3
"""Генератор фонового трафика для демонстрации панели RSctl.

Нужен только для того, чтобы дашборд показывал живые цифры: график запросов в
секунду, разбивку по кодам ответа, ленту последних обращений и счётчики по
слушателям. Использует только стандартную библиотеку.

Нагрузка намеренно умеренная и с переменной интенсивностью — так график
выглядит осмысленно, а не прямой линией.

    python3 demo/traffic.py                 # трафик, пока не нажат Ctrl+C
    python3 demo/traffic.py --rps 400       # заданная интенсивность
    python3 demo/traffic.py --duration 60   # ограничить по времени
"""

import argparse
import http.client
import math
import random
import socket
import ssl
import sys
import threading
import time

HTTP_HOST = "127.0.0.1"
HTTP_PORT = 8080
H2C_PORT = 8081
TLS_PORT = 8444
TCP_PORT = 9090
TCP_BANNER_PORT = 9092
UDP_PORT = 9091

# Пути и их относительный вес. Смесь подобрана так, чтобы на дашборде были
# видны все классы кодов ответа, а не только 2xx.
PATHS = [
    ("/", 30),
    ("/status", 20),
    ("/api/users", 15),
    ("/api/orders", 10),
    ("/payload", 8),
    ("/tea", 5),          # 418
    ("/fail", 4),         # 503
    ("/old", 3),          # 302
    ("/slow", 2),         # медленный ответ
    ("/nothing-here", 3), # маршрута нет → сработает ответ по умолчанию
]

_weighted = [p for p, w in PATHS for _ in range(w)]

stop_event = threading.Event()
counters = {"ok": 0, "err": 0}
counters_lock = threading.Lock()


def bump(key: str, n: int = 1) -> None:
    with counters_lock:
        counters[key] += n


def http_worker(port: int, use_tls: bool, delay_getter) -> None:
    """Держит одно соединение и шлёт по нему запросы с keep-alive."""
    ctx = ssl._create_unverified_context() if use_tls else None
    conn = None
    while not stop_event.is_set():
        try:
            if conn is None:
                if use_tls:
                    conn = http.client.HTTPSConnection(HTTP_HOST, port, context=ctx, timeout=5)
                else:
                    conn = http.client.HTTPConnection(HTTP_HOST, port, timeout=5)
            path = random.choice(_weighted)
            conn.request("GET", path, headers={"User-Agent": "rsctl-demo-traffic/1.0"})
            resp = conn.getresponse()
            resp.read()
            bump("ok")
        except Exception:
            bump("err")
            try:
                if conn:
                    conn.close()
            except Exception:
                pass
            conn = None
            time.sleep(0.2)
            continue
        time.sleep(delay_getter())
    if conn:
        try:
            conn.close()
        except Exception:
            pass


def tcp_worker(port: int, payload: bytes, expect_reply: bool, delay_getter) -> None:
    """Периодически открывает TCP-соединение и обменивается данными."""
    while not stop_event.is_set():
        try:
            s = socket.create_connection((HTTP_HOST, port), timeout=3)
            s.sendall(payload)
            if expect_reply:
                s.recv(4096)
            s.close()
            bump("ok")
        except Exception:
            bump("err")
        time.sleep(max(0.05, delay_getter() * 8))


def udp_worker(delay_getter) -> None:
    """Шлёт UDP-датаграммы и читает ответ."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    while not stop_event.is_set():
        try:
            s.sendto(b"rsctl-demo-datagram", (HTTP_HOST, UDP_PORT))
            s.recv(2048)
            bump("ok")
        except Exception:
            bump("err")
        time.sleep(max(0.05, delay_getter() * 6))
    s.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Фоновый трафик для демонстрации RSctl")
    ap.add_argument("--rps", type=int, default=250, help="средняя интенсивность, запросов в секунду")
    ap.add_argument("--workers", type=int, default=12, help="число параллельных соединений")
    ap.add_argument("--duration", type=int, default=0, help="длительность в секундах, 0 — без ограничения")
    ap.add_argument("--flat", action="store_true", help="постоянная интенсивность вместо волнообразной")
    args = ap.parse_args()

    started = time.time()

    def delay_getter() -> float:
        """Пауза между запросами одного соединения.

        Интенсивность плавно колеблется по синусоиде: на графике это выглядит
        как живой трафик, а не как ровная полка.
        """
        base = args.workers / max(1, args.rps)
        if args.flat:
            return base
        phase = math.sin((time.time() - started) / 12.0)
        factor = 1.0 + 0.55 * phase           # от 0.45 до 1.55 от базовой паузы
        return max(0.0005, base * factor) * random.uniform(0.7, 1.3)

    # Проверяем, что сервер вообще поднят.
    try:
        c = http.client.HTTPConnection(HTTP_HOST, HTTP_PORT, timeout=3)
        c.request("GET", "/status")
        c.getresponse().read()
        c.close()
    except Exception as exc:
        print(f"Не удалось обратиться к http://{HTTP_HOST}:{HTTP_PORT}/ — запущен ли RSctl?\n  {exc}",
              file=sys.stderr)
        return 1

    threads = []
    for i in range(args.workers):
        threads.append(threading.Thread(target=http_worker, args=(HTTP_PORT, False, delay_getter), daemon=True))
    for i in range(max(1, args.workers // 4)):
        threads.append(threading.Thread(target=http_worker, args=(TLS_PORT, True, delay_getter), daemon=True))
        threads.append(threading.Thread(target=http_worker, args=(H2C_PORT, False, delay_getter), daemon=True))
    threads.append(threading.Thread(target=tcp_worker, args=(TCP_PORT, b"echo-me", True, delay_getter), daemon=True))
    threads.append(threading.Thread(target=tcp_worker, args=(TCP_BANNER_PORT, b"hello", True, delay_getter), daemon=True))
    threads.append(threading.Thread(target=udp_worker, args=(delay_getter,), daemon=True))

    for t in threads:
        t.start()

    print(f"Трафик пошёл: около {args.rps} запросов/с на HTTP, HTTPS, h2c, TCP и UDP.")
    print("Откройте панель и смотрите дашборд. Остановка — Ctrl+C.\n")

    last_ok = 0
    try:
        while not stop_event.is_set():
            time.sleep(2)
            with counters_lock:
                ok, err = counters["ok"], counters["err"]
            rate = (ok - last_ok) / 2
            last_ok = ok
            elapsed = int(time.time() - started)
            print(f"\r  отправлено: {ok:>9}   текущая скорость: {rate:>7.0f}/с   "
                  f"ошибок: {err:<6} прошло: {elapsed:>4} с", end="", flush=True)
            if args.duration and elapsed >= args.duration:
                break
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        print("\n\nТрафик остановлен.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
