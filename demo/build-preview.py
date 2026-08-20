#!/usr/bin/env python3
"""Сборка автономного превью админ-панели.

Берёт настоящий файл панели (internal/controlplane/ui/assets/index.html),
подставляет слой временных данных (demo/preview-mocks.js) и выдаёт один
самодостаточный HTML-файл, который открывается двойным щелчком — без сервера,
без сборки, без сети.

Зачем: показать интерфейс тому, у кого нет ни Go, ни собранного бинарника,
а также быстро посмотреть на вёрстку после правки панели.

    python3 demo/build-preview.py                     # → demo/preview.html
    python3 demo/build-preview.py --out /tmp/p.html   # другой путь
    python3 demo/build-preview.py --fragment          # без обёртки html/head/body

Превью содержит ровно ту же разметку и те же стили, что и рабочая панель:
подменяются только fetch и EventSource. Если панель изменилась — просто
запустите скрипт заново.
"""

import argparse
import io
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PANEL = ROOT / "internal" / "controlplane" / "ui" / "assets" / "index.html"
MOCKS = ROOT / "demo" / "preview-mocks.js"

# Светлая палитра панели. Держится здесь, потому что в превью она подключается
# иначе, чем в панели: зритель может принудительно выбрать тему.
LIGHT_TOKENS = (
    "--bg:#f4f6f8; --panel:#fff; --panel2:#f7f9fb; --line:#dde3ea;\n"
    "  --fg:#16212e; --muted:#5d6b7d; --chip:#eef2f6;"
)

THEME_CSS = f"""/* Тёмная тема — базовая (её задаёт :root выше).
   Светлая применяется, если её выбрала система и зритель не потребовал тёмную
   явно, либо если светлая выбрана вручную. Так превью корректно выглядит
   во всех трёх состояниях: «системная», «светлая», «тёмная». */
@media (prefers-color-scheme: light){{
  :root:not([data-theme="dark"]){{ {LIGHT_TOKENS} }}
}}
:root[data-theme="light"]{{ {LIGHT_TOKENS} }}"""

NOTE_CSS = """
/* Полоса-пояснение: существует только в превью, в рабочей панели её нет. */
.preview-note{background:rgba(210,153,34,.10);border:1px solid rgba(210,153,34,.32);
  border-left:3px solid var(--warn);border-radius:var(--radius);
  padding:12px 16px;margin-bottom:18px;font-size:13px;line-height:1.55;color:var(--fg)}
.preview-note b{color:var(--warn)}
.preview-note code{font-family:var(--mono);font-size:12.5px;background:var(--chip);
  padding:1px 5px;border-radius:4px}
"""

NOTE_HTML = """      <div class="preview-note">
        <b>Превью с временными данными.</b> Это настоящая панель RSctl — тот же файл,
        что вшит в бинарник, — но сервера за ней нет: ответы API подставлены.
        Управление живое: откройте выключенный порт <code>canary</code>, поменяйте
        содержимое ответа <code>home</code>, перевыпустите сертификат, уроните
        готовность — всё отразится в интерфейсе и в ленте аудита.
        Цифры на дашборде движутся сами.
      </div>
"""

# Код панели начинается именно с этой строки; перед ней вставляется слой данных,
# иначе панель успеет обратиться к настоящему fetch.
APP_MARKER = '<script>\n"use strict";'


def build(fragment: bool) -> str:
    if not PANEL.exists():
        sys.exit(f"не найден файл панели: {PANEL}")
    if not MOCKS.exists():
        sys.exit(f"не найден слой данных: {MOCKS}")

    src = PANEL.read_text(encoding="utf-8")
    mocks = MOCKS.read_text(encoding="utf-8")

    style_m = re.search(r"<style>(.*?)</style>", src, re.S)
    body_m = re.search(r"<body>(.*?)</body>", src, re.S)
    if not style_m or not body_m:
        sys.exit("не удалось разобрать файл панели: нет <style> или <body>")

    style, body = style_m.group(1), body_m.group(1)

    media_m = re.search(r"@media \(prefers-color-scheme: light\)\{.*?\n\}", style, re.S)
    if not media_m:
        sys.exit("в панели не найден блок светлой темы — поправьте build-preview.py")
    style = style.replace(media_m.group(0), THEME_CSS) + NOTE_CSS

    if "  <main>\n" not in body:
        sys.exit("в панели не найден тег <main> — поправьте build-preview.py")
    body = body.replace("  <main>\n", "  <main>\n" + NOTE_HTML, 1)

    if APP_MARKER not in body:
        sys.exit("в панели не найден код приложения — поправьте build-preview.py")
    head, tail = body.split(APP_MARKER, 1)

    out = io.StringIO()
    if not fragment:
        out.write('<!doctype html>\n<html lang="ru">\n<head>\n<meta charset="utf-8">\n'
                  '<meta name="viewport" content="width=device-width, initial-scale=1">\n')
    out.write("<title>Панель RSctl</title>\n")
    out.write("<style>" + style + "</style>\n")
    if not fragment:
        out.write("</head>\n<body>\n")
    out.write(head)
    out.write("<script>\n" + mocks + "\n</script>\n")
    out.write(APP_MARKER + tail)
    if not fragment:
        out.write("\n</body>\n</html>\n")
    return out.getvalue()


def main() -> int:
    ap = argparse.ArgumentParser(description="Сборка автономного превью панели RSctl")
    ap.add_argument("--out", default=str(ROOT / "demo" / "preview.html"), help="куда записать результат")
    ap.add_argument("--fragment", action="store_true",
                    help="без обёртки html/head/body — для площадок, добавляющих её самостоятельно")
    args = ap.parse_args()

    html = build(args.fragment)
    path = pathlib.Path(args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    print(f"превью собрано: {path}  ({len(html):,} байт)".replace(",", " "))
    print("откройте файл в браузере — сервер не нужен")
    return 0


if __name__ == "__main__":
    sys.exit(main())
