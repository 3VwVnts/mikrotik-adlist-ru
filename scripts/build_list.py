#!/usr/bin/env python3
"""
build_list.py — сборка сводного блок-листа для MikroTik RouterOS DNS AdList
(RouterOS 7.15+, /ip dns adlist).

Что делает:
  1. Скачивает исходные списки из config/sources.json (категории core + optional).
  2. Разбирает форматы: hosts, plain domains, Adblock (только чистые доменные правила).
  3. Нормализует и валидирует домены (IDNA, защита от мусора и путей).
  4. Убирает домены из whitelist (config/whitelist.txt) — сам домен и все поддомены.
  5. Убирает дубликаты и пишет:
       output/hosts        — hosts-формат (0.0.0.0 domain) — для /ip dns adlist
       output/domains.txt  — простые имена, по одному в строке — тоже поддерживается adlist
       output/stats.json   — статистика по источникам

Только стандартная библиотека Python — никаких зависимостей.
Запуск:  python scripts/build_list.py --sources config/sources.json \
                                        --whitelist config/whitelist.txt \
                                        --out-dir output
Опции:   --all-optional          включить все optional-источники
         --include-optional "HaGeZi Pro,NoCoin"   включить выбранные optional
"""

import argparse
import datetime
import json
import re
import sys
import urllib.request
from pathlib import Path

UA = "MikroTikAdlistBuilder/1.0 (blocklist assembler)"
TIMEOUT = 120
RETRIES = 2

# Валидный домен: метки из букв/цифр/дефисов, буквенный TLD 2..63.
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Доменные правила Adblock-синтаксиса, пригодные для DNS-блокировки:
#   ||example.com^            |ws*//*example.com^     .example.com^
ADBLOCK_DOMAIN_RE = re.compile(r"\|\|([a-z0-9._-]+\.[a-z]{2,})\^")
ADBLOCK_WS_RE = re.compile(r"\*//\*(?:\*\.)?([a-z0-9._-]+\.[a-z]{2,})\^")
ADBLOCK_DOT_RE = re.compile(r"^\.([a-z0-9._-]+\.[a-z]{2,})\^\s*(?:\$[^$]*)?$")
# Чистый домен, написанный отдельной строкой (без путей, без ^)
BARE_DOMAIN_RE = re.compile(r"^([a-z0-9._-]+\.[a-z]{2,})$")

HOSTS_IPS = {"0.0.0.0", "127.0.0.1", "::1", "127.0.0.0", "0.0.0.00"}

BLOCKED_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "invalid",
    "test",
    "example",
    "example.com",
    "example.net",
    "example.org",
}


def fetch(url: str) -> str:
    """Скачать текст списка с ретраями."""
    last_err = None
    for attempt in range(1, RETRIES + 2):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception as e:  # noqa: BLE001 — важно дожить до следующей попытки
            last_err = e
            sys.stderr.write(f"  попытка {attempt}/{RETRIES + 1} не удалась: {e}\n")
    raise RuntimeError(f"не удалось скачать {url}: {last_err}")


def normalize(raw: str):
    """Привести домен к каноническому виду. None — если домен невалиден."""
    d = raw.strip().lower().rstrip(".")
    d = d.split("/", 1)[0]  # срезать случайно попавший путь
    if not d:
        return None
    if not d.isascii():
        try:
            d = d.encode("idna").decode("ascii")  # встроенный IDNA-кодек
        except UnicodeError:
            return None
    if d in BLOCKED_DOMAINS:
        return None
    if "@" in d or " " in d or "*" in d or "_" in d:
        return None
    if DOMAIN_RE.fullmatch(d) is None:
        return None
    return d


def parse_hosts(text: str):
    """hosts-формат: '0.0.0.0 domain' или просто домен в строке."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!;":
            continue
        parts = line.split()
        if len(parts) == 1:
            d = normalize(parts[0])
        elif len(parts) >= 2 and parts[0].lower() in HOSTS_IPS:
            d = normalize(parts[1])
        else:
            continue
        if d:
            out.add(d)
    return out


def parse_domains(text: str):
    """Простой список: один домен на строку."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!;":
            continue
        d = normalize(line)
        if d:
            out.add(d)
    return out


def parse_adblock(text: str):
    """
    Adblock-синтаксис: берём ТОЛЬКО чистые доменные блокирующие правила.
    Пропускаем: исключения (@@), CSS-селекторы (##), правила с путями,
    параметры $image/$script/$third-party и т.п. (кроме самого домена).
    """
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!;":
            continue
        if line.startswith("@@") or "##" in line or "#@#" in line or "#%" in line:
            continue
        for m in ADBLOCK_DOMAIN_RE.findall(line):
            d = normalize(m)
            if d:
                out.add(d)
        for m in ADBLOCK_WS_RE.findall(line):
            d = normalize(m)
            if d:
                out.add(d)
        m = ADBLOCK_DOT_RE.match(line)
        if m:
            d = normalize(m.group(1))
            if d:
                out.add(d)
        m = BARE_DOMAIN_RE.match(line)
        if m:
            d = normalize(m.group(1))
            if d:
                out.add(d)
    return out


PARSERS = {"hosts": parse_hosts, "domains": parse_domains, "adblock": parse_adblock}


def load_whitelist(path: Path):
    wl = set()
    if not path.exists():
        return wl
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip().lower()
        if not s or s.startswith("#"):
            continue
        d = normalize(s)
        if d:
            wl.add(d)
        elif not s.isascii():
            sys.stderr.write(f"whitelist: пропущен невалидный домен: {line}\n")
    return wl


def load_domain_file(path: Path):
    """Загрузить список доменов (по одному в строке, # — комментарии)."""
    out = set()
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip().lower()
        if not s or s.startswith("#"):
            continue
        d = normalize(s)
        if d:
            out.add(d)
    return out


def main():
    ap = argparse.ArgumentParser(
        description="Сборка блок-листа для MikroTik DNS AdList"
    )
    ap.add_argument("--sources", default="config/sources.json")
    ap.add_argument("--whitelist", default="config/whitelist.txt")
    ap.add_argument(
        "--tracker-overrides",
        default="config/tracker_overrides.txt",
        help="домены, которые остаются заблокированными, даже если их "
        "корневой домен есть в whitelist (рекламные/счётчики)",
    )
    ap.add_argument("--out-dir", default="output")
    ap.add_argument(
        "--all-optional", action="store_true", help="включить все optional-источники"
    )
    ap.add_argument(
        "--include-optional",
        default="",
        help="включить optional-источники по имени (через запятую)",
    )
    args = ap.parse_args()

    base = Path(__file__).resolve().parent.parent
    sources_cfg = json.loads((base / args.sources).read_text(encoding="utf-8"))
    whitelist = load_whitelist(base / args.whitelist)
    # Домены-исключения: рекл. сети/счётчики RU-компаний блокируем, даже если
    # их корневой домен (yandex.ru, mail.ru, vk.com...) есть в whitelist.
    tracker_overrides = load_domain_file(base / args.tracker_overrides)
    out_dir = base / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    include = [s.strip() for s in args.include_optional.split(",") if s.strip()]

    selected = []
    for cat in ("core", "optional"):
        for src in sources_cfg.get(cat, []):
            enabled = src.get("enabled", True)
            if cat == "core":
                enabled = True
            if not enabled and args.all_optional:
                enabled = True
            if not enabled and include and src["name"] in include:
                enabled = True
            if enabled:
                selected.append((cat, src))

    print(f"{'Источник':<52} {'Кат.':<5} {'Доменов':>9}  Статус")
    print("-" * 96)

    blocked = set()
    whitelist_hits = set()
    results = []

    for cat, src in selected:
        name, url = src["name"], src["url"]
        fmt = src.get("format", "hosts")
        parser = PARSERS.get(fmt, parse_hosts)
        try:
            text = fetch(url)
            domains = parser(text)
            status = "OK"
        except Exception as e:  # noqa: BLE001
            domains = set()
            status = f"ОШИБКА: {e}"
        # применяем whitelist по каждому источнику (для честной статистики);
        # домены из tracker_overrides остаются заблокированными
        removed = set()
        for d in domains:
            hit = d in whitelist or any(
                d == w or d.endswith("." + w) for w in whitelist
            )
            if hit:
                keep_blocked = d in tracker_overrides or any(
                    d == w or d.endswith("." + w) for w in tracker_overrides
                )
                if not keep_blocked:
                    removed.add(d)
        domains -= removed
        whitelist_hits |= removed
        before = len(blocked)
        blocked |= domains
        new = len(blocked) - before
        results.append(
            {
                "category": cat,
                "name": name,
                "url": url,
                "format": fmt,
                "status": status,
                "domains": len(domains),
                "whitelist_removed": len(removed),
            }
        )
        print(
            f"{name:<52.52} {cat:<5} {len(domains):>9}  {status}"
            f"{' (новых: %d)' % new if status == 'OK' else ''}"
        )

    print("-" * 96)
    print(f"Уникальных доменов к блокировке: {len(blocked)}")
    print(f"Whitelist убрал записей: {len(whitelist_hits)}")

    now = datetime.datetime.now(datetime.timezone.utc)
    date_str = now.strftime("%Y-%m-%d %H:%M UTC")

    header = [
        "# MikroTik AdList RU — сводный блок-лист (реклама + трекеры, RU-сегмент)",
        f"# Сгенерирован: {date_str}",
        "# Формат: hosts (0.0.0.0 domain) — для RouterOS 7.15+: /ip dns adlist",
        "# Также поддерживается AdGuard Home, Pi-hole и любой hosts-совместимый блокер.",
        "#",
        "# Домены из whitelist (российские сервисы) исключены на этапе сборки.",
        "# Источники и статистика: output/stats.json",
        "#",
        "# Источники:",
    ]
    for r in results:
        if r["status"] == "OK":
            header.append(f"#   - {r['name']} ({r['domains']} дом.)")

    hosts_lines = header + [f"0.0.0.0 {d}" for d in sorted(blocked)]
    (out_dir / "hosts").write_text("\n".join(hosts_lines) + "\n", encoding="utf-8")

    (out_dir / "domains.txt").write_text(
        "\n".join(header + sorted(blocked)) + "\n", encoding="utf-8"
    )

    stats = {
        "generated": date_str,
        "total_unique_domains": len(blocked),
        "whitelist_size": len(whitelist),
        "tracker_overrides_size": len(tracker_overrides),
        "whitelist_removed": len(whitelist_hits),
        "whitelist_hits": sorted(whitelist_hits),
        "sources": results,
    }
    (out_dir / "stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    failed = [r["name"] for r in results if r["status"] != "OK"]
    if failed:
        print(f"\nВНИМАНИЕ: не удалось скачать источники: {', '.join(failed)}")
        sys.exit(1)
    print(
        f"\nГотово. Файлы: {out_dir / 'hosts'}, {out_dir / 'domains.txt'}, {out_dir / 'stats.json'}"
    )


if __name__ == "__main__":
    main()
