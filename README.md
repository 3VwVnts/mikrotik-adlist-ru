# MikroTik AdList RU

Сводный блок-лист **рекламы и трекеров** для RouterOS **7.15+** (`/ip dns adlist`) с
российской спецификой: канонический **RU AdList**, счётчики Рунета и тщательно
подобранный **whitelist российских сервисов**, чтобы оплата, авторизация, картинки
и карты в RU-сегменте не ломались. Сборка полностью автоматическая: GitHub Actions
пересобирает список **раз в сутки** (05:00 МСК), роутер забирает его по одной ссылке.

**Текущий объём: ~277 000 уникальных доменов** (см. `output/stats.json`).

---

## 1. Как это работает

`/ip dns adlist` (RouterOS 7.15+) скачивает hosts-файл и отвечает на запросы к
заблокированным доменам адресом `0.0.0.0` (A) и `::` (AAAA). Блокировка идёт на
уровне DNS и работает сразу для **всех устройств в сети** — то же самое, что делает
AdGuard Home или Pi-hole, но без лишнего железа: всё на самом роутере.

Ограничение: блокируются только устройства, которые используют роутер как DNS.
Если устройство вручную прописало `8.8.8.8` или использует DoH в браузере — оно
обходит блокировку (ниже есть правило firewall, которое это исправляет).

По данным официальной документации MikroTik: список из ~75 000 имён занимает
около 6 МиБ DNS-кэша. Наш список (~277 тыс. имён) требует **~22–24 МиБ** —
для мощных устройств это ничто.

## 2. Источники сборки

| Источник | Что даёт | Доменов* |
|---|---|---|
| **RU AdList** (easylist/ruadlist) — рекламные сервера | Канонический список рекламных доменов Рунета, обновляется ежедневно | ~7 600 |
| **RU AdList: Counters** | Российские счётчики и аналитика | ~550 |
| **HaGeZi Multi NORMAL** (зеркало в hosts-формате, IgorKha/mikrotik-adlist) | Глобальная реклама + трекеры, низкий риск ложных срабатываний | ~181 500 |
| **Steven Black unified hosts** | Классический объединённый список (реклама + вредоносные домены) | ~87 600 |
| **OISD basic** (зеркало в hosts-формате) | Консервативно курируемый список, минимум поломок | ~64 500 |
| **Peter Lowe's Blocklist** | Старейший аккуратный список рекламных доменов | ~3 570 |

\* до удаления дубликатов между источниками; уникальных в итоге ~277 тыс.

Whitelist (российские сервисы) вырезает из этого всё лишнее **до** публикации:
`yandex.ru`, `mail.ru`, `vk.com`, `sberbank.ru`, `gosuslugi.ru`, `ozon.ru`,
`wildberries.ru`, `avito.ru`, банки, маркетплейсы, телекомы и их CDN —
см. `config/whitelist.txt` (~95 корневых доменов).
При этом собственные рекламные сети и счётчики Яндекса/Mail.ru/VK/банков
(`an.yandex.ru`, `ad.mail.ru`, `ads.vk.com`, `rtb.mts.ru`, rambler-счётчики и т.д.)
остаются заблокированными — они перечислены в `config/tracker_overrides.txt`.

**Агрессивные списки** (HaGeZi Pro / TIF, AdGuard DNS filter, OISD full, 1Hosts Pro,
NoCoin, No Google) лежат в `config/sources.json` в секции `optional` и по умолчанию
выключены — включаются одной строкой (см. раздел 6).

## 3. Подключение к MikroTik (RouterOS 7.15+)

Проверьте версию: `/system resource print` (поле `version`, нужно 7.15 или новее).

### Шаг 1. Поднять DNS-кэш (важно!)

```routeros
/ip dns set cache-size=32768
```

32 МиБ хватает для нашего списка с запасом. Если кэш мал, импорт прервётся с
ошибкой `adlist read: max cache size reached` в логе — тогда придётся **удалить
adlist и добавить заново** после увеличения кэша.

### Шаг 2. Добавить список

После создания своего репозитория (раздел 5) подставьте свой URL:

```routeros
/ip dns adlist add url="https://raw.githubusercontent.com/ВАШ_ЛОГИН/mikrotik-adlist-ru/main/output/hosts"
/ip dns adlist print
```

В `print` смотрите: `name-count` — сколько имён импортировано (должно быть
~277 000), `match-count` — сколько запросов уже заблокировано.

Пока репозиторий не создан, можно использовать готовые списки без своей сборки
(раздел 7) — команды те же, меняется только URL.

### Шаг 3. Убедиться, что клиенты используют роутер как DNS

Стандартная конфигурация MikroTik уже раздаёт адрес роутера по DHCP. Проверьте:

```routeros
/ip dhcp-server network print
```

### Шаг 4. (Рекомендуется) Принудительно заворачивать DNS-запросы на роутер

Чтобы устройства с вручную прописанным DNS (8.8.8.8, 1.1.1.1) не обходили блокировку:

```routeros
/ip firewall nat
add chain=dstnat in-interface-list=LAN protocol=udp dst-port=53 action=redirect to-ports=53 comment="Force LAN DNS -> router"
add chain=dstnat in-interface-list=LAN protocol=tcp dst-port=53 action=redirect to-ports=53 comment="Force LAN DNS -> router"
```

(если у вас нет interface-list `LAN`, замените `in-interface-list=LAN` на
`in-interface=bridge` или имя вашего LAN-порта).

### Шаг 5. Проверка

С ПК: `nslookup doubleclick.net 192.168.88.1` → должен вернуться `0.0.0.0`.
С ПК: `nslookup sberbank.ru 192.168.88.1` → реальный адрес (whitelist работает).

## 4. Whitelist и тонкая настройка

**Способ 1 — на уровне сборки (рекомендуется).** Отредактируйте
`config/whitelist.txt` (домен + все поддомены освобождаются от блокировки),
закоммитьте — Actions пересоберёт список за пару минут.

**Способ 2 — прямо на роутере, без пересборки.** Запись типа `FWD` имеет приоритет
над adlist (по документации RouterOS):

```routeros
/ip dns static add name=example.ru type=FWD
```

**Временное отключение всей блокировки** (например, для диагностики):

```routeros
/ip dns adlist pause duration=10m
```

**Принудительное обновление списка** прямо сейчас:

```routeros
/ip dns adlist reload
```

RouterOS также перечитывает adlist автоматически; текущую версию можно видеть
в `output/stats.json` (поле `generated`).

**Ежедневное автообновление на стороне роутера.** GitHub Actions пересобирает
список в 05:00 МСК, а роутеру можно поручить забирать свежую версию самому,
по расписанию (Scheduler):

```routeros
/system scheduler add name=adlist-refresh interval=1d start-time=06:00:00 on-event="/ip dns adlist reload" comment="Ежедневное обновление блок-листа"
```

(команда в одну строку). После 06:00 роутер гарантированно получает сборку
текущего дня. Проверить факт обновления — `/ip dns adlist print`: поле
`uptime-since` показывает, когда список перечитывался в последний раз.

## 5. Свой самообновляемый репозиторий (как выложить этот проект)

1. Создайте на GitHub **пустой** репозиторий (например, `mikrotik-adlist-ru`,
   Public — чтобы raw-ссылки работали без токена).
2. Загрузите содержимое этой папки:

```bash
cd mikrotik-adlist-ru
git init
git add -A
git commit -m "MikroTik adlist RU: начальная сборка"
git branch -M main
git remote add origin https://github.com/ВАШ_ЛОГИН/mikrotik-adlist-ru.git
git push -u origin main
```

3. Готово: в репо уже лежит собранный `output/hosts`, поэтому raw-ссылка работает
   **сразу**, ещё до первого запуска Actions:
   `https://raw.githubusercontent.com/ВАШ_ЛОГИН/mikrotik-adlist-ru/main/output/hosts`
4. Дальше всё само: workflow `.github/workflows/update.yml` каждый день в 05:00 МСК
   скачивает источники, применяет whitelist, коммитит обновление. Запуск вручную:
   вкладка **Actions → Update blocklist → Run workflow**. Дополнительно сборка
   срабатывает при любом изменении `config/` или `scripts/`.

## 6. Как включить агрессивные списки (опционально)

Вариант А — правкой конфига: в `config/sources.json` поставьте `"enabled": true`
у нужных источников секции `optional` (HaGeZi Pro, AdGuard DNS filter, OISD full,
1Hosts Pro, NoCoin, TIF и др.) и закоммитьте.

Вариант Б — локально одной командой:

```bash
python scripts/build_list.py --all-optional
```

или выборочно: `python scripts/build_list.py --include-optional "HaGeZi Pro,NoCoin"`

Предупреждение: `HaGeZi TIF` (~830 тыс. записей) и `No Google` — уровни «максимум»,
на них бывают ложные срабатывания; для банковских и госуслуговых задач их лучше
не включать.

## 7. Готовые списки (без своего репозитория), проверенные на день сборки

Все — валидные hosts-файлы, просто подставьте URL в `/ip dns adlist add`:

| Список | URL | Записей |
|---|---|---|
| HaGeZi Multi NORMAL (для MikroTik) | `https://raw.githubusercontent.com/IgorKha/mikrotik-adlist/main/hosts/hagezi_multinormal.txt` | ~181 000 |
| AdGuard DNS filter (для MikroTik) | `https://raw.githubusercontent.com/IgorKha/mikrotik-adlist/main/hosts/adguard_dns_filter.txt` | ~200 000 |
| OISD full (для MikroTik) | `https://raw.githubusercontent.com/IgorKha/mikrotik-adlist/main/hosts/oisd_full.txt` | ~214 000 |
| Steven Black unified | `https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` | ~87 000 |
| **Этот проект** (RU + глобал + whitelist) | `https://raw.githubusercontent.com/ВАШ_ЛОГИН/mikrotik-adlist-ru/main/output/hosts` | ~277 000 |

Примечания:
- Специализированного **RU-списка в готовом виде** в hosts-формате не существует —
  проект IgorKha/mikrotik-adlist (145★, обновляется еженедельно) не содержит
  российской секции. Наша сборка закрывает этот пробел: RU AdList + счётчики
  Рунета + whitelist.
- У оригинального OISD hosts-формат отключён автором с 2024 года (остался только
  adblock-синтаксис, который `/ip dns adlist` не понимает) — поэтому в таблице
  зеркальная конвертация.
- HaGeZi Multi NORMAL и Steven Black можно добавлять и как вторую строку adlist
  — RouterOS поддерживает несколько adlist одновременно, но наша сборка уже
  включает оба с дедупликацией.

## 8. Структура проекта

```
├── .github/workflows/update.yml   # автосборка раз в сутки (cron 02:00 UTC)
├── scripts/build_list.py          # сборщик (только stdlib, без зависимостей)
├── config/sources.json            # источники: core (вкл.) + optional (выкл.)
├── config/whitelist.txt           # RU-сервисы, которые не блокируем (~95)
├── config/tracker_overrides.txt   # их рекламные сети — блокируем всё равно
└── output/
    ├── hosts                      # ← подключать ЭТОТ файл в /ip dns adlist
    ├── domains.txt                # то же одним списком имён (для Pi-hole/AdGuard Home)
    └── stats.json                 # статистика и дата сборки
```

## 9. Честные ограничения

- DNS-блокировка не режет рекламу, которая грузится с **того же домена**, что и
  контент сайта (встроенная реклама маркетплейсов, видеоролики во
  стриминговых плеерах) — это ограничение любого DNS-блокера, включая AdGuard Home.
- Браузерные блокировщики (uBlock Origin) на уровне страницы работают точнее;
  DNS-уровень — это защита «для всех устройств сразу» (ТВ, консоли, IoT, гости).
- Домены устройств с DoH (браузер с включённым Secure DNS) идут мимо роутера;
  лечится разделом 6 руководства MikroTik про DoH-байпас или запретом DoH
  политикой сети.

## 10. Лицензии и благодарности

Списки принадлежат своим авторам: RU AdList (CC-BY), HaGeZi (MIT), Steven Black
(MIT), OISD (sjhgvr, собственная лицензия), Peter Lowe. Сборщик и workflow —
делайте с ними что хотите. Ссылки на первоисточники — в `config/sources.json`
и шапке `output/hosts`.
