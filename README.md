# mmbeltunnel 3.0

Защищённый TCP-туннель поверх BTLS (СТБ 34.101.65 / СТБ 34.101.90) на базе
OpenSSL 3.x и движка **bee2evp** (bee2 + bign + bash + belt).

Программа прозрачно пробрасывает любой TCP-сервис (PostgreSQL, MySQL, HTTP,
SSH и т.п.) через канал, защищённый белорусскими криптоалгоритмами.
Поддерживаются TLS 1.2 PSK/DHE-PSK и TLS 1.3 BTLS ciphersuites.

Видео-разбор (17:13): [mmbeltunnel 3.0: туннель на BTLS/BELT — архитектура и верификация](https://youtu.be/IimwqPLBa_E).

## Режимы

| Ключ | Режим | Что делает |
|------|-------|------------|
| `-en`, `--client` | клиент | слушает локальный порт и устанавливает BTLS-соединение с сервером |
| `-de`, `--server` | сервер | принимает BTLS-соединения и передаёт расшифрованный поток локальному сервису |
| `-c`, `--config` | — | путь к config.ini (по умолчанию `../share/config.ini` или `/opt/mmbeltunnel/share/config.ini`) |
| `-h`, `--help` | — | справка |

Исторические имена `-en`/`-de` сохранены: `-en` — «шифрующая» клиентская
сторона, `-de` — «расшифровывающая» серверная. Старый формат `config.ini`
(`psk_key`/`psk_hint`, `client_psk_key`/`client_psk_hint`) полностью
поддерживается.

## Возможности 3.0

- **Мультиплексирование (mini-yamux)** — несколько TCP-потоков через одно
  BTLS-соединение (или пул из нескольких сессий), с per-stream окном,
  keepalive PING/PONG, корректным полузакрытием и обработкой RST/GOAWAY.
  Включается `transport.multiplex = true`.
- **Мультиидентичности PSK + ACL** — несколько PSK-идентичностей на сервере
  (`server.identities`), для каждой: список разрешённых целей (`allow`),
  `allow_any`, фиксированная цель `target`, лимит соединений
  `max_connections`. Проверка целей по `host:port` с шаблонами `*`/`?` и
  CIDR-подсетями.
- **SOCKS5** — локальный SOCKS5-прокси на клиенте (`client.socks5 = true`)
  и динамический выбор цели на сервере (`server.socks5 = true`) с проверкой
  ACL. В обычном режиме используется преамбула `MMB1` + спецификация цели,
  в mux-режиме цель передаётся в payload кадра `SYN`.
- **Padding и cover-трафик** — выравнивание размера DATA-кадров по бакетам
  (`padding`, `padding_buckets`), генерация фиктивных PAD-кадров в простое
  (`cover_traffic`, `cover_interval_ms`, `cover_min_bytes`, `cover_max_bytes`)
  и случайная задержка перед DATA (`jitter_ms`). Работает только при
  `multiplex = true`.
- **Метрики Prometheus + Admin HTTP + hot-reload** — HTTP-эндпоинты
  `/metrics`, `/healthz`, `/status`, `POST /reload` (`admin.listen`).
  Reload перечитывает `config.ini` без рестарта (динамические поля),
  изменения bind/TLS/admin требуют рестарта. На Unix также доступен SIGHUP.

## Поддерживаемые наборы

TLS 1.2 (PSK/DHE-PSK):

- `DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT`
- `DHE-PSK-BIGN-WITH-BELT-DWP-HBELT`
- `DHT-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT` / `...-DWP-...`

TLS 1.3:

- `TLS_BELT_CHE256_BELT_HASH`
- `TLS_BASH_PRG_AE2561_BASH256`

Аутентификация — PSK (по умолчанию) либо сертификаты BIGN (`auth = "cert"`).

## Сборка

### Linux

```bash
./buildTunnel.sh
```

Скрипт клонирует bee2evp с сабмодулем bee2, собирает OpenSSL с BTLS-патчем
и движок bee2evp в `/opt/mmbeltunnel`, затем компилирует туннель и собирает
`.deb`-пакет (`build00.sh`).

Переменные окружения: `INSTALL_DIR`, `SRC_DIR`, `OPENSSL_TAG`
(по умолчанию `openssl-3.3.1`), `RUN_SELFTEST=1`, `PRODUCT_VERSION`
(по умолчанию `3.0`).

Зависимости: `git gcc make cmake python3 libconfig-dev dpkg`.

Исходники разделены на `tunnel.c` и подключаемые `.inc`-файлы
(`mmb_core.inc`, `mmb_admin.inc`, `mmb_proxy.inc`, `mmb_mux_base.inc`,
`mmb_mux_stream.inc`, `mmb_mux_session.inc`, `mmb_mux.inc`); компилируется
только `tunnel.c`.

### Docker

```bash
docker build -t mmbeltunnel .
```

### Windows (MinGW-w64)

```bash
make PREFIX=/opt/w64mmbeltunnel
```

`PREFIX` указывает на установленный OpenSSL 3.x + bee2evp для того же
target. Готовая сборка: `mmbeltunnel.exe`. Рядом должны лежать
`libssl-3-x64.dll`, `libcrypto-3-x64.dll`, `libconfig.dll` и движок
`bee2evp.dll`.

## Конфигурация

Формат — libconfig (`config.ini`). Секции `server` и `client` фиксированы;
в каждом режиме читается только своя секция плюс `transport` и `admin`.
Полный пример со всеми ключами — в `config.ini`.

### Базовая конфигурация (совместима с 2.0)

```ini
version = "3.0";

server: {
    bind_address = "0.0.0.0";
    ip_address = "127.0.0.1";      # локальный plaintext-сервис
    unencrypted_port = 5432;
    encrypted_port = 12346;        # BTLS-порт
    psk_key = "hex:00112233445566778899aabbccddeeff";
    psk_hint = "mmbeltunnel";
    ciphers = "DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT";
    ciphersuites = "TLS_BELT_CHE256_BELT_HASH:TLS_BASH_PRG_AE2561_BASH256";
};

client: {
    bind_address = "127.0.0.1";
    server_ip = "127.0.0.1";
    server_encrypted_port = 12346;
    server_unencrypted_port = 15432;  # локальный plaintext-порт
    client_psk_key = "hex:00112233445566778899aabbccddeeff";
    client_psk_hint = "mmbeltunnel";
};

transport: {
    tls_version = "auto";          # "1.2", "1.3" или "auto"
    groups = "bign-curve256v1";
    log_file = "server_client.log";
    max_client_queue_size = 128;
    packet_delay_ms = 0;
    connection_timedout_s = 10;
};
```

Ключевые моменты:

- `psk_key`/`client_psk_key`: `hex:...` — hex-байты; строка из ≥32 чётных
  hex-символов тоже считается hex; иначе SHA-256 от строки (совместимость
  со старыми конфигами). Для TLS 1.3 длина PSK — 16…64 байта.
- `psk_hint` (server) и `client_psk_hint` (client) — PSK identity; в режиме
  `identities` клиент должен указать `client_psk_hint = "<name>"`.
- `server_unencrypted_port` у клиента — это локальный порт, на который
  подключаются обычные клиенты БД (историческое имя сохранено).
- `groups = "bign-curve256v1"` включает BIGN-группу для TLS 1.2 DHE-PSK
  и TLS 1.3 key exchange.
- Путь к движку: `transport.engine` либо переменная `MMBELTUNNEL_ENGINE`,
  иначе `bee2evp.dll`/`libbee2evp.so` рядом с бинарником.
- Для TLS 1.2 задайте `tls_version = "1.2"` и `ciphers` из DHE-PSK-наборов.

### Мультиидентичности и ACL (сервер)

```ini
server: {
    bind_address = "0.0.0.0";
    encrypted_port = 12346;
    ip_address = "127.0.0.1";      # цель по умолчанию
    unencrypted_port = 17001;
    socks5 = true;                 # разрешить выбор цели клиентом

    identities = (
        {
            name = "svc-a";
            psk = "hex:00112233445566778899aabbccddeeff";
            allow = ("127.0.0.1:17001", "localhost:17001", "10.0.0.0/24:*");
        },
        {
            name = "svc-b";
            psk = "hex:11223344556677889900aabbccddeeff";
            allow = ("127.0.0.1:17002");
            max_connections = 8;
        },
        {
            name = "pinned";
            psk = "pinned-service-secret-1234567890";
            target = "127.0.0.1:17004";   # фиксированная цель, приоритет над allow
            max_connections = 1;
        }
    );
};
```

- `name` — identity; клиент передаёт её в `client_psk_hint`.
- `psk` (или `psk_key`) — секрет identity.
- `allow` — список правил `host:port`; `*` и `?` в хосте, CIDR-подсети
  (`10.0.0.0/24:5432`), порт `*` — любой. `allow_any = true` эквивалентно
  правилу `*:*`.
- `target = "host:port"` — жёстко фиксирует цель для identity (имеет
  приоритет над запросом клиента и `allow`).
- `max_connections` — максимальное число одновременных соединений
  (сессий) для identity; лишние отклоняются.
- Без `identities` используется legacy-пара `psk_key`/`psk_hint` как одна
  identity (ACL не ограничивает цель).
- `server.socks5 = true` (синонимы `allow_target_request`, `multi_service`)
  включает динамический выбор цели: сервер читает запрос цели (преамбула
  `MMB1` в обычном режиме, payload `SYN` в mux) и проверяет ACL. Без этого
  сервер всегда ходит в `ip_address:unencrypted_port` (с учётом `target`).

### SOCKS5 на клиенте

```ini
client: {
    bind_address = "127.0.0.1";
    server_ip = "127.0.0.1";
    server_encrypted_port = 12346;
    server_unencrypted_port = 19080;   # локальный SOCKS5-порт
    client_psk_key = "hex:00112233445566778899aabbccddeeff";
    client_psk_hint = "svc-a";
    socks5 = true;                     # синонимы: local_socks5, local_mode="socks5"
    # target = "127.0.0.1:17004";      # опционально: фиксированная цель вместо запроса SOCKS5
};
```

Клиент принимает `CONNECT` (IPv4, IPv6, доменное имя) и передаёт цель
серверу. Ответы SOCKS5: `0` — успех; `2` — запрещено ACL (или `status 1`);
`5` — отказ соединения; `4` — нет доступной mux-сессии/потока; `8` — прочие
ошибки. В mux-режиме при отказе сервера по ACL инкрементируется
`mmbeltunnel_socks5_denied_total`.

### Мультиплексор и трафик-шейпинг

```ini
transport: {
    multiplex = true;              # синоним: mux
    mux_max_sessions = 2;          # макс. BTLS-сессий на клиента (1..16)
    mux_max_streams = 256;         # макс. потоков на сессию (1..4096)
    mux_window = 262144;           # окно потока, байт (16384..16 MiB)
    mux_keepalive_ms = 15000;      # период PING (>= 1000)
    mux_timeout_ms = 45000;        # таймаут простоя (>= 2 * keepalive)

    padding = true;                # выравнивание DATA по бакетам
    padding_buckets = "128,512,1500,4096";
    cover_traffic = true;          # PAD-кадры в простое
    cover_interval_ms = 500;       # >= 200
    cover_min_bytes = 32;
    cover_max_bytes = 256;         # <= 8192
    jitter_ms = 0;                 # случайная задержка перед DATA (0..5000)
};
```

- `multiplex` должен быть включён **на обеих сторонах** (клиент и сервер);
  иначе используется прямой relay одного TCP-потока на BTLS-соединение.
- В mux-режиме клиент держит пул BTLS-сессий (до `mux_max_sessions`) и
  выбирает сессию с наименьшим числом активных потоков; при заполнении
  лимитов потоки отклоняются (`mux_streams_rejected_total`, SOCKS5 reply 4).
  Сервер ограничивает число потоков на сессию (`mux_max_streams`) и
  отвечает `SYNACK` со статусом 4.
- `padding`, `cover_traffic`, `jitter_ms` действуют только при
  `multiplex = true`; иначе выводится предупреждение и они игнорируются.
- Формат кадра (12-байтный заголовок, big-endian): `type(1) flags(1)
  stream_id(4) payload_len(4) pad_len(2)`; типы: `SYN=1, SYNACK=2, DATA=3,
  FIN=4, RST=5, WINDOW=6, PING=7, PONG=8, PAD=9, GOAWAY=10`.
  `payload_len <= 16384`, `pad_len <= 65535`.
- Статусы `SYNACK`: `0` — ok; `1` — запрещено ACL; `2` — не удалось
  подключиться к цели; `3` — некорректный запрос/цель; `4` — лимит потоков
  или внутренняя ошибка.

### Admin HTTP, метрики и hot-reload

```ini
admin: {
    listen = "127.0.0.1:19090";
};
```

Также поддерживается legacy-ключ `transport.admin_listen`. Если `admin`
не задан, HTTP-сервер не запускается. Если порт не удаётся занять, процесс
завершается с ошибкой.

| Метод и путь | Назначение |
|--------------|------------|
| `GET /metrics` | метрики в формате Prometheus (`text/plain; version=0.0.4`) |
| `GET /healthz` | `ok` (HTTP 200) |
| `GET /status` | JSON: режим, версия, соединения, handshakes, mux, identities |
| `POST /reload`, `POST /config/reload` | перечитать `config.ini`; `200 reloaded` или `500` |

Hot-reload обновляет: `identities` (PSK/ACL/лимиты), `socks5`,
`client.target*`, `multiplex` и все `mux_*`, `padding*`, `cover_*`,
`jitter_ms`, `packet_delay_ms`, `connect_timeout_s`, `log_file`, legacy PSK.
Изменения `bind_address`, портов, `remote_host`, TLS-версии/наборов/групп,
режима PSK/cert и `admin.listen` применяются только после рестарта (в лог
пишется предупреждение). Счётчики identities по имени сохраняются.
На Unix `SIGHUP` также запускает reload.

Метрики (`mmbeltunnel_*`):

- `active_connections`, `connections_total`, `bytes_plain_to_tls_total`,
  `bytes_tls_to_plain_total`;
- `handshakes_total{result,version,cipher}`, гистограмма
  `handshake_duration_ms` (бакеты 100…10000 мс);
- `reload_total{result="ok|fail"}`, `admin_requests_total`;
- `socks5_requests_total`, `socks5_denied_total`;
- `mux_sessions_active`, `mux_streams_active`, `mux_streams_total`,
  `mux_streams_rejected_total`;
- `mux_frames_sent_total`, `mux_frames_recv_total`,
  `mux_pad_bytes_sent_total`, `mux_pad_bytes_recv_total`,
  `mux_cover_frames_sent_total`, `mux_cover_frames_recv_total`,
  `mux_jitter_delay_ms_total`;
- `identity_active{identity}`, `identity_connections_total{identity}`,
  `identity_acl_denied_total{identity}`.

## Запуск

Сервер (на машине с БД):

```bash
./mmbeltunnel -de -c /opt/mmbeltunnel/share/config.ini
```

Клиент (на машине пользователя):

```bash
./mmbeltunnel -en -c /opt/mmbeltunnel/share/config.ini
```

Пример для PostgreSQL: сервер слушает BTLS на 12346 и ходит в
`127.0.0.1:5432`; клиент слушает 15432 и ходит на сервер:12346.
Дальше:

```bash
psql -h 127.0.0.1 -p 15432 -U postgres
```

Для MySQL: `unencrypted_port = 3306`, `server_unencrypted_port = 13306`,
`mysql -h 127.0.0.1 -P 13306 -u root`.

Через SOCKS5-клиент (например, curl):

```bash
curl --socks5-hostname 127.0.0.1:19080 http://127.0.0.1:17004/hello
```

Проверка метрик и reload:

```bash
curl http://127.0.0.1:19090/metrics
curl http://127.0.0.1:19090/healthz
curl http://127.0.0.1:19090/status
curl -X POST http://127.0.0.1:19090/reload
```

## Тестовый стенд

В каталоге [`tests/`](tests/README.md) собраны конфигурации и скрипты
финального регресса: HTTP-эхо (`/hello`, `/slow`, `/big`, `/bigsha`,
`POST /echo`), стресс-тест mux через SOCKS5, параллельные запросы со снимком
метрик, контрольный SQL для PostgreSQL, а также конфиги для PG/MySQL,
TLS 1.2 в mux, пула сессий, лимитов, ACL/`pinned` и hot-reload.

## Замечания по реализации

- Движок загружается динамически (`ENGINE_load_dynamic` + `SO_PATH`/`LOAD`),
  поэтому `OPENSSL_CONF` туннелю не нужен. `openssl.cnf` из комплекта нужен
  только утилите `openssl` (s_client/s_server, генерация ключей).
- TLS 1.3 PSK реализован через `SSL_CTX_set_psk_use_session_callback` и
  `SSL_CTX_set_psk_find_session_callback`: legacy-callback в libssl жёстко
  привязан к `TLS_AES_128_GCM_SHA256`, которого в BTLS-списке нет.
  Identity выбирается по имени из ClientHello PSK identity и передаётся
  через ex_data SSL (на сервере) / `_Thread_local` (для TLS 1.3 client).
- Полузакрытие TCP корректно транслируется в `close_notify` BTLS и обратно,
  поэтому сессии БД завершаются без «зависших» соединений.
- Mux-сессия обслуживается одним I/O-потоком (чтение/разбор кадров,
  запись очереди, keepalive/cover) и отдельными воркерами на каждый поток;
  пробуждение I/O-потока — через loopback UDP, с fallback на таймер.
- Проверка работоспособности на PostgreSQL/MySQL, нагрузочные тесты и
  тесты новых функций — в [TEST_RESULTS.md](TEST_RESULTS.md).
