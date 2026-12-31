# Результаты тестирования mmbeltunnel 3.0

Дата: 2026-12-19. Платформа: Windows (x64), MSYS2 UCRT64, `-O2 -Wall -Wextra`
(сборка без ошибок и предупреждений).

## Стенд

- **Криптография**: OpenSSL 3.3.1 с BTLS-патчем + новый bee2evp
  (`msys-bee2evp-1.0.dll`, bee2 v2.2.6), libconfig 1.7.
- **Туннель**: `mmbeltunnel.exe` 3.0 из `tunnel.c` + `mmb_*.inc`.
- **PostgreSQL**: временный кластер PostgreSQL 16.3 на `127.0.0.1:15432`.
- **MySQL**: временный экземпляр MySQL 9.0.1 на `127.0.0.1:13306`.
- **Данные**: таблица `t` — 50 000 строк, 51 200 000 байт payload, контрольный
  MD5 агрегата `ad9a79df36a4fca4267ee585117169d0`.
- **PSK identity**: `pg` / `mysql` (БД), `svc-a` / `svc-b` / `pinned`
  (SOCKS5/ACL и mux-тесты).
- **HTTP-эхо-сервер**: `127.0.0.1:17004` (`/hello`, `/slow`, `/big` 8 MiB,
  `/bigsha`, `POST /echo`); вспомогательные HTTP-серверы `17001`, `17002`.

Если не указано иное, mux-тесты используют пару `server_mux.ini` (BTLS
`:12346`, admin `:19090`) и `client_mux.ini` (SOCKS5 `:19080`, admin `:19091`),
`multiplex = true`, `padding = true`, `cover_traffic = true`.

## 1. Мультиплексирование: стресс-тест

Свежий прогон `mux_stress.py` через SOCKS5-клиент `:19080`:

```text
bigsha: 78c6ad0a86e461c7 (0.07s)
download 8MiB: OK 0.34s (23.5 MiB/s)
upload 2MiB: OK 0.11s (18.7 MiB/s)
concurrent 8x8MiB down + 8x1MiB up: OK 2.85s (25.3 MiB/s aggregate)
24 concurrent small requests: OK 0.93s
keep-alive two requests on one stream: OK
after server: {'active_connections': 1, 'mux_sessions_active': 1, 'mux_streams_active': 0}
after client: {'active_connections': 0, 'mux_sessions_active': 1, 'mux_streams_active': 0}
ALL MUX STRESS TESTS PASSED
```

Аварийное закрытие клиента посреди 8-MiB загрузки корректно завершает поток
на сервере (`mux_streams_active = 0`), WARN/ERROR в логах в ходе прогона нет.

## 2. PostgreSQL и MySQL через mux-туннель

Клиенты `client_pg.ini` (`:19080`, TLS 1.3, identity `pg`) и
`client_mysql.ini` (`:19081`, TLS 1.2, identity `mysql`), сервер
`server_db.ini` (BTLS `:12346`, `socks5 = true`, `identities` с ACL).

| Вариант | Запрос | Результат |
|---------|--------|-----------|
| PostgreSQL напрямую `:15432` | `SELECT count(*), sum(length(payload)), md5(string_agg(md5(payload), '' ORDER BY id)) FROM t` | `50000 \| 51200000 \| ad9a79df36a4fca4267ee585117169d0` |
| PostgreSQL через mux `:19080` | тот же | `50000 \| 51200000 \| ad9a79df36a4fca4267ee585117169d0` |
| MySQL напрямую `:13306` | `SELECT COUNT(*), SUM(LENGTH(payload)), MD5(GROUP_CONCAT(MD5(payload) ORDER BY id SEPARATOR '')) FROM t` (`group_concat_max_len` увеличен) | `50000 \| 51200000 \| ad9a79df36a4fca4267ee585117169d0` |
| MySQL через mux `:19081` | тот же | `50000 \| 51200000 \| ad9a79df36a4fca4267ee585117169d0` |

Handshake-метрики сервера подтверждают оба режима:

```text
mmbeltunnel_handshakes_total{result="ok",version="TLSv1.3",cipher="TLS_BELT_CHE256_BELT_HASH"} 1
mmbeltunnel_handshakes_total{result="ok",version="TLSv1.2",cipher="DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT"} 1
```

### Прямой relay (без mux) на тех же СУБД

Конфигурации `server_db_direct.ini` + `client_pg_direct.ini` /
`client_mysql_direct.ini` (`multiplex = false`, MMB1-преамбула + ACL):

- PostgreSQL, TLS 1.3 (`TLS_BELT_CHE256_BELT_HASH`): агрегат совпал
  (`ad9a79df36a4fca4267ee585117169d0`).
- MySQL, TLS 1.2 (`DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT`): агрегат совпал
  (`ad9a79df36a4fca4267ee585117169d0`).
- В логе сервера: `Tunnel established ... (TLSv1.3 ...)` и
  `Tunnel established ... (TLSv1.2 ...)`, соединения закрыты корректно.

### Нагрузка PostgreSQL (pgbench)

`pgbench -n -T 8 -c N -j 4 postgres`, база предварительно инициализирована
(`pgbench_accounts` = 1 000 000 строк):

| Вариант | Клиенты | Транзакции | Ошибки | TPS | Средняя задержка |
|---------|---------|-----------|--------|-----|------------------|
| Напрямую `:15432` | 8 | 37 058 | 0 | 4795.24 | 1.668 мс |
| Через mux `:19080` | 8 | 8 096 | 0 | 1022.31 | 7.825 мс |
| Через mux `:19080` | 32 | 8 519 | 0 | 1096.24 | 29.191 мс |

Снижение TPS относительно прямого подключения объясняется стоимостью
BTLS-шифрования (BIGN/BELT) и прохождением через туннель; ошибок и
зависаний нет, `mux_streams_active = 0` после прогонов.

### Нагрузка MySQL (mysqlslap)

`mysqlslap --concurrency=8 --iterations=3 --number-of-queries=80` (по 10
запросов на клиента), запрос `SELECT COUNT(*) FROM testdb.t`:

| Вариант | Среднее время | Мин | Макс |
|---------|---------------|-----|------|
| Напрямую `:13306` | 0.552 с | 0.203 с | 1.234 с |
| Через туннель `:19081` | 0.682 с | 0.265 с | 1.500 с |

## 3. Мультиидентичности, ACL, SOCKS5

- **SOCKS5 + ACL (mux)**: `svc-a` разрешено `127.0.0.1:17001`,
  `localhost:17001`, `127.0.0.1:17004`; запрос к `17001` → HTTP 200,
  к `17004` → `hello-echo`; запрос к `17002` → `curl` exit 97
  (`SOCKS5 reply 2`), `socks5_denied_total = 1` на клиенте, сервер:
  `ACL denied target 127.0.0.1:17002 for identity 'svc-a'`,
  `mmbeltunnel_identity_acl_denied_total{identity="svc-a"} = 1`,
  `Mux stream 3 denied (status 1, identity 'svc-a')`.
- **Pinned target**: клиент `pinned` (`target = "127.0.0.1:17004"`) при
  запросе через SOCKS5 к `127.0.0.1:17001/hello` получает ответ от
  `17004` (`hello-echo`) — фиксированная цель имеет приоритет.
- **max_connections = 1**: пока первая pinned-сессия активна, вторая
  отклоняется (`curl` exit 97, SOCKS5 reply 4; в логе сервера
  `Identity 'pinned' connection limit exceeded`). После освобождения
  первой сессии вторая подключается успешно
  (`identity_connections_total{identity="pinned"} = 2`).
- **SOCKS5 без mux (MMB1-преамбула)**, `server_multi.ini` +
  `client_multi.ini`: `17001` → HTTP 200; `17002` → `curl` exit 97
  (reply 2), `socks5_requests_total = 2`, `socks5_denied_total = 1`,
  `identity_acl_denied_total{identity="svc-a"} = 1`.

## 4. TLS 1.2 в mux-режиме

`server_mux.ini` + `client_mux12.ini` (`tls_version = "1.2"`,
`:19081`/`:19092`): SOCKS5-запрос к `127.0.0.1:17004/hello` → `hello-echo`;
метрика handshake:

```text
mmbeltunnel_handshakes_total{result="ok",version="TLSv1.2",cipher="DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT"} 1
```

В логе: `Mux BTLS session active ... (TLSv1.2, DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT, ...)`.

## 5. Padding, cover-трафик, jitter

- **`client_mux_jitter.ini`** (`jitter_ms = 8`, `padding = true`,
  `cover_traffic = true`, `cover_interval_ms = 500`, `mux_max_sessions = 1`,
  SOCKS5 `:19085`, admin `:19095`):
  - два прогона по 12 параллельных `/slow`: `ok=12 failed=0` (0.98 с и
    0.45 с), `mux_streams_rejected_total = 0`, `mux_streams_active = 0`;
  - `mux_jitter_delay_ms_total`: 37 + 40 = 77 мс;
  - `mux_pad_bytes_sent/recv`: 9334 / 13631 + 803 и далее;
  - за 2 с простоя `mux_cover_frames_sent_total` вырос на 5 (интервал 500 мс)
    на обеих сторонах.
- **`client_mux_nopad.ini`** (`padding = false`, `cover_traffic = false`,
  SOCKS5 `:19086`, admin `:19096`): загрузка `/big` 8 MiB → HTTP 200 за
  0.26 с (~30 MiB/s); на клиенте `mux_pad_bytes_sent_total = 0`,
  `mux_cover_frames_sent_total = 0`, `mux_jitter_delay_ms_total = 0`;
  входящие от сервера кадры при этом содержат padding/cover
  (`pad_recv = 2091397`, `cover_recv = 1`) — настройки независимы для
  каждой стороны.
- При `multiplex = false` и включённых `padding`/`cover_traffic` выдаётся
  предупреждение, режим прямого relay эти настройки игнорирует.

## 6. Мульти-сессии и лимиты потоков

- **Пул сессий**: `client_mux_small.ini` (`mux_max_sessions = 2`,
  `mux_max_streams = 2`, SOCKS5 `:19087`, admin `:19097`):
  - 6 параллельных `/slow`: `ok=6 failed=0` за 0.86 с;
  - `mux_sessions_active = 2` на клиенте и сервере, `mux_streams_active = 0`,
    `mux_streams_rejected_total = 0`;
  - вторая волна 4 × `/hello`: `ok=4 failed=0`.
- **Лимит на сервере**: `server_mux_limit.ini` (`mux_max_streams = 2`,
  `:12347`, admin `:19099`) + `client_mux_srvlimit.ini`
  (`mux_max_sessions = 1`, SOCKS5 `:19088`, admin `:19098`):
  - 4 параллельных `/slow`: `ok=2 failed=2`, у отклонённых
    `socks reply code 8`;
  - сервер: `mux_streams_rejected_total = 2`, клиент:
    `mux_streams_rejected_total = 0`, `mux_streams_active = 0`;
  - в логе сервера:
    `Mux SYN stream 2 ... rejected: stream limit exceeded (active=2, max=2)`,
    в логе клиента: `Mux stream 2 ... request failed (status 4)`.

## 7. Устойчивость к рестарту сервера

Пара `:12347` / `:19088`: после остановки сервера клиент показывает
`mux_sessions_active = 0` (`Mux read failed ... (SSL error 5)`,
`Mux BTLS session closed`). После запуска сервера первый же запрос
`/hello` проходит (`hello-echo`), создаётся новая mux-сессия
(`mux_sessions_active = 1`), `mux_streams_active = 0`.

## 8. Admin HTTP, метрики, hot-reload

- `GET /healthz` → `ok` (HTTP 200) на сервере и клиенте.
- `GET /status` → JSON с версией `3.0`, режимом, счётчиками соединений,
  handshakes, mux и identities.
- `GET /metrics` → Prometheus-формат, присутствуют все группы метрик:
  соединения/байты, `handshakes_total{result,version,cipher}`, гистограмма
  `handshake_duration_ms`, `reload_total{result}`, `admin_requests_total`,
  `socks5_*`, `mux_*` (включая pad/cover/jitter), `identity_*{identity}`.
- `POST /reload`: успешный reload → HTTP 200 `reloaded`, в логе
  `Configuration reloaded in 0 ms: 3 PSK identities, multiplex=on,
  padding=on, cover=on`, `mmbeltunnel_reload_total{result="ok"} 1`.
- Ошибочный конфиг (синтаксическая ошибка в `client_mux.ini`) →
  `POST /reload` HTTP 500 `reload failed; see log`,
  `reload_total{result="fail"} 1`; активная конфигурация сохраняется.
  После восстановления файла reload снова успешен (`ok = 2`).

## 9. Замечания

- TLS 1.3 PSK реализован через session-callback'и
  (`SSL_CTX_set_psk_use_session_callback` / `psk_find_session_callback`):
  legacy-callback в libssl привязан к `TLS_AES_128_GCM_SHA256`, которого
  нет в BTLS-списке.
- Режим сертификатов BIGN сохранён (`auth = "cert"`), но в данных тестах
  не использовался (срок тестового сертификата истёк); основной проверенный
  режим — PSK (TLS 1.2 и TLS 1.3).
- В тестовом SQL для MySQL необходимо увеличивать `group_concat_max_len`
  (иначе `GROUP_CONCAT` обрезает результат и MD5 не совпадает); к туннелю
  это отношения не имеет.
- Все тесты выполнялись на реальных СУБД (PostgreSQL 16.3 и MySQL 9.0.1),
  ошибок handshake/relay не зафиксировано.

## 10. eSIM / mTLS + пятифакторная аутентификация

Дата: 2026-12-31. Платформа: Windows (x64), MSYS2 UCRT64 gcc, OpenSSL 3.3.1
с BTLS-патчем + bee2evp, libconfig 1.7. Сборка `-O2 -Wall -Wextra -std=c11`
без предупреждений.

Стенд: автотест `tests/esim_test.py` (Python 3), тестовый PKI генерируется
`tests/gen_esim_certs.py`: CA, rogue CA, серверный сертификат
`CN=localhost` с SAN `DNS:localhost,IP:127.0.0.1`, клиентские сертификаты
`device-001`, `device-002` (привязка по SHA-256 fingerprint),
`device-unknown` (`CN=device-999`) и `rogue` (`CN=device-001`, подписан
rogue CA). Проверяются пять факторов: сертификат устройства, HMAC-SHA256
challenge (`mfa_key`), TOTP (RFC 6238), PIN (PBKDF2-HMAC-SHA256) и привязка
`device_id` + `source_ips`. Результат: **34/34 PASS**.

Позитивные сценарии:

- **TLS 1.2, привязка по CN** (`server_name = "localhost"`): данные проходят,
  сервер логирует `eSIM five-factor authentication passed: identity='dev-001'
  (certificate, MFA key, TOTP, PIN, device/network binding)`; `/status`:
  `auth_mode = "esim"`, `esim_auth_failures_total = 0`, счётчик identity
  `dev-001.total >= 1`; в `/metrics` присутствует
  `mmbeltunnel_esim_auth_failures_total 0`.
- **TLS 1.3, привязка по CN** — handshake и relay успешны.
- **TLS 1.3, привязка по SHA-256 fingerprint + IP SAN**: клиент проверяет
  `server_name = "127.0.0.1"` по `IP:127.0.0.1`, сервер сопоставляет
  fingerprint `device-002` и все пять факторов `dev-002`.
- **TLS 1.2 в mux-режиме** — пятифакторная проверка выполняется внутри
  `tls_handshake()` и для мультиплексированных сессий.
- **Синоним `auth = "mtls"`** — работает наравне с `auth = "esim"`.

Негативные сценарии:

- **Неверный MFA-ключ**: сервер пишет `eSIM factor 2 (MFA key): identity
  'dev-001' failed the challenge`, клиент — `server rejected multi-factor
  authentication`; в `/status` `esim_auth_failures_total >= 1`,
  `handshakes_fail_total >= 1`, в `/metrics`
  `mmbeltunnel_esim_auth_failures_total >= 1`.
- **Неверный TOTP-секрет**: `eSIM factor 3 (TOTP): identity 'dev-001' supplied
  an invalid code`.
- **Неверный PIN**: `eSIM factor 4 (PIN): identity 'dev-001' failed the
  challenge`.
- **Неверный `device_id`**: `eSIM factor 5 (device binding): identity
  'dev-001' device_id mismatch`.
- **Запрещённая source-сеть** (`source_ips = ("10.0.0.0/8")` при подключении с
  `127.0.0.1`): `eSIM factor 5 (network): source IP '127.0.0.1' is not allowed
  for identity 'dev-001'`, клиент не получает challenge.
- **Сертификат не привязан к identity** (`device-unknown`): сервер пишет
  `is not bound to any configured identity`.
- **Сертификат от rogue CA**: сервер — `certificate verify failed` /
  `tlsv1 alert unknown ca`, клиент — `unknown ca`.
- **Серверный сертификат от недоверенного CA**: клиент отклоняет цепочку
  (`self-signed certificate in certificate chain`, `certificate verify failed`).
- **`verify_peer = false` в eSIM**: игнорируется (принудительно включён),
  handshake с недоверенным сервером отклоняется.
- **Неверное имя сервера**: `hostname mismatch`.
- **Клиент без сертификата** (legacy `auth = "cert"`): сервер отклоняет
  handshake из-за `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`.

Регрессии и валидация:

- PSK (TLS 1.2, прямой relay) и legacy `auth = "cert"` (`verify_peer = false`)
  продолжают работать.
- Валидация конфигурации (16 проверок, процесс завершается с ошибкой):
  eSIM-сервер без `ca_file`; eSIM-клиент без `mfa_key`, `totp_secret`,
  `user_pin`, `device_id`; identity без `cert_cn`/`cert_fingerprint`,
  `totp_secret`, `pin_hash`, `source_ips` или с некорректным `pin_hash` /
  `source_ips`; некорректный fingerprint; дублирующаяся привязка сертификата;
  дублирующийся `device_id`; PSK-наборы `ciphers` в eSIM-режиме; неизвестный
  `auth`.
- Дополнительные проверки: hot-reload `totp_secret` у identity (изменение
  применяется без рестарта: новый handshake отклоняется с `factor 3 (TOTP)`,
  после восстановления конфига проходит), reload клиентского `user_pin`
  выдаёт предупреждение о необходимости рестарта и не меняет поведение до
  перезапуска; ручной прогон `tests/configs/server_esim.ini` +
  `client_esim.ini` (HTTP-запрос через туннель, `/status` показывает
  `auth_mode = "esim"`, учёт identity `dev-001`).
