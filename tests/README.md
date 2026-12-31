# Тестовый стенд и вспомогательные скрипты

Конфигурации и скрипты, использованные в финальном регрессе mmbeltunnel 3.0
(Windows x64, loopback). Подробные результаты, логи и цифры — в
[../TEST_RESULTS.md](../TEST_RESULTS.md).

> **Важно.** Все PSK-, MFA-, TOTP-секреты и PIN в конфигурациях — демонстрационные, не
> используйте их в продакшене. Пути `transport.engine` и
> `transport.log_file` в существующих конфигах указывают на
> `C:\Temp\opencode\mmbeltunnel\` из тестового прогона: при воспроизведении
> замените их на путь к собранному `bee2evp.dll` (Windows) или
> `libbee2evp.so` (Linux) и каталог для логов. В `server_esim.ini` и
> `client_esim.ini` `transport.engine` не задан: движок берётся из
> `MMBELTUNNEL_ENGINE` или ищется рядом с бинарником.

## Состав

| Файл | Назначение |
|------|------------|
| `mux_echo_server.py` | HTTP-эхо на `127.0.0.1:17004`: `/hello`, `/slow` (0.4 с), `/big` (8 MiB), `/bigsha`, `POST /echo` |
| `mux_stress.py` | Стресс-тест mux через SOCKS5 `:19080`: 8 MiB download, 2 MiB upload, 8×8 MiB + 8×1 MiB параллельно, 24 малых запроса, keep-alive, аварийный обрыв |
| `mux_parallel.py` | N параллельных запросов через SOCKS5 + снимок `/status` и `/metrics` с admin-портов |
| `pg_verify.sql` | Контрольный агрегат по таблице `t`: `count(*)`, `sum(length(payload))`, `md5(string_agg(md5(payload), '' ORDER BY id))` |
| `configs/server_mux.ini`, `configs/client_mux.ini` | Базовый mux-стенд: сервер BTLS `:12346`, admin `:19090`; клиент SOCKS5 `:19080`, admin `:19091`; identities `svc-a`, `svc-b`, `pinned` |
| `configs/server_db.ini`, `configs/client_pg.ini`, `configs/client_mysql.ini` | PostgreSQL (`:15432`) и MySQL (`:13306`) через mux; identities `pg` и `mysql`, TLS 1.3 |
| `configs/server_db_direct.ini`, `configs/client_pg_direct.ini`, `configs/client_mysql_direct.ini` | Те же СУБД в режиме прямого relay (`multiplex = false`), admin `:19100` / `:19101` |
| `configs/server_multi.ini`, `configs/client_multi.ini` | SOCKS5 без mux: преамбула `MMB1` + ACL (`multiplex = false`) |
| `configs/client_mux12.ini` | TLS 1.2 в mux (`DHE-PSK-BIGN-WITH-BELT-CTR-MAC-HBELT`), SOCKS5 `:19081`, admin `:19092` |
| `configs/client_mux_small.ini` | Пул сессий: `mux_max_sessions = 2`, `mux_max_streams = 2`, SOCKS5 `:19087`, admin `:19097` |
| `configs/server_mux_limit.ini`, `configs/client_mux_srvlimit.ini` | Лимит потоков сервера `mux_max_streams = 2`: сервер `:12347`, admin `:19099`; клиент SOCKS5 `:19088`, admin `:19098` |
| `configs/client_mux_jitter.ini` | `jitter_ms = 8`, padding + cover (`cover_interval_ms = 500`), SOCKS5 `:19085`, admin `:19095` |
| `configs/client_mux_nopad.ini` | Клиент без padding/cover (`padding = false`, `cover_traffic = false`), SOCKS5 `:19086`, admin `:19096` |
| `configs/client_pinned.ini`, `configs/client_pinned2.ini` | Проверка identity `pinned`: фиксированная цель `127.0.0.1:17004`, `max_connections = 1` |
| `gen_esim_certs.py` | Генерация тестового PKI для eSIM/mTLS + пятифакторной аутентификации: CA, rogue CA, серверный сертификат (`CN=localhost`, SAN `DNS:localhost,IP:127.0.0.1`), клиентские `device-001`, `device-002`, `device-unknown`, `rogue`; пишет `fingerprints.txt` и печатает демо-параметры факторов 2–5 |
| `esim_test.py` | End-to-end тест eSIM/5FA (34 сценария): TLS 1.2/1.3, CN и fingerprint-привязка, серверный IP SAN, mux, отказы CA/имени/привязки и каждого из факторов MFA-ключ/TOTP/PIN/`device_id`/source-сеть, регрессии PSK и `auth="cert"`, метрики admin, валидация конфигурации |
| `configs/server_esim.ini`, `configs/client_esim.ini` | Ручной стенд eSIM: сервер BTLS `:12446`, admin `:19093`; клиент `:19084`, admin `:19094`; пути к сертификатам — `tests/certs_esim/`, демо-значения всех пяти факторов |

## Быстрый сценарий mux-проверки

```bash
# 1. HTTP-эхо
python tests/mux_echo_server.py 17004

# 2. Сервер и клиент (пути engine/log_file предварительно поправьте под свою машину)
./mmbeltunnel -de -c tests/configs/server_mux.ini
./mmbeltunnel -en -c tests/configs/client_mux.ini

# 3. Стресс-тест: ожидается "ALL MUX STRESS TESTS PASSED"
python tests/mux_stress.py

# 4. Параллельные запросы и снимок метрик
python tests/mux_parallel.py 19080 6 /slow 17004 19090 19091

# 5. Admin HTTP
curl http://127.0.0.1:19090/healthz
curl http://127.0.0.1:19090/status
curl http://127.0.0.1:19090/metrics
curl -X POST http://127.0.0.1:19090/reload
```

## eSIM/mTLS + пятифакторная аутентификация

```bash
# 1. Сгенерировать тестовый PKI в tests/certs_esim (каталог в .gitignore;
#    приватные ключи локальные). Нужен OpenSSL с BTLS/BIGN-патчем и движок
#    bee2evp: --openssl и --engine можно передать явно.
python tests/gen_esim_certs.py \
    --openssl /opt/w64mmbeltunnel/bin/openssl.exe \
    --engine /opt/w64mmbeltunnel/lib/libbee2evp.dll

# 2. Прогнать автотест (сам сгенерирует PKI, если его нет):
python tests/esim_test.py --exe ./mmbeltunnel.exe \
    --openssl /opt/w64mmbeltunnel/bin/openssl.exe \
    --engine /opt/w64mmbeltunnel/lib/libbee2evp.dll

# 3. Или вручную: эхо-сервер + server_esim.ini/client_esim.ini
python tests/mux_echo_server.py 17004
./mmbeltunnel -de -c tests/configs/server_esim.ini
./mmbeltunnel -en -c tests/configs/client_esim.ini
curl http://127.0.0.1:19093/status       # auth_mode="esim"
curl http://127.0.0.1:19093/metrics      # mmbeltunnel_esim_auth_failures_total
```

В `server_esim.ini` и `client_esim.ini` используются демонстрационные
значения всех пяти факторов из `gen_esim_certs.py`: сертификат устройства,
`mfa_key`, `totp_secret`, `pin_hash`/`user_pin` (`device-pin-001`) и
`device_id` (`ESIM-DEV-001`), а также `source_ips = ("127.0.0.1/32",
"::1/128")`. Ключи и сертификаты в `tests/certs_esim` предназначены только
для тестов. Для второго устройства замените в `client_esim.ini`
`device-001` на `device-002`, `mfa_key` на ключ `dev-002`, `totp_secret` на
секрет `dev-002`, `user_pin` на `device-pin-002` и `device_id` на
`ESIM-DEV-002`.
Проверка имени сервера в eSIM включена по умолчанию (`server_name` или
`server_ip`), поэтому сертификат сервера должен содержать соответствующий
DNS/IP SAN. TOTP допускает расхождение часов ±30 с (один шаг 30-секундного
окна).

Для PostgreSQL: таблица `t` из 50 000 строк (51 200 000 байт `payload`),
контрольный MD5 агрегата `ad9a79df36a4fca4267ee585117169d0`; проверка —
`psql -h 127.0.0.1 -p 15432 -U postgres -f tests/pg_verify.sql`. Аналогичный
запрос для MySQL 9.0.1 — в `TEST_RESULTS.md` (с `SET SESSION group_concat_max_len`).
