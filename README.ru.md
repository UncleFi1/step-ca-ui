<div align="center">

# Step-CA UI

**Self-hosted веб-интерфейс для [Smallstep step-ca](https://smallstep.com/docs/step-ca/) — управляйте собственным PKI прямо из браузера.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Made with Go](https://img.shields.io/badge/Made%20with-Go%201.22-00ADD8.svg)](https://go.dev)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED.svg)](https://docs.docker.com/compose/)
[![Current version](https://img.shields.io/badge/version-v1.8.0-success.svg)](https://github.com/UncleFi1/step-ca-ui/releases/tag/v1.8.0)
[![Latest release](https://img.shields.io/badge/release-v1.8.0-success.svg)](https://github.com/UncleFi1/step-ca-ui/releases/latest)

[🇬🇧 English](README.md) · 🇷🇺 **Русский**

</div>

---

> Удобный веб-интерфейс над `smallstep/step-ca` для небольших команд. Никаких облаков, телеметрии и vendor lock-in — всё работает на вашем сервере в трёх Docker-контейнерах.

## Текущий релиз

**Последняя стабильная версия:** [v1.8.0](https://github.com/UncleFi1/step-ca-ui/releases/tag/v1.8.0)

**В версии 1.7.1 исправлены проблемы безопасности: если ваша старше, обновитесь.** Если пользуетесь Let's Encrypt, сначала прочитайте в [FAQ](#faq) пункт «Как обновиться на новую версию?»: там сказано, как сохранить эти сертификаты.

Главное:
- админ-панель сообщает о новой версии, а сервер может сам поставить её ночью с бэкапом и возвратом прежней при сбое
- свой пароль обязателен сразу после первого входа, правила для паролей строже
- отзыв сертификатов работает, адрес списка отзыва (CRL) записывается в каждый новый сертификат
- контейнеры больше не работают в режиме privileged, пароля PostgreSQL по умолчанию больше нет
- блокировка пользователя, смена роли или пароля сразу действует и в открытых сессиях
- сертификаты Let's Encrypt не пропадают при обновлении контейнера и попадают в бэкап
- ограниченная web-консоль администратора с predefined diagnostic-командами, таймаутом, лимитом вывода и audit log
- доработка восстановления пароля: нейтральное сообщение, без раскрытия аккаунтов и с очисткой поля после отправки
- восстановление пароля через SMTP-ссылку с TTL, rate limit и audit log
- усиленный audit admin-действий: пользователи, скачивание ключей, backup и настройки
- адаптивная верхняя навигация с выпадающими группами для узких окон
- TOTP 2FA с подключением authenticator app, QR-кодом и recovery-кодами
- запрос 2FA-кода при входе после проверки пароля
- обновлённый визуальный стиль главной страницы, страницы 2FA и списка сертификатов
- адаптивный список сертификатов для широких экранов, ноутбуков и узких окон браузера

## Возможности

- 📋 **Управление сертификатами** — выпуск, перевыпуск, отзыв и импорт X.509
- 👥 **Ролевая модель** — `admin` / `manager` / `viewer`
- ⏱️ **Временные пользователи** — гостевые аккаунты с автоматическим истечением *(новинка v1.4.0)*
- 📅 **Кастомный date picker** — в стиле сайта, без браузерного виджета *(новинка v1.4.0)*
- 🌍 **Учёт часового пояса** — настраивается через переменную `TZ`
- 🎨 **4 темы** — тёмная, светлая, синяя, авто (по системе)
- 🧭 **Админ-пространство** — обновлённый интерфейс админки с корректными тёмной, светлой и синей темами *(новинка v1.4.11)*
- 🛡️ **Встроенная безопасность** — CSRF-токены, rate limiting, блокировка IP, журнал
- 🌐 **Provisioner'ы step-ca** — список и редактирование
- 💾 **Экспорт бэкапа** — backup bundle из UI и CLI с manifest checksums *(новинка v1.4.9)*
- 🔎 **CA integrity checks** — проверка root/intermediate chain, provisioner claims, password sync и закреплённого step-ca image *(новинка v1.5.0)*
- 🔬 **Детали сертификата** — SAN, fingerprints, key usage, cert/key pair и chain validation *(новинка v1.5.1)*
- 🧩 **Шаблоны сертификатов** — presets для server, internal service, wildcard и client identity *(новинка v1.5.2)*
- 🔔 **Webhook-уведомления** — тестовая отправка, ошибки выпуска/перевыпуска, серия неудачных входов и контроль истечения *(новинка v1.5.3)*
- 🔐 **TOTP 2FA** — подключение authenticator app, QR-код, проверка при входе и recovery-коды *(новинка v1.6.0)*
- 🔁 **Восстановление пароля** — SMTP-ссылки сброса с TTL, rate limit, audit trail и нейтральными публичными ответами *(обновлено в v1.6.3)*
- 🖥️ **Ограниченная admin-консоль** — allowlist diagnostics внутри UI-контейнера с audit logging *(новинка v1.7.0)*
- 🔄 **Обновления** — уведомление о новой версии в админ-панели и автоматическая установка ночью с бэкапом и возвратом прежней версии при сбое *(новинка v1.8.0)*

## Быстрый старт

```bash
git clone https://github.com/UncleFi1/step-ca-ui.git
cd step-ca-ui
sudo ./install.sh
```

Установщик поддерживает русский/английский язык, чистую установку и безопасное
обновление:

```bash
sudo ./install.sh --mode install --lang ru
sudo ./install.sh --mode update --lang ru
```

В режиме обновления сначала создаётся бэкап, сохраняются `.env` и Docker volumes,
затем выполняется `docker compose up -d --build`. Команда
`docker compose down -v` не используется.

И всё. Скрипт сам:
1. Определит ОС и установит Docker, если его нет
2. Автоопределит IP сервера (с подтверждением)
3. Сгенерирует надёжные пароли
4. Создаст `.env` и `credentials.txt` (chmod 600)
5. Соберёт и запустит контейнеры
6. Покажет URL и пароль администратора

На свежей виртуалке всё занимает 2–4 минуты.

## Системные требования

|                | Минимум | Рекомендуется | Высокая нагрузка |
|----------------|---------|---------------|------------------|
| **CPU**        | 1 vCPU  | 2 vCPU        | 4+ vCPU          |
| **RAM**        | 1 ГБ    | 2 ГБ          | 4+ ГБ            |
| **Диск**       | 5 ГБ    | 20 ГБ SSD     | 50+ ГБ NVMe      |
| **Сеть**       | 10 Мбит/с | 100 Мбит/с  | 1 Гбит/с         |
| **Пользователи** | до 50  | до 500        | 500+             |
| **Сертификаты** | до 500  | до 10 000     | 10 000+          |

**Программное обеспечение:**
- Linux kernel 4.4+ (Ubuntu 20.04+, Debian 11+, CentOS Stream 9+, Rocky 9+, Alma 9+)
- Docker Engine 20.10+ с плагином Compose v2+
- Открытые порты: `443/tcp` (HTTPS UI), `9080/tcp` (список отзыва CRL, HTTP), опционально `9443/tcp` (API step-ca)

> Не тестировано, но должно работать: macOS / Windows через Docker Desktop (только для разработки). \
> **Не поддерживается:** shared hosting без Docker, Raspberry Pi Zero (мало RAM).

## Стек

| Слой         | Технология                  |
|--------------|-----------------------------|
| Backend      | Go 1.22, [chi](https://github.com/go-chi/chi) router |
| Frontend     | Server-side HTML + чистый JS, без сборки |
| База данных  | PostgreSQL 16 |
| CA           | [smallstep/step-ca](https://hub.docker.com/r/smallstep/step-ca) |
| Деплой       | Docker Compose |
| OS контейнера| Alpine 3.19 + tzdata        |

## Архитектура

```
                          ┌────────────┐
   Браузер  ─── HTTPS ───►│  step-ui   │  Go-приложение, порт 8443
                          │  (chi)     │
                          └──┬─────┬───┘
                             │     │
                  SQL ◄──────┘     └──────► HTTPS API
                             │     │
                          ┌──▼──┐ ┌▼──────────┐
                          │ pg  │ │ step-ca   │  порт 9443
                          │ 16  │ │ (PKI)     │
                          └─────┘ └───────────┘

   step-ui наружу :443  →  внутри редирект на :8443
   step-ca наружу :9443 →  API step-ca
   step-ca наружу :9080 →  только список отзыва (CRL)
```

## Роли

| Роль    | Просмотр | Выпуск/Импорт | Отзыв | Управление пользователями |
|---------|----------|---------------|-------|---------------------------|
| viewer  | ✅       | ❌            | ❌    | ❌                        |
| manager | ✅       | ✅            | ❌    | ❌                        |
| admin   | ✅       | ✅            | ✅    | ✅                        |

**Временные пользователи** могут иметь любую роль; они автоматически блокируются по истечении `expires_at` (отдельная горутина проверяет раз в минуту).

## Безопасность

- ✅ **CSRF-защита** — токены на каждой форме и серверная проверка POST-маршрутов
- ✅ **Rate limiting** — 5 неудачных попыток входа → блокировка IP на 15 минут
- ✅ **Security headers** — CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, опциональный HSTS
- ✅ **Таймаут сессии** — 8 часов, скользящий
- ✅ **Журнал входов** — каждая попытка с IP и User-Agent, сохраняется и после удаления пользователя
- ✅ **Список отзыва (CRL)** — включён, его адрес записывается в каждый новый сертификат
- ✅ **Без privileged** — контейнеры работают с обычными правами Docker
- ✅ **Self-signed TLS** — генерируется при первом запуске, валидность 10 лет
- ✅ **Свой пароль при первом входе** — с паролем от установщика или администратора открывается только страница его смены
- ✅ **Сложные пароли** — от 12 символов: заглавная и строчная буквы, цифра, спецсимвол; без логина и распространённых слов
- ✅ **Хэширование паролей** — bcrypt для новых/изменённых паролей, прозрачная миграция legacy SHA-256 при следующем успешном входе

> 🔒 **Совет для production:** поставьте step-ui за reverse proxy (Caddy/nginx) с настоящим TLS-сертификатом, ограничьте доступ через VPN/Tailscale, регулярно бэкапьте том `step-ca-data`.

## Конфигурация

Все настройки в `.env`. Установщик создаёт его автоматически, но вы можете редактировать вручную:

```env
HOST_IP=192.168.1.100              # SAN в self-signed серте; DNS-имя для step-ca
UI_HTTPS_PORT=443                  # внешний HTTPS-порт
CRL_HTTP_PORT=9080                 # порт, с которого клиенты скачивают список отзыва
STEPCA_CRL_ENABLED=true            # false выключает список отзыва
STEPCA_CRL_URL=                    # адрес списка в сертификатах, по умолчанию http://HOST_IP:CRL_HTTP_PORT/1.0/crl
PROVISIONER=admin                  # идентификатор provisioner'а step-ca
CA_PASSWORD=<сгенерировано>        # пароль provisioner'а step-ca
STEP_CA_IMAGE=smallstep/step-ca:0.30.2 # закреплённый step-ca image
SECRET_KEY=<сгенерировано>         # ключ подписи сессий и CSRF
SESSION_SECURE=true                # secure cookie сессии для HTTPS
ENABLE_HSTS=false                  # включайте только с доверенным TLS-сертификатом
TRUSTED_PROXIES=                   # IP или подсети вашего reverse proxy, если он есть
PUBLIC_URL=                        # адрес для ссылок в письмах, по умолчанию https://HOST_IP:UI_HTTPS_PORT
UPDATE_CHECK=true                  # узнавать у api.github.com о новых версиях для уведомления в админ-панели
POSTGRES_PASSWORD=<сгенерировано>  # пароль базы, меняется через rotate-db-password.sh
TZ=UTC                             # часовой пояс контейнеров
STEPCA_DEFAULT_TLS_CERT_DURATION=8760h
STEPCA_MAX_TLS_CERT_DURATION=87600h
```

После изменения `.env` пересоздайте контейнеры:

```bash
sudo docker compose up -d --force-recreate
```

## FAQ

<details>
<summary><b>Как изменить порт HTTPS с 443?</b></summary>

Отредактируйте `docker-compose.yml`:
```yaml
services:
  step-ui:
    ports:
      - "8443:8443"   # было "443:8443"
```
И перезапустите: `sudo docker compose up -d --force-recreate step-ui`.
</details>

<details>
<summary><b>Как сделать бэкап и восстановление?</b></summary>

Через UI: `Админ-панель -> Бэкап -> Скачать backup bundle`.

CLI-экспорт тоже поддерживается:

```bash
sudo ./install.sh --mode backup --lang ru
```

Бэкап включает PostgreSQL, `step-ca-data`, данные/сертификаты/uploads Step-CA UI
и `manifest.json` с SHA-256 checksums. Restore намеренно ручной; инструкция в
[BACKUP_RESTORE.md](BACKUP_RESTORE.md).
</details>

<details>
<summary><b>Как сменить пароль PostgreSQL?</b></summary>

PostgreSQL запоминает пароль при первом запуске, поэтому правки `.env` мало: база останется со старым. Сначала проверьте, что всё готово:

```bash
sudo bash ./rotate-db-password.sh --check
```
Затем смените пароль:
```bash
sudo bash ./rotate-db-password.sh
```
Скрипт создаёт случайный пароль, записывает его в базу и в `.env` и перезапускает `step-ui` (интерфейс недоступен до минуты). Если `step-ui` не поднимется, прежний пароль вернётся. Обновление через `install.sh` само меняет пароль, если в `.env` он из примеров проекта.
</details>

<details>
<summary><b>Как клиенты узнают об отзыве сертификата?</b></summary>

`step-ca` публикует список отзыва (CRL) по адресу `http://HOST_IP:9080/1.0/crl` и записывает этот адрес в каждый новый сертификат. Откройте порт `9080/tcp` для клиентов.

- Список обновляется сразу после отзыва, но клиенты хранят скачанную копию до суток.
- Проверяет ли клиент CRL, зависит от него самого. Браузеры часто этого не делают, а в nginx, OpenVPN и подобных проверку включают вручную.
- В сертификатах, выпущенных до включения CRL, адреса списка нет. Перевыпустите их, если отзыв для них важен.
- При смене `HOST_IP` старые сертификаты продолжат ссылаться на прежний адрес. Чтобы этого избежать, задайте в `STEPCA_CRL_URL` DNS-имя.
- Если у provisioner'а свой шаблон сертификата, он не меняется: добавьте в него `"crlDistributionPoints"` сами.

Состояние списка видно на странице `Админ-панель → Целостность CA`.
</details>

<details>
<summary><b>Установщик пишет, что контейнеры работают в режиме privileged</b></summary>

Так бывает, когда Docker запущен внутри LXC, обычно в Proxmox: новые версии runc не могут запустить там обычный контейнер (`open sysctl net.ipv4.ip_unprivileged_port_start: permission denied`). Установщик замечает это и подключает `docker-compose.privileged.yml`, чтобы система продолжала работать.

`privileged` даёт контейнеру почти полный доступ к хосту, поэтому лучше устранить причину: обновите Proxmox и пакет `lxc-pve` или перенесите Docker в виртуальную машину. Подробности в [обсуждении на форуме Proxmox](https://forum.proxmox.com/threads/docker-inside-lxc-net-ipv4-ip_unprivileged_port_start-error.175437/). Затем запустите обновление ещё раз, и установщик сам вернёт обычный режим.

Другая ошибка в LXC — `Could not check if docker-default AppArmor profile was loaded`, при сборке `unable to apply apparmor profile`. Docker пытается загрузить профиль AppArmor, а изнутри LXC это запрещено. Здесь `privileged` не нужен, сообщите Docker, что он работает внутри контейнера:
```bash
sudo mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nEnvironment=container=lxc\n' | sudo tee /etc/systemd/system/docker.service.d/10-lxc.conf
sudo systemctl daemon-reload && sudo systemctl restart docker
```

Если вы запускаете `docker compose` без установщика, добавьте в `.env`:
```env
COMPOSE_FILE=docker-compose.yml:docker-compose.privileged.yml
```
</details>

<details>
<summary><b>Как сбросить пароль admin'а?</b></summary>

```bash
sudo docker compose exec postgres psql -U stepui -d stepui -c \
  "UPDATE users SET password_hash = encode(sha256('newpass'::bytea), 'hex'), must_change_password = true WHERE username='admin';"
```
Войдите как `admin` / `newpass`, система сразу попросит задать свой пароль.
Legacy SHA-256 значение принимается для восстановления и после входа перехэшируется в bcrypt.
</details>

<details>
<summary><b>Браузер ругается на self-signed сертификат. Как поставить свой?</b></summary>

Замените `step-ui-go/ssl/server.crt` и `server.key` на свой сертификат + ключ (например от Let's Encrypt или вашего внутреннего CA), затем перезапустите `step-ui`. Убедитесь, что серт покрывает ваш `HOST_IP` или hostname.
</details>

<details>
<summary><b>Можно поставить за Cloudflare / Caddy / nginx?</b></summary>

Да. Направьте reverse proxy на `step-ui:8443` (HTTPS upstream) либо переключите step-ui на чистый HTTP и обрабатывайте TLS на прокси. Не забудьте передавать `X-Forwarded-Proto: https`, иначе step-ui будет генерировать неверные URL.

Укажите адрес прокси в `TRUSTED_PROXIES` (IP или подсети через запятую). Без этого step-ui не верит заголовку `X-Forwarded-For`, видит всех пользователей под адресом прокси, и блокировка за неудачные входы сработает сразу для всех.
</details>

<details>
<summary><b>Как обновиться на новую версию?</b></summary>

```bash
sudo ./install.sh --mode update --lang ru
```
Режим обновления сначала создаёт бэкап, сохраняет текущие Docker volumes, при необходимости переключается на выбранный тег и запускает миграции автоматически при старте. Перед обновлением всегда смотрите [release notes](https://github.com/UncleFi1/step-ca-ui/releases) — мажорные версии могут содержать breaking changes.

**Если вы выпускали сертификаты Let's Encrypt в версии 1.7.0 или старше:** они лежат внутри контейнера и пропадут при его пересоздании. До обновления скопируйте их:
```bash
sudo docker cp step-ui:/opt/step-ui/le-certs ./le-certs-old
```
После обновления верните в новый volume, а затем удалите копию — в ней закрытые ключи:
```bash
sudo docker cp ./le-certs-old/. step-ui:/opt/step-ui/le-certs/
```
</details>

<details>
<summary><b>Как включить автоматическое обновление?</b></summary>

Установщик предложит это сам. Включить позже:
```bash
sudo bash ./auto-update.sh --enable
```
Каждую ночь между 3:30 и 4:30 сервер проверяет последний релиз на GitHub. Если он новее, скрипт делает бэкап, собирает новую версию и перезапускает контейнеры: интерфейс недоступен до минуты. Если новая версия не запустилась, возвращается прежняя, а в админ-панели появляется причина. Эту версию скрипт больше не пробует, пока вы не запустите его сами:
```bash
sudo bash ./auto-update.sh --now
```
Посмотреть состояние и выключить:
```bash
sudo bash ./auto-update.sh --status
sudo bash ./auto-update.sh --disable
```
- Проект должен быть установлен через `git clone`, файлы в его папке не изменены, на сервере нужен systemd.
- Версии с другой первой цифрой (1.x → 2.x) сами не ставятся, о них только приходит уведомление.
- Хранятся три последних автоматических бэкапа `backups/auto-*`, остальные бэкапы скрипт не трогает.
- Журнал: `journalctl -u step-ca-ui-update`.

> Автообновление означает доверие к репозиторию: тот, кто может выпустить в нём релиз, может запустить код на вашем сервере с CA. Если для вас это неприемлемо, оставьте только уведомление и обновляйтесь вручную.
</details>

## Участие в разработке

Pull request'ы приветствуются. Для крупных изменений сначала откройте issue, чтобы обсудить.

```bash
git clone https://github.com/UncleFi1/step-ca-ui.git
cd step-ca-ui/step-ui-go
go mod download
go run .  # нужны запущенные postgres + step-ca
```

При сабмите:
- Запустите `gofmt -w .` и `go vet ./...`
- Обновите соответствующие тесты
- Делайте коммиты сфокусированными и с понятными сообщениями

## Структура проекта

```
.
├── docker-compose.yml         # 3 сервиса: postgres, step-ca, step-ui
├── .env.example               # шаблон конфигурации
├── docker-compose.privileged.yml # запасной режим для Docker внутри LXC
├── install.sh                 # установщик в одну команду
├── auto-update.sh             # автоматическое обновление
├── rotate-db-password.sh      # смена пароля PostgreSQL
├── LICENSE                    # GPL-3.0
├── README.md                  # английская версия
├── README.ru.md               # этот файл (русская)
└── step-ui-go/
    ├── main.go                # точка входа, настройка роутера
    ├── config/                # загрузка конфига из env
    ├── db/                    # все SQL-запросы
    ├── handlers/              # HTTP-хендлеры (по файлу на раздел)
    ├── middleware/            # auth, security headers, CSRF
    ├── models/                # структуры данных
    ├── security/              # хэширование паролей, rate limiting, CSRF
    ├── templates/             # HTML-шаблоны (Go html/template)
    ├── static/                # CSS, JS, favicon, картинки
    ├── Dockerfile             # multi-stage Alpine build
    └── entrypoint.sh          # ждёт зависимости, генерит SSL, запускает app
```

## Лицензия

Проект распространяется по лицензии **GNU General Public License v3.0** — см. файл [LICENSE](LICENSE).

Кратко: вы можете использовать, изменять и распространять это ПО, но любые производные работы тоже должны быть выпущены под GPLv3.
