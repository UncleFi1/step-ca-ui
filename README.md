<div align="center">

# Step-CA UI

**Self-hosted web interface for [Smallstep step-ca](https://smallstep.com/docs/step-ca/) — manage your private PKI from a browser.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Made with Go](https://img.shields.io/badge/Made%20with-Go%201.22-00ADD8.svg)](https://go.dev)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED.svg)](https://docs.docker.com/compose/)
[![Current version](https://img.shields.io/badge/version-v1.9.1-success.svg)](https://github.com/UncleFi1/step-ca-ui/releases/tag/v1.9.1)
[![Latest release](https://img.shields.io/badge/release-v1.9.1-success.svg)](https://github.com/UncleFi1/step-ca-ui/releases/latest)

🇬🇧 **English** · [🇷🇺 Русский](README.ru.md)

</div>

---

> A small-team-friendly web UI on top of `smallstep/step-ca`. No SaaS, no telemetry, no vendor lock-in — runs entirely on your own server in three Docker containers.

## Current Release

**Latest stable:** [v1.9.1](https://github.com/UncleFi1/step-ca-ui/releases/tag/v1.9.1)

**Version 1.7.1 fixed security issues: if yours is older, please update.** If you use Let's Encrypt, first read "How do I update to a new version?" in the [FAQ](#faq): it tells how to keep those certificates.

Highlights:
- server terminal in the admin panel: allowed only on the server itself, opens after 2FA is set up, every login needs the password and a 2FA code
- 2FA can be required by role, a code works only once, recovery codes can be reissued, and an administrator can reset 2FA for someone who lost the phone
- the admin panel tells about a new version, and the server can install it by itself at night with a backup and a rollback on failure
- own password is required right after the first login, with stricter password rules
- certificate revocation works, and a CRL address is written to every new certificate
- containers no longer run as privileged, the default PostgreSQL password is gone
- blocking a user, changing a role or a password takes effect in open sessions immediately
- Let's Encrypt certificates survive container updates and are included in backups
- container checks from the admin panel: predefined commands with a timeout, an output limit and an audit log
- password recovery UX cleanup: neutral result message, no account enumeration and cleared identifier field after submit
- password recovery with SMTP, expiring reset tokens, rate limiting and audit events
- admin audit hardening for user actions, key downloads, backups and settings changes
- responsive top navigation with dropdown groups for narrow windows
- TOTP 2FA with authenticator app enrollment, QR code and recovery codes
- login 2FA challenge after password verification
- polished main page, 2FA page and certificate list layout
- responsive certificate list for desktop, laptop and narrow browser windows

## Features

- 📋 **Certificate management** — issue, renew, revoke and import X.509 certificates
- 👥 **Role-based access** — `admin` / `manager` / `viewer`
- ⏱️ **Temporary users** — short-lived guest accounts with automatic expiration *(new in v1.4.0)*
- 📅 **Custom date picker** — site-themed, no native browser widget *(new in v1.4.0)*
- 🌍 **Timezone-aware** — configurable with the `TZ` environment variable
- 🎨 **4 themes** — dark, light, blue, auto (follows OS)
- 🧭 **Admin workspace** — polished admin UI with matching dark, light and blue themes *(new in v1.4.11)*
- 🛡️ **Built-in security** — CSRF tokens, rate limiting, IP blocking, security log
- 🌐 **Provisioner inspection** — list and edit step-ca provisioners
- 💾 **Backup export** — admin UI and CLI backup bundles with manifest checksums *(new in v1.4.9)*
- 🔎 **CA integrity checks** — root/intermediate chain, provisioner claims, password sync and pinned step-ca image *(new in v1.5.0)*
- 🔬 **Certificate details** — SANs, fingerprints, key usage, cert/key pair and chain validation *(new in v1.5.1)*
- 🧩 **Certificate templates** — server, internal service, wildcard and client identity presets *(new in v1.5.2)*
- 🔔 **Webhook notifications** — test webhook, failed issue/renew alerts, login burst alerts and expiry watcher *(new in v1.5.3)*
- 🔐 **TOTP 2FA** — authenticator app, recovery codes, 2FA required by role and reset by an administrator *(updated in v1.9.0)*
- 🔁 **Password recovery** — SMTP reset links with TTL, rate limit, audit trail and neutral public responses *(updated in v1.6.3)*
- 🖥️ **Server console** — a terminal of the server itself, opened with the password and a 2FA code, and predefined container checks *(updated in v1.9.1)*
- 🔄 **Updates** — a notice about a new version in the admin panel and automatic nightly installation with a backup and a rollback on failure *(new in v1.8.0)*

## Quick Start

```bash
git clone https://github.com/UncleFi1/step-ca-ui.git
cd step-ca-ui
sudo ./install.sh
```

The installer can run in Russian or English and supports both clean installs and
safe updates:

```bash
sudo ./install.sh --mode install --lang en
sudo ./install.sh --mode update --lang en
```

Update mode creates a backup first, preserves `.env` and Docker volumes, then
runs `docker compose up -d --build`. It does not run `docker compose down -v`.

That's it. The installer:
1. Detects your OS and installs Docker if needed
2. Auto-detects your server IP (with confirmation)
3. Generates strong passwords for everything
4. Writes `.env` and `credentials.txt` (chmod 600)
5. Builds and starts the containers
6. Prints the URL and admin password

The whole thing takes 2–4 minutes on a fresh VM.

## Requirements

|                | Minimum | Recommended | High-load |
|----------------|---------|-------------|-----------|
| **CPU**        | 1 vCPU  | 2 vCPU      | 4+ vCPU   |
| **RAM**        | 1 GB    | 2 GB        | 4+ GB     |
| **Disk**       | 5 GB    | 20 GB SSD   | 50+ GB NVMe |
| **Network**    | 10 Mbit/s | 100 Mbit/s | 1 Gbit/s  |
| **Users**      | up to 50 | up to 500  | 500+      |
| **Certificates**| up to 500 | up to 10k | 10k+     |

**Software:**
- Linux kernel 4.4+ (Ubuntu 20.04+, Debian 11+, CentOS Stream 9+, Rocky 9+, Alma 9+)
- Docker Engine 20.10+ with Compose plugin v2+
- Open ports: `443/tcp` (HTTPS UI), `9080/tcp` (revocation list, HTTP), optionally `9443/tcp` (step-ca API)

> Untested but should work: macOS / Windows via Docker Desktop (development only). \
> **Not supported:** shared hosting without Docker, Raspberry Pi Zero (insufficient RAM).

## Stack

| Layer        | Technology                  |
|--------------|-----------------------------|
| Backend      | Go 1.22, [chi](https://github.com/go-chi/chi) router |
| Frontend     | Server-rendered HTML + vanilla JS, no build step |
| Database     | PostgreSQL 16 |
| CA           | [smallstep/step-ca](https://hub.docker.com/r/smallstep/step-ca) |
| Deploy       | Docker Compose |
| Container OS | Alpine 3.19 + tzdata        |

## Architecture

```
                          ┌────────────┐
   Browser  ─── HTTPS ───►│  step-ui   │  Go web app, port 8443
                          │  (chi)     │
                          └──┬─────┬───┘
                             │     │
                  SQL ◄──────┘     └──────► HTTPS API
                             │     │
                          ┌──▼──┐ ┌▼──────────┐
                          │ pg  │ │ step-ca   │  port 9443
                          │ 16  │ │ (PKI)     │
                          └─────┘ └───────────┘

   step-ui exposes :443  →  internally redirects to :8443
   step-ca exposes :9443 →  step-ca API
   step-ca exposes :9080 →  revocation list (CRL) only
```

## Roles

| Role    | View | Issue/Import | Revoke | Manage Users |
|---------|------|--------------|--------|--------------|
| viewer  | ✅   | ❌           | ❌     | ❌           |
| manager | ✅   | ✅           | ❌     | ❌           |
| admin   | ✅   | ✅           | ✅     | ✅           |

**Temporary users** can have any role; they're auto-blocked when `expires_at` passes (a goroutine checks every minute). A temporary administrator has to replace the issued password, the others keep it until the account expires.

## Security

- ✅ **CSRF protection** — tokens on every form and server-side checks on POST routes
- ✅ **Rate limiting** — 5 failed login attempts → 15-minute IP block
- ✅ **Security headers** — CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, optional HSTS
- ✅ **Session timeout** — 8 hours, sliding
- ✅ **Login audit log** — every login attempt is recorded with IP and User-Agent and is kept after the user is deleted
- ✅ **Revocation list (CRL)** — enabled, its address is written into every new certificate
- ✅ **No privileged mode** — containers run with ordinary Docker permissions
- ✅ **Self-signed TLS** — auto-generated on first boot, 10-year validity
- ✅ **Own password at first login** — a password from the installer or an administrator only opens the page to change it
- ✅ **Strong passwords** — at least 12 characters with an uppercase and a lowercase letter, a digit and a symbol; no login or common words inside
- ✅ **Password hashing** — bcrypt for new/updated passwords, with transparent migration from legacy SHA-256 hashes on next successful login

> 🔒 **Production tip:** put step-ui behind a reverse proxy (Caddy/nginx) with a real TLS certificate, restrict access via VPN/Tailscale, and back up the `step-ca-data` volume regularly.

## Configuration

All configuration lives in `.env`. The installer creates this file for you, but you can edit it manually:

```env
HOST_IP=192.168.1.100              # SAN in self-signed cert; step-ca DNS
UI_HTTPS_PORT=443                  # external HTTPS port
CRL_HTTP_PORT=9080                 # port where clients download the revocation list
STEPCA_CRL_ENABLED=true            # false turns the revocation list off
STEPCA_CRL_URL=                    # list address in certificates, default http://HOST_IP:CRL_HTTP_PORT/1.0/crl
PROVISIONER=admin                  # step-ca provisioner identifier
CA_PASSWORD=<generated>            # step-ca provisioner password
STEP_CA_IMAGE=smallstep/step-ca:0.30.2 # pinned step-ca image
SECRET_KEY=<generated>             # session/CSRF signing key
SESSION_SECURE=true                # secure session cookie over HTTPS
ENABLE_HSTS=false                  # enable only when using a trusted TLS certificate
TRUSTED_PROXIES=                   # IPs or CIDRs of your reverse proxy, if any
PUBLIC_URL=                        # address used in e-mails, default https://HOST_IP:UI_HTTPS_PORT
UPDATE_CHECK=true                  # ask api.github.com about new versions for the admin panel notice
POSTGRES_PASSWORD=<generated>      # database password, change it with rotate-db-password.sh
TZ=UTC                             # container timezone
STEPCA_DEFAULT_TLS_CERT_DURATION=8760h
STEPCA_MAX_TLS_CERT_DURATION=87600h
```

After changing `.env`, recreate the containers:

```bash
sudo docker compose up -d --force-recreate
```

## FAQ

<details>
<summary><b>How do I change the HTTPS port from 443?</b></summary>

Edit `docker-compose.yml`:
```yaml
services:
  step-ui:
    ports:
      - "8443:8443"   # was "443:8443"
```
Then restart: `sudo docker compose up -d --force-recreate step-ui`.
</details>

<details>
<summary><b>How do I back up and restore the data?</b></summary>

Use the admin UI: `Admin -> Backup -> Download backup bundle`.

CLI export is also supported:

```bash
sudo ./install.sh --mode backup --lang en
```

Backups include PostgreSQL, `step-ca-data`, Step-CA UI data/certs/uploads and
`manifest.json` with SHA-256 checksums. Restore is manual by design; follow
[BACKUP_RESTORE.md](BACKUP_RESTORE.md).
</details>

<details>
<summary><b>How do I change the PostgreSQL password?</b></summary>

PostgreSQL remembers the password on the first start, so editing `.env` is not enough: the database keeps the old one. First check that everything is ready:

```bash
sudo bash ./rotate-db-password.sh --check --lang en
```
Then change the password:
```bash
sudo bash ./rotate-db-password.sh --lang en
```
The script generates a random password, saves it in the database and in `.env`, and restarts `step-ui` (the UI is down for up to a minute). If `step-ui` does not come up, the previous password is restored. An update with `install.sh` changes the password by itself when `.env` has one from the project examples.
</details>

<details>
<summary><b>How do clients learn that a certificate is revoked?</b></summary>

`step-ca` publishes a revocation list (CRL) at `http://HOST_IP:9080/1.0/crl` and writes this address into every new certificate. Open port `9080/tcp` for the clients.

- The list is updated right after a revocation, but clients keep a downloaded copy for up to a day.
- Whether a client checks the CRL is up to the client. Browsers often do not, and nginx, OpenVPN and similar software need the check turned on.
- Certificates issued before the CRL was enabled have no list address. Reissue them if revocation matters for them.
- If `HOST_IP` changes, old certificates still point to the previous address. To avoid that, set `STEPCA_CRL_URL` to a DNS name.
- A provisioner with its own certificate template is left alone: add `"crlDistributionPoints"` to it yourself.

`Admin -> CA integrity` shows the state of the list.
</details>

<details>
<summary><b>The installer says the containers run privileged</b></summary>

This happens when Docker runs inside LXC, usually on Proxmox: recent runc versions cannot start an ordinary container there (`open sysctl net.ipv4.ip_unprivileged_port_start: permission denied`). The installer detects this and enables `docker-compose.privileged.yml` to keep the system working.

`privileged` gives a container almost full access to the host, so it is better to fix the cause: update Proxmox and its `lxc-pve` package, or move Docker to a virtual machine. See the [Proxmox forum thread](https://forum.proxmox.com/threads/docker-inside-lxc-net-ipv4-ip_unprivileged_port_start-error.175437/). Then run the update again and the installer switches back to the ordinary mode.

Another error inside LXC is `Could not check if docker-default AppArmor profile was loaded`, or `unable to apply apparmor profile` during a build. Docker tries to load an AppArmor profile, which is forbidden from inside LXC. `privileged` is not needed here, tell Docker that it runs inside a container:
```bash
sudo mkdir -p /etc/systemd/system/docker.service.d
printf '[Service]\nEnvironment=container=lxc\n' | sudo tee /etc/systemd/system/docker.service.d/10-lxc.conf
sudo systemctl daemon-reload && sudo systemctl restart docker
```

If you use `docker compose` without the installer, add this to `.env`:
```env
COMPOSE_FILE=docker-compose.yml:docker-compose.privileged.yml
```
</details>

<details>
<summary><b>How do I reset the admin password?</b></summary>

```bash
sudo docker compose exec postgres psql -U stepui -d stepui -c \
  "UPDATE users SET password_hash = encode(sha256('newpass'::bytea), 'hex'), must_change_password = true WHERE username='admin';"
```
Then log in with `admin` / `newpass`, you will be asked to set your own password.
The legacy SHA-256 reset value is accepted for recovery and is rehashed to bcrypt after login.
</details>

<details>
<summary><b>I lost the phone with 2FA codes. How do I log in?</b></summary>

Enter one of your recovery codes on the login page. The 2FA settings open: turn 2FA off there with one more recovery code and set it up again on the new phone.

If you have no recovery codes, another administrator can reset 2FA in `Admin panel → All users → login → Reset 2FA`. If you are the only administrator, do it on the server:
```bash
sudo docker compose exec postgres psql -U stepui -d stepui -c \
  "UPDATE users SET totp_enabled = false, totp_secret = '', totp_pending_secret = '' WHERE username='admin';"
```
</details>

<details>
<summary><b>How do I turn on the server terminal in the admin panel?</b></summary>

The installer asks about the terminal during installation. If you said no or updated from an older version, run on the server, in the project folder:
```bash
sudo bash ./web-terminal.sh --enable --lang en
```
The terminal cannot be allowed from the browser. After that it opens by itself: the administrator sets up 2FA in the profile, and the terminal is ready in `Admin panel → Server console`. It works as the user who ran `sudo`, choose another one with `--user name`. If there are several administrators, list those who may use it: `--login admin,ivan`. This list replaces the previous one.

To see the state or turn it off:
```bash
sudo bash ./web-terminal.sh --status --lang en
sudo bash ./web-terminal.sh --disable --lang en
```
- Every login needs the password and a new 2FA code. The terminal closes by itself after half an hour without input, after 8 hours, when you log out, and when the user is blocked or their role, password or 2FA changes.
- If another administrator reset the password or 2FA, or the password was changed with a link from an email, the terminal waits for a confirmation. Make sure the account still belongs to the same person and repeat `--enable`. If there are several administrators on the list, name everyone who needs the terminal: `--enable --login admin,ivan`.
- An administrator whose password was issued by somebody else has to replace it first, and a temporary one has to set up 2FA as well. Only then can they be confirmed. The only administrator needs no confirmation after an installation.
- Access is tied to the account. After a reinstallation the terminal is off; after restoring the database from a backup check the list with `--status`.
- If you turned the terminal on in version 1.9.0, repeat `--enable` once. Until then it works only with the 2FA you had at that moment.
- For an installation without questions (`--yes`), turn the terminal on with `--web-terminal on`. With `--web-terminal off` the installer turns it off, during an update too.
- `step-ui` logs in to the server over SSH with a separate key that is accepted only from the container network. If the server's own key has changed, the connection is refused. If you changed it yourself, repeat `--enable`.
- The script installs `tmux`: with it, commands survive a lost connection and a restart of `step-ui`. The next login brings you back to the same window.
- The security log records opening, closing and refusals. Typed commands are not recorded: they may contain passwords.

> The terminal key is kept in the `web-terminal` folder, and the `step-ui` container can read it. Whoever breaks into `step-ui` gets access to the server too. If that is not acceptable, leave the terminal off.
>
> Set up 2FA as soon as you allow the terminal. Until then, anyone who knows the administrator's password can set it up on their own phone and get into the server.
</details>

<details>
<summary><b>The browser warns about a self-signed certificate. How do I use my own?</b></summary>

Replace `step-ui-go/ssl/server.crt` and `server.key` with your own cert + key (e.g. from Let's Encrypt or your internal CA), then restart `step-ui`. Make sure the cert covers your `HOST_IP` or hostname.
</details>

<details>
<summary><b>Can I run this behind Cloudflare / Caddy / nginx?</b></summary>

Yes. Point your reverse proxy at `step-ui:8443` (HTTPS upstream) or change step-ui to plain HTTP and put TLS termination on the proxy. Set `X-Forwarded-Proto: https` so step-ui generates correct URLs.

Set `TRUSTED_PROXIES` to your proxy's address (comma-separated IPs or CIDRs). Without it step-ui ignores `X-Forwarded-For`, sees every user under the proxy's address, and a failed-login block hits everyone at once.

The server terminal needs WebSocket. Caddy and Cloudflare pass it through by themselves, for nginx add:
```nginx
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
proxy_set_header Host $http_host;
```
</details>

<details>
<summary><b>How do I update to a new version?</b></summary>

```bash
sudo ./install.sh --mode update --lang en
```
The update mode creates a backup first, keeps existing Docker volumes, optionally checks out a selected tag, and runs migrations automatically on startup. Always check the [release notes](https://github.com/UncleFi1/step-ca-ui/releases) first — major versions may have breaking changes.

**If you issued Let's Encrypt certificates with version 1.7.0 or older:** they are stored inside the container and are lost when it is recreated. Copy them before the update:
```bash
sudo docker cp step-ui:/opt/step-ui/le-certs ./le-certs-old
```
After the update put them into the new volume, then delete the copy — it contains private keys:
```bash
sudo docker cp ./le-certs-old/. step-ui:/opt/step-ui/le-certs/
```
</details>

<details>
<summary><b>How do I turn on automatic updates?</b></summary>

The installer offers it. To turn it on later:
```bash
sudo bash ./auto-update.sh --enable --lang en
```
Every night between 3:30 and 4:30 the server checks the latest release on GitHub. If it is newer, the script makes a backup, builds the new version and restarts the containers: the UI is down for up to a minute. If the new version does not start, the previous one is restored and the admin panel shows the reason. The script does not try that version again until you run it yourself:
```bash
sudo bash ./auto-update.sh --now --lang en
```
To see the state or turn it off:
```bash
sudo bash ./auto-update.sh --status --lang en
sudo bash ./auto-update.sh --disable --lang en
```
- The project must be installed with `git clone`, its files must be unchanged, and the server needs systemd.
- Versions with another first number (1.x → 2.x) are never installed automatically, you only get a notice.
- The three latest automatic backups `backups/auto-*` are kept; the script does not touch other backups.
- Log: `journalctl -u step-ca-ui-update`.

> Automatic updates mean trusting the repository: whoever can publish a release there can run code on your CA server. If that is not acceptable, keep only the notice and update by hand.
</details>

## Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you'd like to change.

```bash
git clone https://github.com/UncleFi1/step-ca-ui.git
cd step-ca-ui/step-ui-go
go mod download
go run .  # requires running postgres + step-ca
```

When submitting:
- Run `gofmt -w .` and `go vet ./...`
- Update relevant tests
- Keep commits focused and descriptive

## Project structure

```
.
├── docker-compose.yml         # 3 services: postgres, step-ca, step-ui
├── .env.example               # configuration template
├── docker-compose.privileged.yml # fallback for Docker inside LXC
├── install.sh                 # one-shot installer
├── auto-update.sh             # automatic updates
├── web-terminal.sh            # turns on the server terminal in the admin panel
├── rotate-db-password.sh      # changes the PostgreSQL password
├── LICENSE                    # GPL-3.0
├── README.md                  # this file (English)
├── README.ru.md               # Russian translation
└── step-ui-go/
    ├── main.go                # entry point, router setup
    ├── config/                # env-based config loader
    ├── db/                    # all SQL queries
    ├── handlers/              # HTTP handlers (one file per area)
    ├── middleware/            # auth, security headers, CSRF
    ├── models/                # data structs
    ├── security/              # password hashing, rate limiting, CSRF
    ├── templates/             # HTML templates (Go html/template)
    ├── static/                # CSS, JS, favicon, images
    ├── Dockerfile             # multi-stage Alpine build
    └── entrypoint.sh          # waits for deps, generates SSL, starts app
```

## License

This project is licensed under the **GNU General Public License v3.0** — see the [LICENSE](LICENSE) file for details.

In short: you can use, modify, and distribute this software, but any derivative work must also be released under GPLv3.
