<div align="center">

# Step-CA UI

**Self-hosted web interface for [Smallstep step-ca](https://smallstep.com/docs/step-ca/) — manage your private PKI from a browser.**

[![Latest release](https://img.shields.io/github/v/release/UncleFi1/step-ca-ui?label=release&color=success)](https://github.com/UncleFi1/step-ca-ui/releases/latest)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Made with Go](https://img.shields.io/badge/Made%20with-Go%201.22-00ADD8.svg)](https://go.dev)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED.svg)](https://docs.docker.com/compose/)

🇬🇧 **English** · [🇷🇺 Русский](README.ru.md)

[Quick start](#quick-start) · [Features](#features) · [Security](#security) · [Configuration](#configuration) · [FAQ](#faq)

</div>

[![List of certificates](docs/screenshots/certificates.png)](docs/screenshots/certificates.png)

Issue, revoke and track certificates of your own certificate authority without the command line. Everything runs on your server in three Docker containers, there is no cloud and no telemetry.

> **The web interface is in Russian only.** The installer and the server scripts speak Russian and English.

<table>
<tr>
<td width="33%"><a href="docs/screenshots/home.png"><img src="docs/screenshots/home.png" alt="Main page"></a></td>
<td width="33%"><a href="docs/screenshots/issue.png"><img src="docs/screenshots/issue.png" alt="Issuing a certificate"></a></td>
<td width="33%"><a href="docs/screenshots/terminal.png"><img src="docs/screenshots/terminal.png" alt="Server terminal"></a></td>
</tr>
<tr>
<td align="center">Main page</td>
<td align="center">Issuing a certificate</td>
<td align="center">Server terminal</td>
</tr>
</table>

## What's new

- **1.10** — certificates for Windows servers and PCs: a machine gets its certificate itself, puts it into Remote Desktop and IIS, and renews it.
- **1.9** — a terminal of the server in the admin panel, 2FA required by role and reset by an administrator. Since 1.9.1 a terminal that you allowed on the server is ready right after 2FA is set up.
- **1.8** — a notice about a new version in the admin panel and automatic nightly updates with a backup and a rollback.
- **1.7.1** — security fixes, working revocation with a revocation list (CRL), your own password at first login, containers without privileged mode.

**If your version is older than 1.7.1, please update.** If you use Let's Encrypt, first read "How do I update to a new version?" in the [FAQ](#faq): it tells how to keep those certificates.

All versions are on the [releases page](https://github.com/UncleFi1/step-ca-ui/releases).

## Features

**Certificates**

- **Issue, reissue, revoke, import.** Templates for servers, internal services, wildcard names and clients; EC P-256/P-384 and RSA 2048/4096 keys; from 1 month to 10 years.
- **Search and details.** Filters by state and key type, SANs, fingerprints, a check of the key and the chain, ready configuration fragments for nginx, Apache and Traefik.
- **Windows machines.** Servers and PCs of your domain get a certificate themselves, put it into Remote Desktop and IIS, and renew it. The private key never leaves the machine. [How to set it up](#faq).
- **Revocation list (CRL).** Updated right after a revocation, its address is written into every certificate you issue.
- **Let's Encrypt.** Public certificates next to your own ones: HTTP-01 or DNS-01 with Cloudflare (needed for wildcard names), renewed automatically 30 days before they expire.
- **History.** Who issued, reissued, revoked or imported a certificate, and when.

**Users**

- **Three roles** — `viewer`, `manager` and `admin`, see [Roles](#roles).
- **Temporary users.** The account stops working by itself: the term is from 30 minutes to 30 days or until the date you choose.
- **2FA** with an authenticator app and recovery codes. It can be required starting from a chosen role.
- **Password reset by e-mail**, if an SMTP server is set up and the user has entered an e-mail in the profile.
- **Four themes** — dark, light, blue and automatic. Works on narrow screens too.

**Server**

- **Server terminal.** A real command line of your server in the browser. It is off until you allow it on the server itself, and every login needs the password and a 2FA code. The same page has ready-made checks of the `step-ui` container, they work without the terminal.
- **Updates.** The admin panel tells about a new version. If you wish, the server installs it at night, makes a backup first and returns the previous version if the new one does not start.
- **Backup** of the database, the CA and the certificates from the admin panel or the command line.
- **CA integrity check.** Whether step-ca responds, the root/intermediate chain, certificate lifetimes, the password, the revocation list.
- **Webhook notifications.** Failed issue, renewal or revocation, an IP address blocked after wrong passwords, certificates of your CA that expire soon.

## Quick Start

```bash
git clone https://github.com/UncleFi1/step-ca-ui.git
cd step-ca-ui
sudo ./install.sh --lang en
```

The installer:
1. Installs Docker if it is missing
2. Finds the IP address of the server and asks you to confirm it, the HTTPS port and the provisioner name
3. Generates passwords and saves them in `.env` and `credentials.txt`, which only their owner can read
4. Builds and starts the containers
5. Asks whether to turn on nightly updates and the server terminal (Enter means yes)
6. Prints the address, login and password. At the first login you replace this password with your own

To update later:

```bash
sudo ./install.sh --mode update --lang en
```

The script makes a backup, switches to the release you choose (the latest by default), rebuilds the images and restarts the containers. Your data and the settings in `.env` are kept.

## Requirements

- **A Linux server with an x86-64 processor.** ARM, including Raspberry Pi, is not supported: the image contains an x86-64 build of the `step` program.
- **Ubuntu, Debian, CentOS, RHEL, Rocky, AlmaLinux or Fedora.** Docker is installed with the official [get.docker.com](https://get.docker.com) script. If it does not support your system, install Docker 20.10+ with the Compose plugin yourself first.
- **1 vCPU, 1 GB of RAM and 5 GB of disk** as a minimum, 2 vCPU, 2 GB and 20 GB are better. These are estimates, not test results.

| Port | What for |
|------|----------|
| `443/tcp`  | Web interface. If it is busy, the installer suggests another one |
| `9080/tcp` | Revocation list for clients, plain HTTP. If it is busy, the installer takes the next free one |
| `9443/tcp` | step-ca API. It must be free |

Docker opens these ports itself, and `ufw` on the server does not block them. To close port 9443 when clients do not need the API, use a firewall in front of the server.

## Architecture

```
                          ┌────────────┐
   Browser  ─── HTTPS ───►│  step-ui   │  Go web app
                          │            │
                          └──┬─────┬───┘
                             │     │
                  SQL ◄──────┘     └──────► HTTPS API
                             │     │
                          ┌──▼──┐ ┌▼──────────┐
                          │ pg  │ │ step-ca   │
                          │ 16  │ │ (PKI)     │
                          └─────┘ └───────────┘

   server port 443   →  step-ui, port 8443 in the container
   server port 9443  →  step-ca, API
   server port 9080  →  step-ca, only the revocation list (CRL)
```

| Part | Technology |
|------|------------|
| Backend | Go 1.22, [chi](https://github.com/go-chi/chi) router |
| Frontend | HTML rendered on the server and plain JavaScript, no build step, nothing is loaded from other sites |
| Database | PostgreSQL 16 |
| CA | [smallstep/step-ca](https://hub.docker.com/r/smallstep/step-ca) |

## Roles

|                                                              | viewer | manager | admin |
|--------------------------------------------------------------|--------|---------|-------|
| View certificates, history and provisioners                  | ✅     | ✅      | ✅    |
| Issue, reissue, import                                       | ❌     | ✅      | ✅    |
| Windows machines: add, download the script                   | ❌     | ✅      | ✅    |
| Download certificates and **private keys**                   | ❌     | ✅      | ✅    |
| Let's Encrypt: certificates and settings                     | ❌     | ✅      | ✅    |
| Revoke certificates, disconnect machines, download CA files  | ❌     | ❌      | ✅    |
| Users, security log, backup, notifications, server console   | ❌     | ❌      | ✅    |

**Temporary users** can have any role. The account is blocked within a minute after its term ends.

## Security

- **Your own password at first login.** With a password from the installer or an administrator only the page to change it opens. Temporary viewers and managers are the exception: they keep the issued password until the end of the term.
- **Strong passwords.** At least 12 characters with an uppercase and a lowercase letter, a digit and a symbol, without the login. A common word with digits, such as `Password2026!`, is refused. Stored as bcrypt hashes.
- **Protection against guessing.** 5 failed logins within 5 minutes block the IP address for 15 minutes. Wrong 2FA codes count too, and there is also a limit for each user, whatever the address.
- **Changes work at once.** Blocking a user or changing a role, password or 2FA also takes effect in open sessions. A session ends after 8 hours without activity.
- **Security log.** Logins and failed attempts with the IP address, administrator actions, downloads of private keys and backups. Records stay after the user is deleted.
- **Web protection.** CSRF tokens, Content-Security-Policy and other security headers, optional HSTS, TLS 1.2 or newer. At the first start a self-signed certificate is created, you can [use your own](#faq).
- **No privileged mode.** Containers run with ordinary Docker permissions. If Docker inside LXC cannot start them this way, the installer turns privileged mode on and says so.

> 🔒 **For production:** let only those who need it reach the UI, through a VPN or a firewall in front of the server (`ufw` does not block ports of Docker). The `step-ui` container can read the CA data including its keys. Make backups with `sudo ./install.sh --mode backup --lang en` and keep a copy in a safe place away from the server: they contain private keys and are not encrypted.

## Configuration

Startup settings are in `.env`, the installer creates it. Mail, webhook, Let's Encrypt and mandatory 2FA are set up in the web interface.

| Variable | Default | Meaning |
|----------|---------|---------|
| `HOST_IP` | asked by the installer | IP address of the server, not a name: the UI certificate, the revocation list, links in e-mails. For a DNS name use `PUBLIC_URL` and `STEPCA_CRL_URL` |
| `UI_HTTPS_PORT` | `443` | Port of the web interface |
| `PUBLIC_URL` | `https://HOST_IP:UI_HTTPS_PORT` | Address for links in e-mails, for example behind a reverse proxy |
| `TRUSTED_PROXIES` | empty | IP addresses or subnets of your reverse proxy, separated by commas |
| `CRL_HTTP_PORT` | `9080` | Port where clients download the revocation list |
| `STEPCA_CRL_ENABLED` | `true` | `false` turns the revocation list off |
| `STEPCA_CRL_URL` | `http://HOST_IP:CRL_HTTP_PORT/1.0/crl` | Address of the revocation list written into certificates |
| `STEPCA_DEFAULT_TLS_CERT_DURATION` | `8760h` (1 year) | Lifetime when a request to step-ca does not set it. In the UI you choose the lifetime yourself |
| `STEPCA_MAX_TLS_CERT_DURATION` | `87600h` (10 years) | Longest allowed lifetime |
| `UPDATE_CHECK` | `true` | Ask GitHub about new versions every 6 hours |
| `SESSION_SECURE` | `true` | Send the session cookie only over HTTPS |
| `ENABLE_HSTS` | `false` | Turn on only with a trusted TLS certificate |
| `TZ` | time zone of the server | Time zone of the containers |
| `STEP_CA_IMAGE` | `smallstep/step-ca:0.30.2` | Version of step-ca |
| `SECRET_KEY` | generated | Key that signs sessions |
| `POSTGRES_PASSWORD` | generated | Database password, change it only with `rotate-db-password.sh` |
| `CA_PASSWORD`, `PROVISIONER` | generated, `admin` | Password and provisioner of the CA. Set once at installation, do not change them later |
| `STEPUI_ADMIN_PASSWORD` | generated | Password of the first administrator, used only at the first start |

After changing `.env`, apply the settings:

```bash
sudo docker compose up -d
```

Do not write a comment after a value on the same line: the scripts read it as part of the value.

## FAQ

<details>
<summary><b>How do I change the HTTPS port from 443?</b></summary>

Set the port in `.env`:
```env
UI_HTTPS_PORT=8443
```
Then apply it: `sudo docker compose up -d step-ui`. If `PUBLIC_URL` is set, change the port there too. Windows machines remember the previous port: add them to the list again and run a new script.

Do not edit `docker-compose.yml`: automatic updates stop when project files are changed.
</details>

<details>
<summary><b>How do I back up and restore the data?</b></summary>

In the browser: `Админ-панель → Бэкап → Скачать backup bundle` (Admin panel → Backup → Download backup bundle). On the server:

```bash
sudo ./install.sh --mode backup --lang en
```

Both backups contain the database, the CA data and keys, issued certificates, Let's Encrypt certificates and `manifest.json` with SHA-256 checksums. The one made on the server also has `.env`, the project files and the TLS certificate of the UI, and is saved in `backups/manual-*`. The one from the browser does not have them, so keep a copy of `.env` separately.

A backup contains private keys and is not encrypted: keep it as a secret. Restoring is done by hand, follow [BACKUP_RESTORE.md](BACKUP_RESTORE.md).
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

`step-ca` publishes a revocation list (CRL) at `http://HOST_IP:9080/1.0/crl`, and this address is written into every new certificate issued in the UI. Open this port for the clients. If 9080 was busy during installation, the real port is in `.env`, in `CRL_HTTP_PORT`.

- The list is updated right after a revocation, but clients keep a downloaded copy for up to a day.
- Whether a client checks the CRL is up to the client. Browsers often do not, and nginx, OpenVPN and similar software need the check turned on.
- Certificates issued before the CRL was enabled have no list address. Reissue them if revocation matters for them.
- If `HOST_IP` changes, old certificates still point to the previous address. To avoid that, set `STEPCA_CRL_URL` to a DNS name.
- Other provisioners of step-ca, and a provisioner with its own certificate template, are left alone: add `"crlDistributionPoints"` to their templates yourself.

`Админ-панель → CA integrity` (Admin panel → CA integrity) shows the state of the list.
</details>

<details>
<summary><b>How do I give certificates to Windows servers and PCs?</b></summary>

1. **Check the address.** The machines remember the address from `PUBLIC_URL` or, if it is not set, `https://HOST_IP:UI_HTTPS_PORT`. The address you open the UI at does not matter; the right one is shown next to the download button. If the IP address of the server may change, first set DNS names in `.env`: `PUBLIC_URL` for the UI and `STEPCA_CRL_URL` for the revocation list.
2. **Make the domain trust your CA.** Download the root certificate in the admin panel and run this once as an enterprise administrator: `certutil -dspublish -f home-ca-root.crt RootCA`. Computers of the domain get it with group policy. Without it whoever connects to a machine still sees the warning.
3. **Add the machines** on the page `Сертификаты → Машины с Windows` (Certificates → Windows machines): full names as in the domain, and after a semicolon other names and addresses people use to connect.
4. **Download the archive, unpack it and run the script** on the machines as an administrator: on all of them at once with `Invoke-Command` or on each one separately. The page has ready commands.

The script creates the key on the machine itself, installs the certificate, puts it into Remote Desktop and, if you choose so, into IIS, and adds a daily task. The task renews the certificate when a third of its lifetime is left and reports errors to the same page.

- You need Windows 10, Windows Server 2016 or newer, and the machines must reach the port of the UI. Clients that check revocation also need the port of the revocation list (9080).
- The script does not work on a domain controller: a new certificate in its store could replace the LDAPS certificate.
- A valid certificate of another CA, for example a purchased one, is not replaced; the script reports it. A certificate of your own CA is replaced only if the machine has all its names on the list.
- The archive contains an access code: while it is valid, it can be used to get the certificate of any machine on that list that has not got its own yet. Do not put the archive into shared folders, and delete it after the installation.
- If group policy allows only signed scripts, the installation stops with a message: the daily task would not run under such a policy.
- To give a machine more names, add it to the list again: the previous names and settings stay. The button «Изменить» (Edit) changes the rest. A working machine gets new names and settings itself within a day, and a new certificate lifetime applies from the next renewal.
- If the address or the port of the UI changes, add the machines to the list again and run a new script: they remember the previous address. This is not needed if only the IP address changed, `PUBLIC_URL` has a DNS name and the certificate of the UI is still the same.
- If you replace the certificate of the UI, Windows must trust the new one. Otherwise run a new script too.
- The button «Отключить» (Disconnect) revokes the certificate of a machine. To remove everything from the machine too, run this on it as an administrator:
  ```powershell
  Unregister-ScheduledTask -TaskName 'Step-CA UI' -Confirm:$false
  Remove-Item "$env:ProgramFiles\Step-CA UI" -Recurse
  ```
  Delete the certificate in `certlm.msc`, section Personal, after you give the services another one.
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
The command writes a SHA-256 hash only for recovery: after you log in, the password is stored as bcrypt again.
</details>

<details>
<summary><b>I lost the phone with 2FA codes. How do I log in?</b></summary>

Enter one of your recovery codes on the login page. The 2FA settings open: turn 2FA off there with one more recovery code and set it up again on the new phone.

If you have no recovery codes, another administrator can reset 2FA in `Админ-панель → Все пользователи → login → Сбросить 2FA` (Admin panel → All users → login → Reset 2FA). If you are the only administrator, do it on the server:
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
The terminal cannot be allowed from the browser. After that it opens by itself: the administrator sets up 2FA in the profile, and the terminal is ready in `Админ-панель → Консоль сервера` (Admin panel → Server console). It works as the user who ran `sudo`, choose another one with `--user name`. If there are several administrators, list those who may use it: `--login admin,ivan`. This list replaces the previous one.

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

Copy your certificate (together with the intermediate ones, in one file) and its key without a password into the container, then restart the container:
```bash
sudo docker cp server.crt step-ui:/opt/step-ui/ssl/server.crt
sudo docker cp server.key step-ui:/opt/step-ui/ssl/server.key
sudo docker compose restart step-ui
```
The files are kept in a Docker volume and survive updates. The certificate must cover the address you open the UI at. If you give certificates to Windows machines, they must trust it too.
</details>

<details>
<summary><b>The server IP address has changed. What should I do?</b></summary>

Write the new address to `HOST_IP` in `.env` (and to `PUBLIC_URL` if it is set) and create a new certificate for the UI:
```bash
sudo docker compose exec step-ui rm /opt/step-ui/ssl/server.crt
sudo docker compose up -d
sudo docker compose restart step-ui
```
If you installed your own certificate, do not delete it, replace it when needed. Certificates issued earlier still contain the previous address of the revocation list.

Windows machines remember the previous address and the previous certificate of the UI. After these steps add them to the list again and run a new script.

If clients use the step-ca API on port 9443 by IP address, also add the new address to `dnsNames` in the file `/home/step/config/ca.json` of the `step-ca` container and run `sudo docker compose restart step-ca`.
</details>

<details>
<summary><b>How do I get a Let's Encrypt certificate?</b></summary>

Set the e-mail and the way to check the domain in `Настройки LE` (LE settings), then issue the certificate in the same menu section.

- **DNS-01 with Cloudflare** needs an API token with the rights Zone — DNS — Edit and Zone — Zone — Read. It works for wildcard names and for servers that are not reachable from the internet.
- **HTTP-01** needs port 80 that is reachable from the internet. By default it is not published.

To publish port 80, create `docker-compose.override.yml` next to `docker-compose.yml`:
```yaml
services:
  step-ui:
    ports:
      - "80:80"
```
Then run `sudo docker compose up -d step-ui`. If `.env` has a `COMPOSE_FILE` line, add this file to it. During an update by hand the installer notices the new file and asks whether to continue: answer `y`. If you just press Enter, the version does not change.
</details>

<details>
<summary><b>Can I run this behind Cloudflare / Caddy / nginx?</b></summary>

Yes. A proxy on the server itself needs port 443, which step-ui takes by default: first give step-ui another port, for example `UI_HTTPS_PORT=8443` in `.env`, and point the proxy at `https://HOST_IP:8443`. If the proxy runs in a container, connect it to the `step-network` network and use `https://step-ui:8443`. step-ui always answers over HTTPS, by default with a self-signed certificate, so the proxy has to accept it.

In `.env` set:
- `PUBLIC_URL` — the address users open, for example `https://ca.example.com`. Links in e-mails are built from it.
- `TRUSTED_PROXIES` — the address under which step-ui sees the proxy (IPs or subnets separated by commas). It is not `127.0.0.1`: log in through the proxy and look at the address in `Админ-панель → Журнал безопасности` (Admin panel → Security log). Without this setting step-ui ignores `X-Forwarded-For`, sees every user under the proxy's address, and a block after failed logins hits everyone at once.

Then apply the settings: `sudo docker compose up -d step-ui`.

The server terminal needs WebSocket. Caddy and Cloudflare pass everything through by themselves, for nginx add:
```nginx
proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```
</details>

<details>
<summary><b>How do I update to a new version?</b></summary>

```bash
sudo ./install.sh --mode update --lang en
```
The script makes a backup, switches to the release you choose (the latest by default) and restarts the containers. Data stays in Docker volumes, the database is updated at startup. To choose a version without a question, add `--version v1.10.0` (if version 1.8.0 or newer is already installed). Read the [release notes](https://github.com/UncleFi1/step-ca-ui/releases) first.

If the new version does not start, this mode only reports it. The previous version is returned by itself only during an [automatic update](#faq).

**If you update from version 1.7.0 or older,** the installer says that there are local changes and asks whether to continue. Answer `y`: if you press Enter, the update stops. When it finishes, run the same command once more, because the old installer does not know all the settings of the new version.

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
- The project must be installed with `git clone`, its files must be unchanged, and the server needs systemd and at least 2 GB of free disk space.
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
go test ./...
```

The tests need neither PostgreSQL nor step-ca. To see a change in the browser, install the project once with `sudo ./install.sh`, then rebuild the container from the project folder after each change: `sudo docker compose up -d --build step-ui`.

When submitting:
- Run `gofmt -w .`, `go vet ./...` and `go test ./...`
- Update relevant tests
- Keep commits focused and descriptive

## Project structure

```
.
├── install.sh                 # installation, update, backup
├── auto-update.sh             # automatic updates
├── web-terminal.sh            # allows the server terminal in the admin panel
├── rotate-db-password.sh      # changes the PostgreSQL password
├── step-ca-bootstrap.sh       # certificate lifetimes and revocation list of step-ca
├── docker-compose.yml         # 3 services: postgres, step-ca, step-ui
├── docker-compose.privileged.yml # fallback for Docker inside LXC
├── .env.example               # configuration template
├── BACKUP_RESTORE.md          # how to restore from a backup
├── docs/screenshots/          # pictures for this page
└── step-ui-go/
    ├── main.go                # entry point, routes
    ├── config/                # settings from the environment
    ├── db/                    # database schema and queries
    ├── handlers/              # pages and actions, CSRF check
    ├── le/                    # Let's Encrypt
    ├── middleware/            # sessions, roles, security headers
    ├── models/                # data structs
    ├── security/              # password hashing and rules, login limits
    ├── templates/             # HTML templates and scripts for Windows
    ├── static/                # CSS, JS, xterm.js for the terminal
    ├── Dockerfile
    └── entrypoint.sh          # waits for the database and the CA, creates the TLS certificate
```

## License

[GNU General Public License v3.0](LICENSE). In short: you can use, modify and distribute this software. If you pass a modified version to others, it must also be under GPLv3, with its source code.
