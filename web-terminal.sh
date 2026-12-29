#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Step-CA UI — терминал сервера в админ-панели / server terminal in the admin panel
#
#   sudo bash ./web-terminal.sh --enable [--login admin] [--user root]
#   sudo bash ./web-terminal.sh --disable
#   sudo bash ./web-terminal.sh --status
#
#   --login  логины администраторов интерфейса через запятую, кому можно открыть терминал.
#            У каждого должна быть включена 2FA. Если администратор один, можно не указывать.
#   --user   пользователь сервера, под которым откроется терминал. По умолчанию тот, кто
#            запустил sudo, или root.
#
# После повторной настройки 2FA запустите --enable ещё раз: доступ привязан к ней. Обновление
# вызывает --refresh, он сохраняет прежний выбор и никому нового доступа не даёт.
#
# Скрипт создаёт отдельный ключ SSH и разрешает вход с ним только из сети контейнеров.
# Интерфейс читает папку web-terminal и ничего в ней изменить не может: ни включить
# терминал, ни добавить себе доступ.
# ──────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

DIR=web-terminal
KEY_MARK=step-ca-ui-terminal
SCRIPT_LANG=ru

say() { if [[ "$SCRIPT_LANG" == en ]]; then echo "$2"; else echo "$1"; fi; }
die() { say "Ошибка: $1" "Error: $2" >&2; exit 1; }

saved() { if [[ -f "$DIR/config" ]]; then sed -n "s/^$1=//p" "$DIR/config"; fi; }
env_value() { if [[ -f .env ]]; then sed -n "s/^$1=//p" .env | tail -n 1 | tr -d "\"'\r"; fi; }

# Команда от имени пользователя терминала: root не должен писать в чужую домашнюю папку.
as_user() {
  local user="$1" home
  shift
  home="$(getent passwd "$user" | cut -d: -f6)"
  if [[ "$(id -u "$user")" == 0 ]]; then env HOME="$home" "$@"; else runuser -u "$user" -- env HOME="$home" "$@"; fi
}

# Заменяет нашу строку в authorized_keys, остальные ключи не трогает. $2 пусто — убрать.
set_key() {
  as_user "$1" LINE="$2" MARK="$KEY_MARK" bash -c '
    set -e
    umask 077
    mkdir -p "$HOME/.ssh"
    file="$(readlink -f "$HOME/.ssh/authorized_keys")"
    [ -e "$file" ] || : > "$file"
    new="$(mktemp "$file.XXXXXX")"
    trap "rm -f \"$new\"" EXIT
    grep -v " $MARK\$" "$file" > "$new" || [ $? = 1 ]
    if [ -n "$LINE" ]; then printf "%s\n" "$LINE" >> "$new"; fi
    # Потерять чужие ключи — значит закрыть владельцу вход на сервер.
    [ "$(grep -vc " $MARK\$" "$file" || true)" = "$(grep -vc " $MARK\$" "$new" || true)" ]
    chmod --reference="$file" "$new" 2>/dev/null || true
    mv -f "$new" "$file"
  '
}

# Кому можно, по логинам: номер, который нельзя занять заново, и отпечаток секрета 2FA.
ui_users() {
  local logins="$1" login row ids=""
  if [[ -z "$logins" ]]; then
    logins="$(sql <<<"SELECT username FROM users WHERE role='admin' AND is_active" | paste -sd, -)"
    [[ -n "$logins" ]] || die "база не ответила или в ней нет администраторов" "the database did not answer or has no administrators"
    [[ "$logins" != *,* ]] || die "администраторов несколько ($logins), укажите, кому можно: --login логин" "there are several administrators ($logins), tell who is allowed: --login name"
  fi
  while IFS= read -r login; do
    [[ -n "$login" ]] || continue
    row="$(sql -v login="$login" <<<"SELECT id || ':' || left(encode(sha256(totp_secret::bytea), 'hex'), 16), totp_enabled FROM users WHERE username = :'login' AND role='admin' AND is_active")"
    [[ -n "$row" ]] || die "нет активного администратора «$login»" "there is no active administrator \"$login\""
    [[ "$row" == *'|t' ]] || die "у «$login» выключена 2FA. Включите её в профиле и повторите" "\"$login\" has no 2FA. Turn it on in the profile and try again"
    ids+="${ids:+,}${row%|*}"
  done < <(tr ',' '\n' <<<"$logins")
  [[ -n "$ids" ]] || die "не указан ни один логин" "no logins are given"
  echo "$ids"
}

saved_logins() {
  local ids
  ids="$(saved ui_users | sed 's/:[^,]*//g' | tr -cd '0-9,')"
  if [[ -n "$ids" ]]; then sql <<<"SELECT username FROM users WHERE id IN ($ids) ORDER BY id"; fi
}

sql() { docker exec -i postgres psql -X -At -v ON_ERROR_STOP=1 -U stepui -d stepui "$@"; }

ensure_tmux() {
  command -v tmux >/dev/null 2>&1 && return 0
  say "Устанавливаю tmux: с ним команды в терминале не обрываются вместе со связью" \
    "Installing tmux: it keeps commands running when the connection is lost"
  if command -v apt-get >/dev/null 2>&1; then
    # Без NEEDRESTART_SUSPEND установка может перезапустить службы, в том числе Docker.
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
    apt-get install -y -qq -o DPkg::Lock::Timeout=60 tmux >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq tmux >/dev/null; } || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q tmux || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q tmux || true
  fi
  command -v tmux >/dev/null 2>&1 || die "не удалось установить tmux, поставьте его вручную" "cannot install tmux, install it yourself"
}

check() { docker exec step-ui /opt/step-ui/step-ui check-terminal </dev/null 2>&1; }

write_config() { # адрес
  local tmp
  tmp="$(mktemp "$DIR/.config.XXXXXX")"
  printf 'address=%s\nuser=%s\nhost=%s\nui_users=%s\nhost_key=%s\nproject=%s\n' \
    "$1" "$SERVER_USER" "$(hostname)" "$IDS" "$HOST_KEY" "$PROJECT_DIR" > "$tmp"
  mv -f "$tmp" "$DIR/config"
}

enable_terminal() {
  local file port network gateway subnets address answer="" was=0 before
  [[ -f "$DIR/config" ]] && was=1
  before="$(saved address)"

  [[ "$(docker inspect -f '{{.State.Running}}' step-ui 2>/dev/null || true)" == true ]] \
    || die "контейнер step-ui не запущен" "the step-ui container is not running"
  docker inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' step-ui | grep -qx /opt/step-ui/web-terminal \
    || die "контейнер step-ui старой версии, сначала обновитесь: sudo ./install.sh --mode update" "the step-ui container is old, update first: sudo ./install.sh --mode update"

  SERVER_USER="${SERVER_USER:-$(saved user)}"
  SERVER_USER="${SERVER_USER:-${SUDO_USER:-root}}"
  id "$SERVER_USER" >/dev/null 2>&1 || die "на сервере нет пользователя «$SERVER_USER»" "there is no user \"$SERVER_USER\" on the server"
  if [[ "$REFRESH" == 1 ]]; then
    IDS="$(saved ui_users)"
  else
    [[ -n "$LOGINS" ]] || LOGINS="$(saved_logins | paste -sd, -)"
    IDS="$(ui_users "$LOGINS")"
  fi

  HOST_KEY=""
  for file in "$SSH_DIR"/ssh_host_{ed25519,ecdsa,rsa}_key.pub; do
    if [[ -f "$file" ]]; then HOST_KEY="$(cut -d' ' -f1,2 "$file")"; break; fi
  done
  [[ -n "$HOST_KEY" ]] || die "на сервере не найден SSH" "SSH is not found on the server"
  port="$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }' || true)"
  read -r network gateway < <(docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.Gateway}}{{"\n"}}{{end}}' step-ui) || true
  subnets="$(docker network inspect -f '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' "$network" | sed '/^$/d' | paste -sd, -)"
  [[ -n "$gateway" && -n "$subnets" ]] || die "не удалось узнать сеть контейнеров" "cannot find out the container network"
  ensure_tmux

  chmod 700 "$DIR"
  [[ -f "$DIR/id_ed25519" ]] || ssh-keygen -q -t ed25519 -N '' -C "$KEY_MARK" -f "$DIR/id_ed25519"
  if [[ "$was" == 1 && "$(saved user)" != "$SERVER_USER" ]]; then
    set_key "$(saved user)" "" || die "не удалось убрать ключ у прежнего пользователя $(saved user)" "cannot remove the key from the previous user $(saved user)"
  fi
  set_key "$SERVER_USER" "restrict,pty,from=\"$subnets\" $(cut -d' ' -f1,2 "$DIR/id_ed25519.pub") $KEY_MARK" \
    || die "не удалось записать ключ пользователю $SERVER_USER" "cannot save the key for $SERVER_USER"

  # Обычно SSH слушает и адрес шлюза Docker. Если нет, пробуем адрес самого сервера.
  for address in "$gateway" "$(env_value HOST_IP)"; do
    [[ -n "$address" ]] || continue
    write_config "$address:${port:-22}"
    if answer="$(check)"; then
      say "Терминал включён: Админ-панель → Консоль сервера, вход под $SERVER_USER" "The terminal is on: Admin panel → Server console, as $SERVER_USER"
      return 0
    fi
  done
  if [[ "$was" == 1 ]]; then write_config "$before"; else remove_all; fi
  echo "$answer" >&2
  die "step-ui не смог войти на сервер по SSH. Проверьте файрвол и настройки sshd (PermitRootLogin, AllowUsers)" \
    "step-ui could not log in to the server over SSH. Check the firewall and sshd settings (PermitRootLogin, AllowUsers)"
}

remove_all() {
  local user="${SERVER_USER:-$(saved user)}"
  rm -f "$DIR/config"
  if [[ -n "$user" ]] && id "$user" >/dev/null 2>&1; then
    set_key "$user" "" || die "не удалось убрать ключ из authorized_keys пользователя $user, удалите строку $KEY_MARK вручную" \
      "cannot remove the key from authorized_keys of $user, delete the $KEY_MARK line yourself"
  fi
  rm -f "$DIR/id_ed25519" "$DIR/id_ed25519.pub"
}

show_status() {
  local answer
  if [[ ! -f "$DIR/config" ]]; then
    say "Терминал выключен" "The terminal is off"
    return 0
  fi
  say "Терминал включён, вход под $(saved user)" "The terminal is on, as $(saved user)"
  say "Кому можно:" "Who is allowed:"
  saved_logins | sed 's/^/  /' || true
  if answer="$(check)"; then
    say "Вход на сервер работает" "Logging in to the server works"
  else
    echo "$answer" >&2
    die "вход на сервер не работает, повторите: sudo bash ./web-terminal.sh --enable" "logging in does not work, run again: sudo bash ./web-terminal.sh --enable"
  fi
}

main() {
  local action=""
  LOGINS="" SERVER_USER="" IDS="" REFRESH=0 SSH_DIR="${SSH_DIR:-/etc/ssh}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --enable|--disable|--status|--refresh) action="${1#--}"; shift ;;
      --login) LOGINS="${2:-}"; shift 2 ;;
      --user) SERVER_USER="${2:-}"; shift 2 ;;
      --lang) SCRIPT_LANG="${2:-ru}"; shift 2 ;;
      *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
  done
  [[ "$SCRIPT_LANG" == en ]] || SCRIPT_LANG=ru
  if [[ -z "$action" ]]; then
    say "Использование: sudo bash ./web-terminal.sh --enable [--login admin] [--user root] | --disable | --status" \
      "Usage: sudo bash ./web-terminal.sh --enable [--login admin] [--user root] | --disable | --status"
    exit 2
  fi
  cd "$(dirname "${BASH_SOURCE[0]}")"
  PROJECT_DIR="$(pwd -P)"
  [[ $EUID -eq 0 ]] || die "запустите через sudo" "run with sudo"
  mkdir -p "$DIR"
  case "$action" in
    enable) enable_terminal ;;
    refresh) REFRESH=1; [[ ! -f "$DIR/config" ]] || enable_terminal ;;
    disable) remove_all; say "Терминал выключен" "The terminal is off" ;;
    status) show_status ;;
  esac
}

main "$@"
exit
