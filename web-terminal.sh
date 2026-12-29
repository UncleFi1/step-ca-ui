#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Step-CA UI — терминал сервера в админ-панели / server terminal in the admin panel
#
#   sudo bash ./web-terminal.sh --enable [--login admin,ivan] [--user root]
#   sudo bash ./web-terminal.sh --disable
#   sudo bash ./web-terminal.sh --status
#
#   --login  логины администраторов интерфейса через запятую, кому можно открыть терминал.
#            Этот список заменяет прежний. Если администратор один, можно не указывать.
#   --user   пользователь сервера, под которым откроется терминал. По умолчанию тот, кто
#            запустил sudo, или root.
#
# Терминал откроется названному администратору, как только он настроит 2FA в профиле. Если
# его пароль или 2FA сбросил кто-то другой, запустите --enable ещё раз и этим подтвердите его.
# Когда в списке несколько администраторов, для подтверждения их нужно назвать в --login.
# Обновление вызывает --refresh, он сохраняет прежний выбор и никому нового доступа не даёт.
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

# ─── Кому можно ───────────────────────────────────────────────────────────────

sql() { docker exec -i postgres psql -X -At -v ON_ERROR_STOP=1 -U stepui -d stepui "$@"; }

# В config попадает «номер:@время создания учётной записи». Логин можно сменить, а номер после
# переустановки или восстановления старой базы может достаться другому человеку. Версия 1.9.0
# писала «номер:отпечаток 2FA», такая запись действует, пока не повторят --enable.
CREATED="'@' || floor(extract(epoch FROM COALESCE(created_at, 'epoch')))::bigint"

# Пароль учётной записи знает не только её хозяин: выданный он ещё не сменил, а временных
# пользователей прежние версии и не просили его менять.
ISSUED="(must_change_password OR COALESCE(is_temporary, false) AND NOT COALESCE(totp_enabled, false))"

# Для каждой записи из config: «состояние|запись|логин».
#   ok      терминал доступен              no2fa   откроется после настройки 2FA
#   issued  ещё не сменил выданный пароль  wait    ждёт подтверждения на сервере
#   gone    такой записи нет, она заблокирована или больше не администратор
saved_users() {
  local records
  records="$(saved ui_users | tr -cd '0-9a-f:@,')"
  sql <<SQL
SELECT CASE
    WHEN u.id IS NULL OR u.role IS DISTINCT FROM 'admin' OR u.is_active IS NOT TRUE THEN 'gone'
    WHEN u.terminal_hold AND $ISSUED THEN 'issued'
    WHEN u.terminal_hold OR s.mark NOT LIKE '@%' AND s.mark <> left(encode(sha256(COALESCE(u.totp_secret, '')::bytea), 'hex'), 16) THEN 'wait'
    WHEN u.totp_enabled IS NOT TRUE THEN 'no2fa'
    ELSE 'ok'
  END, s.num || ':' || COALESCE(u.created, ''), COALESCE(u.username, '#' || s.num)
FROM (SELECT split_part(r, ':', 1)::int AS num, split_part(r, ':', 2) AS mark FROM unnest(string_to_array('$records', ',')) r) s
LEFT JOIN (SELECT *, $CREATED AS created FROM users) u ON u.id = s.num AND (s.mark NOT LIKE '@%' OR s.mark = u.created)
ORDER BY s.num
SQL
}

# Есть ли в строках saved_users состояние, которое подходит под шаблон $1. Логин пользователь
# выбирает сам, поэтому по его тексту ничего не решаем, а строки разбираем целиком.
has_state() { [[ $'\n'"$USERS" == *$'\n'$1'|'* ]]; }

# Логины через запятую из строк saved_users, состояние которых подходит под шаблон $1.
users_in() {
  local line out=""
  while IFS= read -r line; do
    if [[ "${line%%|*}" == $1 ]]; then out+="${out:+,}${line#*|*|}"; fi
  done <<<"$USERS"
  printf '%s\n' "$out"
}

# Когда в списке несколько человек, подтверждают поимённо. Логины в готовой команде в кавычках.
login_args() {
  local logins q="'" quoted="'\\''"
  if [[ "$USERS" == *$'\n'* ]]; then
    logins="$(users_in '!(gone)')"
    printf " --login '%s'" "${logins//$q/$quoted}"
  fi
}

show_users() {
  local line state login args comma=""
  say "Администраторы в списке:" "Administrators on the list:"
  while IFS= read -r line; do
    state="${line%%|*}" login="${line#*|*|}"
    case "$state" in
      ok) echo "  $login" ;;
      no2fa) say "  $login: откроется после настройки 2FA в профиле" "  $login: opens after 2FA is set up in the profile" ;;
      issued) say "  $login: закрыт, пока действует выданный пароль, а у временного пользователя ещё и пока нет 2FA. Потом нужно подтверждение" \
        "  $login: closed while the issued password is in use, for a temporary user also until 2FA is set up. Then needs a confirmation" ;;
      wait) say "  $login: закрыт до подтверждения, пароль или 2FA стали другими" "  $login: closed until confirmed, the password or 2FA is different now" ;;
      gone) say "  $login: закрыт, учётная запись удалена, заблокирована или уже не администратор" "  $login: closed, the account is deleted, blocked or not an administrator any more" ;;
    esac
    if [[ "$state" != gone && "$login" == *,* ]]; then comma="$login"; fi
  done <<<"$USERS"
  has_state '@(issued|wait|gone)' && has_state '@(ok|no2fa|issued|wait)' || return 0
  if [[ -n "$comma" && "$USERS" == *$'\n'* ]]; then
    say "В логине «$comma» есть запятая, а в --login она разделяет логины. Сначала смените этот логин в профиле" \
      "The login \"$comma\" has a comma, and in --login commas separate logins. Change this login in the profile first"
  else
    args="$(login_args)"
    say "Убедитесь, что учётными записями владеют те же люди, и подтвердите список: sudo bash ./web-terminal.sh --enable$args" \
      "Make sure the accounts still belong to the same people and confirm the list: sudo bash ./web-terminal.sh --enable$args"
  fi
}

# Составляет IDS, новый список для config. NAMED=1, если этот запуск подтверждает всех в списке.
choose_users() {
  local line login record old=""
  local no_db_ru="база не ответила" no_db_en="the database did not answer"
  IDS="" NAMED=1
  [[ -z "$(saved ui_users)" ]] || old="$(saved_users)" || die "$no_db_ru" "$no_db_en"
  if [[ -n "$LOGINS" ]]; then
    while IFS= read -r login; do
      [[ -n "$login" ]] || continue
      record="$(sql -v login="$login" <<<"SELECT id || ':' || $CREATED FROM users WHERE username = :'login' AND role='admin' AND is_active")" || die "$no_db_ru" "$no_db_en"
      [[ -n "$record" ]] || die "нет активного администратора «$login»" "there is no active administrator \"$login\""
      [[ ",$IDS," == *",$record,"* ]] || IDS+="${IDS:+,}$record"
    done < <(tr ',' '\n' <<<"$LOGINS")
    [[ -n "$IDS" ]] || die "не указан ни один логин" "no logins are given"
  elif [[ -n "$old" ]]; then
    USERS="$old"
    has_state '@(ok|no2fa|issued|wait)' || die "никто из списка больше не администратор, укажите, кому можно: --login логин" "nobody on the list is an administrator any more, tell who is allowed: --login name"
    # Из нескольких подтверждаем только тех, кого назвали. Иначе вместе с собой владелец
    # подтвердил бы и учётную запись, которую у её хозяина отобрали. Сами никого и не убираем:
    # последнего оставшегося следующий запуск подтвердил бы без имени.
    if [[ "$USERS" == *$'\n'* ]]; then
      NAMED=0
      if has_state '@(wait|gone)'; then
        show_users
        die "назовите в --login всех, кому терминал нужен. Ничего не изменилось" "name everyone who needs the terminal in --login. Nothing has changed"
      fi
    fi
    IDS="$(cut -d'|' -f2 <<<"$USERS" | paste -sd, -)"
  else
    USERS="$(sql <<<"SELECT 'ok', id || ':' || $CREATED, username FROM users WHERE role='admin' AND is_active ORDER BY id")" || die "$no_db_ru" "$no_db_en"
    [[ -n "$USERS" ]] || die "в базе нет администраторов" "the database has no administrators"
    [[ "$USERS" != *$'\n'* ]] || die "администраторов несколько ($(users_in ok)), укажите, кому можно: --login логин" "there are several administrators ($(users_in ok)), tell who is allowed: --login name"
    IDS="$(cut -d'|' -f2 <<<"$USERS")"
  fi
  while IFS= read -r line; do
    record="${line#*|}" record="${record%%|*}"
    if [[ -n "$line" && ",$IDS," != *",$record,"* ]]; then REMOVED+="${REMOVED:+, }${line#*|*|}"; fi
  done <<<"$old"

  # Пароль единственного администратора создал установщик, его знает только владелец сервера.
  # Остальным пароль выдал другой администратор: пока они его не сменят, терминал закрыт.
  sql -q <<<"UPDATE users SET terminal_hold = true WHERE id IN ($(numbers)) AND NOT terminal_hold AND $ISSUED
    AND (SELECT count(*) FROM users WHERE role='admin' AND is_active) > 1" || die "$no_db_ru" "$no_db_en"
}

numbers() { sed 's/:[^,]*//g' <<<"$IDS"; }

# Говорим об этом, когда новый список уже записан.
say_removed() { [[ -z "$REMOVED" ]] || say "Убраны из списка: $REMOVED" "Removed from the list: $REMOVED"; }

# Назвать администратора на сервере — значит подтвердить его после сброса пароля или 2FA.
confirm_users() {
  local names
  names="$(sql -q <<<"UPDATE users SET terminal_hold = false WHERE id IN ($(numbers)) AND terminal_hold AND NOT $ISSUED RETURNING username" | paste -sd, -)" \
    || die "не удалось подтвердить администраторов в базе, повторите команду" "cannot confirm the administrators in the database, run the command again"
  [[ -z "$names" ]] || say "Подтверждены после сброса пароля или 2FA: $names" "Confirmed after a password or 2FA reset: $names"
}

# ─── Сервер ───────────────────────────────────────────────────────────────────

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
  local file port network gateway subnets address answer="" was=0 before column
  local old_ru="контейнер step-ui старой версии, сначала обновитесь: sudo ./install.sh --mode update"
  local old_en="the step-ui container is old, update first: sudo ./install.sh --mode update"
  [[ -f "$DIR/config" ]] && was=1
  before="$(saved address)"

  [[ "$(docker inspect -f '{{.State.Running}}' step-ui 2>/dev/null || true)" == true ]] \
    || die "контейнер step-ui не запущен" "the step-ui container is not running"
  docker inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' step-ui | grep -qx /opt/step-ui/web-terminal \
    || die "$old_ru" "$old_en"

  SERVER_USER="${SERVER_USER:-$(saved user)}"
  SERVER_USER="${SERVER_USER:-${SUDO_USER:-root}}"
  id "$SERVER_USER" >/dev/null 2>&1 || die "на сервере нет пользователя «$SERVER_USER»" "there is no user \"$SERVER_USER\" on the server"
  if [[ "$REFRESH" == 1 ]]; then
    IDS="$(saved ui_users)"
  else
    column="$(sql <<<"SELECT count(*) FROM information_schema.columns WHERE table_name='users' AND column_name='terminal_hold'")" \
      || die "база не ответила" "the database did not answer"
    [[ "$column" == 1 ]] || die "$old_ru" "$old_en"
    choose_users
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
      if [[ "$REFRESH" != 1 ]]; then
        say_removed
        if [[ "$NAMED" == 1 ]]; then confirm_users; fi
        print_users
      fi
      return 0
    fi
  done
  if [[ "$was" == 1 ]]; then write_config "$before"; say_removed; else remove_all; fi
  echo "$answer" >&2
  die "step-ui не смог войти на сервер по SSH. Проверьте файрвол и настройки sshd (PermitRootLogin, AllowUsers)" \
    "step-ui could not log in to the server over SSH. Check the firewall and sshd settings (PermitRootLogin, AllowUsers)"
}

# Сначала config и сам ключ: даже если строку в authorized_keys убрать не выйдет, войти уже нечем.
remove_all() {
  local user="${SERVER_USER:-$(saved user)}"
  rm -f "$DIR/config" "$DIR/id_ed25519" "$DIR/id_ed25519.pub"
  if [[ -n "$user" ]] && id "$user" >/dev/null 2>&1; then
    set_key "$user" "" || die "не удалось убрать строку $KEY_MARK из authorized_keys пользователя $user. Повторите: sudo bash ./web-terminal.sh --disable --user $user" \
      "cannot remove the $KEY_MARK line from authorized_keys of $user. Run again: sudo bash ./web-terminal.sh --disable --user $user"
  fi
}

print_users() {
  if USERS="$(saved_users)"; then show_users; else say "Не удалось прочитать список администраторов из базы" "Cannot read the list of administrators from the database"; fi
}

show_status() {
  local answer
  if [[ ! -f "$DIR/config" ]]; then
    say "Терминал выключен" "The terminal is off"
    return 0
  fi
  say "Терминал включён, вход под $(saved user)" "The terminal is on, as $(saved user)"
  print_users
  if answer="$(check)"; then
    say "Вход на сервер работает" "Logging in to the server works"
  else
    echo "$answer" >&2
    die "вход на сервер не работает, повторите: sudo bash ./web-terminal.sh --enable" "logging in does not work, run again: sudo bash ./web-terminal.sh --enable"
  fi
}

main() {
  local action=""
  LOGINS="" SERVER_USER="" IDS="" USERS="" REMOVED="" NAMED=0 REFRESH=0 SSH_DIR="${SSH_DIR:-/etc/ssh}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --login|--user|--lang) [[ $# -gt 1 ]] || { echo "Value is missing: $1" >&2; exit 2; } ;;&
      --enable|--disable|--status|--refresh) action="${1#--}"; shift ;;
      --login) LOGINS="$2"; shift 2 ;;
      --user) SERVER_USER="$2"; shift 2 ;;
      --lang) SCRIPT_LANG="$2"; shift 2 ;;
      *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
  done
  [[ "$SCRIPT_LANG" == en ]] || SCRIPT_LANG=ru
  if [[ -z "$action" ]]; then
    say "Использование: sudo bash ./web-terminal.sh --enable [--login admin,ivan] [--user root] | --disable | --status" \
      "Usage: sudo bash ./web-terminal.sh --enable [--login admin,ivan] [--user root] | --disable | --status"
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
