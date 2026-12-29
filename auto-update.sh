#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Step-CA UI — автоматическое обновление / automatic updates
#
#   sudo bash ./auto-update.sh --enable    обновляться самостоятельно каждую ночь
#   sudo bash ./auto-update.sh --disable   больше не обновляться
#   sudo bash ./auto-update.sh --status    что включено и чем закончился последний раз
#   sudo bash ./auto-update.sh --now       обновиться сейчас, даже если прошлый раз не вышло
#
# Ночью systemd запускает этот же скрипт с --run. Он ставит последний релиз с GitHub
# через install.sh: сначала бэкап, потом сборка и перезапуск. Если новая версия не
# поднялась, возвращаются прежние код и образ, и эта версия больше не пробуется.
#
# Версии с другой первой цифрой (1.x → 2.x) сами не ставятся: в них могут быть
# несовместимые изменения. Их ставят вручную: sudo ./install.sh --mode update
# ──────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

UNIT=step-ca-ui-update
UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"
KEEP_BACKUPS=3
MIN_FREE_MB=2048
SCRIPT_LANG=ru

say() { if [[ "$SCRIPT_LANG" == en ]]; then echo "$2"; else echo "$1"; fi; }
die() { say "Ошибка: $1" "Error: $2" >&2; exit 1; }

env_value() {
  [[ -f .env ]] || return 0
  sed -n "s/^$1=//p" .env | tail -n 1 | tr -d "\"'\r"
}

version_in() { sed -n 's/^[[:space:]]*Version *= *"\([0-9.]*\)".*/\1/p' | head -n 1; }
current_version() { version_in < step-ui-go/handlers/handler.go; }

# Успех, если версия $1 новее $2.
is_newer() {
  local -a a b
  local i
  IFS=. read -r -a a <<<"$1"
  IFS=. read -r -a b <<<"$2"
  for i in 0 1 2; do
    if (( 10#${a[i]:-0} != 10#${b[i]:-0} )); then
      (( 10#${a[i]:-0} > 10#${b[i]:-0} ))
      return
    fi
  done
  return 1
}

compose() {
  if docker compose version >/dev/null 2>&1; then docker compose "$@" </dev/null; else docker-compose "$@" </dev/null; fi
}

# Итог читает админ-панель: папка update-state подключена к step-ui только на чтение.
report() {
  local tmp
  tmp="$(mktemp update-state/.last.XXXXXX)"
  printf 'result=%s\nversion=%s\nfrom=%s\nreason=%s\nat=%s\n' "$1" "$2" "$3" "${4:-}" "$(date -Iseconds)" > "$tmp"
  chmod 644 "$tmp"
  mv -f "$tmp" update-state/last
}

last_value() { if [[ -f update-state/last ]]; then sed -n "s/^$1=//p" update-state/last; fi; }
pending_value() { sed -n "s/^$1=//p" update-state/pending; }

latest_release() {
  local body
  body="$(curl -fsSL --max-time 30 -H 'Accept: application/vnd.github+json' "$RELEASE_API")" || return 1
  [[ "$body" =~ \"tag_name\":\ *\"v([0-9]+\.[0-9]+\.[0-9]+)\" ]] || return 1
  echo "${BASH_REMATCH[1]}"
}

free_mb() {
  local dir
  dir="$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || true)"
  [[ -d "$dir" ]] || dir="$PROJECT_DIR"
  df -Pm "$PROJECT_DIR" "$dir" | awk 'NR > 1 && (min == "" || $4 < min) { min = $4 } END { print min + 0 }'
}

ui_healthy() {
  local i
  for ((i = 0; i < 90; i++)); do
    [[ "$(docker inspect -f '{{.State.Health.Status}}' step-ui 2>/dev/null || true)" == healthy ]] && return 0
    sleep "${HEALTH_PAUSE:-2}"
  done
  return 1
}

# Возвращает код и образ, записанные в pending. База остаётся новой: миграции только
# добавляют поля, прежняя версия с ними работает.
rollback() {
  local ref image name
  ref="$(pending_value ref)"; image="$(pending_value image)"; name="$(pending_value name)"
  git checkout -q --force "$ref" && docker tag "$image" "$name" && compose up -d --no-build && ui_healthy
}

# $1 — причина. Прежняя версия уже должна быть записана в pending.
give_up() {
  local reason="$1" version from
  version="$(pending_value version)"; from="$(pending_value from)"
  say "Версия $version не заработала, возвращаю $from" "Version $version does not work, restoring $from" >&2
  if rollback; then
    report failed "$version" "$from" "$reason"
    rm -f update-state/pending
    die "обновление до $version отменено, работает $from" "the update to $version is cancelled, $from is running"
  fi
  report broken "$version" "$from" "$reason"
  die "вернуть $from тоже не удалось. Бэкап: $(cat backups/LATEST 2>/dev/null || echo нет), журнал: journalctl -u $UNIT" \
    "restoring $from failed too. Backup: $(cat backups/LATEST 2>/dev/null || echo none), log: journalctl -u $UNIT"
}

blocked() {
  report blocked "$1" "$2" "$3"
  die "обновление до $1 отложено: $4" "the update to $1 is postponed: $5"
}

# $1 = 1 — владелец просит попробовать ещё раз.
run_update() {
  local force="$1" latest current backup ref head image name older i
  local -a dirs limit=()
  exec 9> update-state/lock
  flock -n 9 || die "обновление уже идёт" "an update is already running"

  if [[ -f update-state/pending ]]; then give_up interrupted; fi

  current="$(current_version)"
  [[ -n "$current" ]] || die "не удалось узнать установленную версию" "cannot find out the installed version"
  if ! latest="$(latest_release)"; then
    [[ "$force" != 1 ]] || die "GitHub не ответил, какая версия последняя" "GitHub did not tell the latest version"
    say "GitHub не ответил, какая версия последняя, попробую следующей ночью" "GitHub did not tell the latest version, will try next night"
    return 0
  fi
  if ! is_newer "$latest" "$current"; then
    say "Установлена последняя версия: $current" "The latest version is installed: $current"
    return 0
  fi
  if [[ "${latest%%.*}" != "${current%%.*}" ]]; then
    say "Вышла версия $latest. Она может быть несовместима с $current, поставьте её вручную: sudo ./install.sh --mode update" \
      "Version $latest is out. It may be incompatible with $current, install it yourself: sudo ./install.sh --mode update"
    return 0
  fi
  if [[ "$force" != 1 && "$(last_value result)" == failed && "$(last_value version)" == "$latest" ]]; then
    say "Версия $latest уже не заработала, жду следующую. Попробовать ещё раз: sudo bash ./auto-update.sh --now" \
      "Version $latest did not work before, waiting for the next one. To try again: sudo bash ./auto-update.sh --now"
    return 0
  fi

  [[ -d .git ]] || blocked "$latest" "$current" no_git "папка проекта не связана с Git" "the project folder is not a Git repository"
  [[ -z "$(git status --porcelain --untracked-files=no)" ]] \
    || blocked "$latest" "$current" local_changes "файлы проекта изменены вручную" "project files were changed by hand"
  (( $(free_mb) >= MIN_FREE_MB )) \
    || blocked "$latest" "$current" disk "свободно меньше $MIN_FREE_MB МБ" "less than $MIN_FREE_MB MB is free"
  git fetch -q --no-tags "$GIT_URL" "refs/tags/v$latest:refs/tags/v$latest" \
    || blocked "$latest" "$current" download "не удалось скачать v$latest" "cannot download v$latest"
  # Новые файлы версии не должны затереть чужие с теми же именами.
  git read-tree --dry-run -m -u HEAD "v$latest" \
    || blocked "$latest" "$current" local_changes "в папке проекта лежат посторонние файлы" "there are foreign files in the project folder"
  # Иначе после обновления версия казалась бы прежней, и оно повторялось бы каждую ночь.
  [[ "$(git show "v$latest:step-ui-go/handlers/handler.go" | version_in)" == "$latest" ]] \
    || blocked "$latest" "$current" bad_release "в v$latest записан другой номер версии" "v$latest contains another version number"

  ref="$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)"
  image="$(docker inspect -f '{{.Image}}' step-ui)" || die "контейнер step-ui не найден" "the step-ui container is not found"
  name="$(docker inspect -f '{{.Config.Image}}' step-ui)"
  older="$(docker image inspect -f '{{.Id}}' "${name%:*}:previous" 2>/dev/null || true)"
  docker tag "$image" "${name%:*}:previous"
  backup="$PROJECT_DIR/backups/auto-$(date +%Y%m%d_%H%M%S)"
  printf 'version=%s\nfrom=%s\nref=%s\nimage=%s\nname=%s\n' "$latest" "$current" "$ref" "$image" "$name" > update-state/pending

  say "Обновляю $current до $latest" "Updating $current to $latest"
  head="$(git rev-parse HEAD)"
  # Ночью зависшую сборку некому прервать.
  if [[ "$force" != 1 ]]; then limit=(timeout -k 1m 45m); fi
  if ! BACKUP_DIR="$backup" "${limit[@]}" \
    "$BASH" ./install.sh --mode update --yes --lang "$SCRIPT_LANG" --version "v$latest" </dev/null 9>&-; then
    if [[ "$(git rev-parse HEAD)" == "$head" ]]; then
      # До смены версии мог сломаться только бэкап, менять назад нечего.
      rm -f update-state/pending
      rm -rf -- "$backup"
      blocked "$latest" "$current" backup "не удалось сделать бэкап" "the backup failed"
    fi
    give_up install
  fi
  report ok "$latest" "$current"
  rm -f update-state/pending
  if [[ -n "$older" && "$older" != "$image" ]]; then docker image rm "$older" >/dev/null 2>&1 || true; fi

  # Бэкапы, сделанные вручную, не трогаем.
  shopt -s nullglob
  dirs=(backups/auto-[0-9]*)
  for ((i = 0; i < ${#dirs[@]} - KEEP_BACKUPS; i++)); do rm -rf -- "${dirs[i]}"; done
  say "Готово, работает версия $latest" "Done, version $latest is running"
}

enable_timer() {
  [[ -d .git ]] || die "папка проекта не связана с Git. Установите проект через git clone, как описано в README" \
    "the project folder is not a Git repository. Install the project with git clone, see README"
  [[ -d "$UNIT_DIR" ]] && command -v systemctl >/dev/null 2>&1 || die "нужен systemd" "systemd is required"
  [[ "$PROJECT_DIR" != *[\"%\\\$]* ]] || die "в пути к проекту есть символы, непонятные systemd" "the project path has characters systemd cannot handle"
  cat > "$UNIT_DIR/$UNIT.service" <<EOF
[Unit]
Description=Step-CA UI automatic update
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
Environment=HOME=/root
ExecStart=/bin/bash "$PROJECT_DIR/auto-update.sh" --run --lang $SCRIPT_LANG
TimeoutStartSec=2h
Nice=10
EOF
  cat > "$UNIT_DIR/$UNIT.timer" <<EOF
[Unit]
Description=Nightly check for a new Step-CA UI version

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now "$UNIT.timer"
  echo on > update-state/auto
  chmod 644 update-state/auto
  say "Автообновление включено: каждую ночь между 3:30 и 4:30 по времени сервера" \
    "Automatic updates are on: every night between 3:30 and 4:30 server time"
}

disable_timer() {
  systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true
  rm -f "$UNIT_DIR/$UNIT.service" "$UNIT_DIR/$UNIT.timer"
  systemctl daemon-reload >/dev/null 2>&1 || true
  echo off > update-state/auto
  chmod 644 update-state/auto
  say "Автообновление выключено" "Automatic updates are off"
}

show_status() {
  say "Установлена версия: $(current_version)" "Installed version: $(current_version)"
  if systemctl is-enabled --quiet "$UNIT.timer" 2>/dev/null; then
    say "Автообновление: включено" "Automatic updates: on"
  else
    say "Автообновление: выключено" "Automatic updates: off"
  fi
  if [[ -f update-state/last ]]; then
    say "Последнее обновление:" "Last update:"
    sed 's/^/  /' update-state/last
  fi
}

# Всё в функции: скрипт заменяет сам себя во время обновления, а bash читает файл
# по мере выполнения.
main() {
  local action="" repo
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --enable|--disable|--status|--now|--run) action="${1#--}"; shift ;;
      --lang) SCRIPT_LANG="${2:-ru}"; shift 2 ;;
      *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
  done
  [[ "$SCRIPT_LANG" == en ]] || SCRIPT_LANG=ru
  if [[ -z "$action" ]]; then
    say "Использование: sudo bash ./auto-update.sh --enable | --disable | --status | --now" \
      "Usage: sudo bash ./auto-update.sh --enable | --disable | --status | --now"
    exit 2
  fi
  cd "$(dirname "${BASH_SOURCE[0]}")"
  PROJECT_DIR="$(pwd -P)"
  [[ $EUID -eq 0 ]] || die "запустите через sudo" "run with sudo"

  repo="$(env_value UPDATE_REPO)"
  repo="${repo:-UncleFi1/step-ca-ui}"
  [[ "$repo" =~ ^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$ ]] || die "UPDATE_REPO в .env должен быть вида владелец/проект" "UPDATE_REPO in .env must look like owner/project"
  # Адреса можно подменить только из окружения, для проверки на стенде.
  RELEASE_API="${RELEASE_API:-https://api.github.com/repos/$repo/releases/latest}"
  GIT_URL="${GIT_URL:-https://github.com/$repo.git}"
  # Папку мог склонировать обычный пользователь, а здесь root: без этого git откажется.
  export GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0="$PROJECT_DIR"
  # chmod +x на скриптах — не правка файлов.
  export GIT_CONFIG_KEY_1=core.fileMode GIT_CONFIG_VALUE_1=false
  export GIT_TERMINAL_PROMPT=0

  mkdir -p update-state
  chmod 755 update-state
  case "$action" in
    enable) enable_timer ;;
    disable) disable_timer ;;
    status) show_status ;;
    now) run_update 1 ;;
    run) run_update 0 ;;
  esac
}

main "$@"
exit
