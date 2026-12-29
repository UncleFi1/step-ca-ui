#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Step-CA UI — смена пароля PostgreSQL / PostgreSQL password rotation
#
#   sudo bash ./rotate-db-password.sh --check   проверить, ничего не меняя
#   sudo bash ./rotate-db-password.sh           сменить пароль и перезапустить step-ui
#
# Параметры: --lang ru|en, --no-restart (step-ui перезапустит вызывающий, так
# делает install.sh), --force (сменить, даже если перезапуск step-ui применит и
# другие правки docker-compose.yml).
#
# Новый пароль случайный. Он попадает только в базу и в .env, на экран и в логи
# не выводится. Если step-ui с ним не поднимется, прежние пароль и .env вернутся.
# ──────────────────────────────────────────────────────────────────────────────
set -Eeuo pipefail

CHECK_ONLY=0
RESTART=1
FORCE=0
SCRIPT_LANG=ru
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=1; shift ;;
    --no-restart) RESTART=0; shift ;;
    --force) FORCE=1; shift ;;
    --lang) SCRIPT_LANG="${2:-ru}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

say() { if [[ "$SCRIPT_LANG" == en ]]; then echo "$2"; else echo "$1"; fi; }
die() { say "Ошибка: $1" "Error: $2" >&2; exit 1; }

cd "${PROJECT_DIR:-$(dirname "${BASH_SOURCE[0]:-$0}")}"

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
else
  COMPOSE=(docker-compose)
fi
compose() { "${COMPOSE[@]}" "$@" </dev/null; }

# SQL приходит через stdin, поэтому пароля нет в списке процессов. Внутри
# контейнера база пускает по локальному сокету без пароля.
sql() { docker exec -i postgres psql -X -q -At -v ON_ERROR_STOP=1 -U stepui -d stepui; }

# $1 — новый пароль или готовый хэш из pg_authid
set_password() {
  printf "SET log_statement='none'; SET log_min_error_statement='panic'; SET log_min_duration_statement=-1; ALTER USER stepui PASSWORD '%s';\n" "$1" | sql >/dev/null
}

# Вход по сети, как у step-ui: по сокету подошёл бы любой пароль.
login_works() {
  PGPASSWORD="$1" docker exec -e PGPASSWORD postgres \
    psql -X -At -h postgres -U stepui -d stepui -c 'SELECT 1' </dev/null >/dev/null 2>&1
}

restart_ui() {
  local out
  out="$(compose up -d --no-deps --no-build step-ui 2>&1)" || { echo "$out" >&2; return 1; }
}

ui_healthy() {
  local i
  for ((i = 0; i < 90; i++)); do
    [[ "$(docker inspect -f '{{.State.Health.Status}}' step-ui 2>/dev/null || true)" == healthy ]] && return 0
    sleep 2
  done
  return 1
}

# ── Проверки до любых изменений ───────────────────────────────────────────────
[[ -f .env ]] || die "нет файла .env, запустите скрипт из папки проекта" "no .env, run the script from the project directory"
[[ "$(docker inspect -f '{{.State.Running}}' postgres 2>/dev/null || true)" == true ]] \
  || die "контейнер postgres не запущен" "the postgres container is not running"
old_hash="$(echo "SELECT rolpassword FROM pg_authid WHERE rolname='stepui'" | sql)" \
  || die "база не отвечает" "the database does not answer"
[[ "$old_hash" == SCRAM-SHA-256* || "$old_hash" == md5* ]] \
  || die "не удалось прочитать текущий пароль базы" "cannot read the current database password"

# Пароль должен дойти из .env и до postgres, и до step-ui.
probe="probe${RANDOM}${RANDOM}"
used="$(POSTGRES_PASSWORD="$probe" compose config 2>/dev/null | grep -c "$probe" || true)"
[[ "$used" -ge 2 ]] || die "docker-compose.yml не берёт POSTGRES_PASSWORD из .env" "docker-compose.yml does not use POSTGRES_PASSWORD from .env"

if [[ "$RESTART" == 1 ]]; then
  running="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.config-hash"}}' step-ui 2>/dev/null || true)"
  wanted="$(compose config --hash step-ui 2>/dev/null | awk '{print $NF}' || true)"
  if [[ -z "$running" || "$running" != "$wanted" ]]; then
    say "Внимание: step-ui запущен с другими настройками, чем сейчас в docker-compose.yml и .env. Перезапуск применит и их." \
      "Warning: step-ui runs with settings that differ from docker-compose.yml and .env. The restart applies them too."
    [[ "$CHECK_ONLY" == 1 || "$FORCE" == 1 ]] || die "пароль не менялся, для продолжения добавьте --force" "the password is unchanged, add --force to continue"
  fi
fi

if [[ "$CHECK_ONLY" == 1 ]]; then
  say "Проверка пройдена, пароль можно менять. Ничего не изменено." "Checks passed, the password can be changed. Nothing was changed."
  exit 0
fi

# ── Смена ─────────────────────────────────────────────────────────────────────
umask 077
new_env="$(mktemp .env.new.XXXXXX)"
old_env="$(mktemp .env.old.XXXXXX)"
STAGE=prepare

on_exit() {
  local rc=$?
  trap - EXIT
  if [[ "$rc" != 0 && "$STAGE" == changed ]]; then
    say "Возвращаю прежний пароль" "Restoring the previous password" >&2
    if set_password "$old_hash" && cat "$old_env" > .env; then
      if [[ "$RESTART" == 1 ]]; then restart_ui || true; fi
    else
      say "Вернуть не удалось. Прежний .env сохранён в $old_env" "Restore failed. The previous .env is kept in $old_env" >&2
      rm -f "$new_env"
      exit "$rc"
    fi
  fi
  rm -f "$new_env" "$old_env"
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

cat .env > "$old_env"
password="$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
[[ "${#password}" == 48 ]] || die "не удалось создать пароль" "cannot generate a password"

{
  found=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == POSTGRES_PASSWORD=* ]]; then
      if [[ "$found" == 0 ]]; then printf 'POSTGRES_PASSWORD=%s\n' "$password"; fi
      found=1
    else
      printf '%s\n' "$line"
    fi
  done < "$old_env"
  if [[ "$found" == 0 ]]; then printf 'POSTGRES_PASSWORD=%s\n' "$password"; fi
} > "$new_env"

STAGE=changed
set_password "$password" || die "база не приняла новый пароль" "the database rejected the new password"
login_works "$password" || die "новый пароль не подходит при входе по сети" "the new password does not work over the network"
if login_works "wrong$RANDOM"; then
  say "Внимание: база пускает по сети с любым паролем, проверьте pg_hba.conf." "Warning: the database accepts any password over the network, check pg_hba.conf."
fi
# Пишем в тот же файл: у него остаются прежние владелец и права.
cat "$new_env" > .env
chmod 600 .env

if [[ "$RESTART" == 1 ]]; then
  restart_ui || die "step-ui не перезапустился" "step-ui did not restart"
  ui_healthy || die "step-ui не поднялся с новым паролем" "step-ui is not healthy with the new password"
fi
STAGE=done
say "Пароль PostgreSQL сменён, новый записан в .env." "The PostgreSQL password is changed and saved in .env."
