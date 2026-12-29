#!/bin/sh
set -eu

CA_CONFIG="${STEPPATH:-/home/step}/config/ca.json"
PROVISIONER_NAME="${DOCKER_STEPCA_INIT_PROVISIONER_NAME:-${PROVISIONER:-admin}}"
DEFAULT_TLS_DURATION="${STEPCA_DEFAULT_TLS_CERT_DURATION:-8760h}"
MAX_TLS_DURATION="${STEPCA_MAX_TLS_CERT_DURATION:-87600h}"
CRL_ENABLED="${STEPCA_CRL_ENABLED:-true}"
CRL_URL="${STEPCA_CRL_URL:-}"
if [ -z "$CRL_URL" ]; then
  CRL_URL="http://${HOST_IP:-127.0.0.1}:${CRL_HTTP_PORT:-9080}/1.0/crl"
fi

# Почему CRL включать нельзя. Пусто — можно. Проверяем заранее: с включённым CRL,
# но без базы или права подписи, step-ca не запустился бы вовсе.
crl_problem() {
  if [ "$CRL_ENABLED" != "true" ]; then
    echo "STEPCA_CRL_ENABLED=$CRL_ENABLED"
    return
  fi
  case "$CRL_URL" in
    *[!A-Za-z0-9:/._~%?=\&+-]*) echo "invalid characters in STEPCA_CRL_URL"; return ;;
    http://?*|https://?*) ;;
    *) echo "STEPCA_CRL_URL is not an http(s) address"; return ;;
  esac
  if [ -z "$(jq -r '.db.type // ""' "$CA_CONFIG")" ]; then
    echo "ca.json has no database"
    return
  fi
  issuer="$(jq -r '.crt // ""' "$CA_CONFIG")"
  if ! step certificate inspect --format json "$issuer" 2>/dev/null \
    | jq -e '.extensions.key_usage.crl_sign == true' >/dev/null; then
    echo "the intermediate certificate is not allowed to sign CRLs"
  fi
}

# Стандартный шаблон step-ca плюс адрес списка отзыва: сам step-ca его в
# сертификаты не добавляет, а без адреса клиент не знает, где проверить отзыв.
TEMPLATE_MARK='{{- /* step-ca-ui: CRL */ -}}'
leaf_template() {
  cat <<EOF
$TEMPLATE_MARK
{
  "subject": {{ toJson .Subject }},
  "sans": {{ toJson .SANs }},
{{- if typeIs "*rsa.PublicKey" .Insecure.CR.PublicKey }}
  "keyUsage": ["keyEncipherment", "digitalSignature"],
{{- else }}
  "keyUsage": ["digitalSignature"],
{{- end }}
  "extKeyUsage": ["serverAuth", "clientAuth"],
  "crlDistributionPoints": ["$CRL_URL"]
}
EOF
}

# Печатает ca.json с нашими настройками. $1 — on или off для CRL.
render_config() {
  jq \
    --arg name "$PROVISIONER_NAME" \
    --arg default_duration "$DEFAULT_TLS_DURATION" \
    --arg max_duration "$MAX_TLS_DURATION" \
    --arg crl "$1" \
    --arg crl_url "$CRL_URL" \
    --arg mark "$TEMPLATE_MARK" \
    --arg template "$(leaf_template)" \
    '
      def apply_claims:
        .claims = (.claims // {}) |
        .claims.defaultTLSCertDuration = $default_duration |
        .claims.maxTLSCertDuration = $max_duration;

      def our_template: (.options.x509.template // "") | startswith($mark);
      def no_template: (.options.x509.template // "") == "" and (.options.x509.templateFile // "") == "";

      # Чужой шаблон не трогаем: в нём могут быть свои правила.
      def apply_crl_template:
        if .type != "JWK" then .
        elif $crl == "on" and (our_template or no_template) then .options.x509.template = $template
        elif $crl == "off" and our_template then del(.options.x509.template)
        else . end;

      def apply_provisioner:
        map(if .name == $name then apply_claims | apply_crl_template else . end);

      def apply_crl:
        if $crl == "on" then
          .crl = ((.crl // {}) + {enabled: true, idpURL: $crl_url}) |
          (if (.crl | has("generateOnRevoke")) then . else .crl.generateOnRevoke = true end) |
          (if (.insecureAddress // "") == "" then .insecureAddress = ":9080" else . end)
        elif .crl then .crl.enabled = false
        else . end;

      (if .authority.provisioners? then .authority.provisioners |= apply_provisioner
       elif .provisioners? then .provisioners |= apply_provisioner
       else . end)
      | apply_crl
    ' "$CA_CONFIG"
}

# --- apply ---
if [ -f "$CA_CONFIG" ]; then
  problem="$(crl_problem)"
  crl=on
  if [ -n "$problem" ]; then crl=off; fi
  tmp="$(mktemp)"
  if ! render_config "$crl" > "$tmp"; then
    echo "[step-ca-ui] failed to update $CA_CONFIG" >&2
    rm -f "$tmp"
    exit 1
  fi
  if ! cmp -s "$tmp" "$CA_CONFIG"; then
    cat "$tmp" > "$CA_CONFIG"
  fi
  rm -f "$tmp"
  echo "[step-ca-ui] TLS durations of provisioner '$PROVISIONER_NAME': default=$DEFAULT_TLS_DURATION max=$MAX_TLS_DURATION"
  if [ "$crl" = on ]; then
    echo "[step-ca-ui] CRL is enabled: $CRL_URL"
  else
    echo "[step-ca-ui] CRL is off: $problem"
  fi
fi

exec "$@"
