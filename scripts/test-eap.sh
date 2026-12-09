#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/fortimfa-eap.XXXXXXXX")"
project="fortimfa-eap-$(openssl rand -hex 5)"

compose() {
	docker compose --env-file "$work_dir/env" -p "$project" -f docker-compose.yml -f deploy/compose.eap-test.yml --profile eap "$@"
}

cleanup() {
	if [ -f "$work_dir/env" ]; then
		compose down -v --remove-orphans >&2
	fi
	rm -r -- "$work_dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
umask 077
mkdir "$work_dir/src"
tar -cf - go.mod go.sum cmd internal migrations | tar -xf - -C "$work_dir/src"
EAP_SERVER_NAME=radius.example.test ./scripts/generate-eap-pki.sh "$work_dir/certs" 2>"$work_dir/pki.log" || { tail -5 "$work_dir/pki.log" >&2; exit 1; }
./scripts/generate-radius-secrets.sh "$work_dir/radius"

printf '%s\n' \
	"POSTGRES_PASSWORD=$(openssl rand -hex 24)" \
	"REDIS_PASSWORD=$(openssl rand -hex 24)" \
	"FORTIMFA_ENV_FILE=$work_dir/env" \
	"EAP_TEST_SOURCE=$work_dir/src" \
	"EAP_RUN_AS=$(id -u):$(id -g)" \
	"EAP_CERT_DIR=$work_dir/certs" \
	"RADIUS_SECRET_DIR=$work_dir/radius" \
	"EAP_BACKEND_SUBNET=${TEST_EAP_SUBNET:-172.30.253.0/29}" \
	"FORTIMFA_RADIUS_UPSTREAM_IP=${TEST_EAP_ENGINE_IP:-172.30.253.2}" \
	"FORTIMFA_RADIUS_PROXY_IP=${TEST_EAP_GATEWAY_IP:-172.30.253.3}" \
	"FORTIGATE_RADIUS_CLIENT_IP=${TEST_EAP_ENGINE_IP:-172.30.253.2}" >"$work_dir/env"

compose up --build --no-deps -d --wait --wait-timeout 60 postgres redis radius-eap || {
	compose logs --tail=30 radius-eap >&2
	exit 1
}
compose run --rm -T --no-deps eap-test
