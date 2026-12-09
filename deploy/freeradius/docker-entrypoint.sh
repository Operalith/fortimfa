#!/bin/sh
set -eu

require_value() {
    variable_name="$1"
    eval "variable_value=\${$variable_name:-}"
    if [ -z "$variable_value" ]; then
        echo "required environment variable is empty: $variable_name" >&2
        exit 1
    fi
}

load_secret_file() {
    variable_name="$1"
    file_variable_name="${variable_name}_FILE"
    eval "variable_value=\${$variable_name:-}"
    eval "file_name=\${$file_variable_name:-}"
    if [ -n "$variable_value" ] && [ -n "$file_name" ]; then
        echo "set only one of $variable_name or $file_variable_name" >&2
        exit 1
    fi
    if [ -z "$variable_value" ] && [ -n "$file_name" ]; then
        if [ ! -r "$file_name" ] || [ ! -s "$file_name" ]; then
            echo "missing or unreadable secret file configured by $file_variable_name" >&2
            exit 1
        fi
        variable_value="$(tr -d '\r\n' <"$file_name")"
        export "$variable_name=$variable_value"
    fi
}

require_secret() {
    require_value "$1"
    eval "secret_value=\${$1}"
    if [ "${#secret_value}" -lt 16 ]; then
        echo "RADIUS shared secret must be at least 16 characters: $1" >&2
        exit 1
    fi
}

require_value FORTIGATE_RADIUS_CLIENT_IP
require_value FORTIMFA_RADIUS_UPSTREAM_IP
load_secret_file FORTIGATE_RADIUS_SHARED_SECRET
load_secret_file FORTIMFA_RADIUS_UPSTREAM_SHARED_SECRET
require_secret FORTIGATE_RADIUS_SHARED_SECRET
require_secret FORTIMFA_RADIUS_UPSTREAM_SHARED_SECRET

for certificate_file in /run/eap/ca.crt /run/eap/server.crt /run/eap/server.key; do
    if [ ! -r "$certificate_file" ] || [ ! -s "$certificate_file" ]; then
        echo "missing or unreadable EAP certificate file: $certificate_file" >&2
        exit 1
    fi
done

PATH=/opt/sbin:/opt/bin:$PATH
export PATH

if [ "$*" = 'radiusd -XC' ]; then
    exec radiusd -XC
fi
radiusd -C -l stdout
exec /docker-entrypoint.sh "$@" -l stdout
