#!/bin/sh
set -eu

output_directory="${1:-secrets/radius}"
umask 077
mkdir -p "$output_directory"

for name in fortigate-shared-secret fortimfa-upstream-shared-secret; do
	path="$output_directory/$name"
	if [ -e "$path" ]; then
		echo "refusing to overwrite existing RADIUS secret: $path" >&2
		exit 1
	fi
	secret="$(openssl rand -base64 32)"
	(set -C; printf '%s' "$secret" >"$path")
	chmod 0600 "$path"
done

echo "RADIUS shared-secret files created in $output_directory"
echo "Use fortigate-shared-secret on the FortiGate only; never commit or paste it into documentation."
