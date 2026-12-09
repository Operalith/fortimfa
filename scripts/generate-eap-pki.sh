#!/bin/sh
set -eu

output_directory="${1:-secrets/eap}"
server_name="${EAP_SERVER_NAME:-fortimfa-radius.local}"

case "$server_name" in
	*[!A-Za-z0-9.-]*|''|.*|*.)
		echo "EAP_SERVER_NAME must be a DNS name or IPv4 address" >&2
		exit 1
		;;
esac

for path in ca.key ca.crt server.key server.crt server.csr; do
	if [ -e "$output_directory/$path" ]; then
		echo "refusing to overwrite existing PKI file: $output_directory/$path" >&2
		exit 1
	fi
done

umask 077
mkdir -p "$output_directory"
extension_file="$(mktemp)"
trap 'rm -f "$extension_file"' EXIT HUP INT TERM

case "$server_name" in
	*[!0-9.]*|*.*.*.*.*|.*|*.) subject_alt_name="DNS:$server_name" ;;
	*) subject_alt_name="IP:$server_name" ;;
esac

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 \
	-subj "/CN=FortiMFA EAP Root CA" \
	-addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
	-addext "keyUsage=critical,keyCertSign,cRLSign" \
	-keyout "$output_directory/ca.key" \
	-out "$output_directory/ca.crt"

openssl req -new -newkey rsa:3072 -sha256 -nodes \
	-subj "/CN=$server_name" \
	-keyout "$output_directory/server.key" \
	-out "$output_directory/server.csr"

printf '%s\n' \
	'basicConstraints=critical,CA:FALSE' \
	'keyUsage=critical,digitalSignature,keyEncipherment' \
	'extendedKeyUsage=serverAuth' \
	"subjectAltName=$subject_alt_name" >"$extension_file"

openssl x509 -req -sha256 -days 825 \
	-in "$output_directory/server.csr" \
	-CA "$output_directory/ca.crt" \
	-CAkey "$output_directory/ca.key" \
	-CAcreateserial \
	-extfile "$extension_file" \
	-out "$output_directory/server.crt"

rm -f "$output_directory/server.csr" "$output_directory/ca.srl"
chmod 0600 "$output_directory/ca.key" "$output_directory/server.key"
chmod 0644 "$output_directory/ca.crt" "$output_directory/server.crt"

openssl verify -CAfile "$output_directory/ca.crt" "$output_directory/server.crt"
echo "EAP PKI created in $output_directory for server name $server_name"
echo "Keep ca.key offline; only ca.crt, server.crt, and server.key are mounted by Compose."
