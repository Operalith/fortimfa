.PHONY: fmt vet test build check compose-up compose-down eap-pki radius-secrets eap-config-check

fmt:
	gofmt -w cmd internal migrations

vet:
	go vet ./...

test:
	go test -race ./...

build:
	mkdir -p bin
	go build -trimpath -o bin/fortimfa ./cmd/fortimfa

check: fmt vet test build

compose-up:
	docker compose up -d --build

compose-down:
	docker compose down

eap-pki:
	EAP_SERVER_NAME="$${EAP_SERVER_NAME:-fortimfa-radius.local}" ./scripts/generate-eap-pki.sh

radius-secrets:
	./scripts/generate-radius-secrets.sh

eap-config-check:
	docker compose --profile eap build radius-eap
	docker compose --profile eap run --rm --no-deps radius-eap radiusd -XC
