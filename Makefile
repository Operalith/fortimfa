.PHONY: fmt vet test build check compose-up compose-down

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
