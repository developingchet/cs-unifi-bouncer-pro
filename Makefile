.PHONY: build test race lint clean docker-build docker-test run

build:
	go build -ldflags="-s -w -X main.Version=dev" -o cs-unifi-bouncer-pro ./cmd/bouncer

test:
	go test ./...

race:
	go test -race ./... -count=1 -timeout=120s

lint:
	golangci-lint run ./...

clean:
	rm -f cs-unifi-bouncer-pro bouncer bouncer.exe
	rm -rf dist/

docker-build:
	docker build -t cs-unifi-bouncer-pro:local .

docker-test: docker-build
	bash scripts/test-seccomp.sh

run:
	docker compose up -d
