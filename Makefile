GOOS ?= linux
GOARCH ?= amd64

.PHONY: build test clean
build:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o bin/wgf-vps ./cmd/vps
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o bin/wgf-home ./cmd/home

test:
	go vet ./... && go test ./...

clean:
	rm -rf bin
