GOOS ?= linux
GOARCH ?= amd64

# Use sudo for install steps unless already root.
SUDO := $(shell [ "$$(id -u)" = 0 ] || echo sudo)

.PHONY: build test clean gateway-install home-install
build:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o bin/wgf-gateway ./cmd/gateway
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o bin/wgf-home ./cmd/home

test:
	go vet ./... && go test ./...

clean:
	rm -rf bin

# install_service,<gateway|home>: run on the target machine from a checkout of this
# repo. Builds for the local machine, installs the binary and systemd unit, and
# restarts the service. On first install it creates /etc/wgforward/<name>.env
# from the example and stops so you can edit it; an existing env file is never
# overwritten.
define install_service
	@command -v go >/dev/null || { echo "Go is not installed (need 1.25+): https://go.dev/doc/install"; exit 1; }
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/wgf-$(1) ./cmd/$(1)
	$(SUDO) install -m 755 bin/wgf-$(1) /usr/local/bin/wgf-$(1)
	$(SUDO) install -m 644 deploy/wgf-$(1).service /etc/systemd/system/wgf-$(1).service
	$(SUDO) install -d -m 755 /etc/wgforward
	$(SUDO) systemctl daemon-reload
	@if [ ! -f /etc/wgforward/$(1).env ]; then \
		$(SUDO) install -m 600 deploy/$(1).env.example /etc/wgforward/$(1).env; \
		echo; \
		echo "Created /etc/wgforward/$(1).env from the example. Edit it, then run:"; \
		echo "  sudo systemctl enable --now wgf-$(1)"; \
	else \
		$(SUDO) systemctl enable wgf-$(1) && $(SUDO) systemctl restart wgf-$(1) && \
		echo && systemctl --no-pager --lines=5 status wgf-$(1); \
	fi
endef

# On the gateway server: make gateway-install
gateway-install:
	$(call install_service,gateway)

# On the home server:  make home-install
home-install:
	$(call install_service,home)
