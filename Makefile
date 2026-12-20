GOOS ?= linux
GOARCH ?= amd64

# Use sudo for install steps unless already root.
SUDO := $(shell [ "$$(id -u)" = 0 ] || echo sudo)

.PHONY: build test clean install gateway-install home-install home-system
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

# On any machine, after git pull: reinstalls whichever service this machine
# has an env file for (both, if it runs both).
install:
	@found=; \
	if [ -f /etc/wgforward/gateway.env ]; then found=1; $(MAKE) --no-print-directory gateway-install || exit 1; fi; \
	if [ -f /etc/wgforward/home.env ]; then found=1; $(MAKE) --no-print-directory home-install || exit 1; fi; \
	[ -n "$$found" ] || { echo "No /etc/wgforward/gateway.env or home.env yet: run make gateway-install or make home-install first."; exit 1; }

# On the gateway server: make gateway-install
gateway-install:
	$(call install_service,gateway)

# On the home server:  make home-install
home-install: home-system
	$(call install_service,home)

# Idempotent host setup for VPN access to the LAN: IP forwarding now and at
# every boot, and a hint when nft is missing (the agent reports it too).
# Then Local DNS: the wgf-dns group always (wgf-home.service names it), and if
# dnsmasq is installed, its conf-dir writable by that group plus the root-side
# units that check and restart dnsmasq whenever the agent changes a file.
home-system:
	$(SUDO) install -m 644 deploy/wgf-home.sysctl.conf /etc/sysctl.d/99-wgforward.conf
	$(SUDO) sysctl -q -p /etc/sysctl.d/99-wgforward.conf
	@PATH="$$PATH:/usr/sbin:/sbin"; command -v nft >/dev/null || \
		echo "Note: nft not found. VPN access to the LAN needs it: sudo apt install nftables (Debian/Ubuntu) or sudo pacman -S nftables (Arch)."
	@PATH="$$PATH:/usr/sbin:/sbin"; getent group wgf-dns >/dev/null || $(SUDO) groupadd -r wgf-dns
	@PATH="$$PATH:/usr/sbin:/sbin"; if command -v dnsmasq >/dev/null; then \
		$(SUDO) install -d -m 2775 -o root -g wgf-dns /etc/dnsmasq.d && \
		$(SUDO) install -m 644 deploy/wgf-dnsmasq-reload.path deploy/wgf-dnsmasq-reload.service /etc/systemd/system/ && \
		$(SUDO) systemctl daemon-reload && \
		$(SUDO) systemctl enable --now wgf-dnsmasq-reload.path || exit 1; \
		grep -qs -e '^conf-dir=/etc/dnsmasq.d' /etc/dnsmasq.conf || grep -qs -e '^CONFIG_DIR=/etc/dnsmasq.d' /etc/default/dnsmasq || \
			echo "Note: /etc/dnsmasq.conf has no conf-dir=/etc/dnsmasq.d line, so dnsmasq ignores the Local DNS files. Add: conf-dir=/etc/dnsmasq.d/,*.conf"; \
	else \
		echo "Note: dnsmasq not found, so the Local DNS tab stays off. Install it to use it."; \
	fi
