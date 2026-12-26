VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

# TUNNEL_DOMAIN is the Mahan Tunnel service this build talks to
# (docs/tunnel-contract.md). A router can override it in its settings.
TUNNEL_DOMAIN ?=
LDFLAGS += -X main.defaultDomain=$(TUNNEL_DOMAIN)

.PHONY: build frpc frps rozaneh sing-box sing-box-musl accel-ppp web test lab cross clean

# The web panel is built into internal/panel/dist and embedded in mahan-agent.
# The built files are committed, so `make build` works without Node.
web:
	cd web && npm ci --no-audit --no-fund && npm run build

# Rozaneh (our own VPN) is built from its own repository next to this one.
ROZANEH_SRC ?= ../mahan-vpn

# ARCH is the target: amd64 (default) or arm64. amd64 binaries go to bin/,
# other architectures to bin/<arch>/.
ARCH ?= amd64
ifeq ($(ARCH),amd64)
BIN := bin
else
BIN := bin/$(ARCH)
endif

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/mahan-agent ./cmd/mrctl ./cmd/mahan-eoip ./cmd/mahan-tunnel

# frpc carries the Mahan Tunnel; the server runs the same version. frps is
# only for the tests. Pinned by version and the release's sha256 list.
FRP_VERSION := 0.72.1
FRP_SHA256_amd64 := 2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394
FRP_SHA256_arm64 := 3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d
FRP_DIR := frp_$(FRP_VERSION)_linux_$(ARCH)
FRP_TGZ := $(FRP_DIR).tar.gz

frpc: $(BIN)/frpc
frps: $(BIN)/frps

$(BIN)/frpc $(BIN)/frps:
	mkdir -p $(BIN) dist/cache
	test -f dist/cache/$(FRP_TGZ) || curl -fsSL -o dist/cache/$(FRP_TGZ) https://github.com/fatedier/frp/releases/download/v$(FRP_VERSION)/$(FRP_TGZ)
	echo "$(FRP_SHA256_$(ARCH))  dist/cache/$(FRP_TGZ)" | sha256sum -c -
	tar -xzf dist/cache/$(FRP_TGZ) -C $(BIN) --strip-components=1 $(FRP_DIR)/$(@F) $(FRP_DIR)/LICENSE
	mv $(BIN)/LICENSE $(BIN)/frp-LICENSE

# sing-box runs the V2Ray client and server. The official release is
# pinned by version and sha256 (GitHub's published digest).
SINGBOX_VERSION := 1.14.4
SINGBOX_SHA256_amd64 := 699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968
SINGBOX_SHA256_arm64 := 436441f76ee2f7fe21b5b2d426d3cb261a480455a704865789ad533e4273ec26
SINGBOX_DIR     := sing-box-$(SINGBOX_VERSION)-linux-$(ARCH)
SINGBOX_TGZ     := $(SINGBOX_DIR).tar.gz

sing-box: $(BIN)/sing-box

$(BIN)/sing-box:
	mkdir -p $(BIN) dist/cache
	test -f dist/cache/$(SINGBOX_TGZ) || curl -fsSL -o dist/cache/$(SINGBOX_TGZ) https://github.com/SagerNet/sing-box/releases/download/v$(SINGBOX_VERSION)/$(SINGBOX_TGZ)
	echo "$(SINGBOX_SHA256_$(ARCH))  dist/cache/$(SINGBOX_TGZ)" | sha256sum -c -
	tar -xzf dist/cache/$(SINGBOX_TGZ) -C $(BIN) --strip-components=1 $(SINGBOX_DIR)/sing-box

# The official builds above need glibc. Hosted mode often runs on a musl
# system (OpenWrt-based firmwares): `make ARCH=arm64 sing-box-musl` gets
# the official musl build as $(BIN)/musl/sing-box.
SINGBOX_MUSL_SHA256_amd64 := 8f7c5f0651238850d96a0e488e5473cd77ec1a0098f63942e943f475a12057ca
SINGBOX_MUSL_SHA256_arm64 := b95e25f921dc5e17a4cf13327243d1177642c7e35425bf5372862c477c359f56
SINGBOX_MUSL_DIR := sing-box-$(SINGBOX_VERSION)-linux-$(ARCH)-musl
SINGBOX_MUSL_TGZ := $(SINGBOX_MUSL_DIR).tar.gz

sing-box-musl: $(BIN)/musl/sing-box

$(BIN)/musl/sing-box:
	mkdir -p $(BIN)/musl dist/cache
	test -f dist/cache/$(SINGBOX_MUSL_TGZ) || curl -fsSL -o dist/cache/$(SINGBOX_MUSL_TGZ) https://github.com/SagerNet/sing-box/releases/download/v$(SINGBOX_VERSION)/$(SINGBOX_MUSL_TGZ)
	echo "$(SINGBOX_MUSL_SHA256_$(ARCH))  dist/cache/$(SINGBOX_MUSL_TGZ)" | sha256sum -c -
	tar -xzf dist/cache/$(SINGBOX_MUSL_TGZ) -C $(BIN)/musl --strip-components=1 $(SINGBOX_MUSL_DIR)/sing-box

# accel-ppp runs the PPTP, L2TP and SSTP servers. It is not packaged for
# Debian, so the pinned source release is built for Debian 12 in a
# debian:12 container (needs Docker; for arm64 on an x86 host also
# qemu-user-static, which runs the arm64 container).
ACCEL_VERSION := 1.15.0
ACCEL_SHA256  := 408a7c02d25633ee2370887b67338c722858548d5431a7490c2af7774856e279
ACCEL_SRC     := dist/cache/accel-ppp-$(ACCEL_VERSION).tar.gz
ACCEL_OUT     := dist/cache/accel-ppp-$(ACCEL_VERSION)-deb12-$(ARCH).tar.gz

accel-ppp: $(ACCEL_OUT)

$(ACCEL_OUT):
	mkdir -p dist/cache
	test -f $(ACCEL_SRC) || curl -fsSL -o $(ACCEL_SRC) https://github.com/accel-ppp/accel-ppp/archive/refs/tags/$(ACCEL_VERSION).tar.gz
	echo "$(ACCEL_SHA256)  $(ACCEL_SRC)" | sha256sum -c -
	packaging/accel-ppp/build.sh $(ACCEL_SRC) $(ACCEL_OUT) $(ARCH)

# Rozaneh's source is not public yet: without it the image is built without
# /usr/sbin/rozaneh and the Rozaneh tab cannot start its tunnels.
rozaneh:
	@if [ -d $(ROZANEH_SRC)/cmd/rozaneh ]; then \
		cd $(ROZANEH_SRC) && CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -ldflags "-s -w" -o $(CURDIR)/$(BIN)/rozaneh ./cmd/rozaneh; \
	else echo "rozaneh: $(ROZANEH_SRC) not found, skipping"; fi

# The tunnel tests run a real frpc and frps (bin/).
test: frpc frps
	go vet ./...
	go test ./...

# End-to-end test in network namespaces (root).
lab: build
	sudo ./tests/lab/run.sh

# Static binaries for the targets in the architecture doc.
cross:
	for arch in amd64 arm64 arm mips mipsle; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -ldflags "$(LDFLAGS)" -o dist/$$arch/ ./cmd/... ; \
	done

clean:
	rm -rf bin dist
