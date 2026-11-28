VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build rozaneh sing-box accel-ppp web test lab cross clean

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
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/...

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

test:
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
