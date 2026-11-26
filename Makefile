PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin
GO ?= go

.PHONY: all build test install install-cap smoke clean

all: build

build: bin/win-ping bin/win-tracert

bin/win-ping: $(shell find cmd internal -name '*.go') go.mod go.sum
	@mkdir -p bin
	$(GO) build -trimpath -ldflags "-s -w" -o $@ ./cmd/win-ping

bin/win-tracert: $(shell find cmd internal -name '*.go') go.mod go.sum
	@mkdir -p bin
	$(GO) build -trimpath -ldflags "-s -w" -o $@ ./cmd/win-tracert

test:
	$(GO) test ./...

install: build
	@mkdir -p $(BINDIR)
	install -m 0755 bin/win-ping $(BINDIR)/win-ping
	install -m 0755 bin/win-tracert $(BINDIR)/win-tracert
	@echo "Installed to $(BINDIR)"
	@echo "Raw ICMP still needs a capability:"
	@echo "  sudo setcap cap_net_raw+ep $(BINDIR)/win-ping $(BINDIR)/win-tracert"
	@echo "Or run: make install-cap"

install-cap: install
	sudo setcap cap_net_raw+ep $(BINDIR)/win-ping $(BINDIR)/win-tracert

smoke: build
	unshare -Urn sh -c 'ip link set lo up; ./bin/win-ping -n 1 127.0.0.1 >/dev/null && ./bin/win-tracert -d -h 1 127.0.0.1 >/dev/null'
	@echo "live ICMP smoke test passed"

clean:
	rm -rf bin
