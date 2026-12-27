# Nexora Agent (Go). The Node.js agent in src/ keeps its npm scripts.
#
#   make build      host binary in build/bin/nexora-agent
#   make test       go vet + tests (race detector)
#   make cross      static binaries for every release architecture
#   make package    deb, rpm, apk and Arch packages for every architecture
#   make release    cross + package + SHA256SUMS in build/release
#   make clean

VERSION ?= 3.0.0-rc.1
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
GO      ?= go
# node_modules carries a stray Go package; never let ./... reach it.
PKGS    := ./cmd/... ./internal/...
NFPM    ?= $(GO) run github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)
NFPM_VERSION ?= v2.49.2

LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)
GOFLAGS_BUILD := -trimpath -buildvcs=false -ldflags "$(LDFLAGS)"

# nfpm arch → GOARCH/GOARM
ARCHES := amd64 arm64 arm7 arm6 386 riscv64
FORMATS := deb rpm apk archlinux

BIN_DIR := build/bin
REL_DIR := build/release

.PHONY: build test cross package release clean FORCE

build:
	CGO_ENABLED=0 $(GO) build $(GOFLAGS_BUILD) -o $(BIN_DIR)/nexora-agent ./cmd/nexora-agent

test:
	$(GO) vet $(PKGS)
	$(GO) test -race -count=1 $(PKGS)

# Always built: Go knows best what has changed, a file's age doesn't.
$(BIN_DIR)/nexora-agent-linux-%: FORCE
	@mkdir -p $(BIN_DIR)
	@case "$*" in \
	  arm7) a=arm; v=7;; arm6) a=arm; v=6;; *) a=$*; v=;; esac; \
	  echo "build linux/$*"; \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$a GOARM=$$v $(GO) build $(GOFLAGS_BUILD) -o $@ ./cmd/nexora-agent

cross: $(addprefix $(BIN_DIR)/nexora-agent-linux-,$(ARCHES))

package: cross
	@mkdir -p $(REL_DIR)
	@mkdir -p build/stage
	@# nfpm doesn't expand variables in contents.src: stage each binary at a fixed path.
	@# Debian has one 32-bit ARM hard-float arch (armhf); its deb is built from
	@# the ARMv6 binary so it also runs on Raspberry Pi OS (ARMv6+VFP baseline).
	@# Alpine takes 3.0.0_rc1 for a version, but not 3.0.0_rc.1.
	@for arch in $(ARCHES); do \
	  install -m755 $(BIN_DIR)/nexora-agent-linux-$$arch build/stage/nexora-agent; \
	  for fmt in $(FORMATS); do \
	    [ "$$arch-$$fmt" = arm7-deb ] && continue; \
	    v=$(VERSION); \
	    [ "$$fmt" != apk ] || v=$$(echo "$$v" | sed 's/-\([a-z]*\)\.\([0-9]\)/-\1\2/'); \
	    ARCH=$$arch VERSION=$$v \
	      $(NFPM) package --config packaging/nfpm.yaml --packager $$fmt --target $(REL_DIR)/ >/dev/null || exit 1; \
	  done; \
	done
	@for arch in $(ARCHES); do \
	  d=$$(mktemp -d); \
	  install -D -m755 $(BIN_DIR)/nexora-agent-linux-$$arch $$d/nexora-agent-$(VERSION)/nexora-agent; \
	  cp -r packaging/systemd packaging/openrc packaging/config/agent.env packaging/scripts/postinstall.sh LICENSE README.md $$d/nexora-agent-$(VERSION)/; \
	  tar -C $$d --owner=0 --group=0 --sort=name -czf $(REL_DIR)/nexora-agent_$(VERSION)_linux_$$arch.tar.gz nexora-agent-$(VERSION); \
	  rm -rf $$d; \
	done
	@# GitHub renames files with a ~ in their name, and then SHA256SUMS and the
	@# installer would look for files that aren't there.
	@for f in $(REL_DIR)/*~*; do [ ! -e "$$f" ] || mv "$$f" "$$(echo "$$f" | tr '~' '-')"; done
	@! ls -1 $(REL_DIR) | grep '[^A-Za-z0-9._-]' || { echo "GitHub would rename these files" >&2; exit 1; }
	@ls -1 $(REL_DIR)

release: clean package
	install -m 0755 packaging/scripts/get.sh $(REL_DIR)/get.sh
	cd $(REL_DIR) && sha256sum * > SHA256SUMS
	@echo "Sign with: cosign sign-blob --yes --bundle $(REL_DIR)/SHA256SUMS.bundle $(REL_DIR)/SHA256SUMS"

clean:
	rm -rf build
