GOCACHE ?= $(CURDIR)/.go-cache
ZIG_GLOBAL_CACHE_DIR ?= $(CURDIR)/.zig-cache
export GOCACHE ZIG_GLOBAL_CACHE_DIR
EXE := $(shell go env GOEXE)

.PHONY: all build test generate stage0 check-blobs e2e-build clean
all: build

check-blobs:
	@for arch in 386 amd64 arm64; do \
		test -s internal/stage0/stage0_windows_$$arch.bin || \
		{ echo "Missing $$arch loader. Run: make generate" >&2; exit 1; }; \
	done

build: check-blobs
	CGO_ENABLED=0 go build -trimpath -o churro$(EXE) ./cli

test: check-blobs
	CGO_ENABLED=0 go test ./...

generate stage0:
	go generate ./...

E2E_ARCH ?= amd64
e2e-build: check-blobs
	bash scripts/build-e2e.sh $(E2E_ARCH) build/e2e/$(E2E_ARCH)

clean:
	rm -rf build .go-cache .zig-cache churro churro.exe
