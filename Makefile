PREFIX ?= /usr
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
export GO111MODULE := on
VERSION ?= $(shell git describe --always --dirty --match 'hysteriaguard-v*' 2>/dev/null || printf 0.1.0-dev)

all: hysteriaguard

MAKEFLAGS += --no-print-directory

hysteriaguard: $(wildcard *.go) $(shell find config daemon device transport tun -name '*.go' -type f)
	go build -trimpath -ldflags "-X main.Version=$(VERSION)" -o "$@" .

install: hysteriaguard
	@install -v -d "$(DESTDIR)$(BINDIR)" && install -v -m 0755 "$<" "$(DESTDIR)$(BINDIR)/hysteriaguard"

test:
	go test ./...

clean:
	rm -f hysteriaguard

.PHONY: all clean test install
