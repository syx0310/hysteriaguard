PREFIX ?= /usr
DESTDIR ?=
BINDIR ?= $(PREFIX)/bin
export GO111MODULE := on
VERSION ?= $(shell git describe --always --dirty --match 'hysteriaguard-v*' 2>/dev/null || printf 0.1.0-dev)

all: hyg

MAKEFLAGS += --no-print-directory

hyg:
	go build -trimpath -ldflags "-X main.Version=$(VERSION)" -o "$@" .

install: hyg
	@install -v -d "$(DESTDIR)$(BINDIR)" && install -v -m 0755 "$<" "$(DESTDIR)$(BINDIR)/hyg"

test:
	go test ./...

clean:
	rm -f hyg hysteriaguard

.PHONY: all clean hyg test install
