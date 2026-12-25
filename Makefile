VERSION ?= 0.2.0

.PHONY: build test vet fmt sync-fingerprints check-sync

build:
	go build -ldflags "-X main.version=$(VERSION)" -o argus ./cmd/argus

test:
	go test ./...

fmt:
	gofmt -l .

vet:
	go vet ./...

# Copy canonical fingerprints into the embedded defaults directory.
sync-fingerprints:
	rm -rf internal/fingerprint/defaults
	cp -r fingerprints internal/fingerprint/defaults

# Fail if the embedded copy drifted from the canonical source.
check-sync:
	diff -r fingerprints internal/fingerprint/defaults
