GO        ?= go
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
export CGO_ENABLED=0

.PHONY: build build-all dist test vet integration s3-integration consul-integration proxy-integration schema clean

build:
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/nfsync ./cmd/nfsync

build-all:
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/nfsync-linux-amd64 ./cmd/nfsync
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o dist/nfsync-linux-arm64 ./cmd/nfsync

# Release archives (Terraform style): dist/nfsync_<version>_linux_<arch>.zip + SHA256SUMS.
dist:
	./scripts/dist.sh $(VERSION)

# Container image for the host's architecture from the dist zips, loaded as
# nfsync:<version> (scripts/container.sh; the release job pushes both arches).
.PHONY: container
container: dist
	./scripts/container.sh load $(VERSION)

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

# Integration tests need CAP_NET_ADMIN; run them in a throwaway container.
integration:
	./test/integration/run.sh

# s3 source tests against a real MinIO; runs in throwaway containers.
s3-integration:
	./test/s3/run.sh

# consul source, watch trigger and publish tests against a real Consul (dev
# mode, ACLs on); runs in throwaway containers.
consul-integration:
	./test/consul/run.sh

# proxy mode (nfsync + HAProxy + nftables) end to end; runs in throwaway
# containers.
proxy-integration:
	./test/proxy/run.sh

schema: build
	./bin/nfsync schema > schema/v1.json

clean:
	rm -rf bin dist
