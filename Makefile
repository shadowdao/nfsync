GO        ?= go
VERSION   ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS   := -s -w -X main.version=$(VERSION)
export CGO_ENABLED=0

.PHONY: race build build-all dist test vet integration s3-integration consul-integration proxy-integration systemd-integration schema clean packer-validate tf-validate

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
	# The proxy's goroutine engine (NFSYNC_PROXY_ENGINE=goroutine) too.
	NFSYNC_PROXY_ENGINE=goroutine $(GO) test ./internal/proxy/...

# The race detector needs cgo; only the test binary uses it, the shipped binary stays static.
race:
	CGO_ENABLED=1 $(GO) test -race ./...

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

# proxy mode (agent, built-in proxy and nftables) end to end; runs in throwaway
# containers.
proxy-integration:
	./test/proxy/run.sh

# The units from packaging/ under a real systemd (privileged container).
systemd-integration:
	./test/systemd/run.sh

# AWS deployment code (packaging/packer, deploy/terraform): fmt + validate (and the
# module's mocked plan tests, terraform test) with
# the official images, so neither tool has to be installed. The sources go in
# on stdin (works with a remote Docker daemon too). Needs network access for
# plugin/provider downloads; no AWS credentials.
PACKER_IMAGE    ?= hashicorp/packer:latest
TERRAFORM_IMAGE ?= hashicorp/terraform:latest
DOCKER_RUN      := docker run --rm -i -e HOME=/tmp -e CHECKPOINT_DISABLE=1 --entrypoint /bin/sh

packer-validate:
	tar -cf - packaging docs/release-signing-key.asc | $(DOCKER_RUN) $(PACKER_IMAGE) -c '\
		set -e; mkdir /tmp/w && tar -xf - -C /tmp/w && cd /tmp/w/packaging/packer && \
		packer fmt -check -diff . && packer init . >/dev/null && \
		for arch in arm64 amd64; do \
			packer validate -var nfsync_version=0.0.0 -var arch=$$arch . ; \
			packer validate -var nfsync_version=0.0.0 -var arch=$$arch -var nfsync_zip=nfsync-proxy.pkr.hcl . ; \
		done'

tf-validate:
	tar -cf - deploy/terraform | $(DOCKER_RUN) $(TERRAFORM_IMAGE) -c '\
		set -e; mkdir /tmp/w && tar -xf - -C /tmp/w && cd /tmp/w/deploy/terraform && \
		terraform fmt -check -diff -recursive . && \
		for d in modules/nfsync-proxy examples/basic; do \
			echo "== $$d"; (cd $$d && terraform init -backend=false -input=false >/dev/null && terraform validate) || exit 1; \
		done; \
		cd modules/nfsync-proxy && terraform test'

schema: build
	./bin/nfsync schema > schema/v1.json

clean:
	rm -rf bin dist
