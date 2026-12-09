# syntax=docker/dockerfile:1
#
# nfsync container image: exactly the released static binary on distroless.
#
# The build context is the directory scripts/dist.sh wrote (dist/), not the
# source tree: the binary is taken from the release zip for the target
# architecture after checking the zip against SHA256SUMS, so the binary in
# the image is byte-identical to the one in the signed release.
#
#   ./scripts/dist.sh 0.1.0
#   docker buildx build -f packaging/container/Dockerfile --build-arg VERSION=0.1.0 \
#     --platform linux/amd64,linux/arm64 dist/
#
# scripts/container.sh wraps this (local --load builds and the release push).
# The only RUN step is in a stage that always runs on the build host
# (--platform=$BUILDPLATFORM), so cross-architecture builds need no QEMU.

# distroless static, Debian 13 (CA certificates, /etc/passwd, tzdata; no
# shell, no package manager). Multi-arch index digest; update deliberately.
ARG BASE_IMAGE=gcr.io/distroless/static-debian13:latest@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
ARG EXTRACT_IMAGE=docker.io/library/alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

FROM --platform=$BUILDPLATFORM ${EXTRACT_IMAGE} AS extract
ARG VERSION
ARG TARGETARCH
WORKDIR /dist
COPY nfsync_${VERSION}_linux_${TARGETARCH}.zip nfsync_${VERSION}_SHA256SUMS ./
RUN set -eu; \
    test -n "${VERSION}" || { echo "--build-arg VERSION is required" >&2; exit 1; }; \
    zip="nfsync_${VERSION}_linux_${TARGETARCH}.zip"; \
    grep "  ${zip}\$" "nfsync_${VERSION}_SHA256SUMS" | sha256sum -c -; \
    mkdir out && unzip -q "${zip}" nfsync LICENSE -d out

FROM ${BASE_IMAGE}
ARG VERSION
ARG REVISION=unknown
LABEL org.opencontainers.image.title="nfsync" \
      org.opencontainers.image.description="Keeps nftables IP allow/deny lists in sync from a signed source" \
      org.opencontainers.image.source="https://github.com/shadowdao/nfsync" \
      org.opencontainers.image.url="https://github.com/shadowdao/nfsync" \
      org.opencontainers.image.documentation="https://github.com/shadowdao/nfsync/blob/main/docs/kubernetes.md" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=extract --chmod=0755 /dist/out/nfsync /usr/bin/nfsync
COPY --from=extract --chmod=0644 /dist/out/LICENSE /usr/share/doc/nfsync/LICENSE
# Root: the agent needs CAP_NET_ADMIN in the host network namespace (the
# Kubernetes manifests drop every other capability).
USER 0:0
ENTRYPOINT ["/usr/bin/nfsync"]
CMD ["run", "--config", "/etc/nfsync/agent.json"]
