# git-bouncer sandbox image.
#
# Built locally on first use from the copy of this file inside the npm package, so you're not
# trusting a prebuilt image from anyone. What's pinned:
#   - the base image by digest (Dependabot proposes updates)
#   - osv-scanner by version + the SHA256 published in its release's SHA256SUMS
# What isn't: Debian packages come from the distribution's signed repositories when the image is
# built (on first use of each git-bouncer version, and again when the image is 14 days old). Every
# build upgrades all of them, so they include Debian's security updates as of that build. Node, npm
# and osv-scanner come with the pins above and change only with a git-bouncer release.
# The final image has no curl/wget, and runs as an unprivileged user.

# ---- stage 1: fetch and verify osv-scanner -----------------------------------------------------
FROM docker.io/library/node:24-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4 AS fetch
ARG TARGETARCH
ARG OSV_VERSION=2.7.1
ARG OSV_SHA256_amd64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SHA256_arm64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81
# --error-on=any: a package index that can't be fetched (the security archive, for one) stops the build
# instead of quietly installing older packages.
RUN apt-get update --error-on=any \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
# The architecture comes from the builder (TARGETARCH), or from the image itself when a builder doesn't
# set it (Docker's classic builder): never a guess.
RUN set -eu; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
      amd64) sha="$OSV_SHA256_amd64" ;; \
      arm64) sha="$OSV_SHA256_arm64" ;; \
      *) echo "unsupported architecture: $arch" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o /osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_${arch}"; \
    echo "${sha}  /osv-scanner" | sha256sum -c -; \
    chmod 0755 /osv-scanner

# ---- stage 2: the sandbox ----------------------------------------------------------------------
FROM docker.io/library/node:24-trixie-slim@sha256:4d00acb4bcc42c454c4eb801526f7ad7f772ea3bd4fd168c5cc2e384abcbb9d4
LABEL org.opencontainers.image.title="git-bouncer sandbox" \
      org.opencontainers.image.source="https://github.com/ylove/git-bouncer" \
      org.opencontainers.image.licenses="Apache-2.0" \
      dev.git-bouncer.sandbox="1"
# `apt-get upgrade` matters: the base image is pinned by digest, so without it the packages in the base
# (the C library, zlib, zstd, OpenSSL...) would stay as they were on the day of that digest. With it, every
# build (first use, and again every 14 days) picks up Debian's security updates for all of them.
RUN apt-get update --error-on=any \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 # Programs the scanner never starts are removed, so nothing else in the sandbox can use them either.
 && rm -f /usr/local/bin/yarn /usr/local/bin/yarnpkg /usr/local/bin/corepack /usr/local/bin/npx \
          /usr/lib/git-core/git-daemon /usr/lib/git-core/git-shell /usr/lib/git-core/git-http-backend \
          /usr/lib/git-core/git-remote-ext /usr/lib/git-core/scalar /usr/bin/git-shell /usr/bin/scalar \
 && rm -rf /opt/yarn-* /usr/local/lib/node_modules/corepack \
 && useradd --uid 10001 --user-group --no-create-home --home-dir /tmp --shell /usr/sbin/nologin scan \
 # No program in the image keeps a setuid or setgid bit (no-new-privileges already neutralises them).
 && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
 # The scanner runs from a copy of node that the sandbox user can execute but not read. Linux makes a
 # process started from an unreadable program "non-dumpable": other processes of the same user (git, npm,
 # osv-scanner, anything they are tricked into starting) cannot read its memory, attach to it, or open
 # its files through /proc. The scanner holds the report nonce and the pipe the report travels on, so a
 # process in the sandbox cannot learn the nonce or write a forged report in the scanner's place.
 && install -o root -g root -m 0111 "$(command -v node)" /opt/scan-node
COPY --from=fetch /osv-scanner /usr/local/bin/osv-scanner
COPY osv-scanner.toml /opt/bouncer/osv-scanner.toml
COPY scanner/ /opt/bouncer/scanner/
# The egress proxy runs from this same image, in a second container next to the sandbox (src/runtimes/container.js).
COPY proxy/ /opt/bouncer/proxy/
ENV HOME=/tmp NPM_CONFIG_UPDATE_NOTIFIER=false NODE_ENV=production
USER 10001:10001
WORKDIR /work
HEALTHCHECK NONE
# No entrypoint script from the base image: the command below is all that starts.
ENTRYPOINT []
# The host starts this idle process, runs the scanner with `exec`, reads results, then removes the container.
# One hour at most: a sandbox that the host never removed (a crash, a kill -9) ends on its own.
CMD ["sleep", "3600"]
