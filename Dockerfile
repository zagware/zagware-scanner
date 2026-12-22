# Every base image is pinned by digest, not by a mutable tag. A repointed tag
# or compromised namespace (the TeamPCP vector cited below) would substitute
# ca-certificates (the CA bundle every checksum download here trusts), git
# (which clones untrusted PR branches at runtime), python3, or the Go toolchain
# that compiles KICS -- without changing a single tracked line. See SUP-10.
# Resolve with `docker buildx imagetools inspect <ref>`; re-pin deliberately,
# not on every build.

# Runtime base. Wolfi, not debian:bookworm-slim, and the reason is measurable
# rather than aesthetic: bookworm-slim contributed 105 critical/high CVEs, of
# which exactly ZERO were fixable -- 70 carried Debian's "won't fix" and 35 had
# no fix at all. `apt upgrade` could not have closed one of them; only leaving
# the distro could. 44 of those 105 came from perl, present solely because
# Debian's git depends on it, and 24 more from python 3.11. Wolfi's git needs
# no perl and it ships python 3.13, so the OS contribution drops to zero.
#
# Trade-off, recorded so it is a decision and not an accident: Chainguard's
# free tier publishes only :latest and garbage-collects older digests, so this
# pin can eventually become unpullable. That forces periodic re-pinning, which
# a rolling base wants anyway. Mirror the digest into our own registry if
# reproducible rebuilds of old tags ever become a hard requirement.
ARG WOLFI_DIGEST=sha256:2784fca8e78c1f0625487a63bc01b0c86c5fe66c1f3f67ed6bbed48aa6f16200

# Debian is still used for the download/verify stage only: it has dpkg, which
# the Syft and Grype .deb artifacts need. Nothing from this stage's filesystem
# reaches the runtime image except the four verified binaries.
ARG DEBIAN_DIGEST=sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

# Go toolchain for the KICS build. The toolchain version is a security input,
# not an implementation detail -- KICS's go.mod declares go 1.26.2, and that
# exact stdlib is what the released binary was compiled against and what showed
# up as stdlib CVEs in scans of this image. The toolchain is re-pinned whenever
# a Go patch release closes stdlib advisories that appear in our own scans:
# 1.26.5 left five (GO-2026-5026/5972/5942/6088/6090), all fixed in 1.26.6;
# 1.26.10 adds the crypto/x509 blocklist for the compromised eMudhra
# intermediate keys (CVE-2026-111943); 1.26.11 fixes GO-2026-6859 (net/http);
# 1.26.12 fixes GO-2026-7037 and GO-2026-7051. Every stdlib finding attributed
# to `kics` or `cbomkit-theia` is ours to clear here -- unlike the vendor-built
# binaries, where only the vendor's next release can move the number.
#
# The tag travels with the digest as GO_VERSION rather than being retyped at
# each FROM. It used to be a bare `golang:1.26.5` literal in three places --
# two FROMs here and the pullability check in tool-currency.yml -- none of
# which any test tied to GO_DIGEST, so a re-pin could leave a tag and a digest
# that disagree and nothing would say so.
ARG GO_VERSION=1.26.12
ARG GO_DIGEST=sha256:32e4116251cf38ec753a68834050bf4c973d3fd6678ffc02a0d932d1bcd4b0f3

# ── KICS: built from source at a pinned commit, not downloaded ────────────────
# Checkmarx stopped publishing release binaries after v2.1.20 -- v2.1.21 is a
# tag with zero assets, and v2.1.17 through v2.1.19 shipped none either. Pinning
# to the last release that happens to have a tarball means freezing on an
# artifact whose vendored dependencies only rot further.
#
# Building is also the stronger supply-chain position. TeamPCP compromised
# Checkmarx's GitHub Actions and Docker Hub in March-April 2026 -- their
# *release pipeline*. A source build at a content-addressed commit does not
# trust that pipeline at all, and publish.yml's SUP-15 step still proves the
# commit is what refs/tags/v${KICS_VERSION} resolves to.
#
# Measured effect: the v2.1.20 binary carried 23 critical/high in its vendored
# modules, mostly Go stdlib from the toolchain it was built with. The same code
# rebuilt with Go 1.26.7 carries 2 -- both containerd advisories (GO-2026-5064,
# GO-2026-5338), fixed only in the containerd/v2 module line that KICS does not
# use, so they have no fix available to us at all.
#
# One commit now yields BOTH the binary and the query rules, so they can no
# longer drift apart the way a separate binary pin and rules pin could.
FROM golang:${GO_VERSION}@${GO_DIGEST} AS kicsbuild

ARG KICS_VERSION=2.1.21
ARG KICS_RULES_COMMIT=3778c88b04d04c861c98234069010930079176c3

WORKDIR /src
# Fetch the commit directly rather than cloning a branch: content-addressed, so
# immune to tag rewrites and force-pushes.
RUN git init -q . \
    && git remote add origin https://github.com/Checkmarx/kics.git \
    && git fetch --depth=1 --quiet origin ${KICS_RULES_COMMIT} \
    && git checkout --quiet ${KICS_RULES_COMMIT}

# Vendored-module overrides. We compile KICS, so a fixed module release is a
# remedy we can apply ourselves -- promote.yml's gate counts every `kics`
# finding as ours for exactly that reason. v2.1.21's go.mod pins modules that
# promotion runs blocked on:
#   golang.org/x/net             v0.56.0 -> v0.64.0  GO-2026-6603/6610/6611/6612/6617, GO-2026-7051
#   google.golang.org/grpc       v1.82.1 -> v1.84.0  GHSA-2v4p-qf9q-27wj, GHSA-vp52-pcj8-j9qc
#                                                    (fixed 1.83.2; go-getter v1.8.10 needs 1.84.0)
#   go-jose/go-jose/v4           v4.1.4  -> v4.1.6   GHSA-mgcc-cww5-fp2q
#   klauspost/compress           v1.18.7 -> v1.20.2  GO-2026-6865 (2026-12-03 run)
#   go-openapi/swag/yamlutils    v0.26.0 -> v0.28.0  GHSA-hwp8-w8pv-xq8f (fixed 0.27.1)
#   hashicorp/go-getter          v1.8.6  -> v1.8.10  CVE-2026-19585, CVE-2026-88922 (Medium)
#   go.opentelemetry.io/otel     v1.44.0 -> v1.47.0  GHSA-q7gw-24fr-5p69, GHSA-8wmf-6v46-5gfg
#       (/trace, /sdk)                               (Medium, Low)
#   helm.sh/helm/v3              v3.21.2 -> v3.21.4  no advisory of its own: x/net v0.64.0
#                                                    requires x/crypto v0.60.0, which dropped the
#                                                    openpgp package v3.21.2 imports. v3.21.4 uses
#                                                    the maintained ProtonMail fork. Requested by
#                                                    package path so go.sum gains the fork's sums.
# KICS v2.2.x is not adopted wholesale (see CHANGELOG 3.5.0; still true of
# v2.2.3): it removes --disable-full-descriptions, which scanner.py passes, and
# requests the GitHub releases API on every scan with no way to turn it off.
# `go get` verifies every new module against sum.golang.org, the
# same transparency log behind the rest of this build, and raises whatever the
# new versions require (x/crypto, x/sys, x/text, x/tools ... by MVS) -- the
# build log's "go: upgraded" lines are the full list. Drop each override once
# the pinned KICS release carries an equal or newer version.
RUN go get \
        golang.org/x/net@v0.64.0 \
        google.golang.org/grpc@v1.84.0 \
        github.com/go-jose/go-jose/v4@v4.1.6 \
        github.com/klauspost/compress@v1.20.2 \
        github.com/go-openapi/swag/yamlutils@v0.28.0 \
        github.com/hashicorp/go-getter@v1.8.10 \
        go.opentelemetry.io/otel@v1.47.0 \
        go.opentelemetry.io/otel/trace@v1.47.0 \
        go.opentelemetry.io/otel/sdk@v1.47.0 \
        helm.sh/helm/v3/pkg/provenance@v3.21.4

# CGO_ENABLED=0 for a static binary -- the runtime base is a different libc
# from the build base, and static is what makes that safe.
# -trimpath keeps build paths out of the binary so the output is reproducible.
# `make build` is not used: it depends on `generate`, which needs a JRE for
# ANTLR. The generated sources are committed, so the documented plain-go-build
# path in docs/getting-started.md is sufficient and avoids pulling Java in.
RUN CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w \
            -X github.com/Checkmarx/kics/v2/internal/constants.SCMCommit=${KICS_RULES_COMMIT} \
            -X github.com/Checkmarx/kics/v2/internal/constants.Version=v${KICS_VERSION}" \
        -o /out/kics cmd/console/main.go \
    && /out/kics version

# Query rules from the same tree as the binary above.
RUN mkdir -p /out/iac-rules/assets \
    && cp -r assets/queries assets/libraries /out/iac-rules/assets/

# ── CBOMkit-theia: built from source at a pinned commit, not downloaded ───────
# Cryptographic asset inventory (CBOM) of certificates and OpenSSL config,
# Apache-2.0 (PQCA, Linux Foundation; originally IBM Research). Built exactly
# like KICS above, for the same reasons: a content-addressed commit trusts no
# release pipeline, and publish.yml's SUP-15 step proves the commit is what
# refs/tags/${THEIA_VERSION} resolves to. v1.1.2's go.mod declares go 1.26.1,
# so the shared GO_VERSION toolchain above builds it -- no second toolchain.
FROM golang:${GO_VERSION}@${GO_DIGEST} AS theiabuild

ARG THEIA_VERSION=v1.1.2
ARG THEIA_COMMIT=dcd95ac86d1cbe6e867ff3ee059b9ef77bac6a59

WORKDIR /src
# Fetch the commit directly rather than cloning a branch: content-addressed, so
# immune to tag rewrites and force-pushes.
RUN git init -q . \
    && git remote add origin https://github.com/cbomkit/cbomkit-theia.git \
    && git fetch --depth=1 --quiet origin ${THEIA_COMMIT} \
    && git checkout --quiet ${THEIA_COMMIT}

# Vendored-module overrides. We compile theia, so a fixed module release is a
# remedy we can apply ourselves -- tool-currency/promote attribute every
# `cbomkit-theia` finding to us for exactly that reason. Measured effect
# (govulncheck -mode binary, docs/specs/cbom-spike.md §1.2): 57 findings as
# pinned -> 1 (GO-2026-6859, net/http stdlib, fixed in go1.26.11; it affects
# kics and govulncheck equally and goes away with the next GO_VERSION bump).
#   golang.org/x/crypto              -> v0.60.0  17 advisories (v0.60.0 is x/net v0.64.0's minimum)
#   golang.org/x/net                 -> v0.64.0  15 advisories, then GO-2026-7051
#   containerd/containerd/v2         -> v2.4.2   11 advisories
#   google.golang.org/grpc           -> v1.85.0   4 advisories
#   go.opentelemetry.io/otel(/trace) -> v1.47.0   3 advisories
#   golang.org/x/text                -> v0.44.0   2 advisories
#   klauspost/compress               -> v1.20.2   2 advisories
#   moby/sys/user                    -> v0.5.1    1 advisory
#   andybalholm/brotli               -> v1.2.7    1 advisory
#   moby/go-archive                  -> v0.3.0    GHSA-hfg8-hc9c-6c3h (High). govulncheck
#                                                 misses it but Grype does not, and it was
#                                                 the one actionable finding promote.yml's
#                                                 gate attributed to cbomkit-theia
# Most of this surface (containerd, grpc, otel, moby) is vendored for theia's
# `image` subcommand, which scanner.py never calls; compiling it out would mean
# forking, so the override list is the price. `go mod tidy` afterwards is
# required: the containerd bump pulls in containerd/log/otel, whose go.sum
# entry is otherwise missing. Both verify every module against sum.golang.org.
# The bumps raise the go directive to 1.26.6, still within GO_VERSION. Drop
# each override once the pinned theia release carries an equal or newer version.
RUN go get \
        golang.org/x/net@v0.64.0 \
        golang.org/x/crypto@v0.60.0 \
        golang.org/x/text@v0.44.0 \
        google.golang.org/grpc@v1.85.0 \
        github.com/containerd/containerd/v2@v2.4.2 \
        github.com/klauspost/compress@v1.20.2 \
        github.com/andybalholm/brotli@v1.2.7 \
        go.opentelemetry.io/otel@v1.47.0 \
        go.opentelemetry.io/otel/trace@v1.47.0 \
        github.com/moby/sys/user@v0.5.1 \
        github.com/moby/go-archive@v0.3.0 \
    && go mod tidy

# Static, reproducible build -- same flags and rationale as KICS above.
RUN CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X github.com/cbomkit/cbomkit-theia/scanner.Version=${THEIA_VERSION}" \
        -o /out/cbomkit-theia . \
    && /out/cbomkit-theia --help >/dev/null

# ── zagware-cryptoscan-go: our own Go-source and key-file CBOM detector ───────
# Why ours: no embeddable OSS tool inventories Go crypto usage (crypto/*,
# golang.org/x/crypto, tls.Config literals) or standalone key files without
# dragging in its own module graph -- theia inventories keys only through its
# gitleaks-based secrets plugin, which duplicates betterleaks (cbom.md §7).
# It is stdlib-only (go.mod has no requirements; GOPROXY=off proves it at
# build time), so its vulnerability surface is exactly the Go stdlib that
# GO_VERSION already pins and tracks for kics and theia -- no vendored modules
# to override, nothing new for tool-currency to watch.
#
# `go vet` and the test suite gate the image: a rule or parser regression fails
# the build rather than shipping a detector that silently finds nothing. The
# binary reports the scanner's own version, read from scanner.py so the two can
# never disagree and no extra build ARG has to be bumped on release.
FROM golang:${GO_VERSION}@${GO_DIGEST} AS cryptoscanbuild
ENV GOPROXY=off GOFLAGS=-mod=readonly
WORKDIR /src
COPY tools/cryptoscan-go/ ./
RUN go vet ./... && go test ./...
COPY src/scanner.py /tmp/scanner.py
RUN ZAGWARE_VERSION="$(sed -n 's/^__version__ = "\([^"]*\)"$/\1/p' /tmp/scanner.py)" \
    && test -n "${ZAGWARE_VERSION}" \
    && CGO_ENABLED=0 go build -trimpath \
        -ldflags "-s -w -X main.version=${ZAGWARE_VERSION}" \
        -o /out/zagware-cryptoscan-go . \
    && test "$(/out/zagware-cryptoscan-go -version)" = "${ZAGWARE_VERSION}"

# ── Download/verify stage: Syft, Grype, Betterleaks ───────────────────────────
# curl and dpkg are only needed here; the runtime image has neither.
FROM debian:bookworm-slim@${DEBIAN_DIGEST} AS builder

# v1.58.0 (like Grype v0.124.0) is built with a Go that carries the December
# stdlib fixes and drops the vulnerable blakesmith/ar. Its one remaining
# critical/high is GO-2026-7051 in x/net v0.63.0, fixed in v0.64.0, which no
# Syft or Grype release carries yet.
ARG SYFT_VERSION=v1.58.0
ARG SYFT_CHECKSUM=3ab35d152de55f3a76a48deda327e3a8c81aa7a18897e031a840d659a4ae5009

# Grype v0.112.0 was four minor releases behind and carried 22 critical/high in
# its own vendored modules -- an unacceptable posture for a vulnerability
# scanner. Keep it current: v0.121.1 cleared every vendored-module advisory the
# 2026-11-03 promotion run attributed to it, and v0.122.1 cleared GO-2026-6888
# (brotli, known-exploited) from the 2026-12-03 run. See "Our vulnerability
# posture" in README.md for what is left.
ARG GRYPE_VERSION=v0.124.0
ARG GRYPE_CHECKSUM=a14ce619a68fc75982b570516d111db5e330274607fc1712da9b36b8805bdba4

# 1.8.0 split generic-api-key into generic-api-key / generic-password /
# generic-credential-uri. Secrets ids are derived from file:rule_id:line, so a
# consumer suppression pinned to an old generic-api-key finding stops matching
# and the finding returns as net-new once. Base and head are scanned with the
# same image, so the PR diff itself is unaffected. See CHANGELOG.
#
# 2.x changed the CLI, the config schema and the report format; scanner.py's
# run_secrets_scan() speaks only 2.x. It was adopted because no 1.x release
# carries the klauspost/compress fix (GHSA-fpmh-frq8-7rj8). Like 1.10, it never
# loads a scanned repo's own .betterleaks.toml / .gitleaks.toml, so a pull
# request cannot ship an allowlist that hides its own secrets.
ARG BETTERLEAKS_VERSION=2.0.3
ARG BETTERLEAKS_CHECKSUM=08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac

# osv-scanner: cross-ecosystem advisory matching for the core image. Static Go
# binary, SHA256-pinned exactly like Syft/Grype. The release carries SLSA
# provenance (multiple.intoto.jsonl) rather than a cosign signature, and
# publish.yml checks this checksum against the release's own signed-by-nothing
# osv-scanner_SHA256SUMS manifest -- that closes transcription error, not
# substitution. Verifying multiple.intoto.jsonl is the outstanding gap; it is
# NOT the equivalent of the Syft/Grype cosign step, and this comment used to
# claim it was.
ARG OSV_SCANNER_VERSION=v2.8.0
ARG OSV_SCANNER_CHECKSUM=8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# ── Syft — SHA256-verified .deb ───────────────────────────────────────────────
# Anchore's cosign signatures on checksums.txt are verified in publish.yml
# BEFORE this Dockerfile is built.
RUN SYFT_VER="${SYFT_VERSION#v}" && \
    curl -fL \
        "https://github.com/anchore/syft/releases/download/${SYFT_VERSION}/syft_${SYFT_VER}_linux_amd64.deb" \
        -o /tmp/syft.deb \
    && echo "${SYFT_CHECKSUM}  /tmp/syft.deb" | sha256sum -c - \
    && dpkg -i /tmp/syft.deb \
    && rm /tmp/syft.deb

# ── Grype — SHA256-verified .deb ──────────────────────────────────────────────
RUN GRYPE_VER="${GRYPE_VERSION#v}" && \
    curl -fL \
        "https://github.com/anchore/grype/releases/download/${GRYPE_VERSION}/grype_${GRYPE_VER}_linux_amd64.deb" \
        -o /tmp/grype.deb \
    && echo "${GRYPE_CHECKSUM}  /tmp/grype.deb" | sha256sum -c - \
    && dpkg -i /tmp/grype.deb \
    && rm /tmp/grype.deb

# ── Betterleaks binary — SHA256-verified (release also cosign-signed; see
# publish.yml for the sigstore-bundle verification run before this build) ──────
RUN curl -fsSL \
        "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/betterleaks_${BETTERLEAKS_VERSION}_linux_x64.tar.gz" \
        -o /tmp/betterleaks.tar.gz \
    && echo "${BETTERLEAKS_CHECKSUM}  /tmp/betterleaks.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/betterleaks.tar.gz -C /tmp betterleaks \
    && rm /tmp/betterleaks.tar.gz

# ── osv-scanner — SHA256-verified static binary ───────────────────────────────
RUN curl -fL \
        "https://github.com/google/osv-scanner/releases/download/${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
        -o /tmp/osv-scanner \
    && echo "${OSV_SCANNER_CHECKSUM}  /tmp/osv-scanner" | sha256sum -c - \
    && chmod 0755 /tmp/osv-scanner

# ── Final stage: minimal runtime image (no curl, no dpkg, no compiler) ────────
FROM cgr.dev/chainguard/wolfi-base@${WOLFI_DIGEST} AS base-min

# python-3.13 provides /usr/bin/python3 directly; no symlink needed. Wolfi's
# git pulls no perl, which is where 44 of the old image's critical/high CVEs
# came from.
#
# `apk upgrade` first: the base digest is pinned, so without it the packages
# that ship IN wolfi-base (glibc, libcrypto3/libssl3, busybox, zlib) stay at
# whatever the pinned digest froze, and publish.yml's weekly refresh -- whose
# whole job is to pick up OS fixes without a re-pin -- would only ever refresh
# the packages added here. apk verifies everything against Wolfi's signing keys.
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates git python-3.13

# ── Non-root runtime user ──────────────────────────────────────────────────────
# This image clones and scans untrusted pull-request content (scanner.py's
# clone_branch()) and runs six third-party binaries -- kics, syft, grype,
# betterleaks, osv-scanner, cbomkit-theia -- directly over attacker-authored input
# (Terraform/YAML, lockfiles, certificates, arbitrary repo blobs). A parser bug in any of
# them must degrade to an unprivileged crash, not root-in-container. See
# SUP-06.
# busybox addgroup/adduser, not shadow's groupadd/useradd: they are already in
# the base, so the image needs no extra package to create the account.
RUN addgroup -g 1000 zagware \
    && adduser -D -u 1000 -G zagware -s /sbin/nologin -h /home/zagware zagware
ENV HOME=/home/zagware

# Scope git safe.directory to /tmp (where scanner clones repos) instead of '*'
# to preserve the CVE-2022-24765 ownership check for other paths. --system (not
# --global) so the setting applies to whichever user runs git -- the non-root
# USER below must not depend on root's own $HOME/.gitconfig.
RUN git config --system safe.directory '/tmp/*' \
    && git config --system advice.detachedHead false

# ── Copy verified binaries (--chmod=755 makes them world-readable/executable
# so the non-root USER below can run them) ────────────────────────────────────
COPY --from=kicsbuild --chmod=755 /out/kics        /usr/local/bin/kics
COPY --from=kicsbuild --chmod=755 /out/iac-rules   /opt/iac-rules
COPY --from=builder   --chmod=755 /usr/bin/syft    /usr/bin/syft
COPY --from=builder   --chmod=755 /usr/bin/grype   /usr/bin/grype
COPY --from=builder   --chmod=755 /tmp/betterleaks /usr/local/bin/betterleaks
# osv-scanner ships in BOTH images (advisory matching in core; call analysis in
# the reachability variant, where a Go toolchain is present).
COPY --from=builder   --chmod=755 /tmp/osv-scanner /usr/local/bin/osv-scanner
# CBOM engine; only runs when ZAGWARE_CBOM_ENABLED=true.
COPY --from=theiabuild --chmod=755 /out/cbomkit-theia /usr/local/bin/cbomkit-theia
COPY --from=cryptoscanbuild --chmod=755 /out/zagware-cryptoscan-go /usr/local/bin/zagware-cryptoscan-go
# The in-process Python detector and its rules JSON, imported by scanner.py.
COPY --chmod=755 src/zagware_cbom /usr/local/lib/zagware/zagware_cbom
ENV PYTHONPATH=/usr/local/lib/zagware

# ── Zagware scanner entrypoint ────────────────────────────────────────────────
COPY --chmod=755 src/scanner.py /usr/local/bin/zagware-scan

# ── OCI labels — links package to repo; GHCR inherits repo visibility ─────────
LABEL org.opencontainers.image.source="https://github.com/zagware/zagware-scanner"
LABEL org.opencontainers.image.description="Zagware Security Scanner — IaC (KICS) + SCA (Grype) + Secrets (betterleaks) + CBOM (CBOMkit-theia, beta) for CI pipelines"
LABEL org.opencontainers.image.licenses="Apache-2.0 AND MIT"

ENV ZAGWARE_QUERIES_PATH=/opt/iac-rules/assets/queries
# The non-root USER below cannot write __pycache__/ next to scanner.py in
# /usr/local/bin -- redirect bytecode caching to a writable path instead of
# leaving it to fail (or silently skip caching, which py_compile.compile()
# does NOT do -- it raises). See SUP-06 and ci.yml's "Verify scanner
# entrypoint" step, which explicitly calls py_compile.compile().
ENV PYTHONPYCACHEPREFIX=/tmp/pycache

# Syft and Grype resolve their cache from $XDG_CACHE_HOME, falling back to
# $HOME/.cache. HOME is set above, but a caller can override it -- the GitHub
# Actions docker-action runtime does exactly that, passing `-e HOME` and
# bind-mounting its own /github/home, which is owned by the runner user (uid
# 1001) and therefore NOT writable by this image's uid 1000. Grype then could
# not create its vulnerability DB and exited 1 within a second:
#
#   error updating db: unable to create db root dir /github/home/.cache/grype/db
#   ERROR failed to load vulnerability db: database does not exist
#
# This was invisible before SUP-06 introduced the non-root USER, because root
# could write the overridden HOME. Pinning the cache to a path that is always
# writable makes SCA independent of whatever HOME the caller injects.
ENV XDG_CACHE_HOME=/tmp/.cache
RUN mkdir -p /tmp/.cache && chown zagware:zagware /tmp/.cache && chmod 700 /tmp/.cache

USER zagware
ENTRYPOINT ["python3", "/usr/local/bin/zagware-scan"]

# ── Reachability variant (opt-in) — + Go/Node toolchains + govulncheck ────────
# The SAME attested core plus the toolchains that govulncheck and osv-scanner's
# call analysis need at SCAN time to build a call graph, plus npm for
# dependency-scope enrichment. Larger trusted surface, so it is a SEPARATE tag
# consumers opt into — the default core image never carries a compiler or Node.
# Still cosign-signed + SLSA-attested by publish.yml. go/nodejs/npm come from
# Wolfi's apk repos, which apk verifies against Chainguard's signing keys.
FROM base-min AS reachtools
USER root
RUN apk add --no-cache go nodejs npm
USER zagware

# govulncheck ships no release binary, only `go install`, whose integrity is the
# Go module checksum database (sum.golang.org — a signed transparency log), the
# same guarantee backing every dependency of the KICS source build above. Pinned
# version, static output, `-mod=readonly` so the build cannot silently pull an
# unpinned module.
#
# Built with the Go this image ships, NOT with GO_VERSION: govulncheck cannot
# load packages for a Go newer than the one it was compiled with. It used to be
# built with GO_VERSION (1.26) while Wolfi's `go` moved on to 1.27, and from
# then on it exited 1 on every module, so the variant assessed no Go code.
FROM reachtools AS govulnbuild
ARG GOVULNCHECK_VERSION=v1.11.0
ENV GOBIN=/tmp/out GOFLAGS=-mod=readonly CGO_ENABLED=0
RUN go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" \
    && /tmp/out/govulncheck -version

FROM reachtools AS reachability
COPY --from=govulnbuild --chmod=755 /tmp/out/govulncheck /usr/local/bin/govulncheck
USER zagware

# ── Core (DEFAULT target) — the minimal, fully-attested image ─────────────────
# Declared last so a bare `docker build` (and CI's build step) produces the
# minimal core, never the heavier reachability variant. publish.yml builds
# `--target core` for :latest and `--target reachability` for :reachability.
FROM base-min AS core
