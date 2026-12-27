#!/usr/bin/env python3
"""
Zagware IaC Scanner
-------------------
Detects infrastructure-as-code security findings introduced by a pull/merge
request and posts a diff comment directly on the PR.

Supported CI platforms: GitHub Actions, GitLab CI, Bitbucket Pipelines,
Azure DevOps.

Environment variables
---------------------
Required by each platform — see platform classes below.

Optional (all platforms):
  ZAGWARE_EXCLUDE_PATHS   Comma-separated paths/globs to skip (default: .git)
  ZAGWARE_FAIL_ON_NEW     Exit 1 if new findings are found (default: false)
"""

from __future__ import annotations

import base64
import fnmatch
import re as _re
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import shutil
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import functools
import importlib


# ── Internal constants ─────────────────────────────────────────────────────────
# 3.0.0 is a major bump for three behavioural contracts, not new features: exit
# code 2 now distinguishes a crashed scanner from a fired policy gate, the scan
# artifacts are compact JSON rather than indented, and the SCA/Secrets sections
# render three outcomes where they previously collapsed into one. 2.9.0 and
# 2.10.0 were set in source during the audit but never tagged or published, so
# this is the first release since 2.8.2. See CHANGELOG.md.
#
# 3.0.1 fixes SCA being broken on GitHub Actions in 3.0.0: the non-root user
# 3.0.0 introduced could not write the Grype DB cache under the HOME that the
# Actions runtime injects. See CHANGELOG.md.
#
# 3.0.2 fixes the secrets scan, broken for everyone in 3.0.0 and 3.0.1: the
# generated betterleaks allowlist put regexes in TOML basic strings, where
# `\.` is an invalid escape, so betterleaks refused to start. See CHANGELOG.md.
#
# 3.1.0 rebases the image on Wolfi and builds KICS from source: critical/high
# CVEs 153 -> 8, with identical scan output. Scanner behaviour is unchanged;
# this version exists to identify the image contents. See CHANGELOG.md.
#
# 3.3.0 re-pins every bundled tool and the Wolfi base: critical/high 50 -> 28,
# and the ones this repo can actually act on 19 -> 0, which is what lets
# :stable exist at all. Scanner code is unchanged, but betterleaks 1.8.x splits
# generic-api-key into three rules, so some secrets findings change rule id and
# therefore similarity_id once. See CHANGELOG.md.
#
# 3.4.0 builds KICS and govulncheck with Go 1.26.10, whose crypto/x509 rejects
# the compromised eMudhra intermediate keys (CVE-2026-111943), and re-pins the
# Wolfi and Debian bases. Scanner code is unchanged. See CHANGELOG.md.
#
# 3.5.0 bumps Syft, Grype, betterleaks and osv-scanner, overrides three
# vulnerable modules in the KICS source build, and re-pins every base: the
# actionable critical/high that kept :stable from ever being promoted. Scanner
# code is unchanged; betterleaks 1.9.0 adds 46 rules, so new secrets findings
# can appear once. See CHANGELOG.md.
#
# 3.6.0 adds a fourth engine, CBOM: a CycloneDX 1.6 cryptography inventory of
# certificates and openssl.cnf (CBOMkit-theia, built from source), classified
# for classical and quantum risk and diffed base vs PR like the others. It is
# opt-in (ZAGWARE_CBOM_ENABLED) and gates nothing unless ZAGWARE_CBOM_FAIL_ON
# is set; with the flag unset, output is unchanged. See CHANGELOG.md.
#
# 3.7.0 adds CBOM source-code detectors written and owned here: Python (stdlib
# ast, in-process, src/zagware_cbom) and Go (zagware-cryptoscan-go, a
# stdlib-only Go program built in the image), which also inventories
# standalone key files. Rules are data (JSON), not code. Still opt-in.
#
# 3.8.0 adds Java/Kotlin (JCA, BouncyCastle, java.security policy files) and
# JavaScript/TypeScript (Node crypto, WebCrypto, JWT and crypto libraries)
# detectors to the same package, on a shared tokenizer. Still opt-in.
#
# 3.9.0 adds C#/.NET, Rust, C/C++, PHP and Ruby detectors, crypto settings in
# Terraform/CloudFormation, crypto libraries from the SCA SBOM, the pqc-strict
# and cnsa2 policies, per-repo .zagware/cbom-policy.yaml overrides, and a
# context heuristic for non-security MD5/SHA-1. Still opt-in.
#
# 3.9.1 hardens CBOM against hostile trees: a per-file time budget for the
# in-process detectors (ZAGWARE_CBOM_FILE_TIMEOUT), files the detectors could
# not inspect listed in the comment, safe non-UTF-8 file names, a credential
# veto in the non-security heuristic, and Keccak as its own family. It also
# bumps Syft, Grype, betterleaks and osv-scanner (a known-exploited brotli
# advisory); betterleaks 1.10 no longer reads a scanned repo's own
# .gitleaks.toml, so new secrets findings can appear once. See CHANGELOG.md.
#
# 3.10.0 improves CBOM accuracy on real code: the non-security hashing
# heuristic now covers PHP, JavaScript/TypeScript, Java/Kotlin and C#; RSA
# signatures carry their padding (RSA-PKCS1V15 / RSA-PSS, so those assets get
# new ids once); same-file algorithm tables and constants are followed; C
# reports EC keys used for key agreement as ECDH. Still opt-in.
#
# 3.11.0 clears the image's actionable CVEs. betterleaks moves to v2 (new CLI,
# config and report format; secrets ids are unchanged), so new secrets findings
# can appear once. Go reachability works again in the :reachability image, and
# a govulncheck that fails is no longer recorded as having run.
#
# 3.11.1 reports Go's pure ML-KEM TLS groups (tls.MLKEM1024) as ML-KEM instead
# of Hybrid-KEM in the CBOM inventory.
__version__ = "3.11.1"

# Boolean-shaped env vars previously used five different, mutually incompatible
# parsing conventions (.lower()=="true", .lower()!="false", bare truthiness, and
# two different "off" vocabularies): ZAGWARE_FAIL_ON_NEW=1 silently left the
# merge gate off, ZAGWARE_SECRETS_FAIL_ON_PUBLIC=0 could not turn that gate off
# at all, and ZAGWARE_DEBUG=false enabled debug logging. One helper, one
# documented vocabulary, used for every boolean-shaped ZAGWARE_* var. The false
# side matches ZAGWARE_TELEMETRY's existing (and now-canonical) vocabulary
# rather than narrowing it, so ZAGWARE_TELEMETRY=disabled keeps working. See
# QUAL-19/DOC-25.
_ENV_BOOL_TRUE  = {"1", "true", "yes", "on"}
_ENV_BOOL_FALSE = {"0", "false", "no", "off", "disabled"}


def _env_bool(name: str, default: bool) -> bool:
    """Parse a boolean-shaped env var against the shared vocabulary above.
    Unset or empty -> *default*. Any other non-empty value is not silently
    guessed at: it is logged (via the module-level `logging.warning`, since
    this runs for some vars before `log` is configured below) and *default*
    is used rather than misinterpreted."""
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in _ENV_BOOL_TRUE:
        return True
    if val in _ENV_BOOL_FALSE:
        return False
    logging.warning(
        "%s=%r is not a recognised boolean value (true: %s / false: %s) "
        "-- using default %s",
        name, raw, sorted(_ENV_BOOL_TRUE), sorted(_ENV_BOOL_FALSE), default,
    )
    return default


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    """Parse an integer-shaped env var, same fail-safe contract as _env_bool:
    unset/empty -> *default*; anything unparseable or below *minimum* is
    logged and *default* is used rather than silently coerced. Never raises --
    a typo in a timeout must not crash the scan before it starts."""
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        logging.warning("%s=%r is not an integer -- using default %d", name, raw, default)
        return default
    if val < minimum:
        logging.warning("%s=%d is below the minimum of %d -- using default %d",
                        name, val, minimum, default)
        return default
    return val


_SCANNER_BIN   = os.environ.get("_ZAGWARE_SCANNER_BIN", "/usr/local/bin/kics")
_QUERIES_PATH  = os.environ.get("ZAGWARE_QUERIES_PATH",  "/opt/iac-rules/assets/queries")
_COMMENT_MARKER    = "<!-- zagware-scanner -->"              # GitHub / Gitlab (hidden HTML comment)
_BB_COMMENT_MARKER = "[zagware-scanner]: https://github.com/zagware/zagware-scanner"  # Bitbucket (invisible link ref)
_MAX_COMMENT   = 60_000
_FAIL_ON_NEW   = _env_bool("ZAGWARE_FAIL_ON_NEW", False)
_EXCLUDE_PATHS = os.environ.get("ZAGWARE_EXCLUDE_PATHS", ".git")
_MIN_SEVERITY  = os.environ.get("ZAGWARE_MIN_SEVERITY", "").upper().strip()


def _safe_relative_path(name: str, raw: str, default: str) -> str:
    """Reject an absolute or traversing value for an operator-supplied path.

    ZAGWARE_OUTPUT_DIR and ZAGWARE_SUPPRESSIONS_FILE are both joined onto a
    directory and then written to, with no containment check — an absolute
    path or one containing `..` escaped the intended tree entirely. Falls back
    to the documented default rather than failing the scan, since neither is
    security-critical to the scan result itself. See SEC-14.
    """
    val = (raw or "").strip()
    if not val:
        return default
    if os.path.isabs(val) or ".." in Path(val).parts:
        logging.warning(
            "%s=%r must be a relative path inside the working tree "
            "(no leading '/' and no '..') — falling back to %r",
            name, val, default,
        )
        return default
    return val


_OUTPUT_DIR    = _safe_relative_path(
    "ZAGWARE_OUTPUT_DIR", os.environ.get("ZAGWARE_OUTPUT_DIR", ""), "zagware-scan-results")
# Wall-clock budget for a single KICS invocation (per branch, so a full run
# allows up to 2x this). Configurable because the failure it guards is
# size-driven: a large monorepo can legitimately exceed the default, and
# before QUAL-04 the only symptom was an unhandled TimeoutExpired traceback
# with no hint that a longer budget was the fix.
_SCAN_TIMEOUT  = _env_int("ZAGWARE_SCAN_TIMEOUT", 600)

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "TRACE"]
_SEVERITY_EMOJI = {
    "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
    "LOW":      "🔵", "INFO": "⚪", "TRACE":   "⚫",
}

# ── SCA (Grype) constants ──────────────────────────────────────────────────────
_SCA_ENABLED      = _env_bool("ZAGWARE_SCA_ENABLED", True)
_GRYPE_BIN        = os.environ.get("_ZAGWARE_GRYPE_BIN",  "/usr/bin/grype")
_SYFT_BIN         = os.environ.get("_ZAGWARE_SYFT_BIN",   "/usr/bin/syft")
_SCA_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"]
_SCA_SEVERITY_EMOJI = {
    "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵",
    "NEGLIGIBLE": "⚪", "UNKNOWN": "❓",
}
# Threshold rank map for ZAGWARE_MIN_SEVERITY against SCA findings — kept separate
# from the display order above. _MIN_SEVERITY is validated at startup against the
# 6-tier IaC _SEVERITY_ORDER (which has INFO/TRACE, absent from Grype's own severity
# set), so this map covers all six IaC tiers, not just the five/six SCA display
# buckets — see QUAL-03: INFO/TRACE previously fell through a rank.get(..., 0)
# default and silently collapsed the threshold to CRITICAL-only. UNKNOWN (a real
# Grype severity value Grype itself emits, not just our own missing-key default)
# ranks below CRITICAL so it is NEVER excluded by any threshold — hiding a finding
# Grype could not classify is worse than over-showing it. See QUAL-07.
_SCA_MIN_RANK = {
    "CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "TRACE": 4,
    "UNKNOWN": -1,
}
# Pre-flight gate for whether SCA is worth running. Widened past the original
# list because the gate -- not Syft -- was what excluded whole ecosystems: a
# Kotlin-DSL Gradle project, a Go module without a vendored go.sum, or an
# Elixir/Flutter/.NET repo got zero dependency scanning with zero indication,
# even though Syft catalogues all of them. See QUAL-27.
_SCA_MANIFESTS = [
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "go.sum", "go.mod", "Cargo.lock",
    "requirements.txt", "Pipfile.lock", "poetry.lock", "uv.lock",
    "Gemfile.lock", "pom.xml", "build.gradle", "build.gradle.kts",
    "composer.lock", "packages.lock.json",
    "mix.lock", "Podfile.lock", "pubspec.lock",
]
# Globbed separately -- .NET project files are named after the project, so
# there is no fixed filename to match.
_SCA_MANIFEST_GLOBS = ["*.csproj", "*.fsproj", "*.vbproj"]

# ── Secrets (betterleaks) constants ────────────────────────────────────────────
_SECRETS_ENABLED = _env_bool("ZAGWARE_SECRETS_ENABLED", True)
_SECRETS_BIN     = os.environ.get("_ZAGWARE_SECRETS_BIN", "/usr/local/bin/betterleaks")
# Fail the build if a NEW secret lands in a PUBLIC repo, regardless of ZAGWARE_FAIL_ON_NEW.
# Betterleaks has no severity taxonomy, so repo visibility is the priority signal instead —
# a leaked credential in a public repo is immediately exposed to the world.
_SECRETS_FAIL_ON_PUBLIC = _env_bool("ZAGWARE_SECRETS_FAIL_ON_PUBLIC", True)
# When repo_visibility() cannot be determined (transient API error, missing
# permission, GitHub Enterprise quirk), ZAGWARE_SECRETS_FAIL_ON_PUBLIC treats
# "unknown" the same as "public" (fail closed) by default — see QUAL-02. Set
# this to explicitly opt out, e.g. for an air-gapped install where visibility
# can never be resolved and the operator has independently confirmed the repo
# is private.
_ASSUME_PRIVATE = _env_bool("ZAGWARE_ASSUME_PRIVATE", False)

# ── CBOM (CBOMkit-theia) constants ─────────────────────────────────────────────
# Cryptography inventory (CycloneDX CBOM), opt-in beta. Off by default through
# 3.x (docs/specs/cbom.md D1); when on, a CBOM scan failure fails the run like
# any other engine (D2). CBOM findings never count toward ZAGWARE_FAIL_ON_NEW;
# ZAGWARE_CBOM_FAIL_ON is the only CBOM gate.
_CBOM_ENABLED = _env_bool("ZAGWARE_CBOM_ENABLED", False)
_THEIA_BIN    = os.environ.get("_ZAGWARE_THEIA_BIN", "/usr/local/bin/cbomkit-theia")
_CBOM_TIMEOUT = _env_int("ZAGWARE_CBOM_TIMEOUT", 300)
# Wall-clock budget per file for the in-process detectors. A file that runs
# past it is skipped and listed as not inspected; it never hangs the scan.
_CBOM_FILE_TIMEOUT = _env_int("ZAGWARE_CBOM_FILE_TIMEOUT", 10)
_CBOM_FAIL_ON = os.environ.get("ZAGWARE_CBOM_FAIL_ON", "").strip().lower() or "none"
_CBOM_POLICY  = os.environ.get("ZAGWARE_CBOM_POLICY", "").strip().lower() or "default"
_CBOM_FAIL_ON_VALUES = ("none", "broken", "vulnerable")
_CBOM_POLICIES = ("default", "pqc-strict", "cnsa2")
# Severity of quantum-vulnerable / quantum-weakened assets per policy (§5).
# Broken stays HIGH and deprecated MEDIUM under every policy.
_CBOM_QUANTUM_SEVERITY = {
    "default":    {"vulnerable": "LOW",    "weakened": "INFO"},
    "pqc-strict": {"vulnerable": "MEDIUM", "weakened": "LOW"},
    "cnsa2":      {"vulnerable": "HIGH",   "weakened": "MEDIUM"},
}

def _severities_below() -> list[str]:
    """Return severities to pass to --exclude-severities based on ZAGWARE_MIN_SEVERITY.

    ZAGWARE_MIN_SEVERITY=HIGH  →  exclude MEDIUM,LOW,INFO,TRACE
    ZAGWARE_MIN_SEVERITY=MEDIUM →  exclude LOW,INFO,TRACE
    Empty / unset              →  no exclusion (scan everything)
    """
    if not _MIN_SEVERITY:
        return []
    if _MIN_SEVERITY not in _SEVERITY_ORDER:
        # Validated at startup; warn once here in case of late env mutation
        return []
    idx = _SEVERITY_ORDER.index(_MIN_SEVERITY)
    return _SEVERITY_ORDER[idx + 1:]   # everything with a lower severity rank

# ── Logging ────────────────────────────────────────────────────────────────────

_DEBUG = _env_bool("ZAGWARE_DEBUG", False)

logging.basicConfig(
    format="%(asctime)s  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
    level=logging.DEBUG if _DEBUG else logging.INFO,
)
log = logging.getLogger("zagware")

# ── Telemetry (opt-out, non-blocking, fail-silent) ─────────────────────────────
#
# What is sent: CI platform name, scanner version, whether the run is a PR scan,
# whether IaC/SCA scanning ran, scan duration, a bucketed (not exact) new-finding
# count per scan type, whether suppressions were used, and a SHA-256 hash of the
# org/repo identity (not the plaintext name, unless explicitly opted in — see
# ZAGWARE_TELEMETRY_INCLUDE_REPO_NAME below).
#
# What is NEVER sent: file contents, file paths, finding descriptions, CVE IDs,
# package names, branch names, commit SHAs, tokens/secrets, or any CI/platform
# credential. PostHog's IP-based geolocation is disabled via $geoip_disable
# (see _send_telemetry_event for why $ip: 0 alone did NOT work). Note that
# repo_id/org_id are pseudonymous, not irreversible -- see _telemetry_identity.
#
# Disable entirely:            ZAGWARE_TELEMETRY=off (or false/0/no/disabled)
# Send org/repo name in clear: ZAGWARE_TELEMETRY_INCLUDE_REPO_NAME=true
#
# The PostHog project API key below is a public, write-only project token —
# safe to embed (see PostHog docs: project API keys are not secret credentials).

_POSTHOG_API_KEY        = "phc_12P9WCCmeTB6969NvX6qt2nKZirAegKPtfozTzxH1yG"
_POSTHOG_CAPTURE_URL    = "https://eu.i.posthog.com/capture/"
_TELEMETRY_HTTP_TIMEOUT = 3  # seconds
_TELEMETRY_ENABLED = _env_bool("ZAGWARE_TELEMETRY", True)
_TELEMETRY_INCLUDE_REPO_NAME = _env_bool("ZAGWARE_TELEMETRY_INCLUDE_REPO_NAME", False)

_telemetry_threads: list[threading.Thread] = []


def _telemetry_hash(s: str) -> str:
    """Short (16-char) SHA-256 prefix — enough entropy to avoid collisions across
    the scanner's realistic install base, without embedding a full 64-char hash.

    NOT irreversible. This is an unsalted digest over a small, public, fully
    enumerable namespace (platform + `owner/repo` strings), so anyone holding
    the values can recover the original name for a public repo with a
    precomputed table. It is a *pseudonym* — stable and linkable, not
    anonymous. Salting per-install would defeat the cross-run grouping this
    exists for, and a CI container has nowhere durable to persist a salt, so
    the honest fix is to describe it accurately rather than overclaim. See
    SEC-09.
    """
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def _bucket_count(n: int) -> str:
    """Coarse-bucket a finding count so exact vulnerability inventories are never
    transmitted — only rough usage/engagement signal."""
    if n <= 0:
        return "0"
    if n <= 5:
        return "1-5"
    if n <= 20:
        return "6-20"
    return "21+"


def _telemetry_identity(platform_name: str, repo_full_name: str) -> tuple[str, dict]:
    """Return (distinct_id, base_properties) identifying the CI platform + repo.

    By default org/repo identity is sent as a stable pseudonymous hash rather
    than plaintext, so the same repo groups consistently in PostHog. For a
    public repo that hash is reversible by anyone who has it (see
    _telemetry_hash) — it reduces casual exposure, it is not anonymity. Set
    ZAGWARE_TELEMETRY_INCLUDE_REPO_NAME=true to send the plaintext name
    instead, or ZAGWARE_TELEMETRY=off to send nothing at all.
    """
    repo_full_name = repo_full_name or ""
    org = repo_full_name.split("/", 1)[0] if "/" in repo_full_name else ""
    repo_hash = _telemetry_hash(f"{platform_name}:{repo_full_name}") if repo_full_name else "unknown"
    org_hash  = _telemetry_hash(org) if org else "unknown"
    props: dict = {
        "platform": platform_name,
        "repo_id":  repo_hash,
        "org_id":   org_hash,
    }
    if _TELEMETRY_INCLUDE_REPO_NAME and repo_full_name:
        props["repo_name"] = repo_full_name
        props["org_name"]  = org
    return repo_hash, props


def _send_telemetry_event(name: str, props: dict) -> None:
    if not _TELEMETRY_ENABLED:
        return
    try:
        props = dict(props)
        distinct_id = props.pop("_distinct_id", "anonymous")
        props["tool"]            = "zagware-scanner"
        props["scanner_version"] = __version__
        # PostHog's GeoIP plugin reads `event.properties?.$ip || event.ip` and
        # only skips when `event.properties?.$geoip_disable` is truthy. The
        # previous `$ip = 0` is FALSY in JS, so it was discarded and the plugin
        # fell back to event.ip -- the runner's public IP -- and geolocated
        # normally, despite the docs claiming otherwise. $geoip_disable is the
        # documented switch; $ip is set to None so no address is sent at all.
        # See SEC-09.
        props["$geoip_disable"] = True
        props["$ip"] = None
        payload = {
            "api_key":     _POSTHOG_API_KEY,
            "event":       name,
            "distinct_id": distinct_id,
            "properties":  props,
        }
        body = json.dumps(payload).encode("utf-8")
    except Exception:
        return  # telemetry construction must never break the scan

    def _post() -> None:
        try:
            req = urllib.request.Request(
                _POSTHOG_CAPTURE_URL, data=body,
                headers={"Content-Type": "application/json"}, method="POST",
            )
            # Plain urlopen, deliberately: this request carries no Authorization
            # header (the PostHog project key is a public write-only token), so
            # the cross-host-redirect concern in SEC-05 does not apply, and it
            # already has its own tighter timeout. Keeping it off the shared
            # opener also keeps this daemon thread independent of it.
            urllib.request.urlopen(req, timeout=_TELEMETRY_HTTP_TIMEOUT).close()
        except Exception:
            pass  # network/DNS/timeout — never surfaced, never retried

    t = threading.Thread(target=_post, daemon=True)
    t.start()
    _telemetry_threads.append(t)


def telemetry_flush(timeout: float = 2.0) -> None:
    """Wait briefly for in-flight telemetry to send before process exit.
    Bounded — never blocks the pipeline waiting on a slow/unreachable endpoint."""
    deadline = time.monotonic() + timeout
    for t in _telemetry_threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        t.join(timeout=remaining)


def track_scan_started(
    platform_name: str, repo: str, is_pr: bool, sca_enabled: bool,
    has_platform_integration: bool, min_severity: str, fail_on_new: bool,
    secrets_enabled: bool = False,
) -> None:
    distinct_id, props = _telemetry_identity(platform_name, repo)
    props.update({
        "is_pr":                    is_pr,
        "sca_enabled":               sca_enabled,
        "secrets_enabled":           secrets_enabled,
        "has_platform_integration":  has_platform_integration,
        "min_severity_filter":       min_severity or "none",
        "fail_on_new":               fail_on_new,
        "_distinct_id":              distinct_id,
    })
    _send_telemetry_event("scan_started", props)


def track_scan_completed(
    platform_name: str, repo: str, duration_seconds: float,
    iac_new: int, sca_new: int | None, iac_scanned: bool, sca_scanned: bool,
    suppressions_used: bool, exit_code: int,
    secrets_new: int | None = None, secrets_scanned: bool = False,
    cbom_new: int | None = None, cbom_scanned: bool = False,
) -> None:
    distinct_id, props = _telemetry_identity(platform_name, repo)
    props.update({
        "duration_seconds":           round(duration_seconds, 1),
        "iac_new_findings_bucket":    _bucket_count(iac_new),
        "sca_new_findings_bucket":    _bucket_count(sca_new) if sca_scanned and sca_new is not None else "not_scanned",
        "secrets_new_findings_bucket": _bucket_count(secrets_new) if secrets_scanned and secrets_new is not None else "not_scanned",
        # Bucketed count and a bool only: never algorithm names or paths (§6.7).
        "cbom_new_findings_bucket":   _bucket_count(cbom_new) if cbom_scanned and cbom_new is not None else "not_scanned",
        "iac_scanned":                iac_scanned,
        "sca_scanned":                sca_scanned,
        "secrets_scanned":            secrets_scanned,
        "cbom_scanned":               cbom_scanned,
        "suppressions_used":          suppressions_used,
        "exit_code":                  exit_code,
        "_distinct_id":               distinct_id,
    })
    _send_telemetry_event("scan_completed", props)


def track_scan_failed(platform_name: str, repo: str, stage: str) -> None:
    """stage: coarse failure location only (e.g. 'clone', 'iac_scan') — never the
    raw exception message, which could contain file paths or credential fragments."""
    distinct_id, props = _telemetry_identity(platform_name, repo)
    props.update({"failure_stage": stage, "_distinct_id": distinct_id})
    _send_telemetry_event("scan_failed", props)


def track_suppression_applied(platform_name: str, repo: str, count: int) -> None:
    # Bucketed like every other finding count. The exact number of
    # suppressions is a per-repo security-posture detail; every other count in
    # this module is coarsened before transmission and this one was the
    # outlier. See SEC-13.
    distinct_id, props = _telemetry_identity(platform_name, repo)
    props.update({"count_bucket": _bucket_count(count), "_distinct_id": distinct_id})
    _send_telemetry_event("suppression_applied", props)


# ── HTTP helper (stdlib only, no pip deps) ─────────────────────────────────────

_HTTP_TIMEOUT = 30  # seconds — every authenticated request below is bounded


class _NoCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse any 30x that changes host.

    urllib follows redirects by default, and CPython's
    HTTPRedirectHandler.redirect_request strips only *content* headers —
    Authorization survives. A POST to https://a.example carrying
    `Authorization: Bearer <token>` redirected to https://evil.example arrives
    there with the token intact. That reaches every path here: the platform
    uploads (bearer `gtp_…`), and every _http() call, where CI_SERVER_URL and
    SYSTEM_TEAMFOUNDATIONCOLLECTIONURI are already operator-supplied hosts
    carrying GITHUB_TOKEN / GITLAB_TOKEN / SYSTEM_ACCESSTOKEN.

    Returning None makes urllib surface the 30x as an HTTPError instead of
    following it — fail closed, and loudly. See SEC-05.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old_host = urllib.parse.urlsplit(req.full_url).netloc
        new_host = urllib.parse.urlsplit(newurl).netloc
        if old_host != new_host:
            log.error(
                "Refusing cross-host redirect %s → %s (HTTP %s): credentials would "
                "follow to the new host", old_host, new_host, code,
            )
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_NoCrossHostRedirect())


def _urlopen(req, timeout: int = _HTTP_TIMEOUT):
    """Single chokepoint for every credential-bearing request: cross-host
    redirects blocked, and always bounded by a timeout. See SEC-05."""
    return _opener.open(req, timeout=timeout)


def _validate_platform_url(url: str) -> str:
    """Return *url* if a bearer token may safely be sent to it, else "".

    ZAGWARE_PLATFORM_URL was previously consumed with no scheme check at all,
    so `http://…` was accepted and the `gtp_…` token plus full scan results
    went out in cleartext. https is required; plain http is tolerated only for
    loopback, where there is no network to intercept. See SEC-05.
    """
    if not url:
        return ""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme == "https":
        return url
    if parts.scheme == "http" and host in ("localhost", "127.0.0.1", "::1"):
        log.warning("ZAGWARE_PLATFORM_URL uses http:// on a loopback host — "
                    "acceptable for local development only")
        return url
    log.error(
        "Refusing ZAGWARE_PLATFORM_URL=%r — platform uploads carry a bearer token and "
        "require https:// (http:// is allowed only for localhost). Platform upload is "
        "disabled for this run; the scan and PR comment are unaffected.", url,
    )
    return ""


def _http(method: str, url: str, data: dict | None = None, headers: dict | None = None) -> dict | list:
    body = json.dumps(data).encode() if data is not None else None
    req  = urllib.request.Request(url, data=body, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        # _urlopen, not urllib.request.urlopen: this call carries the CI
        # platform token and previously had NO timeout at all, so one stalled
        # socket inside the comment-pagination loop hung the job until the CI
        # platform's global timeout. See SEC-05.
        with _urlopen(req) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:400]
        log.error("HTTP %s %s → %d: %s", method, url, exc.code, detail)
        raise


# ── Platform adapters ──────────────────────────────────────────────────────────

class Platform(ABC):
    """Abstract base — one concrete subclass per CI platform."""

    @abstractmethod
    def detected(self) -> bool:
        """Return True when running inside this platform."""

    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    def clone_url(self) -> str:
        """Authenticated git clone URL (credentials embedded in URL)."""

    @abstractmethod
    def base_branch(self) -> str:
        """Branch name of the PR target (the branch being merged into)."""

    @abstractmethod
    def head_branch(self) -> str:
        """Branch name or SHA of the PR source."""

    @abstractmethod
    def base_label(self) -> str:
        """Human-readable name for the base branch, used in the comment."""

    @abstractmethod
    def head_label(self) -> str:
        """Human-readable name for the PR branch, used in the comment."""

    @abstractmethod
    def post_or_update_comment(self, body: str) -> None:
        """Create a new comment or update the existing one (identified by marker)."""

    def supports_html_details(self) -> bool:
        """Return True if the platform renders <details>/<summary> in PR comments.
        GitHub and GitLab support HTML details; Bitbucket does not."""
        return True

    def supports_interactive_suppression(self) -> bool:
        """Return True if the scanner can read back PR comments on this platform,
        making the `/zagware suppress <id> <reason>` comment command usable.
        Only GitHub implements read_pr_comments() today — GitLab, Bitbucket, and
        Azure DevOps fall back to the default (empty) read_pr_comments() below, so
        showing the interactive suppress hint there would be misleading (the
        command would silently do nothing)."""
        return False

    def repo_visibility(self) -> str:
        """Return 'public' | 'private' | 'internal' | 'unknown' — best-effort repo
        visibility. Used as the priority signal for secrets findings in place of a
        severity level (betterleaks has no severity taxonomy): a leaked credential
        in a public repo is immediately exposed to the world, so public repos are
        treated as materially higher urgency than private ones. Never raises —
        network/auth failures fall back to 'unknown' rather than breaking the scan."""
        return "unknown"

    def repo(self) -> str:
        """Full repository name (owner/repo or similar). Empty string if unavailable."""
        return ''

    def pr_number(self) -> int | None:
        """PR/MR number as an integer, or None if not a PR pipeline."""
        return None

    def read_pr_comments(self) -> list[dict]:
        """Return all PR/MR comments as {body, author, created_at} dicts.
        Default: empty (platform-specific override needed)."""
        return []

    def is_pr_pipeline(self) -> bool:
        """True when this run has a pull/merge-request context.

        The scanner diffs a PR against its base branch; without that context
        there is nothing to diff. Each platform previously failed differently
        on a push/branch/scheduled pipeline: GitHub produced
        `git clone --branch ""` (GITHUB_BASE_REF is defined-but-empty),
        GitLab and Bitbucket raised an unhandled KeyError before any try
        block, and Azure silently substituted the literal "main" — which on a
        repo whose default branch IS main produced a green build that diffed
        main against itself and reported "0 new findings" forever. One check,
        one message, checked BEFORE any clone_url()/base_branch() call.
        See QUAL-09.
        """
        return self.pr_number() is not None

    def base_sha(self) -> str:
        """Commit SHA of the base branch, or "" if unavailable.

        Uploaded to the platform so a scan can be correlated with a commit:
        dedup of re-runs, "which commit introduced this finding", and linkage
        between the IaC/SCA/Secrets records for one push. The payload field
        already existed and was always null. See QUAL-16."""
        return ""

    def head_sha(self) -> str:
        """Commit SHA of the PR head, or "" if unavailable. See QUAL-16."""
        return ""



class GitHub(Platform):
    """
    Required env vars:
      GITHUB_TOKEN    ${{ github.token }} or ${{ secrets.GITHUB_TOKEN }}
      PR_NUMBER       ${{ github.event.pull_request.number }}

    Auto-injected by the runner:
      GITHUB_ACTIONS, GITHUB_REPOSITORY, GITHUB_BASE_REF, GITHUB_HEAD_REF
    """

    def detected(self) -> bool:
        return os.environ.get("GITHUB_ACTIONS") == "true"

    def name(self) -> str:
        return "GitHub"

    @property
    def _token(self) -> str:
        return os.environ["GITHUB_TOKEN"]

    @property
    def _repo(self) -> str:
        return os.environ["GITHUB_REPOSITORY"]  # owner/repo

    def clone_url(self) -> str:
        return f"https://x-access-token:{self._token}@github.com/{self._repo}.git"

    def base_branch(self) -> str:
        # ZAGWARE_BASE_REF overrides for issue_comment-triggered runs: GitHub Actions
        # reserves GITHUB_* names and silently ignores any workflow-declared env:
        # override for them on docker:// actions, so a distinct name is required.
        return os.environ.get("ZAGWARE_BASE_REF") or os.environ["GITHUB_BASE_REF"]

    def head_branch(self) -> str:
        """Ref to check out for the PR head.

        Prefers `refs/pull/<n>/head`, which GitHub maintains inside the BASE
        repository for every PR including forks. GITHUB_HEAD_REF is the branch
        name in the *contributor's fork*, a ref that does not exist in the base
        repo, and clone_url() always points at the base repo — so every
        fork-originated PR previously failed with "Clone failed for PR
        branch/SHA" and no comment at all, on exactly the population (public
        repos taking outside contributions) that most needs the secrets gate.
        ZAGWARE_HEAD_REF still wins when set, for issue_comment-triggered
        runs. See QUAL-13.
        """
        override = os.environ.get("ZAGWARE_HEAD_REF")
        if override:
            return override
        pr = os.environ.get("PR_NUMBER", "").strip()
        if pr.isdigit():
            return f"refs/pull/{pr}/head"
        return os.environ.get("GITHUB_HEAD_REF") or os.environ["GITHUB_SHA"]

    def base_label(self) -> str:
        return os.environ.get("ZAGWARE_BASE_REF") or os.environ.get("GITHUB_BASE_REF", "base")

    def head_label(self) -> str:
        return os.environ.get("ZAGWARE_HEAD_REF") or os.environ.get("GITHUB_HEAD_REF", "PR branch")

    def repo(self) -> str:
        return os.environ.get("GITHUB_REPOSITORY", "")

    def pr_number(self) -> int | None:
        val = os.environ.get("PR_NUMBER", "").strip()
        return int(val) if val else None

    def base_sha(self) -> str:
        # On a pull_request event GITHUB_SHA is the ephemeral merge commit, not
        # the base tip, so it is not a base_sha. GitHub exposes no base-tip env
        # var; "" keeps the field honestly null rather than wrong. See QUAL-16.
        return ""

    def head_sha(self) -> str:
        return os.environ.get("GITHUB_SHA", "")

    def _headers(self) -> dict:
        return {
            "Authorization":        f"Bearer {self._token}",
            "Accept":               "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def post_or_update_comment(self, body: str) -> None:
        owner, repo = self._repo.split("/", 1)
        pr  = os.environ["PR_NUMBER"]
        api = f"https://api.github.com/repos/{owner}/{repo}"

        # Paginate through existing comments to find ours.
        existing_id: int | None = None
        page = 1
        while not existing_id:
            comments = _http("GET", f"{api}/issues/{pr}/comments?per_page=100&page={page}",
                             headers=self._headers())
            if not isinstance(comments, list):
                raise RuntimeError(
                    f"Unexpected {self.name()} API response shape: "
                    f"{type(comments).__name__}: {str(comments)[:200]}")
            for c in comments:
                if _COMMENT_MARKER in c.get("body", ""):
                    existing_id = c["id"]
                    break
            if len(comments) < 100:
                break
            page += 1

        if existing_id:
            _http("PATCH", f"{api}/issues/comments/{existing_id}",
                  {"body": body}, self._headers())
            log.info("Updated GitHub comment %d on PR #%s", existing_id, pr)
        else:
            _http("POST", f"{api}/issues/{pr}/comments",
                  {"body": body}, self._headers())
            log.info("Posted GitHub comment on PR #%s", pr)

    def read_pr_comments(self) -> list[dict]:
        """Return PR comments as {body, author, created_at, author_association} dicts.
        author/created_at attribute /zagware suppress commands for the suppression audit
        trail (see collect_suppression_records()); author_association gates which comments
        the scanner will treat as authorized suppress commands (see SEC-01,
        _filter_authorized_comments())."""
        owner, repo = self._repo.split("/", 1)
        pr  = os.environ.get("PR_NUMBER", "").strip()
        if not pr:
            return []
        api = f"https://api.github.com/repos/{owner}/{repo}/issues/{pr}/comments"
        result: list[dict] = []
        page = 1
        while True:
            comments = _http("GET", f"{api}?per_page=100&page={page}", headers=self._headers())
            if not isinstance(comments, list) or not comments:
                break
            for c in comments:
                result.append({
                    "body":               c.get("body", ""),
                    "author":             (c.get("user") or {}).get("login") or "unknown",
                    "created_at":         c.get("created_at", ""),
                    "author_association": c.get("author_association", ""),
                })
            if len(comments) < 100:
                break
            page += 1
        return result

    def supports_interactive_suppression(self) -> bool:
        return True  # GitHub is the only platform with read_pr_comments() implemented

    def repo_visibility(self) -> str:
        try:
            owner, repo = self._repo.split("/", 1)
            data = _http("GET", f"https://api.github.com/repos/{owner}/{repo}", headers=self._headers())
            if not isinstance(data, dict):
                raise RuntimeError(
                    f"Unexpected {self.name()} API response shape: "
                    f"{type(data).__name__}: {str(data)[:200]}")
            return "private" if data.get("private") else "public"
        except Exception as exc:
            log.warning("Could not determine repo visibility: %s", exc)
            return "unknown"


class GitLab(Platform):
    """
    GitLab CI/CD MR pipelines inject most variables automatically.

    Auto-injected by GitLab:
      CI_JOB_TOKEN, CI_PROJECT_PATH, CI_PROJECT_ID, CI_SERVER_URL,
      CI_MERGE_REQUEST_IID, CI_MERGE_REQUEST_TARGET_BRANCH_NAME,
      CI_MERGE_REQUEST_SOURCE_BRANCH_NAME

    Required CI/CD variable (add once in Settings → CI/CD → Variables):
      GITLAB_TOKEN   A project or group access token with 'api' scope.
                     CI_JOB_TOKEN cannot post MR notes (GitLab limitation);
                     a dedicated token is required for comment posting.
    """

    def detected(self) -> bool:
        return os.environ.get("GITLAB_CI") == "true"

    def name(self) -> str:
        return "GitLab"

    @property
    def _api_token(self) -> str:
        """Token used for GitLab REST API calls (comment posting).

        GITLAB_TOKEN (PAT / project access token) is required because
        CI_JOB_TOKEN does not have permission to write MR notes.
        """
        tok = os.environ.get("GITLAB_TOKEN") or os.environ.get("CI_JOB_TOKEN", "")
        if not tok:
            raise RuntimeError("Set GITLAB_TOKEN (project/group access token with api scope) as a CI/CD variable")
        return tok

    @property
    def _clone_token(self) -> str:
        """CI_JOB_TOKEN is sufficient for git clone operations."""
        return os.environ["CI_JOB_TOKEN"]

    @property
    def _server(self) -> str:
        return os.environ.get("CI_SERVER_URL", "https://gitlab.com")

    @property
    def _project_path(self) -> str:
        return os.environ["CI_PROJECT_PATH"]

    @property
    def _project_id(self) -> str:
        return os.environ["CI_PROJECT_ID"]

    def clone_url(self) -> str:
        host = self._server.split("://", 1)[-1]
        return f"https://gitlab-ci-token:{self._clone_token}@{host}/{self._project_path}.git"

    def base_branch(self) -> str:
        return os.environ["CI_MERGE_REQUEST_TARGET_BRANCH_NAME"]

    def head_branch(self) -> str:
        return (os.environ.get("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME")
                or os.environ["CI_MERGE_REQUEST_SOURCE_BRANCH_SHA"])

    def base_label(self) -> str:
        return os.environ.get("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "base")

    def head_label(self) -> str:
        return os.environ.get("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "MR branch")

    def repo(self) -> str:
        return os.environ.get("CI_PROJECT_PATH", "")

    def repo_visibility(self) -> str:
        # GitLab CI injects this automatically — no API call needed.
        vis = os.environ.get("CI_PROJECT_VISIBILITY", "").strip().lower()
        return vis if vis in ("public", "private", "internal") else "unknown"

    def pr_number(self) -> int | None:
        val = os.environ.get("CI_MERGE_REQUEST_IID", "").strip()
        return int(val) if val else None

    def base_sha(self) -> str:
        return os.environ.get("CI_MERGE_REQUEST_TARGET_BRANCH_SHA", "")

    def head_sha(self) -> str:
        return (os.environ.get("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA")
                or os.environ.get("CI_COMMIT_SHA", ""))

    def _headers(self) -> dict:
        # PRIVATE-TOKEN header works for both PATs and project/group access tokens.
        return {"PRIVATE-TOKEN": self._api_token}

    def post_or_update_comment(self, body: str) -> None:
        mr  = os.environ["CI_MERGE_REQUEST_IID"]
        api = f"{self._server}/api/v4/projects/{self._project_id}/merge_requests/{mr}/notes"

        # Paginate through existing notes to find ours — GitLab's /notes endpoint
        # returns system notes (label changes, pushes, approvals) intermixed with
        # user comments, newest-first, so an active MR can push the scanner's own
        # note past a single 100-item page. See QUAL-12.
        existing_id: int | None = None
        page = 1
        while not existing_id:
            notes = _http("GET", f"{api}?per_page=100&page={page}", headers=self._headers())
            if not isinstance(notes, list):
                raise RuntimeError(
                    f"Unexpected {self.name()} API response shape: "
                    f"{type(notes).__name__}: {str(notes)[:200]}")
            for n in notes:
                if _COMMENT_MARKER in n.get("body", ""):
                    existing_id = n["id"]
                    break
            if len(notes) < 100:
                break
            page += 1

        if existing_id:
            _http("PUT", f"{api}/{existing_id}", {"body": body}, self._headers())
            log.info("Updated GitLab note %d on MR !%s", existing_id, mr)
        else:
            _http("POST", api, {"body": body}, self._headers())
            log.info("Posted GitLab note on MR !%s", mr)


class Bitbucket(Platform):
    """
    Bitbucket Pipelines injects most variables automatically.

    Auto-injected by Bitbucket:
      BITBUCKET_WORKSPACE, BITBUCKET_REPO_SLUG, BITBUCKET_PR_ID,
      BITBUCKET_PR_DESTINATION_BRANCH, BITBUCKET_BRANCH, BITBUCKET_COMMIT,
      BITBUCKET_TOKEN (OAuth Bearer — usable for git clone only)

    Required repo variables (Repository settings → Pipelines → Repository variables):
      BITBUCKET_API_TOKEN   Atlassian API token with Bitbucket repository + pull-request scopes.
                            The auto-injected BITBUCKET_TOKEN is OAuth and cannot post PR
                            comments; the Atlassian API token uses HTTP Basic auth (email:token).
      ATLASSIAN_EMAIL       The Atlassian account email paired with BITBUCKET_API_TOKEN.
    """

    def detected(self) -> bool:
        return bool(os.environ.get("BITBUCKET_BUILD_NUMBER"))

    def name(self) -> str:
        return "Bitbucket"

    def supports_html_details(self) -> bool:
        return False  # Bitbucket renders <details>/<summary> as literal text

    @property
    def _api_token(self) -> str:
        """Atlassian API token for REST API calls (Basic auth: email:token)."""
        return os.environ["BITBUCKET_API_TOKEN"]

    @property
    def _email(self) -> str:
        """Atlassian account email — the username component for Basic auth."""
        return os.environ["ATLASSIAN_EMAIL"]

    @property
    def _git_user(self) -> str:
        """Git HTTP username for Atlassian API token auth.

        Bitbucket's HTTP clone URL uses '{workspace}-admin' as the username
        for workspace-level Atlassian API token authentication.
        Can be overridden by setting BITBUCKET_GIT_USER.
        """
        return os.environ.get("BITBUCKET_GIT_USER", f"{self._workspace}-admin")

    @property
    def _workspace(self) -> str:
        return os.environ["BITBUCKET_WORKSPACE"]

    @property
    def _slug(self) -> str:
        return os.environ["BITBUCKET_REPO_SLUG"]

    def clone_url(self) -> str:
        # Atlassian API token git auth: {workspace}-admin:{token}
        return f"https://{self._git_user}:{self._api_token}@bitbucket.org/{self._workspace}/{self._slug}.git"

    def base_branch(self) -> str:
        return os.environ["BITBUCKET_PR_DESTINATION_BRANCH"]

    def head_branch(self) -> str:
        return os.environ.get("BITBUCKET_BRANCH") or os.environ["BITBUCKET_COMMIT"]

    def base_label(self) -> str:
        return os.environ.get("BITBUCKET_PR_DESTINATION_BRANCH", "base")

    def head_label(self) -> str:
        return os.environ.get("BITBUCKET_BRANCH", "PR branch")

    def repo(self) -> str:
        ws   = os.environ.get("BITBUCKET_WORKSPACE", "")
        slug = os.environ.get("BITBUCKET_REPO_SLUG", "")
        return f"{ws}/{slug}" if ws and slug else ""

    def repo_visibility(self) -> str:
        try:
            api = f"https://api.bitbucket.org/2.0/repositories/{self._workspace}/{self._slug}"
            data = _http("GET", api, headers=self._headers())
            if not isinstance(data, dict):
                raise RuntimeError(
                    f"Unexpected {self.name()} API response shape: "
                    f"{type(data).__name__}: {str(data)[:200]}")
            return "private" if data.get("is_private") else "public"
        except Exception as exc:
            log.warning("Could not determine repo visibility: %s", exc)
            return "unknown"

    def pr_number(self) -> int | None:
        val = os.environ.get("BITBUCKET_PR_ID", "").strip()
        return int(val) if val else None

    def base_sha(self) -> str:
        # Bitbucket exposes no base-tip variable; "" keeps the field honestly
        # null rather than wrong. See QUAL-16.
        return ""

    def head_sha(self) -> str:
        return os.environ.get("BITBUCKET_COMMIT", "")

    def _headers(self) -> dict:
        # Atlassian API tokens require HTTP Basic auth: email:token
        creds = base64.b64encode(f"{self._email}:{self._api_token}".encode()).decode()
        return {"Authorization": f"Basic {creds}"}

    def post_or_update_comment(self, body: str) -> None:
        pr  = os.environ["BITBUCKET_PR_ID"]
        api = (f"https://api.bitbucket.org/2.0/repositories"
               f"/{self._workspace}/{self._slug}/pullrequests/{pr}/comments")

        # Follow the response envelope's "next" URL rather than assuming a
        # single page — a PR with over 100 comments would otherwise never
        # find the scanner's own comment and duplicate it on every push. See
        # QUAL-12. The "## Zagware IaC Scanner" string fallback matcher this
        # loop used to also check for was dead: no rendered comment has ever
        # contained that heading text (see QUAL-05).
        existing: int | None = None
        url = f"{api}?pagelen=100"
        while url and not existing:
            data = _http("GET", url, headers=self._headers())
            if not isinstance(data, dict):
                raise RuntimeError(
                    f"Unexpected {self.name()} API response shape: "
                    f"{type(data).__name__}: {str(data)[:200]}")
            for c in data.get("values", []):
                if _BB_COMMENT_MARKER in c.get("content", {}).get("raw", ""):
                    existing = c["id"]
                    break
            url = data.get("next") if not existing else None
        payload = {"content": {"raw": body}}

        if existing:
            _http("PUT", f"{api}/{existing}", payload, self._headers())
            log.info("Updated Bitbucket comment %d on PR #%s", existing, pr)
        else:
            _http("POST", api, payload, self._headers())
            log.info("Posted Bitbucket comment on PR #%s", pr)


class AzureDevOps(Platform):
    """
    Required env vars:
      SYSTEM_ACCESSTOKEN   $(System.AccessToken) — must be explicitly mapped

    Auto-injected (when explicitly mapped in pipeline YAML):
      SYSTEM_TEAMFOUNDATIONCOLLECTIONURI, SYSTEM_TEAMPROJECT,
      BUILD_REPOSITORY_ID, BUILD_REPOSITORY_URI, BUILD_SOURCEVERSION,
      SYSTEM_PULLREQUEST_TARGETBRANCH, SYSTEM_PULLREQUEST_SOURCEBRANCH,
      SYSTEM_PULLREQUEST_PULLREQUESTID
    """

    def detected(self) -> bool:
        return os.environ.get("TF_BUILD") == "True"

    def name(self) -> str:
        return "Azure DevOps"

    @property
    def _token(self) -> str:
        return os.environ["SYSTEM_ACCESSTOKEN"]

    @property
    def _org_url(self) -> str:
        return os.environ["SYSTEM_TEAMFOUNDATIONCOLLECTIONURI"].rstrip("/")

    @property
    def _project(self) -> str:
        return os.environ["SYSTEM_TEAMPROJECT"]

    @property
    def _repo_id(self) -> str:
        return os.environ["BUILD_REPOSITORY_ID"]

    def clone_url(self) -> str:
        # BUILD_REPOSITORY_URI doesn't include auth; embed the token.
        uri = os.environ["BUILD_REPOSITORY_URI"]
        if "://" in uri:
            scheme, rest = uri.split("://", 1)
            return f"{scheme}://:{self._token}@{rest}"
        return uri

    def base_branch(self) -> str:
        # No "main" fallback: substituting a hardcoded default here produced a
        # scan of main against the current SHA, which on a repo whose default
        # branch IS main is a permanently green build diffing main against
        # itself. main() now refuses non-PR pipelines outright, so this is
        # only ever reached with a real target branch. See QUAL-09.
        return os.environ["SYSTEM_PULLREQUEST_TARGETBRANCH"].replace("refs/heads/", "")

    def head_branch(self) -> str:
        return (os.environ.get("SYSTEM_PULLREQUEST_SOURCEBRANCH", "")
                .replace("refs/heads/", "")
                or os.environ["BUILD_SOURCEVERSION"])

    def base_label(self) -> str:
        return self.base_branch()

    def head_label(self) -> str:
        return (os.environ.get("SYSTEM_PULLREQUEST_SOURCEBRANCH", "PR branch")
                .replace("refs/heads/", ""))

    def repo(self) -> str:
        project = os.environ.get("SYSTEM_TEAMPROJECT", "")
        name    = os.environ.get("BUILD_REPOSITORY_NAME", "")
        return f"{project}/{name}" if project and name else ""

    def repo_visibility(self) -> str:
        try:
            api = f"{self._org_url}/_apis/projects/{urllib.parse.quote(self._project, safe='')}?api-version=7.1"
            data = _http("GET", api, headers=self._headers())
            if not isinstance(data, dict):
                raise RuntimeError(
                    f"Unexpected {self.name()} API response shape: "
                    f"{type(data).__name__}: {str(data)[:200]}")
            vis = (data.get("visibility") or "").strip().lower()
            return vis if vis in ("public", "private") else "unknown"
        except Exception as exc:
            log.warning("Could not determine repo visibility: %s", exc)
            return "unknown"

    def pr_number(self) -> int | None:
        val = os.environ.get("SYSTEM_PULLREQUEST_PULLREQUESTID", "").strip()
        return int(val) if val else None

    def base_sha(self) -> str:
        return ""

    def head_sha(self) -> str:
        return os.environ.get("BUILD_SOURCEVERSION", "")

    def _headers(self) -> dict:
        creds = base64.b64encode(f":{self._token}".encode()).decode()
        return {"Authorization": f"Basic {creds}"}

    def post_or_update_comment(self, body: str) -> None:
        pr  = os.environ["SYSTEM_PULLREQUEST_PULLREQUESTID"]
        api = (f"{self._org_url}/{urllib.parse.quote(self._project, safe='')}/_apis/git"
               f"/repositories/{self._repo_id}/pullRequests/{pr}")
        ver = "?api-version=7.1"

        threads = _http("GET", f"{api}/threads{ver}", headers=self._headers())
        if not isinstance(threads, dict):
            raise RuntimeError(
                f"Unexpected {self.name()} API response shape: "
                f"{type(threads).__name__}: {str(threads)[:200]}")

        existing_thread: int | None = None
        existing_comment: int | None = None
        for thread in threads.get("value", []):
            for comment in thread.get("comments", []):
                if _COMMENT_MARKER in comment.get("content", ""):
                    existing_thread  = thread["id"]
                    existing_comment = comment["id"]
                    break
            if existing_thread:
                break

        def _post_new_thread() -> None:
            payload = {
                "comments": [{"parentCommentId": 0, "content": body, "commentType": 1}],
                "status":   1,
            }
            _http("POST", f"{api}/threads{ver}", payload, self._headers())
            log.info("Posted ADO thread on PR #%s", pr)

        if existing_thread and existing_comment:
            url = f"{api}/threads/{existing_thread}/comments/{existing_comment}{ver}"
            try:
                _http("PATCH", url, {"content": body}, self._headers())
                log.info("Updated ADO comment on thread %d, PR #%s", existing_thread, pr)
            except urllib.error.HTTPError as exc:
                if exc.code == 403:
                    # Comment authored by a different identity (e.g. a prior manual
                    # run, or a Build Service identity change) — only the original
                    # author or a project admin can PATCH it. Don't fail the whole
                    # scan over an ownership conflict; start a fresh thread instead.
                    log.warning(
                        "Cannot update existing ADO comment on thread %d (403 — "
                        "owned by a different identity); posting a new thread instead",
                        existing_thread,
                    )
                    _post_new_thread()
                else:
                    raise
        else:
            _post_new_thread()


_PLATFORMS: list[Platform] = [GitHub(), GitLab(), Bitbucket(), AzureDevOps()]


def _repo_base_url() -> str:
    """Best-effort: compute the web URL of this repo from CI env vars."""
    # GitHub Actions
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        server = os.environ.get('GITHUB_SERVER_URL', 'https://github.com').rstrip('/')
        repo   = os.environ.get('GITHUB_REPOSITORY', '')
        return f'{server}/{repo}' if repo else ''
    # GitLab CI
    if os.environ.get('GITLAB_CI') == 'true':
        server = os.environ.get('CI_SERVER_URL', 'https://gitlab.com').rstrip('/')
        path   = os.environ.get('CI_PROJECT_PATH', '')
        return f'{server}/{path}' if path else ''
    # Bitbucket Pipelines
    if os.environ.get('BITBUCKET_BUILD_NUMBER'):
        ws   = os.environ.get('BITBUCKET_WORKSPACE', '')
        slug = os.environ.get('BITBUCKET_REPO_SLUG', '')
        return f'https://bitbucket.org/{ws}/{slug}' if ws and slug else ''
    # Azure DevOps
    if os.environ.get('TF_BUILD') == 'True':
        collection = os.environ.get('SYSTEM_TEAMFOUNDATIONCOLLECTIONURI', '').rstrip('/')
        project    = os.environ.get('SYSTEM_TEAMPROJECT', '')
        repo_name  = os.environ.get('BUILD_REPOSITORY_NAME', '')
        return (f"{collection}/{urllib.parse.quote(project, safe='')}/_git/"
                f"{urllib.parse.quote(repo_name, safe='')}") if all([collection, project, repo_name]) else ''
    return ''


# ── Git helpers ────────────────────────────────────────────────────────────────

def _scan_exclude_paths() -> str:
    """ZAGWARE_EXCLUDE_PATHS with `.git` always appended.

    `.git` used to be merely the *default* value, so the moment an operator set
    ZAGWARE_EXCLUDE_PATHS to anything else -- e.g. "vendor" -- the clone's
    .git directory silently became in-scope for scanning. It holds the packed
    object store and, historically, the credential-bearing remote URL, so it is
    appended unconditionally rather than left to a default that any config
    change removes. See SEC-07.
    """
    parts = [p.strip() for p in _EXCLUDE_PATHS.split(",") if p.strip()]
    if ".git" not in parts:
        parts.append(".git")
    return ",".join(parts)


def _split_credential(url: str) -> tuple[str, dict[str, str]]:
    """Split `https://user:pass@host/path` into a credential-free URL plus an
    env dict that supplies the same credential via `http.extraHeader`.

    Every platform adapter builds its clone URL with the credential inline, and
    passing that as a positional argv to git has two consequences: the token is
    visible in /proc/<pid>/cmdline for the life of the clone, and git persists
    it as remote.origin.url in the clone's .git/config -- a plaintext
    long-lived credential (GITLAB_TOKEN with api scope, BITBUCKET_API_TOKEN
    with repo+PR write, SYSTEM_ACCESSTOKEN) sitting on disk inside the very
    directory the scanner then hands to other tools.

    GIT_CONFIG_COUNT/KEY/VALUE apply the header for one invocation only and are
    never written to .git/config, so the clone ends up with a clean origin URL.

    betterleaks v2 walks .git/ by default (v1 did not), so a token persisted
    there would also be fed to a credential scanner. `.git` is always in
    _scan_exclude_paths(), which keeps it out of the scan; this keeps it off
    the disk in the first place. See SEC-07.
    """
    parts = urllib.parse.urlsplit(url)
    if not parts.username and not parts.password:
        return url, {}
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    clean = urllib.parse.urlunsplit(
        (parts.scheme, host, parts.path, parts.query, parts.fragment))
    user = urllib.parse.unquote(parts.username or "")
    pw   = urllib.parse.unquote(parts.password or "")
    basic = base64.b64encode(f"{user}:{pw}".encode()).decode()
    return clean, {
        "GIT_CONFIG_COUNT":   "1",
        "GIT_CONFIG_KEY_0":   "http.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
    }


_GIT_TIMEOUT = 300  # seconds — _git was the only subprocess wrapper without one


def _git(args: list[str], cwd: str | None = None, env: dict[str, str] | None = None,
         timeout: int = _GIT_TIMEOUT) -> None:
    """Run git, bounded. Every other subprocess in this module has a timeout;
    _git did not, so an unresponsive remote during clone/fetch/push hung the
    pipeline until the CI platform's own global job timeout. See SEC-12."""
    result = subprocess.run(
        ["git"] + args,
        cwd=cwd,
        capture_output=True,
        text=True,
        env={**os.environ, **env} if env else None,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode, ["git"] + args, result.stdout, result.stderr
        )


def clone_branch(url: str, branch: str, dest: str) -> None:
    """Shallow-clone a single branch with a credential-free argv. See SEC-07."""
    clean, auth_env = _split_credential(url)
    # `--` terminates option parsing: a ref taken from the environment must
    # never be able to start with `-` and be read as a git flag. See SEC-16.
    _git(["clone", "--depth=1", "--quiet", "--no-tags",
          "--branch", branch, "--", clean, dest], env=auth_env)


def clone_and_checkout_sha(url: str, base_branch: str, ref: str, dest: str) -> None:
    """Clone the base branch, then fetch and check out an arbitrary *ref*.

    *ref* may be a bare SHA or a full ref path such as `refs/pull/7/head`.
    The checkout targets FETCH_HEAD rather than *ref* itself: `git fetch
    origin refs/pull/7/head` populates FETCH_HEAD but creates no local ref of
    that name, so `git checkout refs/pull/7/head` fails with "pathspec did not
    match" (verified against real git). FETCH_HEAD is correct for both shapes.

    The fetch needs the credential too, and origin is credential-free now, so
    the same out-of-band env is reapplied. See QUAL-13 and SEC-07."""
    clean, auth_env = _split_credential(url)
    _git(["clone", "--depth=1", "--quiet", "--no-tags",
          "--branch", base_branch, "--", clean, dest], env=auth_env)
    _git(["fetch", "--depth=1", "origin", "--", ref], cwd=dest, env=auth_env)
    _git(["checkout", "--quiet", "--detach", "FETCH_HEAD"], cwd=dest)


# ── Scan ───────────────────────────────────────────────────────────────────────

class ScanFailure(RuntimeError):
    """Raised when a scan TOOL crashes, times out, or produces unreadable
    output — as distinct from the tool running successfully and finding zero
    issues. Subclasses RuntimeError so any existing `except RuntimeError`
    handler still catches it; callers that need to distinguish scan failures
    specifically should catch ScanFailure. Callers MUST NOT treat this the
    same as an empty result list. See QUAL-01 in the 2026-07-30 audit (CHANGELOG.md).
    """


def run_scan(path: str, output_json: str) -> dict:
    """Run the IaC scanner on *path*, write JSON to *output_json*, return parsed results.

    Runs with cwd=path so the scanner emits file paths relative to the scan root
    (e.g. 'terraform/main.tf' instead of an absolute or '../..' relative path).
    """
    out_dir  = str(Path(output_json).parent)
    out_name = Path(output_json).stem

    cmd = [
        _SCANNER_BIN, "scan",
        "--path",         ".",          # relative to cwd=path below
        "--queries-path", _QUERIES_PATH,
        "--report-formats", "json",
        "--output-path",  out_dir,      # absolute — unaffected by cwd
        "--output-name",  out_name,
        "--exclude-paths", _scan_exclude_paths(),
        "--disable-full-descriptions",
        "--no-progress",
        "--ci",
    ]
    # Apply severity threshold: exclude findings below ZAGWARE_MIN_SEVERITY from both
    # base and PR scans so the diff only operates on in-scope severities.
    below = _severities_below()
    if below:
        cmd += ["--exclude-severities", ",".join(below)]

    # TimeoutExpired and FileNotFoundError must surface as ScanFailure, not as
    # an unhandled traceback: main() catches RuntimeError (ScanFailure's base)
    # and records telemetry, whereas a bare traceback kills the process before
    # telemetry_flush() and makes a 10-minute monorepo scan indistinguishable
    # from ZAGWARE_FAIL_ON_NEW legitimately blocking the merge. The SCA and
    # Secrets paths already do this; IaC was the outlier. See QUAL-04.
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=path,
                                timeout=_SCAN_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise ScanFailure(
            f"KICS exceeded its {_SCAN_TIMEOUT}s budget scanning {path} — this is NOT "
            f"'no findings'; it is a scanner failure. Raise ZAGWARE_SCAN_TIMEOUT if this "
            f"repository legitimately needs longer."
        ) from exc
    except FileNotFoundError as exc:
        raise ScanFailure(
            f"KICS binary not found at {_SCANNER_BIN} ({exc}) — this is NOT 'no findings'; "
            f"it is a scanner failure. Check the image, or _ZAGWARE_SCANNER_BIN if overridden."
        ) from exc

    # KICS returns the exit code of the HIGHEST severity it found, verified
    # against the bundled binary by scanning one repo five times with a
    # different --fail-on each run:
    #
    #   0 = no findings   20 = INFO   30 = LOW   40 = MEDIUM   50 = HIGH   60 = CRITICAL
    #
    # The old set here was (0, 30, 40, 50) with a comment claiming
    # "30=LOW/INFO, 40=MEDIUM, 50=HIGH/CRITICAL" -- a mapping from before KICS
    # split CRITICAL out into its own code. The effect was a scary
    # "Unexpected KICS exit code 60" on every repository containing a CRITICAL
    # finding, i.e. precisely the runs that matter most, plus 20 for an
    # INFO-only repo. All of these are normal completions; the output file is
    # the source of truth. Anything outside this set (1, 126, 130, ...) is a
    # genuine engine error and stays worth warning about.
    if result.returncode not in (0, 20, 30, 40, 50, 60):
        log.warning("Unexpected KICS exit code %d", result.returncode)
        if result.stderr:
            log.debug("stderr: %s", result.stderr[:800])

    try:
        with open(output_json) as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        # Output missing = KICS crashed before writing. This is NOT 'no findings'.
        raise ScanFailure(
            f"KICS output not readable ({exc}) — scanner may have crashed. "
            f"Exit code: {result.returncode}. This is NOT 'no findings'; it is a scanner failure."
        ) from exc


# ── Diff ───────────────────────────────────────────────────────────────────────

def _base_sim_ids(results: dict) -> set[str]:
    return {
        f["similarity_id"]
        for q in results.get("queries", [])
        for f in q.get("files", [])
    }


def new_findings(base: dict, pr: dict, suppressed: set[str] | None = None) -> list[dict]:
    """Return queries from *pr* containing only findings absent from *base*.

    If *suppressed* is provided, findings whose similarity_id is in the set
    are excluded from the novel list.
    """
    base_sims = _base_sim_ids(base)
    supp = suppressed or set()
    sev_rank  = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
    out: list[dict] = []
    for q in pr.get("queries", []):
        novel = [f for f in q.get("files", [])
                 if f["similarity_id"] not in base_sims
                 and f["similarity_id"] not in supp]
        if novel:
            out.append({**q, "files": novel})
    out.sort(key=lambda q: sev_rank.get(q.get("severity", ""), 99))
    return out


def count_findings(queries: list[dict]) -> int:
    return sum(len(q.get("files", [])) for q in queries)


# ── SCA (Grype) ────────────────────────────────────────────────────────────────

def _sca_sim_id(vuln_id: str, pkg_name: str, pkg_version: str) -> str:
    return hashlib.sha256(f"{vuln_id}:{pkg_name}:{pkg_version}".encode()).hexdigest()


def _exclude_globs() -> list[str]:
    """Excluded paths as Syft-style globs, relative to the scan root.

    ZAGWARE_EXCLUDE_PATHS was threaded into exactly ONE command line (KICS),
    so an operator who scoped the scan with
    ZAGWARE_EXCLUDE_PATHS=".git,node_modules,vendor,test/fixtures" -- the
    documented mechanism -- still got every CVE from vendored trees and every
    secret from test fixtures. Test-fixture credentials are the classic
    secrets false positive, and with ZAGWARE_SECRETS_FAIL_ON_PUBLIC on a
    public repo they broke the build with no way to scope them out short of
    suppressing each fingerprint. See QUAL-10.
    """
    globs: list[str] = []
    for e in _scan_exclude_paths().split(","):
        e = e.strip().rstrip("/")
        if e:
            globs.append(f"./{e}/**" if "*" not in e else e)
    return globs


def _has_sca_manifests(path: str) -> bool:
    """True when at least one dependency manifest exists outside the excluded
    paths. Previously rglob'd the whole tree including .git and any path the
    operator excluded, so a vendored tree alone could switch SCA on (QUAL-10),
    and matched only exact filenames so .NET projects never qualified
    (QUAL-27)."""
    p = Path(path)
    excluded = [e for e in _scan_exclude_paths().split(",") if e]

    def _in_scope(hit: Path) -> bool:
        rel = hit.relative_to(p).as_posix()
        return not any(rel == e or rel.startswith(e.rstrip("/") + "/") for e in excluded)

    for pattern in _SCA_MANIFESTS + _SCA_MANIFEST_GLOBS:
        for hit in p.rglob(pattern):
            if _in_scope(hit):
                return True
    return False


def _tool_error(r: subprocess.CompletedProcess) -> str:
    """Best available explanation for a failed Syft/Grype run.

    Takes the TAIL, not the head: both tools stream progress and warnings
    first and the fatal error last, so a leading slice reports a schema
    warning while the actual cause scrolls off. Falls back to an explicit
    phrase rather than an empty string -- "exited 1: " with nothing after it
    is what made a real DB-cache failure undiagnosable in the field.
    """
    text = ((r.stderr or "") + (r.stdout or "")).strip()
    return text[-400:] if text else "no output on stdout or stderr"


def _run_syft(path: str, sbom_out: str) -> bool:
    cmd = [_SYFT_BIN, "scan", f"dir:{path}", "-o", f"syft-json={sbom_out}"]
    # One --exclude per excluded path. `.git` is always among them
    # (_scan_exclude_paths), so the clone's own object store is never
    # catalogued, and an operator's ZAGWARE_EXCLUDE_PATHS now actually scopes
    # SCA instead of applying to KICS alone. See QUAL-10 and SEC-07.
    for glob in _exclude_globs():
        cmd += ["--exclude", glob]
    # No --quiet. Output is captured, not inherited, so nothing reaches the job
    # log unless we choose to log it -- but --quiet also suppressed the reason
    # for a failure, which turned a real Grype outage into a blank
    # "exited 1: " line. Measured cost on a clean run: ~105 bytes of stderr.
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if r.returncode != 0:
            log.warning("Syft exited %d: %s", r.returncode, _tool_error(r))
        # Accept output even on non-zero exit (Syft may emit warnings as errors)
        return Path(sbom_out).exists() and Path(sbom_out).stat().st_size > 0
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        log.error("Syft unavailable: %s", e)
        return False


def _run_grype(sbom_path: str, grype_out: str) -> bool:
    try:
        # --file writes straight to disk. Capturing the whole report as a
        # Python str and re-encoding it on write held roughly three copies of
        # a report that scales with the dependency count of an
        # attacker-supplied lockfile. See SEC-11.
        # No --quiet: it suppressed 100% of Grype's output. A DB-cache failure
        # exited 1 having written literally zero bytes to stdout and stderr, so
        # the log line read "Grype exited 1: " and gave an operator nothing to
        # go on. Without it the same failure prints the actual cause. See the
        # XDG_CACHE_HOME note in the Dockerfile.
        r = subprocess.run(
            [_GRYPE_BIN, f"sbom:{sbom_path}", "-o", "json", "--file", grype_out],
            capture_output=True, text=True, timeout=180,
        )
        if r.returncode != 0:
            log.warning("Grype exited %d: %s", r.returncode, _tool_error(r))
        # Accept the file even on non-zero exit — Grype may emit warnings as
        # errors but still produce a valid report.
        if Path(grype_out).exists() and Path(grype_out).stat().st_size > 0:
            return True
        # Older Grype builds ignore --file and still use stdout; fall back so a
        # version bump cannot silently break SCA.
        if r.stdout:
            Path(grype_out).write_text(r.stdout)
            return True
        return False
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        log.error("Grype unavailable: %s", e)
        return False


def run_sca_scan(path: str, tmp_dir: str, label: str) -> list[dict] | None:
    """Run Syft+Grype SCA scan.

    Returns:
        None  — SCA disabled or no manifest files found (skipped, not scanned).
        [...] — Scanned successfully; may be empty ([]) if genuinely clean.

    Raises:
        ScanFailure — Syft or Grype crashed, timed out, or produced unreadable
        output. Callers MUST treat this as a failed scan, not as "zero
        findings" — see QUAL-01 in the 2026-07-30 audit (CHANGELOG.md).
    """
    if not _SCA_ENABLED:
        return None
    if not _has_sca_manifests(path):
        log.debug("SCA: no manifest files in %s — skipping", label)
        return None
    sbom_out  = f"{tmp_dir}/sbom_{label}.json"
    grype_out = f"{tmp_dir}/grype_{label}.json"
    log.info("SCA: running Syft on %s...", label)
    if not _run_syft(path, sbom_out):
        raise ScanFailure(f"SCA: Syft failed for {label} — this is NOT 'no findings'; it is a scanner failure.")
    log.info("SCA: running Grype on %s...", label)
    if not _run_grype(sbom_out, grype_out):
        raise ScanFailure(f"SCA: Grype failed for {label} — this is NOT 'no findings'; it is a scanner failure.")
    try:
        data = json.loads(Path(grype_out).read_text())
    except Exception as e:
        raise ScanFailure(
            f"SCA: could not read Grype output for {label}: {e} — this is NOT 'no findings'; it is a scanner failure."
        ) from e
    findings: list[dict] = []
    for match in data.get("matches", []):
        try:
            vuln     = match.get("vulnerability", {})
            artifact = match.get("artifact", {})
            vuln_id  = vuln.get("id", "")
            pkg_name = artifact.get("name", "")
            pkg_ver  = artifact.get("version", "")
            if not vuln_id or not pkg_name:
                continue
            # `is not None`, not truthiness: a genuine baseScore of 0.0 is
            # falsy, so the old `or` chain fell through to a key Grype does
            # not emit and yielded None, dropping the score entirely. See
            # QUAL-25.
            cvss = None
            for c in vuln.get("cvss", []):
                metrics = c.get("metrics", {})
                b = metrics.get("baseScore")
                if b is None:
                    b = metrics.get("base_score")
                if b is not None:
                    try:
                        cvss = float(b)
                    except (TypeError, ValueError):
                        pass
                    break
            # For OS distro packages Grype puts CVSS and description on
            # relatedVulnerabilities rather than the primary vulnerability, so
            # the column was empty for exactly the ecosystem that produces the
            # most rows. Prefer a CVE- entry when falling back. See QUAL-25.
            if cvss is None:
                related = sorted(
                    match.get("relatedVulnerabilities") or [],
                    key=lambda r: not str(r.get("id", "")).startswith("CVE-"),
                )
                for rel in related:
                    for c in rel.get("cvss", []):
                        metrics = c.get("metrics", {})
                        b = metrics.get("baseScore")
                        if b is None:
                            b = metrics.get("base_score")
                        if b is not None:
                            try:
                                cvss = float(b)
                            except (TypeError, ValueError):
                                pass
                            break
                    if cvss is not None:
                        break
            epss_list = vuln.get("epss", [])
            epss = None
            if epss_list:
                try:
                    epss = float(epss_list[0].get("epss"))
                except (TypeError, ValueError, IndexError, KeyError):
                    pass
            fix  = vuln.get("fix", {})
            locs = artifact.get("locations", [])
            mdet = match.get("matchDetails", [])
            urls = list(vuln.get("urls") or [])
            for adv in vuln.get("advisories") or []:
                u = adv.get("url") or adv.get("link") or ""
                if u and u not in urls:
                    urls.append(u)
            severity = (vuln.get("severity") or "UNKNOWN").upper()
            # Apply ZAGWARE_MIN_SEVERITY to SCA findings (map NEGLIGIBLE→LOW for
            # comparison), via the module-level _SCA_MIN_RANK — not a dict rebuilt
            # from _SCA_SEVERITY_ORDER's position on every match. Startup validation
            # guarantees _MIN_SEVERITY is one of the six IaC tiers, all present as
            # _SCA_MIN_RANK keys, so the subscript below is safe. See QUAL-03/22.
            if _MIN_SEVERITY:
                sca_sev = "LOW" if severity == "NEGLIGIBLE" else severity
                if _SCA_MIN_RANK.get(sca_sev, -1) > _SCA_MIN_RANK[_MIN_SEVERITY]:
                    continue  # below threshold — skip
            findings.append({
                "vulnerability_id": vuln_id,
                "data_source":      vuln.get("dataSource") or "",
                "namespace":        vuln.get("namespace")  or "",
                "severity":         severity,
                "cvss_score":       cvss,
                "epss_score":       epss,
                # Grype's real field names (verified against the bundled v0.112.0
                # source, grype/presenter/models/vulnerability_metadata.go and
                # vulnerability.go): KEV is "knownExploited" (a list, non-empty
                # when listed), risk is "risk" (float64) on the outer Vulnerability
                # struct, not nested under "vulnerability". "kev"/"riskScore" are
                # not real Grype keys — reading them always returned
                # None/False. See QUAL-06.
                "kev_listed":       bool(vuln.get("knownExploited")),
                "risk_score":       vuln.get("risk"),
                "description":      vuln.get("description") or "",
                "vuln_urls":        urls,
                "fix_versions":     fix.get("versions") or [],
                "fix_state":        fix.get("state") or "unknown",
                "package_name":     pkg_name,
                "package_version":  pkg_ver,
                "package_type":     artifact.get("type")     or "",
                "package_language": artifact.get("language") or "",
                "package_purl":     artifact.get("purl")     or "",
                "file_path":        locs[0].get("path", "") if locs else "",
                "match_type":       mdet[0].get("type", "")  if mdet else "",
                "similarity_id":    _sca_sim_id(vuln_id, pkg_name, pkg_ver),
            })
        except Exception as e:
            log.warning("SCA: skipping malformed match: %s", e)
            continue
    log.info("SCA %s: %d finding(s)", label, len(findings))
    try:
        _SCA_ENRICHMENT[label] = enrich_sca_findings(path, findings)
    except Exception as e:  # enrichment is advisory — never fail the scan over it
        log.warning("SCA %s: reachability enrichment failed: %s", label, e)
        _init_enrichment_defaults(findings)
        _SCA_ENRICHMENT[label] = {}
    return findings

# ── SCA reachability enrichment (advisory) ────────────────────────────────────
# Layer language-native tools on top of Grype to add an ADVISORY reachability
# verdict, dependency scope, and evidence traces to each finding. Additive and
# best-effort: a tool runs only when its binary AND the ecosystem's manifest are
# present; otherwise the finding stays a plain Grype match (reachability
# "unknown", which is NOT the same as "not_reachable"). Enrichment never blocks a
# scan and never drops a finding. Stdlib-only, like the rest of the scanner —
# each tool is a subprocess whose JSON we parse. Upload contract + platform side:
# see docs/scanner-repo-doc-updates.md in the git-tracking-platform repo.

_SCA_ENRICH_ENABLED = _env_bool("ZAGWARE_SCA_REACHABILITY", True)
_ENRICH_TIMEOUT     = int(os.environ.get("ZAGWARE_ENRICH_TIMEOUT", "150"))
_GO_BIN          = os.environ.get("_ZAGWARE_GO_BIN",          "go")
_GOVULNCHECK_BIN = os.environ.get("_ZAGWARE_GOVULNCHECK_BIN", "govulncheck")
_OSV_BIN         = os.environ.get("_ZAGWARE_OSV_BIN",         "osv-scanner")
_NPM_BIN         = os.environ.get("_ZAGWARE_NPM_BIN",         "npm")

_REACH_VALUES = {"reachable", "not_reachable", "unknown", "not_applicable"}
_SCOPE_VALUES = {"runtime", "dev", "build", "peer", "test", "unknown"}

# Per-label enrichment metadata ({eco: {tool, version, mode}}) captured by
# run_sca_scan and read by upload_sca_to_platform. Keyed by scan label
# ("base"/"pr"/"local") so base and head uploads carry their own map.
_SCA_ENRICHMENT: dict[str, dict] = {}


def _init_enrichment_defaults(findings: list[dict]) -> None:
    for f in findings:
        f.setdefault("reachability", "unknown")
        f.setdefault("reachability_source", "")
        f.setdefault("dependency_scope", "unknown")
        f.setdefault("call_paths", [])


def _norm_vid(vid) -> str:
    return str(vid or "").strip().upper()


def _tool_available(binary: str) -> bool:
    return shutil.which(binary) is not None or os.path.isfile(binary)


def _tool_version(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        lines = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
        return lines[0][:60] if lines else ""
    except Exception:
        return ""


def _parse_json_stream(text: str) -> list[dict]:
    """Parse a stream of whitespace-separated JSON objects (govulncheck -json)."""
    dec = json.JSONDecoder()
    idx, n, out = 0, len(text or ""), []
    while idx < n:
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = dec.raw_decode(text, idx)
        except json.JSONDecodeError:
            break
        out.append(obj)
        idx = end
    return out


def _nearest_manifest_dir(path: str, filename: str) -> str | None:
    p = Path(path)
    if (p / filename).is_file():
        return str(p)
    best, best_depth = None, 1 << 30
    for hit in p.rglob(filename):
        rel = hit.relative_to(p).as_posix()
        if "node_modules/" in rel or rel.startswith(".git/"):
            continue
        depth = rel.count("/")
        if depth < best_depth:
            best, best_depth = str(hit.parent), depth
    return best


def _findings_by_name(findings: list[dict]) -> dict[str, list[dict]]:
    idx: dict[str, list[dict]] = {}
    for f in findings:
        idx.setdefault(str(f.get("package_name", "")).lower(), []).append(f)
    return idx


def _add_source(f: dict, source: str) -> None:
    parts = [p for p in (f.get("reachability_source") or "").split(",") if p]
    if source not in parts:
        parts.append(source)
    f["reachability_source"] = ",".join(parts)


def _apply_verdict(by_name: dict[str, list[dict]], v: dict) -> int:
    """Apply one native-tool verdict onto matching findings. Only upgrades fields
    still at their default, so a stronger source (e.g. govulncheck reachability)
    is never clobbered by a weaker one applied later. `ids` None => match by
    package name alone (used for package-level signals like dependency scope)."""
    cands = by_name.get(str(v.get("name", "")).lower(), [])
    if not cands:
        return 0
    ids = v.get("ids")
    idset = {_norm_vid(i) for i in ids} if ids else None
    reach = v.get("reachability")
    scope = v.get("scope")
    cps = v.get("call_paths") or []
    applied = 0
    for f in cands:
        if idset is not None and _norm_vid(f["vulnerability_id"]) not in idset:
            continue
        changed = False
        if reach in _REACH_VALUES and reach != "unknown" and f["reachability"] == "unknown":
            f["reachability"] = reach
            changed = True
        if scope in _SCOPE_VALUES and scope != "unknown" and f["dependency_scope"] == "unknown":
            f["dependency_scope"] = scope
            changed = True
        if cps:
            f["call_paths"] = (f.get("call_paths") or []) + list(cps)
            changed = True
        if changed and v.get("source"):
            _add_source(f, v["source"])
            applied += 1
    return applied


def _run_govulncheck(path: str) -> tuple[list[dict], dict | None]:
    """Go: true call-graph reachability. reachable = a vulnerable symbol is
    actually called; not_reachable = the module is required/imported but the
    symbol is never called."""
    if not os.path.isfile(os.path.join(path, "go.mod")):
        return [], None
    if not (_tool_available(_GOVULNCHECK_BIN) and _tool_available(_GO_BIN)):
        return [], None
    try:
        r = subprocess.run(
            [_GOVULNCHECK_BIN, "-json", "./..."],
            cwd=path, capture_output=True, text=True, timeout=_ENRICH_TIMEOUT,
            env={**os.environ, "GOFLAGS": "-mod=mod"},
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        log.warning("SCA enrichment: govulncheck failed: %s", e)
        return [], None
    # With -json, govulncheck exits 0 whether or not it finds anything. Non-zero
    # means it could not analyse the module (it does not build, or govulncheck
    # was built with an older Go than the one on PATH), so nothing was assessed.
    if r.returncode != 0:
        reason = next((ln.strip() for ln in (r.stderr or "").splitlines() if ln.strip()), "")
        log.warning("SCA enrichment: govulncheck exited %d, Go reachability not assessed: %s",
                    r.returncode, reason[:200])
        return [], None
    aliases: dict[str, set[str]] = {}
    modules: dict[str, set[str]] = {}
    called:  dict[str, bool] = {}
    paths:   dict[str, list[str]] = {}
    for m in _parse_json_stream(r.stdout):
        if "osv" in m:
            o = m["osv"] or {}
            oid = o.get("id", "")
            if not oid:
                continue
            aliases.setdefault(oid, {oid}).update(o.get("aliases", []) or [])
            for aff in o.get("affected", []) or []:
                nm = (aff.get("package") or {}).get("name")
                if nm:
                    modules.setdefault(oid, set()).add(nm)
        elif "finding" in m:
            fnd = m["finding"] or {}
            oid = fnd.get("osv", "")
            if not oid:
                continue
            trace = fnd.get("trace") or []
            top = trace[0] if trace else {}
            if top.get("function"):
                called[oid] = True
                chain = " ← ".join(
                    f"{t.get('package') or t.get('module', '')}.{t.get('function')}"
                    for t in trace if t.get("function")
                )
                if chain:
                    paths.setdefault(oid, []).append(chain)
            else:
                called.setdefault(oid, False)
            if top.get("module"):
                modules.setdefault(oid, set()).add(top["module"])
    verdicts: list[dict] = []
    for oid in set(aliases) | set(called) | set(modules):
        reach = "reachable" if called.get(oid) else "not_reachable"
        cps = [{"source": "govulncheck", "trace": c} for c in paths.get(oid, [])]
        for nm in (modules.get(oid) or {""}):
            if not nm:
                continue
            verdicts.append({
                "name": nm, "ids": aliases.get(oid, {oid}),
                "reachability": reach, "scope": "runtime",
                "source": "govulncheck", "call_paths": cps,
            })
    # `govulncheck -version` prints two lines ("Go: goX" then "Scanner: govulncheck@vY");
    # record the Scanner line so the enrichment map reports the tool's own version.
    ver = ""
    try:
        vout = subprocess.run([_GOVULNCHECK_BIN, "-version"], capture_output=True, text=True, timeout=15)
        for line in ((vout.stdout or "") + (vout.stderr or "")).splitlines():
            if "govulncheck@" in line or line.strip().lower().startswith("scanner:"):
                ver = line.split(":", 1)[-1].strip()[:60]
                break
    except Exception:
        pass
    return verdicts, {"tool": "govulncheck", "version": ver, "mode": "reachability"}


def _run_npm_audit(path: str) -> tuple[list[dict], dict | None]:
    """Node: dependency scope (runtime vs dev) from the resolved lockfile. npm
    audit does not do call reachability, so reachability stays unknown — the
    value here is prod/dev scope (dev deps never ship)."""
    d = _nearest_manifest_dir(path, "package-lock.json") or _nearest_manifest_dir(path, "npm-shrinkwrap.json")
    if not d or not _tool_available(_NPM_BIN):
        return [], None

    def _audit(extra: list[str]) -> dict:
        try:
            r = subprocess.run(
                [_NPM_BIN, "audit", "--json", *extra],
                cwd=d, capture_output=True, text=True, timeout=_ENRICH_TIMEOUT,
            )
            return json.loads(r.stdout) if (r.stdout or "").strip() else {}
        except Exception:
            return {}

    full = _audit([])
    prod = _audit(["--omit=dev"])
    fv = full.get("vulnerabilities") or {}
    pv = prod.get("vulnerabilities") or {}
    meta = {"tool": "npm-audit", "version": _tool_version([_NPM_BIN, "--version"]), "mode": "advisory"}
    verdicts = [
        {"name": name, "scope": "runtime" if name in pv else "dev", "source": "npm-audit"}
        for name in fv
    ]
    return verdicts, meta


def _run_osv_scanner(path: str) -> tuple[list[dict], dict | None]:
    """Cross-ecosystem. Contributes a reachability verdict only where OSV call
    analysis is available (experimentalAnalysis.called) — that needs a Go
    toolchain, so it fires in the reachability image, not the core. Either way it
    records that osv-scanner assessed the tree: mode=reachability when call
    analysis ran, mode=advisory (version match only) otherwise."""
    if not _tool_available(_OSV_BIN):
        return [], None
    try:
        r = subprocess.run(
            [_OSV_BIN, "--format", "json", "--recursive", path],
            capture_output=True, text=True, timeout=_ENRICH_TIMEOUT,
        )
        data = json.loads(r.stdout) if (r.stdout or "").strip() else {}
    except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError) as e:
        log.warning("SCA enrichment: osv-scanner failed: %s", e)
        return [], None
    verdicts: list[dict] = []
    any_analysis = False
    for res in data.get("results", []) or []:
        for pkg in res.get("packages", []) or []:
            name = (pkg.get("package") or {}).get("name", "")
            analysis: dict[str, dict] = {}
            for g in pkg.get("groups", []) or []:
                for gid, info in (g.get("experimentalAnalysis") or {}).items():
                    analysis[_norm_vid(gid)] = info
            for vuln in pkg.get("vulnerabilities", []) or []:
                vid = vuln.get("id", "")
                ids = {vid} | set(vuln.get("aliases", []) or [])
                reach = None
                for i in ids:
                    info = analysis.get(_norm_vid(i))
                    if info and "called" in info:
                        any_analysis = True
                        reach = "reachable" if info["called"] else "not_reachable"
                        break
                verdicts.append({"name": name, "ids": ids, "reachability": reach, "source": "osv-scanner"})
    mode = "reachability" if any_analysis else "advisory"
    return verdicts, {"tool": "osv-scanner",
                      "version": _tool_version([_OSV_BIN, "--version"]), "mode": mode}


def enrich_sca_findings(path: str, findings: list[dict]) -> dict:
    """Annotate Grype *findings* in place with advisory reachability / scope /
    evidence, and return the per-ecosystem enrichment map {eco: {tool, version,
    mode}}. Best-effort: each tool runs only if its binary + manifest are present;
    any tool failure degrades to a plain Grype match, never an error."""
    _init_enrichment_defaults(findings)
    enrichment: dict[str, dict] = {}
    if not (_SCA_ENRICH_ENABLED and findings):
        return enrichment
    by_name = _findings_by_name(findings)
    # Order matters: govulncheck (true reachability) before osv (weaker) before
    # npm (scope only). _apply_verdict only fills defaults, so the strongest wins.
    for eco, runner in (("go", _run_govulncheck), ("osv", _run_osv_scanner), ("npm", _run_npm_audit)):
        try:
            verdicts, meta = runner(path)
        except Exception as e:  # a broken tool must not sink the whole scan
            log.warning("SCA enrichment: %s runner errored: %s", eco, e)
            continue
        for v in verdicts:
            _apply_verdict(by_name, v)
        if meta is not None:
            enrichment[eco] = meta
    return enrichment


def new_sca_findings(
    base: list[dict] | None, head: list[dict] | None,
    suppressed: set[str] | None = None,
) -> list[dict]:
    base_sims = {f["similarity_id"] for f in (base or [])}
    supp = suppressed or set()
    return [f for f in (head or [])
            if f["similarity_id"] not in base_sims
            and f["similarity_id"] not in supp]

# ── Secrets (betterleaks) ────────────────────────────────────────────────────

def _toml_string(value: str) -> str:
    """Serialise *value* as a TOML string, preferring a literal.

    Literal ('single-quoted') strings process no escapes, which is what a
    regex wants -- `^\\.git/` survives verbatim. A literal cannot contain a
    single quote and has no escape for one, so a value containing `'` falls
    back to a basic string with the two characters TOML requires escaping.
    """
    if "'" not in value:
        return f"'{value}'"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _write_betterleaks_config(tmp_dir: str, label: str) -> str | None:
    """Write a betterleaks config whose prefilter skips the excluded paths.

    Returns the config path, or None when there is nothing to exclude (in
    which case betterleaks runs on its stock defaults). `extend.useDefault`
    keeps every built-in rule, and a child config's prefilter is evaluated in
    addition to the built-in one, never instead of it. Paths are anchored
    regexes, so an entry like `vendor` excludes `vendor/...` and not
    `my-vendor-notes.txt`. See QUAL-10.

    betterleaks reports `fs .` paths as `./vendor/x`, hence the optional
    `./`: without it no exclusion matches. `.git/` is skipped at any depth, as
    v1 did by itself: a local scan can cover a directory of several clones.

    Each regex is quoted twice. JSON string syntax is what the Expr language
    accepts for any path, including one with a backtick. The whole expression
    then goes through _toml_string(), because TOML rejects unknown escapes such
    as `\\.` in a basic string, and betterleaks refuses to start on invalid TOML.
    """
    globs = [e.strip().rstrip("/") for e in _scan_exclude_paths().split(",") if e.strip()]
    if not globs:
        return None
    regexes = [r"(?:^|/)\.git/"]
    regexes += [rf"^(?:\./)?{_re.escape(g)}/" for g in globs if g != ".git"]
    patterns = ", ".join(json.dumps(r, ensure_ascii=False) for r in regexes)
    prefilter = f'matchesAny(attributes["path"], [{patterns}])'
    cfg = (
        'title = "zagware-generated"\n'
        f"prefilter = {_toml_string(prefilter)}\n\n"
        "[extend]\n"
        "useDefault = true\n"
    )
    # Parse what we just generated before handing it to a tool whose console
    # output we deliberately withhold (SEC-08). Without this check a malformed
    # config is indistinguishable, from the outside, from a scanner crash.
    # Degrading to an unscoped scan is the safe direction: it over-reports
    # rather than silently skipping paths.
    try:
        tomllib.loads(cfg)
    except tomllib.TOMLDecodeError as exc:
        log.warning("Generated betterleaks exclude config is not valid TOML (%s) — "
                    "scanning the whole tree; ZAGWARE_EXCLUDE_PATHS will not apply "
                    "to the secrets scan", exc)
        return None
    path = f"{tmp_dir}/betterleaks_{label}.toml"
    try:
        Path(path).write_text(cfg, encoding="utf-8")
    except OSError as exc:
        # Non-fatal: scanning the whole tree is worse than scoping it, but far
        # better than not scanning at all.
        log.warning("Could not write betterleaks exclude config (%s) — "
                    "ZAGWARE_EXCLUDE_PATHS will not apply to the secrets scan", exc)
        return None
    return path


def run_secrets_scan(path: str, tmp_dir: str, label: str) -> list[dict] | None:
    """Run betterleaks against the current working-tree state of *path*.

    Scans filesystem state only (betterleaks `fs` mode) — not git history. This
    matches the same shallow-clone / working-tree-diff architecture already used
    for IaC (KICS) and SCA (Syft+Grype): the scanner clones base and head branches
    shallow and diffs their checked-out state, so a `git`-mode history scan isn't
    applicable here (and would defeat the point of the shallow clone).

    SECURITY: betterleaks' JSON report includes the raw secret value under
    `match`. This function reads ONLY rule_id/description/location/tags/
    analysis.status from each finding and never touches `match` or
    `components` — those must never be stored, logged, or transmitted anywhere
    downstream of this function. That includes `match.fingerprint`: it is a
    plain SHA-256 of the secret, so publishing it would let anyone test guesses
    against a weak password.

    Returns:
        None  — secrets scanning disabled (ZAGWARE_SECRETS_ENABLED=false).
        [...] — scanned successfully; may be empty ([]) if genuinely clean.

    Raises:
        ScanFailure — betterleaks crashed, timed out, stopped before covering
        the whole tree, or produced unreadable output. Callers MUST treat this
        as a failed scan, not as "zero findings" — see QUAL-01 in the
        2026-07-30 audit (CHANGELOG.md).
    """
    if not _SECRETS_ENABLED:
        return None

    out_json = f"{tmp_dir}/secrets_{label}.json"
    cmd = [
        _SECRETS_BIN, "fs", ".",
        "--output", out_json,
        "--exit-code", "0",  # report file is the source of truth, not the exit code
        "--no-color",
        # Keeps findings, and so the leaked credentials, off the console. NOT
        # --redact: v2 applies that to the report too, replacing the secret's
        # text wherever it occurs, rule ids and paths included. A leaked
        # "password" turned generic-password into generic-REDACTED. See SEC-08.
        "--silent",
        # Never send a detected credential to its provider. Off by default, but
        # BETTERLEAKS_VALIDATE/BETTERLEAKS_ANALYZE in the CI environment would
        # turn it on; explicit flags win.
        "--validate=false",
        "--analyze=false",
    ]
    # betterleaks has no path-exclusion flag; scoping goes through its config.
    # Without this, ZAGWARE_EXCLUDE_PATHS applied to KICS only, so test-fixture
    # credentials -- the classic secrets false positive -- could not be scoped
    # out at all short of suppressing each fingerprint by hand. See QUAL-10.
    cfg_path = _write_betterleaks_config(tmp_dir, label)
    if cfg_path:
        cmd += ["--config", cfg_path]
    log.info("Secrets: running betterleaks on %s...", label)
    try:
        # cwd=path + "." (not the absolute path) so reported paths are relative
        # and stable across base/head's different tmp dirs — otherwise every
        # finding would show as "new" even when unchanged.
        result = subprocess.run(cmd, capture_output=True, text=True, cwd=path, timeout=300)
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        raise ScanFailure(
            f"Secrets: betterleaks unavailable for {label}: {e} — this is NOT 'no findings'; it is a scanner failure."
        ) from e
    if result.returncode != 0:
        # Deliberately does NOT interpolate stdout/stderr: for a secrets
        # scanner that output is the leaked credential. The report file is the
        # source of truth (see --exit-code 0 above), so the return code alone
        # is all the diagnostic this path needs. See SEC-08.
        log.warning("Secrets: betterleaks exited %d for %s — see the report file for findings; "
                    "console output withheld because it can contain raw secret material",
                    result.returncode, label)

    try:
        report = json.loads(Path(out_json).read_text(encoding="utf-8"))
        state, raw = report["scan"]["state"], report["findings"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise ScanFailure(
            f"Secrets: could not read betterleaks output for {label}: {type(e).__name__} — this is NOT 'no findings'; it is a scanner failure."
        ) from e
    # A report is written even when the scan stopped early, holding only what
    # was found up to that point.
    if state != "complete" or not isinstance(raw, list):
        raise ScanFailure(
            f"Secrets: betterleaks did not finish scanning {label} — this is NOT 'no findings'; it is a scanner failure."
        )

    findings: list[dict] = []
    for f in raw:
        try:
            rule_id  = f.get("rule_id", "")
            location = f.get("location") or {}
            file_path = location.get("path", "").removeprefix("./")
            if not rule_id or not file_path:
                continue
            # Absent for rules that match on the file name alone (*.p12).
            line = location.get("start_line")
            findings.append({
                "rule_id":           rule_id,
                "description":       f.get("description", ""),
                "file_path":         file_path,
                "line":              line,
                "tags":              list(f.get("tags") or []),
                "validation_status": ((f.get("analysis") or {}).get("status") or "unknown").lower(),
                # "file_path:rule_id:line" is the fingerprint betterleaks v1
                # reported, so ids and existing suppressions carry over from
                # it. Hashed for a uniform, opaque id like IaC's and SCA's.
                "similarity_id":     hashlib.sha256(
                    f"{file_path}:{rule_id}:{line or 0}".encode()).hexdigest(),
            })
            # NEVER read f["match"] or f["components"] here.
        except Exception as e:
            log.warning("Secrets: skipping malformed finding: %s", e)
            continue
    log.info("Secrets %s: %d finding(s)", label, len(findings))
    return findings


def new_secrets_findings(
    base: list[dict] | None, head: list[dict] | None,
    suppressed: set[str] | None = None,
) -> list[dict]:
    base_sims = {f["similarity_id"] for f in (base or [])}
    supp = suppressed or set()
    return [f for f in (head or [])
            if f["similarity_id"] not in base_sims
            and f["similarity_id"] not in supp]


# ── CBOM (CBOMkit-theia) ──────────────────────────────────────────────────────
#
# Inventory the cryptographic assets theia can see (Phase 1: X.509 certificates
# and openssl.cnf) as findings in one shared shape, classify them, and REBUILD a
# CycloneDX 1.6 CBOM from those findings. Theia's own document is never passed
# through. It carries public-key bytes in relatedCryptoMaterialProperties.value,
# random per-run bom-refs and spec 1.7, and its stderr may echo file contents.
# See docs/specs/cbom.md and the measurements in docs/specs/cbom-spike.md.

# Severity-relevant ordering of classical statuses (worst first wins).
_CLASSICAL_RANK = {"broken": 3, "deprecated": 2, "unknown": 1, "acceptable": 0}

# Classification table: one place, versioned with the scanner, and a source per
# row, because NIST/NCSC timelines move (docs/specs/cbom.md §9). Keyed by
# normalised family. Rows are (condition, classical, quantum) and the first
# match wins. Conditions on `parameter`: "*" anything, "?" unknown (empty),
# "<N" / ">=N" key or digest bits, "=X" an exact parameter string.
# "not-applicable" quantum status means the algorithm is already classically
# broken or deprecated, so its quantum status is moot.
# Elliptic curves under the 224-bit floor (SP 800-131A Rev.2), by every
# spelling the detectors emit. Matched case-insensitively.
_CBOM_WEAK_CURVES = (
    "P-192", "secp192r1", "prime192v1", "secp192k1", "secp160r1", "secp160r2", "secp160k1",
    "secp128r1", "secp112r1", "sect163k1", "sect163r1", "sect163r2", "sect131r1", "sect113r1",
    "brainpoolP160r1", "brainpoolP192r1",
)
_CBOM_ALGO_CLASS: dict[str, tuple[tuple[str, str, str], ...]] = {
    # Shor breaks every family in this block. NIST SP 800-131A Rev.2 disallows
    # RSA/DSA/DH below 2048 bits and curves below 224 bits (112-bit security);
    # NIST IR 8547 deprecates the quantum-vulnerable public-key families from
    # 2030 and disallows them from 2035.
    "RSA":     (("<2048", "broken", "vulnerable"), ("*", "acceptable", "vulnerable")),
    # FIPS 186-5 (2023) no longer approves DSA for generating signatures.
    "DSA":     (("<2048", "broken", "vulnerable"), ("*", "deprecated", "vulnerable")),
    "DH":      (("<2048", "broken", "vulnerable"), ("*", "acceptable", "vulnerable")),
    # Curves below 224 bits, however a detector spells them (P-192, the SEC 2
    # binary curves sect163*, and the smaller prime/Brainpool curves).
    "ECDSA":   (*((f"={c}", "broken", "vulnerable") for c in _CBOM_WEAK_CURVES),
                ("*", "acceptable", "vulnerable")),
    "ECDH":    (*((f"={c}", "broken", "vulnerable") for c in _CBOM_WEAK_CURVES),
                ("*", "acceptable", "vulnerable")),
    "EdDSA":   (("*", "acceptable", "vulnerable"),),
    "X25519":  (("*", "acceptable", "vulnerable"),),
    "X448":    (("*", "acceptable", "vulnerable"),),
    "ElGamal": (("*", "acceptable", "vulnerable"),),
    # Post-quantum standards: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205
    # (SLH-DSA), SP 800-208 (LMS, XMSS), FIPS 206 draft (FN-DSA / Falcon).
    "ML-KEM":  (("*", "acceptable", "resistant"),),
    "ML-DSA":  (("*", "acceptable", "resistant"),),
    "SLH-DSA": (("*", "acceptable", "resistant"),),
    "LMS":     (("*", "acceptable", "resistant"),),
    "XMSS":    (("*", "acceptable", "resistant"),),
    "FN-DSA":  (("*", "acceptable", "resistant"),),
    # Hybrid KEM groups (X25519MLKEM768, SecP256r1MLKEM768, ...): as strong as
    # their ML-KEM half (draft-ietf-tls-ecdhe-mlkem).
    "Hybrid-KEM": (("*", "acceptable", "resistant"),),
    # Grover roughly halves symmetric and hash strength. CNSA 2.0 requires
    # AES-256 and SHA-384+, so AES-128/192 and SHA-256 are "weakened".
    "AES":     ((">=256", "acceptable", "resistant"), ("?", "acceptable", "unknown"),
                ("*", "acceptable", "weakened")),
    "ChaCha20-Poly1305": (("*", "acceptable", "resistant"),),
    # 256-bit-key stream ciphers and AEADs (RFC 8439, NaCl secretbox).
    "ChaCha20": (("*", "acceptable", "resistant"),),
    "Salsa20":  (("*", "acceptable", "resistant"),),
    "XSalsa20-Poly1305": (("*", "acceptable", "resistant"),),
    "Twofish": ((">=256", "acceptable", "resistant"), ("?", "acceptable", "unknown"),
                ("*", "acceptable", "weakened")),
    "SHA-2":   ((">=384", "acceptable", "resistant"), ("?", "acceptable", "unknown"),
                ("*", "acceptable", "weakened")),
    "SHA-3":   ((">=384", "acceptable", "resistant"), ("?", "acceptable", "unknown"),
                ("*", "acceptable", "weakened")),
    # Pre-standard Keccak (Ethereum's keccak256, Go's LegacyKeccak): the same
    # permutation as SHA-3 with different padding, so the same strength.
    "Keccak":  ((">=384", "acceptable", "resistant"), ("?", "acceptable", "unknown"),
                ("*", "acceptable", "weakened")),
    "BLAKE2":  ((">=384", "acceptable", "resistant"), ("?", "acceptable", "unknown"),
                ("*", "acceptable", "weakened")),
    # Key derivation and password hashing. Their strength comes from the key
    # or password and the work factor, and Grover only halves it. SP 800-132
    # still allows PBKDF2 with any approved hash, but MD5 is not approved.
    "PBKDF2":  (("=MD5", "deprecated", "not-applicable"), ("*", "acceptable", "resistant")),
    "HKDF":    (("=MD5", "deprecated", "not-applicable"), ("*", "acceptable", "resistant")),
    "scrypt":  (("*", "acceptable", "resistant"),),
    "Argon2":  (("*", "acceptable", "resistant"),),
    "bcrypt":  (("*", "acceptable", "resistant"),),
    # An OS-backed CSPRNG (secrets, crypto/rand): inventory only.
    "CSPRNG":  (("*", "acceptable", "resistant"),),
    # HMAC stays sound with a weak hash for longer than signatures do, but
    # SP 800-131A Rev.2 still steers new use away from HMAC-SHA-1/MD5.
    "HMAC":    (("=MD5", "deprecated", "not-applicable"), ("=SHA-1", "deprecated", "not-applicable"),
                ("?", "acceptable", "unknown"), ("*", "acceptable", "resistant")),
    # Collision-broken digests and retired ciphers: MD5 (RFC 6151), SHA-1
    # (SHAttered, 2017; disallowed for signatures by SP 800-131A), DES, RC2,
    # RC4 (RFC 7465), 3DES (SP 800-131A Rev.2: disallowed for encryption
    # after 2023).
    "MD2":     (("*", "broken", "not-applicable"),),
    "MD4":     (("*", "broken", "not-applicable"),),
    "MD5":     (("*", "broken", "not-applicable"),),
    "SHA-1":   (("*", "broken", "not-applicable"),),
    "DES":     (("*", "broken", "not-applicable"),),
    "3DES":    (("*", "broken", "not-applicable"),),
    "RC2":     (("*", "broken", "not-applicable"),),
    "RC4":     (("*", "broken", "not-applicable"),),
    # 64-bit blocks (Sweet32), with no formal disallowance. RIPEMD-160 has no
    # practical break, but its 80-bit collision bound is below the 112-bit floor.
    "Blowfish": (("*", "deprecated", "not-applicable"),),
    "CAST5":    (("*", "deprecated", "not-applicable"),),
    "RIPEMD-160": (("*", "deprecated", "not-applicable"),),
    # An unsigned JWT (`alg: none`) accepts forged tokens (RFC 8725 §3.1).
    "JWT-none": (("*", "broken", "not-applicable"),),
    # RFC 8996 deprecates TLS 1.0/1.1 (and DTLS 1.0); RFC 6176 and RFC 7568
    # prohibit SSLv2/SSLv3. A TLS 1.2/1.3 config's quantum status depends on
    # the key exchange it negotiates, which is "unknown" unless the config
    # pins its groups (see _theia_openssl_conf).
    "TLS":     (("=1.0", "broken", "not-applicable"), ("=1.1", "broken", "not-applicable"),
                ("=1.2", "acceptable", "unknown"), ("=1.3", "acceptable", "unknown")),
    "DTLS":    (("=1.0", "broken", "not-applicable"),
                ("=1.2", "acceptable", "unknown"), ("=1.3", "acceptable", "unknown")),
    "SSL":     (("*", "broken", "not-applicable"),),
}

# Finding-model primitive per family (docs/specs/cbom.md §4). Every value is
# also a valid CycloneDX 1.6 algorithmProperties.primitive.
_CBOM_PRIMITIVE = {
    "RSA": "pke", "ElGamal": "pke", "DSA": "signature", "ECDSA": "signature",
    "EdDSA": "signature", "ML-DSA": "signature", "SLH-DSA": "signature",
    "LMS": "signature", "XMSS": "signature", "FN-DSA": "signature",
    "DH": "key-agree", "ECDH": "key-agree", "X25519": "key-agree", "X448": "key-agree",
    "ML-KEM": "kem", "Hybrid-KEM": "kem",
    "AES": "block-cipher", "DES": "block-cipher", "3DES": "block-cipher",
    "Blowfish": "block-cipher", "RC2": "block-cipher", "RC4": "stream-cipher",
    "ChaCha20-Poly1305": "ae", "HMAC": "mac",
    "MD2": "hash", "MD4": "hash", "MD5": "hash", "SHA-1": "hash", "SHA-2": "hash", "SHA-3": "hash",
    "Keccak": "hash",
}

# Public-key algorithm OIDs (RFC 8017, RFC 5480, RFC 8410, RFC 3279, FIPS
# 203/204/205 NIST CSOR arcs). Theia reports them on key and algorithm components.
_CBOM_OID_FAMILY = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA",
    "1.2.840.10045.2.1": "ECDSA", "1.2.840.10040.4.1": "DSA", "1.2.840.113549.1.3.1": "DH",
    "1.3.101.110": "X25519", "1.3.101.111": "X448",
    "1.3.101.112": "EdDSA", "1.3.101.113": "EdDSA",
    "2.16.840.1.101.3.4.4.1": "ML-KEM", "2.16.840.1.101.3.4.4.2": "ML-KEM",
    "2.16.840.1.101.3.4.4.3": "ML-KEM",
    "2.16.840.1.101.3.4.3.17": "ML-DSA", "2.16.840.1.101.3.4.3.18": "ML-DSA",
    "2.16.840.1.101.3.4.3.19": "ML-DSA",
    **{f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)},
}

# Key-algorithm names as theia (Go crypto/x509) spells them, after _cbom_key().
_CBOM_KEY_NAME_FAMILY = {
    "RSA": "RSA", "RSAPSS": "RSA", "ECDSA": "ECDSA", "EC": "ECDSA", "ECPUBLICKEY": "ECDSA",
    "ED25519": "EdDSA", "ED448": "EdDSA", "DSA": "DSA", "DH": "DH",
    "X25519": "X25519", "X448": "X448", "MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA",
}

# Digest names (after _cbom_key) -> (family, parameter).
_CBOM_HASH = {
    "MD2": ("MD2", ""), "MD4": ("MD4", ""), "MD5": ("MD5", ""), "SHA1": ("SHA-1", ""),
    "SHA224": ("SHA-2", "224"), "SHA256": ("SHA-2", "256"),
    "SHA384": ("SHA-2", "384"), "SHA512": ("SHA-2", "512"),
    "SHA3224": ("SHA-3", "224"), "SHA3256": ("SHA-3", "256"),
    "SHA3384": ("SHA-3", "384"), "SHA3512": ("SHA-3", "512"),
}

# Named-curve OIDs as DER bytes, searched for inside a SubjectPublicKeyInfo so
# ECDSA keys get a curve without an ASN.1 parser (theia reports none).
_CBOM_SPKI_CURVES = (
    (bytes.fromhex("06082a8648ce3d030107"), "P-256"),
    (bytes.fromhex("06052b81040022"), "P-384"),
    (bytes.fromhex("06052b81040023"), "P-521"),
    (bytes.fromhex("06052b81040021"), "P-224"),
    (bytes.fromhex("06082a8648ce3d030101"), "P-192"),
    (bytes.fromhex("06052b8104000a"), "secp256k1"),
)

_THEIA_PLUGINS = ("certificates", "opensslconf")
_CRYPTOSCAN_GO_BIN = os.environ.get("_ZAGWARE_CRYPTOSCAN_GO_BIN", "/usr/local/bin/zagware-cryptoscan-go")
# CycloneDX 1.6 enums the detector-supplied strings must fall into.
_CBOM_PRIMITIVES = frozenset(("pke", "signature", "kem", "key-agree", "hash", "mac", "block-cipher",
                              "stream-cipher", "ae", "kdf", "drbg", "other"))
_CDX_MODES = frozenset(("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"))
# Detector name -> pinned version reported in its own output; feeds the
# CycloneDX metadata.tools list. Filled in by each detector run.
_CBOM_TOOL_VERSIONS: dict[str, str] = {}


def _cbom_config_error() -> str | None:
    """Validation message for an unusable CBOM setting, or None. A typo in a
    gate must stop the run rather than silently leave the gate open."""
    if _CBOM_FAIL_ON not in _CBOM_FAIL_ON_VALUES:
        return (f"Invalid ZAGWARE_CBOM_FAIL_ON='{_CBOM_FAIL_ON}' — must be one of: "
                + ", ".join(_CBOM_FAIL_ON_VALUES))
    if _CBOM_POLICY not in _CBOM_POLICIES:
        return (f"Invalid ZAGWARE_CBOM_POLICY='{_CBOM_POLICY}' — must be one of: "
                + ", ".join(_CBOM_POLICIES))
    return None


def _cbom_cond_match(cond: str, parameter: str) -> bool:
    if cond == "*":
        return True
    if cond == "?":
        return parameter == ""
    if cond.startswith("="):
        return parameter.upper() == cond[1:].upper()
    if not parameter.isdigit():
        return False
    bits = int(parameter)
    if cond.startswith(">="):
        return bits >= int(cond[2:])
    if cond.startswith("<"):
        return bits < int(cond[1:])
    return False


def _classify(family: str, parameter: str = "", mode: str = "") -> tuple[str, str]:
    """(classical_status, quantum_status) for a normalised family + parameter,
    from _CBOM_ALGO_CLASS. Unrecognised -> ("unknown", "unknown")."""
    classical, quantum = "unknown", "unknown"
    for cond, c, q in _CBOM_ALGO_CLASS.get(family, ()):
        if _cbom_cond_match(cond, parameter or ""):
            classical, quantum = c, q
            break
    # ECB leaks plaintext structure whatever the cipher underneath.
    if (mode or "").lower() == "ecb":
        classical = "broken"
    return classical, quantum


def _cbom_severity(classical: str, quantum: str) -> str | None:
    """Severity under ZAGWARE_CBOM_POLICY (docs/specs/cbom.md §5). None =
    inventory only, not a finding. An unknown policy never reaches here:
    _cbom_config_error stops the run first."""
    if classical == "broken":
        return "HIGH"
    if classical == "deprecated":
        return "MEDIUM"
    quantum_severity = _CBOM_QUANTUM_SEVERITY.get(_CBOM_POLICY, _CBOM_QUANTUM_SEVERITY["default"])
    if quantum in quantum_severity:
        return quantum_severity[quantum]
    if "unknown" in (classical, quantum):
        return "INFO"
    return None


def _cbom_key(value) -> str:
    return _re.sub(r"[^A-Z0-9]", "", str(value or "").upper())


def _cbom_text(value, limit: int = 200) -> str:
    """A display string from tool output: scalar only, bounded. Sanitised for
    markdown later by _cell -- this only stops nested JSON or megabyte
    strings from riding into findings."""
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        return str(value)[:limit]
    return ""


def _cbom_rel_path(location) -> str | None:
    """Repo-relative POSIX path, or None for anything that is not one
    (absolute, traversing, empty). Every detector runs on Linux and reports
    POSIX paths, so a backslash or a leading `C:` is part of a file name, not
    a separator or a drive: dropping such names would hide their crypto."""
    if not isinstance(location, str):
        return None
    p = location.strip()
    while p.startswith("./"):
        p = p[2:]
    if not p or p.startswith("/") or ".." in p.split("/"):
        return None
    return p


def _cbom_sim_id(asset_type: str, family: str, parameter: str, file_path: str,
                 extra: str = "") -> str:
    """sha256("cbom:" + asset_type + ":" + family + ":" + parameter + ":" +
    file_path [+ ":" + extra]). No line number, so line shifts don't churn the
    id. *extra* distinguishes two certificates (public-key hash + expiry), two
    key materials (private/public) or two modes in the same file."""
    key = f"cbom:{asset_type}:{family}:{parameter}:{file_path}"
    if extra:
        key += f":{extra}"
    # surrogatepass: a path carrying a lone surrogate (a theia location, say)
    # must hash, not crash the run.
    return hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()


def _cbom_display(family: str, parameter: str, mode: str = "") -> str:
    if family == "SHA-2" and parameter:
        name = f"SHA-{parameter}"
    elif family in ("SHA-3", "Keccak") and parameter:
        name = f"SHA3-{parameter}" if family == "SHA-3" else f"Keccak-{parameter}"
    elif family in ("TLS", "DTLS", "SSL") and parameter:
        name = f"{family} {parameter}"
    elif family in ("Hybrid-KEM", "EdDSA") and parameter:
        name = parameter
    elif parameter:
        name = f"{family}-{parameter}"
    else:
        name = family
    return f"{name}-{mode.upper()}" if mode else name


def _cbom_finding(*, asset_type: str, primitive: str, family: str, parameter: str,
                  file_path: str, line: int | None, detector: str, rule_id: str,
                  evidence: str, oid: str = "", mode: str = "", extra: str = "",
                  classical: str | None = None, quantum: str | None = None,
                  **fields) -> dict:
    """Build one finding in the shared model (docs/specs/cbom.md §4)."""
    c, q = _classify(family, parameter, mode)
    classical = classical or c
    quantum = quantum or q
    fp_extra = ":".join(x for x in (extra, mode.lower()) if x)
    return {
        "similarity_id":    _cbom_sim_id(asset_type, family, parameter, file_path, fp_extra),
        "asset_type":       asset_type,
        "asset_name":       _cbom_display(family, parameter, mode),
        "primitive":        primitive,
        "algorithm_family": family,
        "parameter":        parameter,
        "mode":             mode.lower(),
        "oid":              oid,
        "file_path":        file_path,
        "line":             line,
        "detector":         detector,
        "rule_id":          rule_id,
        "classical_status": classical,
        "quantum_status":   quantum,
        "severity":         _cbom_severity(classical, quantum),
        "evidence":         evidence,
        **fields,
    }


def _cbom_locations(component: dict) -> list[tuple[str, int | None]]:
    """Safe (repo-relative path, line) pairs from a component's occurrences."""
    out: dict[tuple[str, int | None], None] = {}
    occurrences = (component.get("evidence") or {}).get("occurrences") or []
    for o in occurrences if isinstance(occurrences, list) else []:
        if not isinstance(o, dict):
            continue
        path = _cbom_rel_path(o.get("location"))
        if path is None:
            continue
        line = o.get("line")
        line = line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else None
        out[(path, line)] = None  # insertion-ordered set: linear in the occurrence count
    return list(out)


def _cbom_spki(value) -> bytes:
    """Decode a base64 SubjectPublicKeyInfo. Used only to hash it and to find a
    curve OID inside it. The bytes never leave the normaliser (§6.1)."""
    if not isinstance(value, str) or not value:
        return b""
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return b""


def _cbom_curve(spki: bytes) -> str:
    for der, name in _CBOM_SPKI_CURVES:
        if der in spki:
            return name
    return ""


def _cbom_key_family(oid: str, name: str) -> str:
    return (_CBOM_OID_FAMILY.get(oid)
            or _CBOM_KEY_NAME_FAMILY.get(_cbom_key(str(name).split("-")[0]))
            or "")


def _cbom_key_parameter(family: str, size, spki: bytes) -> str:
    if family in ("RSA", "DSA", "DH") and isinstance(size, int) and not isinstance(size, bool) and size > 0:
        return str(size)
    if family in ("ECDSA", "ECDH"):
        return _cbom_curve(spki)
    return ""


def _cbom_sig_hash(sig_name: str) -> tuple[str, str] | None:
    """The digest inside a signature-algorithm name such as SHA1-RSA,
    ECDSA-SHA256 or SHA256-RSAPSS. None for pure schemes (Ed25519)."""
    for token in _re.split(r"[-_ /]", sig_name or ""):
        digest = _CBOM_HASH.get(_cbom_key(token))
        if digest:
            return digest
    return None


def _cbom_group(name: str) -> tuple[str, str] | None:
    """Normalise one OpenSSL `Groups` entry to (family, parameter)."""
    raw = name.strip().lstrip("*?")
    k = _cbom_key(raw)
    if not k:
        return None
    if k.startswith("MLKEM"):
        return "ML-KEM", k[5:]
    if "MLKEM" in k:
        return "Hybrid-KEM", raw[:64]
    if k in ("X25519", "X448"):
        return k, ""
    curves = {"P256": "P-256", "PRIME256V1": "P-256", "SECP256R1": "P-256",
              "P384": "P-384", "SECP384R1": "P-384", "P521": "P-521", "SECP521R1": "P-521",
              "P224": "P-224", "SECP224R1": "P-224", "SECP256K1": "secp256k1"}
    if k in curves:
        return "ECDH", curves[k]
    m = _re.fullmatch(r"FFDHE(\d+)", k)
    if m:
        return "DH", m.group(1)
    return raw[:64], ""


def _cbom_protocol(value) -> tuple[str, str] | None:
    """`TLSv1` / `TLSv1.2` / `SSLv3` / `DTLSv1.2` -> (family, version)."""
    m = _re.fullmatch(r"\s*(D?TLS|SSL)v?(\d(?:\.\d)?)\s*", value or "", _re.IGNORECASE)
    if not m:
        return None
    family, version = m.group(1).upper(), m.group(2)
    if family != "SSL" and "." not in version:
        version += ".0"
    return family, version


def _theia_certificate(c: dict, by_ref: dict[str, dict], consumed: set[str]) -> list[dict]:
    """One finding per location of a certificate component.

    The certificate's public-key algorithm/size decides both statuses, except
    that a broken or deprecated signature digest (SHA1-RSA, MD5-RSA) makes the
    certificate classically as bad as that digest. The referenced signature
    and key components are folded in here and marked consumed, so they are
    not reported a second time as free-standing assets."""
    cp = c.get("cryptoProperties") or {}
    props = cp.get("certificateProperties") or {}
    sig_ref, pk_ref = props.get("signatureAlgorithmRef"), props.get("subjectPublicKeyRef")
    sig = by_ref.get(sig_ref) or {} if isinstance(sig_ref, str) else {}
    pk = by_ref.get(pk_ref) or {} if isinstance(pk_ref, str) else {}
    pk_cp = pk.get("cryptoProperties") or {}
    rcm = pk_cp.get("relatedCryptoMaterialProperties") or {}
    alg_ref = rcm.get("algorithmRef")
    alg = by_ref.get(alg_ref) or {} if isinstance(alg_ref, str) else {}
    consumed.update(r for r in (sig_ref, pk_ref, alg_ref) if isinstance(r, str))

    oid = _cbom_text((alg.get("cryptoProperties") or {}).get("oid") or pk_cp.get("oid"), 64)
    family = _cbom_key_family(oid, alg.get("name") or pk.get("name") or "") or "unknown"
    spki = _cbom_spki(rcm.get("value"))
    parameter = _cbom_key_parameter(family, rcm.get("size"), spki)
    classical, quantum = _classify(family, parameter)
    sig_name = _cbom_text(sig.get("name"), 64)
    digest = _cbom_sig_hash(sig_name)
    if digest:
        digest_classical, _ = _classify(*digest)
        if (digest_classical in ("broken", "deprecated")
                and _CLASSICAL_RANK[digest_classical] > _CLASSICAL_RANK.get(classical, 1)):
            classical = digest_classical
    not_after = _cbom_text(props.get("notValidAfter"), 40)
    spki_sha256 = hashlib.sha256(spki).hexdigest() if spki else ""
    cert = {
        "subject_cn":        _cbom_text(props.get("subjectName") or c.get("name")),
        "issuer_cn":         _cbom_text(props.get("issuerName")),
        "not_before":        _cbom_text(props.get("notValidBefore"), 40),
        "not_after":         not_after,
        "sig_alg":           sig_name,
        "sig_alg_oid":       _cbom_text((sig.get("cryptoProperties") or {}).get("oid"), 64),
        "public_key_sha256": spki_sha256,
    }
    return [
        _cbom_finding(
            asset_type="certificate", primitive="signature", family=family,
            parameter=parameter, file_path=path, line=line,
            detector="theia:certificates", rule_id="ZCB-CERT-0001",
            evidence=f"X.509 certificate, {sig_name or 'unknown signature'}", oid=oid,
            extra=f"{spki_sha256 or cert['subject_cn']}:{not_after}",
            classical=classical, quantum=quantum, cert=cert,
        )
        for path, line in _cbom_locations(c)
    ]


def _theia_openssl_conf(c: dict) -> list[dict]:
    """Findings from theia's openssl.cnf `file` component properties.

    Read from the properties rather than theia's protocol components: theia
    only emits a protocol component when the file ALSO names cipher suites,
    so `MinProtocol = TLSv1` alone would otherwise go unreported. Cipher
    suites themselves are not classified in Phase 1: theia expands
    `DEFAULT` into dozens of suites whose HMAC-SHA1 would read as a broken
    SHA-1."""
    props: dict[str, str] = {}
    for p in c.get("properties") or []:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str):
            props.setdefault(p["name"], p["value"])
    groups = [g for g in (_cbom_group(x) for x in _re.split(
        r"[:/,\s]+", props.get("theia:openssl:Groups") or props.get("theia:openssl:Curves") or ""))
        if g]
    # Pinned groups settle the key exchange's quantum status; without them a
    # TLS 1.2/1.3 config stays "unknown".
    tls_quantum = None
    if groups:
        tls_quantum = ("resistant" if any(f in ("ML-KEM", "Hybrid-KEM") for f, _ in groups)
                       else "vulnerable")
    digest = _CBOM_HASH.get(_cbom_key(props.get("theia:openssl:default_md")))
    out: list[dict] = []
    for path, line in _cbom_locations(c):
        for key in ("MinProtocol", "MaxProtocol"):
            proto = _cbom_protocol(props.get(f"theia:openssl:{key}"))
            if not proto:
                continue
            classical, quantum = _classify(*proto)
            if tls_quantum and classical == "acceptable":
                quantum = tls_quantum
            out.append(_cbom_finding(
                asset_type="protocol", primitive="other", family=proto[0], parameter=proto[1],
                file_path=path, line=line, detector="theia:opensslconf", rule_id="ZCB-TLS-0001",
                evidence=f"openssl.cnf {key}", classical=classical, quantum=quantum,
            ))
        for family, parameter in groups:
            out.append(_cbom_finding(
                asset_type="algorithm", primitive=_CBOM_PRIMITIVE.get(family, "other"),
                family=family, parameter=parameter, file_path=path, line=line,
                detector="theia:opensslconf", rule_id="ZCB-TLS-0002", evidence="openssl.cnf Groups",
            ))
        if digest:
            out.append(_cbom_finding(
                asset_type="algorithm", primitive="hash", family=digest[0], parameter=digest[1],
                file_path=path, line=line, detector="theia:opensslconf", rule_id="ZCB-CFG-0001",
                evidence="openssl.cnf default_md",
            ))
    return out


def _theia_key(c: dict, by_ref: dict[str, dict]) -> list[dict]:
    """Key material not already folded into a certificate. Phase 1 runs
    without theia's secrets plugin, so this only fires on output from other
    plugin sets. Algorithm and size only, never `value`. Generic gitleaks
    secrets (API tokens etc.) are betterleaks' job and are dropped."""
    cp = c.get("cryptoProperties") or {}
    rcm = cp.get("relatedCryptoMaterialProperties") or {}
    kind = rcm.get("type")
    if kind not in ("private-key", "public-key", "secret-key"):
        return []
    alg_ref = rcm.get("algorithmRef")
    alg = by_ref.get(alg_ref) or {} if isinstance(alg_ref, str) else {}
    oid = _cbom_text(cp.get("oid") or (alg.get("cryptoProperties") or {}).get("oid"), 64)
    family = _cbom_key_family(oid, c.get("name") or "")
    if not family:
        return []
    parameter = _cbom_key_parameter(family, rcm.get("size"), _cbom_spki(rcm.get("value")))
    return [
        _cbom_finding(
            asset_type="related-crypto-material", primitive=_CBOM_PRIMITIVE.get(family, "other"),
            family=family, parameter=parameter, file_path=path, line=line,
            detector="theia:secrets", rule_id="ZCB-KEY-0001", evidence=kind, oid=oid,
            extra=kind, material_type=kind,
        )
        for path, line in _cbom_locations(c)
    ]


def _normalise_theia(doc: dict) -> list[dict]:
    """Theia CycloneDX -> findings, through an explicit allow-list.

    Only the fields read by the helpers above are touched. `value` (key bytes)
    is decoded only to hash it or find a curve. Unknown component types and
    fields are ignored. A malformed component is skipped with a warning that
    names the exception type only, never tool-supplied content."""
    components = doc.get("components")
    if components is None:
        return []
    if not isinstance(components, list):
        raise ScanFailure("CBOM: cbomkit-theia output has a non-list `components` — unreadable output; "
                          "this is NOT 'no findings'.")
    by_ref = {c["bom-ref"]: c for c in components
              if isinstance(c, dict) and isinstance(c.get("bom-ref"), str)}
    consumed: set[str] = set()
    findings: list[dict] = []

    def _safely(fn, c, *args) -> None:
        try:
            findings.extend(fn(c, *args))
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            log.warning("CBOM: skipping malformed cbomkit-theia component (%s)", type(exc).__name__)

    def _asset_type(c: dict) -> str:
        cp = c.get("cryptoProperties")
        return cp.get("assetType", "") if isinstance(cp, dict) else ""

    # Certificates first, so the key and algorithm refs they consume are
    # known before free-standing key material is considered.
    for c in components:
        if not isinstance(c, dict):
            log.warning("CBOM: skipping malformed cbomkit-theia component (not an object)")
        elif c.get("type") == "cryptographic-asset" and _asset_type(c) == "certificate":
            _safely(_theia_certificate, c, by_ref, consumed)
    for c in components:
        if not isinstance(c, dict):
            continue
        if c.get("type") == "file" and str(c.get("name", "")).endswith("openssl.cnf"):
            _safely(_theia_openssl_conf, c)
        elif (c.get("type") == "cryptographic-asset"
              and _asset_type(c) == "related-crypto-material"
              and c.get("bom-ref") not in consumed):
            _safely(_theia_key, c, by_ref)
    return findings


def _theia_version(doc: dict) -> str:
    services = ((doc.get("metadata") or {}).get("tools") or {}).get("services") or []
    for s in services if isinstance(services, list) else []:
        if isinstance(s, dict) and s.get("name") == "cbomkit-theia":
            return _cbom_text(s.get("version"), 64) or "unknown"
    return "unknown"


def _cbom_exclusions() -> tuple[list[str], list[str]]:
    """ZAGWARE_EXCLUDE_PATHS (+ .git) split into literal paths and globs."""
    literals: list[str] = []
    globs: list[str] = []
    for e in _scan_exclude_paths().split(","):
        e = e.strip().replace("\\", "/")
        while e.startswith("./"):
            e = e[2:]
        e = e.strip("/")
        if e:
            (globs if any(ch in e for ch in "*?[") else literals).append(e)
    return literals, globs


def _cbom_excluded(rel: str, literals: list[str], globs: list[str]) -> bool:
    if any(rel == e or rel.startswith(e + "/") for e in literals):
        return True
    parts = rel.split("/")
    prefixes = ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]
    return any(fnmatch.fnmatchcase(p, g) for g in globs for p in prefixes)


def _cbom_prepare_tree(path: str, owned_clone: bool, literals: list[str]) -> set[str]:
    """Neutralise the two ways a scanned tree can steer theia, and return the
    repo-relative paths of symlinks that escape the scan root.

    - `.cbomkitignore` in the root is read unconditionally by theia, with no
      flag to disable it, so a PR adding `**` there would hide all of its
      crypto (spike §1.6). In our own clone (CI mode) it is deleted. In
      local mode the user owns the tree, so it stays and a warning is logged.
    - Theia FOLLOWS file symlinks: a link to /etc/ssl/cert.pem inventoried the
      host's whole CA bundle. Escaping links are deleted from our own clone
      and always filtered from the results. They are not passed as ignore
      patterns, because v1.1.2 cannot anchor a root-level pattern, and a
      bare name would also hide every same-named file deeper in the tree.
    """
    root = Path(path).resolve()
    ignore_file = root / ".cbomkitignore"
    if ignore_file.is_symlink() or ignore_file.exists():
        if owned_clone:
            try:
                ignore_file.unlink()
            except IsADirectoryError:
                pass  # theia cannot read patterns from a directory
            except OSError as exc:
                raise ScanFailure(
                    f"CBOM: could not remove the scanned tree's .cbomkitignore ({exc}); refusing to "
                    "scan with repository-controlled exclusions.") from exc
            log.info("CBOM: removed .cbomkitignore from the cloned tree — scan scope comes from "
                     "ZAGWARE_EXCLUDE_PATHS only")
        else:
            log.warning("CBOM: %s/.cbomkitignore narrows this scan — cbomkit-theia honours it "
                        "unconditionally", path)
    escaping: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()

        def _rel(name: str) -> str:
            return name if rel_dir == "." else f"{rel_dir}/{name}"

        dirnames[:] = [d for d in dirnames
                       if not any(_rel(d) == e or _rel(d).startswith(e + "/") for e in literals)]
        for name in filenames + dirnames:
            full = Path(dirpath) / name
            if not full.is_symlink():
                continue
            try:
                inside = full.resolve().is_relative_to(root)
            except (OSError, RuntimeError):  # dangling loop
                inside = False
            if inside:
                continue
            escaping.add(_rel(name))
            if owned_clone:
                try:
                    full.unlink()
                except OSError as exc:
                    log.warning("CBOM: could not remove escaping symlink (%s); its findings are "
                                "filtered instead", type(exc).__name__)
    return escaping


def _write_theia_config(tmp_dir: str, label: str, literals: list[str], globs: list[str]) -> Path:
    """The config theia reads instead of $HOME/.cbomkit-theia/config.yaml.

    Passing --config to an existing file is what keeps stdout clean: when theia
    cannot create its config under $HOME (GitHub Actions injects a HOME this
    image's uid 1000 cannot write), it prints the error to STDOUT ahead of the
    JSON. Literal excludes get theia's anchored directory form (`vendor/`;
    a bare `vendor` excludes nothing), with doublestar metacharacters escaped.
    Values are JSON strings, which are valid YAML double-quoted scalars."""
    patterns = [_re.sub(r"([\[\]{}*?\\])", r"\\\1", e) + "/" for e in literals] + globs
    lines = ["plugins:", *(f"  - {p}" for p in _THEIA_PLUGINS), "ignore:"]
    lines += [f"  - {json.dumps(p)}" for p in patterns] if patterns else ["  []"]
    lines.append("log_level: warn")
    cfg = Path(tmp_dir) / f"theia_{label}.yaml"
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return cfg


def _run_theia(path: str, tmp_dir: str, label: str) -> list[dict]:
    """Run cbomkit-theia over *path* and normalise its output.

    Theia exits 0 even when the scan itself failed: it logs the error and
    writes nothing to stdout (spike §1.3). The exit code therefore cannot be
    the success signal. Empty, non-JSON or non-CycloneDX stdout is a
    ScanFailure, and only a parsed document, even one with
    `components: null`, counts as a scan. Console output is never logged:
    upstream warns it may print scanned file contents to stderr (SEC-08)."""
    literals, globs = _cbom_exclusions()
    cfg = _write_theia_config(tmp_dir, label, literals, globs)
    out_path = Path(tmp_dir) / f"theia_{label}.cdx.json"
    err_path = Path(tmp_dir) / f"theia_{label}.stderr"
    home = Path(tmp_dir) / f"theia_home_{label}"
    home.mkdir(exist_ok=True)
    # viper reads THEIA_* from the environment (AutomaticEnv), so a CI
    # variable could re-scope the scan. Strip them. HOME points somewhere
    # writable and throwaway, as a second guard on the stdout problem above.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("THEIA_")}
    env["HOME"] = str(home)
    cmd = [_THEIA_BIN, "dir", ".", "-p", ",".join(_THEIA_PLUGINS),
           "--config", str(cfg), "--log-level", "warn"]
    log.info("CBOM: running cbomkit-theia on %s...", label)
    try:
        with open(out_path, "wb") as out, open(err_path, "wb") as err:
            # cwd=path + "." keeps every occurrence repo-relative, so ids are
            # stable across base/head's different tmp dirs.
            result = subprocess.run(cmd, stdout=out, stderr=err, cwd=path, env=env,
                                    timeout=_CBOM_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise ScanFailure(
            f"CBOM: cbomkit-theia timed out after {_CBOM_TIMEOUT}s for {label} — raise "
            "ZAGWARE_CBOM_TIMEOUT for very large trees. This is NOT 'no findings'; it is a "
            "scanner failure.") from exc
    except OSError as exc:
        raise ScanFailure(
            f"CBOM: cbomkit-theia unavailable for {label}: {exc} — this is NOT 'no findings'; "
            "it is a scanner failure.") from exc
    if result.returncode != 0:
        raise ScanFailure(
            f"CBOM: cbomkit-theia exited {result.returncode} for {label} — console output withheld "
            "because it can echo scanned file contents. This is NOT 'no findings'.")
    raw = out_path.read_bytes()
    if not raw.strip():
        raise ScanFailure(
            f"CBOM: cbomkit-theia produced no output for {label} (it exits 0 on internal errors) — "
            "this is NOT 'no findings'; it is a scanner failure.")
    try:
        doc = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ScanFailure(
            f"CBOM: could not parse cbomkit-theia output for {label} ({type(exc).__name__}) — this is "
            "NOT 'no findings'; it is a scanner failure.") from exc
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ScanFailure(
            f"CBOM: cbomkit-theia output for {label} is not a CycloneDX document — this is NOT "
            "'no findings'; it is a scanner failure.")
    _CBOM_TOOL_VERSIONS["cbomkit-theia"] = _theia_version(doc)
    return _normalise_theia(doc)


def _cbom_from_detection(d) -> dict | None:
    """A Zagware detector's detection -> finding, through an allow-list.

    The Python and Go detectors emit the §4 shape without classification.
    The Go one is a subprocess reading attacker-authored trees, so every field is
    re-validated here, not trusted: unknown asset types, unsafe paths and
    missing families drop the detection."""
    if not isinstance(d, dict):
        return None
    path = _cbom_rel_path(d.get("file_path"))
    asset_type = d.get("asset_type")
    family = _cbom_text(d.get("family"), 64)
    if path is None or not family or asset_type not in ("algorithm", "protocol", "related-crypto-material"):
        return None
    line = d.get("line")
    line = line if isinstance(line, int) and not isinstance(line, bool) and line > 0 else None
    primitive = d.get("primitive") if d.get("primitive") in _CBOM_PRIMITIVES else "other"
    material = d.get("material_type") if d.get("material_type") in ("private-key", "public-key") else None
    fields = {"material_type": material} if asset_type == "related-crypto-material" and material else {}
    # Phase 4 context heuristic (Python/Go detectors): an MD5/SHA-1 digest whose
    # result only feeds cache keys, ETags, checksums or dedupe. Severity is
    # lowered in run_cbom_scan, after every occurrence in the file is merged.
    if d.get("context") == "non-security" and family in _CBOM_CONTEXT_FAMILIES and primitive == "hash":
        fields["context"] = "non-security"
    return _cbom_finding(
        asset_type=asset_type, primitive=primitive, family=family,
        parameter=_cbom_text(d.get("parameter"), 64), file_path=path, line=line,
        detector=_cbom_text(d.get("detector"), 32), rule_id=_cbom_text(d.get("rule_id"), 32),
        evidence=_cbom_text(d.get("evidence"), 120), oid=_cbom_text(d.get("oid"), 64),
        mode=_cbom_text(d.get("mode"), 16).lower(), extra=fields.get("material_type", ""), **fields,
    )


def _cbom_library_from_detection(d) -> dict | None:
    """A crypto library found in the SBOM -> an inventory-only `library`
    asset. Names come from our curated table, but versions and paths come
    from the scanned tree's manifests, so they are bounded and path-checked
    like everything else."""
    if not isinstance(d, dict):
        return None
    # A package the SBOM lists without a manifest location (some Syft
    # catalogers) stays in the inventory, with an empty path.
    raw_path = str(d.get("file_path") or "").lstrip("/")
    path = _cbom_rel_path(raw_path) if raw_path else ""
    name = _cbom_text(d.get("name"), 100)
    ecosystem = _cbom_text(d.get("ecosystem"), 16)
    if path is None or not name or not ecosystem:
        return None
    provides = [p for p in d.get("provides") or [] if isinstance(p, str) and p in _CBOM_ALGO_CLASS]
    return {
        "similarity_id":    _cbom_sim_id("library", name, "", path, ecosystem),
        "asset_type":       "library",
        "asset_name":       name,
        "primitive":        "other",
        "algorithm_family": "",
        "parameter":        "",
        "mode":             "",
        "oid":              "",
        "file_path":        path,
        "line":             None,
        "detector":         _cbom_text(d.get("detector"), 32),
        "rule_id":          _cbom_text(d.get("rule_id"), 32),
        "classical_status": "not-applicable",
        "quantum_status":   "not-applicable",
        "severity":         None,
        "evidence":         f"{ecosystem} dependency",
        "library": {
            "ecosystem": ecosystem,
            "version":   _cbom_text(d.get("version"), 64),
            "purl":      _cbom_text(d.get("purl"), 200),
            "provides":  provides[:16],
            "note":      _cbom_text(d.get("note"), 200),
        },
    }


# Files a detector declined, per scan label: [{"file_path", "reason", "detector"}].
# Reset by run_cbom_scan, filled by the detectors, read through cbom_not_inspected.
_CBOM_NOT_INSPECTED: dict[str, list[dict]] = {}
_CBOM_NOT_INSPECTED_REASONS = ("too-large", "parse-error", "time-budget", "unreadable")


def _cbom_record_not_inspected(label: str, detector: str, entries) -> None:
    """Record files *detector* did not inspect: (path, reason) pairs from our
    own detectors, re-validated like any other path they report."""
    out = _CBOM_NOT_INSPECTED.setdefault(label, [])
    for path, reason in entries:
        path = _cbom_rel_path(path)
        if path is not None and reason in _CBOM_NOT_INSPECTED_REASONS:
            out.append({"file_path": path, "reason": reason, "detector": detector})


def cbom_not_inspected(label: str) -> list[dict]:
    """Files the CBOM detectors did not inspect in the last run_cbom_scan for
    *label*, one entry per (file, reason), sorted by path."""
    return list(_CBOM_NOT_INSPECTED.get(label, []))


def _run_package_detector(name: str, path: str, tmp_dir: str, label: str) -> list[dict]:
    """An in-process source detector from the zagware_cbom package
    (zagware_cbom.<name>_detector: stdlib only, never executes scanned code).

    Imported lazily, so a scanner.py copied without its package fails the CBOM
    scan, which is visible, instead of every scan. Each file gets
    ZAGWARE_CBOM_FILE_TIMEOUT seconds and the whole detector
    ZAGWARE_CBOM_TIMEOUT: a file over its budget is skipped and recorded as
    not inspected; a detector over its total is a ScanFailure, because a
    partial inventory must not pass for a complete one. Anything else the
    detector raises propagates."""
    detector = _import_cbom_module(f"{name}_detector")
    common = _import_cbom_module("common")
    literals, globs = _cbom_exclusions()
    stats: dict = {}
    try:
        with common.budget(_CBOM_FILE_TIMEOUT, _CBOM_TIMEOUT):
            detections = detector.scan(path, lambda rel: _cbom_excluded(rel, literals, globs), stats)
    except common.DeadlineExceeded as exc:
        raise ScanFailure(
            f"CBOM: the {name} detector ran past ZAGWARE_CBOM_TIMEOUT ({_CBOM_TIMEOUT}s) for {label} — "
            "raise it for very large trees. This is NOT 'no findings'.") from exc
    _cbom_record_not_inspected(label, f"zagware:{name}", stats.get("not_inspected", ()))
    _CBOM_TOOL_VERSIONS[f"zagware-cbom-{name}"] = f"{__version__}+rules.{detector.RULES_VERSION}"
    return [f for f in map(_cbom_from_detection, detections) if f]


def _import_cbom_module(module: str):
    try:
        return importlib.import_module(f"zagware_cbom.{module}")
    except ImportError as exc:
        raise ScanFailure(
            f"CBOM: the zagware_cbom package is not importable ({exc}) — the image ships it at "
            "/usr/local/lib/zagware (PYTHONPATH). This is NOT 'no findings'.") from exc


def _run_deps_detector(path: str, tmp_dir: str, label: str) -> list[dict]:
    """Crypto libraries among the dependencies, from the SBOM the SCA engine's
    Syft run left in *tmp_dir* (sbom_<label>.json). SCA runs before CBOM. No
    SBOM (SCA disabled, or no manifests) contributes nothing. An SBOM that is
    there but unreadable is a ScanFailure, never "no findings"."""
    sbom = Path(tmp_dir) / f"sbom_{label}.json"
    if not sbom.is_file():
        log.debug("CBOM: no SBOM for %s (SCA off or no manifests) — no dependency inventory", label)
        return []
    deps = _import_cbom_module("deps_detector")
    try:
        detections = deps.scan_sbom(str(sbom))
    except ValueError as exc:
        raise ScanFailure(f"CBOM: could not read the SBOM for {label} ({exc}) — "
                          "this is NOT 'no findings'.") from exc
    _CBOM_TOOL_VERSIONS["zagware-cbom-deps"] = f"{__version__}+rules.{deps.RULES_VERSION}"
    return [f for f in map(_cbom_library_from_detection, detections) if f]


def _run_go_detector(path: str, tmp_dir: str, label: str) -> list[dict]:
    """Go source and key-file detector (zagware-cryptoscan-go).

    It is our own stdlib-only binary, but it reads attacker-authored trees, so
    it gets the same treatment as theia: a timeout, output on disk, and any
    output that is not a JSON array is a ScanFailure, never "no findings".
    Its -stats file lists the files it declined (too large, unparseable)."""
    literals, _ = _cbom_exclusions()
    stats_path = Path(tmp_dir) / f"cryptoscan_go_{label}.stats.json"
    cmd = [_CRYPTOSCAN_GO_BIN, "-root", ".", "-stats", str(stats_path)]
    for e in literals:
        cmd += ["-skip", e]
    out_path = Path(tmp_dir) / f"cryptoscan_go_{label}.json"
    err_path = Path(tmp_dir) / f"cryptoscan_go_{label}.stderr"
    log.info("CBOM: running zagware-cryptoscan-go on %s...", label)
    try:
        with open(out_path, "wb") as out, open(err_path, "wb") as err:
            result = subprocess.run(cmd, stdout=out, stderr=err, cwd=path, timeout=_CBOM_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise ScanFailure(
            f"CBOM: zagware-cryptoscan-go timed out after {_CBOM_TIMEOUT}s for {label} — raise "
            "ZAGWARE_CBOM_TIMEOUT for very large trees. This is NOT 'no findings'.") from exc
    except OSError as exc:
        raise ScanFailure(
            f"CBOM: zagware-cryptoscan-go unavailable for {label}: {exc} — this is NOT 'no findings'.") from exc
    if result.returncode != 0:
        raise ScanFailure(
            f"CBOM: zagware-cryptoscan-go exited {result.returncode} for {label} — this is NOT 'no findings'.")
    try:
        detections = json.loads(out_path.read_bytes())
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ScanFailure(
            f"CBOM: could not parse zagware-cryptoscan-go output for {label} ({type(exc).__name__}) — "
            "this is NOT 'no findings'.") from exc
    if not isinstance(detections, list):
        raise ScanFailure(f"CBOM: zagware-cryptoscan-go output for {label} is not a JSON array — "
                          "this is NOT 'no findings'.")
    try:
        stats = json.loads(stats_path.read_bytes())
        declined = [(e["path"], e["reason"]) for e in stats["not_inspected"]]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ScanFailure(f"CBOM: could not read zagware-cryptoscan-go stats for {label} "
                          f"({type(exc).__name__}) — this is NOT 'no findings'.") from exc
    _cbom_record_not_inspected(label, "zagware:go", declined)
    _CBOM_TOOL_VERSIONS["zagware-cryptoscan-go"] = __version__
    return [f for f in map(_cbom_from_detection, detections) if f]


# In-process detectors from src/zagware_cbom: zagware_cbom.<name>_detector.
_CBOM_PACKAGE_DETECTORS = ("python", "jvm", "js", "csharp", "rust", "c", "php", "ruby", "iac")

# Detector registry: (name, fn(path, tmp_dir, label)). The dependency inventory
# reads the SBOM SCA wrote, so it runs last.
_CBOM_DETECTORS = [
    ("theia", _run_theia), ("go", _run_go_detector),
    *((name, functools.partial(_run_package_detector, name)) for name in _CBOM_PACKAGE_DETECTORS),
    ("deps", _run_deps_detector),
]

# Families the context heuristic may downgrade (docs/specs/cbom.md Phase 4, item 8).
_CBOM_CONTEXT_FAMILIES = ("MD5", "SHA-1")
# The family names a repo policy may override, by normalised key ("sha1" -> "SHA-1").
_CBOM_FAMILY_BY_KEY = {_cbom_key(f): f for f in _CBOM_ALGO_CLASS}
_CBOM_POLICY_FILE = ".zagware/cbom-policy.yaml"
_CBOM_POLICY_SEVERITIES = ("HIGH", "MEDIUM", "LOW", "INFO")


def _parse_cbom_policy(text: str) -> dict[str, str | None]:
    """`.zagware/cbom-policy.yaml` -> {family: severity or None}.

    The accepted YAML is deliberately tiny, so no YAML library is needed:

        overrides:
          MD5: INFO      # HIGH, MEDIUM, LOW, INFO, or none (inventory only)

    Anything else is a configuration error (ScanFailure), never ignored: a
    typo must not silently leave the policy that the repo asked for off."""
    overrides: dict[str, str | None] = {}
    in_overrides = False
    for n, raw in enumerate(text.removeprefix("\ufeff").splitlines(), 1):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        key, sep, value = line.strip().partition(":")
        key, value = key.strip().strip("'\""), value.strip().strip("'\"")
        where = f"{_CBOM_POLICY_FILE} line {n}"
        if not sep:
            raise ScanFailure(f"CBOM: {where}: expected `key: value`")
        if not line[0].isspace():
            if key != "overrides" or value:
                raise ScanFailure(f"CBOM: {where}: only `overrides:` is allowed at the top level")
            in_overrides = True
            continue
        if not in_overrides:
            raise ScanFailure(f"CBOM: {where}: indented entry outside `overrides:`")
        family = _CBOM_FAMILY_BY_KEY.get(_cbom_key(key))
        if family is None:
            raise ScanFailure(f"CBOM: {where}: unknown algorithm family {key[:40]!r}")
        if family in overrides:
            raise ScanFailure(f"CBOM: {where}: {family} is overridden twice")
        severity = value.upper()
        if severity == "NONE":
            overrides[family] = None
        elif severity in _CBOM_POLICY_SEVERITIES:
            overrides[family] = severity
        else:
            raise ScanFailure(f"CBOM: {where}: severity must be one of "
                              f"{', '.join(_CBOM_POLICY_SEVERITIES)} or none")
    return overrides


def load_cbom_policy(scan_dir: str) -> dict[str, str | None]:
    """Per-repo severity overrides from .zagware/cbom-policy.yaml in *scan_dir*
    (the PR tree in CI, so base and head are judged by the same policy).
    Read with the suppressions file's symlink and size guards. No file -> {}.
    A file that is there but cannot be read (a symlink, over 1 MiB, not
    UTF-8) is a ScanFailure like any other malformed policy: ignoring it
    would silently drop the overrides the repo asked for."""
    text = _safe_read_repo_file(scan_dir, _CBOM_POLICY_FILE)
    if text is None:
        target = Path(scan_dir) / _CBOM_POLICY_FILE
        if target.is_symlink() or target.exists():
            raise ScanFailure(f"CBOM: {_CBOM_POLICY_FILE} could not be read (a symlink, outside the "
                              "repository, over 1 MiB or not UTF-8)")
        return {}
    return _parse_cbom_policy(text)


def _apply_cbom_policy(findings: list[dict], policy: dict[str, str | None]) -> None:
    """Final severities, in order: the context heuristic lowers a
    non-security MD5/SHA-1 to INFO; then a repo override, being explicit,
    wins over both the profile and the heuristic."""
    for f in findings:
        if f.get("context") == "non-security" and f["severity"]:
            f["severity"] = "INFO"
        family = f["algorithm_family"]
        if family in policy:
            f["severity"] = policy[family]
            f["policy_override"] = policy[family] or "none"


def run_cbom_scan(path: str, tmp_dir: str, label: str, owned_clone: bool = True,
                  policy: dict[str, str | None] | None = None) -> list[dict] | None:
    """Inventory the cryptography in *path* with every registered detector.

    *owned_clone* is True for the scanner's own CI clones, which it may modify
    (see _cbom_prepare_tree). It is False for a user's working tree in local mode.
    *policy* is the repo's .zagware/cbom-policy.yaml (load_cbom_policy), applied
    after the merge (_apply_cbom_policy).

    Returns:
        None  — CBOM disabled (ZAGWARE_CBOM_ENABLED unset/false).
        [...] — every asset found, one per (asset, file). `severity` is None for
                inventory-only assets (acceptable and quantum-resistant), which
                feed the CycloneDX document but are never findings. May be [].

    Raises:
        ScanFailure — a detector crashed, timed out, or produced unreadable output.
        Callers MUST NOT treat it as an empty inventory (QUAL-01).
    """
    if not _CBOM_ENABLED:
        return None
    literals, globs = _cbom_exclusions()
    try:
        escaping = _cbom_prepare_tree(path, owned_clone, literals)
    except OSError as exc:
        raise ScanFailure(f"CBOM: could not walk {label} tree: {exc}") from exc

    def dropped(fp: str) -> bool:
        return (_cbom_excluded(fp, literals, globs)
                or any(fp == s or fp.startswith(s + "/") for s in escaping))

    _CBOM_NOT_INSPECTED[label] = []
    merged: dict[str, dict] = {}
    for _name, detector in _CBOM_DETECTORS:
        for f in detector(path, tmp_dir, label):
            if dropped(f["file_path"]):
                continue
            prev = merged.get(f["similarity_id"])
            if prev is None:
                merged[f["similarity_id"]] = f
                continue
            if f["line"] is not None and (prev["line"] is None or f["line"] < prev["line"]):
                prev["line"] = f["line"]  # one finding per (asset, file); first occurrence wins
            if prev.get("context") != f.get("context"):
                prev.pop("context", None)  # one security-relevant use makes the asset security-relevant
    findings = list(merged.values())
    _apply_cbom_policy(findings, policy or {})
    declined: dict[tuple[str, str], dict] = {}
    for e in _CBOM_NOT_INSPECTED[label]:
        if not dropped(e["file_path"]):
            declined.setdefault((e["file_path"], e["reason"]), e)
    _CBOM_NOT_INSPECTED[label] = [declined[k] for k in sorted(declined)]
    log.info("CBOM %s: %d asset(s), %d finding(s), %d file(s) not inspected", label, len(findings),
             sum(1 for f in findings if f["severity"]), len(declined))
    return findings


def _cbom_is_finding(f: dict) -> bool:
    """A risky asset at or above ZAGWARE_MIN_SEVERITY (inventory-only assets
    have severity None and never qualify)."""
    sev = f.get("severity")
    return bool(sev) and sev not in _severities_below()


def new_cbom_findings(
    base: list[dict] | None, head: list[dict] | None,
    suppressed: set[str] | None = None,
) -> list[dict]:
    base_sims = {f["similarity_id"] for f in (base or [])}
    supp = suppressed or set()
    return [f for f in (head or [])
            if _cbom_is_finding(f)
            and f["similarity_id"] not in base_sims
            and f["similarity_id"] not in supp]


def _cbom_slug(text: str) -> str:
    return _re.sub(r"[^a-z0-9.+-]+", "-", text.lower()).strip("-") or "unknown"


def build_cbom_document(findings: list[dict], meta: dict) -> dict:
    """A CycloneDX 1.6 CBOM rebuilt from normalised findings (§4, §6.1).

    One component per asset (deterministic bom-ref from the fingerprint inputs
    minus file_path), every location as an occurrence. Certificates get
    signature-algorithm and public-key components wired through
    certificateProperties. No key bytes exist in the findings, so none can
    appear here."""
    comps: dict[str, dict] = {}
    seen_occurrences: set[tuple[str, str, int | None]] = set()

    def _component(ref: str, name: str, crypto: dict) -> dict:
        if ref not in comps:
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                          "cryptoProperties": crypto}
        return comps[ref]

    def _algorithm(name: str, primitive: str, family: str = "", parameter: str = "",
                   oid: str = "", mode: str = "") -> str:
        props: dict = {"primitive": primitive}
        if parameter and family in ("ECDSA", "ECDH"):
            props["curve"] = parameter
        elif parameter:
            props["parameterSetIdentifier"] = parameter
        if mode:
            props["mode"] = mode if mode in _CDX_MODES else "other"
        crypto: dict = {"assetType": "algorithm", "algorithmProperties": props}
        if oid:
            crypto["oid"] = oid
        ref = f"crypto/algorithm/{_cbom_slug(name)}"
        _component(ref, name, crypto)
        return ref

    # similarity_id breaks ties (a private and public key in one file share the
    # rest), so the document does not depend on the detector's output order.
    for f in sorted(findings, key=lambda x: (x["asset_type"], x["asset_name"], x["file_path"],
                                              x["similarity_id"])):
        at, name, family, parameter = f["asset_type"], f["asset_name"], f["algorithm_family"], f["parameter"]
        if at == "certificate":
            cert = f.get("cert") or {}
            key = f"{cert.get('public_key_sha256') or cert.get('subject_cn', '')}:{cert.get('not_after', '')}"
            ref = f"crypto/certificate/{hashlib.sha256(key.encode()).hexdigest()[:16]}"
            sig_name = cert.get("sig_alg") or "unknown-signature"
            sig_ref = _algorithm(sig_name, "signature", oid=cert.get("sig_alg_oid", ""))
            key_alg_ref = _algorithm(name, _CBOM_PRIMITIVE.get(family, "other"), family, parameter, f.get("oid", ""))
            pk_ref = (f"crypto/related-crypto-material/public-key/"
                      f"{(cert.get('public_key_sha256') or _cbom_slug(name))[:16]}")
            rcm: dict = {"type": "public-key", "algorithmRef": key_alg_ref}
            if parameter.isdigit():
                rcm["size"] = int(parameter)
            _component(pk_ref, name, {"assetType": "related-crypto-material",
                                      "relatedCryptoMaterialProperties": rcm})
            cp = {"signatureAlgorithmRef": sig_ref, "subjectPublicKeyRef": pk_ref,
                  "certificateFormat": "X.509"}
            for src, dst in (("subject_cn", "subjectName"), ("issuer_cn", "issuerName"),
                             ("not_before", "notValidBefore"), ("not_after", "notValidAfter")):
                if cert.get(src):
                    cp[dst] = cert[src]
            comp = _component(ref, cert.get("subject_cn") or name,
                              {"assetType": "certificate", "certificateProperties": cp})
        elif at == "protocol":
            # A protocol's quantum status depends on the groups its own config
            # pins, not just its version, so it is part of the identity:
            # TLS 1.2 with a hybrid ML-KEM group and TLS 1.2 without are
            # different assets and must not share one status label.
            ref = f"crypto/protocol/{_cbom_slug(name)}-quantum-{f['quantum_status']}"
            comp = _component(ref, name, {"assetType": "protocol", "protocolProperties": {
                "type": "tls" if family == "TLS" else "other", "version": parameter}})
        elif at == "related-crypto-material":
            kind = f.get("material_type") or "unknown"
            key_alg_ref = _algorithm(name, _CBOM_PRIMITIVE.get(family, "other"), family, parameter, f.get("oid", ""))
            rcm = {"type": kind, "algorithmRef": key_alg_ref}
            if parameter.isdigit():
                rcm["size"] = int(parameter)
            ref = f"crypto/related-crypto-material/{_cbom_slug(kind)}/{_cbom_slug(name)}"
            comp = _component(ref, name, {"assetType": "related-crypto-material",
                                          "relatedCryptoMaterialProperties": rcm})
        elif at == "library":
            # A dependency that implements cryptography (SBOM-derived, low
            # confidence): a plain CycloneDX library component, not a
            # cryptographic-asset, so it never claims an algorithm it may not use.
            lib = f.get("library") or {}
            ref = f"pkg/{_cbom_slug(lib.get('ecosystem', ''))}/{_cbom_slug(name)}"
            if ref not in comps:
                comps[ref] = {"type": "library", "bom-ref": ref, "name": name}
                if lib.get("version"):
                    comps[ref]["version"] = lib["version"]
                if lib.get("purl"):
                    comps[ref]["purl"] = lib["purl"]
            comp = comps[ref]
            props = [{"name": "zagware:cbom:crypto-library", "value": "true"}]
            if lib.get("provides"):
                props.append({"name": "zagware:cbom:provides", "value": ", ".join(lib["provides"])})
            if lib.get("note"):
                props.append({"name": "zagware:cbom:note", "value": lib["note"]})
        else:
            ref = _algorithm(name, f.get("primitive") or "other", family, parameter, f.get("oid", ""),
                             f.get("mode", ""))
            comp = comps[ref]
        if at != "library":
            props = [{"name": "zagware:classical-status", "value": f["classical_status"]},
                     {"name": "zagware:quantum-status", "value": f["quantum_status"]}]
            if f.get("severity"):
                props.append({"name": "zagware:severity", "value": f["severity"]})
        comp.setdefault("properties", props)
        if not f["file_path"]:
            continue  # an SBOM package with no manifest location
        key = (comp["bom-ref"], f["file_path"], f.get("line") if isinstance(f.get("line"), int) else None)
        if key in seen_occurrences:
            continue
        seen_occurrences.add(key)
        occurrence: dict = {"location": f["file_path"]}
        if key[2] is not None:
            occurrence["line"] = key[2]
        comp.setdefault("evidence", {"occurrences": []})["occurrences"].append(occurrence)

    repo, branch = meta.get("repo") or "unknown", meta.get("branch") or ""
    ids = ",".join(sorted(f["similarity_id"] for f in findings))
    target: dict = {"type": "application", "bom-ref": "scan-target", "name": repo}
    if branch:
        target["version"] = branch
    tools = [{"type": "application", "name": "zagware-scanner", "version": __version__}]
    tools += [{"type": "application", "name": n, "version": v}
              for n, v in sorted(_CBOM_TOOL_VERSIONS.items())]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"zagware-cbom:{repo}:{branch}:{ids}")),
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": tools},
            "component": target,
        },
        "components": list(comps.values()),
    }


# ── Interactive suppression from PR comments ──────────────────────────────────

_SUPPRESS_ALLOWED_ASSOCIATIONS = {
    a.strip().upper()
    for a in os.environ.get(
        "ZAGWARE_SUPPRESS_ALLOWED_ASSOCIATIONS", "OWNER,MEMBER,COLLABORATOR"
    ).split(",")
    if a.strip()
}

# Anchored to the start of the (already-stripped) line, with MULTILINE so the
# anchor also holds per-line when checking a whole comment body — this is what
# stops the scanner's own instructional text ("/zagware suppress <id> <reason>",
# quoted back at it by a reply) from being mistaken for an authored command.
# Reason is optional: "/zagware suppress <id>" with no trailing text is a
# valid command, not a silent no-op.
_SUPPRESS_CMD_RE = _re.compile(
    r'^/zagware\s+suppress\s+(\S+)(?:\s+(.*))?', _re.IGNORECASE | _re.MULTILINE,
)


def _filter_authorized_comments(comments: list[dict]) -> list[dict]:
    """Drop comments whose author is not authorized to issue /zagware suppress
    commands (see _SUPPRESS_ALLOWED_ASSOCIATIONS above). Default-deny: a
    comment with no author_association field — the platform doesn't provide
    one, or it's empty — is rejected rather than silently trusted.

    MUST be called on every comment list before it reaches
    parse_suppression_commands(); that function does not itself check
    authorization. See SEC-01 in the 2026-07-30 audit (CHANGELOG.md).
    """
    allowed: list[dict] = []
    for c in comments:
        assoc = (c.get("author_association") or "").strip().upper()
        if assoc in _SUPPRESS_ALLOWED_ASSOCIATIONS:
            allowed.append(c)
        elif "/zagware suppress" in c.get("body", "").lower():
            log.warning(
                "Ignoring /zagware suppress command from '%s' — author_association "
                "'%s' not in allowed set %s",
                c.get("author", "unknown"), assoc or "(none)",
                sorted(_SUPPRESS_ALLOWED_ASSOCIATIONS),
            )
    return allowed


def parse_suppression_commands(comments: list[dict]) -> list[tuple[str, str, str, str]]:
    """Parse /zagware suppress <id> <reason> commands from PR comments.

    Callers MUST pass comments through _filter_authorized_comments() first —
    this function does not itself check authorization (see SEC-01).

    Returns list of (similarity_id, reason, author, created_at) tuples. author/created_at
    identify who posted the command and when — used to attribute the suppression audit
    trail (see collect_suppression_records()) without depending on git blame.
    """
    commands: list[tuple[str, str, str, str]] = []
    for c in comments:
        body = c.get("body", "")
        if _COMMENT_MARKER in body or _BB_COMMENT_MARKER in body:
            continue  # the scanner's own comment — never a trusted command source
        author = c.get("author") or "unknown"
        created_at = c.get("created_at", "")
        for line in body.splitlines():
            m = _SUPPRESS_CMD_RE.match(line.strip())
            if m:
                sim_id = m.group(1).strip()
                # Strip leading/trailing non-hex chars (e.g. copy-pasted backticks
                # or a "…" truncation marker), not just trailing.
                sim_id = _re.sub(r'^[^0-9a-fA-F]+|[^0-9a-fA-F]+$', '', sim_id)
                if not sim_id:
                    continue
                reason = (m.group(2) or "").strip() or "Suppressed via PR comment"
                # Strip "reason:" prefix if present
                if reason.lower().startswith("reason:"):
                    reason = reason[7:].strip()
                log.info("Parsed suppress command: id=%s author=%s", sim_id[:16], author)
                commands.append((sim_id, reason, author, created_at))
    return commands


def resolve_suppression_id(
    prefix: str, novel: list[dict], novel_sca: list[dict], novel_secrets: list[dict] | None = None,
    novel_cbom: list[dict] | None = None,
) -> tuple[str, str | None, int]:
    """Resolve a (possibly truncated) similarity_id prefix against current novel findings.

    Returns (outcome, full_id, match_count):
      ("resolved",  <full id>, 1)  exactly one unambiguous match
      ("not_found", None,      0)  nothing matched
      ("ambiguous", None,      n)  the prefix matches n>1 findings

    It previously returned None for both not-found and ambiguous, so anyone
    hitting a real prefix collision was sent to debug a nonexistent typo. See
    QUAL-17.

    Exact matches always qualify; prefix matches require at least 6 hex
    characters to avoid over-matching on garbage input.
    """
    candidates: set[str] = set()
    is_prefix_ok = len(prefix) >= 6
    for q in novel:
        for f in q.get("files", []):
            sid = f.get("similarity_id", "")
            if sid == prefix or (is_prefix_ok and sid.startswith(prefix)):
                candidates.add(sid)
    for f in novel_sca:
        sid = f.get("similarity_id", "")
        if sid == prefix or (is_prefix_ok and sid.startswith(prefix)):
            candidates.add(sid)
    for f in [*(novel_secrets or []), *(novel_cbom or [])]:
        sid = f.get("similarity_id", "")
        if sid == prefix or (is_prefix_ok and sid.startswith(prefix)):
            candidates.add(sid)
    if len(candidates) == 1:
        return "resolved", next(iter(candidates)), 1
    if not candidates:
        return "not_found", None, 0
    return "ambiguous", None, len(candidates)


def apply_suppression_commands(
    pr_dir: str, clone_url: str, head_branch: str,
    commands: list[tuple[str, str, str, str]],
) -> tuple[str, str]:
    """Write new suppressions to .zagware/suppressions.yaml and push to PR branch.

    Each entry records suppressed_by/suppressed_at (the PR commenter and comment
    timestamp) alongside id/reason, so the platform-side suppression audit trail
    (see collect_suppression_records()) can attribute it exactly.

    Returns (outcome, detail):
      ("applied",      "")        committed and pushed
      ("nothing_todo", "")        every command was already in the file
      ("failed",       <reason>)  the write or push was rejected

    This used to return a bool, and False meant BOTH "already present" and
    "push rejected". main() read False as nothing-to-do, so when
    `contents: write` was absent or branch protection rejected the bot push --
    both common -- the user commented /zagware suppress, the build re-ran, and
    the comment came back byte-identical with the finding still listed and the
    build still red. The only clue was one ERROR line in the job log, and
    since the file was never committed the suppression would never apply on
    any future run either. Callers surface "failed" in the PR comment, which
    is the only surface the requesting user is actually looking at.
    See QUAL-18.
    """
    if not commands:
        return "nothing_todo", ""

    base = Path(pr_dir).resolve()
    supp_path = base / _SUPPRESSIONS_PATH

    # Same symlink + containment guard as _safe_read_repo_file, applied
    # before any write: without it a hostile PR's symlinked suppressions.yaml
    # turns an authorized suppress command into a root-level arbitrary write
    # inside the container. Checked BEFORE mkdir too, since an intermediate
    # symlinked .zagware/ directory would otherwise have mkdir(parents=True)
    # silently create paths through it. See SEC-04.
    if supp_path.is_symlink():
        msg = f"{_SUPPRESSIONS_PATH} is a symlink, not a regular file"
        log.error("Refusing to write %s — %s", _SUPPRESSIONS_PATH, msg)
        return "failed", msg
    try:
        resolved_target = supp_path.resolve()
    except OSError as exc:
        log.error("Refusing to write %s: %s", _SUPPRESSIONS_PATH, exc)
        return "failed", str(exc)
    if not resolved_target.is_relative_to(base):
        msg = f"{_SUPPRESSIONS_PATH} resolves outside the scanned repository"
        log.error("Refusing to write %s — %s", _SUPPRESSIONS_PATH, msg)
        return "failed", msg

    supp_path.parent.mkdir(parents=True, exist_ok=True)

    # Read existing suppressions to avoid duplicates
    existing = load_suppressions(pr_dir)
    new_entries = [(sid, reason, author, created_at)
                   for sid, reason, author, created_at in commands if sid not in existing]
    if not new_entries:
        log.info("All suppression commands already in file — nothing to add")
        return "nothing_todo", ""

    # Build YAML entries
    yaml_lines: list[str] = []
    current_text = _safe_read_repo_file(pr_dir, _SUPPRESSIONS_PATH) or (
        "# Zagware Scanner — Suppressions\n# Auto-managed by /zagware suppress commands\n\n"
    )

    for sid, reason, author, created_at in new_entries:
        safe_reason = reason.replace('\\', '\\\\').replace('"', '\\"')
        yaml_lines.append(f"- id: {sid}")
        yaml_lines.append(f'  reason: "{safe_reason}"')
        yaml_lines.append(f'  suppressed_by: "{author}"')
        if created_at:
            yaml_lines.append(f'  suppressed_at: "{created_at}"')
        yaml_lines.append("")

    new_text = current_text.rstrip() + "\n\n" + "\n".join(yaml_lines)
    try:
        fd = os.open(str(supp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_text)
    except OSError as exc:
        log.error("Refusing to write %s: %s", _SUPPRESSIONS_PATH, exc)
        return "failed", str(exc)

    # Git commit and push. origin is now a credential-free URL (see SEC-07), so
    # the push needs the credential supplied out-of-band the same way the clone
    # did. This is also what clone_url is finally *for*: it was previously an
    # unused positional parameter, a trap in a 4-argument call (QUAL-22).
    _, auth_env = _split_credential(clone_url)
    try:
        _git(["config", "user.email", "zagware-scanner@users.noreply.github.com"], cwd=pr_dir)
        _git(["config", "user.name", "Zagware Scanner"], cwd=pr_dir)
        _git(["add", _SUPPRESSIONS_PATH], cwd=pr_dir)
        _git(["commit", "-m", f"suppress: {len(new_entries)} finding(s) via PR comment"], cwd=pr_dir)
        _git(["push", "origin", head_branch], cwd=pr_dir, env=auth_env)
        log.info("Pushed %d suppression(s) to %s — pipeline will re-run", len(new_entries), head_branch)
        return "applied", ""
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or str(exc)).strip()
        log.error("Failed to push suppressions: %s", detail)
        return "failed", detail

# ── Comment rendering ──────────────────────────────────────────────────────────

def _cell(text, limit: int = 80) -> str:
    """Sanitise one value for interpolation into the PR comment.

    Every value passed here can originate in the pull request under review --
    file names, IaC resource names, lockfile package names, betterleaks rule
    tags -- so the comment the scanner posts is attacker-influenced content
    rendered under the bot's identity. Reviewers treat that comment as the
    authoritative gate output, so forging it is a review-integrity bypass that
    needs no privilege. Four escapes, each closing a specific break-out:

      backtick -> "'"    a backtick escapes the surrounding `code span`; it
                         cannot be escaped *inside* one without changing the
                         fence length, so it is replaced rather than escaped
      < >      -> &lt;   GitHub's comment sanitiser permits <img>, <a>, <b> and
                 &gt;    <details>, so raw angle brackets allow a tracking
                         beacon, or a </details> that escapes the collapsed
                         section and lets forged text (e.g. a fake "No new
                         security findings" line) render as the bot's own
      |        -> \\|     breaks the markdown table structure for the row
      CR / LF  -> space  injects entirely new table rows or markdown blocks

    See SEC-06.
    """
    if text is None:
        return ""
    text = (str(text)
            .replace("\r", " ").replace("\n", " ")
            .replace("`", "'")
            .replace("<", "&lt;").replace(">", "&gt;")
            .replace("|", "\\|")
            .strip())
    return text[:limit] + "…" if len(text) > limit else text


_SECRET_PATTERNS = [
    _re.compile(r'(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\s*[:=]\s*\S+', _re.IGNORECASE),
    _re.compile(r'AKIA[0-9A-Z]{16}'),
    _re.compile(r'gh[pousr]_[A-Za-z0-9]{36}'),
    _re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    _re.compile(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'),
]

_SECRET_CATEGORIES = {"secret management"}  # exact KICS category string (verified
                                             # against the pinned rules commit, see
                                             # Dockerfile KICS_RULES_COMMIT) — "Encryption"
                                             # etc. are NOT secret-value-shaped findings


def _redact_value(val, category: str = "") -> str:
    """Mask secret-like values before rendering in comments or writing to artifacts."""
    if not val or not isinstance(val, str):
        return val if val else ""
    if (category or "").strip().lower() in _SECRET_CATEGORIES:
        return "***REDACTED***"
    result = val
    for pat in _SECRET_PATTERNS:
        result = pat.sub("***REDACTED***", result)
    return result


def _redact_kics_results(results: dict) -> dict:
    """Deep-copy KICS results with actual_value and expected_value redacted to
    prevent secret leakage. actual_value gets the full category+pattern check
    (see _redact_value); expected_value is normally a policy statement rather
    than a literal value pulled from the resource, but gets the same regex
    pattern pass as defense-in-depth since some queries do populate it from
    resource content. See SEC-02."""
    import copy
    redacted = copy.deepcopy(results)
    for q in redacted.get("queries", []):
        cat = q.get("category", "")
        for f in q.get("files", []):
            if "actual_value" in f:
                f["actual_value"] = _redact_value(f.get("actual_value", ""), cat)
            if "expected_value" in f:
                f["expected_value"] = _redact_value(f.get("expected_value", ""))
    return redacted


# ── Suppressions ──────────────────────────────────────────────────────────────

_SUPPRESSIONS_PATH = _safe_relative_path(
    "ZAGWARE_SUPPRESSIONS_FILE",
    os.environ.get("ZAGWARE_SUPPRESSIONS_FILE", ""),
    ".zagware/suppressions.yaml")

_MAX_REPO_CONFIG_FILE_SIZE = 1024 * 1024  # 1 MiB — bounds the read regardless of
                                          # what a hostile symlink target points at


def _safe_read_repo_file(scan_dir: str, rel_path: str) -> str | None:
    """Read a repo-controlled config file (*rel_path*, e.g.
    .zagware/suppressions.yaml) from *scan_dir*, refusing to follow a symlink
    and refusing to read a path that resolves outside *scan_dir*. Returns None
    if the file doesn't exist or fails either check — callers treat None the
    same as "no file".

    Git checks out symlinks verbatim, so a hostile PR can commit the file (or
    the .zagware directory itself) as a symlink to an arbitrary path. Without
    this guard, a PR-only attacker with no other privilege could make the
    scanner read any file the process can reach — suppressions content gets
    parsed as key:value pairs and the "reason" fields get uploaded to the
    platform (collect_suppression_records) — or hang the scan by pointing it
    at /dev/zero. See SEC-04.
    """
    base = Path(scan_dir).resolve()
    target = base / rel_path

    if target.is_symlink():
        log.warning("Refusing to read %s — it is a symlink, not a regular file", rel_path)
        return None

    try:
        resolved = target.resolve()
    except OSError as exc:
        log.warning("Could not resolve %s: %s", rel_path, exc)
        return None
    if not resolved.is_relative_to(base):
        log.warning("Refusing to read %s — it resolves outside the scanned repository", rel_path)
        return None
    if not resolved.exists():
        return None

    # O_NOFOLLOW closes the TOCTOU window between the is_symlink() check above
    # and this open() — if the final path component became a symlink in the
    # meantime, the open fails instead of following it.
    try:
        fd = os.open(str(resolved), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        log.warning("Refusing to read %s: %s", rel_path, exc)
        return None
    try:
        with os.fdopen(fd, "r", encoding="utf-8-sig") as f:
            data = f.read(_MAX_REPO_CONFIG_FILE_SIZE + 1)
    except OSError as exc:
        log.warning("Could not read %s: %s", rel_path, exc)
        return None
    except UnicodeDecodeError:
        # Same as a hostile file: never parsed. Callers that must not ignore
        # it (load_cbom_policy) check for the file themselves.
        log.warning("Refusing to parse %s — it is not UTF-8", rel_path)
        return None
    if len(data) > _MAX_REPO_CONFIG_FILE_SIZE:
        log.warning("%s exceeds %d bytes — refusing to parse (truncated or hostile file?)",
                     rel_path, _MAX_REPO_CONFIG_FILE_SIZE)
        return None
    return data


def _unescape_suppression_reason(s: str) -> str:
    """Reverse the writer's escaping (backslash-then-quote, in that order) --
    a real single-pass unescape, not two independent global .replace() calls,
    which would double-process a literal `\\"` sequence (an escaped backslash
    immediately followed by a literal quote) into the wrong result. See
    QUAL-24: the writer used to escape only quotes, and the reader stripped
    every leading/trailing quote character rather than one matching pair, so
    a reason like `he said "hi"` round-tripped as a mangled, dangling-
    backslash string."""
    out: list[str] = []
    i = 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s) and s[i + 1] in ("\\", '"'):
            out.append(s[i + 1])
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def _strip_inline_comment(val: str) -> str:
    """Drop a trailing `# comment` from a scalar, respecting quotes.

    `- id: abc123  # false positive` previously yielded the id
    `abc123  # false positive`, which then matched nothing. Only a `#` that is
    OUTSIDE any quote and preceded by whitespace starts a comment, so a
    legitimate `reason: "fails on #4 in prod"` survives intact. See QUAL-15.
    """
    in_single = in_double = False
    for i, ch in enumerate(val):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or val[i - 1].isspace():
                return val[:i].rstrip()
    return val


def _parse_suppressions_file(scan_dir: str) -> dict[str, dict]:
    """Parse .zagware/suppressions.yaml into {similarity_id: {reason, added_by, added_at}}.

    A deliberately small line-oriented parser, not full YAML: the scanner is
    stdlib-only by design so the runtime image needs no pip step (see the
    README's Self-hosting section), and PyYAML would break that. The trade-off
    is that it must FAIL LOUDLY rather than silently half-parse — a
    yaml-lint-clean file that this parser only partly understood used to leave
    the finding unsuppressed, the build red, and a plausible-looking
    "Loaded N suppression(s)" in the log with nothing indicating which entries
    were dropped. Every discard is now logged with its line number, and the
    parsed/total counts are reported so a mismatch is visible. See QUAL-15.

    added_by/added_at come from the suppressed_by/suppressed_at fields written by
    apply_suppression_commands() for entries added via /zagware suppress PR comments.
    Entries written by hand (or predating this field) have added_by=added_at=None.
    NOTE for callers: these values are read straight out of a repo-controlled
    file and are therefore UNVERIFIED claims, not evidence — see SEC-10 and
    collect_suppression_records(), which surfaces them as `claimed_by`.
    """
    text = _safe_read_repo_file(scan_dir, _SUPPRESSIONS_PATH)
    if text is None:
        return {}

    records: dict[str, dict] = {}
    current: dict = {}
    current_line = 0
    blocks_seen = 0

    def _flush() -> None:
        nonlocal blocks_seen
        if not current:
            return
        blocks_seen += 1
        sid = current.get("id")
        if not sid:
            log.warning(
                "Ignoring suppression entry starting at %s line %d: no 'id' field "
                "(keys present: %s)",
                _SUPPRESSIONS_PATH, current_line, ", ".join(sorted(current)) or "none",
            )
            return
        records[sid] = {
            "reason":   current.get("reason", ""),
            "added_by": current.get("suppressed_by"),
            "added_at": current.get("suppressed_at"),
            "expires":  current.get("expires"),
        }

    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") or stripped == "-":
            # `-` alone on its own line is valid YAML for a list item whose
            # keys follow on subsequent lines; it previously failed the
            # startswith("- ") test, so those keys silently merged into the
            # PREVIOUS record. See QUAL-15.
            _flush()
            current = {}
            current_line = lineno
            stripped = stripped[2:] if stripped.startswith("- ") else ""
            if not stripped:
                continue
        if ":" not in stripped:
            log.warning("Ignoring unparseable line %d in %s: %r (expected 'key: value')",
                        lineno, _SUPPRESSIONS_PATH, stripped[:80])
            continue
        key, _, val = stripped.partition(":")
        key = key.strip()
        val = _strip_inline_comment(val.strip()).strip()
        # Strip exactly one matching outer quote pair -- not
        # .strip('"').strip("'"), which removes *every* leading/trailing
        # occurrence and mangles a reason like `"he said \"hi\""` into
        # `he said \"hi\` with a dangling backslash. Only a double-quoted
        # value gets unescaped (single-quoted values carry no escapes).
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = _unescape_suppression_reason(val[1:-1])
        elif len(val) >= 2 and val[0] == "'" and val[-1] == "'":
            val = val[1:-1]
        elif val[:1] in ("[", "{", ">", "|"):
            # Flow style, block scalars and anchors are valid YAML this parser
            # cannot represent. Refusing loudly beats storing a half-value.
            log.warning(
                "Ignoring %r at %s line %d: flow style, block scalars and anchors are "
                "not supported — use a plain or double-quoted scalar",
                key, _SUPPRESSIONS_PATH, lineno,
            )
            continue
        if key == "similarity_id":
            key = "id"
        current[key] = val
    _flush()

    if blocks_seen != len(records):
        log.warning("Parsed %d of %d suppression entries in %s — %d were skipped; "
                    "see the warnings above",
                    len(records), blocks_seen, _SUPPRESSIONS_PATH, blocks_seen - len(records))
    return records


def load_suppressions(scan_dir: str) -> set[str]:
    """Load suppression similarity IDs from .zagware/suppressions.yaml in the scanned repo.

    Returns a set of similarity_id strings to exclude from new-findings diff.

    Suppressions carrying an `expires:` date (ISO, e.g. "2026-12-31") past
    today are dropped here rather than returned as active — see QUAL-11: the
    field was documented and parsed but never actually enforced, so a
    suppression the user explicitly time-boxed lapsed silently, never. An
    unparseable expires value is not silently swallowed either: it is logged
    and the suppression stays active (the safer default — a malformed date
    should not unexpectedly re-open a finding and fail an unrelated build)
    until the entry is fixed.
    """
    records = _parse_suppressions_file(scan_dir)
    if not records:
        return set()

    today = datetime.now(timezone.utc).date()
    active: set[str] = set()
    expired_count = 0
    for sid, rec in records.items():
        expires = rec.get("expires")
        if expires:
            try:
                expiry_date = datetime.fromisoformat(expires).date()
            except ValueError:
                log.warning(
                    "Suppression %s: unparseable expires date %r — expiry not "
                    "enforced, suppression remains active until this is fixed",
                    sid[:16], expires,
                )
            else:
                if expiry_date < today:
                    expired_count += 1
                    log.info("Suppression %s expired on %s — no longer excluded from new findings",
                             sid[:16], expires)
                    continue
        active.add(sid)

    log.info("Loaded %d suppression(s) from %s (%d expired and dropped)",
             len(active), _SUPPRESSIONS_PATH, expired_count)
    return active


def render_comment(
    base: dict, pr: dict, novel: list[dict], base_label: str, head_label: str,
    collapsible: bool = True,
) -> str:
    """Render the PR comment markdown.

    collapsible=True  — wrap severity sections in <details>/<summary> (GitHub, GitLab).
    collapsible=False — use plain ### headings (Bitbucket, which ignores HTML details).
    """
    total_base = count_findings(base.get("queries", []))
    total_pr   = count_findings(pr.get("queries", []))
    total_new  = count_findings(novel)

    sev_counts: dict[str, int] = {}
    for q in novel:
        s = q.get("severity", "UNKNOWN")
        # .get here too — the counting loops run before the render loop, so a
        # partial KICS query crashed the comment before the row-level guard
        # below could degrade it. See QUAL-23.
        sev_counts[s] = sev_counts.get(s, 0) + len(q.get("files", []))

    # On GitHub/GitLab/Azure the marker is a hidden HTML comment; on Bitbucket
    # (which strips HTML comments) it is an invisible CommonMark link-reference
    # definition instead. Both are emitted as the FIRST line here, not appended
    # after everything else — appending let the truncation step below cut the
    # marker off any comment over _MAX_COMMENT chars, so post_or_update_comment
    # could never find its own comment on a large Bitbucket PR and duplicated it
    # on every push. See QUAL-05.
    marker_line = _COMMENT_MARKER if collapsible else _BB_COMMENT_MARKER

    L: list[str] = (
        ([marker_line, ""] if marker_line else []) + [
            "## 🏗️ Zagware IaC — Infrastructure Misconfigurations",
            "",
            f"Comparing **`{base_label}`** → **`{head_label}`**",
            "",
            "| | Base branch | This PR | New |",
            "|---|:---:|:---:|:---:|",
            f"| Findings | {total_base} | {total_pr} | **{total_new}** |",
            "",
        ]
    )

    # Show active severity filter so reviewers know what was excluded
    if _MIN_SEVERITY and _MIN_SEVERITY in _SEVERITY_ORDER:
        L.append(f"> 🔎 Severity filter: **{_MIN_SEVERITY} and above** "
                 f"(`ZAGWARE_MIN_SEVERITY={_MIN_SEVERITY}`)")
        L.append("")

    if not novel:
        L.append("✅ **No new security findings introduced by this PR.**")
        L.append("")
    else:
        summary = " &nbsp;·&nbsp; ".join(
            f"{_SEVERITY_EMOJI.get(s, '❓')} **{sev_counts[s]}** {s}"
            for s in _SEVERITY_ORDER + sorted(k for k in sev_counts if k not in _SEVERITY_ORDER)
            if s in sev_counts
        )
        L += [
            f"> ⚠️ **{total_new} new finding(s) introduced by this PR**",
            f"> {summary}",
            "",
        ]

        # Widen past _SEVERITY_ORDER's six known tiers so a KICS severity outside
        # them (custom ZAGWARE_QUERIES_PATH query, missing key, future KICS release)
        # is still rendered instead of silently vanishing — see QUAL-14.
        for sev in _SEVERITY_ORDER + sorted(k for k in sev_counts if k not in _SEVERITY_ORDER):
            # .get("severity", "UNKNOWN") — same default used to build sev_counts
            # above; a bare .get("severity") would compare None to "UNKNOWN" and
            # never match, dropping any query with no severity key at all.
            qs = [q for q in novel if q.get("severity", "UNKNOWN") == sev]
            if not qs:
                continue
            count = sum(len(q.get("files", [])) for q in qs)
            emoji = _SEVERITY_EMOJI.get(sev, "❓")

            # Section header — collapsible on GitHub/GitLab, plain heading on Bitbucket
            if collapsible:
                L += ["<details>",
                      f"<summary>{emoji} <strong>{sev}</strong> — {count} finding(s)</summary>",
                      ""]
            else:
                L += ["---", f"### {emoji} {sev} — {count} finding(s)", ""]

            for q in qs:
                cwe = f" &nbsp;·&nbsp; CWE-{q['cwe']}" if q.get("cwe") else ""
                ref = (f" &nbsp;·&nbsp; [Reference]({q['query_url']})"
                       if q.get("query_url") else "")
                L += [
                    # .get, not q["query_name"]: every other consumer of this
                    # same data already uses .get, and a KICS report missing the
                    # key took down the whole run with a KeyError rather than
                    # degrading one row. Newlines would break the heading out of
                    # its own block. See QUAL-23.
                    f"#### {str(q.get('query_name', 'Unnamed query')).replace(chr(10), ' ')}",
                    f"> {q.get('description', '')}",
                    f"> `{q.get('category', '')}` &nbsp;·&nbsp; `{q.get('platform', '')}`{cwe}{ref}",
                    "",
                    "| File | Line | Resource | Issue | Expected | Actual |",
                    "|------|-----:|----------|-------|----------|--------|",
                ]
                for f in q.get("files", []):
                    # Every cell below is routed through _cell: file_name and
                    # resource_name come straight from the PR's own tree, and
                    # issue_type can embed resource-derived text. See SEC-06.
                    fname    = _cell(f.get("file_name", "—"))
                    resource = _cell(f.get("resource_name") or f.get("resource_type") or "—")
                    L.append(
                        f"| `{fname}` | {_cell(f.get('line', '—'), 12)} | `{resource}`"
                        f" | {_cell(f.get('issue_type', ''))}"
                        f" | {_cell(_redact_value(f.get('expected_value', '')))}"
                        f" | {_cell(_redact_value(f.get('actual_value', ''), q.get('category', '')))} |"
                    )
                L.append("")

            if collapsible:
                L += ["</details>", ""]

    return "\n".join(L)



def render_sca_section(
    base_sca: list[dict] | None, head_sca: list[dict] | None, novel_sca: list[dict],
    collapsible: bool = True,
) -> str:
    """Return the SCA block to append to the PR comment.

    Three outcomes, three renderings. They used to collapse into one silent
    empty string, so "SCA is off", "no manifests were found" and "SCA ran and
    the repo is clean" were indistinguishable. A Go monorepo using only go.mod
    (absent from _SCA_MANIFESTS) showed no SCA section at all and the user
    reasonably concluded there were no dependency vulnerabilities, when in
    fact nothing had been scanned. See QUAL-08.

      SCA disabled                -> "" (the operator turned it off; say nothing)
      enabled, both sides None    -> explicit "no manifests found — skipped"
      anything actually scanned   -> the full table, including the ✅ line, so
                                     coverage is visible even at zero findings

    run_sca_scan returns None for BOTH "disabled" and "no manifests", so the
    two are separated here by consulting _SCA_ENABLED directly rather than by
    over-reading None.
    """
    if not _SCA_ENABLED:
        return ""
    if base_sca is None and head_sca is None:
        return "\n".join([
            "", "---", "## 📦 Zagware SCA — Dependency Vulnerabilities", "",
            "> ℹ️ **No dependency manifests found — SCA skipped.** Nothing was scanned for "
            "dependency vulnerabilities; this is *not* a statement that the dependencies "
            "are clean. Supported manifests: "
            + ", ".join(f"`{m}`" for m in _SCA_MANIFESTS) + ".",
            "",
        ])
    # One side may still be None (the PR added or removed the only manifest);
    # that side genuinely had nothing to scan, so it counts as zero findings.
    base_list = base_sca or []
    head_list = head_sca or []
    by_sev: dict[str, list[dict]] = {}
    for f in novel_sca:
        by_sev.setdefault(f.get("severity", "UNKNOWN"), []).append(f)
    L = [
        "", "---", "## 📦 Zagware SCA — Dependency Vulnerabilities", "",
        "| | Base | This PR | New |",
        "|---|:---:|:---:|:---:|",
        f"| Vulnerabilities | {len(base_list)} | {len(head_list)} | **{len(novel_sca)}** |",
        "",
    ]
    if not novel_sca:
        L.append("✅ **No new dependency vulnerabilities introduced by this PR.**")
        L.append("")
    else:
        summary = " &nbsp;·&nbsp; ".join(
            f"{_SCA_SEVERITY_EMOJI.get(s, '❓')} **{len(by_sev[s])}** {s}"
            for s in _SCA_SEVERITY_ORDER + sorted(k for k in by_sev if k not in _SCA_SEVERITY_ORDER)
            if s in by_sev
        )
        L += [
            f"> ⚠️ **{len(novel_sca)} new vulnerability(ies) introduced by this PR**",
            f"> {summary}", "",
        ]
        # Widen past the known buckets so a future/unrecognised Grype severity
        # string is counted-and-rendered together, never counted-but-invisible.
        for sev in _SCA_SEVERITY_ORDER + sorted(k for k in by_sev if k not in _SCA_SEVERITY_ORDER):
            findings = by_sev.get(sev, [])
            if not findings:
                continue
            emoji = _SCA_SEVERITY_EMOJI.get(sev, "❓")
            if collapsible:
                L += [
                    "<details>",
                    f"<summary>{emoji} <strong>{sev}</strong> — {len(findings)} finding(s)</summary>",
                    "",
                ]
            else:
                L += ["---", f"### {emoji} {sev} — {len(findings)} finding(s)", ""]
            L += [
                "| CVE / Advisory | Package | Installed | Fix | CVSS | KEV |",
                "|---|---|:---:|:---:|:---:|:---:|",
            ]
            for f in sorted(findings, key=lambda x: -(x.get("cvss_score") or 0)):
                vuln_url = f["vuln_urls"][0] if f.get("vuln_urls") else ""
                vuln_id  = _cell(f.get("vulnerability_id", ""), 60)
                cve_cell = f"[{vuln_id}]({vuln_url})" if vuln_url else vuln_id
                fix = ", ".join(f["fix_versions"]) or f["fix_state"]
                # `if f.get(...)` treated a genuine CVSS of 0.0 as absent and
                # rendered an em-dash, making an informational advisory look
                # unscored. The parse layer preserves 0.0 (QUAL-25); this is the
                # second place the same falsy test threw it away.
                cvss = "—" if f.get("cvss_score") is None else f"{f['cvss_score']:.1f}"
                kev  = "🔴 Yes" if f.get("kev_listed") else "No"
                # package_name/version/type all come from a lockfile the PR
                # controls, so they are sanitised like any other PR input.
                pkg  = _cell(f"{f.get('package_name', '')} ({f.get('package_type', '')})")
                L.append(
                    f"| {cve_cell} | `{pkg}` | `{_cell(f.get('package_version', ''), 40)}` "
                    f"| `{_cell(fix, 40)}` | {cvss} | {kev} |"
                )
            if collapsible:
                L += ["", "</details>", ""]
            else:
                L.append("")
    return "\n".join(L)


def render_secrets_section(
    base_secrets: list[dict] | None, head_secrets: list[dict] | None, novel_secrets: list[dict],
    repo_visibility: str, collapsible: bool = True,
) -> str:
    """Return the Secrets block to append to the PR comment. Empty string if no
    secrets data.

    Betterleaks has no severity taxonomy, so unlike the IaC/SCA sections there is
    no per-severity breakdown. Instead, an exposure banner is shown when new
    secrets were found: a "public repo" banner when repo_visibility == "public"
    (a leaked credential there is immediately exposed to the world, the priority
    signal used in place of severity — see Platform.repo_visibility()), or an
    "unknown" banner when visibility could not be determined at all — see
    QUAL-02: ZAGWARE_SECRETS_FAIL_ON_PUBLIC applies conservatively in that case,
    and the comment says so rather than leaving that only in the build log.

    Like the SCA section, this distinguishes three outcomes rather than
    collapsing them into one empty string: both None means secrets scanning is
    disabled (say nothing), otherwise the table renders — including the ✅
    line at zero findings — so coverage is visible. See QUAL-08.

    Never renders the secret value itself — only rule_id/file_path/line/tags/
    validation_status, matching what run_secrets_scan() reads from the report.
    """
    if not _SECRETS_ENABLED:
        return ""
    base_list = base_secrets or []
    head_list = head_secrets or []
    L = [
        "", "---", "## 🔑 Zagware Secrets — Leaked Credentials", "",
        "| | Base | This PR | New |",
        "|---|:---:|:---:|:---:|",
        f"| Findings | {len(base_list)} | {len(head_list)} | **{len(novel_secrets)}** |",
        "",
    ]
    if not novel_secrets:
        L.append("✅ **No new secrets introduced by this PR.**")
        L.append("")
        return "\n".join(L)

    if repo_visibility == "public":
        L += [
            "> 🌐 **PUBLIC REPOSITORY** — any leaked secret here is immediately exposed to the "
            "world. Rotate affected credentials before merging.",
            "",
        ]
    elif repo_visibility == "unknown":
        L += [
            "> ⚠️ **Repository visibility could not be determined** — public-repo rules "
            "(`ZAGWARE_SECRETS_FAIL_ON_PUBLIC`) were applied conservatively for this scan. "
            "Set `ZAGWARE_ASSUME_PRIVATE=true` to opt out.",
            "",
        ]
    L += [f"> 🔴 **{len(novel_secrets)} new secret(s) introduced by this PR**", ""]

    if collapsible:
        L += ["<details>",
              f"<summary>🔑 <strong>Secrets</strong> — {len(novel_secrets)} finding(s)</summary>", ""]
    else:
        L += ["---", f"### 🔑 Secrets — {len(novel_secrets)} finding(s)", ""]
    L += [
        "| Rule | File | Line | Validation |",
        "|---|---|:---:|:---:|",
    ]
    _VALIDATION_CELL = {"valid": "🔴 Valid", "invalid": "⚪ Invalid", "unknown": "❓ Unknown"}
    for f in novel_secrets:
        # rule_id and tags come from betterleaks' config, file_path from the
        # PR's own tree -- all sanitised. See SEC-06.
        tags = ", ".join(f.get("tags") or [])
        rule_cell = _cell(f.get("rule_id", "") + (f" ({tags})" if tags else ""))
        vs_cell = _VALIDATION_CELL.get(f.get("validation_status", "unknown"), "❓ Unknown")
        L.append(f"| `{rule_cell}` | `{_cell(f.get('file_path', ''))}` "
                 f"| {_cell(f.get('line') or '—', 12)} | {vs_cell} |")
    if collapsible:
        L += ["", "</details>"]
    L += [
        "",
        "> ⚠️ Never paste the secret value in a PR comment — rotate the credential, "
        "then remove it from the code.",
    ]
    return "\n".join(L)


_CBOM_README_URL = "https://github.com/zagware/zagware-scanner#cryptography-inventory-cbom"
_CBOM_NOT_INSPECTED_SHOWN = 10


def _cbom_not_inspected_reason(reason: str) -> str:
    return {
        "too-large": "over the 1 MiB file size limit",
        "parse-error": "could not be parsed",
        "time-budget": f"over the {_CBOM_FILE_TIMEOUT} s per-file time budget",
        "unreadable": "could not be read",
    }.get(reason, reason)


def cbom_new_not_inspected(base: list[dict], head: list[dict]) -> list[dict]:
    """Files the head scan could not inspect that the base scan could (or
    did not have): what this PR adds to the blind spots."""
    known = {(e["file_path"], e["reason"]) for e in base}
    return [e for e in head if (e["file_path"], e["reason"]) not in known]


def render_cbom_section(
    base_cbom: list[dict] | None, head_cbom: list[dict] | None, novel_cbom: list[dict],
    collapsible: bool = True, suppressed: set[str] | None = None,
    policy: dict[str, str | None] | None = None,
    not_inspected: list[dict] | None = None,
) -> str:
    """Return the CBOM block to append to the PR comment (QUAL-08 outcomes).

      CBOM disabled     -> "" (opt-in beta; a CBOM-off comment is unchanged)
      scanned, no new   -> the summary table and a ✅ line
      new risky assets  -> the summary table and the findings table

    The summary counts every asset by status (Broken/Deprecated classically,
    then quantum-vulnerable/weakened/resistant). "New" counts head assets absent
    from base and not suppressed. Inventory-only assets (acceptable and
    quantum-resistant) appear only as a count (D5); the full list is the
    cbom-head.cdx.json artifact. So do crypto libraries from the SBOM. A
    non-default ZAGWARE_CBOM_POLICY or a repo .zagware/cbom-policy.yaml is
    stated under the heading, so a reviewer sees why a severity differs.
    *not_inspected* lists the files this PR adds to those the detectors could
    not inspect (cbom_not_inspected, head minus base): their crypto, if any,
    is missing from the inventory, and a reviewer must be told.
    """
    if not _CBOM_ENABLED:
        return ""
    base_list = base_cbom or []
    head_list = head_cbom or []
    base_ids = {f["similarity_id"] for f in base_list}
    supp = suppressed or set()
    new_assets = [f for f in head_list
                  if f["similarity_id"] not in base_ids and f["similarity_id"] not in supp]
    rows = (
        ("Broken (classical)", "classical_status", "broken"),
        ("Deprecated (classical)", "classical_status", "deprecated"),
        ("Quantum-vulnerable", "quantum_status", "vulnerable"),
        ("Quantum-weakened", "quantum_status", "weakened"),
        ("Quantum-resistant", "quantum_status", "resistant"),
    )
    L = [
        "", "---", "## 🔐 Zagware CBOM — Cryptography Inventory", "",
    ]
    if _CBOM_POLICY != "default" or policy:
        parts = [f"Policy: `{_CBOM_POLICY}`"]
        if policy:
            parts.append(f"repo overrides (`{_CBOM_POLICY_FILE}`): " + ", ".join(
                f"`{fam}` → {sev or 'none'}" for fam, sev in sorted(policy.items())))
        L += ["> ⚖️ " + " · ".join(parts), ""]
    L += [
        "| | Base | This PR | New |",
        "|---|:---:|:---:|:---:|",
    ]
    for label, field, value in rows:
        counts = [sum(1 for f in fs if f.get(field) == value) for fs in (base_list, head_list, new_assets)]
        L.append(f"| {label} | {counts[0]} | {counts[1]} | **{counts[2]}** |")
    L.append("")
    libraries = sum(1 for f in head_list if f["asset_type"] == "library")
    inventory_only = sum(1 for f in head_list if not f.get("severity")
                         and f["asset_type"] != "library" and "policy_override" not in f)
    if inventory_only:
        L += [f"> ℹ️ {inventory_only} inventory-only asset(s) in this PR (classically acceptable and "
              "quantum-resistant) are not listed — see `cbom-head.cdx.json`.", ""]
    if libraries:
        L += [f"> 📚 {libraries} cryptography librar{'y' if libraries == 1 else 'ies'} among this PR's "
              "dependencies (from the SBOM) — see `cbom-head.cdx.json`.", ""]
    if not_inspected:
        n = len(not_inspected)
        L.append(f"> 🚫 **{n} file{'' if n == 1 else 's'} in this PR {'was' if n == 1 else 'were'} not "
                 "inspected by the CBOM detectors** — any cryptography in "
                 f"{'it' if n == 1 else 'them'} is missing from this inventory:")
        for e in not_inspected[:_CBOM_NOT_INSPECTED_SHOWN]:
            L.append(f"> - `{_cell(e['file_path'])}` — {_cbom_not_inspected_reason(e['reason'])}")
        if n > _CBOM_NOT_INSPECTED_SHOWN:
            L.append(f"> - …and {n - _CBOM_NOT_INSPECTED_SHOWN} more — see `cbom-not-inspected.json`.")
        L.append("")
    if not novel_cbom:
        L += ["✅ **No new risky cryptography introduced by this PR.**", ""]
    else:
        by_sev: dict[str, int] = {}
        for f in novel_cbom:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        summary = " &nbsp;·&nbsp; ".join(
            f"{_SEVERITY_EMOJI.get(s, '❓')} **{by_sev[s]}** {s}" for s in _SEVERITY_ORDER if s in by_sev)
        L += [f"> ⚠️ **{len(novel_cbom)} new risky crypto asset(s) introduced by this PR**",
              f"> {summary}", ""]
        if collapsible:
            L += ["<details>",
                  f"<summary>🔐 <strong>CBOM</strong> — {len(novel_cbom)} finding(s)</summary>", ""]
        else:
            L += ["---", f"### 🔐 CBOM — {len(novel_cbom)} finding(s)", ""]
        L += ["| Severity | Asset | Type | File | Line | Status |",
              "|---|---|---|---|:---:|---|"]
        rank = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
        for f in sorted(novel_cbom, key=lambda x: (rank.get(x["severity"], 99), x["file_path"], x["asset_name"])):
            # Asset names, certificate subjects and paths all come from the
            # PR's own tree (a certificate's CN is attacker-chosen), so every
            # cell is sanitised. See SEC-06.
            asset = f.get("asset_name", "")
            subject = (f.get("cert") or {}).get("subject_cn")
            if subject:
                asset += f" ({subject})"
            classical, quantum = f.get("classical_status", "unknown"), f.get("quantum_status", "unknown")
            status = classical if quantum == "not-applicable" else f"{classical} · quantum {quantum}"
            if f.get("context") == "non-security":
                status += " · likely non-security use (heuristic)"
            if "policy_override" in f:
                status += " · repo policy"
            sev = f["severity"]
            L.append(f"| {_SEVERITY_EMOJI.get(sev, '❓')} {sev} | `{_cell(asset)}` | {_cell(f.get('asset_type', ''), 30)}"
                     f" | `{_cell(f.get('file_path', ''))}` | {_cell(f.get('line') or '—', 12)} | {_cell(status, 60)} |")
        if collapsible:
            L += ["", "</details>"]
        L.append("")
    L.append("> 🔐 _Beta: an inventory of the cryptography the scanner can see, not proof that nothing "
             "else exists. CBOM findings do not count toward `ZAGWARE_FAIL_ON_NEW`; gate them with "
             f"`ZAGWARE_CBOM_FAIL_ON`. [How CBOM works]({_CBOM_README_URL})_")
    return "\n".join(L)


def _truncate_comment(comment: str, limit: int = _MAX_COMMENT) -> str:
    """Trim *comment* to *limit* at a line boundary, closing any open block.

    The previous blind character slice landed mid-table-row (leaving a partial
    `| \\`file.tf\\` | 42 |`) and, on the collapsible platforms, almost always
    inside an open <details> — so the truncation note and the attribution
    footer rendered *inside* the collapsed section where a reviewer never sees
    them. The result read as corruption rather than truncation.

    Whole lines are dropped from the end until the budget is met, any
    unbalanced <details> is closed, and the note is appended AFTER the close so
    it is always visible. The comment-identity marker is the first line and is
    therefore never at risk (see QUAL-05). See QUAL-28.
    """
    if len(comment) <= limit:
        return comment

    note = "\n\n> ⚠️ _Comment truncated — run locally for full output._"
    budget = limit - len(note)

    _CLOSE = "</details>"
    lines = comment.split("\n")
    kept: list[str] = []
    size = 0
    depth = 0
    for line in lines:
        stripped = line.strip()
        after = depth + (stripped == "<details>") - (stripped == _CLOSE)
        # Room for this line AND for the closers its nesting would oblige us to
        # append — otherwise the tags we add to balance the cut push the result
        # back over the platform's hard limit and the post is rejected.
        add = len(line) + (1 if kept else 0)
        if size + add + max(0, after) * (len(_CLOSE) + 1) > budget:
            break
        kept.append(line)
        size += add
        depth = after

    kept.extend([_CLOSE] * max(0, depth))
    return "\n".join(kept) + note


def render_suppression_hints(
    novel: list[dict], novel_sca: list[dict], novel_secrets: list[dict] | None = None,
    collapsible: bool = True, novel_cbom: list[dict] | None = None,
) -> str:
    """Render a collapsible section listing similarity IDs for /zagware suppress commands.

    Covers IaC (novel), SCA (novel_sca), Secrets (novel_secrets) and CBOM (novel_cbom)
    findings. IDs are shown as a 16-char prefix; the scanner resolves prefixes >=6 chars against real
    findings, so the truncated display is always safe to copy-paste.
    """
    items: list[tuple[str, str, str]] = []  # (similarity_id, description, location)
    for q in novel:
        for f in q.get("files", []):
            items.append((
                f.get("similarity_id", ""),
                q.get("query_name", "")[:60],
                f.get("file_name", ""),
            ))
    for f in novel_sca:
        items.append((
            f.get("similarity_id", ""),
            f"{f.get('vulnerability_id', '')} in {f.get('package_name', '')}",
            f.get("file_path", "") or f.get("package_name", ""),
        ))
    for f in (novel_secrets or []):
        items.append((
            f.get("similarity_id", ""),
            f.get("rule_id", ""),
            f.get("file_path", ""),
        ))
    for f in (novel_cbom or []):
        items.append((
            f.get("similarity_id", ""),
            f"{f.get('asset_name', '')} ({f.get('asset_type', '')})",
            f.get("file_path", ""),
        ))
    if not items:
        return ""

    L: list[str] = []
    if collapsible:
        L += ["", "<details>", "<summary>📋 Suppress findings</summary>", ""]
    else:
        L += ["", "---", "### 📋 Suppress findings", ""]
    L += [
        "To suppress a finding, comment on this PR:",
        "",
        "```",
        "/zagware suppress <id> <reason>",
        "```",
        "",
        "The id can be the first 6+ characters shown below — no need to copy the full hash.",
        "",
        "**Available IDs from this scan:**",
        "",
    ]
    for sim, desc, loc in items[:100]:
        # desc/loc are finding- and path-derived, i.e. PR-controlled. `short`
        # is a hex similarity_id but is sanitised too rather than trusted on
        # the assumption that it always will be. See SEC-06.
        short = _cell(sim[:16], 16) if sim else "?"
        L.append(f"- `{short}` — {_cell(desc)} (`{_cell(loc)}`)")
    if len(items) > 100:
        L.append(f"\n_… and {len(items) - 100} more (see scan artifacts for full list)_")
    L.append("")
    if collapsible:
        L += ["</details>", ""]
    return "\n".join(L)


# ── Suppression audit trail (platform upload) ───────────────────────────────────

def collect_suppression_records(
    pr_dir: str,
    pr_results: dict,
    head_sca: list[dict] | None,
    head_secrets: list[dict] | None,
    suppressed_ids: set[str],
    just_suppressed: list[tuple[str, str, str, str]],
    head_cbom: list[dict] | None = None,
) -> list[dict]:
    """Build one audit record per currently-active suppression: who added it, when,
    why, and which finding it covers.

    Attribution has exactly ONE verified tier, deliberately:

      1. just_suppressed — a /zagware suppress command the scanner itself
         resolved and pushed in THIS run. The author came from the platform's
         own comment API and the authorization check in
         parse_suppression_commands, so it is evidence.
         -> added_via = "pr_comment", added_by = the verified author.

      2. Everything else — an entry already present in suppressions.yaml. That
         file arrives via a PR the author controls, so its suppressed_by field
         is a self-declared *claim*, not evidence: a contributor can hand-write
         `suppressed_by: "trusted-maintainer"` and previously received a record
         indistinguishable from tier 1.
         -> added_via = "file_unverified", added_by = "unknown",
            claimed_by = the unverified self-declared value (or None).

    The former third tier — `git blame` on suppressions.yaml — has been removed
    rather than relabelled. The scanner clones with --depth=1, so blame
    attributes EVERY line to the single checked-out commit; it credited
    whoever pushed last for suppressions added long before, which is worse than
    no attribution because it looks authoritative. See SEC-10.

    Uploaded to the platform (see upload_suppressions_to_platform) so suppressions
    are auditable by repo/PR/user, and so widely-suppressed findings across many
    repos surface as candidates for tightening the underlying IaC/SCA/Secrets policy.
    """
    finding_info: dict[str, tuple[str, str, str]] = {}
    for q in pr_results.get("queries", []):
        for f in q.get("files", []):
            sid = f.get("similarity_id", "")
            if sid:
                finding_info[sid] = (q.get("query_name", ""), f.get("file_name", ""), "iac")
    for f in (head_sca or []):
        sid = f.get("similarity_id", "")
        if sid:
            finding_info[sid] = (
                f"{f.get('vulnerability_id', '')} in {f.get('package_name', '')}",
                f.get("file_path", "") or f.get("package_name", ""),
                "sca",
            )
    for f in (head_secrets or []):
        sid = f.get("similarity_id", "")
        if sid:
            finding_info[sid] = (f.get("rule_id", ""), f.get("file_path", ""), "secrets")
    for f in (head_cbom or []):
        sid = f.get("similarity_id", "")
        if sid:
            finding_info[sid] = (f.get("asset_name", ""), f.get("file_path", ""), "cbom")

    file_records = _parse_suppressions_file(pr_dir)
    just_by_id = {sid: (reason, author, created_at)
                  for sid, reason, author, created_at in just_suppressed}

    records: list[dict] = []
    for sid in suppressed_ids:
        finding_name, file_path, category = finding_info.get(sid, (None, None, None))
        claimed_by: str | None = None
        if sid in just_by_id:
            reason, added_by, added_at = just_by_id[sid]
            added_via = "pr_comment"
        else:
            rec = file_records.get(sid, {})
            reason = rec.get("reason") or ""
            added_at = rec.get("added_at")
            # Repo-supplied and therefore unverified — surfaced separately so
            # the platform can render it as a claim rather than a fact, and so
            # an auditor can always tell the two tiers apart. See SEC-10.
            claimed_by = rec.get("added_by")
            added_by = None
            added_via = "file_unverified"
        records.append({
            "category":      category or "unknown",
            "similarity_id": sid,
            "finding_name":  finding_name,
            "file_path":     file_path,
            "reason":        reason,
            "added_by":      added_by or "unknown",
            "claimed_by":    claimed_by,
            "added_via":     added_via,
            "added_at":      added_at or None,
        })
    return records


def upload_suppressions_to_platform(
    platform_url: str, platform_token: str,
    repo: str, pr_number: int | None,
    records: list[dict],
) -> None:
    """Upload the current suppression audit trail to the GTP platform. Non-fatal if
    this fails — the PR comment and exit code never depend on it."""
    if not records:
        return
    try:
        headers = {'Authorization': f'Bearer {platform_token}', 'Content-Type': 'application/json'}
        payload = {
            'repo': repo,
            'pr_number': pr_number,
            'scanner_version': __version__,
            'suppressions': records,
        }
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(
            f'{platform_url}/api/v1/suppressions/upload',
            data=data, headers=headers, method='POST',
        )
        with _urlopen(req) as resp:
            resp.read()
        log.info('Suppression audit uploaded to platform (%d record(s))', len(records))
    except Exception as e:
        log.warning('Failed to upload suppression audit to platform: %s', e)


# ── Platform upload ────────────────────────────────────────────────────────────

def upload_to_platform(
    platform_url: str,
    platform_token: str,
    repo: str,
    base_branch: str,
    base_sha: str,
    head_branch: str,
    head_sha: str,
    pr_number: int | None,
    base_results: dict,
    head_results: dict,
) -> None:
    """Upload scan results to the GTP platform. Non-fatal if this fails."""
    try:
        headers = {
            'Authorization': f'Bearer {platform_token}',
            'Content-Type': 'application/json',
        }

        def post(payload_dict: dict) -> dict:
            data = json.dumps(payload_dict).encode('utf-8')
            req = urllib.request.Request(
                f'{platform_url}/api/v1/iac/upload',
                data=data,
                headers=headers,
                method='POST',
            )
            with _urlopen(req) as resp:
                return json.loads(resp.read().decode('utf-8'))

        # 1. Upload base scan
        base_payload = {
            'repo': repo,
            'branch': base_branch,
            'commit_sha': base_sha or None,
            'scan_type': 'pr_base' if pr_number else 'branch',
            'pr_number': pr_number,
            'pr_comparison_id': None,
            'scanner_version': __version__,
            'results': base_results,
            'repo_base_url': _repo_base_url() or None,
        }
        base_resp    = post(base_payload)
        base_scan_id = base_resp.get('scan_id')

        # 2. Upload head scan (only for PR scans)
        if pr_number and base_scan_id:
            head_payload = {
                'repo': repo,
                'branch': head_branch,
                'commit_sha': head_sha or None,
                'scan_type': 'pr_head',
                'pr_number': pr_number,
                'pr_comparison_id': base_scan_id,
                'scanner_version': __version__,
                'results': head_results,
                'repo_base_url': _repo_base_url() or None,
            }
            post(head_payload)

        print(f'[zagware] Scan results uploaded to platform (base scan: {base_scan_id})',
              file=sys.stderr)

    except Exception as e:
        print(f'[zagware] Warning: failed to upload scan results to platform: {e}',
              file=sys.stderr)

def upload_sca_to_platform(
    platform_url: str, platform_token: str,
    repo: str, base_branch: str, head_branch: str,
    pr_number: int | None,
    base_findings: list[dict], head_findings: list[dict],
) -> None:
    """Upload SCA results to the GTP platform. Non-fatal if this fails."""
    try:
        headers = {
            'Authorization': f'Bearer {platform_token}',
            'Content-Type': 'application/json',
        }

        def _post(payload: dict) -> dict:
            data = json.dumps(payload).encode('utf-8')
            req  = urllib.request.Request(
                f'{platform_url}/api/v1/sca/upload',
                data=data, headers=headers, method='POST',
            )
            with _urlopen(req) as resp:
                return json.loads(resp.read().decode('utf-8'))

        base_resp    = _post({'repo': repo, 'branch': base_branch,
                              'scan_type': 'pr_base' if pr_number else 'branch',
                              'pr_number': pr_number, 'pr_comparison_id': None,
                              'scanner_name': 'grype', 'findings': base_findings,
                              'enrichment': _SCA_ENRICHMENT.get('base', {}),
                              'repo_base_url': _repo_base_url() or None})
        base_scan_id = base_resp.get('scan_id')
        if pr_number and base_scan_id:
            _post({'repo': repo, 'branch': head_branch,
                   'scan_type': 'pr_head', 'pr_number': pr_number,
                   'pr_comparison_id': base_scan_id,
                   'scanner_name': 'grype', 'findings': head_findings,
                   'enrichment': _SCA_ENRICHMENT.get('pr', {}),
                   'repo_base_url': _repo_base_url() or None})
        log.info('SCA results uploaded to platform (base: %s)', base_scan_id)
    except Exception as e:
        log.warning('Failed to upload SCA results to platform: %s', e)

def upload_secrets_to_platform(
    platform_url: str, platform_token: str,
    repo: str, base_branch: str, head_branch: str,
    pr_number: int | None, repo_visibility: str,
    base_findings: list[dict], head_findings: list[dict],
) -> None:
    """Upload secrets scan results to the GTP platform. Non-fatal if this fails."""
    try:
        headers = {
            'Authorization': f'Bearer {platform_token}',
            'Content-Type': 'application/json',
        }

        def _post(payload: dict) -> dict:
            data = json.dumps(payload).encode('utf-8')
            req  = urllib.request.Request(
                f'{platform_url}/api/v1/secrets/upload',
                data=data, headers=headers, method='POST',
            )
            with _urlopen(req) as resp:
                return json.loads(resp.read().decode('utf-8'))

        base_resp = _post({
            'repo': repo, 'branch': base_branch,
            'scan_type': 'pr_base' if pr_number else 'branch',
            'pr_number': pr_number, 'pr_comparison_id': None,
            'scanner_version': __version__,
            'repo_visibility': repo_visibility,
            'repo_base_url': _repo_base_url() or None,
            'findings': base_findings,
        })
        base_scan_id = base_resp.get('scan_id')
        if pr_number and base_scan_id:
            _post({
                'repo': repo, 'branch': head_branch,
                'scan_type': 'pr_head', 'pr_number': pr_number,
                'pr_comparison_id': base_scan_id,
                'scanner_version': __version__,
                'repo_visibility': repo_visibility,
                'repo_base_url': _repo_base_url() or None,
                'findings': head_findings,
            })
        log.info('Secrets results uploaded to platform (base: %s)', base_scan_id)
    except Exception as e:
        log.warning('Failed to upload secrets results to platform: %s', e)

def upload_cbom_to_platform(
    platform_url: str, platform_token: str,
    repo: str, base_branch: str, head_branch: str,
    pr_number: int | None,
    base_findings: list[dict], head_findings: list[dict],
) -> None:
    """Upload CBOM findings and the rebuilt CycloneDX document, base then head.
    Non-fatal. The platform's /api/v1/cbom/upload endpoint ships separately,
    so a 404 is expected and logged quietly rather than as a warning."""
    try:
        headers = {
            'Authorization': f'Bearer {platform_token}',
            'Content-Type': 'application/json',
        }

        def _post(branch: str, scan_type: str, comparison_id, findings: list[dict]) -> dict:
            payload = {
                'repo': repo, 'branch': branch,
                'scan_type': scan_type, 'pr_number': pr_number,
                'pr_comparison_id': comparison_id,
                'scanner_version': __version__,
                'repo_base_url': _repo_base_url() or None,
                'findings': findings,
                'cbom': build_cbom_document(findings, {"repo": repo, "branch": branch}),
            }
            req = urllib.request.Request(
                f'{platform_url}/api/v1/cbom/upload',
                data=json.dumps(payload).encode('utf-8'), headers=headers, method='POST',
            )
            with _urlopen(req) as resp:
                return json.loads(resp.read().decode('utf-8'))

        base_resp = _post(base_branch, 'pr_base' if pr_number else 'branch', None, base_findings)
        base_scan_id = base_resp.get('scan_id') if isinstance(base_resp, dict) else None
        if pr_number and base_scan_id:
            _post(head_branch, 'pr_head', base_scan_id, head_findings)
        log.info('CBOM results uploaded to platform (base: %s)', base_scan_id)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            log.info('Platform has no CBOM endpoint yet (404) — CBOM results not uploaded')
        else:
            log.warning('Failed to upload CBOM results to platform: %s', e)
    except Exception as e:
        log.warning('Failed to upload CBOM results to platform: %s', e)


# ── Main ───────────────────────────────────────────────────────────────────────

def _write_artifacts(
    out_dir: str,
    comment: str,
    base_results: dict,
    pr_results: dict,
    novel_iac: list[dict],
    base_sca: list[dict] | None,
    head_sca: list[dict] | None,
    novel_sca: list[dict],
    base_secrets: list[dict] | None,
    head_secrets: list[dict] | None,
    novel_secrets: list[dict],
    timings: dict[str, float],
    meta: dict,
    base_cbom: list[dict] | None = None,
    head_cbom: list[dict] | None = None,
    novel_cbom: list[dict] | None = None,
    cbom_not_inspected: dict[str, list[dict]] | None = None,
) -> None:
    """Write scan evidence to out_dir. Non-fatal: logs warning on any error."""
    try:
        d = Path(out_dir)
        d.mkdir(parents=True, exist_ok=True)

        # Compact separators, no indent: these dumps scale with the dependency
        # and finding count of an attacker-supplied tree, and indent=2 roughly
        # doubled the serialised copy held in memory before the write. The
        # files stay valid JSON and every documented jq path still works.
        # See SEC-11.
        _J = {"ensure_ascii": False, "separators": (",", ":")}

        # IaC findings (redacted KICS JSON — actual_value masked to prevent secret leakage)
        (d / "iac-base.json").write_text(
            json.dumps(_redact_kics_results(base_results), **_J), encoding="utf-8")
        (d / "iac-head.json").write_text(
            json.dumps(_redact_kics_results(pr_results), **_J), encoding="utf-8")
        # iac-new.json was listed by no file and written by no code, while its
        # SCA and Secrets counterparts both existed — so the one category whose
        # ids the comment tells users to look up had no net-new artifact at
        # all. See QUAL-22.
        (d / "iac-new.json").write_text(
            json.dumps(_redact_kics_results({"queries": novel_iac}), **_J), encoding="utf-8")

        # SCA findings (normalized Grype output)
        (d / "sca-base.json").write_text(json.dumps(base_sca or [], **_J), encoding="utf-8")
        (d / "sca-head.json").write_text(json.dumps(head_sca or [], **_J), encoding="utf-8")
        (d / "sca-new.json").write_text(json.dumps(novel_sca, **_J), encoding="utf-8")

        # Secrets findings (redaction unnecessary — run_secrets_scan() never carries
        # the raw secret value in the first place, only rule_id/file_path/line/tags)
        (d / "secrets-base.json").write_text(json.dumps(base_secrets or [], **_J), encoding="utf-8")
        (d / "secrets-head.json").write_text(json.dumps(head_secrets or [], **_J), encoding="utf-8")
        (d / "secrets-new.json").write_text(json.dumps(novel_secrets, **_J), encoding="utf-8")

        # CBOM, only when the engine ran, so a CBOM-off run's artifact set is
        # unchanged. The .cdx.json documents are rebuilt from normalised
        # findings and carry no key material (docs/specs/cbom.md §6.1).
        if base_cbom is not None or head_cbom is not None:
            for name, findings, branch in (("cbom-base.cdx.json", base_cbom, meta.get("base_branch")),
                                           ("cbom-head.cdx.json", head_cbom, meta.get("head_branch"))):
                doc = build_cbom_document(findings or [], {"repo": meta.get("repo"), "branch": branch})
                (d / name).write_text(json.dumps(doc, **_J), encoding="utf-8")
            (d / "cbom-new.json").write_text(json.dumps(novel_cbom or [], **_J), encoding="utf-8")
            (d / "cbom-not-inspected.json").write_text(
                json.dumps(cbom_not_inspected or {"base": [], "head": [], "new": []}, **_J),
                encoding="utf-8")

        # Rendered PR comment (markdown)
        (d / "pr-comment.md").write_text(comment, encoding="utf-8")

        # Timing + metadata summary
        summary = {**meta, "timings_seconds": {k: round(v, 2) for k, v in timings.items()}}
        (d / "summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

        log.info("Artifacts written to %s/ (%d files)",
                 out_dir, len(list(d.iterdir())))
    except Exception as exc:
        log.warning("Failed to write artifacts: %s", exc)


def _secrets_public_gate(repo_visibility: str, has_novel_secrets: bool) -> tuple[bool, str | None]:
    """Decide whether new secrets should force exit_code=1 under
    ZAGWARE_SECRETS_FAIL_ON_PUBLIC, and which reason applies.

    Pure decision function (no I/O, no subprocess, no network) so the
    fail-closed behaviour is unit-testable in isolation from the rest of
    main()'s clone/scan machinery: "unknown" visibility is treated the same
    as "public" (fail closed) unless the operator explicitly opts out via
    ZAGWARE_ASSUME_PRIVATE — a transient API error or missing permission must
    not silently disable this guarantee. See QUAL-02 in the 2026-07-30 audit (CHANGELOG.md).

    Returns (should_fail, reason) where reason is "public", "unknown", or None.
    """
    if not _SECRETS_FAIL_ON_PUBLIC or not has_novel_secrets:
        return False, None
    if repo_visibility == "public":
        return True, "public"
    if repo_visibility == "unknown" and not _ASSUME_PRIVATE:
        return True, "unknown"
    return False, None


def _cbom_gate(novel_cbom: list[dict]) -> list[dict]:
    """The net-new CBOM findings that ZAGWARE_CBOM_FAIL_ON says must fail the
    build ([] = gate does not fire). Pure, like _secrets_public_gate.

      none        -> never (default: CBOM is a beta inventory, D1)
      broken      -> classically broken crypto (MD5, SHA-1, RSA<2048, TLS<=1.1, ...)
      vulnerable  -> broken, or quantum-vulnerable (RSA, ECDSA, ECDH, ...)

    *novel_cbom* is already filtered by suppressions and ZAGWARE_MIN_SEVERITY,
    so a quantum-vulnerable (LOW) finding below the severity floor never gates,
    the same as IaC. A repo policy that sets a family to `none` removes its
    assets from *novel_cbom* altogether. An MD5/SHA-1 the context heuristic
    judged non-security (an ETag, a cache key) stays visible at INFO but never
    gates.
    """
    gated = [f for f in novel_cbom if f.get("context") != "non-security"]
    if _CBOM_FAIL_ON == "broken":
        return [f for f in gated if f.get("classical_status") == "broken"]
    if _CBOM_FAIL_ON == "vulnerable":
        return [f for f in gated
                if f.get("classical_status") == "broken" or f.get("quantum_status") == "vulnerable"]
    return []


def main() -> int:
    t_start = time.perf_counter()
    log.info("Zagware IaC Scanner starting")

    # Detect platform
    platform: Platform | None = next(
        (p for p in _PLATFORMS if p.detected()), None
    )
    if platform is None:
        log.error(
            "No supported CI platform detected. "
            "Expected one of: GITHUB_ACTIONS=true, GITLAB_CI=true, "
            "BITBUCKET_BUILD_NUMBER, or TF_BUILD=True"
        )
        track_scan_failed("unknown", "", "no_platform_detected")
        return 1
    log.info("Platform: %s", platform.name())
    if _MIN_SEVERITY:
        below = _severities_below()
        if not below and _MIN_SEVERITY not in _SEVERITY_ORDER:
            log.error("Invalid ZAGWARE_MIN_SEVERITY='%s' — must be one of: %s",
                      _MIN_SEVERITY, ", ".join(_SEVERITY_ORDER))
            track_scan_failed(platform.name(), platform.repo(), "invalid_config")
            return 1
        log.info("Severity filter: %s and above (excluding %s)",
                 _MIN_SEVERITY, ", ".join(below) if below else "nothing")
    if _FAIL_ON_NEW:
        log.info("ZAGWARE_FAIL_ON_NEW=true — build will fail on new findings")
    if _CBOM_ENABLED:
        cbom_error = _cbom_config_error()
        if cbom_error:
            log.error("%s", cbom_error)
            track_scan_failed(platform.name(), platform.repo(), "invalid_config")
            return 1
        log.info("CBOM: enabled (beta) — ZAGWARE_CBOM_FAIL_ON=%s", _CBOM_FAIL_ON)

    # A PR context is a hard precondition: the scanner's entire output is a
    # diff of the head against the base. Checked BEFORE clone_url() or
    # base_branch(), because those are exactly what blew up differently on
    # each platform -- an empty --branch on GitHub, an unhandled KeyError on
    # GitLab/Bitbucket, and on Azure a silent fallback to the literal "main"
    # that produced a permanently green build diffing main against itself.
    # See QUAL-09.
    if not platform.is_pr_pipeline():
        log.error(
            "Not a pull/merge request pipeline — the scanner compares a PR against its "
            "base branch and has nothing to diff here. Detected platform: %s. "
            "Run it on a pull_request / merge_request trigger.", platform.name(),
        )
        track_scan_failed(platform.name(), platform.repo(), "not_a_pr_pipeline")
        return 1

    try:
        clone_url   = platform.clone_url()
        base_branch = platform.base_branch()
        head_branch = platform.head_branch()
    except KeyError as exc:
        # Name the missing variable instead of surfacing a bare KeyError.
        log.error("Required %s environment variable is not set: %s",
                  platform.name(), exc.args[0] if exc.args else exc)
        track_scan_failed(platform.name(), platform.repo(), "missing_env_var")
        return 1
    log.info("Repository: %s", clone_url.split("@", 1)[-1])  # redact credentials
    log.info("Base → %s  |  Head → %s", base_branch, head_branch)

    _has_platform = bool(os.environ.get('ZAGWARE_PLATFORM_URL')) and bool(os.environ.get('ZAGWARE_PLATFORM_TOKEN'))
    track_scan_started(
        platform.name(), platform.repo(), platform.pr_number() is not None,
        _SCA_ENABLED, _has_platform, _MIN_SEVERITY, _FAIL_ON_NEW, _SECRETS_ENABLED,
    )

    timings: dict[str, float] = {}

    with tempfile.TemporaryDirectory() as tmp:
        base_dir  = f"{tmp}/base"
        pr_dir    = f"{tmp}/pr"
        base_json = f"{tmp}/base.json"
        pr_json   = f"{tmp}/pr.json"

        # ── Clone ────────────────────────────────────────────────────────────
        t0 = time.perf_counter()
        log.info("Cloning base branch '%s'…", base_branch)
        try:
            clone_branch(clone_url, base_branch, base_dir)
        except subprocess.CalledProcessError as exc:
            log.error("Clone failed for base branch: %s", exc.stderr)
            track_scan_failed(platform.name(), platform.repo(), "clone")
            return 1

        log.info("Cloning PR branch '%s'…", head_branch)
        try:
            clone_branch(clone_url, head_branch, pr_dir)
        except subprocess.CalledProcessError:
            log.debug("Branch clone failed — attempting SHA checkout")
            try:
                clone_and_checkout_sha(clone_url, base_branch, head_branch, pr_dir)
            except subprocess.CalledProcessError as exc:
                log.error("Clone failed for PR branch/SHA: %s", exc.stderr)
                track_scan_failed(platform.name(), platform.repo(), "clone")
                return 1
        timings["clone"] = time.perf_counter() - t0

        # ── Load existing suppressions from PR branch ────────────────────────
        suppressed_ids = load_suppressions(pr_dir)

        # ── IaC scan ─────────────────────────────────────────────────────────
        t0 = time.perf_counter()
        log.info("Scanning base branch…")
        try:
            base_results = run_scan(base_dir, base_json)
        except RuntimeError as exc:
            log.error("IaC scan failed for base branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "iac_scan")
            return 1
        base_count   = count_findings(base_results.get("queries", []))
        log.info("Base: %d finding(s)", base_count)
        timings["iac_base"] = time.perf_counter() - t0

        t0 = time.perf_counter()
        log.info("Scanning PR branch…")
        try:
            pr_results = run_scan(pr_dir, pr_json)
        except RuntimeError as exc:
            log.error("IaC scan failed for PR branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "iac_scan")
            return 1
        pr_count   = count_findings(pr_results.get("queries", []))
        log.info("PR:   %d finding(s)", pr_count)
        timings["iac_head"] = time.perf_counter() - t0

        # ── Platform upload (IaC) ─────────────────────────────────────────────
        # Validated, not just read: an http:// URL would put the bearer token
        # on the wire in cleartext. A rejected URL returns "" so every
        # `if _platform_url and _platform_token` guard below skips cleanly and
        # the scan itself is unaffected. See SEC-05.
        _platform_url   = _validate_platform_url(
            os.environ.get('ZAGWARE_PLATFORM_URL', '').rstrip('/'))
        _platform_token = os.environ.get('ZAGWARE_PLATFORM_TOKEN', '')
        if _platform_url and _platform_token:
            t0 = time.perf_counter()
            upload_to_platform(
                _platform_url, _platform_token,
                platform.repo(),
                base_branch, platform.base_sha(), head_branch, platform.head_sha(),
                platform.pr_number(),
                _redact_kics_results(base_results), _redact_kics_results(pr_results),
            )
            timings["platform_upload_iac"] = time.perf_counter() - t0

        # ── SCA ──────────────────────────────────────────────────────────────
        t0 = time.perf_counter()
        try:
            base_sca = run_sca_scan(base_dir, tmp, "base")
        except ScanFailure as exc:
            log.error("SCA scan failed for base branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "sca_scan")
            return 1
        timings["sca_base"] = time.perf_counter() - t0

        t0 = time.perf_counter()
        try:
            head_sca = run_sca_scan(pr_dir, tmp, "pr")
        except ScanFailure as exc:
            log.error("SCA scan failed for PR branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "sca_scan")
            return 1
        timings["sca_head"] = time.perf_counter() - t0

        # (novel_sca computed later in the Diff section, after suppression commands resolve)

        if _platform_url and _platform_token and (base_sca is not None or head_sca is not None):
            t0 = time.perf_counter()
            upload_sca_to_platform(
                _platform_url, _platform_token,
                platform.repo(),
                base_branch, head_branch,
                platform.pr_number(),
                base_sca or [], head_sca or [],
            )
            timings["platform_upload_sca"] = time.perf_counter() - t0

        # ── Secrets (betterleaks) ───────────────────────────────────────────────
        t0 = time.perf_counter()
        try:
            base_secrets = run_secrets_scan(base_dir, tmp, "base")
        except ScanFailure as exc:
            log.error("Secrets scan failed for base branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "secrets_scan")
            return 1
        timings["secrets_base"] = time.perf_counter() - t0

        t0 = time.perf_counter()
        try:
            head_secrets = run_secrets_scan(pr_dir, tmp, "pr")
        except ScanFailure as exc:
            log.error("Secrets scan failed for PR branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "secrets_scan")
            return 1
        timings["secrets_head"] = time.perf_counter() - t0

        # Only pay for the visibility lookup (an API call on GitHub/Bitbucket/Azure)
        # when secrets scanning actually ran.
        repo_visibility = "unknown"
        if base_secrets is not None or head_secrets is not None:
            repo_visibility = platform.repo_visibility()
            if repo_visibility == "public":
                log.warning("Repository visibility: PUBLIC — leaked secrets here are immediately exposed")
            else:
                log.info("Repository visibility: %s", repo_visibility)

        # (novel_secrets computed later in the Diff section, after suppression commands resolve)

        if _platform_url and _platform_token and (base_secrets is not None or head_secrets is not None):
            t0 = time.perf_counter()
            upload_secrets_to_platform(
                _platform_url, _platform_token,
                platform.repo(),
                base_branch, head_branch,
                platform.pr_number(), repo_visibility,
                base_secrets or [], head_secrets or [],
            )
            timings["platform_upload_secrets"] = time.perf_counter() - t0

        # ── CBOM (CBOMkit-theia) ─────────────────────────────────────────────
        # Runs last: it deletes .cbomkitignore and escaping symlinks from both
        # clones (see _cbom_prepare_tree), which must not change what the
        # other engines saw.
        t0 = time.perf_counter()
        cbom_policy: dict[str, str | None] = {}
        try:
            # The PR's policy judges both branches, so a policy change never
            # shows up as a diff of its own.
            cbom_policy = load_cbom_policy(pr_dir) if _CBOM_ENABLED else {}
            base_cbom = run_cbom_scan(base_dir, tmp, "base", policy=cbom_policy)
        except ScanFailure as exc:
            log.error("CBOM scan failed for base branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "cbom_scan")
            return 1
        if base_cbom is not None:
            timings["cbom_base"] = time.perf_counter() - t0  # CBOM off: summary.json unchanged

        t0 = time.perf_counter()
        try:
            head_cbom = run_cbom_scan(pr_dir, tmp, "pr", policy=cbom_policy)
        except ScanFailure as exc:
            log.error("CBOM scan failed for PR branch: %s", exc)
            track_scan_failed(platform.name(), platform.repo(), "cbom_scan")
            return 1
        if head_cbom is not None:
            timings["cbom_head"] = time.perf_counter() - t0
        base_declined, head_declined = cbom_not_inspected("base"), cbom_not_inspected("pr")
        new_declined = cbom_new_not_inspected(base_declined, head_declined)

        if _platform_url and _platform_token and (base_cbom is not None or head_cbom is not None):
            t0 = time.perf_counter()
            upload_cbom_to_platform(
                _platform_url, _platform_token,
                platform.repo(),
                base_branch, head_branch,
                platform.pr_number(),
                base_cbom or [], head_cbom or [],
            )
            timings["platform_upload_cbom"] = time.perf_counter() - t0

        # ── Diff ─────────────────────────────────────────────────────────────
        novel     = new_findings(base_results, pr_results, suppressed_ids)
        novel_sca = new_sca_findings(base_sca, head_sca, suppressed_ids)
        novel_secrets = new_secrets_findings(base_secrets, head_secrets, suppressed_ids)
        novel_cbom = new_cbom_findings(base_cbom, head_cbom, suppressed_ids)

        # ── Check for interactive suppression commands in PR comments ────────
        # Resolve against THIS scan's novel findings (both IaC and SCA), apply,
        # then recompute novel/novel_sca so the same run reflects the result —
        # relying on the push to auto-retrigger doesn't work (GITHUB_TOKEN pushes
        # don't fire new workflow runs on GitHub).
        just_suppressed: list[tuple[str, str, str, str]] = []  # (id, reason, author, created_at)
        suppression_failure = ""  # non-empty -> surfaced in the comment (QUAL-18)
        if platform.pr_number() is not None:
            try:
                comments = _filter_authorized_comments(platform.read_pr_comments())
                commands = parse_suppression_commands(comments)
                resolved: list[tuple[str, str, str, str]] = []
                for raw_id, reason, author, created_at in commands:
                    outcome, full_id, n = resolve_suppression_id(
                        raw_id, novel, novel_sca, novel_secrets, novel_cbom)
                    if outcome == "resolved":
                        resolved.append((full_id, reason, author, created_at))
                    elif outcome == "ambiguous":
                        # Distinct from not-found: the user needs more
                        # characters, not a different id. See QUAL-17.
                        log.warning(
                            "Suppress id '%s' is ambiguous — matches %d findings; "
                            "use more characters", raw_id, n,
                        )
                    elif not any(s.startswith(raw_id) for s in suppressed_ids):
                        # Compare by PREFIX: the comment displays 16-char
                        # prefixes and tells users 6+ is enough, while
                        # suppressed_ids holds full 64-char hashes. The old
                        # `raw_id not in suppressed_ids` was therefore never
                        # true for a copy-pasted id, so an already-suppressed
                        # finding logged this warning on every run forever --
                        # 12 suppressions meant 12 spurious WARNINGs per push,
                        # burying the real ones at the same level. See QUAL-17.
                        log.warning(
                            "Suppress command '%s' doesn't match any current finding "
                            "(already fixed or a bad id)", raw_id,
                        )
                if resolved:
                    log.info("Resolved %d suppression command(s)", len(resolved))
                    outcome, detail = apply_suppression_commands(
                        pr_dir, clone_url, head_branch, resolved)
                    if outcome == "applied":
                        suppressed_ids |= {sid for sid, _, _, _ in resolved}
                        just_suppressed = resolved
                        track_suppression_applied(platform.name(), platform.repo(), len(resolved))
                        novel     = new_findings(base_results, pr_results, suppressed_ids)
                        novel_sca = new_sca_findings(base_sca, head_sca, suppressed_ids)
                        novel_secrets = new_secrets_findings(base_secrets, head_secrets, suppressed_ids)
                        novel_cbom = new_cbom_findings(base_cbom, head_cbom, suppressed_ids)
                        log.info("Applied — recomputed: %d IaC new, %d SCA new, %d Secrets new, "
                                 "%d CBOM new", count_findings(novel), len(novel_sca),
                                 len(novel_secrets), len(novel_cbom))
                    elif outcome == "failed":
                        # Surfaced in the comment below, not just the log: the
                        # requesting user is looking at the PR, and a silent
                        # failure here is indistinguishable from the feature
                        # being broken. See QUAL-18.
                        suppression_failure = detail
            except Exception as exc:
                log.warning("Failed to process suppression commands: %s", exc)

        new_count = count_findings(novel)
        log.info("New:  %d finding(s)", new_count)
        if suppressed_ids:
            log.info("Suppressed: %d finding(s) (see .zagware/suppressions.yaml)", len(suppressed_ids))
            if _platform_url and _platform_token:
                t0 = time.perf_counter()
                suppression_records = collect_suppression_records(
                    pr_dir, pr_results, head_sca, head_secrets, suppressed_ids, just_suppressed,
                    head_cbom=head_cbom,
                )
                upload_suppressions_to_platform(
                    _platform_url, _platform_token,
                    platform.repo(), platform.pr_number(),
                    suppression_records,
                )
                timings["platform_upload_suppressions"] = time.perf_counter() - t0

        comment = ""
        if suppression_failure:
            # The PR comment is the only surface the requesting user is
            # looking at. Without this the comment came back byte-identical
            # and they concluded the feature was broken. See QUAL-18.
            comment += (
                f"> ⚠️ **Could not record suppression(s)** — the push to "
                f"`{_cell(head_branch, 60)}` was rejected: {_cell(suppression_failure, 300)}\n"
                f">\n"
                f"> Grant the job `contents: write`, check branch protection, or add the "
                f"entries to `.zagware/suppressions.yaml` manually. **The suppression was "
                f"NOT saved and will not apply on future runs.**\n\n"
            )
        if just_suppressed:
            ids_str = ", ".join(f"`{sid[:16]}`" for sid, _, _, _ in just_suppressed[:5])
            comment += (
                f"> ✅ **{len(just_suppressed)} finding(s) suppressed** via `/zagware suppress` "
                f"— {ids_str} — committed to `.zagware/suppressions.yaml`\n\n"
            )
        comment += render_comment(
            base_results, pr_results, novel,
            platform.base_label(), platform.head_label(),
            collapsible=platform.supports_html_details(),
        )
        comment += render_sca_section(
            base_sca, head_sca, novel_sca,
            collapsible=platform.supports_html_details(),
        )
        comment += render_secrets_section(
            base_secrets, head_secrets, novel_secrets,
            repo_visibility,
            collapsible=platform.supports_html_details(),
        )
        comment += render_cbom_section(
            base_cbom, head_cbom, novel_cbom,
            collapsible=platform.supports_html_details(),
            suppressed=suppressed_ids, policy=cbom_policy, not_inspected=new_declined,
        )
        if platform.supports_interactive_suppression():
            comment += render_suppression_hints(
                novel, novel_sca, novel_secrets,
                collapsible=platform.supports_html_details(),
                novel_cbom=novel_cbom,
            )

        # Single attribution footer for the whole comment (not per-section) — a
        # blank line always precedes "---" here so it can never be misread as a
        # CommonMark Setext heading underline for the preceding line's text.
        comment += (
            "\n\n---\n<sub>Zagware Scanner &nbsp;·&nbsp; "
            "[zagware/zagware-scanner](https://github.com/zagware/zagware-scanner)</sub>"
        )
        # (No Bitbucket marker append here -- render_comment already emits
        # _BB_COMMENT_MARKER as the FIRST line for non-collapsible platforms,
        # so it survives the truncation below. See QUAL-05.)

        # Truncate at a LINE boundary, not mid-character-slice, and close any
        # <details> the cut left open. A blind slice landed mid-table-row and
        # usually inside a collapsed section, so the truncation note and the
        # attribution footer rendered *inside* it where a reviewer never sees
        # them -- the comment looked corrupted rather than truncated. The
        # marker is the first line and is never dropped (QUAL-05). See QUAL-28.
        comment = _truncate_comment(comment)

        # ── Save artifacts ────────────────────────────────────────────────────
        timings["total"] = time.perf_counter() - t_start
        meta = {
            "repo":        platform.repo(),
            "base_branch": base_branch,
            "head_branch": head_branch,
            "pr_number":   platform.pr_number(),
            "repo_visibility": repo_visibility,
            "iac_base_findings": base_count,
            "iac_head_findings": pr_count,
            "iac_new_findings":  count_findings(novel),
            "sca_base_findings": len(base_sca)  if base_sca  is not None else None,
            "sca_head_findings": len(head_sca)  if head_sca  is not None else None,
            "sca_new_findings":  len(novel_sca),
            "secrets_base_findings": len(base_secrets) if base_secrets is not None else None,
            "secrets_head_findings": len(head_secrets) if head_secrets is not None else None,
            "secrets_new_findings":  len(novel_secrets),
        }
        if base_cbom is not None or head_cbom is not None:
            # Only when CBOM ran, so a CBOM-off summary.json is unchanged.
            meta.update({
                "cbom_base_findings": sum(1 for f in base_cbom or [] if _cbom_is_finding(f)),
                "cbom_head_findings": sum(1 for f in head_cbom or [] if _cbom_is_finding(f)),
                "cbom_new_findings":  len(novel_cbom),
                "cbom_assets_head":   len(head_cbom or []),
                "cbom_quantum_vulnerable_head": sum(
                    1 for f in head_cbom or [] if f.get("quantum_status") == "vulnerable"),
                "cbom_not_inspected_head": len(head_declined),
                "cbom_not_inspected_new":  len(new_declined),
            })
        _write_artifacts(
            _OUTPUT_DIR, comment,
            base_results, pr_results, novel,
            base_sca, head_sca, novel_sca,
            base_secrets, head_secrets, novel_secrets,
            timings, meta,
            base_cbom=base_cbom, head_cbom=head_cbom, novel_cbom=novel_cbom,
            cbom_not_inspected={"base": base_declined, "head": head_declined, "new": new_declined},
        )

        # ── Print timing summary ──────────────────────────────────────────────
        log.info("Timings:")
        labels = {
            "clone":                "  Clone",
            "iac_base":             "  IaC base",
            "iac_head":             "  IaC head",
            "sca_base":             "  SCA base (Syft+Grype)",
            "sca_head":             "  SCA head (Syft+Grype)",
            "secrets_base":         "  Secrets base (betterleaks)",
            "secrets_head":         "  Secrets head (betterleaks)",
            "cbom_base":            "  CBOM base",
            "cbom_head":            "  CBOM head",
            "platform_upload_iac":          "  Platform upload (IaC)",
            "platform_upload_sca":          "  Platform upload (SCA)",
            "platform_upload_secrets":      "  Platform upload (Secrets)",
            "platform_upload_cbom":         "  Platform upload (CBOM)",
            "platform_upload_suppressions": "  Platform upload (Suppressions)",
            "total":                "  Total",
        }
        for key, label in labels.items():
            if key in timings:
                log.info("%s: %.1fs", label, timings[key])

        # ── Post comment ──────────────────────────────────────────────────────
        if platform.pr_number() is not None:
            try:
                platform.post_or_update_comment(comment)
            except Exception as exc:
                log.error("Failed to post comment: %s", exc)
                track_scan_failed(platform.name(), platform.repo(), "comment_post")
                return 1
        else:
            log.info("No PR detected — skipping comment post")

    # ── Fail-on-new gate (IaC + SCA + Secrets combined; CBOM is gated separately) ──
    new_total  = new_count + len(novel_sca) + len(novel_secrets)
    exit_code  = 1 if (_FAIL_ON_NEW and new_total > 0) else 0
    if exit_code:
        log.warning("Exiting 1 — %d new finding(s) (ZAGWARE_FAIL_ON_NEW=true)", new_total)
    # Public-repo secrets are always fail-worthy regardless of ZAGWARE_FAIL_ON_NEW —
    # betterleaks has no severity to gate on, so repo visibility is the priority
    # signal instead, and a leaked credential in a public repo is urgent by definition.
    # "unknown" visibility is treated the same as "public" (fail closed) unless the
    # operator explicitly opts out via ZAGWARE_ASSUME_PRIVATE — a transient API
    # error or missing permission must not silently disable this guarantee. See
    # QUAL-02. Both gates are reported independently below so an operator sees
    # every reason at once, rather than fixing the credential and then hitting
    # a second red build for IaC findings that were never mentioned — see
    # QUAL-29.
    _, reason = _secrets_public_gate(repo_visibility, bool(novel_secrets))
    if reason == "public":
        exit_code = 1
        log.warning("Exiting 1 — %d new secret(s) in a PUBLIC repository (ZAGWARE_SECRETS_FAIL_ON_PUBLIC=true)",
                     len(novel_secrets))
    elif reason == "unknown":
        exit_code = 1
        log.warning(
            "Exiting 1 — %d new secret(s) and repository visibility could not be determined; "
            "ZAGWARE_SECRETS_FAIL_ON_PUBLIC=true applies conservatively. Set ZAGWARE_ASSUME_PRIVATE=true "
            "to opt out (e.g. air-gapped installs where visibility can never be resolved).",
            len(novel_secrets))
    # CBOM never counts toward ZAGWARE_FAIL_ON_NEW while it is in beta; it
    # blocks only when the operator opts in with ZAGWARE_CBOM_FAIL_ON.
    cbom_blocking = _cbom_gate(novel_cbom)
    if cbom_blocking:
        exit_code = 1
        log.warning("Exiting 1 — %d new CBOM finding(s) match ZAGWARE_CBOM_FAIL_ON=%s",
                    len(cbom_blocking), _CBOM_FAIL_ON)

    track_scan_completed(
        platform.name(), platform.repo(), timings.get("total", 0.0),
        # iac_scanned was the literal True, making the telemetry field a
        # constant. It is only meaningfully true once run_scan has returned
        # results for both sides, which is what this expresses. See QUAL-22.
        new_count, len(novel_sca),
        (base_results is not None and pr_results is not None),
        (base_sca is not None or head_sca is not None),
        bool(suppressed_ids), exit_code,
        secrets_new=len(novel_secrets), secrets_scanned=(base_secrets is not None or head_secrets is not None),
        cbom_new=len(novel_cbom), cbom_scanned=(base_cbom is not None or head_cbom is not None),
    )

    log.info("Done.")
    return exit_code


# Exit codes:
#   0 — scan completed, nothing gated the merge
#   1 — scan completed and a policy gate fired (ZAGWARE_FAIL_ON_NEW, public-repo
#       secrets), or a handled scanner failure occurred
#   2 — the scanner itself crashed unexpectedly. Kept distinct from 1 so an
#       operator can tell "your PR has findings" from "the tool broke"; before
#       QUAL-04 an unhandled exception exited 1 via the traceback path with no
#       telemetry and no way to distinguish the two.
_EXIT_CRASH = 2

def run_local() -> int:
    """Local working-tree scan: no CI platform, no clone, no diff, no PR comment.

    Scans ZAGWARE_LOCAL_PATH (default /scan) and emits the *full* set of findings
    (not a base-vs-head diff) for the VS Code extension — or any local consumer — to
    render. Reuses the exact scan + normalization + redaction paths used in CI, so
    local results match what a PR run would report. Diffing and suppression are left
    to the consumer, which lets an interactive UI toggle them.

    Output contract: a single JSON document is written to **stdout**. All logging
    goes to stderr (see logging.basicConfig), so stdout stays clean and parseable.
    This deliberately avoids an output bind mount — writing artifacts to a
    gRPC-FUSE/virtiofs mount mid-scan proved flaky under the memory pressure of a
    full KICS run. When ZAGWARE_LOCAL_OUTPUT is set, the split iac.json / sca.json /
    secrets.json / local-summary.json files are ALSO written there, best-effort.

    Neither the IaC (redacted) nor SCA nor Secrets nor CBOM payloads carry raw secret
    values or key material, so emitting them on stdout is safe.

    CBOM keys (`engines.cbom`, `counts.cbom`, `findings.cbom`, `not_inspected.cbom`,
    and cbom.json / cbom.cdx.json under ZAGWARE_LOCAL_OUTPUT) appear only when
    ZAGWARE_CBOM_ENABLED is on, so the output of a CBOM-off run is unchanged.
    `findings.cbom` holds the risky assets; the full inventory is cbom.cdx.json.
    `not_inspected.cbom` lists the files the detectors could not inspect.

    Gated by ZAGWARE_LOCAL_SCAN=1 in _run_cli(); returns 0 on success, 1 on a fatal
    setup error (bad path). Individual engine failures are recorded per-engine in the
    result's `engines` map rather than aborting the whole scan — a broken Grype DB
    must not hide a real IaC misconfiguration.
    """
    scan_path = os.environ.get("ZAGWARE_LOCAL_PATH", "/scan")
    if not os.path.isdir(scan_path):
        log.error("ZAGWARE_LOCAL_PATH %r is not a directory", scan_path)
        return 1

    log.info("Zagware local scan starting — path=%s", scan_path)
    t_start = time.perf_counter()
    timings: dict[str, float] = {}
    engines: dict[str, str] = {}

    iac_queries: list[dict] = []
    sca_findings: list[dict] = []
    secrets_findings: list[dict] = []
    cbom_assets: list[dict] = []

    with tempfile.TemporaryDirectory() as tmp:
        # ── IaC (KICS) ───────────────────────────────────────────────────────
        if _env_bool("ZAGWARE_IAC_ENABLED", True):
            t0 = time.perf_counter()
            try:
                iac_queries = _redact_kics_results(
                    run_scan(scan_path, f"{tmp}/iac.json")
                ).get("queries", [])
                engines["iac"] = "ok"
            except RuntimeError as exc:
                log.error("Local IaC scan failed: %s", exc)
                engines["iac"] = f"error: {exc}"
            timings["iac"] = time.perf_counter() - t0
        else:
            engines["iac"] = "disabled"

        # ── SCA (Syft + Grype) ───────────────────────────────────────────────
        if _SCA_ENABLED:
            t0 = time.perf_counter()
            try:
                sca_findings = run_sca_scan(scan_path, tmp, "local") or []
                engines["sca"] = "ok"
            except Exception as exc:  # noqa: BLE001 -- isolate engine failure
                log.error("Local SCA scan failed: %s", exc)
                engines["sca"] = f"error: {exc}"
            timings["sca"] = time.perf_counter() - t0
        else:
            engines["sca"] = "disabled"

        # ── Secrets (betterleaks) ────────────────────────────────────────────
        if _SECRETS_ENABLED:
            t0 = time.perf_counter()
            try:
                secrets_findings = run_secrets_scan(scan_path, tmp, "local") or []
                engines["secrets"] = "ok"
            except Exception as exc:  # noqa: BLE001 -- isolate engine failure
                log.error("Local secrets scan failed: %s", exc)
                engines["secrets"] = f"error: {exc}"
            timings["secrets"] = time.perf_counter() - t0
        else:
            engines["secrets"] = "disabled"

        # ── CBOM (CBOMkit-theia) ─────────────────────────────────────────────
        # owned_clone=False: this is the user's own tree, so .cbomkitignore and
        # escaping symlinks are respected-and-reported / filtered, never deleted.
        if _CBOM_ENABLED:
            t0 = time.perf_counter()
            # A bad setting is this engine's error, as in CI, never a silent
            # fall-back to the defaults.
            cbom_error = _cbom_config_error()
            try:
                if cbom_error:
                    raise ScanFailure(cbom_error)
                cbom_assets = run_cbom_scan(scan_path, tmp, "local", owned_clone=False,
                                            policy=load_cbom_policy(scan_path)) or []
                engines["cbom"] = "ok"
                if (Path(scan_path) / ".cbomkitignore").is_file():
                    engines["cbom"] = "ok (scope narrowed by .cbomkitignore in the scan root)"
            except Exception as exc:  # noqa: BLE001 -- isolate engine failure
                log.error("Local CBOM scan failed: %s", exc)
                engines["cbom"] = f"error: {exc}"
            timings["cbom"] = time.perf_counter() - t0

    cbom_findings = [f for f in cbom_assets if _cbom_is_finding(f)]

    result: dict = {
        "schema": 1,
        "mode": "local",
        "scan_path": scan_path,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "engines": engines,
        "timings": {k: round(v, 3) for k, v in timings.items()},
        "counts": {
            "iac": count_findings(iac_queries),
            "sca": len(sca_findings),
            "secrets": len(secrets_findings),
        },
        "duration_s": round(time.perf_counter() - t_start, 2),
        "findings": {
            "iac": iac_queries,
            "sca": sca_findings,
            "secrets": secrets_findings,
        },
    }
    if _CBOM_ENABLED:
        result["counts"]["cbom"] = len(cbom_findings)
        result["findings"]["cbom"] = cbom_findings
        result["not_inspected"] = {"cbom": cbom_not_inspected("local")}

    # Primary contract: the complete result as one JSON document on stdout.
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
    sys.stdout.flush()

    # Best-effort split artifacts when a directory is explicitly requested.
    out_dir = os.environ.get("ZAGWARE_LOCAL_OUTPUT", "")
    if out_dir:
        _J = {"indent": 2, "ensure_ascii": False}
        try:
            d = Path(out_dir)
            d.mkdir(parents=True, exist_ok=True)
            (d / "iac.json").write_text(json.dumps({"queries": iac_queries}, **_J), encoding="utf-8")
            (d / "sca.json").write_text(json.dumps(sca_findings, **_J), encoding="utf-8")
            (d / "secrets.json").write_text(json.dumps(secrets_findings, **_J), encoding="utf-8")
            if _CBOM_ENABLED:
                (d / "cbom.json").write_text(json.dumps(cbom_findings, **_J), encoding="utf-8")
                doc = build_cbom_document(cbom_assets, {"repo": Path(scan_path).name})
                (d / "cbom.cdx.json").write_text(json.dumps(doc, **_J), encoding="utf-8")
            summary = {k: v for k, v in result.items() if k != "findings"}
            (d / "local-summary.json").write_text(json.dumps(summary, **_J), encoding="utf-8")
        except OSError as exc:
            log.warning("Could not write local artifacts to %s: %s — stdout still carries the full result", out_dir, exc)

    log.info(
        "Local scan complete in %.1fs — IaC=%d SCA=%d Secrets=%d",
        result["duration_s"], result["counts"]["iac"],
        result["counts"]["sca"], result["counts"]["secrets"],
    )
    return 0


def _run_cli() -> int:
    """Process entrypoint wrapper. Converts an unhandled exception into
    _EXIT_CRASH *and* still flushes telemetry, instead of dying on the
    traceback before telemetry_flush() ever runs. Kept as a named function
    rather than inline under `if __name__ == "__main__"` so the backstop
    itself is directly testable. See QUAL-04."""
    try:
        exit_code = run_local() if _env_bool("ZAGWARE_LOCAL_SCAN", False) else main()
    except Exception as exc:  # noqa: BLE001 -- deliberate top-level backstop
        # log.exception keeps the traceback available for debugging; the
        # difference is that the process now exits through the flush below.
        log.exception("Scanner crashed unexpectedly: %s: %s", type(exc).__name__, exc)
        try:
            track_scan_failed("unknown", "", "unhandled")
        except Exception:
            pass  # a broken telemetry path must not mask the original crash
        exit_code = _EXIT_CRASH
    telemetry_flush()  # bounded wait for in-flight telemetry — never blocks indefinitely
    return exit_code


if __name__ == "__main__":
    sys.exit(_run_cli())
