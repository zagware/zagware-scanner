#!/usr/bin/env python3
"""Real-world validation harness for the CBOM engine.

Fetches every repository in tests/realworld/corpus.json at its pinned commit,
runs scanner.run_cbom_scan on it, and compares every reported asset with the
hand-written labels in tests/realworld/labels/<name>.json.

    python3 tools/cbom_realworld.py [--src DIR] [--cache DIR] [--repos a,b]
                                    [--check] [--json OUT] [--stub-unlabelled]

Each repository is scanned in a fresh child process: the scanner reads
ZAGWARE_CBOM_ENABLED and ZAGWARE_EXCLUDE_PATHS at import time, and every repo
has its own `exclude` list. See tests/realworld/README.md.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS = REPO_ROOT / "tests" / "realworld" / "corpus.json"
LABELS_DIR = REPO_ROOT / "tests" / "realworld" / "labels"
DEFAULT_CACHE = Path.home() / ".cache" / "zagware-cbom-realworld"
CORRECT = ("tp", "tp-nonsecurity")
LABELS = ("tp", "tp-nonsecurity", "fp")
SEVERITIES = ("critical", "high", "medium", "low", "info")


def asset_key(f: dict) -> str:
    return f"{f['file_path']}|{f['asset_type']}|{f['asset_name']}"


# ── fetch ────────────────────────────────────────────────────────────────────

def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


def fetch(repo: dict, cache: Path) -> Path:
    """Shallow checkout of repo['url'] at repo['commit'] under *cache*; reused
    when the checkout is already at that commit."""
    dest = cache / repo["name"]
    if (dest / ".git").is_dir():
        try:
            if _git(dest, "rev-parse", "HEAD") == repo["commit"]:
                return dest
        except subprocess.CalledProcessError:
            pass
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    _git(dest, "init", "-q")
    _git(dest, "remote", "add", "origin", repo["url"])
    _git(dest, "fetch", "-q", "--depth", "1", "origin", repo["commit"])
    _git(dest, "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD")
    return dest


# ── scan (child process) ─────────────────────────────────────────────────────


def scan_one(src: str, path: str, sbom: bool) -> dict:
    """Runs inside the child: env is already set by the parent."""
    sys.path.insert(0, src)
    import scanner  # noqa: PLC0415 -- env must be set before import

    with tempfile.TemporaryDirectory(prefix="cbom-rw-") as tmp:
        if sbom and shutil.which("syft"):
            subprocess.run(["syft", "scan", f"dir:{path}", "-q",
                            "-o", f"syft-json={Path(tmp) / 'sbom_realworld.json'}"],
                           check=True, capture_output=True)
        t0 = time.monotonic()
        findings = scanner.run_cbom_scan(path, tmp, "realworld", owned_clone=False)
        seconds = time.monotonic() - t0
    return {"findings": findings or [], "seconds": round(seconds, 2),
            # Scanners before 3.9.1 have no cbom_not_inspected: None = unknown.
            "not_inspected": (scanner.cbom_not_inspected("realworld")
                              if hasattr(scanner, "cbom_not_inspected") else None)}


def run_scan(repo: dict, path: Path, src: Path) -> dict:
    env = dict(os.environ)
    env["ZAGWARE_CBOM_ENABLED"] = "true"
    env["ZAGWARE_EXCLUDE_PATHS"] = ",".join([".git", *repo.get("exclude", [])])
    env.setdefault("_ZAGWARE_THEIA_BIN", "/usr/local/bin/cbomkit-theia")
    env.setdefault("_ZAGWARE_CRYPTOSCAN_GO_BIN", "/usr/local/bin/zagware-cryptoscan-go")
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as out:
        out_path = out.name
    try:
        subprocess.run([sys.executable, __file__, "--_scan-one", str(path),
                        "--src", str(src), "--_out", out_path]
                       + (["--_sbom"] if repo.get("sbom") else []),
                       env=env, check=True)
        return json.loads(Path(out_path).read_text())
    finally:
        os.unlink(out_path)


# ── compare ──────────────────────────────────────────────────────────────────

def load_labels(name: str) -> dict:
    p = LABELS_DIR / f"{name}.json"
    if not p.is_file():
        return {"repo": name, "assets": {}, "must_find": [], "known_misses": []}
    return json.loads(p.read_text())


def evaluate(findings: list[dict], labels: dict) -> dict:
    """Pure comparison of a scan with its labels (unit-tested)."""
    reported = {}
    for f in findings:
        reported.setdefault(asset_key(f), f)
    assets = labels.get("assets", {})
    counts = Counter()
    unlabelled, fps = [], []
    for key in sorted(reported):
        lab = assets.get(key, {}).get("label")
        if lab in LABELS:
            counts[lab] += 1
            if lab == "fp":
                fps.append(key)
        else:
            unlabelled.append(key)
    severities = Counter((f.get("severity") or "inventory").lower() for f in findings)
    # tp-nonsecurity assets the context heuristic did not lower: still shown above INFO.
    loud = {asset_key(f) for f in findings
            if (f.get("severity") or "info").lower() != "info"
            and assets.get(asset_key(f), {}).get("label") == "tp-nonsecurity"}
    missing = [k for k in labels.get("must_find", []) if k not in reported]
    vanished = sorted(k for k, v in assets.items()
                      if v.get("label") == "tp" and k not in reported and k not in missing)
    labelled = sum(counts[x] for x in LABELS)
    return {
        "assets": len(reported),
        "findings": sum(1 for f in findings if f.get("severity")),
        "severities": dict(severities),
        "tp": counts["tp"], "tp-nonsecurity": counts["tp-nonsecurity"], "fp": counts["fp"],
        "labelled": labelled,
        "unlabelled": unlabelled, "fps": fps,
        "missing_must_find": missing, "vanished_tp": vanished,
        "noise_above_info": len(loud),
    }


def totals(results: list[dict]) -> dict:
    t = Counter()
    for r in results:
        for k in ("assets", "findings", "tp", "tp-nonsecurity", "fp", "labelled", "noise_above_info"):
            t[k] += r[k]
        t["unlabelled"] += len(r["unlabelled"])
        t["missing_must_find"] += len(r["missing_must_find"])
        t["vanished_tp"] += len(r["vanished_tp"])
    lab = t["labelled"]
    out = dict(t)
    out["precision"] = round((t["tp"] + t["tp-nonsecurity"]) / lab, 4) if lab else 1.0
    out["fp_rate"] = round(t["fp"] / lab, 4) if lab else 0.0
    out["noise_rate"] = round(t["tp-nonsecurity"] / lab, 4) if lab else 0.0
    return out


def check_failures(results: list[dict], tot: dict, max_fp_rate: float) -> list[str]:
    problems = []
    for r in results:
        n = r["repo"]
        problems += [f"{n}: unlabelled {k}" for k in r["unlabelled"]]
        problems += [f"{n}: must_find not reported {k}" for k in r["missing_must_find"]]
        problems += [f"{n}: labelled tp disappeared {k}" for k in r["vanished_tp"]]
    if tot["fp_rate"] > max_fp_rate:
        problems.append(f"fp rate {tot['fp_rate']:.2%} > max {max_fp_rate:.2%}")
    return problems


def stub_unlabelled(repo: dict, labels: dict, unlabelled: list[str]) -> None:
    if not unlabelled:
        return
    labels.setdefault("repo", repo["name"])
    labels["commit"] = repo["commit"]
    assets = labels.setdefault("assets", {})
    for k in unlabelled:
        assets.setdefault(k, {"label": "?", "note": ""})
    labels.setdefault("must_find", [])
    labels.setdefault("known_misses", [])
    labels["assets"] = dict(sorted(assets.items()))
    LABELS_DIR.mkdir(parents=True, exist_ok=True)
    (LABELS_DIR / f"{repo['name']}.json").write_text(json.dumps(labels, indent=2) + "\n")


# ── report ───────────────────────────────────────────────────────────────────

def _pct(a: int, b: int) -> str:
    return f"{a / b:.1%}" if b else "-"


def print_report(results: list[dict], tot: dict) -> None:
    hdr = (f"{'repo':<22}{'assets':>7}{'find':>6}{'tp':>5}{'tpns':>5}{'ns>i':>5}{'fp':>4}{'unl':>5}{'miss':>5}"
           f"{'prec':>8}{'noise':>7}{'secs':>8}")
    print(hdr)
    print("-" * len(hdr))
    for r in results:
        print(f"{r['repo']:<22}{r['assets']:>7}{r['findings']:>6}{r['tp']:>5}{r['tp-nonsecurity']:>5}"
              f"{r['noise_above_info']:>5}"
              f"{r['fp']:>4}{len(r['unlabelled']):>5}{len(r['missing_must_find']):>5}"
              f"{_pct(r['tp'] + r['tp-nonsecurity'], r['labelled']):>8}"
              f"{_pct(r['tp-nonsecurity'], r['labelled']):>7}{r['seconds']:>8.1f}")
        sev = ", ".join(f"{s}={r['severities'][s]}" for s in (*SEVERITIES, "inventory")
                        if r["severities"].get(s))
        if sev:
            print(f"    severities: {sev}")
        if r["not_inspected"] is not None:
            print(f"    not inspected: {len(r['not_inspected'])} file(s)")
            for n in r["not_inspected"]:
                print(f"      {n['file_path']}: {n['reason']} ({n['detector']})")
        for k in r["fps"]:
            print(f"    fp: {k}")
        for k in r["missing_must_find"]:
            print(f"    MISSING must_find: {k}")
        for k in r["vanished_tp"]:
            print(f"    VANISHED tp: {k}")
        for k in r["unlabelled"]:
            print(f"    unlabelled: {k}")
    print("-" * len(hdr))
    print(f"total: assets={tot['assets']} findings={tot['findings']} tp={tot['tp']} "
          f"tp-nonsecurity={tot['tp-nonsecurity']} fp={tot['fp']} unlabelled={tot['unlabelled']} "
          f"precision={tot['precision']:.2%} fp_rate={tot['fp_rate']:.2%} noise={tot['noise_rate']:.2%} "
          f"noise_above_info={tot['noise_above_info']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--src", default=str(REPO_ROOT / "src"))
    ap.add_argument("--cache", default=str(DEFAULT_CACHE))
    ap.add_argument("--repos", help="comma-separated subset of corpus names")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--json", dest="json_out")
    ap.add_argument("--stub-unlabelled", action="store_true")
    ap.add_argument("--_scan-one", dest="scan_one", help=argparse.SUPPRESS)
    ap.add_argument("--_out", dest="out", help=argparse.SUPPRESS)
    ap.add_argument("--_sbom", dest="sbom", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    if args.scan_one:
        Path(args.out).write_text(json.dumps(scan_one(args.src, args.scan_one, args.sbom)))
        return 0

    corpus = json.loads(CORPUS.read_text())
    repos = corpus["repos"]
    if args.repos:
        wanted = set(args.repos.split(","))
        unknown = wanted - {r["name"] for r in repos}
        if unknown:
            ap.error(f"unknown repos: {', '.join(sorted(unknown))}")
        repos = [r for r in repos if r["name"] in wanted]
    cache = Path(args.cache)
    src = Path(args.src).resolve()

    results, errors = [], []
    for repo in repos:
        print(f"== {repo['name']} @ {repo['commit'][:12]}", file=sys.stderr, flush=True)
        try:
            path = fetch(repo, cache)
            scan = run_scan(repo, path, src)
        except subprocess.CalledProcessError as exc:
            # A failed scan is never an empty inventory: report it, keep going.
            errors.append(f"{repo['name']}: fetch or scan failed ({exc})")
            continue
        labels = load_labels(repo["name"])
        if labels.get("commit") and labels["commit"] != repo["commit"]:
            print(f"warning: {repo['name']} labels are for {labels['commit'][:12]}, "
                  f"corpus pins {repo['commit'][:12]}", file=sys.stderr)
        r = {"repo": repo["name"], "commit": repo["commit"], "seconds": scan["seconds"],
             "not_inspected": scan["not_inspected"], **evaluate(scan["findings"], labels)}
        if args.stub_unlabelled:
            stub_unlabelled(repo, labels, r["unlabelled"])
        results.append(r)

    tot = totals(results)
    print_report(results, tot)
    for e in errors:
        print(f"ERROR: {e}")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps({"repos": results, "errors": errors, "totals": tot}, indent=2) + "\n")
    if args.check:
        problems = errors + check_failures(results, tot, corpus.get("max_fp_rate", 0.05))
        for p in problems:
            print(f"CHECK FAILED: {p}", file=sys.stderr)
        return 1 if problems else 0
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
