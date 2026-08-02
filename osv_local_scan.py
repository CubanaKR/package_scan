#!/usr/bin/env python3
"""osv_local_scan.py - match locally-installed dpkg packages against OSV.dev.

Reads a dpkg package list and an os-release file collected from a target,
queries OSV.dev, and prints/saves vulnerabilities ranked by fixed-status and
CVSS. See README.md for full usage, design notes, and caveats.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

try:
    from cvss import CVSS2, CVSS3, CVSS4
    HAVE_CVSS = True
except ImportError:
    HAVE_CVSS = False

API_QUERYBATCH = "https://api.osv.dev/v1/querybatch"
API_VULN = "https://api.osv.dev/v1/vulns/"
BATCH_LIMIT = 1000  # max queries per querybatch request (fixed by the OSV API)

# Kernel detection is driven primarily by the SOURCE package. linux-image /
# -headers / -tools / -modules / -libc-dev all build from source "linux" (or a
# variant), so matching on the source name catches every kernel binary
# regardless of its binary name (and avoids mis-excluding e.g. util-linux).
KERNEL_SRC_PREFIXES = (
    "linux-hwe", "linux-signed", "linux-meta", "linux-restricted",
    "linux-oem", "linux-lowlatency", "linux-aws", "linux-azure",
    "linux-gcp", "linux-oracle", "linux-kvm", "linux-raspi", "linux-riscv",
    "linux-ibm", "linux-nvidia", "linux-realtime", "linux-intel",
)
# Binary-name fallback, used only when the source package name is unknown.
KERNEL_BIN_PREFIXES = (
    "linux-image", "linux-headers", "linux-modules", "linux-tools",
    "linux-generic", "linux-cloud", "linux-libc", "linux-firmware",
)

# Fallback sort weight used when no CVSS score is available.
PRIORITY_SCORE = {
    "critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "negligible": 1.0,
}


# --------------------------------------------------------------------------- #
# Input parsing
# --------------------------------------------------------------------------- #
def parse_os_release(path, include_pro=False):
    """Read os-release and derive the OSV ecosystem string(s) to query."""
    data = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            data[key.strip()] = val.strip().strip('"').strip("'")

    os_id = data.get("ID", "").lower()
    version_id = data.get("VERSION_ID", "").strip()
    is_lts = "LTS" in data.get("VERSION", "").upper()
    id_like = data.get("ID_LIKE", "").lower()

    ecosystems = []
    if os_id == "ubuntu" or "ubuntu" in id_like:
        suffix = ":LTS" if is_lts else ""
        ecosystems.append(f"Ubuntu:{version_id}{suffix}")          # main/restricted
        if include_pro:                                            # opt-in
            ecosystems.append(f"Ubuntu:Pro:{version_id}{suffix}")  # universe / ESM
    elif os_id == "debian" or "debian" in id_like:
        ecosystems.append(f"Debian:{version_id}")

    return {
        "id": os_id, "version_id": version_id,
        "pretty": data.get("PRETTY_NAME", ""),
        "is_lts": is_lts, "ecosystems": ecosystems,
    }


def parse_pkgs(path):
    """Parse dpkg-query TSV (Package\\tVersion\\tSourcePackage) into tuples."""
    pkgs = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            cols = line.split("\t")
            binname = cols[0].strip().split(":")[0]           # drop :arch suffix
            version = cols[1].strip() if len(cols) > 1 else ""
            srcfield = cols[2].strip() if len(cols) > 2 else ""
            # ${source:Package} may carry "(version)"; keep the name only.
            srcname = srcfield.split(" ")[0] if srcfield else binname
            if not binname or not version:
                continue
            pkgs.append((binname, version, srcname))
    return pkgs


def is_kernel_pkg(binname, srcname):
    """Return True for kernel / kernel-adjacent packages (excluded from queries)."""
    if srcname:
        return srcname == "linux" or srcname.startswith(KERNEL_SRC_PREFIXES)
    return binname.startswith(KERNEL_BIN_PREFIXES)


# --------------------------------------------------------------------------- #
# HTTP (stdlib, exponential backoff)
# --------------------------------------------------------------------------- #
def _http(req, retries=3):
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError):
            if attempt == retries - 1:
                raise
            time.sleep(2 ** attempt)
    return None


def query_batch(queries):
    """Call querybatch in chunks of BATCH_LIMIT; results align with input order."""
    results = []
    for i in range(0, len(queries), BATCH_LIMIT):
        chunk = queries[i:i + BATCH_LIMIT]
        req = urllib.request.Request(
            API_QUERYBATCH,
            data=json.dumps({"queries": chunk}).encode(),
            headers={"Content-Type": "application/json"},
        )
        results.extend(_http(req).get("results", []))
    return results


def fetch_vuln(vid, cache):
    """Fetch a full vulnerability record by OSV ID (cached to avoid re-fetching)."""
    if vid in cache:
        return cache[vid]
    try:
        rec = _http(urllib.request.Request(API_VULN + vid))
    except Exception:
        rec = None
    cache[vid] = rec
    return rec


# --------------------------------------------------------------------------- #
# Field extraction
# --------------------------------------------------------------------------- #
def extract_cvss(record):
    """Return the highest CVSS base score from the severity array (V4>V3>V2)."""
    if not record:
        return None
    best = None
    for sev in record.get("severity", []):
        stype, vector = sev.get("type", ""), sev.get("score", "")
        val = None
        try:
            if stype == "CVSS_V4" and HAVE_CVSS:
                val = float(CVSS4(vector).base_score)
            elif stype == "CVSS_V3" and HAVE_CVSS:
                val = float(CVSS3(vector).base_score)
            elif stype == "CVSS_V2" and HAVE_CVSS:
                val = float(CVSS2(vector).scores()[0])
        except Exception:
            val = None
        if val is not None and (best is None or val > best):
            best = val
    return best


def extract_priority(record):
    """Return the Ubuntu priority (critical/high/medium/low/negligible)."""
    if not record:
        return None
    for sev in record.get("severity", []):
        if sev.get("type") == "Ubuntu":
            return sev.get("score", "").lower()
    return None


def has_fixed_event(record, ecosystems, srcname):
    """
    Return (True, fixed_version) if a matching affected entry has a fixed event.

    A fixed event present while the server still matched our version means
    installed < fixed, i.e. a patch we are actually missing (actionable).
    No fixed event means an unbounded introduced:0 range = deferred / unpatched
    (usually not exploitable in practice).
    """
    if not record:
        return False, None
    for aff in record.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("name", "") != srcname:
            continue
        eco = pkg.get("ecosystem", "")
        if not any(eco == e or eco.startswith(e) for e in ecosystems):
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    return True, ev["fixed"]
    return False, None


def extract_cves(record):
    """Pull real CVE IDs from aliases (Debian) + upstream (Ubuntu)."""
    if not record:
        return []
    ids = record.get("aliases", []) + record.get("upstream", [])
    return sorted({x for x in ids if x.startswith("CVE-")})


def effective_score(finding):
    """Score used for sorting/filtering: CVSS if present, else priority weight."""
    if finding["cvss"] is not None:
        return finding["cvss"]
    return PRIORITY_SCORE.get(finding["ubuntu_priority"], 0.0)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(
        description="Match a local dpkg package list against OSV.dev.")
    ap.add_argument("--pkgs", required=True,
                    help="dpkg-query TSV (Package\\tVersion\\tSourcePackage)")
    ap.add_argument("--os-release", required=True,
                    help="target's /etc/os-release file")
    ap.add_argument("--out", default=None,
                    help="output base path (no extension). "
                         "Default: osv_scan_<UTC timestamp>")
    ap.add_argument("--stdout", action="store_true",
                    help="print the report to the console instead of a file")
    ap.add_argument("--min-cvss", type=float, default=0.0,
                    help="hide findings scoring below this value")
    ap.add_argument("--include-nofix", action="store_true",
                    help="also include findings with no fixed event "
                         "(deferred / unpatched)")
    ap.add_argument("--no-kernel-skip", action="store_true",
                    help="do not exclude kernel packages from queries")
    ap.add_argument("--ubuntu-pro", action="store_true",
                    help="also query the Ubuntu Pro/ESM ecosystem "
                         "(universe + post-support main); off by default")
    args = ap.parse_args()

    def log(*a):
        print(*a, file=sys.stderr)

    osinfo = parse_os_release(args.os_release, include_pro=args.ubuntu_pro)
    if not osinfo["ecosystems"]:
        log(f"[-] Unsupported OS (ID={osinfo['id']!r}). Only Ubuntu/Debian.")
        sys.exit(1)
    log(f"[*] OS  : {osinfo['pretty'] or osinfo['id']}")
    log(f"[*] eco : {osinfo['ecosystems']}")

    pkgs = parse_pkgs(args.pkgs)
    scan_pkgs, skipped = [], 0
    for binname, version, srcname in pkgs:
        if not args.no_kernel_skip and is_kernel_pkg(binname, srcname):
            skipped += 1
            continue
        scan_pkgs.append((binname, version, srcname))
    log(f"[*] {len(pkgs)} packages, {skipped} kernel skipped "
        f"-> {len(scan_pkgs)} queried")

    queries, qmeta = [], []
    for binname, version, srcname in scan_pkgs:
        for eco in osinfo["ecosystems"]:
            queries.append({"package": {"ecosystem": eco, "name": srcname},
                            "version": version})
            qmeta.append((binname, version, srcname))

    log(f"[*] querybatch: {len(queries)} queries ...")
    results = query_batch(queries)

    vuln_cache, findings, seen, dropped_nofix = {}, [], set(), 0
    for (binname, version, srcname), res in zip(qmeta, results):
        for v in (res.get("vulns") or []):
            vid = v["id"]
            if (binname, vid) in seen:
                continue
            seen.add((binname, vid))
            rec = fetch_vuln(vid, vuln_cache)
            has_fix, fixed_ver = has_fixed_event(rec, osinfo["ecosystems"], srcname)
            # Drop no-fix findings by default (deferred/unpatched -> rarely usable).
            if not has_fix and not args.include_nofix:
                dropped_nofix += 1
                continue
            findings.append({
                "package": binname, "source": srcname, "version": version,
                "id": vid, "cves": extract_cves(rec),
                "cvss": extract_cvss(rec), "ubuntu_priority": extract_priority(rec),
                "has_fix": has_fix, "fixed_version": fixed_ver,
                "url": f"https://osv.dev/vulnerability/{vid}",
            })

    findings.sort(key=lambda f: (f["has_fix"], effective_score(f)), reverse=True)
    shown = [f for f in findings if effective_score(f) >= args.min_cvss]

    # Build the human-readable report.
    lines = []
    note = "" if args.include_nofix else f" (excluded {dropped_nofix} no-fix)"
    lines.append(f"# OSV local scan{note}")
    lines.append(f"# OS: {osinfo['pretty'] or osinfo['id']}  |  "
                 f"{len(findings)} candidates ({len(shown)} shown) "
                 f"- fixed first, CVSS desc\n")
    for f in shown:
        cvss = f"{f['cvss']:.1f}" if f["cvss"] is not None else "N/A"
        marker = "[!!]" if f["has_fix"] else "[! ]"
        fixflag = "FIX-AVAIL" if f["has_fix"] else "no-fix/deferred"
        ids = ", ".join(f["cves"]) if f["cves"] else f["id"]
        lines.append(f"{marker} CVSS {cvss:>4} | {f['ubuntu_priority'] or '-':<10} | "
                     f"{fixflag:<15} | {f['package']} {f['version']}")
        lines.append(f"       {ids}")
        lines.append(f"       {f['url']}")
    report = "\n".join(lines)

    base = args.out or ("osv_scan_"
                        + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))

    # Report goes to stdout with --stdout, otherwise to <base>.txt.
    if args.stdout:
        print(report)
    else:
        txt_path = base + ".txt"
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write(report + "\n")
        log(f"[*] report -> {txt_path}")

    # JSON backup is always written.
    json_path = base + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "generated": datetime.now(timezone.utc).isoformat(),
            "os": osinfo,
            "kernel_skipped": skipped,
            "queried_packages": len(scan_pkgs),
            "nofix_excluded": (0 if args.include_nofix else dropped_nofix),
            "include_nofix": args.include_nofix,
            "have_cvss_lib": HAVE_CVSS,
            "findings": findings,
        }, f, ensure_ascii=False, indent=2)
    log(f"[*] JSON backup -> {json_path}")
    if not HAVE_CVSS:
        log("[i] install `cvss` (pip install cvss) to enable CVSS-based sorting.")


if __name__ == "__main__":
    main()