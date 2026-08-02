# osv-local-scan

Match the packages installed on a Linux target against [OSV.dev](https://osv.dev)
and get a CVE list ranked by **fixed-status** and **CVSS**. Built for offline
post-exploitation triage (CTF / OSCP style): collect on the target with no
dependencies, match on your own machine.

The design splits the work in two: the **target only runs native commands**
(`dpkg-query`, `cat /etc/os-release`), and all OSV matching happens on your
attacker box, which is where network access and Python live.

---

## Files

| File | Runs on | Purpose |
|------|---------|---------|
| `collect_linux.sh` | target | Dump installed packages + OS info to files. Writes files only; you transfer them off-host. |
| `osv_local_scan.py` | your machine | Query OSV.dev with the collected data and produce a ranked report + JSON. |

---

## Usage

### 1. Collect on the target

```sh
sh collect_linux.sh
```

Writes to the current directory:

- `pkgs.tsv` — `Package<TAB>Version<TAB>SourcePackage` (from `dpkg-query`)
- `os-release.txt` — copy of `/etc/os-release`

Transfer those two files off the host yourself (scp, http, clipboard, whatever
fits). Tip: for kernel privilege escalation, also grab `uname -a` separately and
feed it to a kernel-exploit suggester (e.g. linux-exploit-suggester) — the OSV
scanner deliberately skips the kernel (see caveats).

### 2. Match on your machine

```sh
pip install cvss        # optional, enables CVSS-based sorting
python3 osv_local_scan.py --pkgs pkgs.tsv --os-release os-release.txt
```

Default writes `osv_scan_<UTC>.txt` (report) and `osv_scan_<UTC>.json` (backup).

### Options

| Flag | Effect |
|------|--------|
| `--stdout` | Print the report to the console instead of a `.txt` file. JSON backup is still written. |
| `--min-cvss N` | Hide findings scoring below `N`. |
| `--include-nofix` | Also include findings with no `fixed` event (deferred / unpatched). Excluded by default. |
| `--ubuntu-pro` | Also query the Ubuntu Pro/ESM ecosystem (universe + post-support main). Off by default. |
| `--no-kernel-skip` | Do not exclude kernel packages. |
| `--out BASE` | Output base path without extension (script appends `.txt` / `.json`). |

---

## How it works

1. **OS detection.** `os-release` gives `ID` / `VERSION_ID` / LTS flag, which map
   to the OSV ecosystem string. Ubuntu is queried under `Ubuntu:XX.YY:LTS` by
   default (add `--ubuntu-pro` for `Ubuntu:Pro:XX.YY:LTS` too); Debian under
   `Debian:NN`.
2. **Kernel exclusion.** Kernel packages are dropped before querying (see below).
3. **Batch query.** Packages are matched by **source package name** via
   `/v1/querybatch` (up to 1000 queries per request). The server does the
   ecosystem-specific version-range comparison, so no version logic is needed here.
4. **Enrichment.** Each hit ID is fetched once from `/v1/vulns/{id}` to read its
   CVSS score, Ubuntu priority, and whether a `fixed` event exists.
5. **Ranking.** Findings are sorted by `(has_fix, CVSS)` descending, so
   actionable + high-severity items surface first.

---

## Design notes & caveats

**Kernel packages are excluded.** `linux-image`, `-headers`, `-tools`,
`-modules`, `-libc-dev` all build from the source package `linux`, so naive
version→CVE matching attributes the *entire* kernel CVE backlog to each of them
(hundreds of hits, mostly `introduced:0` unbounded ranges). The exclusion keys on
the **source package** name, which catches every kernel binary while leaving
`util-linux` and friends alone. For kernel privesc, grab `uname -a` from the
target and use a dedicated kernel-exploit suggester (e.g.
linux-exploit-suggester) instead.

**No-fix findings are dropped by default.** In OSV's Ubuntu data a missing
`fixed` event means an unbounded `introduced:0` range — status `deferred` /
`ignored` / `needs-triage`, i.e. real but usually not exploitable and without a
public exploit. CTF/OSCP intended paths almost always correspond to a *released*
fix (so a `fixed` event exists). Use `--include-nofix` if you specifically want
the deferred set. Note this filters output noise, not API calls: `fixed` status
is only known after fetching the full record.

**Ubuntu Pro is not queried by default.** The two ecosystems cover different
repositories, not one being a superset:

- `Ubuntu:XX.YY:LTS` (default) ≈ **main/restricted** (base system: openssh,
  systemd, sudo, glibc, polkit, snapd, util-linux …) — the bulk of local-privesc
  surface.
- `Ubuntu:Pro:XX.YY:LTS` (`--ubuntu-pro`) ≈ **universe** (esm-apps) + main after
  standard support ends (esm-infra) — application/library layer.

The default (base LTS only) covers the packages that matter for local privesc.
Enable `--ubuntu-pro` when you want full coverage including universe apps and
libraries; the cost is just 2× query items, well under the 1000 cap.

A subtlety worth knowing: a `fixed` version in the **Pro** ecosystem is delivered
only through ESM/Pro. On a target *without* a Pro subscription (typical for CTF
boxes), that universe package is likely still vulnerable regardless of the listed
fix — so when you do enable `--ubuntu-pro`, its findings can be higher-signal on
unsubscribed hosts.

**CVE IDs.** Ubuntu records are `UBUNTU-CVE-…` / `USN-…` / `LSN-…`; the real CVE
lives in the `upstream` field. Debian records carry the CVE in `aliases`. The
scanner reads both.

---

## Requirements

- Target: POSIX `sh` + `dpkg-query` (any Debian/Ubuntu system).
- Your machine: Python 3. The `cvss` package is optional — without it, sorting
  falls back to Ubuntu priority (critical > high > …).

## Scope

Currently Debian/Ubuntu (dpkg) only. The OSV API itself is ecosystem-agnostic, so
adding PyPI (`pip`), npm, etc. is a matter of adding parsers that emit the correct
`(ecosystem, name, version)` tuples — the query/rank/output pipeline is unchanged.

## Credits

Vulnerability data comes from [OSV.dev](https://osv.dev), queried live through its
public API at runtime (no data is bundled or redistributed by this tool). OSV data
is licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/);
individual advisory records carry the license of their upstream source (e.g. GitHub
Security Advisories, the Ubuntu/Debian security trackers). The OSV.dev project and
tooling are Apache-2.0.

OSV.dev is a free, unauthenticated service — for heavy or repeated scanning, prefer
the offline data dumps (`gs://osv-vulnerabilities`) over hammering the live API.