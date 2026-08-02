#!/bin/sh
# collect_linux.sh - gather installed-package and OS data on a target host and save it to file

pkgs_file="pkgs.tsv"
osr_file="os-release.txt"

# --- OS release ---------------------------------------------------------------
if [ -r /etc/os-release ]; then
    cat /etc/os-release > "$osr_file"
    echo "[*] os-release -> $osr_file" >&2
elif cat /etc/*-release > "$osr_file" 2>/dev/null; then
    echo "[!] /etc/os-release missing; wrote /etc/*-release -> $osr_file" >&2
    echo "    (verify it contains ID= and VERSION_ID= lines)" >&2
else
    echo "[-] no release file found under /etc" >&2
fi

# --- installed packages (dpkg) ------------------------------------------------
if command -v dpkg-query >/dev/null 2>&1; then
    # \t and \n are interpreted by dpkg-query's -f formatter.
    dpkg-query -W -f='${Package}\t${Version}\t${source:Package}\n' \
        > "$pkgs_file" 2>/dev/null
    n="$(wc -l < "$pkgs_file" 2>/dev/null | tr -d ' ' || echo 0)"
    echo "[*] dpkg packages ($n) -> $pkgs_file" >&2
else
    echo "[-] dpkg-query not found: this is not a Debian/Ubuntu system." >&2
    echo "    osv_local_scan.py currently expects dpkg output; nothing written." >&2
fi

echo "[*] done. transfer $pkgs_file and $osr_file off-host, then run osv_local_scan.py." >&2