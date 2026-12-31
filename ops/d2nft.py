#!/usr/bin/env python3
"""Pembantu nftables: satu-satunya bagian D2 yang boleh mengubah firewall.

Membaca daftar dari daemon (tidak dipercaya) lalu menyamakan isi set nftables.
Hanya port web yang ditutup, jadi SSH tidak pernah ikut terkunci.
"""
import ipaddress
import json
import os
import subprocess
import sys
import time

BLOCKFILE = os.environ.get("D2_BLOCKFILE", "/var/lib/d2/block.json")
MAX_TTL = 86400
MAX_ENTRIES = 4096
PORTS = "{ 80, 443 }"


def never_block():
    nets = []
    for item in os.environ.get("D2_NEVER_BLOCK", "").split(","):
        if item.strip():
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
    return nets


def valid(entries, now, never):
    """(versi, ip, ttl) yang lolos pemeriksaan."""
    out = {}
    for e in entries[:MAX_ENTRIES]:
        try:
            ip = ipaddress.ip_address(e["ip"])
            ttl = min(int(e["until"] - now), MAX_TTL)
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        if ttl <= 0 or not ip.is_global or ip.is_multicast or getattr(ip, "scope_id", None):
            continue
        if any(ip in net for net in never):
            continue
        out[ip] = ttl
    return [(ip.version, str(ip), ttl) for ip, ttl in out.items()]


def ruleset(items):
    """Satu transaksi nft: buat bila belum ada, kosongkan, isi ulang."""
    lines = [
        "table inet d2 {",
        "  set blocked4 { type ipv4_addr; flags timeout; }",
        "  set blocked6 { type ipv6_addr; flags timeout; }",
        "  chain input { type filter hook input priority -5; policy accept; }",
        "}",
        "flush chain inet d2 input",
        f"add rule inet d2 input ip saddr @blocked4 tcp dport {PORTS} drop",
        f"add rule inet d2 input ip6 saddr @blocked6 tcp dport {PORTS} drop",
        "flush set inet d2 blocked4",
        "flush set inet d2 blocked6",
    ]
    for version, ip, ttl in items:
        lines.append(f"add element inet d2 blocked{version} {{ {ip} timeout {ttl}s }}")
    return "\n".join(lines) + "\n"


def sync(never):
    try:
        with open(BLOCKFILE, "rb") as f:
            entries = json.loads(f.read(1 << 20))
        if not isinstance(entries, list):
            return
    except FileNotFoundError:
        entries = []
    subprocess.run(["nft", "-f", "-"], input=ruleset(valid(entries, time.time(), never)),
                   text=True, check=True, timeout=10)


def main():
    never = never_block()  # salah tulis harus gagal saat start, bukan diam
    last = object()
    while True:
        try:
            mtime = os.stat(BLOCKFILE).st_mtime_ns
        except FileNotFoundError:
            mtime = None
        if mtime != last:
            try:
                sync(never)
                last = mtime
            except Exception as e:
                print(f"sinkron nftables gagal: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
        if "--once" in sys.argv:
            return
        time.sleep(2)


if __name__ == "__main__":
    main()
