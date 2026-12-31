"""Kalibrasi harian bobot sinyal dari sesi berlabel.

Masukan (JSONL): {"label": "attacker"|"normal", "source": "<ip>", "signals": ["scanner", ...]}
Keluaran: berkas parameter berversi yang dibaca daemon.
"""
import json
import os
import sys
from collections import Counter

BOUNDS = {"canary": (60, 100), "decoy_path": (20, 60), "ssh_login": (20, 60), "scanner": (10, 45),
          "headless": (5, 30), "burst_404": (5, 30), "rate_limit": (5, 30)}
DEFAULTS = {"version": 0, "canary": 80, "decoy_path": 40, "ssh_login": 40, "scanner": 30, "headless": 20,
            "burst_404": 20, "rate_limit": 20, "slow_at": 30, "divert_at": 60, "block_at": 100}
MAX_STEP = 0.10       # perubahan maksimal per hari
PER_SOURCE = 5        # anti peracunan
MIN_SAMPLES = 20


def calibrate(params, sessions):
    used, per_source, total = [], Counter(), Counter()
    for s in sessions:
        if s.get("label") not in ("attacker", "normal"):
            continue
        if per_source[s["source"]] >= PER_SOURCE:
            continue
        per_source[s["source"]] += 1
        used.append(s)
    new = dict(params)
    for name, (low, high) in BOUNDS.items():
        total.clear()
        for s in used:
            if name in s["signals"]:
                total[s["label"]] += 1
        n = total["attacker"] + total["normal"]
        # Tanpa contoh normal, presisi selalu 100% dan bobot hanya bisa naik.
        if n < MIN_SAMPLES or not any(s["label"] == "normal" for s in used):
            continue
        precision = total["attacker"] / n
        direction = 1 if precision > 0.95 else -1 if precision < 0.80 else 0
        step = max(1, int(params[name] * MAX_STEP))
        new[name] = min(high, max(low, params[name] + direction * step))
    if new != params:
        new["version"] = params["version"] + 1
    return new


def main(labels_path, params_path):
    try:
        with open(params_path) as f:
            params = {**DEFAULTS, **json.load(f)}
    except FileNotFoundError:
        params = dict(DEFAULTS)
    with open(labels_path) as f:
        sessions = [json.loads(line) for line in f if line.strip()]
    new = calibrate(params, sessions)
    if new == params:
        return
    if os.path.exists(params_path):  # simpan versi lama untuk rollback
        with open(params_path) as src, open(params_path + ".prev", "w") as dst:
            dst.write(src.read())
    with open(params_path + ".tmp", "w") as f:
        json.dump(new, f)
    os.replace(params_path + ".tmp", params_path)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
