#!/usr/bin/env python3
"""Download a sample of SHRINCSnet blocks (raw block + prevouts of every
input) from the public Esplora API, to re-check them with shorproof:

    python3 scripts/fetch_shrincsnet_sample.py sample.json
    cargo run --release --example verify_blocks -- sample.json shrincsnet

Picks, about every 200 blocks from the tip down, the busiest block that
holds at most 700 transactions, up to ~6000 transactions in total.
Standard library only; the server's data is treated as untrusted input.
"""
import json
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

API = "https://mempool.shrincsnet.com/api"


def get(path, raw=False, binary=False):
    for attempt in range(4):
        try:
            with urllib.request.urlopen(API + path, timeout=20) as r:
                data = r.read()
                return data if binary else (data.decode() if raw else json.loads(data))
        except Exception:
            time.sleep(1 + attempt)
    raise RuntimeError(f"request failed: {path}")


def main(out_path):
    pool = ThreadPoolExecutor(6)
    tip = int(get("/blocks/tip/height", raw=True))
    chosen = []
    for h in range(tip, 0, -200):
        page = [b for b in get(f"/blocks/{h}") if 1 < b["tx_count"] <= 700]
        if page:
            chosen.append(max(page, key=lambda b: b["tx_count"]))
    budget, picked = 6000, []
    for b in chosen:
        if b["tx_count"] <= budget:
            budget -= b["tx_count"]
            picked.append(b)
    blocks = []
    for b in picked:
        raw = get(f"/block/{b['id']}/raw", binary=True).hex()
        pages = list(pool.map(lambda s: get(f"/block/{b['id']}/txs/{s}"), range(0, b["tx_count"], 25)))
        prevouts = {}
        for tx in (t for p in pages for t in p):
            vins = [v for v in tx["vin"] if not v.get("is_coinbase")]
            if vins and all(v.get("prevout") for v in vins):
                prevouts[tx["txid"]] = [
                    {"value": v["prevout"]["value"], "spk": v["prevout"]["scriptpubkey"]} for v in vins
                ]
        blocks.append({"height": b["height"], "hash": b["id"], "raw": raw, "prevouts": prevouts})
        print(f"block {b['height']}: {b['tx_count']} txs", flush=True)
    doc = {"tip": tip, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "blocks": blocks}
    with open(out_path, "w") as f:
        json.dump(doc, f)
    print(f"tip {tip}, {len(blocks)} blocks, {sum(len(b['prevouts']) for b in blocks)} transactions -> {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
