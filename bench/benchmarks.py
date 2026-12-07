"""Étape E : évaluation expérimentale.

Mesure, pour ECDSA/secp256k1 et Ed25519 :
  - temps de génération de clé publique, de signature et de vérification ;
  - tailles des clés, des signatures, des transactions et des en-têtes de bloc ;
  - débit de validation d'un bloc (transactions par seconde) pour des blocs 100 % ECDSA,
    100 % Ed25519 et mixtes.
Chaque schéma est mesuré dans NOTRE implémentation from scratch et dans la bibliothèque de
référence (OpenSSL via `cryptography`, si installée).

Usage :  python3 -m bench.benchmarks [--quick] [--out bench/results]
Écrit results.json, results.csv, RESULTS.md et (si matplotlib est installé) des graphiques PNG.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import sys
import time
from time import perf_counter_ns

from blockchain.block import Block, BlockHeader, mine_header
from blockchain.chain import State, make_genesis, validate_block
from blockchain.merkle import merkle_root
from blockchain.transaction import Transaction
from sigcrypto.scheme import SCHEMES
from sigcrypto.weierstrass import secp256k1

try:
    from sigcrypto.reference import ReferenceEcdsaSecp256k1, ReferenceEd25519
    HAVE_REF = True
except ImportError:                                   # bibliothèque `cryptography` absente
    HAVE_REF = False

NAMES = ("ecdsa-secp256k1", "ed25519")
MESSAGE_LEN = 100                                      # taille d'un message typique (octets)
DIFFICULTY = 1                                         # le minage n'est pas mesuré ici


# ------------------------------------------------------------------ outils de mesure
def timeit(fn, iters: int, warmup: int = 3) -> dict:
    """Appelle fn(i) `iters` fois ; renvoie des statistiques en millisecondes."""
    for i in range(warmup):
        fn(i)
    samples = []
    for i in range(iters):
        t0 = perf_counter_ns()
        fn(i)
        samples.append((perf_counter_ns() - t0) / 1e6)
    samples.sort()
    med = statistics.median(samples)
    return {"iters": iters, "median_ms": med, "mean_ms": statistics.fmean(samples),
            "stdev_ms": statistics.stdev(samples) if iters > 1 else 0.0,
            "p95_ms": samples[min(len(samples) - 1, int(0.95 * len(samples)))],
            "ops_per_s": 1000.0 / med}


def implementations() -> dict:
    impls = {name: SCHEMES[name] for name in NAMES}
    if HAVE_REF:
        impls["ecdsa-secp256k1-ref"] = ReferenceEcdsaSecp256k1()
        impls["ed25519-ref"] = ReferenceEd25519()
    return impls


# ------------------------------------------------------------------ opérations
def bench_operations(iters_scratch: int, iters_ref: int, pool: int = 16) -> list[dict]:
    rows = []
    for name, scheme in implementations().items():
        is_ref = name.endswith("-ref")
        iters = iters_ref if is_ref else iters_scratch
        keys = [scheme.keygen() for _ in range(pool)]
        msgs = [(b"m%06d" % i) * (MESSAGE_LEN // 7 + 1) for i in range(pool)]
        msgs = [m[:MESSAGE_LEN] for m in msgs]
        sigs = [scheme.sign(keys[i][0], msgs[i]) for i in range(pool)]

        ops = {
            "keygen": lambda i: scheme.public_key(keys[i % pool][0]),
            "sign": lambda i: scheme.sign(keys[i % pool][0], msgs[i % pool]),
            "verify": lambda i: scheme.verify(keys[i % pool][1], msgs[i % pool], sigs[i % pool]),
        }
        for op, fn in ops.items():
            rows.append({"scheme": name.removesuffix("-ref"), "impl": "OpenSSL" if is_ref else "from scratch",
                         "op": op, **timeit(fn, iters)})

    # secp256k1 en coordonnées affines : montre le gain des coordonnées jacobiennes (une seule
    # inversion modulaire au lieu d'une par addition).
    d = [int.from_bytes(k[0], "big") for k in (SCHEMES["ecdsa-secp256k1"].keygen() for _ in range(pool))]
    rows.append({"scheme": "ecdsa-secp256k1", "impl": "from scratch (affine)", "op": "keygen",
                 **timeit(lambda i: secp256k1.mul_affine(d[i % pool], secp256k1.G), max(10, iters_scratch // 4))})
    return rows


# ------------------------------------------------------------------ tailles
def measure_sizes() -> list[dict]:
    rows = []
    recipient = SCHEMES["ed25519"].keygen()[1]
    genesis = make_genesis(DIFFICULTY)
    for name in NAMES:
        s = SCHEMES[name]
        sk, pk = s.keygen()
        sig = s.sign(sk, b"x" * MESSAGE_LEN)
        tx = Transaction.create(name, sk, recipient, 1, 1)
        rows.append({"scheme": name, "private_key": len(sk), "public_key": len(pk), "signature": len(sig),
                     "tx_binary": len(tx.serialize()), "tx_json": len(json.dumps(tx.to_dict()))})
    rows.append({"scheme": "(en-tête de bloc)", "block_header": len(genesis.header.serialize())})
    return rows


# ------------------------------------------------------------------ débit de validation d'un bloc
def _tx_pool(name: str, n: int, recipient: bytes):
    s = SCHEMES[name]
    out = []
    for _ in range(n):
        sk, pk = s.keygen()
        out.append(Transaction.create(name, sk, recipient, 1, 1))
    return out


def _make_block(txs, now: int):
    prev = make_genesis(DIFFICULTY)
    miner = txs[0].sender
    header = BlockHeader(1, prev.hash, merkle_root([t.serialize() for t in txs]), now, DIFFICULTY, miner)
    block = Block(mine_header(header), tuple(txs))
    return prev, block, State({t.sender: 1000 for t in txs})


def bench_blocks(sizes, reps: int) -> list[dict]:
    recipient = SCHEMES["ed25519"].keygen()[1]
    biggest = max(sizes)
    pools = {name: _tx_pool(name, biggest, recipient) for name in NAMES}
    now = int(time.time())
    rows = []
    for n in sizes:
        mixes = {
            "100 % ECDSA": pools["ecdsa-secp256k1"][:n],
            "100 % Ed25519": pools["ed25519"][:n],
            "50/50": [pools[NAMES[i % 2]][i // 2] for i in range(n)],
        }
        for label, txs in mixes.items():
            prev, block, state = _make_block(txs, now)
            samples = []
            for _ in range(reps):
                t0 = perf_counter_ns()
                validate_block(block, prev, state, DIFFICULTY, now)
                samples.append((perf_counter_ns() - t0) / 1e9)
            med = statistics.median(samples)
            t0 = perf_counter_ns()
            block.compute_merkle_root()
            merkle_ms = (perf_counter_ns() - t0) / 1e6
            rows.append({"mix": label, "txs": n, "reps": reps, "median_s": med,
                         "tx_per_s": n / med, "ms_per_tx": 1000 * med / n, "merkle_ms": merkle_ms})
    return rows


# ------------------------------------------------------------------ sorties
def environment() -> dict:
    return {"python": sys.version.split()[0], "platform": platform.platform(), "machine": platform.machine(),
            "cpu_count": os.cpu_count(), "reference_library": HAVE_REF,
            "note": "Implémentations en Python pur ; les ordres de grandeur comptent, pas les valeurs absolues."}


def write_markdown(res: dict, path: str) -> None:
    ops, sizes, blocks = res["operations"], res["sizes"], res["blocks"]
    L = ["# Résultats de l'évaluation expérimentale (étape E)", "",
         f"Python {res['environment']['python']}, {res['environment']['platform']}, "
         f"{res['environment']['cpu_count']} cœur(s). Médianes en millisecondes.", "",
         "## Temps par opération", "",
         "| Schéma | Implémentation | Opération | Médiane (ms) | Écart-type (ms) | Opérations/s |",
         "|---|---|---|---|---|---|"]
    for r in ops:
        L.append(f"| {r['scheme']} | {r['impl']} | {r['op']} | {r['median_ms']:.3f} | {r['stdev_ms']:.3f} | {r['ops_per_s']:.0f} |")

    def get(scheme, impl, op):
        return next((r["median_ms"] for r in ops if r["scheme"] == scheme and r["impl"] == impl and r["op"] == op), None)

    L += ["", "## Ed25519 contre ECDSA (from scratch)", "", "| Opération | ECDSA (ms) | Ed25519 (ms) | ECDSA / Ed25519 |", "|---|---|---|---|"]
    for op in ("keygen", "sign", "verify"):
        a, b = get("ecdsa-secp256k1", "from scratch", op), get("ed25519", "from scratch", op)
        L.append(f"| {op} | {a:.3f} | {b:.3f} | {a / b:.2f} |")
    if res["environment"]["reference_library"]:
        L += ["", "## From scratch contre OpenSSL", "", "| Schéma | Opération | Scratch (ms) | OpenSSL (ms) | Facteur |", "|---|---|---|---|---|"]
        for s in NAMES:
            for op in ("keygen", "sign", "verify"):
                a, b = get(s, "from scratch", op), get(s, "OpenSSL", op)
                L.append(f"| {s} | {op} | {a:.3f} | {b:.4f} | ×{a / b:.0f} |")
        L += ["", "Avec OpenSSL, ECDSA signe avec un nonce aléatoire ; en from scratch il est dérivé par RFC 6979 "
              "(HMAC), ce qui ajoute un coût."]
    aff, jac = get("ecdsa-secp256k1", "from scratch (affine)", "keygen"), get("ecdsa-secp256k1", "from scratch", "keygen")
    if aff and jac:
        L += ["", f"Coordonnées jacobiennes contre affines (keygen secp256k1) : {aff:.2f} ms contre {jac:.2f} ms, "
                  f"soit ×{aff / jac:.1f}."]
    L += ["", "## Tailles (octets)", "", "| Schéma | Clé privée | Clé publique | Signature | Transaction (binaire) | Transaction (JSON) |", "|---|---|---|---|---|---|"]
    for r in sizes:
        if "private_key" in r:
            L.append(f"| {r['scheme']} | {r['private_key']} | {r['public_key']} | {r['signature']} | {r['tx_binary']} | {r['tx_json']} |")
    hdr = next(r for r in sizes if "block_header" in r)["block_header"]
    L += ["", f"En-tête de bloc : {hdr} octets (genèse, sans clé de mineur).", "",
          "## Débit de validation d'un bloc", "", "| Contenu | Transactions | Temps (s) | Tx/s | ms/tx | Racine de Merkle (ms) |", "|---|---|---|---|---|---|"]
    for r in blocks:
        L.append(f"| {r['mix']} | {r['txs']} | {r['median_s']:.3f} | {r['tx_per_s']:.1f} | {r['ms_per_tx']:.2f} | {r['merkle_ms']:.2f} |")
    L += ["", "La validation d'un bloc est dominée par la vérification des signatures ; le calcul de la racine "
          "de Merkle est négligeable. Le minage (preuve de travail) n'est pas inclus.", ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L))


def write_csv(res: dict, base: str) -> None:
    for key in ("operations", "blocks"):
        rows = res[key]
        with open(f"{base}_{key}.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)


def make_charts(res: dict, outdir: str) -> list[str]:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return []
    paths = []
    ops = res["operations"]

    def med(s, impl, op):
        return next(r["median_ms"] for r in ops if r["scheme"] == s and r["impl"] == impl and r["op"] == op)

    labels = ["keygen", "sign", "verify"]
    fig, ax = plt.subplots(figsize=(7, 4))
    w = 0.38
    for j, (s, color) in enumerate((("ecdsa-secp256k1", "#4c78a8"), ("ed25519", "#f58518"))):
        vals = [med(s, "from scratch", o) for o in labels]
        bars = ax.bar([i + (j - 0.5) * w for i in range(3)], vals, w, label=s, color=color)
        ax.bar_label(bars, fmt="%.1f", fontsize=8)
    ax.set_xticks(range(3), labels)
    ax.set_ylabel("temps médian (ms)")
    ax.set_title("ECDSA contre Ed25519 (Python pur)")
    ax.legend()
    fig.tight_layout()
    p = os.path.join(outdir, "operations.png"); fig.savefig(p, dpi=150); plt.close(fig); paths.append(p)

    if res["environment"]["reference_library"]:
        fig, ax = plt.subplots(figsize=(7, 4))
        for j, s in enumerate(NAMES):
            ratios = [med(s, "from scratch", o) / med(s, "OpenSSL", o) for o in labels]
            bars = ax.bar([i + (j - 0.5) * w for i in range(3)], ratios, w, label=s)
            ax.bar_label(bars, fmt="×%.0f", fontsize=8)
        ax.set_yscale("log")
        ax.set_xticks(range(3), labels)
        ax.set_ylabel("from scratch / OpenSSL (échelle log)")
        ax.set_title("Surcoût du Python pur")
        ax.legend()
        fig.tight_layout()
        p = os.path.join(outdir, "scratch_vs_openssl.png"); fig.savefig(p, dpi=150); plt.close(fig); paths.append(p)

    blocks = res["blocks"]
    sizes = sorted({r["txs"] for r in blocks})
    mixes = ["100 % ECDSA", "100 % Ed25519", "50/50"]
    fig, ax = plt.subplots(figsize=(7, 4))
    w = 0.26
    for j, m in enumerate(mixes):
        vals = [next(r["tx_per_s"] for r in blocks if r["mix"] == m and r["txs"] == n) for n in sizes]
        bars = ax.bar([i + (j - 1) * w for i in range(len(sizes))], vals, w, label=m)
        ax.bar_label(bars, fmt="%.0f", fontsize=8)
    ax.set_xticks(range(len(sizes)), [f"{n} tx" for n in sizes])
    ax.set_ylabel("transactions validées par seconde")
    ax.set_title("Débit de validation d'un bloc")
    ax.legend()
    fig.tight_layout()
    p = os.path.join(outdir, "block_throughput.png"); fig.savefig(p, dpi=150); plt.close(fig); paths.append(p)
    return paths


def run(quick: bool = False) -> dict:
    if quick:
        it_scratch, it_ref, sizes, reps = 3, 5, (2, 4), 1
    else:
        it_scratch, it_ref, sizes, reps = 200, 2000, (10, 50, 100), 5
    return {"environment": environment(),
            "operations": bench_operations(it_scratch, it_ref),
            "sizes": measure_sizes(),
            "blocks": bench_blocks(sizes, reps)}


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--quick", action="store_true", help="très peu d'itérations (test de fumée)")
    ap.add_argument("--out", default=os.path.join("bench", "results"), help="préfixe des fichiers de sortie")
    args = ap.parse_args(argv)
    res = run(args.quick)
    outdir = os.path.dirname(args.out) or "."
    os.makedirs(outdir, exist_ok=True)
    with open(args.out + ".json", "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    write_csv(res, args.out)
    write_markdown(res, os.path.join(outdir, "RESULTS.md"))
    charts = make_charts(res, outdir)
    print(f"résultats écrits dans {outdir}/ ({len(charts)} graphique(s))")


if __name__ == "__main__":
    main()
