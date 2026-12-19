
"""Phase 6 - Benchmarks: classical vs post-quantum vs hybrid.

Run from the project root with the virtual environment active:
    python benchmarks/run_benchmarks.py
    python benchmarks/run_benchmarks.py --iterations 1000
    python benchmarks/run_benchmarks.py --quick

New outputs are written to results_v2/, charts_v2/ and benchmark_report_v2.md.
Existing historical benchmark outputs are not overwritten.
"""

import argparse
import csv
import gc
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

for folder in (ROOT / "kem", ROOT / "signing"):
    sys.path.insert(0, str(folder))

import oqs
import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

import x25519_kex
import mlkem_kex
import hybrid_combiner
from common import ALGORITHM as SIG_ALGORITHM

KEM_ALGORITHM = mlkem_kex.ALGORITHM

KEX_SCHEMES = [
    "X25519",
    "RSA-2048 (OAEP)",
    "ML-KEM-768",
    "Hybrid X25519 + ML-KEM-768",
]

SIG_SCHEMES = [
    "ECDSA P-256",
    "RSA-2048 (PSS)",
    "ML-DSA-65",
    "Dual ECDSA + ML-DSA-65",
]

HS_SCHEMES = [
    "X25519",
    "RSA-2048 (fresh key)",
    "RSA-2048 (reused key)",
    "ML-KEM-768",
    "Hybrid X25519 + ML-KEM-768",
]

SHORT = {
    "X25519": "X25519",
    "RSA-2048 (OAEP)": "RSA-2048",
    "ML-KEM-768": "ML-KEM-768",
    "Hybrid X25519 + ML-KEM-768": "Hybrid",
    "ECDSA P-256": "ECDSA P-256",
    "RSA-2048 (PSS)": "RSA-2048",
    "ML-DSA-65": "ML-DSA-65",
    "Dual ECDSA + ML-DSA-65": "Dual",
    "RSA-2048 (fresh key)": "RSA-2048\n(fresh)",
    "RSA-2048 (reused key)": "RSA-2048\n(reused)",
}

LINKS_KBPS = (64, 256, 1000)


# ---------------------------------------------------------------------
# Measurement helpers
# ---------------------------------------------------------------------

def measure(fn, n, warmup=10):
    """Measure operation time. Callable return values are cleanup functions."""
    for _ in range(warmup):
        cleanup = fn()
        if callable(cleanup):
            cleanup()

    gc.collect()
    gc.disable()
    times = []

    try:
        for _ in range(n):
            start = time.perf_counter_ns()
            cleanup = fn()
            times.append(time.perf_counter_ns() - start)

            if callable(cleanup):
                cleanup()
    finally:
        gc.enable()

    ms = [value / 1e6 for value in times]

    return {
        "n": n,
        "mean_ms": statistics.fmean(ms),
        "std_ms": statistics.stdev(ms) if n > 1 else 0.0,
        "median_ms": statistics.median(ms),
    }


def transfer_ms(nbytes, kbps):
    """Payload-only transfer estimate. Excludes latency and protocol overhead."""
    return nbytes * 8 / (kbps * 1000) * 1000


def fmt(value):
    return f"{value:.4g}"


def assert_equal_secrets(a, b, description):
    if a != b:
        raise RuntimeError(f"Correctness check failed: {description}")


# ---------------------------------------------------------------------
# Key establishment benchmarks
# ---------------------------------------------------------------------

def bench_kex(n, n_rsa):
    out = {}
    sizes = {}

    transcript = hashlib.sha256(b"benchmark transcript").digest()

    # X25519
    s_priv, s_pub = x25519_kex.generate_keypair()
    c_priv, c_pub = x25519_kex.generate_keypair()

    x_client_secret = x25519_kex.derive_shared_secret(c_priv, s_pub)
    x_server_secret = x25519_kex.derive_shared_secret(s_priv, c_pub)
    assert_equal_secrets(x_client_secret, x_server_secret, "X25519")

    def x_encap():
        priv, _ = x25519_kex.generate_keypair()
        return x25519_kex.derive_shared_secret(priv, s_pub)

    out["X25519"] = {
        "keygen": measure(x25519_kex.generate_keypair, n),
        "encapsulate": measure(x_encap, n),
        "decapsulate": measure(
            lambda: x25519_kex.derive_shared_secret(s_priv, c_pub), n
        ),
    }
    sizes["X25519"] = (len(s_pub), len(c_pub))

    # RSA-2048 OAEP key transport
    rsa_priv = rsa.generate_private_key(65537, 2048)
    rsa_pub = rsa_priv.public_key()

    oaep = padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    secret = os.urandom(32)
    rsa_ct = rsa_pub.encrypt(secret, oaep)
    assert_equal_secrets(rsa_priv.decrypt(rsa_ct, oaep), secret, "RSA-OAEP")

    out["RSA-2048 (OAEP)"] = {
        "keygen": measure(
            lambda: rsa.generate_private_key(65537, 2048),
            n_rsa,
            warmup=2,
        ),
        "encapsulate": measure(lambda: rsa_pub.encrypt(secret, oaep), n),
        "decapsulate": measure(lambda: rsa_priv.decrypt(rsa_ct, oaep), n),
    }

    rsa_pub_len = len(
        rsa_pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    sizes["RSA-2048 (OAEP)"] = (rsa_pub_len, len(rsa_ct))

    # ML-KEM
    kem_server = oqs.KeyEncapsulation(KEM_ALGORITHM)
    kem_pk = kem_server.generate_keypair()

    kem_client = oqs.KeyEncapsulation(KEM_ALGORITHM)
    kem_ct, kem_client_secret = kem_client.encap_secret(kem_pk)
    kem_server_secret = kem_server.decap_secret(kem_ct)

    assert_equal_secrets(kem_client_secret, kem_server_secret, "ML-KEM")

    def kem_keygen():
        obj = oqs.KeyEncapsulation(KEM_ALGORITHM)
        obj.generate_keypair()
        return obj.free

    out["ML-KEM-768"] = {
        "keygen": measure(kem_keygen, n),
        "encapsulate": measure(lambda: kem_client.encap_secret(kem_pk), n),
        "decapsulate": measure(lambda: kem_server.decap_secret(kem_ct), n),
    }
    sizes["ML-KEM-768"] = (len(kem_pk), len(kem_ct))

    # Hybrid X25519 + ML-KEM
    hybrid_client_secret = hybrid_combiner.combine(
        x_client_secret, kem_client_secret, transcript
    )
    hybrid_server_secret = hybrid_combiner.combine(
        x_server_secret, kem_server_secret, transcript
    )
    assert_equal_secrets(hybrid_client_secret, hybrid_server_secret, "Hybrid KEX")

    def hybrid_keygen():
        x25519_kex.generate_keypair()
        obj = oqs.KeyEncapsulation(KEM_ALGORITHM)
        obj.generate_keypair()
        return obj.free

    def hybrid_encap():
        priv, _ = x25519_kex.generate_keypair()
        ss_x = x25519_kex.derive_shared_secret(priv, s_pub)
        _, ss_kem = kem_client.encap_secret(kem_pk)
        return hybrid_combiner.combine(ss_x, ss_kem, transcript)

    def hybrid_decap():
        ss_x = x25519_kex.derive_shared_secret(s_priv, c_pub)
        ss_kem = kem_server.decap_secret(kem_ct)
        return hybrid_combiner.combine(ss_x, ss_kem, transcript)

    out["Hybrid X25519 + ML-KEM-768"] = {
        "keygen": measure(hybrid_keygen, n),
        "encapsulate": measure(hybrid_encap, n),
        "decapsulate": measure(hybrid_decap, n),
    }

    sizes["Hybrid X25519 + ML-KEM-768"] = (
        len(s_pub) + len(kem_pk),
        len(c_pub) + len(kem_ct),
    )

    kem_server.free()
    kem_client.free()

    return out, sizes


# ---------------------------------------------------------------------
# Signature benchmarks
# ---------------------------------------------------------------------

def bench_sig(n, n_rsa):
    out = {}
    sizes = {}
    notes = {}

    digest = hashlib.sha3_256(b"benchmark document").digest()

    # ECDSA P-256
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub = ec_priv.public_key()
    ec_algo = ec.ECDSA(Prehashed(hashes.SHA3_256()))

    ec_sig = ec_priv.sign(digest, ec_algo)
    ec_pub.verify(ec_sig, digest, ec_algo)

    ec_sig_lengths = [
        len(ec_priv.sign(digest, ec_algo))
        for _ in range(200)
    ]

    ec_sign = lambda: ec_priv.sign(digest, ec_algo)
    ec_verify = lambda: ec_pub.verify(ec_sig, digest, ec_algo)

    out["ECDSA P-256"] = {
        "keygen": measure(lambda: ec.generate_private_key(ec.SECP256R1()), n),
        "sign": measure(ec_sign, n),
        "verify": measure(ec_verify, n),
    }

    ec_pub_len = len(
        ec_pub.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
    )

    ec_sig_mean = statistics.fmean(ec_sig_lengths)
    sizes["ECDSA P-256"] = (ec_pub_len, ec_sig_mean)
    notes["ecdsa_sig_range"] = (min(ec_sig_lengths), max(ec_sig_lengths))

    # RSA-PSS: strict SHA3-256; no silent digest fallback.
    rsa_priv = rsa.generate_private_key(65537, 2048)
    rsa_pub = rsa_priv.public_key()

    h = hashes.SHA3_256()
    pss = padding.PSS(
        mgf=padding.MGF1(h),
        salt_length=padding.PSS.DIGEST_LENGTH,
    )

    try:
        rsa_sig = rsa_priv.sign(digest, pss, Prehashed(h))
        rsa_pub.verify(rsa_sig, digest, pss, Prehashed(h))
    except Exception as exc:
        raise RuntimeError(
            "This cryptography/OpenSSL build does not support the required "
            "RSA-PSS SHA3-256 prehashed operation. Benchmark stopped rather "
            "than silently changing the digest."
        ) from exc

    out["RSA-2048 (PSS)"] = {
        "keygen": measure(
            lambda: rsa.generate_private_key(65537, 2048),
            n_rsa,
            warmup=2,
        ),
        "sign": measure(lambda: rsa_priv.sign(digest, pss, Prehashed(h)), n),
        "verify": measure(lambda: rsa_pub.verify(rsa_sig, digest, pss, Prehashed(h)), n),
    }

    rsa_pub_len = len(
        rsa_pub.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    sizes["RSA-2048 (PSS)"] = (rsa_pub_len, len(rsa_sig))
    notes["rsa_hash"] = "SHA3-256"

    # ML-DSA
    signer = oqs.Signature(SIG_ALGORITHM)
    mldsa_pk = signer.generate_keypair()
    mldsa_sig = signer.sign(digest)

    verifier = oqs.Signature(SIG_ALGORITHM)
    if not verifier.verify(digest, mldsa_sig, mldsa_pk):
        raise RuntimeError("ML-DSA correctness check failed.")

    def mldsa_keygen():
        obj = oqs.Signature(SIG_ALGORITHM)
        obj.generate_keypair()
        return obj.free

    out["ML-DSA-65"] = {
        "keygen": measure(mldsa_keygen, n),
        "sign": measure(lambda: signer.sign(digest), n),
        "verify": measure(
            lambda: verifier.verify(digest, mldsa_sig, mldsa_pk), n
        ),
    }

    sizes["ML-DSA-65"] = (len(mldsa_pk), len(mldsa_sig))

    # Dual ECDSA + ML-DSA
    def dual_keygen():
        ec.generate_private_key(ec.SECP256R1())
        return mldsa_keygen()

    def dual_sign():
        ec_priv.sign(digest, ec_algo)
        signer.sign(digest)

    def dual_verify():
        ec_pub.verify(ec_sig, digest, ec_algo)
        if not verifier.verify(digest, mldsa_sig, mldsa_pk):
            raise RuntimeError("Dual ML-DSA verification failed.")

    out["Dual ECDSA + ML-DSA-65"] = {
        "keygen": measure(dual_keygen, n),
        "sign": measure(dual_sign, n),
        "verify": measure(dual_verify, n),
    }

    sizes["Dual ECDSA + ML-DSA-65"] = (
        ec_pub_len + len(mldsa_pk),
        ec_sig_mean + len(mldsa_sig),
    )

    signer.free()
    verifier.free()

    return out, sizes, notes


# ---------------------------------------------------------------------
# Full handshake benchmarks
# ---------------------------------------------------------------------

def bench_handshake(n, n_rsa, kem_sizes):
    combine = hybrid_combiner.combine

    oaep = padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )

    static_rsa = rsa.generate_private_key(65537, 2048)

    def hs_x25519(check=False):
        s_priv, s_pub = x25519_kex.generate_keypair()
        c_priv, c_pub = x25519_kex.generate_keypair()

        transcript = hybrid_combiner.transcript_hash(s_pub, c_pub)

        key_c = combine(
            x25519_kex.derive_shared_secret(c_priv, s_pub), b"", transcript
        )
        key_s = combine(
            x25519_kex.derive_shared_secret(s_priv, c_pub), b"", transcript
        )

        if check:
            assert_equal_secrets(key_c, key_s, "X25519 handshake")

    def make_hs_rsa(fresh):
        def hs_rsa(check=False):
            priv = (
                rsa.generate_private_key(65537, 2048)
                if fresh else static_rsa
            )

            pub_der = priv.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            secret = os.urandom(32)
            ciphertext = priv.public_key().encrypt(secret, oaep)
            transcript = hybrid_combiner.transcript_hash(pub_der, ciphertext)

            key_c = combine(b"", secret, transcript)
            key_s = combine(
                b"", priv.decrypt(ciphertext, oaep), transcript
            )

            if check:
                assert_equal_secrets(key_c, key_s, "RSA handshake")

        return hs_rsa

    def hs_mlkem(check=False):
        kem, kem_pub = mlkem_kex.server_keygen()
        ciphertext, client_secret = mlkem_kex.client_encapsulate(kem_pub)

        transcript = hybrid_combiner.transcript_hash(kem_pub, ciphertext)

        key_c = combine(b"", client_secret, transcript)
        key_s = combine(
            b"", mlkem_kex.server_decapsulate(kem, ciphertext), transcript
        )

        if check:
            assert_equal_secrets(key_c, key_s, "ML-KEM handshake")

        return kem.free

    def hs_hybrid(check=False):
        s_priv, s_pub = x25519_kex.generate_keypair()
        kem, kem_pub = mlkem_kex.server_keygen()
        c_priv, c_pub = x25519_kex.generate_keypair()

        ciphertext, pq_client = mlkem_kex.client_encapsulate(kem_pub)

        transcript = hybrid_combiner.transcript_hash(
            s_pub, kem_pub, c_pub, ciphertext
        )

        key_c = combine(
            x25519_kex.derive_shared_secret(c_priv, s_pub),
            pq_client,
            transcript,
        )

        key_s = combine(
            x25519_kex.derive_shared_secret(s_priv, c_pub),
            mlkem_kex.server_decapsulate(kem, ciphertext),
            transcript,
        )

        if check:
            assert_equal_secrets(key_c, key_s, "Hybrid handshake")

        return kem.free

    runs = {
        "X25519": (hs_x25519, n),
        "RSA-2048 (fresh key)": (make_hs_rsa(True), n_rsa),
        "RSA-2048 (reused key)": (make_hs_rsa(False), n),
        "ML-KEM-768": (hs_mlkem, n),
        "Hybrid X25519 + ML-KEM-768": (hs_hybrid, n),
    }

    times = {}

    for name, (fn, count) in runs.items():
        cleanup = fn(check=True)
        if callable(cleanup):
            cleanup()

        times[name] = measure(lambda f=fn: f(), count)

    bytes_on_wire = {
        "X25519": sum(kem_sizes["X25519"]),
        "RSA-2048 (fresh key)": sum(kem_sizes["RSA-2048 (OAEP)"]),
        "RSA-2048 (reused key)": sum(kem_sizes["RSA-2048 (OAEP)"]),
        "ML-KEM-768": sum(kem_sizes["ML-KEM-768"]),
        "Hybrid X25519 + ML-KEM-768": sum(
            kem_sizes["Hybrid X25519 + ML-KEM-768"]
        ),
    }

    return times, bytes_on_wire


# ---------------------------------------------------------------------
# Charts
# ---------------------------------------------------------------------

def make_charts(results, out_dir):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib is not installed; charts skipped.")
        return []

    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []

    def time_chart(filename, title, schemes, operations, table):
        fig, ax = plt.subplots(figsize=(10, 5.5))
        width = 0.8 / len(operations)

        for j, op in enumerate(operations):
            means = [table[s][op]["mean_ms"] for s in schemes]
            stds = [table[s][op]["std_ms"] for s in schemes]
            xs = [
                i - 0.4 + width * (j + 0.5)
                for i in range(len(schemes))
            ]

            ax.bar(
                xs,
                means,
                width,
                yerr=stds,
                capsize=3,
                label=op,
            )

        ax.set_yscale("log")
        ax.set_xticks(range(len(schemes)))
        ax.set_xticklabels([SHORT[s] for s in schemes])
        ax.set_ylabel("Time per operation (ms, log scale)")
        ax.set_title(title)
        ax.legend()
        ax.grid(axis="y", alpha=0.3)
        fig.tight_layout()
        fig.savefig(out_dir / filename, dpi=150)
        plt.close(fig)
        paths.append(filename)

    time_chart(
        "chart1_key_exchange_time.png",
        "Key establishment operation timings",
        KEX_SCHEMES,
        ["keygen", "encapsulate", "decapsulate"],
        results["kex"],
    )

    time_chart(
        "chart2_signature_time.png",
        "Signature operation timings",
        SIG_SCHEMES,
        ["keygen", "sign", "verify"],
        results["sig"],
    )

    # Size chart
    fig, axes = plt.subplots(1, 2, figsize=(11, 5))

    for ax, schemes, table, title in (
        (axes[0], KEX_SCHEMES, results["sizes"]["kem"], "Key establishment sizes"),
        (axes[1], SIG_SCHEMES, results["sizes"]["sig"], "Signature sizes"),
    ):
        for j, label in enumerate(("Public key", "Ciphertext / signature")):
            vals = [table[s][j] for s in schemes]
            ax.bar(
                [i + j * 0.35 for i in range(len(schemes))],
                vals,
                0.35,
                label=label,
            )

        ax.set_yscale("log")
        ax.set_xticks(range(len(schemes)))
        ax.set_xticklabels([SHORT[s] for s in schemes])
        ax.set_title(title)
        ax.legend()
        ax.grid(axis="y", alpha=0.3)

    fig.tight_layout()
    fig.savefig(out_dir / "chart3_sizes.png", dpi=150)
    plt.close(fig)
    paths.append("chart3_sizes.png")

    # Handshake overhead chart
    fig, axes = plt.subplots(1, 2, figsize=(11, 5))

    names = [SHORT[s] for s in HS_SCHEMES]
    byte_values = [
        results["handshake"]["bytes"][s] for s in HS_SCHEMES
    ]

    axes[0].bar(names, byte_values)
    axes[0].set_title("Handshake payload bytes")
    axes[0].set_ylabel("Bytes")

    cpu = [
        results["handshake"]["time"][s]["mean_ms"]
        for s in HS_SCHEMES
    ]
    network = [
        transfer_ms(results["handshake"]["bytes"][s], 64)
        for s in HS_SCHEMES
    ]

    axes[1].bar(names, cpu, label="Computation")
    axes[1].bar(names, network, bottom=cpu, label="Payload transfer estimate")
    axes[1].set_title("Computation + payload estimate at 64 kbps")
    axes[1].set_ylabel("Milliseconds")
    axes[1].legend()

    for ax in axes:
        ax.grid(axis="y", alpha=0.3)

    fig.tight_layout()
    fig.savefig(out_dir / "chart4_total_overhead.png", dpi=150)
    plt.close(fig)
    paths.append("chart4_total_overhead.png")

    return paths


# ---------------------------------------------------------------------
# Report helpers
# ---------------------------------------------------------------------

def cpu_model():
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as file:
            for line in file:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass

    return platform.processor() or "Unknown CPU"


def slower_faster(a, b):
    if a >= b:
        return f"{a / b:.1f}x slower"
    return f"{b / a:.1f}x faster"


def write_report(results, charts, args, path):
    kex = results["kex"]
    sig = results["sig"]
    hs = results["handshake"]

    hybrid = "Hybrid X25519 + ML-KEM-768"
    classical = "X25519"

    hybrid_bytes = hs["bytes"][hybrid]
    classical_bytes = hs["bytes"][classical]

    ml_sig = results["sizes"]["sig"]["ML-DSA-65"][1]
    ec_sig = results["sizes"]["sig"]["ECDSA P-256"][1]

    try:
        lib_version = (
            f"liboqs {oqs.oqs_version()}, "
            f"liboqs-python {oqs.oqs_python_version()}"
        )
    except Exception:
        lib_version = "liboqs version unavailable"

    lines = [
        "# Benchmark Report: Classical vs Post-Quantum vs Hybrid",
        "",
        "## Environment and method",
        "",
        f"- Date: {datetime.now().strftime('%d %B %Y, %H:%M')}",
        f"- CPU: {cpu_model()}",
        f"- Logical cores: {os.cpu_count()}",
        f"- OS: {platform.system()} {platform.release()}",
        f"- Python: {platform.python_version()}",
        f"- cryptography: {cryptography.__version__}",
        f"- {lib_version}",
        f"- Timed runs: {args.iterations}",
        f"- RSA key-generation runs: {args.rsa_keygen_iterations}",
        "- Timing uses perf_counter_ns after warm-up; garbage collection is paused during measurements.",
        "- All measurements are in-process. No actual network handshake is performed.",
        "- Transfer estimates use payload bytes only and exclude latency, framing, retransmissions and protocol overhead.",
        "- RSA-PSS, ECDSA and ML-DSA sign the same 32-byte SHA3-256 digest.",
        "- RSA-PSS uses SHA3-256. The benchmark stops if that operation is unavailable.",
        "",
        "## Headline results",
        "",
        f"- Hybrid handshake payload: {hybrid_bytes:,} bytes.",
        f"- X25519 handshake payload: {classical_bytes:,} bytes.",
        f"- Hybrid payload increase: {hybrid_bytes - classical_bytes:,} bytes.",
        f"- Hybrid/X25519 payload ratio: {hybrid_bytes / classical_bytes:.2f}x.",
        f"- Hybrid computation: {fmt(hs['time'][hybrid]['mean_ms'])} ms on this machine.",
        f"- X25519 computation: {fmt(hs['time'][classical]['mean_ms'])} ms on this machine.",
        f"- ML-DSA-65 signature size: {ml_sig:,.0f} bytes.",
        f"- ECDSA P-256 signature size: {ec_sig:,.0f} bytes.",
        "",
        "## Key establishment timings",
        "",
        "| Scheme | Key generation (ms) | Client-side operation (ms) | Server-side operation (ms) |",
        "|---|---:|---:|---:|",
    ]

    for scheme in KEX_SCHEMES:
        values = [
            kex[scheme][op]["mean_ms"]
            for op in ("keygen", "encapsulate", "decapsulate")
        ]
        lines.append(
            f"| {scheme} | " + " | ".join(fmt(v) for v in values) + " |"
        )

    lines += [
        "",
        "## Signature timings",
        "",
        "| Scheme | Key generation (ms) | Sign (ms) | Verify (ms) |",
        "|---|---:|---:|---:|",
    ]

    for scheme in SIG_SCHEMES:
        values = [
            sig[scheme][op]["mean_ms"]
            for op in ("keygen", "sign", "verify")
        ]
        lines.append(
            f"| {scheme} | " + " | ".join(fmt(v) for v in values) + " |"
        )

    lines += [
        "",
        "## Payload sizes",
        "",
        "| Key establishment scheme | Public key bytes | Ciphertext/client-share bytes |",
        "|---|---:|---:|",
    ]

    for scheme in KEX_SCHEMES:
        pk, ct = results["sizes"]["kem"][scheme]
        lines.append(f"| {scheme} | {pk:,} | {ct:,} |")

    lines += [
        "",
        "| Signature scheme | Public key bytes | Signature bytes |",
        "|---|---:|---:|",
    ]

    for scheme in SIG_SCHEMES:
        pk, signature = results["sizes"]["sig"][scheme]
        lines.append(
            f"| {scheme} | {pk:,.0f} | {signature:,.0f} |"
        )

    lines += [
        "",
        "## Full handshake measurements",
        "",
        "| Scheme | Payload bytes | Computation mean (ms) | Std dev (ms) |",
        "|---|---:|---:|---:|",
    ]

    for scheme in HS_SCHEMES:
        timing = hs["time"][scheme]
        lines.append(
            f"| {scheme} | {hs['bytes'][scheme]:,} | "
            f"{fmt(timing['mean_ms'])} | {fmt(timing['std_ms'])} |"
        )

    lines += [
        "",
        "## Estimated payload transfer time",
        "",
        "These estimates are not measured network timings.",
        "",
        "| Scheme | Payload bytes | 64 kbps | 256 kbps | 1 Mbps |",
        "|---|---:|---:|---:|---:|",
    ]

    for scheme in HS_SCHEMES:
        size = hs["bytes"][scheme]
        values = [
            f"{transfer_ms(size, speed):.1f} ms"
            for speed in LINKS_KBPS
        ]
        lines.append(
            f"| {scheme} | {size:,} | " + " | ".join(values) + " |"
        )

    lines += [
        "",
        "## Signature delivery and portal architecture",
        "",
        f"An ML-DSA-65 signature is approximately {ml_sig:,.0f} bytes.",
        f"An ECDSA P-256 signature is approximately {ec_sig:,.0f} bytes.",
        "",
        "The portal stores the detached signature internally alongside the exact PDF artifact.",
        "Citizens download the PDF only; the detached signature is not sent as a separate download.",
        "Portal verification retrieves the stored PDF and signature and checks the ML-DSA signature.",
        "The QR code printed on the certificate contains a verification URL, not the detached signature.",
        "",
        "## Charts",
        "",
    ]

    titles = {
        "chart1_key_exchange_time.png": "Key establishment timings",
        "chart2_signature_time.png": "Signature timings",
        "chart3_sizes.png": "Payload and key sizes",
        "chart4_total_overhead.png": "Handshake overhead",
    }

    for filename in charts:
        lines.append(
            f"![{titles.get(filename, filename)}](../benchmarks/charts_v2/{filename})"
        )
        lines.append("")

    if not charts:
        lines.append("Charts skipped because matplotlib is unavailable.")
        lines.append("")

    lines += [
        "## Interpretation",
        "",
        "The hybrid handshake combines X25519 and ML-KEM-768, then derives a combined key using the project's HKDF-based combiner.",
        "This increases the amount of handshake data compared with X25519 alone.",
        "",
        "ML-DSA-65 signatures are larger than ECDSA signatures in this measurement.",
        "This matters for storage and transfer design, although the portal does not attach the detached signature to citizen PDF downloads.",
        "",
        "Transfer calculations are particularly sensitive to bandwidth assumptions. Real user experience also depends on latency, network quality, packet loss and application protocol overhead.",
        "",
        "## Limitations",
        "",
        "- Measurements were taken on one machine under the reported operating environment.",
        "- Results should not be generalized to phones, embedded devices or other servers without testing them.",
        "- Python wrapper overhead is included in liboqs-python measurements.",
        "- No real network traffic, packet loss, latency or TCP segmentation was measured.",
        "- Payload transfer calculations are theoretical estimates, not observed end-to-end download times.",
        "- RSA-2048 and ECDSA P-256 do not provide the same post-quantum security properties as ML-KEM-768 and ML-DSA-65.",
        "- This benchmark is not a formal security proof or a production-readiness assessment.",
        "",
        "## Reproduction",
        "",
        "Run from the project root with the virtual environment active:",
        "",
        "```bash",
        "python benchmarks/run_benchmarks.py --iterations 500",
        "```",
        "",
    ]

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


# ---------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument("--rsa-keygen-iterations", type=int, default=100)
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()

    if args.quick:
        args.iterations = 30
        args.rsa_keygen_iterations = 10

    if args.iterations < 2 or args.rsa_keygen_iterations < 2:
        parser.error("Both iteration counts must be at least 2.")

    started = time.time()

    print(f"Benchmark runs: {args.iterations}")
    print(f"RSA key-generation runs: {args.rsa_keygen_iterations}")

    print("Checking and benchmarking key establishment...")
    kex, kem_sizes = bench_kex(
        args.iterations, args.rsa_keygen_iterations
    )

    print("Checking and benchmarking signatures...")
    sig, sig_sizes, notes = bench_sig(
        args.iterations, args.rsa_keygen_iterations
    )

    print("Checking and benchmarking full handshakes...")
    hs_time, hs_bytes = bench_handshake(
        args.iterations, args.rsa_keygen_iterations, kem_sizes
    )

    results = {
        "kex": kex,
        "sig": sig,
        "sizes": {
            "kem": kem_sizes,
            "sig": sig_sizes,
        },
        "notes": notes,
        "handshake": {
            "time": hs_time,
            "bytes": hs_bytes,
        },
        "meta": {
            "iterations": args.iterations,
            "rsa_keygen_iterations": args.rsa_keygen_iterations,
            "date": datetime.now().isoformat(timespec="seconds"),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu": cpu_model(),
            "logical_cores": os.cpu_count(),
            "cryptography": cryptography.__version__,
            "liboqs": oqs.oqs_version(),
            "liboqs_python": oqs.oqs_python_version(),
            "kem_algorithm": KEM_ALGORITHM,
            "signature_algorithm": SIG_ALGORITHM,
        },
    }

    results_dir = ROOT / "benchmarks" / "results_v2"
    charts_dir = ROOT / "benchmarks" / "charts_v2"
    report_path = ROOT / "docs" / "benchmark_report_v2.md"

    results_dir.mkdir(parents=True, exist_ok=True)

    json_path = results_dir / "benchmark_results.json"
    csv_path = results_dir / "benchmark_results.csv"

    json_path.write_text(
        json.dumps(results, indent=2, default=str),
        encoding="utf-8",
    )

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            "group",
            "scheme",
            "operation",
            "runs",
            "mean_ms",
            "std_ms",
            "median_ms",
        ])

        for group, table in (
            ("key_establishment", kex),
            ("signature", sig),
        ):
            for scheme, operations in table.items():
                for operation, values in operations.items():
                    writer.writerow([
                        group,
                        scheme,
                        operation,
                        values["n"],
                        values["mean_ms"],
                        values["std_ms"],
                        values["median_ms"],
                    ])

        for scheme, values in hs_time.items():
            writer.writerow([
                "full_handshake",
                scheme,
                "handshake",
                values["n"],
                values["mean_ms"],
                values["std_ms"],
                values["median_ms"],
            ])

    charts = make_charts(results, charts_dir)
    write_report(results, charts, args, report_path)

    hybrid = "Hybrid X25519 + ML-KEM-768"
    x25519 = "X25519"

    print("\nBenchmark completed successfully.")
    print(
        f"Hybrid handshake payload: {hs_bytes[hybrid]:,} bytes"
    )
    print(
        f"X25519 handshake payload: {hs_bytes[x25519]:,} bytes"
    )
    print(
        f"ML-DSA-65 signature: {sig_sizes['ML-DSA-65'][1]:,.0f} bytes"
    )
    print(f"Elapsed time: {time.time() - started:.1f} seconds")
    print(f"JSON: {json_path}")
    print(f"CSV: {csv_path}")
    print(f"Charts: {charts_dir}")
    print(f"Report: {report_path}")


if __name__ == "__main__":
    main()
