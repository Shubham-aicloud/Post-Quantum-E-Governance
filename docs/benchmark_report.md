# Benchmark Report: classical vs post-quantum vs hybrid

## Environment and method

- Date: 11 December 2026, 09:09
- Machine: 12th Gen Intel(R) Core(TM) i5-12450H (12 logical cores), Linux 6.18.58.1-microsoft-standard-WSL2
- Software: Python 3.14.4, cryptography 51.0.0, liboqs 0.16.0, liboqs-python 0.16.0.2
- Algorithms: X25519, RSA-2048, ECDSA P-256, ML-KEM-768, ML-DSA-65; AES-256-GCM and HKDF-SHA256 as in the project
- Runs: 500 timed runs per measurement after 10 warm-up runs (100 for RSA-2048 key generation, which is slow). Times use a monotonic nanosecond clock with garbage collection paused. Tables show mean ± standard deviation, with the median in brackets.
- Everything runs in one process on one machine with no network, so results show computation cost only. Transfer times on slow links are calculated from byte counts (size × 8 / link speed), ignoring latency and protocol overhead.
- All signatures sign the same 32-byte SHA3-256 digest. ECDSA uses an uncompressed-point public key; RSA keys are DER SubjectPublicKeyInfo; ML-KEM and ML-DSA sizes are the raw liboqs encodings. RSA-PSS used SHA3-256.

## The cost of quantum resistance in numbers

- **Handshake size:** the hybrid key exchange sends **2,336 bytes** versus **64** for X25519 alone: **2,272 bytes more (36x)**.
- **Handshake computation:** **0.2058 ms** for the whole hybrid handshake on this machine versus **0.1265 ms** for X25519 alone (a difference of 0.07931 ms).
- **Signature size:** an ML-DSA-65 signature is **3,309 bytes** versus about **71 bytes** for ECDSA P-256 (46.6x larger) and 256 bytes for RSA-2048. The dual signature adds both: 3,380 bytes.
- **Signing and verifying:** ML-DSA-65 signing is 4.9x slower and verifying is 1.6x faster than ECDSA P-256 on this machine.
- **On a slow 64 kbps link:** the extra handshake bytes cost about **284 ms** and delivering one ML-DSA-65 signature takes about **414 ms** (ECDSA: 9 ms).

## Results

### Key establishment (time per operation, ms)

For X25519, encapsulate is the client's work (new key pair plus shared secret) and decapsulate is the server's shared-secret step. The hybrid row includes the HKDF combiner. RSA-2048 is used as OAEP key transport.

| Scheme | Key generation | Encapsulate | Decapsulate |
|---|---|---|---|
| X25519 | 0.02886 ± 0.004856 (0.02811) | 0.05832 ± 0.00548 (0.05645) | 0.02927 ± 0.002653 (0.02869) |
| RSA-2048 (OAEP) | 36.77 ± 22.07 (30.15) | 0.02056 ± 0.005769 (0.0197) | 0.5575 ± 0.1454 (0.5056) |
| ML-KEM-768 | 0.01974 ± 0.04183 (0.01578) | 0.02042 ± 0.05527 (0.01421) | 0.01811 ± 0.01264 (0.01649) |
| Hybrid X25519 + ML-KEM-768 | 0.0526 ± 0.0598 (0.04342) | 0.08467 ± 0.05869 (0.07502) | 0.05091 ± 0.01346 (0.04777) |

### Signatures (time per operation, ms)

| Scheme | Key generation | Sign | Verify |
|---|---|---|---|
| ECDSA P-256 | 0.01394 ± 0.00807 (0.01279) | 0.02163 ± 0.009341 (0.02029) | 0.06886 ± 0.04721 (0.0615) |
| RSA-2048 (PSS) | 42.22 ± 24.32 (38.73) | 0.5288 ± 0.07966 (0.5011) | 0.02413 ± 0.01643 (0.02243) |
| ML-DSA-65 | 0.04574 ± 0.02127 (0.04229) | 0.106 ± 0.0671 (0.08643) | 0.04223 ± 0.02854 (0.03827) |
| Dual ECDSA + ML-DSA-65 | 0.05636 ± 0.009797 (0.0535) | 0.1221 ± 0.06465 (0.1034) | 0.1026 ± 0.02454 (0.09752) |

### Sizes (bytes)

| Scheme | Public key | Ciphertext / client share |
|---|---|---|
| X25519 | 32 | 32 |
| RSA-2048 (OAEP) | 294 | 256 |
| ML-KEM-768 | 1,184 | 1,088 |
| Hybrid X25519 + ML-KEM-768 | 1,216 | 1,120 |

| Scheme | Public key | Signature |
|---|---|---|
| ECDSA P-256 | 65 | 71 |
| RSA-2048 (PSS) | 294 | 256 |
| ML-DSA-65 | 1,952 | 3,309 |
| Dual ECDSA + ML-DSA-65 | 2,017 | 3,380 |

ECDSA signatures vary by a byte or two (observed 69 to 72 bytes over 200 signatures); the mean is shown.

### Total handshake overhead

Computation covers both sides of the handshake using the project's own functions (fresh server keys for every connection, as the signing service does). The RSA rows show both a fresh key per connection and a reused key, since real RSA servers usually reuse theirs. Transfer time is calculated for the payload bytes only.

| Scheme | Bytes sent | Computation, ms (mean ± std) | + send at 64 kbps | + send at 256 kbps | + send at 1 Mbps |
|---|---|---|---|---|---|
| X25519 | 64 | 0.1265 ± 0.02936 | 8.1 ms | 2.1 ms | 0.6 ms |
| RSA-2048 (fresh key) | 550 | 41.37 ± 22.52 | 110.1 ms | 58.6 ms | 45.8 ms |
| RSA-2048 (reused key) | 550 | 0.5521 ± 0.05331 | 69.3 ms | 17.7 ms | 5.0 ms |
| ML-KEM-768 | 2,272 | 0.06854 ± 0.02441 | 284.1 ms | 71.1 ms | 18.2 ms |
| Hybrid X25519 + ML-KEM-768 | 2,336 | 0.2058 ± 0.05505 | 292.2 ms | 73.2 ms | 18.9 ms |

### Delivering one signature (calculated transfer time)

| Scheme | Signature bytes | 64 kbps | 256 kbps | 1 Mbps | TCP segments (1,460 B) |
|---|---|---|---|---|---|
| ECDSA P-256 | 71 | 8.9 ms | 2.2 ms | 0.6 ms | 1 |
| RSA-2048 (PSS) | 256 | 32.0 ms | 8.0 ms | 2.0 ms | 1 |
| ML-DSA-65 | 3,309 | 413.6 ms | 103.4 ms | 26.5 ms | 3 |
| Dual ECDSA + ML-DSA-65 | 3,380 | 422.5 ms | 105.6 ms | 27.0 ms | 3 |

## Charts

![Time comparison: key establishment](../benchmarks/charts/chart1_key_exchange_time.png)

![Time comparison: signatures](../benchmarks/charts/chart2_signature_time.png)

![Size comparison](../benchmarks/charts/chart3_sizes.png)

![Total handshake overhead](../benchmarks/charts/chart4_total_overhead.png)

## What the results mean

**Computation.** Compared with X25519, ML-KEM-768 key generation is 1.5x faster, encapsulation 2.9x faster and decapsulation 1.6x faster. The whole hybrid handshake takes 0.2058 ms of computation on this machine, 0.07931 ms more than X25519 alone. Against ECDSA P-256, ML-DSA-65 signing is 4.9x slower and verifying is 1.6x faster; against RSA-2048, signing is 5.0x faster and verifying is 1.7x slower. RSA-2048 key generation is 1862.8x slower than ML-KEM-768 key generation. Every post-quantum operation stays under 5 ms on this machine, so computation is a small cost for a server or an ordinary laptop or phone, and the ratios matter more than the absolute times.

**Size.** The hybrid handshake carries 36x the bytes of X25519, and an ML-DSA-65 signature is 46.6x larger than an ECDSA one. Because the project uses a detached signature, every document a citizen downloads carries about 3,238 extra bytes, and the signature spans 3 TCP segments instead of one. That signature also cannot be embedded in the QR code printed on each certificate, so the QR code can only point to the verification page. A QR code (version 40, low error correction, binary mode) holds at most 2,953 bytes.

**Why this matters for low-bandwidth rural users.** On a 64 kbps link the extra handshake bytes add about 284 ms and each ML-DSA-65 signature adds about 405 ms, compared with 0.2058 ms of computation, so on slow links the cost is dominated by **bandwidth**. This ties back to the constrained-device concern: for devices and networks with limited resources, the burden of quantum resistance falls on bandwidth and memory (larger keys, ciphertexts and signatures) far more than on raw computing speed. Latency matters too: these figures ignore round trips, and a larger handshake or signature can need more than one network packet.

**What a deployment could do about it.**
- Keep the hybrid handshake rare: reuse one session for several downloads instead of a new handshake per request.
- Send the signature once and verify on the citizen's or verifier's side instead of repeating it, and keep documents cached.
- Offer a compact classical-only verification path during migration, which is what the dual signature allows, while the post-quantum signature protects documents for decades.
- Test on low-end phones and real rural networks before deployment: this benchmark does not do that.

**Why accept the cost anyway.** Documents such as land records and degrees must stay trustworthy for decades, and recorded encrypted traffic can be decrypted later. The price measured here, about 2,272 extra handshake bytes and about 3,238 extra bytes per signed document, buys protection against that risk.

## Limitations of this benchmark

- One machine running Linux under WSL (if applicable), not a constrained phone or rural device. Absolute times will differ on other hardware; the ratios are more transferable.
- Python adds overhead around every call. liboqs-python reaches the C library through a wrapper, so post-quantum timings include some wrapper cost, while the cryptography library calls OpenSSL directly. This can slightly favour the classical algorithms.
- Speeds depend on how liboqs was built (for example whether CPU vector instructions were enabled).
- No network is involved, so latency, packet loss and TCP behaviour are not measured. Transfer times are calculated, not measured.
- RSA-2048 and ECDSA P-256 are compared at their current security levels, which are lower than ML-KEM-768 and ML-DSA-65 against classical attackers; the comparison shows practical cost, not equal security.

## How to reproduce

```
pip install matplotlib
cd benchmarks
python run_benchmarks.py --iterations 500
```
