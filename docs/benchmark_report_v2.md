# Benchmark Report: Classical vs Post-Quantum vs Hybrid

## Environment and method

- Date: 15 December 2026, 18:22
- CPU: 12th Gen Intel(R) Core(TM) i5-12450H
- Logical cores: 12
- OS: Linux 6.18.58.1-microsoft-standard-WSL2
- Python: 3.14.4
- cryptography: 51.0.0
- liboqs 0.16.0, liboqs-python 0.16.0.2
- Timed runs: 500
- RSA key-generation runs: 100
- Timing uses perf_counter_ns after warm-up; garbage collection is paused during measurements.
- All measurements are in-process. No actual network handshake is performed.
- Transfer estimates use payload bytes only and exclude latency, framing, retransmissions and protocol overhead.
- RSA-PSS, ECDSA and ML-DSA sign the same 32-byte SHA3-256 digest.
- RSA-PSS uses SHA3-256. The benchmark stops if that operation is unavailable.

## Headline results

- Hybrid handshake payload: 2,336 bytes.
- X25519 handshake payload: 64 bytes.
- Hybrid payload increase: 2,272 bytes.
- Hybrid/X25519 payload ratio: 36.50x.
- Hybrid computation: 0.2435 ms on this machine.
- X25519 computation: 0.1148 ms on this machine.
- ML-DSA-65 signature size: 3,309 bytes.
- ECDSA P-256 signature size: 71 bytes.

## Key establishment timings

| Scheme | Key generation (ms) | Client-side operation (ms) | Server-side operation (ms) |
|---|---:|---:|---:|
| X25519 | 0.02659 | 0.0561 | 0.02733 |
| RSA-2048 (OAEP) | 34.98 | 0.01779 | 0.4813 |
| ML-KEM-768 | 0.01544 | 0.01378 | 0.01738 |
| Hybrid X25519 + ML-KEM-768 | 0.04403 | 0.07331 | 0.06789 |

## Signature timings

| Scheme | Key generation (ms) | Sign (ms) | Verify (ms) |
|---|---:|---:|---:|
| ECDSA P-256 | 0.01254 | 0.01945 | 0.05588 |
| RSA-2048 (PSS) | 36.22 | 0.4704 | 0.02069 |
| ML-DSA-65 | 0.04054 | 0.1017 | 0.03872 |
| Dual ECDSA + ML-DSA-65 | 0.05637 | 0.117 | 0.09772 |

## Payload sizes

| Key establishment scheme | Public key bytes | Ciphertext/client-share bytes |
|---|---:|---:|
| X25519 | 32 | 32 |
| RSA-2048 (OAEP) | 294 | 256 |
| ML-KEM-768 | 1,184 | 1,088 |
| Hybrid X25519 + ML-KEM-768 | 1,216 | 1,120 |

| Signature scheme | Public key bytes | Signature bytes |
|---|---:|---:|
| ECDSA P-256 | 65 | 71 |
| RSA-2048 (PSS) | 294 | 256 |
| ML-DSA-65 | 1,952 | 3,309 |
| Dual ECDSA + ML-DSA-65 | 2,017 | 3,380 |

## Full handshake measurements

| Scheme | Payload bytes | Computation mean (ms) | Std dev (ms) |
|---|---:|---:|---:|
| X25519 | 64 | 0.1148 | 0.0184 |
| RSA-2048 (fresh key) | 550 | 37.66 | 20.96 |
| RSA-2048 (reused key) | 550 | 0.6388 | 0.2101 |
| ML-KEM-768 | 2,272 | 0.07811 | 0.04866 |
| Hybrid X25519 + ML-KEM-768 | 2,336 | 0.2435 | 0.1424 |

## Estimated payload transfer time

These estimates are not measured network timings.

| Scheme | Payload bytes | 64 kbps | 256 kbps | 1 Mbps |
|---|---:|---:|---:|---:|
| X25519 | 64 | 8.0 ms | 2.0 ms | 0.5 ms |
| RSA-2048 (fresh key) | 550 | 68.8 ms | 17.2 ms | 4.4 ms |
| RSA-2048 (reused key) | 550 | 68.8 ms | 17.2 ms | 4.4 ms |
| ML-KEM-768 | 2,272 | 284.0 ms | 71.0 ms | 18.2 ms |
| Hybrid X25519 + ML-KEM-768 | 2,336 | 292.0 ms | 73.0 ms | 18.7 ms |

## Signature delivery and portal architecture

An ML-DSA-65 signature is approximately 3,309 bytes.
An ECDSA P-256 signature is approximately 71 bytes.

The portal stores the detached signature internally alongside the exact PDF artifact.
Citizens download the PDF only; the detached signature is not sent as a separate download.
Portal verification retrieves the stored PDF and signature and checks the ML-DSA signature.
The QR code printed on the certificate contains a verification URL, not the detached signature.

## Charts

![Key establishment timings](../benchmarks/charts_v2/chart1_key_exchange_time.png)

![Signature timings](../benchmarks/charts_v2/chart2_signature_time.png)

![Payload and key sizes](../benchmarks/charts_v2/chart3_sizes.png)

![Handshake overhead](../benchmarks/charts_v2/chart4_total_overhead.png)

## Interpretation

The hybrid handshake combines X25519 and ML-KEM-768, then derives a combined key using the project's HKDF-based combiner.
This increases the amount of handshake data compared with X25519 alone.

ML-DSA-65 signatures are larger than ECDSA signatures in this measurement.
This matters for storage and transfer design, although the portal does not attach the detached signature to citizen PDF downloads.

Transfer calculations are particularly sensitive to bandwidth assumptions. Real user experience also depends on latency, network quality, packet loss and application protocol overhead.

## Limitations

- Measurements were taken on one machine under the reported operating environment.
- Results should not be generalized to phones, embedded devices or other servers without testing them.
- Python wrapper overhead is included in liboqs-python measurements.
- No real network traffic, packet loss, latency or TCP segmentation was measured.
- Payload transfer calculations are theoretical estimates, not observed end-to-end download times.
- RSA-2048 and ECDSA P-256 do not provide the same post-quantum security properties as ML-KEM-768 and ML-DSA-65.
- This benchmark is not a formal security proof or a production-readiness assessment.

## Reproduction

Run from the project root with the virtual environment active:

```bash
python benchmarks/run_benchmarks.py --iterations 500
```
