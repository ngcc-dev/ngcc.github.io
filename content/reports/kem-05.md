<!-- synchronized report: kem-05/report.md -->
Candidate: BIKE-MLThre
Family: Code-based (QC-MDPC)
Archive: [BIKE_MLThre.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/BIKE_MLThre.zip) (SHA-256: `3a5d97532003786374b68b39779cff4e4938f593fef9596f171652c6ff593917`)

## kem-05-1: The default library deterministically generates a public secret key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Default submitted reference-library build, all four parameter sets
Discovery: Trivial
Exploitation: One local key generation; the victim's complete secret key is reproduced
Credit: Zhenyu Xiong and Mingsheng Wang, Institute of Information Engineering, Chinese Academy of Sciences
Date: 2026-09-30
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AXAPSYKLHJBJHNYCZO57NUKTBTNNCLPV/)

The submitted default `make all` builds `libbike_v2.a` with `-DNIST_RAND=1` and `FromNIST/rng.c` (`Makefile:4–5,24–26,32–46`). That file's global AES-CTR DRBG state starts at zero, but the public library exposes only the KEM API and no library path calls `randombytes_init`. Key generation immediately draws both secret seeds from this state (`kem.c:100–130`). Only the separate KAT wrapper initializes the DRBG (`kat/KEM_AlgorithmInstance.c:18`).

Consequently, the first key pair in every fresh process is fixed and publicly reproducible. For BIKE-MLThre-128 its public key begins `b505bc3a4fd4de9a86991932daad9337bf3343b2ea3697bd11443da3e1388027`, exactly as reported. The same source path is selected for the 192-, 256-, and 512-bit builds. Reproducing the secret key gives immediate decapsulation and violates every claimed security level, hence Critical.

### Reproducing

```sh
python3 kem-05/reproduce_unseeded_drbg.py
```

The witness compiles the archived 128-bit sources with the submitted default flags, compares key generation in two fresh processes, and checks the reported public-key prefix. Initializing the same DRBG with two distinct seeds produces distinct keys as a control.

## kem-05-2: Same-key multi-instance decoding misses BIKE-MLThre-128 and -256 targets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: BIKE-MLThre-128 and BIKE-MLThre-256
Discovery: Moderate
Exploitation: About 2^127.89 work after 2^69 ciphertexts, or 2^255.78 work after 2^73 ciphertexts
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-30

Additional reference: [May and Sá Diogo, *Multi-Instance Security Degradation of Code-Based KEMs*, ePrint 2026/517, pinned 2026-06-12 version](https://eprint.iacr.org/archive/2026/517/20260612:161211)

Each encapsulation under one public key gives a new syndrome for an independently sampled weight-`t` error. May and Sá Diogo's same-key DS-DOOM attack searches all such targets together and returns the error for one observed ciphertext. In BIKE-MLThre, that error recovers the masked seed `m` and hence the shared key `KDF(m,c0,c1)`.

Applying the authors' pinned estimator to the submitted dimensions gives the first below-target crossings:

| set | observed ciphertexts | log2(bit operations) | log2(memory bits) | target |
|---|---:|---:|---:|---:|
| BIKE-MLThre-128 | 2^69 | 127.890 | 96.189 | 128 |
| BIKE-MLThre-256 | 2^73 | 255.780 | 103.648 | 256 |
| BIKE-MLThre-512 (control) | 2^80 | 513.965 | 114.390 | 512 |

The crossings use fewer than the evaluation ceiling of 2^80 ciphertexts under one public key and no decapsulation oracle. The NGCC call gives signatures a 2^64 per-key message requirement but gives KEMs no corresponding session cap. BIKE-MLThre explicitly discusses static-key deployments and key-reuse exposure (specification §3.4, physical pages 30–31). A hypothetical 2^64-ciphertext limit would avoid these two crossings, but it is neither specified nor enforced. The attacks therefore fall just below the 128- and 256-bit targets under the pinned estimator and are Critical under the classification policy.

The margins are only 0.110 and 0.220 bits, and the estimator reports large memory costs of `2^96.189` and `2^103.648` bits. One fewer session exponent puts each estimate back above its target. The classification is consequently sensitive to estimator precision, time-memory accounting, and alternative ISD cost models; the report does not claim a robust multi-bit shortfall.

### Reproducing

Install `numpy` and `scipy`, then run:

```sh
python3 kem-05/reproduce_multi_instance.py
```

The witness downloads the official estimator at commit `39b78dcc077793cfa3ccdce8d032ece76825ca55`, verifies both its archive and `doom.py` hashes, reproduces each crossing and its preceding above-target point, and checks the 512-bit control.

## kem-05-3: Concurrent calls share one unlocked DRBG that each call reseeds through a zero state, exposing session keys and key pairs

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference ICCS adapter (`kat/KEM_AlgorithmInstance.c`), all parameter sets (one source); run for BIKE-MLThre-128 and -256. The optimized adapter and `tests/FromNIST/rng.c` have the same code (source)
Discovery: Moderate
Exploitation: While threads of one process call `kem_enc` at once, 0.8–2.4% of encapsulations draw m from the zeroed DRBG key, so anyone computes their session keys from the ciphertext alone; 1–3% of concurrent key-generation pairs give two callers one decryption key
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; zeroed-state analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #146](https://github.com/ngcc-dev/ngcc-harness/issues/146)

The adapter takes all KEM randomness from the AES-256-CTR DRBG in `FromNIST/rng.c`, selected by the Makefile's `-DNIST_RAND=1`, whose state `DRBG_ctx` is one process-wide object (`rng.c:14`). Every `kem_keygen` and `kem_enc` first reseeds it with 64 bytes from the ICCS DRBG (`kat/KEM_AlgorithmInstance.c:11–21,49,68`). The reseed sets Key and V to zero (`rng.c:164–165`) and stores the new state only after three AES calls (`:189,252–253`). Key generation and encapsulation then draw their seeds with the unlocked `randombytes` (`kem.h:26`; `kem.c:114,169`). Encapsulation uses the first seed as m, with c1 = L(H(m)) ⊕ m and K = KDF(m, c0, c1) (`kem.c:183–199`; specification physical p. 5).

We built BIKE-MLThre-128 with the Makefile flags (`-m64 -O3`) and serialised the ICCS DRBG, so every call received its own seed. Two threads then called the unmodified API at once:
- `kem_enc`: in six runs, 46–151 encapsulations (0.8–2.4%) had the c1 of an m drawn from Key = 0, V ∈ {0, 1}. That m is a public constant, and the key computed from it matched the encapsulator's and the recipient's key every time. In 4–19 of 2,000–5,000 pairs, ciphertexts to two recipients carried one m, and the first recipient computed the second's key. BIKE-MLThre-256 gave 37 and 31 of 1,000 pairs.
- `kem_keygen`: 3 of 300 and 6 of 200 pairs returned one key pair to both callers. Two keys came from the zeroed state, and a secret key precomputed from that state decapsulated for them.

The same calls one after another, or under a caller-side mutex, never shared or zeroed output. The ICCS API does not promise thread safety and the single-threaded game is unaffected, but no attacker input is needed. Rates depend on scheduling.

Fix: Draw the seeds directly from the ICCS DRBG or a per-call DRBG; a shared DRBG needs one lock over reseed and draws and must never expose a zeroed state.

### Reproducing

```sh
sh kem-05/reproduce_concurrent_drbg.sh
NGCC_LONG=1 sh kem-05/reproduce_concurrent_drbg.sh
```

The script builds BIKE-MLThre-128 with the Makefile flags and the ICCS DRBG serialised, and runs 2,000 concurrent `kem_enc` pairs against 1,000 serial and 1,000 locked pairs. Every detected ciphertext must yield the encapsulator's key from public data. It takes under a minute; `NGCC_LONG=1` adds 200 concurrent key-generation pairs (about 3.5 minutes in all).

## kem-05-4: On x86-64 the optimized fixed-point threshold network compares biased logits with a signed mask and fails to return argmax

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BIKE-MLThre-128, -256 and -512 optimized x86-64 (and i386) implementations (`Implementations/optimization/bike_kem_ml/`, built with `-DBIKE_MLTHRE_ENABLED=1 -DBIKE_MLTHRE_DELTA_ENABLED=1`) and `model/export_mlp_to_fixed_c.py`; the float reference implementation and AArch64/portable builds are unaffected
Discovery: Moderate
Exploitation: Every x86-64 decapsulation computes `mlthre_model_predict_delta` with inverted mixed-sign logit comparisons (`2,000/2,000` model probe vectors and `100%` of active ML iterations across 128/256/512 disagree with true argmax); zero honest-weight KEM decapsulation failures or shared-secret divergences occurred across 5,530 honest trials and all 30 KAT records, and no nominal-weight DFR degradation or attack is established
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-24
Original source: [GitHub issue #384](https://github.com/ngcc-dev/ngcc-harness/issues/384)

In the optimized BIKE-MLThre decoder, `mlthre_model_predict_delta` (`Implementations/optimization/bike_kem_ml/src/decode/mlthre_model.c:1191–1234`) is intended to implement the specification's residual threshold selector `ΔT_i = D_sec[argmax_k z_{i,k}]` (specification §1.4–§1.5, §2.4 Table 6, §3.2 Assumption A3 / Theorem 2). Its constant-time argmax loop initializes `best_logit = INT32_MIN` (`:1196–1197`) and updates the running maximum using `ct_gt_i32_mask(logit, best_logit)` (`:1227–1230`). That helper biases both signed 32-bit logits by `0x80000000U` to map signed order to unsigned order and then calls `~secure_l32_mask(uy, ux)` (`:1176–1181`), expecting an unsigned comparison on `uint32_t`.

In `include/internal/utilities.h:158–187`, `secure_l32_mask` is unsigned on AArch64 (`:160–167`, `cmp; cset HI`) and in the portable fallback (`:181–186`, 64-bit unsigned subtraction), but its `__x86_64__` / `__i386__` inline assembly (`:168–180`) uses signed `cmp; setl` instead of unsigned `setb`. Applying a signed comparison to values already XORed with `0x80000000U` flips the sign bit a second time and cancels the bias, reducing `ct_gt_i32_mask(x, y)` to unsigned `(uint32_t)x > (uint32_t)y`. All mixed-sign comparisons are therefore inverted, and non-negative logits (`0x00000000..0x7fffffff`) can never beat the initial `best_logit = INT32_MIN` (`0x80000000`) or any negative logit (`0x80000000..0xffffffff`), so the loop selects the largest negative logit rather than the true maximum whenever mixed-sign logits occur. Both optimized decoder paths invoke `mlthre_model_predict_delta` (`src/decode/decode.c:466,473` for levels 128/256 and `:752,760` for level 512), and the model exporter `model/export_mlp_to_fixed_c.py:133–138` emits the same `ct_gt_i32_mask` helper. Other callers of `secure_l32` and `secure_l32_mask` in the codebase pass non-negative values `< 2^19` and are unaffected; the reference implementation (`Implementations/reference/mlthre_model.c:1353–1357`) uses floating-point `>` and is also unaffected.

Observed behavior on x86-64:
- Standalone `argmax_check` (verified with GCC 15.2 and Clang 21.1.8): 3 of 5 direct probes of `ct_gt_i32_mask` are inverted (`-1 > 1` returns `ffffffff`, `1 > -1` returns `00000000`, `INT32_MIN > 5` returns `ffffffff`), and `2,000/2,000` fixed-point model probe vectors disagree with true signed `argmax`, versus 5/5 right probes and `0/2,000` disagreements on the portable unsigned control (and AArch64 assembly uses unsigned `cset hi`).
- End-to-end KATs and honest-weight decapsulations: all 30 KAT records (10 per level, matching the README SHA-256 digests) and 5,530 honest decapsulation trials (5,000 at 128-bit, 500 at 256-bit, 30 at 512-bit) produced 0 shared-secret failures in both shipped and argmax-fixed builds, even though 100% of active ML threshold calls returned the wrong correction (`delta = -1` vs `0` at 128/256 because the baked-in weights are the 512-bit model; wrong-sign `+1`/`+2` vs `-1`/`0` at 512-bit).
- Elevated-weight probe (`SECURITY_BITS=128`, 500 trials per weight): at `t = 170`, the shipped build failed `265/500` (53.0%) versus `198/500` (39.6%) with argmax fixed; with the level-128 model regenerated via `export_mlp_to_fixed_c.py --model model/aws_l1_mlthre_mlp_1000.json`, failures at `t = 170` were `171/300` (57.0%) shipped versus `8/300` (2.7%) fixed. Because elevated weights are outside nominal `t = 134` and no nominal-weight DFR violation or attack is established, severity is Low.

Fix: Replace signed `setl` with unsigned `setb` in `secure_l32_mask` (`include/internal/utilities.h:172`, and analogously in `secure_l32`), or implement `ct_gt_i32_mask` with a dedicated signed comparison / portable unsigned helper, and update `model/export_mlp_to_fixed_c.py:133–138`.

### Reproducing

```sh
sh kem-05/reproduce_mlthre_argmax.sh
```

The script checks the cited lines in `mlthre_model.c`, `utilities.h`, `decode.c`, and `export_mlp_to_fixed_c.py`, runs `argmax_check` on the shipped x86-64 helper (3/5 probes inverted, `2,000/2,000` model vectors wrong) against the portable unsigned control (5/5 right, `0/2,000` wrong), and builds the optimized `SECURITY_BITS=128` KEM directly against `bike_kem_ml/` with `-DVERBOSE=1` for 10 deterministic round trips, confirming `0/10` shared-secret failures in both builds while `20/20` active ML threshold calls return `delta=-1` (shipped) versus `delta=0` (fixed).
