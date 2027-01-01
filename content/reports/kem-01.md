<!-- synchronized report: kem-01/report.md -->
Candidate: Aigis-Enc+
Family: Lattice (Module-LWE)
Archive: [Aigis-Enc+.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Aigis-Enc%2B.zip) (SHA-256: `1c053133175cd189fd9f0e058bde684168f55a6fc3871de2a755404a08990186`)

## kem-01-1: Ineffective implicit rejection breaks IND-CCA security

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All three parameter sets in the reference, AVX2, NEON and AArch64 trees (the AVX2 trees were run; NEON and AArch64 by source)
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §7](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

Changing a ciphertext bit frequently leaves the decapsulated shared secret unchanged. An exhaustive sweep of Aigis-enc1 found that 5,632 of 7,168 single-bit ciphertext changes return the original shared secret. The same defect was reproduced in the other two parameter sets.

`mkem_dec` writes the candidate valid secret to the output before checking the re-encrypted ciphertext. On failure, the intended constant-time replacement writes into the wrong buffer, leaving the already-returned candidate secret untouched. Rejection is therefore ineffective.

An attacker given a challenge ciphertext and candidate challenge key can modify the ciphertext, decapsulate it through the allowed CCA oracle, and compare the result with the candidate key. Retention identifies the real encapsulated key and provides a direct IND-CCA distinguisher. This violates the claimed IND-CCA security at every submitted level.

Extended on 2026-10-17: the optimized and additional implementations contain the same `mkem_dec` sequence. In `Optimized_Implementation/avx2/Aigis-Enc+-{I,II,III}/kem.c`, line 71 copies the candidate key to `ss`, and line 80 applies `cmov(buf, buf2, SEED_BYTES, fail)` to the local `buf`. The NEON and AArch64 trees under `Additional_Implementation/` have the same lines 71 and 80. Unmodified AVX2 builds returned the challenge key for 5,632 of 7,168, 11,108 of 13,312 and 24,439 of 28,672 single-bit ciphertext changes at the three levels. The exact counts depend on the key pair. Honest decapsulation matched, and a second encapsulation gave a different key. The NEON and AArch64 trees were checked by source only and were not run.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C kem-01
tools/ngcc_attack kem-ct-flip kem-01/lib/libAigis-enc1.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

To check the AVX2 trees, run:

```sh
sh kem-01/reproduce_avx2_retention.sh
```

The script copies the three AVX2 trees into a temporary directory and rebuilds
them from source, including the Keccak object that ships prebuilt. For each
level it sweeps every single-bit ciphertext change, with an honest-decapsulation
control and a second-encapsulation control, in about 30 seconds. It exits 77
when gcc or AVX2/BMI2 support is missing.

## kem-01-2: Rejection reads a secret before the secret-key object

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all three parameter sets
Discovery: Trivial
Exploitation: Every rejected ciphertext triggers an out-of-bounds read; no disclosure or control-flow impact demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The rejection path reads its fallback secret from `sk - SEED_BYTES`, before the start of the caller's secret-key object. Key generation stores that value at `sk + SK_BYTES - SEED_BYTES`. All three submitted `kem.c` files contain the same pointer error.

This is undefined behavior on every rejected ciphertext. Another assignment error in the submitted decapsulation path prevents the resulting fallback value from replacing the candidate shared secret. Correcting only that assignment would expose this second defect: rejection would derive its output from unrelated memory rather than the secret value stored in the key. The archived behavior is an out-of-bounds read, with no memory disclosure or control-flow impact demonstrated, hence Low.

The implementation must read the final `SEED_BYTES` of the secret-key object and must validate this repair independently of the separate fallback-selection error.

### Reproducing

The defect is directly visible in each reference implementation's `kem.c`: `mkem_dec` passes `sk - SEED_BYTES` to `hash_g`, while `mkem_keygen` stores the rejection secret at `sk + SK_BYTES - SEED_BYTES`.

## kem-01-3: The external DRBG is used as a KDF

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+-I, -II and -III ICCS reference implementations
Discovery: Trivial
Exploitation: Replacing the external RBG changes deterministic matrix expansion and breaks interoperability; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

Under `USE_NICCS_API`, `kdf_init` resets an ICCS `DRNG_ctx` from its input and `kdf_squeezeblocks` reads the resulting stream (`hashkdf.c:91–98`). Matrix generation calls this interface from public seeds (`gen_a.c:50–63`). Thus a nominally external RBG supplies a deterministic KDF whose exact byte stream is part of the algorithm. A different secure RBG need not reproduce it.

The shipped `drng.c` makes the three implementations work and this is not a cryptanalytic break. The defect is the unstated seed-to-stream dependency; it should be a scheme-defined XOF/KDF.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-01-3
```

## kem-01-4: Deterministic encapsulation overflows its key buffer and derives the wrong secret

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: `mdkem_enc` in reference and aarch64 implementations at all three levels; avx2 and neon allocate the correct `2*SEED_BYTES`
Discovery: Trivial
Exploitation: Deterministic encapsulation and decapsulation derive different shared secrets; a fixed-length stack write occurs; no attacker-controlled corruption shown
Credit: Kr0emer and Chen Peng (陈鹏); corrected overflow localization by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-19
Original source: [NGCC harness issue 24](https://github.com/ngcc-dev/ngcc-harness/issues/24)

Validated and corrected on 2026-10-20. In the reference and aarch64 trees, `mdkem_enc` allocates `kr[SEED_BYTES]`, then calls `Hash2(kr, buf, 2*SEED_BYTES)` (`kem.c:40–52`). For Aigis-Enc+-I, `Hash2` is `hash256` and writes 32 bytes into the 16-byte `kr`; the subsequent encryption also reads `kr + SEED_BYTES`. The analogous output is twice the allocated size in -II and -III. The avx2 and neon trees instead allocate `kr[2*SEED_BYTES]`. The original issue attributed the write to the earlier `Hash(buf + SEED_BYTES, pk, PK_BYTES)` call, but that call writes only `SEED_BYTES` output bytes; its third argument is the input length.

In our Aigis-Enc+-I replay, AddressSanitizer reports a stack-buffer overflow, and the uninstrumented deterministic path yields a different shared secret from decapsulation. The ordinary randomized encapsulation round trip agrees. The helper is declared in `api.h` but is not part of the NGCC uniform KEM ABI or called by the submitted KAT path. The hash write has a fixed length, not an attacker-controlled size. This limited API defect warrants Low; no memory disclosure, control-flow impact, or IND-CCA break is demonstrated.

### Reproducing

```sh
python3 kem-01/reproduce_mdkem_overflow.py
```

The wrapper builds the frozen level-I reference source with `-DUSE_SHA3`, the submitted speed-test configuration, in a temporary directory. It requires an ASan write failure and checks deterministic mismatch with a normal-path agreement control. The KAT build uses `-DUSE_NICCS_API`; the undersized allocation is independent of that hash backend. The other levels and the aarch64/avx2/neon allocations were source-inspected, not run.

## kem-01-5: Failed hash or KDF allocations leave the previous session key or a stale-stack secret key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+ I, II and III, reference and AVX2 (NEON and AArch64 identical by source); the encapsulation path affects II and III only; key generation run on the reference trees
Discovery: Moderate
Exploitation: If one hash allocation fails, encapsulation returns success with the previous call's shared secret, which an earlier recipient already holds; if a noise-KDF allocation fails, key generation returns a working key pair whose secret is decoded from stale stack; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; stale-key consequence and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to key generation by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/L4BNXVJ4NEK5YNUHLRIRWTJEMUQJ5BPX/)
Follow-up source: [GitHub issue #211](https://github.com/ngcc-dev/ngcc-harness/issues/211)

`mkem_enc` keeps the shared secret and the encryption coins in an uninitialised stack array `kr` and fills it with `Hash2(kr, buf, 2*SEED_BYTES)` (`kem.c:25,32,35`). At levels II and III `Hash2` reaches the contest's `pseudohash` through a `void` wrapper. When the helper's internal allocation fails it returns an error without writing `kr`, and `mkem_enc` encrypts under, and returns as the shared secret, whatever the stack held. At level I `Hash2` is SM3 directly and does not allocate.

In the witness one process encapsulates to Mallory and then to Bob with that allocation failing. The stale `kr` is the previous call's, so the key returned for Bob equals the key Mallory decapsulated, at II and III in the reference and AVX2 builds. Without the fault, and when the stack is overwritten between the two calls, Mallory's key does not match. The reused value depends on the call sequence and on the compiler's stack layout.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Extended on 2026-12-12: key generation drops the same kind of status. `kdf128`, `kdf256` and `kdf512` are `void` wrappers around the contest `pseudoXOF` at every level (`hashkdf.c:7–44`). `poly_ss_getnoise` and `poly_ee_getnoise` sample s and e from their uninitialised stack buffers whatever that call returned (`poly.c:38–62`), and `mkem_keygen` returns 0 (`kem.c:11–20`). With the first helper allocation of the s seed failing, 20 of 20 fresh processes per level returned a working key pair with a different s for each DRBG seed. The coefficients that were the same in every run, and so known to anyone running that binary, numbered 50 of 512, 265 of 1024 and 793 of 2048 (gcc -O2); with the harness or Makefile flags they numbered 41–49, 282–285 and 518–757. With them known, the lattice estimator's primal uSVP cost (MATZOV, error plus public-key rounding) at Aigis-Enc+-II falls from 2^297.1 to 2^219.0 for the gcc -O2 counts and to 2^213.1–2^214.0 for the harness or Makefile counts, and at -III is 2^356.3 and 2^367.0–2^438.2, below their 256- and 512-bit levels; at -I it stays at 2^142.5 to 2^145.0. The counts depend on the compiler and the caller, no recovery was run, and the faulted key cannot be computed from public data.

Reclassified from High to Low on 2026-11-23. Only the recipient of the previous encapsulation holds the reused key, so the result does not work for an outside attacker, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-01/reproduce_stale_encaps_key.sh
sh kem-01/reproduce_keygen_noise_kdf.sh
```

The witness builds each affected tree with `malloc` wrapped so that the hash's allocation fails once, and requires Mallory to predict the Alice–Bob key in that run only.

The second script fails the s-seed allocation in 20 fresh processes per reference level (`NGCC_LONG=1`: 40) and counts the coefficients that never change, with an unfaulted control; about 10 seconds.

## kem-01-6: Encapsulation and decapsulation ignore the declared public-key and ciphertext lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+ I, II and III: reference decapsulation; reference and AVX2 encapsulation (run), NEON and aarch64 encapsulation (same wrapper, by source)
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short ciphertext or public key; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; encapsulation extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/L4BNXVJ4NEK5YNUHLRIRWTJEMUQJ5BPX/)
Follow-up source: [GitHub issue #212](https://github.com/ngcc-dev/ngcc-harness/issues/212)

`kem_dec` leaves `ct_len_bytes` unused (`kat_test/KEM_AlgorithmInstance.c:61–68`), and `mkem_dec` parses the ciphertext at its compile-time length (`kem.c:55`). A ciphertext one byte short, in a heap buffer of exactly the declared length, produces an AddressSanitizer heap-buffer-overflow read in `poly_decompress` at all three reference levels; the full-length control is clean. Callers that always pass the advertised ciphertext size are unaffected.

Extended on 2026-12-12: encapsulation ignores `pk_len_bytes` the same way. `kem_enc` passes `pk` alone to `mkem_enc` (`kat_test/KEM_AlgorithmInstance.c:51–59`, the same in all twelve wrappers). That function hashes `PK_BYTES` of it (`kem.c:30`) and unpacks the full key (`owcpa.c:54`, `pack.c:12–17`). A public key one byte short, in a heap buffer of exactly the declared length, is read past its end from `kem_enc` at all three levels of the reference and AVX2 trees, first in the public-key hash; full-length controls are clean. Without a sanitizer `kem_enc` returns 0. The missing last byte belongs to the matrix seed, so the owner derives a different key unless the byte past the buffer happens to match.

### Reproducing

```sh
sh kem-01/reproduce_short_ct.sh
```

The same script also checks `kem-01-7` and the one-byte-short public key, in the reference and AVX2 trees. It places the secret key inside its heap block so that the separately recorded pre-key read does not fire first.

## kem-01-7: AVX2 decapsulation reads past a correctly sized ciphertext

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+ I, II and III AVX2 implementation
Discovery: Moderate
Exploitation: Every decapsulation reads 8–10 bytes beyond the ciphertext buffer; a fault is possible when the ciphertext ends at a page boundary; no disclosure shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16

The last compressed polynomial ends the ciphertext. The AVX2 `poly_decompress` decodes it with 16-byte loads: `_mm_loadu_si128(&a[i*8])` at levels I and III (`poly.c:348`) and `*(__m128i *)&a[i*6]` at level II (`poly.c:334`). The final iteration reads 8 bytes past the end at I and III and 10 bytes at II. The extra bytes do not change the output.

Under AddressSanitizer, decapsulating an honest ciphertext held in a heap buffer of exactly the ciphertext size reports a heap-buffer-overflow in `poly_decompress` called from `kem_dec` at all three levels. The same ciphertext with 16 bytes of padding is clean, and so are encapsulation and key generation, which decode the public key with a different routine. This affects ordinary callers that pass correctly sized buffers.

Fix: decode the last block from a padded local copy, or use loads no wider than the remaining input.

### Reproducing

```sh
sh kem-01/reproduce_short_ct.sh
```

The AVX2 part is skipped with a message on a CPU without AVX2.

## kem-01-8: Message decoding centers at q/2 instead of (q+1)/2 and compares against q instead of q−1

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve submitted Aigis-Enc+ trees (reference, AArch64, AVX2 and NEON across levels I, II and III; reference and AVX2 run, AArch64 and NEON identical by source)
Discovery: Trivial
Exploitation: Decoded bits disagree with specification §3.1/§9.2.3 on boundary polynomials (exact rate 0.075084% per bit, or 9.17% / 17.49% / 31.93% per uniform polynomial at I / II / III); honest encryptions are unaffected, and no security loss is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #417](https://github.com/ngcc-dev/ngcc-harness/issues/417)

Specification §3.1 (`Poly2Pt(w)` and Lemma 1, printed p. 9 / physical PDF p. 11) and §9.2.3 (`Masked Poly2Pt`, printed pp. 42–43 / PDF pp. 44–45) define decoding for `q = 3329`, `k = 4` as `w̃_i = w_i − (q + 1)/2 mod± q` (`(q + 1)/2 = 1665`), `t_j = Σ_{i ≡ j mod n/4} |w̃_i|`, and `M_j = 1` if `t_j < k(q − 1)/4 = 3328`, else `0`. Encoding in `poly_frommsg()` uses `(PARAM_Q + 1) / 2 = 1665` (reference and AArch64 `poly.c:236`; AVX2 and NEON `poly.c:812`).

Across all twelve submitted trees, decoding instead centers at `PARAM_Q / 2 = 1664` and compares `< PARAM_Q = 3329`: reference and AArch64 `poly.c` subtract `PARAM_Q / 2` in `flipabs()` (`:180`) and `PARAM_Q` in `poly_tomsg()` (`:263`); AVX2 and NEON `poly.c` load `q16x = PARAM_Q` (`:867`) and `hfq = PARAM_Q / 2` (`:868`), subtract `hfq` across all four lanes (`:878, 888, 899, 910`), and compare via `_mm256_sub_epi16(u, q16x)` (`:916`).

Exact combinatorics over `Z_q^4` (`q^4 = 122,816,065,582,081`) yield `92,215,295,752` per-bit disagreements (`0.075084%`): `70,702,819,208` (`0.057568%`) `0 → 1` flips and `21,512,476,544` (`0.017516%`) `1 → 0` flips. On uniform canonical polynomials, the exact per-polynomial mismatch probabilities are `9.1667%` (I, 128 bits), `17.4930%` (II, 256 bits), and `31.9260%` (III, 512 bits).

In live builds across all three levels in both reference and AVX2 (byte-identical on 1,000 random canonical polynomials at all three levels): an exhaustive uniform 4-tuple sweep `w ∈ [−3329, 3328]` flips `0 → 1` on all four boundary values `w ∈ {−2497, −2496, 832, 833}`; the upper-boundary tuple `(2496, 2496, 2496, 2497)` flips `1 → 0`; `89/1,000` (I), `191/1,000` (II), and `318/1,000` (III) random canonical polynomials disagree with §3.1 (showing both `0 → 1` and `1 → 0` flips); and in full `owcpa_dec`, `100/100` honest encryptions per level decrypt cleanly with `0` spec mismatches, while `99/1,000` (I), `182/1,000` (II), and `291/1,000` (III) random ciphertexts disagree with §3.1 (`94/1,000`, `174/1,000`, and `329/1,000` under an independent seed). Spec-patched controls (centering at `(q + 1)/2 mod± q` and comparing `< 3328`) produce `0` mismatches across all sweeps and random ciphertexts.

This is the same `flipabs`/`poly_tomsg` boundary defect recorded for `kem-25-11` and `kex-07-9`. Because honest decryptions stay far from the decision boundary and all twelve submitted trees match one another, the impact is limited to specification conformance (Low).

Fix: Center coefficients at `(PARAM_Q + 1) / 2` modulo `±PARAM_Q` (for example `r = caddq(caddq(x) - 1) - PARAM_Q / 2`, keeping `w_i = 0` mapped to `+1664` branchlessly) and compare `t_j < PARAM_Q - 1` (`3328`) in both scalar and vector `poly_tomsg`.

### Reproducing

```sh
sh kem-01/reproduce_poly_tomsg_boundary.sh
```

The script checks all twelve `poly.c` files by source, builds the reference and AVX2 trees (shipped and spec-patched controls) across levels I, II, and III, verifies the exhaustive uniform sweep, the `(2496, 2496, 2496, 2497)` `1 → 0` witness, 1,000 random polynomials (with Ref/AVX2 byte identity), and full `owcpa_dec` on 100 honest sessions and 1,000 random ciphertexts. The AVX2 portion is skipped if the CPU lacks AVX2, BMI2, POPCNT, or AES-NI.

## kem-01-9: Matrix rejection sampling computes len & 0x3 instead of len % 3 and drops leftover bytes on refill

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve submitted Aigis-Enc+ trees (`gen_a.c` in reference and AArch64; `genmatrix.c` in AVX2 and NEON) under both `USE_NICCS_API` and `USE_SM3` (reference and AVX2 run, AArch64 and NEON identical by source)
Discovery: Trivial
Exploitation: Diverges from Algorithm 11 whenever Loop 2 runs more than once, affecting 9 of 10 official level-I KATs and 1 of 10 level-III KATs and breaking KEM interoperability against an Algorithm-11-fixed peer (~61%–65% at I, ~0.5% at II, ~4%–6.5% at III); the sampled matrix remains uniform and all twelve submitted trees interoperate with one another
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #433](https://github.com/ngcc-dev/ngcc-harness/issues/433)

Specification §5.2 (*Symmetric Primitives*, printed p. 16 / physical PDF p. 18) and Algorithm 11 (`GenA(ρ)`, printed p. 19 / PDF p. 21) specify continuous buffered squeezing of 3-byte chunks `(ctx, z) := XOF1.Squeeze(ctx, 3)` without discarding bytes across block boundaries.

In `poly_uniform_seed()` across all twelve submitted trees — under both `USE_NICCS_API` (the active KAT/harness path, `KDF128RATE = 32`) and `USE_SM3` (`SM3_KDF_RATE = 32`) — Loop 1 squeezes 96-byte (`3 * 32`) batches while `cur + 21 < n`, and Loop 2 squeezes 32-byte batches while `cur < n` (`gen_a.c:60–62, 89–91` in reference and AArch64; `genmatrix.c:149–151, 191–193` in AVX2 and NEON). At the start of each Loop-2 refill, the code computes `off = len & 0x3;` instead of `len % 3`, followed by `for (int i = 0; i < off; i++) buf[i] = buf[len - off + 1];`. Because `len` is always `96` or `32` (both multiples of `4`), `off` is unconditionally `0`, so the two unconsumed trailing bytes (`buf[30..31]`) of every 32-byte Loop-2 pass are silently discarded on the next refill. The typo `buf[len - off + 1]` (instead of `buf[len - off + i]`) is unreachable dead code in all submitted builds because `KDF128RATE = 32` keeps `off == 0`.

In live tests across all three levels (reference and AVX2 `gen_a` are byte-identical on all 1,000 sweep seeds and all 10 KAT seeds):
- Under `USE_NICCS_API`, a 1,000-seed sweep (`4,000` quarters per level) shows `0` mismatches whenever `loop2 <= 1` (`3,017`, `3,989`, and `3,958` control quarters at I, II, and III) and `100%` mismatches whenever `loop2 >= 2` (`983/983`, `11/11`, and `42/42` quarters), causing `681/1,000` (`68.1%`, I), `11/1,000` (`1.1%`, II), and `42/1,000` (`4.2%`, III) polynomials to diverge from Algorithm 11's carry-preserving byte stream (`651/1,000`, `9/1,000`, and `55/1,000` on an independent seed sequence). Level I triggers most often because after two 96-byte Loop-1 passes the expected count sits just below `n − 21 = 107`, frequently leaving 17–21 coefficients that cannot finish in one 30-byte Loop-2 pass.
- Against the official 10 KAT keypairs (`KAT_KEM.c`, `SEED_LEN_BYTES = 64` `"seed"` DRNG, verified byte-identical to `ngcc_kat` and `kem-01/kat.sha256`), `9/10` official KATs diverge at Aigis-Enc+-I (`Count = 0–7, 9`), `0/10` at Aigis-Enc+-II, and `1/10` at Aigis-Enc+-III (`Count = 0`).
- Compiling unmodified reference `gen_a.c` with `-DUSE_SM3` (linked to a standalone SM3-256 counter-mode backend over shipped `kat_test/auxfunc.c`) reproduces the same behavior at `:89–91`: `0` mismatches for `loop2 <= 1`, `100%` mismatches for `loop2 >= 2`, and `675/1,000` (I), `9/1,000` (II), and `47/1,000` (III) diverging polynomials.
- In full reference KEM cross-interoperability over `200` sessions per level between shipped `gen_a.c` and an Algorithm-11-fixed copy (`off = len % 3` and `buf[len - off + i]`), both self-controls pass `200/200` at all three levels, while cross-interoperability fails on `121/200` (`60.5%`, `subKG+fixENC`) and `130/200` (`65.0%`, `fixKG+subENC`) at I, `1/200` (`0.5%`) in both directions at II, and `13/200` (`6.5%`) / `8/200` (`4.0%`) at III (`69.0%`/`65.5%`, `1.0%`/`1.0%`, and `6.0%`/`4.5%` under an independent seed).

This defect is distinct from `kem-01-3` (which concerns routing `kdf_init`/`kdf_squeezeblocks` onto the external ICCS DRBG under `USE_NICCS_API`): the leftover-byte drop occurs inside `poly_uniform_seed()` itself, identically under `USE_SM3` or any 32-byte-rate XOF. Dropping two unconsumed XOF bytes between refills leaves the sampled matrix `a ∈ R_q` uniformly distributed with no security loss, and all twelve submitted trees share the bug so internal interoperability holds; hence Low.

Fix: Replace `off = len & 0x3;` with `off = len % 3;` and `buf[len - off + 1]` with `buf[len - off + i]` in both the `USE_NICCS_API` and `USE_SM3` branches of `gen_a.c` and `genmatrix.c` across all twelve trees (and regenerate the KATs if the fix is adopted).

### Reproducing

```sh
sh kem-01/reproduce_gen_a_refill_drop.sh
```

The script checks both defective branches across all twelve trees by source, runs the 1,000-seed `USE_NICCS_API` sweep and official 10-KAT check on reference and AVX2 (confirming Ref/AVX2 byte identity), verifies unmodified reference `gen_a.c` under `-DUSE_SM3`, and tests 200-session full KEM cross-interoperability against an Algorithm-11-fixed peer at all three levels. The AVX2 portion is skipped if the CPU lacks AVX2, BMI2, POPCNT, or AES-NI.

## kem-01-10: `kdf_init` discards the propagating `init_random_number` allocation failure across all twelve trees, expanding matrix `A` from a zeroed DRBG context

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve submitted Aigis-Enc+ trees (`Reference_Implementation`, `Optimized_Implementation/avx2`, `Additional_Implementation/neon`, and `Additional_Implementation/aarch64` across `Aigis-Enc+-I`, `-II`, and `-III`; all twelve audited by source, Reference and AVX2 `Aigis-Enc+-I` executed on x86-64)
Discovery: Trivial
Exploitation: If the propagating `seed_material` allocation inside contest `drng.c` fails during `kdf_init`, `kem_keygen` returns 0 with a broken key pair whose `pk` embeds true `rho` while `b` was computed under a zeroed `DRNG_ctx` (`ss_enc != ss_dec`), `kem_enc` returns 0 with a ciphertext that honest `kem_dec` does not match, and `kem_dec` returns 0 without reporting the FO re-encryption fault; no secret-key, message, shared-secret, or forgery recovery from public data is demonstrated (`Q1 = No` for those assets)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; AVX2, NEON, and AArch64 twelve-tree scope audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #600](https://github.com/ngcc-dev/ngcc-harness/issues/600)

Auditing all twelve submitted Aigis-Enc+ `Makefile`s shows that every tree — not only the three `Reference_Implementation` trees reported in issue #600, but also all nine `Optimized_Implementation/avx2`, `Additional_Implementation/neon`, and `Additional_Implementation/aarch64` trees — compiles its official ICCS KAT target (`KAT_KEM.c`) with `-DUSE_NICCS_API`. Under `USE_NICCS_API`, `kdf_init(kdfstate *state, const uint8_t *input, int inlen)` in `hashkdf.c` (`:91–93` in Reference and AArch64; `:150–152` in AVX2; `:149–151` in NEON) is declared `void` and discards the integer return status of `init_random_number(state, input, inlen)` during public matrix `A` expansion (`gen_a.c:50` in Reference and AArch64; `genmatrix.c:139` in AVX2 and NEON).

Inside contest `drng.c`, `SM3_DRNG_Instantiate` zeroes `*state` (`V = 0`, `C = 0`, `reseed_counter = 0`) before allocating `seed_material` with `malloc(MAX_INT(nonce_len_bytes, SEEDLEN))`. On the matrix-`A` `kdf_init` path this is `55`, `55`, or `65` bytes at levels I, II, and III (the level-III `SEED_BYTES + 1 = 65` input exceeds `SEEDLEN = 55`). If that allocation returns `NULL`, `init_random_number` returns `DRNG_MEMORY_ALLOCATION_FAILED` (`-2`), which `kdf_init` drops; subsequent `kdf_squeezeblocks` calls squeeze matrix rows from the all-zero `DRNG_ctx` regardless of `rho`. Separate `SM3_df` allocation return statuses are themselves ignored and `SM3_DRNG_Instantiate` can return success after those failures; the registered witness targets only the first, propagating `seed_material` failure and does not test every `SM3_df` allocation.

Separating the 12-tree source audit from x86-64 runtime execution, building unmodified `Reference_Implementation/Aigis-Enc+-I` and `Optimized_Implementation/avx2/Aigis-Enc+-I` with `-Wl,--wrap=malloc` failing the first `kdf_init` allocation confirms in both trees:
- **`kem_keygen`:** `init_random_number` returns `-2`, `kem_keygen` returns `0` with `pk` carrying the true random `rho` while `A[0][0]` was expanded from the zeroed `DRNG_ctx`, and every subsequent honest `kem_enc` / `kem_dec` round trip disagrees (`agree = 0`).
- **`kem_enc`:** `kem_enc` returns `0` encrypting fresh `m` under the faulted matrix while `kem_dec` derives a different key (`agree = 0`).
- **`kem_dec`:** `kem_dec` returns `0` without propagating the FO re-encryption fault (re-encryption mismatches `ct` with `fail = 1`, though `kem-01-1`'s `cmov(buf, buf2, ...)` defect leaves `ss` unreplaced unless `kem-01-1` is fixed).

This complements `kem-01-5` (which covers unchecked `pseudohash`/`pseudoXOF` wrappers `Hash2` and `kdf128`/`256`/`512` in `hashkdf.c`). Here the tested failure is the propagating `seed_material` allocation inside contest `drng.c`, secret `(s, e)` and `m` are still sampled from unfaulted calls, and no secret-key/message/shared-secret/forgery recovery from public data is demonstrated (`Q1 = No` for those assets), so severity is Low.

Fix: Change `kdf_init` and `gen_a` / `genmatrix` to return an `int` error code, propagate nonzero statuses from `init_random_number` out of `kem_keygen`, `kem_enc`, and `kem_dec`, and zeroize outputs on failure (or expand `A` with an internal stack-only XOF without heap allocation).

### Reproducing

```sh
sh kem-01/reproduce_kdf_init_oom_fail_open.sh
```

The standalone witness audits `-DUSE_NICCS_API` in `Makefile` (when present) and `#ifdef USE_NICCS_API` / `void kdf_init` in `hashkdf.c` alongside `gen_a.c`/`genmatrix.c` call sites across all 12 submitted Reference, AVX2, NEON, and AArch64 trees by source, then builds and executes `Reference_Implementation/Aigis-Enc+-I` (plus `Optimized_Implementation/avx2/Aigis-Enc+-I` when the host CPU supports AVX2, BMI2, POPCNT, and AES-NI) under link-time `malloc` fault injection across `kem_keygen`, `kem_enc`, and `kem_dec` against an unfaulted control. The injected failure is the first, propagating `seed_material` allocation only; ignored `SM3_df` failures and the other levels/architectures are not executed.
