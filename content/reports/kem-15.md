<!-- synchronized report: kem-15/report.md -->
Candidate: FLIT
Family: Lattice (NTRU-like KEM)
Archive: [FLIT.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/FLIT.zip) (SHA-256: `6c560f434b347fbac8334f55b9ba2838cb1cf885d5aa25e95acb66ed6c6de0fe`)

## kem-15-1: FLIT512 reference and optimized implementations silently derive different keys

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Submitted FLIT512 reference and AVX2 implementations
Discovery: Trivial
Exploitation: Mixing the two official implementations causes silent session-key mismatch
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-29
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UJMEBKKD3OZ3QHPHEARB2WBINLVX5RR7/)

The FLIT512 AVX2 `poly_compress_and_pack` omits the reference implementation's `& 0x1FF` reduction in its nine-bit compression branch (`poly.c:299–331`). For coefficients 3326–3328 the reciprocal quotient is 512; the reference maps it to zero, while the optimized packer lets bit 9 spill into the next field.

Both implementations self-verify. With the same seed they also generate identical public and secret keys, but their ciphertext and shared secret differ. Each cross-decapsulation returns `0` while deriving a key different from the sender's; the API uses `0` for both its acceptance and implicit-rejection paths, so this value does not show which path ran. Across the ten submitted KAT seeds, ciphertext and shared secret differ in eight records; the local fresh-seed witness below produces a one-byte ciphertext difference and silent mismatch in both directions.

This is a limited interoperability and correctness failure, not a confidentiality break, hence Low.

Follow-up response: the [FLIT team's 2026-09-29 post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VRUXVADZDQ6DMCIH2BPPGKOF54UOFAOI/) confirms the archived package's interoperability behavior and the missing mask as its cause. The team says it had independently identified the defect before the public report.

### Proposed fixes

The [FLIT team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VRUXVADZDQ6DMCIH2BPPGKOF54UOFAOI/) proposes adding `& 0x1FF` in the optimized nine-bit compression branch and points to its [updated implementation](https://github.com/MathEternal/FLIT-NGCC). This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-15/reproduce_interop.py
```

The script builds both archived implementations in a temporary directory, exercises their submitted APIs with one common seed, checks self-decapsulation controls, and prints `CONFIRMED kem-15-1` only when both cross-decapsulations silently derive the wrong key.

## kem-15-2: Optimized equality check accepts invalid ciphertexts and exposes a plaintext-checking oracle

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All five AVX2 trees: FLIT128/256/512 and FIPS202 OPT128/256
Discovery: Moderate
Exploitation: Near-total bypass of re-encryption rejection on unrelated ciphertexts and a plaintext-checking oracle; full key recovery not executed
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KP5VT25RVLVRBBJ7XFPTNMBSZV6PIPEN/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/b1b7e429d4bf9673f2040f3e951df827a6d0dbe6/flit-opt-verify-fo-bypass)
Follow-up source: [FLIT team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/35QW2XAG22E5OWR3HRRVTD5HAKEDITQH/)

The optimized equality check folds ciphertext differences into a 64-bit word and returns `(-(int64_t)r)>>63` (`verify.c:18–38`). This is not a nonzero test and also invokes signed-overflow undefined behavior at `r=2^63`. In our GCC 15.2 build it reported equality for about 3.8% of ciphertexts with one to four random bit changes; reference and patched controls rejected all of them. Bit 63 of the OR-folded difference is set for essentially every ciphertext that decrypts to a different message, so rejection fails far more broadly than the low-bit edit rate suggests. A direct 2,000-pair comparison of unrelated 1 KiB inputs found 2,000 false equalities, while the reference rejected all 2,000. The exact frequency and edge behavior depend on the compiler.

The result feeds the Fujisaki–Okamoto conditional move (`kem.c:107–126` in the FLIT128/256/512 optimized trees; 106–125 in FIPS202 OPT128/256). When an invalid ciphertext is misclassified, decapsulation returns the accept-path KDF value. For five such ciphertexts the witness recomputed that value from the public key, ciphertext, and correct plaintext guess, while a wrong guess failed. The mismatch return is `-1` rather than `1`, so the AVX2 conditional move's byte mask becomes `0x01`; even correctly rejected ciphertexts replace only bit 0 of each pre-key byte with the rejection secret. The witness establishes a plaintext-checking oracle, but no FLIT key-recovery or IND-CCA distinguisher has been completed, so the finding is High.

### Proposed fixes

The original post proposes replacing the return expression with a constant-time 64-bit nonzero fold whose result is exactly 0 or 1. The [FLIT team reports](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/35QW2XAG22E5OWR3HRRVTD5HAKEDITQH/) applying `return (int)((r | (UINT64_C(0) - r)) >> 63);` in all five affected trees, states that this also restores the conditional move, and reports that the corrected trees pass its rejection-path regression tests with unchanged KATs. The change is committed to the team's [GitHub repository](https://github.com/MathEternal/FLIT-NGCC); the frozen submission is unchanged. This records the fix without evaluating it.

### Reproducing

```sh
./kem-15/reproduce_fo_bypass.sh
python3 kem-15/reproduce_random_compare.py
```

## kem-15-3: The FIPS202 variants generate predictable keys because their RNG is never seeded

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All four submitted additional FIPS202 REF/OPT128 and REF/OPT256 implementations; the primary SM3 variants are not affected by this RNG path
Discovery: Trivial
Exploitation: A fresh process's first key pair and encapsulation are reproducible from public source, permitting private-key reconstruction and decapsulation
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

All four FIPS202 trees link their own `rng.c` in their normal Makefile builds (`Implementations/README.md:83`). It initializes `rng_seed` to 32 zero bytes and `rng_ctr` to zero; `randombytes` draws SHAKE256 from that fixed seed and counter (`rng.c:16–40`). Their PKE key generation, KEM fallback-key generation and encapsulation call this `randombytes` (`indcpa.c:33`, `kem.c:32,59`). Nothing in the submitted KEM API calls `randombytes_init`. The KAT driver seeds a *different* object, `drng_algorithm` (`KAT_KEM.c:103–108`), so even its varying test seeds do not seed the RNG that key generation uses.

Consequently an attacker can start a fresh copy of the submitted FIPS202 implementation, regenerate a victim's first public/secret key pair, and decapsulate ciphertexts addressed to that public key. This violates the 128- and 256-bit KEM security targets, without relying on a weak entropy source or on KAT-only behavior. The finding is limited to these additional implementations: explicitly calling the separate `randombytes_init` function before use changes their output, but that call is not part of the submitted KEM API.

### Reproducing

```sh
python3 kem-15/reproduce_fips202_unseeded_rng.py
```

The witness builds each of the four frozen trees and runs its KEM API in separate processes after two different external-DRBG seeds. It requires identical key pairs, ciphertexts and shared secrets in those runs. As a negative control, explicit initialization of the internal RNG with different seeds must change the outputs.

## kem-15-4: The FLIT512 AVX2 inverse NTT overflows and breaks its own round trips

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Submitted FLIT512 AVX2 implementation; the FLIT512 reference and FLIT128/256 AVX2 trees did not fail
Discovery: Moderate
Exploitation: About 1.6×10⁻⁴ of honest encapsulations give a ciphertext that silently decapsulates to a different key; no secret-dependent decapsulation failure demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-11-12
Original source: [GitHub issue #29 follow-up](https://github.com/ngcc-dev/ngcc-harness/issues/29#issuecomment-6812670759)
Follow-up source: [GitHub issue #39](https://github.com/ngcc-dev/ngcc-harness/issues/39)

The FLIT512 branch of `invntt_avx` adds each butterfly pair in 16-bit lanes and subtracts Q once from lanes above Q−1 (`ntt_avx.c:250–252`). Its comment assumes that the sum stays below 2Q (`:120`). However, the input from the AVX2 base multiplication is a signed Barrett representative. Negative sums are never reduced and can wrap around int16 over the seven layers, leaving one coefficient wrong modulo Q. The reference inverse NTT freezes every sum (`ntt.c:235`).

We ran the archived API over the archived KAT seed stream. In 8 of 50,000 round trips the AVX2 build's encapsulated and decapsulated shared secrets differed, first at iteration 11058, and every call returned 0. The reference build failed none. So did the AVX2 build with only `poly_invntt_tomont` switched to the scalar `invntt_tomont` (`poly.c:92`). An instrumented build attributed every failure to a wrap in encapsulation's `h·r` product (`indcpa.c:94–95`). Wraps in decryption's `f·c` product occurred in 12 other round trips and changed no shared secret.

The failure rate is far from negligible, but the demonstrated effect is an honest session that silently derives mismatched keys. No decapsulation oracle on the secret key is shown, hence Low.

The reporters' issue #39 restates the finding with 24 failures in 200,000 iterations. It adds a primitive-level differential in which `invntt_avx` differs from the scalar inverse in 28 of 200,000 random inputs, each time in one coefficient, offset by 1441 modulo Q. We have not rerun those larger counts.

### Reproducing

```sh
sh kem-15/reproduce_avx2_invntt.sh
NGCC_LONG=1 sh kem-15/reproduce_avx2_invntt.sh
```

The script builds the archived reference and AVX2 FLIT512 trees with their Makefile flags, outside the source tree, and requires an AVX2 CPU. The AVX2 build must fail first at iteration 11058, while the reference and scalar-inverse controls must not fail. A copy that counts int16 wraparounds in the sum must attribute each failure to encapsulation and none to decapsulation. The long run uses 50,000 iterations and adds FLIT128 and FLIT256 AVX2 controls.

## kem-15-5: FLIT512 AVX2 base multiplication writes past stack arrays

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Submitted FLIT512 AVX2 implementation, in key generation, encapsulation and decapsulation
Discovery: Trivial
Exploitation: Fixed 8- and 16-byte stack writes on every operation; a clang build fails every round trip, but no useful attacker control over the overwritten values, memory disclosure, or control-flow effect is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, for the clang failure; stack-overflow localization by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-12
Original source: [GitHub issue #29 follow-up](https://github.com/ngcc-dev/ngcc-harness/issues/29#issuecomment-6812670759)

`basemul_avx_16x` declares six 8-element `int16_t` arrays (`basemul_avx.c:704`), but its two reduction loops load and store eight lanes at offsets 0 and 4 (`:727–746`). The second pass reads four elements past `ea`, `oa`, `eb` and `ob`, and writes four past `sa` and `sb`. `baseinv_avx_32x` stores 32-byte vectors into the 16-byte rows `esq[k]` and `osq[k]` (`:771`, `:789–790`), so its second row writes 16 bytes past both arrays. AddressSanitizer reports all eight accesses in the first key generation. The base multiplication also runs on `h·r` in encapsulation and on `f·c` in decapsulation.

The writes land on whatever the compiler places next to those arrays. In our gcc 15.2 build the layout happens to be harmless. With clang 21 the same source failed all 200 tested round trips, and enlarging the arrays removed every failure. The written values depend on secret and ciphertext coefficients, but they go to fixed offsets in the same frame, and no further control is shown, hence Low.

### Reproducing

```sh
sh kem-15/reproduce_avx2_stack_overflow.sh
```

The script builds the archived FLIT512 AVX2 tree with AddressSanitizer and requires out-of-bounds stack writes in both functions, while a copy with enlarged arrays runs cleanly. If an x86 clang is available, the unmodified tree must fail all 200 round trips and the enlarged copy none.

## kem-15-6: Reference decoding branches on each bit of the decoded message and of the private key

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference FLIT128, FLIT256 and FLIT512, and the FIPS202 reference variants; the AVX2 implementations pack without a branch
Discovery: Trivial
Exploitation: Local branch trace of the decoded message bits and of the private polynomial before the re-encryption check; no extraction demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

`poly_decode_to_msg` thresholds the decrypted coefficients into a binary polynomial and multiplies it by the private `f1`. Both operands are first packed into machine words by `f1_pack`, which sets a bit under `if (src->coeffs[i] & 1)` (`decode.c:135–143`, called at `:259–260` and `:287–288`). Decapsulation reaches this before the re-encryption check.

With the Makefile's `-O3 -march=native`, GCC 15.2 keeps the test as `testb $1` followed by a conditional jump. One decapsulation's branch trace therefore gives the decoded bits, from which the message and shared secret follow, and the bits of `f1`, which is fixed per key. No timing measurement or extraction was made.

Constant-time fix (easy, hence Low): pack with a shift and OR of the masked bit.

### Reproducing

```sh
d=kem-15/Implementations/Reference_Implementation/FLIT128
gcc -O3 -march=native -w -I"$d" -S "$d/decode.c" -o - | grep -c 'testb	$1, (%r'
```

A nonzero count shows the per-bit test in the compiled decoder. No timing was measured.

## kem-15-7: The KEM API ignores declared input lengths and over-reads short buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All ten submitted trees: reference and AVX2 FLIT128, FLIT256 and FLIT512, and the FIPS202 REF/OPT128 and REF/OPT256 variants
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short ciphertext or public key; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; public-key over-read by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/WBZXDKPNPVKCUDIP25S2T6JPEO3F4LQT/)

`kem_enc` and `kem_dec` discard `pk_len_bytes`, `sk_len_bytes` and `ct_len_bytes` (`KEM_AlgorithmInstance.c:60,73–74`, identical in all ten trees), and the functions they call read their inputs at compile-time sizes. Under AddressSanitizer, an honest ciphertext in a heap buffer of one byte, or one byte short, gave an out-of-bounds read in `poly_unpack_and_decompress` during decapsulation (`poly.c:260–271` in the reference trees, a 16-byte load at `poly.c:376` in the AVX2 FLIT128 and FLIT256 trees, `:393–400` at FLIT512). A public key one byte short gave an out-of-bounds read in the public-key hash during encapsulation (`kem.c:65`; `:64` in the FIPS202 trees). All ten trees behaved this way. Full-length inputs ran cleanly and decapsulated to the encapsulated key. Callers that pass complete inputs are unaffected.

### Reproducing

```sh
sh kem-15/reproduce_short_ciphertext.sh
```

The AVX2 AddressSanitizer builds use `-mavx2 -mbmi2 -mpopcnt -mpclmul` without the Makefile's `-march=native`. The FLIT512 AVX2 build leaves `basemul_avx.c` uninstrumented, because a stack overflow in that file would otherwise stop key generation first.

## kem-15-8: Algorithm 1 does not compute the product it specifies for any FLIT block size

Severity: Low
Status: Confirmed
Layer: Design
Affected: The written base multiplication (Algorithm 1) for FLIT128, FLIT256 and FLIT512; the submitted implementations use a different recursion and are unaffected
Discovery: Trivial
Exploitation: None; a multiplier written from Algorithm 1 computes wrong ring products
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-encapsulation/kem-15_FLIT)

Algorithm 1, `KaratsubaMul(a, b, ζ, k)` (physical p. 4), is specified to return `a·b mod (X^k − ζ)`. It is the base-case product of the NTT, with `k` equal to 4, 8 or 16 depending on the parameter set.

For `k > 2` the algorithm splits `a = a0 + X^(k/2)·a1` and `b = b0 + X^(k/2)·b1`. It calls itself on `(a0, b0)`, `(a1, b1)` and `(a0 + a1, b0 + b1)` with the same `ζ` and size `k/2`, and returns `(D0 + ζ·D1) + X^(k/2)·(D2 − D0 − D1)`. Each recursive call returns a product reduced modulo `X^(k/2) − ζ`. The combination step needs the unreduced products, because `X^(k/2)` is not congruent to `ζ` modulo `X^k − ζ`.

Take `a = b = X` and `k = 4`. Then `a0 = b0 = X` and `a1 = b1 = 0`. The base case gives `D0 = ζ` and `D2 = ζ`, and `D1 = 0`, so the algorithm returns `ζ`. The product is `X^2`. Executed literally, the algorithm matches schoolbook multiplication at `k = 2` and differed on 2,000 of 2,000 random inputs for each of `k = 4, 8, 16`.

The submitted code does not use this recursion. `basemul_K` splits each operand into its even and odd coefficients, so that the sub-products are taken modulo `Y^(k/2) − ζ` with `Y = X^2`, which is valid (`ntt.c:303–359` in the reference FLIT128 directory). The Output line of Algorithm 1 states the intended result, and the code computes it.

An implementation that follows Algorithm 1 literally computes wrong ring products for all three parameter sets and reproduces none of the submitted keys or ciphertexts. No security consequence is shown.

### Reproducing

```sh
pdftotext -f 4 -l 4 -layout kem-15/kem-15-spec.pdf - | sed -n '/^Algorithm 1 /,/^11:/p'
sed -n '303,359p' kem-15/Implementations/Reference_Implementation/FLIT128/ntt.c
```

This is a source witness.

## kem-15-9: Hash, PRF and KDF failures return success with unwritten buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: FLIT128, FLIT256 and FLIT512, reference and optimized implementations; the FIPS202 variants map the macros to SHA-3 and SHAKE, which do not allocate
Discovery: Moderate
Exploitation: If one helper allocation fails, key generation returns a working key pair decoded from stale stack data, and encapsulation or decapsulation returns 0 with the caller's unwritten buffer or a key the previous session's recipient computes; no use by an outsider is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; previous-recipient consequence by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #102](https://github.com/ngcc-dev/ngcc-harness/issues/102)

`hash_g`, `prf` and `kdf` are macros over the contest's `pseudohash` and `pseudoXOF` that discard their status (`symmetric.h:27–31, 41–63`), and `crypto_kem_keypair`, `crypto_kem_enc` and `crypto_kem_dec` return 0 (`kem.c:34, 75, 127`). Both helpers return an error without writing their output when one of their fixed-size allocations fails (`auxfunc.c:486–497`). Algorithm 8 samples `f` and `g` from `PRF(z, κ)`, and Algorithms 12 and 13 end with `KDF` (physical pp. 10–11). One failure has three effects:

- In `poly_ternary_p` (`poly.c:666–701`; optimized `:922–957`), `f` or `g` is decoded from the buffer's previous contents. In all six trees key generation returned 0 with a key pair that round-trips and a public key different from the unfaulted one. The buffer held earlier PRF output of the same key generation (a rejected `f`, or the accepted `f`'s bytes when `g` is sampled) or other data that changed with the DRBG seed; never a public value.
- In the final `kdf` (`kem.c:74, 126`), `kem_enc` and `kem_dec` return 0 with the caller's `ss` unchanged, also for a modified ciphertext, where Algorithm 13 returns `KDF(ρ, H(c))`.
- In `hash_g` during encapsulation (`kem.c:66`), `kr` keeps the previous call's `K̄ ‖ H(c)`, so the key is `KDF(K̄_prev ‖ H(c))`, which the previous recipient computes; the new recipient disagrees.

Every failing allocation is a fixed-size buffer in the contest helper, and each result serves only an earlier party, the caller's own buffer, or nobody, hence Low.

Fix: Make the macros functions that return the helper status, check it in `poly_ternary_p`, `indcpa_*` and `crypto_kem_*`, and clear outputs on failure.

### Reproducing

```sh
sh kem-15/reproduce_hash_alloc_failure.sh
```

The witness checks the cited lines, builds the six trees with the Makefiles' GCC flags and `malloc` wrapped, and fails one allocation in the `g` PRF, the final `kdf` and a second encapsulation's `hash_g`. Unfaulted controls must agree and must not give the previous recipient's key. It takes about 20 seconds.
