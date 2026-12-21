<!-- synchronized report: kem-14/report.md -->
Candidate: DTRU
Family: Lattice-based (NTRU)
Archive: [DTRU.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/DTRU.zip) (SHA-256: `ed443d6a9e2e6c50e4956e9b30ce078ae0598a8846962d04b9894cac0816527b`)

## kem-14-1: Caller-declared ciphertext length overflows a decapsulation stack buffer

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All seven reference parameter-set source trees; runtime-confirmed in DTRU-Light and DTRU-1024
Discovery: Trivial
Exploitation: In-process memory corruption and process termination; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23
Follow-up source: [DTRU team's confirmation and fix](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4R7ZY3HCMZEPEUVGK2F27X4BYP5Z6AZV/)

The official `kem_dec` API accepts a caller-supplied `ct_len_bytes`, but the reference implementation does not verify it against the instance's fixed ciphertext length. It copies that many bytes into a stack buffer sized for the fixed ciphertext plus `Z` and a short prefix, then writes `Z` at offset `ct_len_bytes`. A correctly allocated, longer input therefore causes an out-of-bounds stack write inside decapsulation. The same unchecked loops appear in all seven reference source trees.

For DTRU-Light, a valid 512-byte ciphertext decapsulates to the honest shared secret; passing those same bytes followed by 48 allocated zero bytes with declared length 560 aborts with stack-smash detection. DTRU-1024 behaves likewise at lengths 1280 and 1360. The effect is memory corruption and availability loss, not a demonstrated confidentiality break. An application that enforces the exact ciphertext length before calling the library can avoid this path, but the submitted API does not enforce that requirement itself.

The DTRU team confirmed the missing validation. Its broader review also found that some optimized paths read the fixed ciphertext size even when the caller supplied a shorter allocation; that is the undersized-input manifestation of the same missing API-length validation.

### Proposed fixes

The [DTRU team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4R7ZY3HCMZEPEUVGK2F27X4BYP5Z6AZV/) proposes exact fixed-ciphertext-length checks before processing or buffer access in every reference, AVX2, resource-optimized, and ARM decapsulation entry point. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kem-14 exploit
```

The witness tests two independent instances, gives the library an input allocation matching the declared length, checks normal decapsulation first, and isolates each crash in a subprocess. It prints `ATTACK kem-14-1 ... CONFIRMED` for both.

## kem-14-2: Decapsulation return value exposes the implicit-rejection branch

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All seven reference parameter sets; the DTRU team reports fixing the wider implementation set
Discovery: Trivial
Exploitation: Ciphertext-validity oracle through the public return value; no standalone IND-CCA break demonstrated
Credit: 赵运磊 (on behalf of the DTRU team)
Date: 2026-09-27
Original source: [DTRU team's PKC Forum disclosure and fix](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4R7ZY3HCMZEPEUVGK2F27X4BYP5Z6AZV/)

The specified FO transform uses implicit rejection: an invalid ciphertext yields a pseudorandom rejection key without revealing which branch was selected. Every reference `kem_dec` instead ends with `return fail;`, returning `0` after successful re-encryption and `1` after failure even though the shared-secret buffer is selected in constant time. Thus a correctly sized modified ciphertext exposes its validity directly through the API.

This signal alone is not a demonstrated IND-CCA break: explicit-rejection FO variants can be secure, and the contest API has an error return. The finding is the implementation's violation of DTRU's specified implicit-rejection contract. The DTRU team confirmed the discrepancy.

### Proposed fixes

The [DTRU team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4R7ZY3HCMZEPEUVGK2F27X4BYP5Z6AZV/) proposes retaining constant-time key selection, returning `0` on every correctly sized decapsulation, and reserving negative returns for public-API input errors. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kem-14 exploit-rejection-contract
```

The witness first checks an honest encapsulation, then changes one ciphertext byte and requires the submitted decapsulator to return `1` while producing a deterministic rejection key. It also source-checks the same `return fail;` path in all seven reference trees and prints `ATTACK kem-14-2 ... CONFIRMED`.

## kem-14-3: Rejection key omits the specified public-key binding

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All seven reference parameter sets
Discovery: Trivial
Exploitation: Correlated keys with different public keys and equal rejection seeds alias on every rejected ciphertext; no honest-key IND-CCA break demonstrated
Credit: 赵运磊 (on behalf of the DTRU team)
Date: 2026-09-27
Original source: [DTRU team's PKC Forum disclosure](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4R7ZY3HCMZEPEUVGK2F27X4BYP5Z6AZV/)

The specification derives the rejection key as `H1(ID(pk), z, c)`. All seven reference implementations instead compute `pseudohash(512, c || z)`: `ID(pk)` is absent, the operands are reversed, and the ordinary hash is reused without the specified domain separation. Consequently, distinct keys containing the same rejection seed return the same rejection key for a common invalid ciphertext, even when their public keys differ.

The submitted generator samples `z` independently, so this correlated-key witness is not an attack on honestly and independently generated keys and does not establish an IND-CCA break. It demonstrates precisely the missing multi-key binding that the specified `ID(pk)` input is intended to provide. The DTRU team independently identified the omission.

### Proposed fixes

The [DTRU team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4R7ZY3HCMZEPEUVGK2F27X4BYP5Z6AZV/) announces an updated implementation after noting that the code omits the specification's `ID(pk)` input. This section records the proposal without inferring implementation details or evaluating it.

### Reproducing

```sh
make -C kem-14 exploit-rejection-contract
```

The witness generates two different keys, copies only the first key's 32-byte rejection seed into the second secret key, and decapsulates one invalid ciphertext under both. The rejection keys become identical; retaining the second key's original seed is a negative control and produces a different value. It prints `ATTACK kem-14-3 ... CONFIRMED`.

## kem-14-4: Ring-paired DoubleE8 blocks invalidate DTRU's failure estimates

Severity: Medium
Status: Proof gap
Layer: Design
Affected: DTRU-648, DTRU-768, DTRU-1024, conditionally DTRU-Prime, DTRU-1536 and DTRU-2048; DTRU-Light is a control
Discovery: Hard
Exploitation: Covariance-aware failure estimates undermine the submitted proof, but no full-size failure search or key recovery was executed
Credit: Yuyang Xiao, Institute of Software, Chinese Academy of Sciences <xiaoyuyang2023@iscas.ac.cn>
Date: 2026-09-28
Follow-up source: [DTRU team's 2026-10-11 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SSPKWGRGYHHFDLAU3QOVVLI6QNUVTM4U/)

Reference: [Xiao, ePrint 2026/2250](https://eprint.iacr.org/archive/2026/2250/1790598276.pdf)

The specified DoubleE8 decoder joins an E8 octet with coefficients shifted by `n/2` (§1.1 and Algorithm 2, physical pp. 2–3). The submitted DTRU-768/-1024/-1536/-2048 code does the same (`poly.c:159`, `:151`, `:180`, `:151`); DTRU-648 instead shifts by 320 (`poly.c:159`), leaving four `n/2`-separated pairs within each 16-coefficient block. Multiplication in `Z[x]/(x^n-x^(n/2)+1)` couples those pairs, whereas the submitted DFR analysis treats decoder inputs as independent (Theorem 1 and §2.3, physical pp. 8–9). Xiao's covariance-aware model gives block eigenvalues around 0.3 and 1.6–2.1 times the marginal variance. Its uncapped first-failure estimates are about `2^85.4`, `2^97.9`, `2^104.6`, `2^96.3`, `2^100.7` and `2^110.8` in the Affected order above, 50–110 bits below the submitted DFR exponents. At the call's `2^80` decapsulation ceiling, Table 5 gives total costs of `2^83.7`, `2^86.0`, `2^98.9`, `2^79.8`, `2^94.5` and `2^116.1`. DTRU-Light's power-of-two ring does not have this pairing. For odd-dimensional DTRU-Prime, the specification does not state the DoubleE8 layout; its listed result is conditional on Xiao's assumed offset `floor(n/2)=543`.

A failing honest encapsulation is recognizable from its known shared key. The paper develops directional follow-ups and a toy secret-correlation experiment, but no full-size recovery. Its normal-tail fits use 200 ciphertexts and extrapolate the extreme tails. Its DTRU-648 and Prime exponents assume offsets different from those in the delivered code, so those numbers are conditional rather than code-specific estimates. The result therefore establishes a substantive failure-proof gap rather than a completed attack.

Further extension to Xiao's analysis: direct public multiplication-matrix calculations on all five tricyclotomic dimensions give paired correlations around `-0.65` and normalized 16-row covariance eigenvalues from about 0.27 to 2.12. This independently certifies structural non-independence, not the extreme-tail DFR estimates. Even the submission's own DFR values leave Theorem 3's `(qH+qD) delta` term far above every target when `qD=2^80` (physical p. 12).

In its 2026-10-11 response, the team says its DFR tests arrange tricyclotomic coefficients consecutively to avoid correlated pairs and reports four reduced-strength stress tests. That arrangement differs from the frozen decoder's eight-plus-eight layout above; the stress tests do not establish the submitted full-strength tail bounds. The team says a formal justification will follow. No revised scheme is evaluated here.

### Reproducing

```sh
python3 kem-14/reproduce_dtru_covariance.py
```

The dependency-free certificate constructs the multiplication rows, checks their paired correlations and spectrum, and evaluates the submitted DFR exponents at `2^80` queries. It does not reproduce the paper's tail fitting or a key-recovery attack.

## kem-14-5: The printed DoubleE8 generator matrix and decoder input differ from the submitted code

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All seven parameter sets (generator matrix and Algorithm 2 line 2); checked in the reference implementations
Discovery: Trivial
Exploitation: An encoder written from the specification produces ciphertexts that the submitted code rejects; no cryptographic attack shown
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance; generator-matrix comparison by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-encapsulation/kem-14_DTRU)

The specification encodes four message bits as `(m_4i, …, m_4i+3)·H`, with the rows of `H` printed as 11110000, 00111100, 00001111 and 01010101 (physical p. 3; Algorithm 1, physical p. 4). The submitted `encode_e8` maps bits 0 to 3 of a nibble to 10101010, 11110000, 00111100 and 00001111 (`coding.c:106–113`), and coefficient `8i + j` takes bit `j` of the result (`DTRU-768/poly.c:135`). The two maps produce the same sixteen codewords and assign them to different messages. No ordering of the four message bits makes them agree; with bit `k` of the nibble as `m_4i+k` they agree on 2 of 16 messages. `encode_e8` is the same in all 42 `coding.c` files.

Algorithm 2 line 2 (physical p. 4) declares a vector `v` of 16 coordinates and lists 15: `t_8i, …, t_8i+7, t_8i+1+n/2, …, t_8i+7+n/2`. Line 4 then reads `v_15`. The code takes `t_8i+j` and `t_8i+j+n/2` for `j = 0, …, 7` (`DTRU-768/poly.c:158–159`), the reading that matches the factor `1 + x^(n/2)` of Algorithm 1. This part, which the reporters identified, is a misprint with one obvious correction.

The message determines the encryption randomness and the shared key. An implementation that encodes with the printed `H` therefore sends ciphertexts that the submitted code decapsulates to a different message and rejects, and it does not reproduce the test vectors. The code is consistent with itself. No security consequence is shown.

### Reproducing

```sh
pdftotext -f 3 -l 4 -layout kem-14/kem-14-spec.pdf - | grep -E '[01]( +[01]){7}|v ←'
d="kem-14/Implementations and Test_Vectors/Implementations/Reference_Implementation/DTRU-768"; sed -n '106,113p' "$d/coding.c"; sed -n '154,160p' "$d/poly.c"
```

This is a source witness.

## kem-14-6: Performance-optimized DTRU AVX2 code writes a polynomial past a stack array and reads past the public key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Performance-optimized DTRU-2048 (NGCC API) and DTRU-1536 (the tree's `kem.c` API only) for the overrun; performance-optimized DTRU-Light for the public-key read; the reference, resource-optimized and other performance-optimized sets are not affected
Discovery: Trivial
Exploitation: Every DTRU-2048 encapsulation and decapsulation reads 4096 bytes past two stack polynomials and writes 4096 bytes past a third; DTRU-Light encapsulation reads 6 bytes past an exactly sized public key and faults when it ends at a page boundary; no attacker control, disclosure or changed output shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #50](https://github.com/ngcc-dev/ngcc-harness/issues/50)

`poly_add_avx2` adds 128 coefficients per iteration but runs `DTRU_N/8/8` iterations (`performance-optimized/DTRU-2048/poly.c:103`; likewise DTRU-1536), twice the polynomial length. The neighbouring `poly_reduce_avx2` uses `DTRU_N/8/16` (`:21`). `pke_enc_avx2` calls it as `poly_add_avx2(&sigma, &hr, &e)` on stack polynomials (`dtru.c:82, 92`). Every DTRU-2048 encapsulation, and the re-encryption in every decapsulation (`KEM_AlgorithmInstance.c:95, 134`), therefore reads 4096 bytes past `hr` and `e` and writes their sums past `sigma`. The DTRU-1536 NGCC wrapper calls the scalar `pke_enc`; there the overrun is reached only through the tree's `kem_enc_avx2` and `kem_dec_avx2` (`kem.c:199, 235`).

DTRU-Light's `unpack_pk_avx` loads 16 bytes at `a + 20i + 10` (`pack.c:238`). For i = 31 this reads 6 bytes past the 640-byte public key on every encapsulation (`dtru.c:48`). A comment at `pack.c:236–237` notes the possible over-read.

Under GCC AddressSanitizer, a DTRU-2048 encapsulation reports 32-byte writes past `sigma` and reads past `hr` and `e`; with the bound `DTRU_N/8/16` it is clean. With the Makefile flags, GCC and Clang builds produce the same outputs as the reference and the corrected copy, because the overrun lands in the not-yet-written `c`. A DTRU-Light encapsulation of an exactly sized key that ends at an inaccessible page dies with SIGSEGV; with 6 bytes of slack it succeeds. The overrun has a fixed size, its values come from the encryptor's own polynomials, and no build we tried changed an output, hence Low.

Fix: Loop to `DTRU_N/8/16` in `poly_add_avx2`, and decode the last 10 public-key bytes from a padded copy.

### Reproducing

```sh
sh kem-14/reproduce_avx2_overruns.sh
```

The script checks the cited lines and runs DTRU-2048 with AddressSanitizer, both as shipped and with the corrected bound. It compares their outputs with the Makefile flags over 20 round trips. It also runs DTRU-1536's own `test_kem.c` under AddressSanitizer, and places a DTRU-Light key at a page end. It takes about 60 seconds.

## kem-14-7: A failed hash allocation leaves the previous session key in encapsulation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DTRU-648, -768, -1024, -1536, -2048, -Light and -Prime reference implementation, plain and PACK_PK builds; the 35 optimized, resource-optimized and ARM `KEM_AlgorithmInstance.c` files make the same unchecked calls into the same buffer (by source)
Discovery: Moderate
Exploitation: If one hash allocation fails, `kem_enc` returns success with the previous call's shared secret, which an earlier recipient already holds; no remote way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #99](https://github.com/ngcc-dev/ngcc-harness/issues/99)

Figure 2 (physical p. 5) sets `(K, ρ) ← H(ID(pk), m)`. `kem_enc` computes `H` with the contest `pseudohash` into the uninitialised stack array `buf` (`KEM_AlgorithmInstance.c:75, 87` in DTRU-1024) and ignores its status. It then copies the first `DTRU_SHAREDKEYBYTES` of `buf` into the shared secret (`:92–93`) and returns 0 (`:97`). When the helper's first allocation fails (`auxfunc.c:229–233`), it returns an error without writing `buf`. The coin expansion (`:89`) and the decapsulation hashes (`:118`, `:120`, `:144`) drop their statuses in the same way.

In the witness, one process encapsulates to Mallory, then to Bob with that allocation failing. GCC builds with the candidate Makefile's `-std=c99 -O2` reuse the previous call's `buf`. In all twelve builds, the key returned for Bob therefore equals the key Mallory decapsulated, and Bob's key differs: at DTRU-1536 and -2048 a second, successful hash supplies the coins and Bob accepts a different key; elsewhere he rejects. Clang 21 builds of DTRU-1024, -2048 and -Light behaved the same. Mallory's key does not match without the fault, or when the stack is overwritten between the two calls. The reused value depends on the call sequence and the stack layout.

The failing allocation is a fixed-size buffer (51–132 bytes) inside the contest helper, and only the recipient of the previous encapsulation holds the reused key, hence Low.

Fix: Check every `pseudohash` and `pseudoXOF` status in `kem_enc` and `kem_dec`, and on failure clear the outputs and return an error.

### Reproducing

```sh
sh kem-14/reproduce_stale_encaps_key.sh
```

The witness checks the cited lines in all seven sets, builds the seven reference sets and five PACK_PK variants with the candidate Makefile's flags, and fails the first `pseudohash` allocation of the second encapsulation. It takes about 8 seconds.

## kem-14-8: Encapsulation ignores the declared public-key length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DTRU, all seven parameter sets, reference (both `PK_PACK_OPT` builds), performance- and resource-optimized and Cortex-M4 implementations (same `kem_enc` contract; source); run for the twelve reference builds
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public key; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; over-read by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-09
Original source: [GitHub issue #161](https://github.com/ngcc-dev/ngcc-harness/issues/161)

`kem_enc` uses `pk_len_bytes` only to bound the copy of the 33- or 65-byte `ID(pk)` prefix (`KEM_AlgorithmInstance.c:81` in DTRU-1024) and then passes `pk` to `pke_enc` (`:90`), which unpacks a full-size public key (`dtru.c:37`; `pack.c:167–175`, or `Decode` at `:64–126` when built with `PK_PACK_OPT=1`). The optimized trees discard the argument with `(void)pk_len_bytes`. None of the 42 `kem_enc` functions in the reference, optimized and Cortex-M4 trees compares it with the public-key size.

A public key one byte short, in a heap buffer of exactly the declared length, produces an AddressSanitizer heap-buffer-overflow read under `pke_enc` in all twelve reference builds (in `unpack_pk`, or in `Decode` with `PK_PACK_OPT=1`); full-length controls are clean. Callers that always pass the advertised public-key size are unaffected.

Fix: return an error unless `pk_len_bytes == kem_get_pk_len_bytes()`.

### Reproducing

```sh
sh kem-14/reproduce_short_pk.sh
```

The witness checks that no `kem_enc` tests the declared length, builds the seven reference sets and the five `PK_PACK_OPT=1` variants with AddressSanitizer, and requires a clean full-length call and the over-read for the one-byte-short key. It takes about 30 seconds.

## kem-14-9: DTRU-Prime AVX2 noise samplers write two bytes past the 2174-byte `poly` struct

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DTRU-Prime `Optimized_Implementation/performance-optimized` (`kem_keygen_avx2`, `kem_enc_avx2`, `kem_dec_avx2`, `pke_keygen_avx2`, `pke_enc_avx2`, and unit-only `cbd2_avx2_fast`); `resource-optimized` compiles the same `avx2_cbd.c` only in tests while its `kem_*_avx2` wrappers forward to scalar; the submitted NGCC `KEM_AlgorithmInstance.c` wrapper calls scalar `pke_*` and is not affected
Discovery: Trivial
Exploitation: Deterministic 2-byte stack overwrite (`r->coeffs[1087] ∈ {-1, 0, +1}`) on every AVX2 key generation, encapsulation, and decapsulation; masked by 16-byte stack padding under GCC, but under x86-64 Clang (`clang-21`) it corrupts saved `%rbx` (`sk_byts`) in `kem_keygen_avx2` (causing `SIGSEGV` / `-fstack-protector-all` aborts) and overwrites `r.coeffs[0]` in `pke_enc_avx2`, breaking `64/100` `kem_enc_avx2` -> scalar `kem_dec` round trips; written values come from internal randomness rather than attacker-controlled input
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; Clang stack-corruption and interoperability verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #330](https://github.com/ngcc-dev/ngcc-harness/issues/330)

In `DTRU-Prime`, `DTRU_N = 1087` and `poly` (`poly.h:7–10`) contains `int16_t coeffs[1087]` with no alignment attribute or tail padding, so `sizeof(poly) = 2174` and `_Alignof(poly) = 2`. In `Optimized_Implementation/performance-optimized/DTRU-Prime/avx2_cbd.c`, `cbd1_avx2_fast` (`:13–73`) runs 17 iterations of four unaligned 32-byte AVX2 stores (`17 × 64 = 1088` `int16_t`), so the last `_mm256_storeu_si256` at `:63` writes `r->coeffs[1087]` two bytes past `poly`. A comment at `:72` explicitly assumes `poly` carries alignment padding, which is false. `cbd2_avx2_fast` (`:75–143`, final store at `:136`, `34 × 32 = 1088` `int16_t`) has the same 2-byte overflow, though `avx2_poly.c:72,77` calls the bounded `cbd2_avx2_intrinsic` instead and only `test/test_cbd.c` and `test/test_speed.c` call `cbd2_avx2_fast`. In `performance-optimized/DTRU-Prime`, `cbd1_avx2_fast` is called on stack-allocated `poly` locals by `kem_keygen_avx2` (`kem.c:157` -> `dtru.c:69`, `fp`), `kem_enc_avx2` (`kem.c:190` -> `dtru.c:92`, `e`), and `kem_dec_avx2` (`kem.c:227` -> `dtru.c:92`, `e`). The submitted NGCC wrapper `KEM_AlgorithmInstance.c` (`:53, :86, :110, :120`) calls only scalar `pke_*`, and `resource-optimized/DTRU-Prime`'s `kem_*_avx2` and `pke_*_avx2` forward directly to scalar; both paths are clean under AddressSanitizer.

In a struct `{ poly p; uint16_t canary; }` (`offsetof(canary) = 2174`), `cbd1_avx2_fast` and `cbd2_avx2_fast` overwrote the canary on `256/256` final-byte values (and crashed on a trailing `PROT_NONE` guard page), while scalar `cbd1`/`cbd2` and `cbd1_avx2_intrinsic`/`cbd2_avx2_intrinsic` had `0/1024` hits. Under GCC AddressSanitizer on `performance-optimized/DTRU-Prime`, `kem_keygen_avx2`, `kem_enc_avx2`, and `kem_dec_avx2` each aborted with `WRITE of size 32` at `avx2_cbd.c:63` overflowing `fp` or `e` (2174 bytes), while a copy storing only 15 coefficients on the final iteration ran cleanly with matching shared secrets. Because GCC aligns `poly` stack slots to 16-byte stride (`0x880 = 2176` bytes), GCC builds (`-O0` through `-O3` and `-fstack-protector-all`) matched scalar across 50 round trips. Under Ubuntu Clang 21.1.8, which packs `poly` at its 2-byte ABI alignment (`stride 0x87e = 2174`), `fp` ends directly against saved `%rbx` (`sk_byts`) in `pke_keygen_avx2`—triggering `SIGSEGV` (`3/20` at `-O3`, plus `-O2/-Os/-O0`) and `100%` stack-smashing `SIGABRT` under `-fstack-protector-all`—while in `pke_enc_avx2` `e` sits directly below `r`, overwriting `r.coeffs[0]` with `e.coeffs[1087]` and causing `64/100` `kem_enc_avx2` ciphertexts to fail decapsulation silently against scalar `kem_dec`. Bounding the final store removed all Clang crashes (`0/20`) and all interoperability failures (`0/100`).

Fix: store only the final 15 coefficients (`r->coeffs[1072..1086]`) on the last iteration of `cbd1_avx2_fast` (`i == 16`) and `cbd2_avx2_fast` (`i == 33`), or use the existing bounded `cbd1_avx2_intrinsic` / `cbd2_avx2_intrinsic`, in both `performance-optimized` and `resource-optimized` `DTRU-Prime`.

### Reproducing

```sh
sh kem-14/reproduce_prime_cbd_oob.sh
```

The script verifies the 256/256 unit canary overwrites against `0/1024` controls, triggers GCC AddressSanitizer stack overflows on `fp` (`kem_keygen_avx2`) and `e` (`kem_enc_avx2`, `kem_dec_avx2`) versus a clean bounded-tail control, and (when x86-64 Clang is present) reproduces both the `-fstack-protector-all` stack-smashing crash in `kem_keygen_avx2` and the `64/100` `kem_enc_avx2` -> scalar `kem_dec` failures versus `0/100` on the patched control.
