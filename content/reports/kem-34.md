<!-- synchronized report: kem-34/report.md -->
Candidate: Rudraksh2
Family: Lattice-based KEM
Archive: [Rudraksh2.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Rudraksh2.zip) (SHA-256: `569d526cf7abe38393f69a4513686fa86a0c3b3033cc225b84cc107b20b17b98`)

## kem-34-1: Rudraksh2-128 has a 2^64-iteration generic search before oracle costs

Severity: Info
Status: Proof gap
Layer: Design
Affected: Rudraksh2-128-I; the same 128-bit message dimension is specified for Rudraksh2-128-II
Discovery: Trivial
Exploitation: None demonstrated below the 80-bit target; oracle and other quantum costs are unbounded here
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3QHUJGWZDN7ZFSG7R46HHEWG67MKGYYB/)

Rudraksh2-128 samples a 16-byte encapsulation message `m`, then derives both the session key and the public encryption randomness as `G(m || H(pk))` (`params.h:41–50`, `KEM_lwekem128.c:73–97`). Given a ciphertext and public key, a candidate message is publicly testable by recomputing the encryption. Generic Grover search therefore needs about `2^64` such oracle iterations. This is below the set's nominal 80-bit quantum exponent if one counts oracle calls alone, but each oracle must implement and uncompute the full public encryption test. The NGCC call does not specify the quantum cost metric precisely, and no gate-level estimate establishes total work below `2^80`; this is an informational cost-model observation, not a vulnerability. The observation remains after replacing the contest placeholder XOF with an ideal primitive of the same dimensions.

The witness resets the deterministic test generator to recover the encapsulator's `m`, then reconstructs all 32 session keys as `G(m || H(pk))` without using the secret key or ciphertext. It demonstrates the public reduction but does not run the generic `2^64` search.

### Reclassification

Reclassified from Medium to Info on 2026-10-13: the 2^64 iteration count is unchanged, but no complete below-target quantum attack cost is established.

### Reproducing

```sh
make -C kem-34 reproduce-message-space
python3 kem-34/reproduce_parameters.py
```

## kem-34-2: Cortex-M4 uses an incompatible Minal decoder constant

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rudraksh2-128 and -256 Cortex-M4 implementations
Discovery: Trivial
Exploitation: Honest cross-implementation sessions derive different keys
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3QHUJGWZDN7ZFSG7R46HHEWG67MKGYYB/)

The Cortex-M4 128- and 256-bit trees set `MINAL_BETA` to 0 (`minal.c:15`), whereas the specification, reference, and optimized implementations use 220. This constant changes the two-dimensional error-correcting code. Cross-tests reproduced zero matching keys in 200 sessions in each direction between Cortex-M4 and reference code; Cortex-M4 self-tests succeeded, and changing only the constant to 220 restored 200/200 interoperability in both directions. This is an availability/interoperability defect, not a confidentiality break.

### Proposed fixes

The original post proposes changing `MINAL_BETA` to 220 in the Cortex-M4 128- and 256-bit implementations.

### Reproducing

```sh
python3 kem-34/reproduce_parameters.py
```

The compact witness verifies the conflicting constants in the archived trees. The original package contains the full cross-implementation experiment.

## kem-34-3: KEM entry points ignore caller-declared buffer lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rudraksh2 reference implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short buffer
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3QHUJGWZDN7ZFSG7R46HHEWG67MKGYYB/)

`kem_enc` and `kem_dec` accept public-key and ciphertext lengths but never inspect them, and `kem_dec` likewise ignores the supplied secret-key length. They instead read the compile-time sizes (`KEM_lwekem128.c:73–99,102–144`). Passing `kem_dec` an allocation one byte shorter than the normal 912-byte ciphertext and its true length of 911 produces an AddressSanitizer heap-buffer-overflow read at `poly.c:105`, reached through `indcpa.c:121`. No disclosure, write, or control-flow impact is demonstrated.

### Proposed fixes

The original post proposes validating caller-supplied lengths before accessing the public key or ciphertext.

### Reproducing

```sh
make -C kem-34 reproduce-length-read
```

## kem-34-4: Rudraksh2-II's modulus cannot support its specified NTT

Severity: Info
Status: Confirmed
Layer: Design
Affected: Rudraksh2-128-II, -256-II, and -512-II specifications
Discovery: Trivial
Exploitation: The specified NTT cannot be realized for these parameters; no security consequence is shown
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3QHUJGWZDN7ZFSG7R46HHEWG67MKGYYB/)

The specification requires a primitive `2n`-th root of unity in `Z_q` for its negacyclic NTT. Every `-II` set uses `q=4001`, but `q-1 = 4000 = 2^5 * 5^3`; the largest supported negacyclic-NTT degree is therefore 16. The specified degrees are 64, 128, and 256, so none has the required root. The submission supplies no `-II` implementation. The polynomial ring itself remains implementable by a different multiplication method. This is a realization note, not a security vulnerability: no submitted `-II` implementation fails, and no attack or availability failure is shown.

### Reproducing

```sh
python3 kem-34/reproduce_parameters.py
```

## kem-34-5: Dual-hybrid attacks put Rudraksh2-512-I below its target

Severity: Critical
Status: Probable
Layer: Design
Affected: Rudraksh2-512-I
Discovery: Moderate
Exploitation: Estimated 2^495.5 operations for key recovery (MATZOV dual-hybrid, lattice-estimator gate-count model); not executed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-31

The Rudraksh2-512-I public key is an uncompressed MLWE sample with `ℓn = 2048`, `q = 7681` and CBD₂ secret and error (`lwekem512/params.h`). Table 14 claims Core-SVP 2^512 and 2^527 gates, and §3.2.5 states that the Core-SVP estimates meet the required security. The lattice-estimator's MATZOV dual-hybrid attack costs 2^495.5 in its default gate-count model and 2^482.1 in ADPS16 Core-SVP, below the primal attacks that Table 14 reflects. The estimate relies on the dual-attack heuristics the estimator adopts.

In Core-SVP the same attack gives 124.35 and 249.71 bits for Rudraksh2-128-I and -256-I, below Table 14's 129 and 267 and below their targets. In the gate-count model those sets are at 147.7 and 269.5 bits, above target, so they are not included in this rating.

### Reproducing

```sh
LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kem-34/reproduce_dual_hybrid.py
```

The script requires lattice-estimator commit `53da598` and prints the best attack for each Rudraksh2-I set in both cost models. It takes about nine minutes.

## kem-34-6: Decryption decodes unreduced coefficients, unlike the decoder in the failure analysis

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rudraksh2-128 and -256 (q = 3329), reference and optimized implementations; Rudraksh2-512 (q = 7681) has no differing input
Discovery: Moderate
Exploitation: The submitted decoder and the analysed one disagree on 987 reachable coefficient pairs, all at least 429.1 from every codeword where the unique-decoding radius is 430.3; the effect on the failure-rate estimate is unresolved and no attack is demonstrated
Credit: Xifeng Jin (CertiK), with AI assistance
Date: 2026-11-15
Original source: [Jin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FEJ5GKNJBHHOE534A66QWT3E7TVPF6XZ/)

The submitted DFR program decodes with a copy of the Minal decoder that first reduces both coordinates modulo `q` (`dfr_analysis/minal.c:159–166`). The reference and optimized decoders have no such step and assume inputs below `q` (`lwekem128/minal.c:122–146`). Decryption does not supply that: `poly_sub` computes `barrett_reduce(a + 3q − b)` and hands the result straight to `poly_tomsg` (`poly.c:354`, `indcpa.c:426–429`). For q = 3329 this Barrett step returns values up to 3,689, and about 10.5% of subtraction results are at or above `q`.

The forum post gives the pair (2914, 3443), which the submitted decoder maps to symbol 10 and the analysis decoder to 0. It reports 26 and 64 differing messages among 10,000 random well-formed ciphertexts at the two levels, and none among 1,000 honest ones. We reproduced the pair and enumerated every reachable case. Of the 2,359,857 reachable pairs with a coordinate at or above `q`, 987 decode to a different symbol than their reduced form. None of them is closer than 429.1 to any codeword, and half the code's minimum distance is 430.3, so the disagreement sits in a thin band at the edge of the unique-decoding radius and beyond it. Fifty of the pairs lie just inside that radius; there the shipped decoder returns the nearest codeword and the reduced decoder does not. Over all 987 pairs the shipped decoder returns the nearest codeword 779 times and the reduced decoder 207 times. At q = 7681 no reachable pair differs.

The failure analysis thus does not model the shipped decryption exactly. The mismatch is confined to points at least 429.1 from every codeword. Its effect on the submitted failure-rate estimate remains unresolved; no revised failure rate was computed.

### Reproducing

```sh
sh kem-34/reproduce_decoder_representatives.sh
```

The witness checks the two decoders and `poly_sub` in source, then builds the archived reference decoder at each level and compares it on every reachable non-canonical pair with the same decoder on reduced inputs. It requires 987 differing pairs at q = 3329, none nearer than 429.1 to any codeword against a half minimum distance of 430.3, 50 of them inside that distance, the nearest-codeword counts 779 and 207, the pair (2914, 3443) decoding to 10 and 0, and no differing pair at q = 7681.

## kem-34-7: Failed XOF allocations give a publicly solvable key pair or the previous session key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Rudraksh2 128, 256 and 512, reference and optimized implementations (Cortex-M4 identical by source)
Discovery: Moderate
Exploitation: If the helper's allocations fail while key generation samples the error vector, `kem_keygen` returns 0 with a noiseless public key from which anyone solves the secret key and decapsulates every later encapsulation to it; if one hash allocation fails in encapsulation, the previous call's shared secret is returned, which an earlier recipient already holds; no way to force either failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; stale-key consequence and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; key-generation consequence by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/B7H75R23EOSR65ZDPQHAZ6WWVXK4NFYR/)
Follow-up source: [GitHub issue #96](https://github.com/ngcc-dev/ngcc-harness/issues/96)

`kem_enc` keeps the key and coins in an uninitialised stack array `kr` (`KEM_lwekem128.c:80`) and fills it with `hash_g` (`:87`), a macro for the contest's `pseudoXOF` whose status is not checked (`symmetric.h:12–15`). When the helper's internal allocation fails it returns without writing `kr`. Encapsulation then encrypts under, and returns as the shared secret (`:97`), whatever the stack held, and returns 0.

In the witness one process encapsulates to Mallory and then to Bob with that allocation failing. The stale `kr` is the previous call's, so the key returned for Bob equals the key Mallory decapsulated, in all six x86 builds. Without the fault, and when the stack is overwritten between the two calls, Mallory's key does not match. The reused value depends on the call sequence and on the compiler's stack layout.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Extended on 2026-12-06: key generation drops the same status. Algorithm 10 (physical p. 8) samples `s` and `e` from distinct PRF outputs. `indcpa_keypair` draws all 2ℓ samples into one stack buffer `buf1` and ignores each `pseudoXOF` status (`indcpa.c:267, 274, 281` in the 128-bit reference tree). If the helper cannot allocate, `buf1` keeps the previous sample. When every error-sample call fails, `e_i = s_{ℓ−1}` for all `i`, so `b̂ = Â∘ŝ + ŝ_{ℓ−1}` carries no noise. `kem_keygen` still returns 0 (`KEM_lwekem128.c:58, 70`). From `pk` alone, anyone can solve this square system mod q (576, 1,152 and 2,048 unknowns) for `ŝ`.

In all six x86 builds, failing the ℓ error-sample allocations gave a key pair that decapsulated 8 of 8 honest encapsulations. The secret solved from `pk` equalled the owner's `ŝ` and decapsulated the same 8 of 8. In the coefficient domain the solution takes 3 or 5 distinct values, so faulted keys can be recognised from `pk`. When every allocation fails from the first error sample onward, `H(pk)` in `sk` is also left unwritten and the owner's decapsulation rejects, but the attacker still recovers each sender's key. Every failing allocation is a fixed-size buffer inside the contest's `pseudoXOF` (`auxfunc.c:544, 552`), so the entry is Medium although the exposed key is long-term.

Reclassified from High to Low on 2026-11-23. Only the recipient of the previous encapsulation holds the reused key, so the result does not work for an outside attacker, and the attacker cannot cause the failure. Raised to Medium on 2026-12-06: the key-generation path works for anyone from public data.

### Reproducing

```sh
sh kem-34/reproduce_stale_encaps_key.sh
sh kem-34/reproduce_noiseless_keygen.sh
```

The first witness wraps `malloc` to fail the third allocation of the encapsulation and requires Mallory to predict the Alice–Bob key in that run only. The second fails the ℓ error-sample allocations, or every allocation from the first error sample onward, in all six x86 trees. A secret solved from `pk` alone must decapsulate 8 of 8 honest encapsulations; for an unfaulted key it must decapsulate none. It takes about 20 seconds.

## kem-34-8: The specified Minal decoder does not recover noise-free codewords

Severity: Low
Status: Confirmed
Layer: Design
Affected: The written decoders, Algorithms 7 and 9, for all six parameter sets; the submitted reference and optimized code uses a different rule and is not affected
Discovery: Moderate
Exploitation: A decoder written from the specification returns the value 2 for an outer bit on 12 of the 16 exact codewords, and Algorithm 9 as printed discards its input; no failure of the submitted code and no security consequence is shown
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance; Algorithm 7 defect by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-encapsulation/kem-34_Rudraksh2)

Algorithm 9, `Rudraksh2.Decode` (physical p. 8), opens with `c ← 0`, which overwrites the noisy codeword it receives, and ends with `return c` instead of the message. Both lines repeat Algorithm 8, the encoder. Read as printed, the decoder returns the zero vector for every input.

Algorithm 7, `MinalB2.Decode` (physical p. 7), has a separate defect in the outer bits. Lines 11–13 set `(δx, δy) ← c − c_best mod± q`, `m0 ← ⌊|δx|/⌊q/4⌉⌋` and `m1 ← ⌊|δy|/⌊q/4⌉⌋`. An outer bit equal to one adds `⌊q/2⌉` to its coordinate (Algorithm 6), and the centred residue of that value has absolute value `(q − 1)/2`. The three moduli 3329, 4001 and 7681 (Table 1, physical p. 10) are all 1 modulo 4, so `(q − 1)/2 = 2·⌊q/4⌉` and the quotient is 2, outside the declared output `Z_2^4`. On exact codewords, lines 12–13 therefore return the right bits only for the four symbols with `m0 = m1 = 0`. The text before the algorithm describes the intended rule, the nearest of the four candidates for `(m0, m1)`, which the quotient does not implement at this point.

The submitted code does neither. `poly_tomsg` reads the input polynomial and returns the message (`Implementations/Reference_Implementation/lwekem128/poly.c:222–240`), and `minal_b2_code_decode` sets each outer bit with the comparison `abs(dx) > B2_MINAL_HALF_Q / 2` (`minal.c:139–144`). The 256 and 512 levels and the optimized tree use the same comparison. A literal transcription of Algorithms 6 and 7 recovers 4 of the 16 noise-free symbols for every `(q, β)` of Table 1; the submitted codec recovers all 16.

The defect is confined to the written specification. An implementation that follows Algorithms 7 and 9 literally does not decode ciphertexts that the submitted code decodes. The reporters identified the Algorithm 9 lines.

### Reproducing

```sh
pdftotext -f 7 -l 8 -layout kem-34/kem-34-spec.pdf - | grep -nE 'm0 ←|m1 ←|c ← 0|return c|Algorithm (7|9)'
sed -n '139,144p' kem-34/Implementations/Reference_Implementation/lwekem128/minal.c
```

This is a source witness.

## kem-34-9: With Clang's link-time optimisation, decapsulation branches on the validity bit before copying the rejection key

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Rudraksh2 lwekem128 optimized implementation built with Clang through the submitted `CMakeLists.txt` (Release); lwekem256 and lwekem512 compile the same way once their assembly files are built with `-fno-integrated-as`; GCC builds and the reference implementations are not affected
Discovery: Moderate
Exploitation: A local branch-trace observer learns whether each decapsulated ciphertext was rejected; no key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; branch in the CMake build by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #120](https://github.com/ngcc-dev/ngcc-harness/issues/120)

`kem_dec` computes `fail = verify(ct, cmp, …)` and then `cmov(kr, kr + KEM_SYMBYTES, KEM_SYMBYTES, fail)` (`KEM_lwekem128.c:126`, `:132`). Both helpers are written with masks (`verify.c:16–26`, `:41–48`). The specification states that the implementation avoids data-dependent branches and memory accesses (Section 3.3.2, physical p. 27).

The submitted `CMakeLists.txt` builds the optimized tree by default, in Release mode with `-O3` and interprocedural optimisation, which CMake passes to Clang as `-flto=thin`. Clang 21.1.8 then inlines both helpers into `kem_dec` and emits `test; jle` around a 16-byte load and store, so the rejection key is copied only when `fail` is 1. With the secret key marked undefined, Valgrind's memcheck reports a conditional jump at `verify.c:24` for a valid and a tampered ciphertext; the CMake-built `liblwekem128.a` behaves the same. GCC with the same CMake file (`-flto -fno-fat-lto-objects`) and the reference build at `-O2` report nothing.

The validity bit is the plaintext-checking input of chosen-ciphertext side-channel attacks on FO-transformed KEMs, although a party that encapsulated to the key can usually also learn it from whether the derived key is later used. No timing was measured.

Fix: add a value barrier in `cmov`, for example `__asm__("" : "+r"(b));` before `b = -b;`.

### Reproducing

```sh
sh kem-34/reproduce_reject_key_branch.sh
```

The script checks the cited lines and builds optimized lwekem128 with the CMake Release flags under Clang (ThinLTO) and GCC. It requires the `verify.c:24` report for Clang only, taint reaching the matrix expansion in both builds, and a clean Clang copy with the barrier. It takes about 11 seconds; `NGCC_LONG=1` adds lwekem256 and lwekem512 in about 26 seconds.

## kem-34-10: Cortex-M4 decapsulation returns the same rejection key for every invalid ciphertext

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rudraksh2-128, -256 and -512 Cortex-M4 implementations (`kem_dec` in `KEM_lwekem*.c` and `api.c`); the reference and optimized implementations hash the ciphertext as specified
Discovery: Trivial
Exploitation: Every rejected ciphertext decapsulates to `H(z)`, so a party that can compare keys from two decapsulations learns which ciphertexts were rejected, and all rejected sessions to a key pair share one key; no key or plaintext recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-08
Original source: [GitHub issue #152](https://github.com/ngcc-dev/ngcc-harness/issues/152)

Algorithm 15, step 5 (physical p. 10), sets the rejection key to `K'' ← H(c, z)`, and Section 3.3.4 (physical p. 28) derives it "using z and the ciphertext". In the three Cortex-M4 trees, `kem_dec` calls `hash_h(ss, ct, KEM_CIPHERTEXTBYTES)` and then `hash_h(ss, sk+KEM_SECRETKEYBYTES-KEM_SYMBYTES, KEM_SYMBYTES)` on the same buffer (`KEM_lwekem128.c:127–128`, `KEM_lwekem256.c` and `KEM_lwekem512.c:126–127`, `api.c:99–100`). `hash_h` is a one-shot `pseudoXOF` call (`symmetric.h:12–13`), so the second call overwrites the first, and `cmov` keeps `H(z)` whenever re-encryption fails (`KEM_lwekem128.c:130`).

Built on x86, each tree decapsulated 50 of 50 honest ciphertexts. Six different invalid ciphertexts, including single-bit changes, all-zero and random bytes, all returned one key, equal to `H(z)`. The reference tree, and a Cortex-M4 copy that hashes `ct‖z` as the reference does, returned six distinct keys, each equal to `H(c‖z)`.

The rejection key is thus a constant of the key pair. Comparing the keys of two sessions, for example through deterministic key-confirmation values, shows whether both were rejected; a protocol that uses the key with fixed nonces repeats key and nonce across rejected sessions; and exposure of one rejected session's key gives all of them. The validity of a ciphertext that was not honestly encrypted does not depend on its decryption, so this gives no plaintext-checking oracle. Replacing the constant with an error symbol gives the explicit-rejection transform, which has its own proofs, so no IND-CCA attack follows; the defect is the departure from the specified implicit rejection (physical pp. 12, 28).

Fix: Hash `ct‖z` into `ss` as the reference does, with `hash_h(ss, ct1, (KEM_CIPHERTEXTBYTES + KEM_SYMBYTES))`; without the parentheses the macro multiplies only `KEM_SYMBYTES` by 8.

### Reproducing

```sh
sh kem-34/reproduce_reject_key_constant.sh
```

The script checks the cited lines and builds each Cortex-M4 tree, its reference tree and a patched Cortex-M4 copy. It requires 50 of 50 honest round trips in all three, one key equal to `H(z)` for the six invalid ciphertexts in the Cortex-M4 build, and six distinct `H(c‖z)` keys in both controls. It takes about 9 seconds.
