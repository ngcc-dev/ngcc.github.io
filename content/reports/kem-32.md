<!-- synchronized report: kem-32/report.md -->
Candidate: QCTM
Family: Code-based (quasi-cyclic twisted McEliece)
Archive: [QCTM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/QCTM.zip) (SHA-256: `24a3986a4fbb852a677267a6443756328eae3642af770e767fe38f8291f294db`)

## kem-32-1: Debug path retains the secret error vector

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all three parameter sets when tracing is enabled
Discovery: Trivial
Exploitation: Requires stderr visibility or local/in-process memory access
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [QCTM team's 2026-10-08 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/S4LPBREM3EYTVIOGUDFFMHIM2UCD2VXG/)

When the `LOCALLY_QUASI_CYCLIC_TWISTED_MCELIECE_TRACE_DEC` environment variable is present, encapsulation copies the fixed-weight secret error positions into file-static process-global storage. The same opt-in trace path prints decoder stages, syndrome-difference counts, decoded weight, and failure-location diagnostics to standard error.

The logic is present in the compiled QCTM128, QCTM256, and QCTM512 reference sources. The retained error positions are secret per-encapsulation material and should be erased after ciphertext construction, not persisted for a later decoder trace.

The static buffer has no exported accessor, so merely setting the environment variable does not reveal its contents to a remote KEM caller. Exploitation additionally requires stderr visibility, local/in-process memory access, or another disclosure primitive. This is a confirmed implementation-security and secret-lifetime defect, not a demonstrated remote key-recovery attack.

### Proposed fixes

In its 2026-10-08 response, the QCTM team says it removed the global error-position storage and trace diagnostics and added clearing of temporary error buffers in both implementation trees. This records the team's revision without evaluating it.

### Reproducing

This is a source-level secret-lifetime check, not a remote exploit. Fetch the
official archive, then inspect the QCTM128 reference `kem.c` at lines 15–20
(file-static buffer), 523–531 (trace use), and 641–645 (copy from the fresh
encapsulation error). The QCTM256 and QCTM512 reference files have the same
pattern.

```sh
IDS=kem-32 ./download.sh
./extract.sh kem-32
rg -n 'debug_last_error|TRACE_DEC' kem-32/Implementations/Reference_Implementation/QCTM*/kem.c
```

## kem-32-2: Same-key multi-instance decoding misses QCTM-128 and -256 targets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: QCTM128 and QCTM256
Discovery: Moderate
Exploitation: About 2^127.66 work after 2^79 ciphertexts, or 2^255.34 work after 2^76 ciphertexts
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-30
Follow-up source: [QCTM team's 2026-10-08 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/S4LPBREM3EYTVIOGUDFFMHIM2UCD2VXG/)

Additional reference: [May and Sá Diogo, *Multi-Instance Security Degradation of Code-Based KEMs*, ePrint 2026/517, pinned 2026-06-12 version](https://eprint.iacr.org/archive/2026/517/20260612:161211)

QCTM encapsulation publishes `C=H e^T` for a fresh weight-`w` error under a reusable public key. The order-19 circulant part gives 19 public rotated targets for every observed ciphertext. Omitting the two non-circulant tail checks while searching gives effective dimensions 4,958, 9,784 and 19,892; the fixed-weight parity restores the remaining check. A candidate rotation is unshifted and verified against the complete public syndrome, after which `K=H(1,e,C)` is public.

May and Sá Diogo's pinned DS-DOOM estimator gives:

| set | observed ciphertexts | log2(bit operations) | log2(memory bits) | target |
|---|---:|---:|---:|---:|
| QCTM128 | 2^79 | 127.661 | 95.592 | 128 |
| QCTM256 | 2^76 | 255.336 | 96.271 | 256 |
| QCTM512 (control) | 2^80 | 524.342 | 124.253 | 512 |

The attacks are passive, use fewer than 2^80 observed encapsulations, and need no decapsulation queries. The specification describes cached public-key state for encapsulation and reuse of decoded secret-key state across calls (§7.4), and states no per-key session cap. A hypothetical 2^64-ciphertext limit would avoid the crossings, but neither the NGCC call nor QCTM imposes one. The 128- and 256-bit claims are therefore missed and the finding is Critical.

The margins are narrow: 0.339 and 0.664 bits under this single heuristic DS-DOOM cost model, with memory estimates of 2^95.592 and 2^96.271 bits. Reducing the allowed observation exponent by one removes both reported crossings. The classification applies the policy's strict below-target rule to the cited model; it should be revisited if a better-supported cost model moves either estimate above its target.

### Proposed fixes

In its 2026-10-08 response, the team reports increasing QCTM128's code length from 10,070 to 10,545 and QCTM256's from 19,000 to 19,551. It gives revised DS-DOOM estimates of 2^136.294 and 2^264.170 bit operations under the stated multi-instance model; QCTM512's length remains 38,000. The revised sets require new keys and test vectors. These proposals are recorded without evaluating them.

### Reproducing

Install `numpy` and `scipy`, then run:

```sh
python3 kem-32/reproduce_multi_instance.py
```

The witness downloads the official estimator at commit `39b78dcc077793cfa3ccdce8d032ece76825ca55`, verifies both its archive and `doom.py` hashes, reproduces each crossing and its preceding above-target point, and checks the 512-bit control.

## kem-32-3: The bundled RNG limits QCTM-512 key-generation and encapsulation randomness to 384 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: QCTM512 reference and optimized builds using the bundled `rng.c`, including the KAT-labelled API adapter; a caller-supplied replacement RNG is not assessed
Discovery: Trivial
Exploitation: At most 2^384 bridge-seed trials, about 2^424 cycles using the measured key-generation cost, then decapsulation; an encapsulated key is likewise bounded by 2^384 DRBG-state trials against (pk, ct); no search was run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

The submitted QCTM512 builds link a bundled AES256-CTR-DRBG (`Reference_Implementation/QCTM512/Makefile:33–42,54–63`). Its entire state is a 32-byte `Key` and 16-byte `V` (`rng.h:19–23`, `rng.c:113–129`). The KAT program seeds it with 48 bytes. The only supplied path that seeds it from the external RBG is an adapter labelled `api-pkc-kat`, which likewise draws 48 bytes before every `kem_keygen` (`KEM_AlgorithmInstance.c:18–27,70–86`, also in the optimized tree). The local generator supplies the 64-byte seed to deterministic key generation (`kem.c:557–592`, `seeded_keygen.c:797–848`).

An attacker can enumerate the 2^384 possible bundled-RNG states, reproduce each candidate public key, and retain its decapsulation key on a match. The published x86_1 benchmark measures QCTM512 key generation at about 793.78 billion cycles (2^39.5); using that as an indicative per-trial cost gives about 2^424 cycles total, below the 512-bit target (§3.1 and §3.2.3, physical pp. 5–6). This does not rely on predicting or resetting the external RBG: replacing it by an ideal source still leaves the 48-byte local state. The bound is theoretical; no exhaustive search was run, and it does not describe a build that replaces the bundled RNG.

Extended on 2026-10-17: encapsulation uses the same bundled DRBG. `kem_enc` calls `ensure_local_rng_from_api_pkc_drng` (`KEM_AlgorithmInstance.c:111`). That function seeds the local generator with 48 bytes only if it has not been seeded already (`:31–37`). Otherwise it continues the state left by key generation or by an earlier encapsulation. `crypto_kem_enc` takes its error vector from `fixed_weight_random` (`kem.c:640`), which reads the bundled `randombytes` (`m2e.c:61`). The shared secret is `hash_session_key(ss, 1, e, ct)` (`kem.c:650`). Every encapsulated key is therefore a deterministic function of a 48-byte `Key‖V` state. Given (pk, ct), an attacker can enumerate the 2^384 states, regenerate e, and match its syndrome against ct. This recovers the shared secret without decapsulation queries, below the 512-bit target, and it applies to an encapsulating party that never generated a key. In a process that seeded the generator at key generation, the state recovered from the public key also determines the later encapsulations made by that process. The optimized tree has the same path (`KEM_AlgorithmInstance.c:109`, `kem.c:875,885`, `m2e.c:60`). This extension was checked by source only. No search was run.

### Reproducing

```sh
python3 kem-32/reproduce_bridge_seed_ceiling.py
```

The certificate checks the submitted build flags, bundled RNG state, and bridge-to-keygen-seed source path. It is a source-and-counting argument, not a full-size key recovery.

## kem-32-4: Folding exposes an ordinary Goppa quotient of the public code

Severity: Medium
Status: Confirmed
Layer: Design
Affected: QCTM128, QCTM256, and QCTM512 in the submitted specification and reference and optimized public-key constructions
Discovery: Non-trivial
Exploitation: An order-19 public quotient reduces to an ordinary Goppa code after one puncture; recovery of a full QCTM decapsulation key is not demonstrated
Credit: Liping Wang; independent quotient audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-08
Original source: [Liping Wang's QCTM structural-analysis post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XGAGQXXF4DD735AOVZJY67QHJS2M6LBH/)
Follow-up source: [Yongge Wang's 2026-11-02 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EGVF5KFURYZWTINU2KQILECGE6HIPI5V/)

Additional reference: [Weis, *Improving GIJS Key Recovery for Classic McEliece*, ePrint 2026/1984](https://eprint.iacr.org/2026/1984)

The specification argues that the twisted construction prevents a direct folding attack (§6.3, physical pp. 19–20). In the submitted public-key construction, however, the twist is confined to the omitted final field row: the published matrix uses the first `t−1` ordinary syndrome rows plus an all-ones parity row (reference QCTM128 `goppa.c:1889–1893,2050–2127`; `decode.c:103–139`; the other trees use the same construction). The support consists of 19-element orbits (`seeded_keygen.c:610–691`). Folding the public matrix across each orbit therefore exposes an ordinary degree-`t/19` Goppa check space with one parity row. Puncturing one coordinate gives an ordinary binary Goppa code.

The exact public and secret-oracle row spaces agree on the archived KAT keys for all three sets:

| Set | Public quotient | Punctured Goppa code |
|---|---:|---:|
| QCTM128 | `[530,259]` | `[529,259]` |
| QCTM256 | `[1000,513]` | `[999,513]` |
| QCTM512 | `[2000,1045]` | `[1999,1045]` |

This defeats the stated rationale for excluding ordinary-Goppa structural analysis, hence Medium. The forum post estimates quotient key recovery using Weis's heuristic GIJS model. [Yongge Wang's 2026-11-01 analysis](https://github.com/yonggewang/ClaudeAI/blob/main/NGCC/main.pdf), §4, derives an explicit character-projection lift from a recovered quotient description and demonstrates decapsulation on two scaled instances. Its lift assumes the returned description has the stated affine/Frobenius equivalence and that the alignment system has a unique solution; neither a real QCTM quotient key nor a full-size decapsulation key has been recovered. The construction strengthens the route to `kem-32-5` without establishing its heuristic key-recovery cost.

### Reproducing

```sh
sh kem-32/reproduce_folded_quotient.sh
```

The wrapper downloads the SHA-256-pinned submitted archive and checks the public quotient against the secret Goppa description for KAT record 0 of each set. The private key is used only as an independent oracle for the row-space comparison; the quotient is derived from the public key alone. The witness does not recover a decapsulation key.

## kem-32-5: Reported structural key recovery for QCTM256 and QCTM512

Severity: Critical
Status: Lead
Layer: Design
Affected: QCTM256 and QCTM512, conditional on lifting the quotient attack to the full KEM
Discovery: Hard
Exploitation: The reporter estimates 2^141.3 and 2^142.0 bit operations respectively; full QCTM key recovery has not been demonstrated
Credit: Liping Wang
Date: 2026-10-08
Original source: [Liping Wang's QCTM structural-analysis post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XGAGQXXF4DD735AOVZJY67QHJS2M6LBH/)
Follow-up source: [Yongge Wang's 2026-11-02 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EGVF5KFURYZWTINU2KQILECGE6HIPI5V/)

Additional reference: [Weis, *Improving GIJS Key Recovery for Classic McEliece*, ePrint 2026/1984](https://eprint.iacr.org/2026/1984)

The public QCTM code exposes an ordinary Goppa quotient of degree 27 or 53 for these sets. The reporter applies Weis's heuristic GIJS key-recovery model to that quotient, estimating the costs above (or 2^176.7 and 2^177.7 bit operations with square-root memory charging). If this yields full QCTM decapsulation keys at comparable cost, both estimates fall below the claimed 256- and 512-bit levels.

Two decisive steps remain open: the GIJS/Weis assumptions have not been established at these quotient degrees, and quotient-key recovery has not been demonstrated on a QCTM key. Wang's [follow-up analysis](https://github.com/yonggewang/ClaudeAI/blob/main/NGCC/main.pdf) supplies a polynomial-time conditional lifting algorithm and a scaled-key implementation. We ran its toy witness with two seeds, including an extra Frobenius twist: in both runs the lifted key matched the public code and decoded a fresh error. The proof's one-dimensional alignment condition is heuristic and was checked on those instances, not on full QCTM keys. No full-size key recovery or full-scheme attack has been executed. This remains a candidate-specific Critical *lead*. The archived-key audit in `kem-32/reproduce_folded_quotient.sh` confirms only the prerequisite quotient.

### Reproducing

```sh
python3 kem-32/reproduce_lift_toy.py
```

The wrapper fetches Wang's hash-pinned toy script and checks two scaled-key lifts and fresh-error decodings. The quotient key is supplied to the toy; this does not recover a quotient key or decapsulate a full-size QCTM ciphertext.

## kem-32-6: The optimized decoder accepts low-weight syndromes with a public error vector, and decapsulation queries recover the challenge key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: QCTM128, QCTM256 and QCTM512 optimized implementations; the reference implementation is not affected by the key-recovery attack (see the 2026-12-19 scope addendum for the shared omission of the H eᵀ = C and trailing-bit checks)
Discovery: Moderate
Exploitation: About n decapsulation queries on C* + H_j, or about 2n when a second pass is needed, recover the encapsulated error and the challenge key on all three optimized sets; the private key is not recovered
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #113](https://github.com/ngcc-dev/ngcc-harness/issues/113)
Follow-up source: [2026-12-18 scope addendum on GitHub issue #113](https://github.com/ngcc-dev/ngcc-harness/issues/113#issuecomment-7841016346)

Decode returns ⊥ unless it finds an error of weight w (Algorithm 7, physical p. 13), and Decaps then returns H(0, s, C) (Algorithm 11 and §6.4, physical pp. 14 and 20). The optimized `goppa_decode` first finds the locator's roots with `roots_berl` (`decode.c:804–810`), which runs its Euclidean splitting in place on the locator (`roots.c:511–523`). If that does not give exactly w roots, the decoder scans the support with the overwritten polynomial (`decode.c:811–826`); only the environment variable `QCTM_LOCATE_BERL` turns this off (`:807`). When the overwritten polynomial is zero, positions 0, …, w−1 are recorded and the "too many roots" exit leaves with count w, which `cleanup` accepts (`:818–823, 847`). `decrypt_nied` checks only that count (`kem.c:773`), so decapsulation returns SHAKE256(0x01 ‖ {0,…,w−1} ‖ C) (`kem.c:901–909`), which anyone can compute.

For a challenge C* = H e*ᵀ and a public column H_j, C* + H_j has weight w−1 if j ∈ supp(e*) and weight w+1 otherwise; the latter is rejected. Through `kem_dec` we queried C* + H_j for each j and, where positions were missing, C* + H_a + H_j for a found position a. In 20 QCTM128, 5 QCTM256 and one QCTM512 targets, the public value appeared only for support positions, the recovered e* re-encoded to C*, and H(1, e*, C*) equalled the encapsulated key. The first pass found every position in 19, 4 and 1 targets (9,693–10,068, 18,844–18,955 and 37,833 queries). In the other two, the overwritten polynomial was nonzero for some queries, and the second pass brought the totals to 20,006 and 36,669 queries.

The reference decoder scans the intact locator with a per-root check and rejects the same queries, as does the optimized decoder with `QCTM_LOCATE_BERL=1`. The harness builds only the reference tree.

Extended on 2026-12-19: the reference `decrypt_nied` (`kem.c:448–552`), the optimized `decrypt_nied` and Algorithm 7 (physical p. 13) all omit the `H eᵀ = C` re-check and ignore unused trailing bits in the last ciphertext byte. Because row `u − 1` of `H` is the all-ones parity row (`goppa.c:2123`), flipping syndrome bit `u − 1` changes only the constant term `R[0]` of the definition syndrome by 1 (`kem.c:152–158`). Since `σ(z)(R(z) + 1) ≡ ω(z) + σ(z) (mod g(z))` has degree `w = target` and `twisted_euclidean` stops at degree `≤ target` (`decode.c:249`), both the locator `σ` and the Forney evaluations `r_cur(α_j) = ω(α_j)` stay unchanged. On reference QCTM128, optimized QCTM128 and optimized QCTM128 with `QCTM_LOCATE_BERL=1`, flipping last-byte bit 0 (syndrome bit `u − 1`), any of bits 1–7 (unused padding; `u = 5,113 ≡ 1 mod 8`) or all eight bits (`0xff`) of an honest ciphertext decodes to the original `e` on the `b = 1` branch and returns `K′ = SHAKE256(1 ‖ e ‖ C′) ≠ K`, while flipping byte 0 bit 0 or syndrome bit `u − 2` takes the implicit-rejection branch (`b = 0`). By `u = m(t − 1) + 1`, QCTM128 (`u = 5,113`) and QCTM256 (`u = 9,217`) have `u ≡ 1 (mod 8)` (7 unused padding bits, 255 accepted last-byte variants), whereas QCTM512 (`u = 18,109`, 2,264 bytes) has `u ≡ 5 (mod 8)` (3 unused bits, bits 5–7, plus parity bit 4: 15 accepted last-byte variants). Because `C′` enters `SHAKE256(1 ‖ e ‖ C′)`, every variant produces a distinct key; no IND-CCA2 break or key recovery follows in the reference tree.

Fix: Treat any Berlekamp root count other than w as a decoding failure, and in both the optimized and reference trees reject nonzero trailing padding bits and accept a decoded e only if H eᵀ = C.

### Reproducing

```sh
sh kem-32/reproduce_opt_decode_fallback.sh
```

The script checks the cited lines, builds the optimized and reference QCTM128 trees with the official DRNG, and runs the attack through `kem_dec` on one encapsulation, scanning all n columns. The controls are the reference tree and `QCTM_LOCATE_BERL=1`; the run takes about one minute. `NGCC_LONG=1` adds QCTM256 and QCTM512 (about 15–25 minutes, mostly QCTM512 key generation).

## kem-32-7: The optimized root finder reuses its freed scratch polynomials, so low-degree ciphertexts decapsulated first corrupt the heap

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: QCTM128, QCTM256 and QCTM512 optimized implementations (identical `roots.c`); the reference implementation is not affected
Discovery: Moderate
Exploitation: Ciphertexts built from public data and decapsulated before a process's first honest decapsulation make later decapsulations write through freed pointers and free them again; the shown effect is termination
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #141](https://github.com/ngcc-dev/ngcc-harness/issues/141)

Decode and Decaps are defined for every ciphertext (Algorithms 7 and 11, physical pp. 13–14; §6.4, p. 20). The optimized `goppa_decode` finds the locator's roots with `roots_berl` (`decode.c:97,805`), which keeps one set of scratch polynomials per recursion level in file-scope arrays (`roots.c:167`), sized for the largest locator degree the process has seen. A larger degree makes `roots_precomp_init` call `roots_precomp_clear` (`:218–223`), which frees `tr[i]` and `aux1[i]`–`aux3[i]` but leaves the pointers set (`:197–215`). `roots_precomp_init_level` allocates only when `tr[e]` is NULL (`:418–426`), so it zeroes and fills the freed objects, and the next regrowth frees them again. Degrees up to 4 allocate no level scratch (`:407,459–484`). The decoder accepts any locator degree up to w (`decode.c:779`), and honest ciphertexts give degree w, so after one honest decapsulation the scratch never regrows. A ciphertext whose first d bits are set is the sum of d identity columns of the public matrix and gives a locator of degree d.

In a process holding a fresh QCTM128 key pair, built with `-O3 -fcommon`, one such ciphertext with 5 ≤ d ≤ 141 followed by one honest round trip killed the process (SIGSEGV) for 127 of 137 values of d. The sequence d = 8, 16, 32 died on the third call with `free(): invalid pointer` or SIGSEGV. AddressSanitizer reports a heap use after free in `roots_precomp_init_level` (`roots.c:425`) of memory freed by `roots_precomp_clear` (`:204`). QCTM256 and QCTM512 died the same way for d = 40, and so did QCTM128 with `QCTM_LOCATE_BERL=1`. With an honest round trip first, the same ciphertexts and a later honest one completed with matching keys; the reference tree completed every sequence.

Only processes whose first decapsulations come from the attacker, for example after a restart, are affected. In surviving processes the stale pointers point at polynomials allocated later; no wrong key or effect beyond termination was observed.

Fix: Reset the freed pointers in `roots_precomp_clear`, or size the scratch for degree w once.

### Reproducing

```sh
sh kem-32/reproduce_roots_scratch_uaf.sh
NGCC_LONG=1 sh kem-32/reproduce_roots_scratch_uaf.sh
```

The script checks the cited lines in all three optimized trees and builds the optimized and reference QCTM128 trees with the official DRNG. Each sequence runs in a forked child of a process holding one key pair: d = 40 then honest, d = 8, 16, 32, 64, the sweep d = 5…141, `QCTM_LOCATE_BERL=1`, and an AddressSanitizer build. The controls are an honest decapsulation first and the reference tree. It takes about 2–3 minutes; `NGCC_LONG=1` adds QCTM256 and QCTM512 (about 10 minutes).

## kem-32-8: Key generation zeroes the shared DRBG while reseeding it, so a concurrent encapsulation can have a public session key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: QCTM128, QCTM256 and QCTM512 reference and optimized implementations built with the bundled `rng.c` and `-DAPI_PKC_KAT_DRNG_BRIDGE` (identical in all six trees); run on the reference trees
Discovery: Moderate
Exploitation: An encapsulation that draws while `kem_keygen` in the same process is inside its reseed returns a ciphertext and key that anyone can compute from the public key; shown with key generation paused there, and under ordinary preemption with its DRBG steps repeated on one CPU; the rate per real key generation was not measured
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #142](https://github.com/ngcc-dev/ngcc-harness/issues/142)

FixedWeight draws uniformly random bits (Algorithm 5, physical p. 12), and Encaps sets K = H(1, e, C) (Algorithm 10, physical p. 14). Both trees take these bits from the bundled AES-256 CTR DRBG, whose whole state is the global `DRBG_ctx` (`rng.c:7`). With `-DAPI_PKC_KAT_DRNG_BRIDGE`, every `kem_keygen` reseeds it, and the first `kem_enc` of a process does so behind an unlocked flag (reference QCTM128 `KEM_AlgorithmInstance.c:17–38,82,112`). `randombytes_init` sets Key and V to zero and then updates them in place with three AES calls (`rng.c:126–128,166–189`); `randombytes` reads and increments the same state without a lock (`:133–162`). An encapsulation that draws inside that window encrypts counters under Key = 0, so e, C and K follow from pk alone, and the recipient decapsulates the same K.

We built the reference trees with `-O3 -fcommon` and serialised the ICCS `get_random_number`. With `kem_keygen` paused at its first libcrypto call inside the reseed (a scheduling delay; no code or data changed), the state read Key = 0, V = 1. A concurrent `kem_enc` returned (C, K) equal to the encapsulation computed from pk and that state by an independent DRBG implementation, and `kem_dec` returned the same K, at all three levels. Pinned to one CPU, with one thread repeating kem_keygen's DRBG calls (48 bytes from `get_random_number`, `randombytes_init`, 64 seed bytes) and one calling `kem_enc`, 165–184 of 845–938 QCTM128 encapsulations per 10-second run were such public-state encapsulations under ordinary preemption; the same calls in one thread gave none.

Real key generation opens this window once per several seconds of computation, so the rate per `kem_keygen` is far lower and was not measured. Concurrent encapsulations without key generation shared no error vector in 220 rounds. The ICCS API makes no thread-safety promise, and the single-threaded game is unaffected.

Fix: Compute the new Key and V in locals and store them together, and serialise every DRBG call or keep the state per call.

### Reproducing

```sh
sh kem-32/reproduce_drbg_reseed_race.sh
NGCC_LONG=1 sh kem-32/reproduce_drbg_reseed_race.sh
```

The script checks the cited lines in all six trees, builds the reference QCTM128 with the official DRNG and runs the pinned-CPU and paused-key-generation parts. Each encapsulation is compared with those from Key = 0, V = 0…9. The controls are the single-thread calls and an encapsulation without concurrent key generation. It takes about one minute; `NGCC_LONG=1` adds QCTM256 and QCTM512 (about 20 minutes, mostly QCTM512 key generation).

## kem-32-9: The optimized tree shares its key caches and root-finding scratch between threads, so an encapsulation can be decapsulated under another caller's key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: QCTM128, QCTM256 and QCTM512 optimized implementations (same caches by source); run on QCTM128; the reference implementation has no caches
Discovery: Moderate
Exploitation: In a process that also encapsulates to an attacker's public key on another thread, 14–20 of 172–281 encapsulations to the victim's key made late in that call returned a session key that the attacker's secret key decapsulates, while the intended recipient derives another key; concurrent decapsulations crash
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; cross-key session-key exposure by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; premature `roots_init_done` publish and Reference `roots.c` follow-up by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #145](https://github.com/ngcc-dev/ngcc-harness/issues/145)
Follow-up source: [GitHub issue #436](https://github.com/ngcc-dev/ngcc-harness/issues/436)

The optimized implementation caches a column representation of the public key for encapsulation and a decoded secret key for decapsulation (§7.4, physical p. 21). `get_encrypt_column_cache` keeps the columns, the key they belong to and a valid flag in static storage (`kem.c:133–135`). For another public key it zeroes the columns and refills them one by one (`:116–126`), while `cached_valid` stays 1 and `cached_pk` still names the previous key (`:159–167`). `encrypt_nied` XORs the cached column for each non-systematic error position (`:642–652`). An encapsulation to the previous key during the refill therefore uses the new key's columns where the refill has passed and zeros elsewhere. If all its error positions fall in the refilled part, C is the honest ciphertext of the same e under the new key, and `kem_dec` with that key returns K = H(1, e, C), the encapsulator's key. The decapsulation cache (`:479–528`, freed on replacement at `:497`) and the root-finding scratch (`roots.c:166–168`) are shared as well, with no lock.

With `-O3 -fcommon` and the ICCS `get_random_number` serialised, thread V encapsulated to pk1 while thread M called `kem_enc(pk2)` four times, 0.4 s apart. Of V's encapsulations made in the last quarter of an M call, 14 of 172, 14 of 281 and 20 of 265 (three runs) decapsulated under sk2 to V's key; sk1 gave none of them; `kem_enc` returned 0 throughout. In one thread, none did and sk1 agreed on all of them. Two threads decapsulating honest ciphertexts under one key died with SIGSEGV in 12 of 12 runs, three of them with `QCTM_DISABLE_DEC_GAMMA_CACHE=1`; one thread gave no wrong key in 440 calls.

The attacker must have the process encapsulate to its public key while another thread encapsulates to the victim's, and must see the victim's ciphertext. The ICCS API makes no thread-safety promise, and the single-threaded game is unaffected.

Extended on 2026-12-26: in all three optimized trees (`Optimized_Implementation/QCTM{128,256,512}/roots.c:280`), `roots_init()` also prematurely publishes `roots_init_done = gf_extd()` before the `calloc` allocations for `tr`, `tr_aux`, `aux1`, `aux2`, `aux3` and `level_flag` (`:282–287`), adding a cold-start null-dereference race on top of the global scratch races at `roots.c:166–168`. The identical helper copy in `Reference_Implementation/QCTM{128,256,512}/roots.c:158–257` (which has the same unsynchronized globals, premature `roots_init_done = gf_extd()` at `:248` before `:250–255`, and exported prototypes in `goppa.h:87–89`) is unreachable dead code from the Reference KEM API: Reference `kem.c:536` calls `goppa_decode()`, which locates roots directly over the support (`decode.c:663–771`) and never calls `goppa_locate_error()` (`:643`) or `roots_berl()` (`roots.c:474`). In unsanitized Reference `QCTM128` (`-O3 -fcommon -DAPI_PKC_KAT_DRNG_BRIDGE` with mutex-serialized `get_random_number`), `200` concurrent `kem_dec` calls (`8` threads × `25`) made `0` calls to `roots_init` or `roots_berl` with `0/200` errors, and warmed Reference `QCTM128` `kem_dec` under ThreadSanitizer (`4` threads × `2`) completed with `0/8` errors, `rc = 0` and `0` TSan warnings (confirming `kem-32-10`). Calling Reference `roots_berl()` directly through `goppa.h` across `8` threads crashes `40/40` unsanitized trials (cold or warm, vs `0/20` single-threaded).

Fix: Attach the column and Goppa caches to the key, or lock rebuild and use together, and keep the root-finding scratch per call.

### Reproducing

```sh
sh kem-32/reproduce_opt_shared_state_race.sh
```

The script checks the cited lines in all three optimized trees, builds the optimized QCTM128 tree with the official DRNG, and runs the two-key encapsulation race and the two-thread decapsulation race, each with a single-thread control. Counts vary between runs; it takes one to two minutes.

## kem-32-10: Unsynchronized cold-start `gf_init()` races across threads, returning wrong decapsulation keys in both Reference and Optimized QCTM

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six submitted QCTM trees ({Reference,Optimized}_Implementation/QCTM{128,256,512}) during concurrent cold-start kem_dec or kem_keygen calls; purely single-threaded or already-warmed Reference processes (and kem_enc, which does not call gf_init) are not affected
Discovery: Moderate
Exploitation: Under mutex-serialised get_random_number without sanitizers, concurrent cold-start Reference QCTM128 kem_dec calls silently returned rc=0 with the implicit-rejection shared secret instead of the honest key in 5/450 fresh processes (1.1% across 8–24 threads at -O2 and shipped -O3, including 10/24 threads in one -O3 run, vs 0/40 warm controls); no crash, invalid acceptance, or cross-thread secret leak was observed in the tested runs, and ThreadSanitizer confirms the race at gf.c:163 (rc=66 vs 0 warnings on warmed Reference)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; unsanitized cold-start wrong-shared-secret confirmation across -O2/-O3, warm-Reference TSan control and OOM disposition analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #370](https://github.com/ngcc-dev/ngcc-harness/issues/370)

Distinct from `kem-32-9` (which covers Optimized-only key caches and `roots.c` scratch at High severity), `gf.c:151–183` defines an unsynchronized global flag `init_done` (`:151`) and `gf_init(int extdeg)` (`:153–183`) shared across all six Reference and Optimized trees (`QCTM128`, `QCTM256`, `QCTM512`). At `EXT_DEGREE = 18`, `gf_init()` allocates two 1 MiB process-global lookup tables (`gf_log` at `:166` and `gf_exp` at `:171`), fills them via `gf_init_exp()` and `gf_init_log()` (`:177–178`), and only then stores `init_done = extdeg` (`:179`). It is called by `decrypt_nied` (Reference `kem.c:468`, Optimized `:698`), `crypto_kem_keypair` (Reference `:569`, Optimized `:804`), and `qctm_precompute_secret_key` (Optimized `:605`); `crypto_kem_enc` never calls `gf_init()`. Because each racing thread calls `malloc(1 MiB)` and overwrites the global `gf_log` and `gf_exp` pointers with fresh zero-filled OS buffers before populating them, this is not a benign identical-write initialization: a thread that finishes `gf_init()`, sets `init_done = 18`, and enters `decrypt_nied()` reads partially populated or zeroed tables when another racing thread replaces `gf_log`/`gf_exp`, causing `goppa_decode_map_from_public_key` or `goppa_decode` to fail and `crypto_kem_dec` to return `rc = 0` with the implicit-rejection shared secret `SHAKE256(0 || fallback_s || ct)` (while leaking the overwritten 1 MiB buffers; `gf.c:159–162` also leaves a narrow `free(gf_exp); free(gf_log)` window if a late thread passes `:158` before `:179` and reaches `:159` after `init_done` flips).

In an unsanitized audit sweep on unmodified Reference `QCTM128` (`-fcommon -DAPI_PKC_KAT_DRNG_BRIDGE -pthread`, with `get_random_number` mutex-serialised), all `40/40` warm controls (`20/20` at `-O2` and `20/20` at `-O3`, `8` threads) succeeded with `0` wrong keys and `0` crashes. On cold start, concurrent `kem_dec` silently returned `rc = 0` with the wrong shared secret in `1/100` (`-O2`, 8 threads: `1/8` wrong `ss`), `2/100` (`-O2`, 16 threads: `1/16`, `4/16`), `0/100` (`-O3`, 8 threads), `1/100` (`-O3`, 16 threads: `1/16`), and `1/50` (`-O3`, 24 threads: `10/24` threads returned `rc = 0` with exact `SHAKE256(0 || fallback_s || ct)`), totalling `5/450` (`1.1%`) fresh processes; no crash, invalid acceptance, or cross-thread secret leak was observed in the tested runs. Under ThreadSanitizer (`-O2 -g -fsanitize=thread`), cold-start Reference `QCTM128` (`4` threads) exited `rc = 66` with a data race (`Write of size 4`) at `gf.c:163` (`gf_init` via `decrypt_nied`), while warmed Reference (`2` threads) and a `pthread_once`-synchronized cold-start control (`4` threads) both passed with `rc = 0` and `0` TSan warnings (confirming Reference `kem_dec` has no other shared mutable state; by contrast, warmed Optimized `QCTM128` at `4` threads still trips `kem-32-9` at `roots.c:446` even with cache-disable environment variables on a valid `(sk, ct)`). With a delay-only `--wrap=malloc` scheduler pacing wrapper (no QCTM code or memory modified), unsanitized cold-start Reference `QCTM128` (`4` threads) deterministically returns `rc = 0` with exact `SHAKE256(0 || fallback_s || ct)` in `1/4` threads, whereas the `pthread_once` control under the same wrapper returns `4/4` honest keys.

Purely single-threaded or already-warmed Reference processes (and `kem_enc`) are unaffected, and the ICCS API makes no thread-safety promise. The unchecked `0` return from `gf_init()` on `malloc(1 MiB)` OOM (also raised in issue #370) is not filed separately: on allocation failure, `kem_dec` crashes with `SIGSEGV` and `kem_keygen` fails cleanly with `rc = -1` after 64 retries via `goppa_check_params` (Reference `goppa.c:2454`, Optimized `:3310`, which checks `m == gf_init(m)`), never returning `rc = 0` with a wrong key.

Fix: Initialize `gf_log` and `gf_exp` once via `pthread_once` / C11 `call_once` (building into local pointers before publishing, leaving globals untouched on allocation failure) or precompute `static const` tables, and check `gf_init()`'s return status in `kem.c`.

### Reproducing

```sh
sh kem-32/reproduce_gf_init_race.sh
```

The witness checks `gf.c:151–183` and the `kem.c`/`goppa.c` call sites across all six QCTM trees, builds unmodified Reference `QCTM128` (unsanitized `-O2` and ThreadSanitizer `-O2 -g -fsanitize=thread`) alongside a `pthread_once`-synchronized `gf.c` control in a temporary directory, verifies TSan cold-start `rc = 66` at `gf.c:163` versus `0` warnings on warmed Reference (`2` threads) and `pthread_once` cold-start (`4` threads), and deterministically triggers the unsanitized `rc = 0` implicit-rejection shared secret under a delay-only `--wrap=malloc` scheduler-pacing wrapper (`0` QCTM code/data modified) alongside clean warm (`8` threads) and `pthread_once` (`4` threads) controls. It needs `gcc` and OpenSSL `libcrypto` (plus ThreadSanitizer for the TSan checks) and takes about 35 seconds.

## kem-32-11: Decapsulation leaks secret Goppa key through 2 MiB GF(2^18) log/exp tables, 1 MiB Linv support lookups, and secret-dependent decoder branches

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All six submitted QCTM implementations (`Reference_Implementation` and `Optimized_Implementation` across `QCTM128`, `QCTM256`, and `QCTM512`)
Discovery: Trivial
Exploitation: Potential local cache-timing, branch-trace, or memory-access channel via 2 MiB `GF(2^18)` log/exp table lookups, 1 MiB `gamma->Linv` support lookups, and secret-dependent decoder branches on every decapsulation query (established via source, disassembly, and Valgrind Memcheck taint analysis; no physical cache-timing measurement or key recovery demonstrated)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #501](https://github.com/ngcc-dev/ngcc-harness/issues/501)

Expanding the scope beyond issue #501 (which reported only `Optimized_Implementation`), all six submitted QCTM implementations (`Reference_Implementation` and `Optimized_Implementation` across `QCTM128`, `QCTM256`, and `QCTM512`) share a byte-identical `gf.h` (SHA-256 `b6013e0405a22a4129630907c2f4b0846f629aade7701cf3aa495d7c617c23ab`) and expose the secret Goppa polynomial `g`, support `L`, twist parameter `eta`, and decoded error vector to potential cache-timing and branch-trace side channels through secret-dependent table indexing and control flow throughout `crypto_kem_dec` (reached directly from public `kem_dec` at Optimized `KEM_AlgorithmInstance.c:138`, Reference `QCTM128` `:143` via `KEM_Decaps`, and Reference `QCTM256/512` `:141`):
- **2 MiB `GF(2^18)` log/exp tables (`gf.h:31–48`, all six trees):** at `GF_EXT_DEGREE = 18`, `gf_log` and `gf_exp` are each `2^18 × 4 B = 1 MiB` (`2 MiB` total). Every `GF(2^18)` multiplication (`gfelt_mul`, `gfelt_mul_fast`), squaring (`gfelt_square`), square root (`gfelt_sqrt`), division (`gfelt_div`), and inversion (`gfelt_inv`) indexes `gf_log[x]` and `gf_exp[...]` by secret field elements and branches on zero operands.
- **1 MiB inverse-support table `gamma->Linv`:** `goppa_init` (`goppa.c:29` Reference / `:45` Optimized) writes `gamma->Linv[gf_to_index(L + i)] = i` across a `1 MiB` array indexed directly by the secret support elements `L[i]`, and root location reads `gamma->Linv[idx]` (Optimized `decode.c:112–115,709`, with bounds/equality branches at `:114–115`; Reference `decode.c:650–651` in helper code).
- **Secret-dependent decoder, polynomial, and deserialization branches:** `poly_syndrome_twisted_explicit_row` (Optimized `decode.c:187,195,200` / Reference `:120,124,129,134`); `twisted_euclidean` (Optimized `decode.c:310–318`, including the `if (gf_is_zero(q))` zero-skip branch at `:314`; Reference `:250–291` via `poly_divrem`/`poly_quo_aux`, plus Reference `goppa_decode`'s support scan `:724–755` evaluating the locator across all `10,070` support elements via `gf_log`/`gf_exp`); `poly.c` (`poly_calcule_deg:51`, `poly_adjust_deg:60`, `poly_eval_aux:117`, `poly_eval:123`, `poly_quo_aux:285–293`; note that issue #501's `poly.c` SHA-256 `e4970fc3...` matches CRLF line endings while the archive copy uses LF, SHA-256 `137195a4...`, byte-identical after `\n` -> `\r\n`); and `kem.c` (`debug_sun_syndrome_to_sui_definition` Optimized `:236` / Reference `:155`; `deserialize_gamma_prime` Optimized `:437,441` / Reference `:356,360`).

Disassembly of Optimized `QCTM128` `decode.c` at `-O3` confirms the secret-indexed `gamma->Linv[idx]` lookup with bounds/equality conditional jumps (`decode.c:112–115`) and the `twisted_euclidean` zero-skip branch (`decode.c:314`). In separate multi-compiler Valgrind Memcheck (ctgrind) audit runs on `QCTM128` `crypto_kem_dec` across GCC `-O2`/`-O3` and Clang `21.1.8` `-O3`, tainting only `sk[0..SECRETKEY_GAMMA_BYTES)` and `sk[SECRETKEY_S_OFFSET..SECRETKEY_BYTES)` (with `ct` and the embedded public key `sk[SECRETKEY_PK_OFFSET..SECRETKEY_S_OFFSET)` explicitly marked defined) produces `0` errors / `0` contexts on untainted controls (`rc = 0`, `ok = 1` across all builds), whereas tainted runs on the audit key report:
- **Optimized `QCTM128`:** `7,428,802` errors / `36` contexts under both GCC `-O3` (shipped) and GCC `-O2` (`14` unique top sites), and `7,428,802` errors / `40` contexts under Clang `21.1.8` `-O3` (`14` unique top sites).
- **Reference `QCTM128`:** `21,707,282` errors / `28` contexts under both GCC `-O3` (shipped `Makefile`) and GCC `-O2` (harness, `14` unique top sites) — nearly `3×` Optimized's count because Reference `goppa_decode` evaluates the locator at every support element through `gf_log`/`gf_exp`.

By contrast, the registered standalone witness script (`kem-32/reproduce_dec_goppa_table_leaks.sh`) builds and tests `QCTM128` only under the single selected `$CC` (default `gcc`) at `-O3` rather than looping over compilers or `-O2`, reporting `7,428,812/36` (Optimized) and `21,707,286/28` (Reference) on its deterministic witness key against `0/0` untainted controls.

All evidence here comes from source inspection, disassembly, and Valgrind Memcheck taint analysis without physical cache-timing measurement; accordingly, the cache-timing channel is **potential** and no end-to-end cache attack or key recovery has been demonstrated. Nonetheless, this finding is upgraded from issue #501's Low to Medium based on remediation burden: eliminating the `2 MiB` `GF(2^18)` log/exp tables, `1 MiB` `gamma->Linv` support lookups, variable-degree `twisted_euclidean`, and Berlekamp/support-scan root finding requires replacing the finite-field layer (e.g., bitsliced or `PCLMULQDQ` multiplication with Itoh–Tsujii inversion) and adopting a constant-time Goppa decoder (e.g., constant-time Berlekamp–Massey and additive-FFT/Benes evaluation), a moderate algorithmic rewrite.

Fix: Replace the `gf_log`/`gf_exp` table-driven `GF(2^18)` arithmetic with constant-time bitsliced or carryless-multiplication arithmetic (with fixed addition-chain inversion), remove the `gamma->Linv` lookup table, and replace `twisted_euclidean`, Berlekamp/support-scan root finding, and variable-degree polynomial loops with a constant-time Goppa decoder and branchless implicit-rejection selection.

### Reproducing

```sh
sh kem-32/reproduce_dec_goppa_table_leaks.sh
```

The standalone witness checks `gf.h` byte-identity (`b6013e04...`, `GF_EXT_DEGREE = 18`), `gamma->Linv`, and decoder/deserialization sites across all six Reference and Optimized QCTM trees, then builds with the single selected `$CC` (default `gcc`) at `-O3` to verify Optimized `QCTM128` `decode.c:112–115` and `:314` disassembly and run Valgrind Memcheck on `QCTM128` Reference and Optimized `crypto_kem_dec` against `0/0` untainted controls (no physical cache measurement is performed; pass `CC=clang` to exercise Clang separately). The GCC `-O2` and Clang `-O3` figures above were established in separate multi-compiler audit runs. It needs `gcc` (or `$CC`), `objdump`, OpenSSL `libcrypto`, and `valgrind` (with `<valgrind/memcheck.h>`), and takes about 44 seconds.
