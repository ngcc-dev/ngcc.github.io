<!-- synchronized report: kex-08/report.md -->
Candidate: NIIKE
Family: Isogeny-based non-interactive key exchange
Archive: [NIIKE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/NIIKE.zip) (SHA-256: `4f79f9a62aed06db83f2965abcc42ca98ce5cc2128cebd15b50a46cfbb633dbe`)

## kex-08-1: The raw shared j-invariant is distinguishable from a uniform key

Severity: Critical
Status: Confirmed
Layer: Design
Affected: NIIKE-lv128, -lv256, and -lv512 specification and reference API
Discovery: Moderate
Exploitation: Polynomial-time real-or-random distinguisher; no shared-key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23
Follow-up source: [NIIKE team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VDKJZGVFIR4B7KO7QC75TKPBJJBWQKZ5/)

The specified `NIIKE.KeyAgr` (Algorithm 5, §4.3) returns the *unhashed* j-invariant of the shared supersingular curve. The submitted `kex_derive_ss_a/b` API likewise calls `niike_SecretAgreement` and serializes that field element directly with `fp2_encode`. An adversary given a candidate shared-key byte string can decode it as an element of Fp², construct a curve with that j-invariant, and test supersingularity. Every honest output passes. Only O(p) of the p² field elements are supersingular j-invariants, so a uniformly random canonical Fp² control passes with negligible probability. Uniform random API-length bytes are also distinguishable, even before the supersingularity test, because many are not canonical field encodings.

This is a polynomial-time real-or-random *key-distribution* break, not a method to compute the honest shared value from the public keys. It is a design error in the specified output, not an isogeny-path shortcut. The specification's §9.1.6 experiment samples its random branch from an abstract shared-key space `SK` without defining that space concretely. If `SK` were stipulated to be exactly the supersingular j-invariants with the honest distribution, this particular test would not distinguish that formal experiment. However, the proof of Theorem 9.1.7 explicitly analyzes a different construction that returns `H(K)` and compares it with a uniform hash output; Algorithm 5 and the shipped byte-key API perform no such hash. The submitted construction therefore fails the ordinary uniform-key indistinguishability target that its proof claims to establish. A primary key-exchange distinguishing break is Critical even without shared-key recovery.

The lv128 witness runs the official reference key generation and agreement for two honest parties, checks matching shared keys, then applies Sage's supersingularity test to the result and to 16 independently sampled *canonical* Fp² controls. It confirms an algebraic distinguisher independent of byte-encoding slack. The same raw-output data flow appears in all three levels; lv256/lv512 were not rerun in this witness because their reference group actions are much slower.

The NIIKE team acknowledges the implementation issue and states that the session key should be derived by applying a KDF to the key material.

### Proposed fixes

The team's response proposes applying a KDF to the shared key material and says an updated implementation will follow. This section records the proposal without evaluating it.

### Reproducing

Build the reference library and run the witness with Sage's Python:

```sh
make -C kex-08
mamba run -n sage python kex-08/reproduce_raw_key_distinguisher.py
```

The witness prints `ATTACK kex-08-1 NIIKE-lv128 CONFIRMED` when the honest key is supersingular and all controls are ordinary.
The command uses this host's Sage environment; elsewhere, any Python with `sage.all` importable can run the script.

## kex-08-2: NIIKE-lv512 key generation cycles between two hard-coded secret keys

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: NIIKE-lv512 reference and optimized implementations, in builds with assertions compiled out (`NDEBUG`), which lv512 needs to complete at all
Discovery: Trivial
Exploitation: At most two candidate private keys per party; shared-secret recovery from a public key requires at most two public-key comparisons and one agreement
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23
Follow-up source: [NIIKE team's 2026-12-01 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6D35UWIS4HGND3QFJBNXCDMOLMQYPK2G/)

The lv512 `make_SecretKey` ignores its DRNG argument and copies one of two literal 759-entry secret vectors, selected by a global Boolean that toggles after each call (`NIIKE-lv512/protocols/bundleprotocols_internal.c:53-79`). The optimized helper is byte-identical. Both public-key entry points call this function (`ngccapi/KEX_AlgorithmInstance.c:59-80`). An attacker can precompute the two corresponding public keys and identify the private vector from any honest public key, then run the public agreement algorithm to obtain its shared secret. This is a complete key-space collapse in the submitted lv512 code, not a timing finding; lv128/lv256 use different key-generation helpers. The normal Makefile omits lv512 unless `NGCC_NIIKE_LV512=1`. Full lv512 public-key computation was not run here because the reference implementation estimates roughly a day per KAT record; the witness verifies the exact two-key cycle in the original helper.

The NIIKE team states that the two keys were test code left enabled in both submitted implementations.

### Proposed fixes

The team's response says a corrected version will restore cryptographically secure random sampling in both implementations. This section records the proposal without evaluating it.

### Reproducing

From the repository root, compile the original lv512 helper with section garbage collection so its unrelated, slow isogeny functions need not be linked:

```sh
ref='kex-08/Implementations and Test_Vectors/Implementations/Reference_Implementation'
tmp=$(mktemp -d)
cc -w -Wno-error=implicit-function-declaration -Wno-error=incompatible-pointer-types \
  -O2 -DRADIX_64 -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -I"$ref/NIIKE-lv512/ngccapi/include" -I"$ref/common/include" \
  -I"$ref/gf/include" -I"$ref/NIIKE-lv512/precomp/include" \
  -I"$ref/NIIKE-lv512/ec/include" -I"$ref/ec/include" \
  -I"$ref/NIIKE-lv512/protocols/include" -I"$ref/protocols/include" \
  kex-08/reproduce_lv512_two_keys.c \
  "$ref/NIIKE-lv512/protocols/bundleprotocols_internal.c" -o "$tmp/check_two_keys"
"$tmp/check_two_keys"
```

The witness prints `ATTACK kex-08-2 NIIKE-lv512 CONFIRMED: two-key cycle`.

## kex-08-3: A crafted peer key forces the honest party's shared secret

Severity: Medium
Status: Confirmed
Layer: Design
Affected: NIIKE-lv128 and NIIKE-lv256 reference implementations (shared source); demonstrated on lv128
Discovery: Moderate
Exploitation: The peer chooses its public key; no secret or computation beyond a public relabelling is needed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independent post-publication confirmation by LK-PQC-Hunter (NGCC PKC Forum sender, 2026-12-27 UTC)
Date: 2026-09-25
Follow-up source: [NIIKE team's 2026-12-01 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6D35UWIS4HGND3QFJBNXCDMOLMQYPK2G/); [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N7QDJD3JSM2NMQTUKEWK5CZS2TFKI4AQ/)

The group-action design permits a peer to send a public relabelling of the honest party's own key (cycle reversed, `P` and `Q` swapped), producing a repeatable, non-contributory shared secret. Algorithms 5 and 9 do not require peer-key validation, while the specified HKR-CKS-1 model covers only honestly registered keys. A malicious NIKE peer already knows the shared secret, so this witness does not violate that model; it is a security-relevant contributiveness and key-derivation gap for unvalidated keys and is rated Medium, consistently with malicious-key override findings in KEMs. Separately, `kex_derive_ss_a`/`_b` accept all-zero or all-`0xFF` peer-key bytes and return an all-zero secret with success (`ngccapi/KEX_AlgorithmInstance.c:142,157`), an implementation input-validation defect.

The NIIKE team agrees that malformed public keys should be rejected before use.

### Proposed fixes

The team's response proposes checking that the curve is nonsingular and supersingular and that the torsion points lie on it with the required orders, and checking the trace of the endomorphism that the key represents. It says the nonsingularity check alone rejects malformed lv128 keys whose `A24` values are 0 or 1, and suggests that a trusted third party could validate long-lived keys once and certify them. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kex-08/reproduce_malicious_peer_key.py
```

## kex-08-4: Malformed peer keys terminate the honest party's process

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: NIIKE-lv128 and NIIKE-lv256 reference implementations (shared source); demonstrated on lv128
Discovery: Trivial
Exploitation: One malformed peer public key aborts key derivation
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25
Follow-up source: [NIIKE team's 2026-12-01 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6D35UWIS4HGND3QFJBNXCDMOLMQYPK2G/)

Peer public keys are not validated before use. An honest key with its `P` and `Q` points swapped reaches the consistency check in `bundleeval_action_stra` (`protocols/bundleprotocols.c:193-213`), which aborts on `assert` in the submitted build; with `NDEBUG` defined the check, and with it the only validation, disappears entirely. A party deriving a key from an attacker-supplied, for example ephemeral, public key can thus be terminated.

The NIIKE team agrees that peer keys should be validated.

### Proposed fixes

The team's response proposes validating peer keys and returning an explicit error when a degenerate arithmetic state is reached. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kex-08/reproduce_malformed_key_abort.py
```

## kex-08-5: Malformed peer keys reveal static-exponent thresholds

Severity: Medium
Status: Confirmed
Layer: Design
Affected: NIIKE-lv128 reference implementation (run); NIIKE-lv256 shares the agreement source but was not run
Discovery: Moderate
Exploitation: One crafted peer key per query reveals whether one static exponent is below a chosen threshold; the demonstrated queries expose about 5.8 bits of a uniform lv128 key in expectation; no key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17
Follow-up source: [NIIKE team's 2026-12-01 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6D35UWIS4HGND3QFJBNXCDMOLMQYPK2G/)

An NIIKE public key is a cycle of 13 tuples `(A24, P_s, P_t, Q_s, Q_t)` over F_{p^2}, where `P_s` and `Q_s` generate the two eigenlines used by the forward and backward ℓ_j-isogeny steps. `NIIKE.KeyAgr` (Algorithm 5, §4.3, physical p. 24) and `NIIKE.ModifiedKeyAgr` (Algorithm 9, physical p. 36) take the peer key as given, and the submitted `kex_derive_ss_a`/`_b` only decode it (`ngccapi/KEX_AlgorithmInstance.c:142,157`). In the first of the B = 35 iterations, step `t` for prime ℓ_j goes forward or backward according to `compare_gt(t, s[i])` on the victim's static exponent (`protocols/bundleprotocols.c:53`). The only consistency check is a j-invariant comparison inside `#ifndef NDEBUG` (`protocols/bundleprotocols.c:193–213`), which aborts on `assert` at line 205.

A malicious peer B takes its own honest key and, in every tuple, replaces `P_s` by `P_s + T`, where `T` is the point of order ℓ_j^m in `<Q_s>`. When the victim A derives a key from this crafted key, the hidden component is absorbed if `s_j ≥ m`, and A returns byte-for-byte the honest key `j([s_A][s_B]E_0)`, which B can compute itself. If `s_j < m`, the submitted assert build aborts with SIGABRT, and an NDEBUG build silently returns a different key. Any crash, key-confirmation failure or later MAC failure therefore answers the predicate `[s_j < m]` on A's long-term secret. For the 31 primes dividing p+1 this gives a zero test on every coordinate. On the 3^4 coordinate, orders 3, 9, 27 and 81 separate `s_0 = 0, 1, 2, 3` and `s_0 ≥ 4`; on the 11^2 coordinate, orders 11 and 121 separate `s_3 = 0, 1` and `s_3 ≥ 2`. The oracle exposes the first iteration's clipped exponent `min(s_j, e_j)`, since later iterations start from refreshed points (`R[0].Ps = R[1].Qs`, `protocols/bundleprotocols.c:234`). Secret exponents are uniform on `[0, B·e_j]`, so these queries expose about 5.77 bits of a uniform lv128 key in expectation. The 18 primes dividing p−1 need crafted twist points, which were not built. Extending the construction to them would raise this to about 9.06 bits. That extension is not part of this finding.

On a naturally generated lv128 victim, all 35 crafted queries matched the prediction: the three zero exponents aborted, and every other query returned the honest key exactly. A calibration on chosen exponent vectors reproduced each threshold exactly, and an NDEBUG rebuild gave the same predicate as a silent key mismatch. The specified HKR-CKS-1 experiment (§9.1, Definition 9.1.6, physical p. 55) is passive and uses only honestly generated keys, so this does not contradict the stated theorem. It is nevertheless a stable, secret-dependent reaction oracle on reused static keys through the submitted active API. No path from the leaked bits to key recovery is known, so it is rated Medium. lv256 uses the same `protocols/bundleprotocols.c`, but its group action takes about 10 minutes per operation and was not run.

### Proposed fixes

The team's response proposes validating peer keys, including the trace of the represented endomorphism, and returning an explicit error from a degenerate arithmetic state. This section records the proposal without evaluating it. An explicit error in place of the abort would still answer the predicate `[s_j < m]`; whether the proposed key checks reject these crafted keys was not tested.

### Reproducing

```sh
make -C kex-08
python3 kex-08/reproduce_exponent_reaction_oracle.py
NGCC_LONG=1 python3 kex-08/reproduce_exponent_reaction_oracle.py
```

The script checks the unguarded decode and the debug-only consistency check in the source, generates a victim and a peer with the submitted lv128 library, and uses Sage to craft 35 malformed peer keys from the honest peer key. It runs one natural victim on all 31 p+1 primes and the 9, 27, 81 and 121 thresholds, then a chosen-exponent calibration of the 3^4 and 11^2 thresholds. Controls are honest agreement in both directions and the exact honest key on every non-reacting query. It takes about 50 seconds on 28 cores (about 6 CPU-minutes) and exits 77 without Sage. `NGCC_LONG=1` adds three more natural victims and repeats everything on an NDEBUG build made in a temporary directory.

## kex-08-6: Prime sizing assumes a superseded square-root isogeny cost

Severity: High
Status: Lead
Layer: Design
Affected: NIIKE-lv128 has a well-supported path to a below-target attack; NIIKE-lv128 and -lv256 use the superseded prime-sizing rationale
Discovery: Moderate
Exploitation: Published analysis of a nearby prime indicates a serious lv128 shortfall, but no candidate-specific below-target cost or full-size key recovery has been established
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; underlying algorithm by Benjamin Wesolowski
Date: 2026-12-04

§9.2 (physical p. 57) notes that, by [Wes22], finding an ideal class that connects two O-oriented curves is equivalent to finding any isogeny between the underlying curves. It therefore sizes `p` against generic isogeny attacks, "limiting that p ≳ 2^2λ" (Table 9.1). That is the square-root cost of finding an isogeny path. [Wesolowski, ePrint 2026/1486](https://eprint.iacr.org/2026/1486) solves the underlying endomorphism-ring problem in `p^(1/3+o(1))` time and memory. [Ouyang, Wei and Xu](https://arxiv.org/abs/2610.21488) proved the smoothness property that the algorithm uses.

The lv128 prime (reference `gf/fp.c:9`, optimized `gf/fp255.S:38`) has `log2 p = 254.39`. That is just below Table 9.1's own bound of 256 bits, and §5.5 (physical p. 36) prints 248. [Mamah's concrete analysis](https://eprint.iacr.org/2026/1821) estimates `2^[138.78,143.51]` gates for the 250.3-bit SQIsign Level-I prime with at most `2^80` stored entries. Scaling only the attack's dominant fixed-memory square-root term adds about `(254.39-250.32)/2 = 2.0` bits, which suggests `2^[140.8,145.5]` gates. This is context rather than a candidate-specific estimate. It does not recompute the smoothness or root-finding factors for NIIKE's prime, its midpoint is near the roughly `2^143`-gate AES-128 reference, and its interval crosses that reference. The square-root attack itself remains at that reference: [HyperSolver, ePrint 2026/1823](https://eprint.iacr.org/2026/1823), revised 2026-12-03, gives `2^126.28` to `2^126.78` Fp multiplications for the 250.3-bit prime.

[SQIsign v3](https://sqisign.org/spec/sqisign-20260901.pdf) uses about 326-, 505- and 669-bit primes for 128-, 192- and 256-bit targets. The 511-bit lv256 prime follows the same superseded rule, but no candidate-specific below-target cost is asserted for it here. lv512 uses a prime of about 16,393 bits, sized by the class-group discriminant instead. No full-size key recovery was run.

Fix: Size `p` against the `p^(1/3)` endomorphism-ring attack with a concrete cost model, as current isogeny parameter sets do.

### Reproducing

Compare §9.2 and Table 9.1 of `kex-08-spec.pdf` with the cited papers. `python3 -c "from math import log2; print(log2(0x53d1c0debdc0c1ba3edd760148d21a078008f642a9f26f65995c4d86fc6efff7))"` prints the size of the lv128 prime, 254.39 bits.

## kex-08-7: Concurrent key generations and derivations share the file-scope kernel-point workspace and abort

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: NIIKE-lv128, -lv256 and -lv512, reference and optimized implementations (shared `ec/bundle_kps.c`, source); run for NIIKE-lv128 reference
Discovery: Trivial
Exploitation: Two threads of one process that generate keys or derive shared secrets at the same time kill the process; no wrong shared secret was returned and nothing was exposed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #139](https://github.com/ngcc-dev/ngcc-harness/issues/139)

The square-root Vélu code keeps its per-isogeny workspace in file-scope globals: the set sizes `bundlesI`, `bundlesJ` and `bundlesK`, the kernel subsets, and the product and reciprocal trees `bundleptree_hI`, `bundlertree_hI` and `bundleptree_EJ` (`Reference_Implementation/ec/bundle_kps.c:17–30`). For each large-prime step, `bundlekps_s` writes the sizes (`:114–116`), the trees are built from heap polynomials (`ec/bundle_poly-mul.c:1041`), and `bundlekps_clear` frees them afterwards (`bundle_kps.c:221–229`, called from `protocols/bundleprotocols.c:114,178`). Key generation and both derivations walk these steps (`ngccapi/KEX_AlgorithmInstance.c:64–66,76–78,143,158`). Nothing locks the workspace, so concurrent calls overwrite each other's sizes and free the same polynomials. The ICCS API does not promise thread safety.

We built NIIKE-lv128 with the CMake flags (no optimisation level, C99, `-DRADIX_64`, assertions enabled) and with `-O2`, generated key pairs one after the other, and let two threads with 8 MiB stacks call `kex_derive_ss_a(sk0, pk1)` and `kex_derive_ss_a(sk1, pk0)` at once; derivations draw no randomness. All 13 processes (10 at the CMake flags) died, with `double free or corruption (out)` or the assertion `bundledeg_ptree_EJ[0] == (2*bundlesJ)` (`ec/bundle_xeval.c:198`). Complete exchanges in two threads, with the ICCS DRBG serialised, died in 13 of 13 processes. Each derivation run alone in one thread returned the shared secret that its peer's derivation returned.

Every concurrent process died before returning, so no wrong or exposed shared secret was observed. The single-session game is unaffected.

Fix: Keep the kernel-point sizes and trees in a per-call context passed to the `bundlekps_*`, `bundlexisog_*` and `bundlexeval_*` functions.

### Reproducing

```sh
sh kex-08/reproduce_concurrent_kps.sh
NGCC_LONG=1 sh kex-08/reproduce_concurrent_kps.sh
```

The script checks the globals in the reference and optimized trees and builds NIIKE-lv128 with the CMake flags. It generates two key pairs, runs each derivation alone in its own process as the control, and runs both derivations at once in two threads of each of two processes, which must die or disagree. It takes 1–2 minutes; `NGCC_LONG=1` uses six concurrent processes.

## kex-08-8: NIIKE-lv512 public keys and shared secrets encode uninitialised stack memory

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: NIIKE-lv512 reference and optimized implementations (identical `NIIKE-lv512/gf/fp2.c`), in builds with assertions compiled out (`NDEBUG`), which lv512 needs to complete at all; lv128 and lv256 are not affected
Discovery: Trivial
Exploitation: Half of every public-key element and of the shared secret is stack residue, so two parties can derive different 4100-byte secrets; no secret was found in the published bytes
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #302](https://github.com/ngcc-dev/ngcc-harness/issues/302)

lv512 computes over F_p but keeps the F_{p²} type. Its `fp2_add`, `fp2_sub`, `fp2_neg`, `fp2_mul`, `fp2_sqr` and `fp2_inv` write only `re`; the `im` lines are commented out (`NIIKE-lv512/gf/fp2.c:70–127`). `fp2_encode` still writes `im` as bytes 2050–4099 of each 4100-byte element (`:330–336`). `encode_bundlevertex` computes the ten public-key coordinates into the local `fp2_t result` (`NIIKE-lv512/protocols/bundleprotocols_internal.c:20–33`). `kex_derive_ss_a` and `_b` encode the local `fp2_t sharedkey` after `ec_j_inv` (`ngccapi/KEX_AlgorithmInstance.c:140–144,155–159`). Neither `im` is ever written. Each public key therefore repeats one 2050-byte encoding of stack contents ten times, and the second half of the shared secret is another such encoding.

We built lv512 at the CMake flags and at `-O2`. We encoded the public base vertex twice, and derived the same j-invariant through `kex_derive_ss_a` and `kex_derive_ss_b`, each time over a stack filled with a different byte. The first halves were equal and the second halves differed; lv128 agreed in full. With the class-group walk skipped in a debugger, the public-key halves were zero at both flags, and the shared-secret half differed between runs of one binary. Parties in separate processes therefore agree only on the j-invariant half. That half is unchanged, so the secret is no easier to predict. What the published halves hold after a real key generation, which takes about a day, was not determined.

The path is reached only with assertions compiled out. With `M_LEN = 0`, `bundleeval_action_stra` reaches `assert(top == 0)` with `top = 1` (`protocols/bundleprotocols.c:131–137,191`). GCC compiles the lv512 function without a return unless `NDEBUG` is defined.

Fix: Set `im` to zero in the lv512 `fp2_*` functions, or encode only `re`, and initialise `result` and `sharedkey`.

### Reproducing

```sh
sh kex-08/reproduce_lv512_fp2_im.sh
```

The script checks the lv512 functions in both trees, the two locals, and the lv128 control. It builds lv512 at the CMake flags and at `-O2`, and lv128, with `kex-08/reproduce_lv512_fp2_im.c`, which replaces only the walk in `niike_SecretAgreement` by its final j-invariant step. It takes about 35 seconds.

## kex-08-9: Reference and Optimized `fp_decode` diverge on non-canonical field inputs `x >= p` in NIIKE-lv128 and NIIKE-lv256

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: NIIKE-lv128 and NIIKE-lv256 Reference_Implementation, Optimized_Implementation, and Additional_Implementation/NIIKE-lv128; NIIKE-lv512 is unaffected
Discovery: Trivial
Exploitation: Non-canonical peer keys with coordinates x >= p silently reduce modulo p in Optimized (deriving the honest shared secret for pk+p) while Reference masks each coordinate to 0 (aborting with SIGABRT on single-coordinate +p in default assert builds, or silently returning an all-zero shared secret on all-coordinates +p); honest keys are always canonical and no secret leakage or honest-key security break is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; NIIKE-lv256, Additional_Implementation and full KEX API verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #340](https://github.com/ngcc-dev/ngcc-harness/issues/340)

§2.1.1 (physical p. 8) defines `F_p` elements by their unique canonical representatives `{0, ..., p-1}`, while Algorithm 5 (p. 24) and §9.1.2 (pp. 55–56, passive HKR-CKS-1 over honest keys) do not specify non-canonical input handling. In Reference `NIIKE-lv128/gf/fp.c:865–885`, Reference `NIIKE-lv256/gf/fp.c:1268–1288`, and byte-identical `Additional_Implementation/NIIKE-lv128/gf/fp.c:865–885`, `uint32_t fp_decode(fp_t *d, const void *src)` computes `res = (spint)-modfsb(*d)` (`-1` if `< p`, `0` if `>= p`), masks every limb `(*d)[i] &= res` to `0` on non-canonical inputs, and returns `res`. However, `decode_bundlevertex` (`bundleprotocols_internal.c:36–50`) discards the `fp2_decode` return value, and `kex_derive_ss_a`/`kex_derive_ss_b` (`KEX_AlgorithmInstance.c:142,157`) perform no canonicality check. By contrast, Optimized `NIIKE-lv128/gf/fp.c:214–217` and `NIIKE-lv256/gf/fp.c:214–217` implement `void fp_decode(fp_t *d, const void *src)` by calling `fp_tomont(d, src)` (`fp255.S` / `fp511.S` Montgomery multiplication by `R^2 mod p` with `.reduce_once`), which silently reduces any non-canonical 32- or 64-byte input modulo `p` instead of masking it to `0`. `NIIKE-lv512` is unaffected because both Reference and Optimized use the modarith `fp_decode` (`NIIKE-lv512/gf/fp.c:9085–9105`).

Direct `fp_decode` differential tests on both `NIIKE-lv128` and `NIIKE-lv256` confirm that canonical controls (`0`, `1`, `p-1`) match identically (Reference returns `0xFFFFFFFF`), multiples of `p` (`p`) coincide at `0` (Reference returns `0`), and non-multiples (`p+1`, `2p-1`, `2^k-1`) diverge completely: Reference masks to `0` (`ret = 0`) while Optimized yields `x mod p != 0`. Across all four `NIIKE-lv128` full-API builds (Reference/Optimized × default assert-enabled / `-DNDEBUG`), calling `kex_derive_ss_a` on `honest_pkb` returned `0` with identical honest `ss_b` in all four builds. Adding `p` to coordinate 0 (`pkb_coord0+p`, valid within 256 bits since `p < 2^255`) returned `0` with the exact honest `ss_b` in both Optimized builds, aborted with `SIGABRT` (`bundleprotocols.c:205`) in the default Reference assert build, and returned `0` with a different non-zero secret in Reference `-DNDEBUG`. Adding `p` to all 130 `F_p` coordinates (`pkb_all+p`) still returned `0` with the exact honest `ss_b` in both Optimized builds, whereas both Reference builds — including the default assert-enabled build — masked every coordinate to `0`, satisfied the degenerate `j0 == j1` assert, and silently returned `0` with an all-zero (`00..00`) shared secret. Honest keys are always canonical and no secret leakage or honest-key security break is demonstrated, hence Low.

Fix: Check `x < p` in both Reference and Optimized `fp_decode`, return a validity status through `fp2_decode` and `decode_bundlevertex`, and reject non-canonical peer keys with an error in `kex_derive_ss_a`/`kex_derive_ss_b`.

### Reproducing

```sh
sh kex-08/reproduce_fp_decode_noncanonical.sh
```

The witness audits `fp_decode`, `decode_bundlevertex` and `kex_derive_ss_{a,b}` across Reference, Optimized, Additional and `NIIKE-lv512` sources, runs `fp_decode` differential tests on both `NIIKE-lv128` and `NIIKE-lv256`, and runs full `kex_derive_ss_a` across all four `NIIKE-lv128` builds (Reference/Optimized × assert/`-DNDEBUG`) on `honest_pkb`, `pkb_coord0+p` and `pkb_all+p`. It needs `gcc` and x86-64 BMI2/ADX and takes about 20 seconds.

## kex-08-10: Unverified EndRing preprint claims unconditional classical polynomial-time vectorization for inert-prime orientations (lv128, lv256) and subexponential quantum EndRing

Severity: Low
Status: Lead
Layer: Design
Affected: NIIKE-lv128 (`log2 p = 254.39`) and NIIKE-lv256 (`log2 p = 510.62`); NIIKE-lv512 (`log2 p ≈ 16392`, Frobenius-shifted orientation `σ = π − 1`) is not affected
Discovery: Moderate
Exploitation: Unverified asymptotic claims only; no concrete classical cost for Theorem F or concrete non-moduli quantum circuit for NIIKE primes is established, and no key recovery has been run
Credit: Anthropic (underlying unverified preprint `hexagon:2612.05516v1`); NIIKE parameter-set mapping by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Reference: [Anthropic, *A subexponential quantum algorithm for the supersingular endomorphism ring problem*, `hexagon:2612.05516v1` (December 2026)](https://hexagonmath.org/2612.05516v1); see [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html) for the shared evaluation of the preprint's unverified status, external and GRH dependencies, and idealized G-cost caveats.

This entry assesses only the parameter-set impact of `hexagon:2612.05516v1` on NIIKE, separate from the peer-verified classical `p^(1/3)` lead in `kex-08-6`.

- **Classical polynomial-time claim (Theorem F and Corollary 8.9, §1.3 p. 4, §8.4 pp. 37–38):** Unlike SQIsign, NIIKE-lv128 and NIIKE-lv256 directly instantiate Houben's inert-prime oriented class-group action `[Hou25b]` (`kex-08-spec.pdf` §1, §§5.3–5.4), which §1.3 explicitly names (`[Hou25]`, p. 4) as broken in classical expected polynomial time by Theorem F and Corollary 8.9. Every NIIKE-lv128 and NIIKE-lv256 public key publishes an efficient representation of the orientation `σ` as a closed `r`-step cycle of smooth `M`-isogenies (`log2 deg σ = r·log2 M ≈ 4044` for lv128 at `r = 13`, and `≈ 8396` for lv256 at `r = 14`). Algorithm 6 (§5.3) chooses `|Disc(σ)| = 4M^r − x^2` to be prime (lv128) or a product of two roughly 4199-bit primes (lv256), so `Z[σ]` is primitive and `p ∤ Disc(σ)` (even `p`-valuation, i.e., `p` is inert in `Q(σ)`). Both primes satisfy `p ≡ 7 (mod 8)` (`p ≢ 1 (mod 8)`, `D = 1`), so by Remark 1.2 (p. 5) the proofs of Theorem F and Corollary 8.9 use neither Rankin–Selberg GRH nor `[AC26]`. However, the preprint remains unrefereed, notes (p. 2) that the unoptimized Theorem 8.2 proof enumerates at least `r^36` subgroups in dimension 8 for odd `r ≤ 2^21 D^5` with a roughly `2^(2^33)` point-sampling constant (§19.5), and supplies no concrete classical cost or implementation.
- **Quantum subexponential `EndRing` claim (Theorems A/E):** Under Rankin–Selberg GRH, Theorem A/E's `L_p[1/2, sqrt(3/8)]` algorithm also applies asymptotically to NIIKE-lv128 (`254.39` bits) and NIIKE-lv256 (`510.62` bits), superseding the `p^(1/4)` quantum premise of §9.2. Because `v_2(p + 1)` is only `3` and `6` (not `c_0·2^f − 1`), Estimate B's level-2 theta circuit does not apply verbatim.
- **NIIKE-lv512 unaffected:** For lv512 (`log2 p ≈ 16392`, `r = 2`), §5.3 switches to `σ = π − 1` over `F_p`, whose discriminant is `−4p`; `p` therefore ramifies in `Q(σ)`, so Theorem F and Corollary 8.9 do not apply (just as for CSIDH), and Kuperberg's `L_p[1/2, 0]` already dominates Theorem A on `F_p`-curves.

### Reproducing

Compare §§5.3–5.5 and §9.2 of `kex-08-spec.pdf` against Theorem F, Corollary 8.9, Remark 1.2 and §1.3 of `hexagon:2612.05516v1`, and verify the lv128/lv256 prime residues (`p ≡ 7 mod 8`, `v_2(p+1) ∈ {3, 6}`) and orientation degrees:

```sh
python3 -c '
import math
for name, p, m1, m2, r in [
    ("lv128", 0x53d1c0debdc0c1ba3edd760148d21a078008f642a9f26f65995c4d86fc6efff7,
     0x24bed52b01b8d020e25aecd3b301b2fbf1d75d56d89d48d7b, 0x3acebf3dd1f3042710750fce762eef, 13),
    ("lv256", 0x62af377936addf63a1c444dc3495ee857efbb63a67acbd8f9be1b2613d6d03b744ca4184f9080721939ce1b31b9aebfe4581c51d2a08996047c166dc811b8e3f,
     0x111bfe3896341f28ceb842cd636de724dbafea02a82cd15fe14745256f4dd61770651044493edb23aa5084f997322f03,
     0xc3d632025aa22b59429731bc4aec11b07edf774cda63d85acd5edf9, 14),
]:
    print(name, f"log2(p)={math.log2(p):.2f}", f"p%8={p%8}", f"v2(p+1)={((p+1)&-(p+1)).bit_length()-1}", f"log2(M^r)={r*math.log2(m1*m2):.2f}")
'
```

## kex-08-11: The KEX API ignores declared input lengths, over-reads short keys, and leaves output length parameters unset

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: NIIKE-lv128, NIIKE-lv256, and NIIKE-lv512 across all seven submitted configurations (Reference_Implementation lv128/lv256/lv512, Optimized_Implementation lv128/lv256/lv512, and Additional_Implementation/NIIKE-lv128)
Discovery: Trivial
Exploitation: Short caller- or peer-supplied public or secret keys trigger fixed-size out-of-bounds reads (AddressSanitizer `heap-buffer-overflow` READ or deterministic `PROT_NONE` guard-page `SIGSEGV`), and callers reading the `[out]` length parameters from `kex_init_{a,b}` or `kex_derive_ss_{a,b}` observe unmodified or uninitialised values; no memory disclosure, out-of-bounds write, or protocol break demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `kex-08/pseudocode.md` (unset `[out]` length pointers); LK-PQC-Hunter (ignored input lengths and ASan report)
Date: 2026-12-28
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N7QDJD3JSM2NMQTUKEWK5CZS2TFKI4AQ/)

`Reference_Implementation/ngccapi/KEX_AlgorithmInstance.c` and byte-identical `Optimized_Implementation/ngccapi/KEX_AlgorithmInstance.c` (shared by `NIIKE-lv128`, `NIIKE-lv256`, and `NIIKE-lv512`), together with `Additional_Implementation/ngccapi/KEX_AlgorithmInstance.c` (`NIIKE-lv128`, AVX-512 IFMA), never inspect `pkb_len_bytes`, `pka_len_bytes`, `ska_len_bytes`, or `skb_len_bytes` in `kex_derive_ss_a` (`:133–146`) or `kex_derive_ss_b` (`:148–161`). Both functions pass `pkb`/`pka` directly to `decode_bundlevertex` (`bundleprotocols_internal.c:36–51`, reading `PUBLICKEY_BYTES` = `4160`, `8960`, or `41000` bytes through `fp2_decode` and `fp_decode`) or `decode_orient_cycle` (`NIIKE-lv128/protocols/v8protocols.c:1270–1285`, reading `4160` bytes), and pass `ska`/`skb` directly to `niike_SecretAgreement`, which immediately reads `SECRETKEY_BYTES` (`196`, `336`, or `3036` bytes) via `memcpy(copysk, s, sizeof(secretkey_t))` (`protocols/bundleprotocols.c:259`) or `memcpy(action[0], s, sizeof(secretkey_t))` (`v8protocols.c:1081`). In addition, `kex_init_a` (`:59–69`), `kex_init_b` (`:71–81`), `kex_derive_ss_a` (`:133–146`), and `kex_derive_ss_b` (`:148–161`) never assign any of the eight `[out]` length pointers declared in `KEX_AlgorithmInstance.h` (`*pka_len_bytes`, `*ska_len_bytes`, `*sta_len_bytes`, `*pkb_len_bytes`, `*skb_len_bytes`, `*stb_len_bytes`, `*ssa_len_bytes`, `*ssb_len_bytes`), leaving callers with unmodified or uninitialised values (previously noted without a `report.md` ID in `kex-08/pseudocode.md` and `kex-08/security_findings.md`).

Under GCC AddressSanitizer (`-fsanitize=address`), truncated peer public keys (`1`-byte `pkb` and `4159`-byte `pka` on Ref lv128; `PUBLICKEY_BYTES - 1` `pkb` on Ref lv256, Ref lv512, Opt lv512, and Add lv128) trigger immediate `heap-buffer-overflow` READs inside `fp_decode` (`Ref lv128 fp.c:876`, `Ref lv256 fp.c:1279`, `Ref lv512 fp.c:9096`, `Opt lv512 fp.c:9096`, `Add lv128 fp.c:876`) via `KEX_AlgorithmInstance.c:142,:157`. Truncated secret keys (`SECRETKEY_BYTES - 1` = `195`/`335`/`3035` bytes) trigger immediate `heap-buffer-overflow` READs of size `196`/`336`/`3036` at `bundleprotocols.c:259` or `v8protocols.c:1081` via `KEX_AlgorithmInstance.c:143,:158` on `kex_derive_ss_a` across all seven submitted configurations (and on `kex_derive_ss_b` for Ref lv128). In `Optimized_Implementation` `NIIKE-lv128` and `NIIKE-lv256`, `fp_decode` calls uninstrumented assembly (`fp255.S` and `fp511.S`), so AddressSanitizer misses short-public-key over-reads there; placing `PUBLICKEY_BYTES - 1` immediately before a `PROT_NONE` trailing guard page in non-ASan builds deterministically triggers `SIGSEGV` (exit `139`) across all seven configurations (`pkb` across all seven and `pka` on Ref/Opt lv128), including Optimized `fp255.S`/`fp511.S` and Reference `NIIKE-lv128` built with the shipped CMake GCC flags (`-std=gnu99 -DRADIX_64`, unoptimized, matching CMake's default GCC dialect for `set(CMAKE_C_STANDARD 99)`), with `SECRETKEY_BYTES - 1` (`ska = 195`) also confirmed under `PROT_NONE` guard-page on that CMake Reference `NIIKE-lv128` build. Full-length guard-page controls (`4160`-byte public keys and `196`-byte secret keys on Reference, Optimized, and Additional `NIIKE-lv128`, plus a clean ASan full-length `kex_derive_ss_a` control on `NIIKE-lv128`) complete cleanly (`rc = 0`) with matching non-zero `64`-byte shared secrets, while sentinel values (`0xDEADBEEF12345678`) written into all eight `[out]` length slots remain untouched across all three `NIIKE-lv128` trees. No memory disclosure, out-of-bounds write, or protocol break is demonstrated, so the finding is rated `Low`.

Fix: Check `pkb_len_bytes == PUBLICKEY_BYTES` and `ska_len_bytes == SECRETKEY_BYTES` in `kex_derive_ss_a`, and `pka_len_bytes == PUBLICKEY_BYTES` and `skb_len_bytes == SECRETKEY_BYTES` in `kex_derive_ss_b` (along with non-null pointers), returning a negative error code on mismatch; assign `*pka_len_bytes = PUBLICKEY_BYTES`, `*ska_len_bytes = SECRETKEY_BYTES`, and `*sta_len_bytes = 0` in `kex_init_a` (and the responder counterparts in `kex_init_b`), `*ssa_len_bytes = SHAREDKEY_BYTES` in `kex_derive_ss_a`, and `*ssb_len_bytes = SHAREDKEY_BYTES` in `kex_derive_ss_b`.

### Reproducing

```sh
sh kex-08/reproduce_ignored_lengths.sh
```

The script audits `KEX_AlgorithmInstance.c` (`:59–81`, `:133–161`) across Reference, Optimized, and Additional trees, builds ASan and non-ASan `PROT_NONE` guard-page binaries in a temporary directory across all seven submitted configurations (skipping BMI2/ADX or AVX-512 IFMA binaries only if absent from the host CPU), runs the ASan short-public-key checks on all five C-decoded configs (`1`-byte `pkb` and `4159`-byte `pka` on Ref lv128; `PUBLICKEY_BYTES - 1` `pkb` on Ref lv256/lv512, Opt lv512, Add lv128), ASan `SECRETKEY_BYTES - 1` checks on `ska` across all seven configs (plus `skb` on Ref lv128), non-ASan `PROT_NONE` guard-page `SIGSEGV` checks on `PUBLICKEY_BYTES - 1` across all seven configs (including Optimized `fp255.S`/`fp511.S`, `pka` on Ref/Opt lv128, and Reference `NIIKE-lv128` with shipped CMake `-std=gnu99 -DRADIX_64` flags plus `ska = 195` on that build), and full-length honest guard-page and ASan controls on `NIIKE-lv128` together with untouched `0xDEADBEEF12345678` sentinels on all eight `[out]` length pointers. It needs `gcc` and takes about 25–45 seconds.

## kex-08-12: Algorithms 4 and 5 decrement s_k before clamping, reducing the effective-action upper bound and breaking literal-spec/submitted-C interoperability

Severity: Low
Status: Confirmed
Layer: Design
Affected: kex-08-spec.pdf §4.2–§4.3 (Algorithms 4 and 5, printed pp. 20–21 / physical pp. 23–24) for NGCC-I (NIIKE-lv128, B = 35) and NGCC-II (NIIKE-lv256, B = 70); all seven submitted C configurations evaluate the group action before decrementing, and NGCC-III (NIIKE-lv512) uses non-iterative Algorithms 8–9 and is unaffected
Discovery: Trivial
Exploitation: An implementation following literal Algorithms 4 and 5 applies max(sk_k - e_k, 0) instead of sk_k, collapsing all keys in [0, e_k]^n to the fixed zero-action public key niike_PublicKey(0). The sampled private tuple remains prod (B e_k + 1), while the effective-action upper bound becomes prod ((B - 1) e_k + 1) (NGCC-I: 2^256.2758 -> 2^254.2829, -1.9929 bits; NGCC-II §5.5: 2^512.9902 -> 2^511.2913, -1.6989 bits). No strict Eq. (4.1) or applicable-target violation is inferred. Live literal-spec/submitted-C peers derive 0 matching shared secrets whenever any sk_k > 0, versus 100% after moving the decrement
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in kex-08/pseudocode.md, 2026-09-21); independently reported with runtime verification by LK-PQC-Hunter (NGCC PKC Forum sender)
Date: 2026-12-31
Original source: [NGCC PKC Forum message MZERHSFOFOPGDWPBKN5AP772OBDJLFVM](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MZERHSFOFOPGDWPBKN5AP772OBDJLFVM/)

In `kex-08-spec.pdf` §4.2–§4.3 (printed pp. 20–21 / physical pp. 23–24), normative `Algorithm 4` (`NIIKE.KeyGen`, lines 5–6) and `Algorithm 5` (`NIIKE.KeyAgr`, lines 4–5) execute `s_k <- s_k - e_k` *before* clamping `s'_k <- max(min(s_k, e_k), 0)` and invoking `GroupActionofNIIKE` inside `for j = 1, ..., B` (alongside §4.2 prose's garbled `s'_k = min(s_k, 0)` clamp and 1-indexed `s_k = sk_k - j · e_k` formula on printed p. 20 / physical p. 23, and `Algorithm 5` line 1's unused copy `E' <- E`). Because `s_k` is already decremented by `e_k` before the first group-action call (`j = 1`), the total exponent applied across all `B` iterations on every prime factor `l_k` is

```text
sum_{j=1}^B max(min(sk_k - j * e_k, e_k), 0) = max(sk_k - e_k, 0) != sk_k
```

performing `e_k` fewer steps on every coordinate with `sk_k > 0` and collapsing the entire sub-box `{0, ..., e_k}^n` (`2^50.91` distinct secret keys at `NGCC-I` and `2^84.58` at `NGCC-II` §5.5) onto the fixed zero-action public key `niike_PublicKey(0)` (the unacted base cycle rotated by `B mod r` slots). (`NGCC-III` / `NIIKE-lv512` is specified via separate single-pass `Algorithms 8` and `9` on printed pp. 32–33 / physical pp. 35–36 with `B = 1` and no `s_k <- s_k - e_k` loop, and is unaffected.)

Under literal `Algorithms 4–5`, the **sampled private tuple is unchanged** at `prod_{k=1}^n (B e_k + 1)`, as sized by §4.1 Eq. (4.1). The simple per-coordinate **effective-action upper bound** changes to `prod_{k=1}^n ((B - 1) e_k + 1)`:
- **`NGCC-I` (`NIIKE-lv128`, `n = 49` primes: `3^4`, `11^2`, and `47` primes of exponent `1`, `B = ITERATIONS = 35`):** `141 · 71 · 36^47 ≈ 2^256.2758` becomes `137 · 69 · 35^47 ≈ 2^254.2829`, a **1.9929-bit reduction**.
- **`NGCC-II` (`NIIKE-lv256`, `B = ITERATIONS = 70`):** for §5.5's `n = 83` odd primes (`7^3`, `11^2`, and `81` primes of exponent `1`), `211 · 141 · 71^81 ≈ 2^512.9902` becomes `208 · 139 · 70^81 ≈ 2^511.2913`, a **1.6989-bit reduction**; in C's `n = 84` table adding `e_0 = 6`, the corresponding figures are approximately `2^521.71 -> 2^519.99`.

These are upper-bound arithmetic, not an enumeration of distinct public keys or effective actions. Section 9.2 calls the private-to-class map heuristically nearly injective, and Table 9.1 gives approximate public-space targets; therefore the residuals below `2^256` and `2^512` are **not** converted into a strict Eq. (4.1) or applicable-NGCC-target ruling. The confirmed finding is the normative-specification versus submitted-C interoperability defect below.

By contrast, all submitted C implementations — `{Reference,Optimized}_Implementation/protocols/bundleprotocols.c:239–277` (`niike_PublicKey` and `niike_SecretAgreement`, shared across `NIIKE-lv128`, `NIIKE-lv256`, and `NIIKE-lv512`) and `Additional_Implementation/NIIKE-lv128/protocols/v8protocols.c:734–749,1077–1092` (`action[0]` undecremented, `action[i][j] = action[i - 1][j] - TORSION_ODD_POWERS[j]` for `i >= 1`) — evaluate the bundled group action *first* and decrement `s_k` *afterwards*, implementing the intended greedy decomposition `j = 0, ..., B - 1`. Verified in live C against unmodified `NIIKE-lv128`, literal `Algorithm 4` on `sk` produces the exact byte-for-byte `4,160`-byte public key as submitted `niike_PublicKey` on `max(sk_k - e_k, 0)` (collapsing `sk_k = e_k` identically to `niike_PublicKey(0)`), and a spec-literal `Algorithm 4`/`5` peer derives `0` matching shared secrets in either direction against a submitted-C peer whenever any `sk_k > 0`, whereas moving `s_k <- s_k - e_k` after the group action restores `100%` agreement. Because all submitted C trees and KATs implement the intended post-action decrement, this is rated `Low / Confirmed / Design` **solely as a normative-specification versus submitted-C interoperability defect**, not as a proven keyspace-target violation.

Fix: Move `s_k <- s_k - e_k` after `GroupActionofNIIKE` / `GroupActionofNIIKETailPruning` in `Algorithm 4` (after line 8) and `Algorithm 5` (after line 11), remove the unused `E' <- E` in `Algorithm 5` line 1, and change §4.2 prose to `0 ≤ j < B` with `s'_k = max(min(s_k, e_k), 0)`.

### Reproducing

```sh
sh kex-08/reproduce_alg4_alg5_decrement_clamp.sh
```

The standalone witness audits `bundleprotocols.c` and `v8protocols.c` across all seven submitted NIIKE configurations and recomputes the sampled-tuple versus effective-action-upper-bound arithmetic (`2^256.2758 -> 2^254.2829` and `2^512.9902 -> 2^511.2913`) without asserting a distinct-public-key count or target violation. It compiles unmodified `NIIKE-lv128` in a temporary directory to verify `sk_k = e_k` collapse to `niike_PublicKey(0)`, exact byte-equality between literal `Algorithm 4` on `sk` and submitted C on `max(sk_k - e_k, 0)`, `0` cross-peer key agreement between literal `Algorithm 4`/`5` and submitted C, and `100%` agreement when decrementing after the clamp/action. It takes about 6 seconds.
