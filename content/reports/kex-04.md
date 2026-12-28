<!-- synchronized report: kex-04/report.md -->
Candidate: DKEX (Ding Key Exchange)
Family: Lattice (mutually authenticated key exchange)
Archive: [DKEX.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/DKEX.zip) (SHA-256: `979c22239b4a2fb6732e68029c06659f8a7b582c00ca163e1ec72874b227e117`)

## kex-04-1: DKEX-512 silently derives different keys in honest sessions

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Submitted DKEX-512 scalar reference implementation
Discovery: Moderate
Exploitation: Honest-session correctness failure; no confidentiality or authentication attack demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance; independently reported post-publication by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-09-30
Original source: [DKEM/DKEX/ADKEX team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NRJXWUW3IRBVMQZEGW3DNPUVK6PW7YLG/)
Follow-up source: [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/F3764KJEZMOOSRSGWCTOXCEAUDTJKJOH/)

DKEX-512 shares the 16-bit scalar NTT arithmetic used by DKEM-512 and ADKEX-512. Legitimate lazy butterfly intermediates at `q=7681` can exceed the signed 16-bit range, corrupting the reconciliation value. The specification nevertheless claims a failure probability of about `2^-167` (Table 2 and §3.3).

The team reports 9 mismatches in 20,000 complete DKEX-512 reference sessions. An independent fixed-seed run found an honest three-pass session mismatch at trial 1379 even though every API call reported success. This is a protocol reliability failure, not a demonstrated key-recovery or authentication attack, hence Low.

### Proposed fixes

The team's [fix commit](https://github.com/dkemdkex/dkem-dkex/commit/8e3417a) proposes additional forward-NTT reductions in the scalar, NEON, and Cortex-M4 paths. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kex-04/reproduce_correctness.py
```

The witness initializes honest long-term keys, runs complete authenticated three-pass sessions through the submitted API, and compares both derived keys.

## kex-04-2: DKEX ignores input lengths before fixed-size reads

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEX-128, -256, and -512 x86 and AArch64 KEX APIs, plus the Cortex-M4 KEM wrappers; runtime witness on reference DKEX-128
Discovery: Trivial
Exploitation: Malformed-message out-of-bounds read and process termination; no disclosure demonstrated
Credit: DKEM / DKEX / ADKEX team; independently reported post-publication by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-01
Original source: [Team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USUZ2CPOFPWB3JST6BFM4XLGDHGY7URA/)
Follow-up source: [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/F3764KJEZMOOSRSGWCTOXCEAUDTJKJOH/)

The DKEX KEX wrappers discard the declared key, state, and message lengths before parsing fixed-size protocol objects (`KEX_AlgorithmInstance.c:71–171`). A truncated pass-1 message can therefore be read beyond its allocation while producing pass 2. The team confirms that the pattern affected the submitted DKEX KEX APIs. The Cortex-M4 package has no KEX API, but its `KEM_AlgorithmInstance.c` wrappers contain the same missing checks and were included in the team's repair.

The local DKEX-128 witness gives pass 2 a one-byte allocation and a declared length of one. AddressSanitizer catches the resulting fixed-size read. No returned disclosure, write, or control-flow effect is demonstrated, so the finding is Low.

### Proposed fixes

The team's [fix commit](https://github.com/dkemdkex/dkem-dkex/commit/c6c2faa) proposes exact checks for every fixed-size input and minimum checks for state buffers before any read or randomness draw. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kex-04 reproduce-truncated
```

## kex-04-3: DKEX-512 authentication has only a 256-bit key-generation space

Severity: Critical
Status: Confirmed
Layer: Design
Affected: DKEX-512 authenticated key exchange, reference and optimized ML-DSA-87 instantiations
Discovery: Moderate
Exploitation: At most 2^256 signing-seed trials and polynomial work per trial permit responder impersonation; the full search was not run
Credit: 923930258@qq.com (NGCC PKC Forum sender), with Xuanzhi Cryptography Large Model assistance; seed-space witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-13
Original source: [PKC Forum evaluation attachment, PROOF-004](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7GVGL2Z2NBJHFZNFP6MNHFWC35GPHMOP/attachment/12/DKEX-Security-Evaluation-Report.md)

DKEX-512 claims a 512-bit classical level, but uses ML-DSA-87 for both parties' authentication (specification §2.1.3, physical p. 10; Table 1, p. 21). The submission itself says that this signature gives about 256 classical bits and that DKEX-512's authentication does not reach 512 bits (§3.2, p. 22; §6, p. 37). The submitted adapter takes exactly 32 bytes of signing-key-generation coins (`adkex_sig.h:53`, `adkex_sig_mldsa.c:58–65`); the vendored ML-DSA keygen reads precisely that seed and deterministically expands it (`dilithium/params.h:6`, `dilithium/sign.c:23–35`). Thus an attacker can enumerate at most `2^256` seeds, regenerate public keys until one equals the victim's, and sign a new transcript as that party. This is a concrete upper bound below the required 512-bit authenticated-KEX level, not an executed exhaustive search. It does not challenge the independent confidentiality of DKE-512.

The local witness regenerates the same public key from the same 32-byte seed, obtains a different key from a changed-seed control, and signs a fresh transcript accepted by the unmodified verifier but rejected after a transcript change. The protocol verifies the responder signature before deriving the initiator's secret (`adkex_derand.c:108`); a forged responder signature lets an attacker choose the response and complete an impersonated exchange.

### Reproducing

```sh
python3 kex-04/reproduce_signature_seed_cap.py
```

The script builds the submitted ML-DSA-87 implementation into a temporary directory and checks the seed-space and signature controls. It does not execute `2^256` trials.

## kex-04-4: A reflected responder signature completes a self-session

Severity: High
Status: Confirmed
Layer: Design
Affected: DKEX-128, DKEX-256 and DKEX-512, all submitted trees (byte-identical `adkex_derand.c`), when a party responds to a session whose claimed initiator key is its own
Discovery: Moderate
Exploitation: One reflected message against the unmodified libraries gives a responder session with no matching initiator session whose key the attacker computes; no break is claimed for a model that excludes same-key self-sessions
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Both DKEX roles sign the same digest. Algorithm 16 (physical p. 18) has the responder compute `T ← H(LABEL_A, LABEL_B, pk_A, pk_B, M1, M2)` and send `σ_B ← Sign(sk_B, T)`. Algorithm 17 (p. 19) has the initiator sign that identical `T` as `m3 = σ_A`, and Algorithm 19 (p. 19) has the responder accept when `Verify(pk_A, T, σ_A)` succeeds. The code does the same: `adkex_derand.c:88` signs `T` for `σ_B`, `:117` signs the same `T` for `m3`, and `:146` verifies `m3` on that `T`. The labels are fixed constants concatenated in the same order in both roles (`adkex_derand.c:22–23`), so they do not separate the two roles' signed messages.

When `pk_A = pk_B = pk_P`, the attacker generates its own DKE ephemeral `(M1, sk_e)`, sends `M1` to party P's responder with claimed peer P, receives `m2 = (M2, σ_B)`, and returns `σ_B` unchanged as `m3`. P verifies its own signature under `pk_P` against the same `T` and accepts. P never ran an initiator session, so the session has no matching session. P is uncorrupted, so the session is fresh under Definition 5.1 (p. 26). The attacker knows `sk_e` and `T`, so it computes `ss = DKE.DeriveSecret(M2, sk_e)` and the session key `KDF(ss‖T)`. The attacker uses no signing key of P.

This contradicts §5.3 (p. 36), which states that the labels "ensure that the transcripts associated with the initiator and responder are distinct, even in the case pk_A = pk_B. As a result, the protocol remains resistant to self-reflection attacks." The no-matching argument on p. 29 (case 3) assumes that an honest signature on the same raw input implies a matching session of the opposite role; here the signature was made by the responder role of the session under test. Definition 5.1 does not say whether the owner and peer may coincide. That is why the rating is High rather than Critical. The precondition is a party that accepts a session whose claimed peer is itself, or two identities that share one signing key.

### Reproducing

```sh
make -C kex-04
python3 kex-04/reproduce_reflection_and_alias.py
```

The script runs the reflection against all three prebuilt DKEX libraries and requires the attacker's key to equal the responder's accepted key. Its controls require a bit-flipped reflected signature to be rejected, a reflection with `pk_A ≠ pk_B` to be rejected, and an honest exchange to agree; it also checks `adkex_derand.c:88` and `:117` when the sources are present. It runs in under a second and also prints the separate copied-key verdict for kex-04-5.

## kex-04-5: Copied certified keys enable identity misbinding

Severity: Medium
Status: Confirmed
Layer: Design
Affected: DKEX-128, DKEX-256 and DKEX-512 when certification permits duplicate public keys
Discovery: Trivial
Exploitation: One duplicate-key registration and one relayed honest exchange against the unmodified libraries; no break of the distinct-key formal model
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

DKEX binds the certified signing-key bytes, not the parties' identities. The transcript is `T = H(LABEL_A, LABEL_B, pk_A, pk_B, M1, M2)` (Algorithms 16 and 17, physical pp. 18–19; `adkex_derand.c:12–32`), both signatures are on `T`, and the key is `KDF(ss‖T)`. The specification says this transcript binding prevents unknown-key-share (p. 4) and that the key is "bound to both identities" (p. 22). However, `LABEL_A` and `LABEL_B` are fixed per-level constants (`ADKEX_parameters.h:27–42`), and no party name enters `T`.

If Eve obtains a certificate for Bob's public key under her own name, Alice can initiate to "Eve" using that certificate. Eve relays `m1`, `m2` and `m3` unchanged between Alice and Bob, and Bob runs the responder with Alice as his peer. `σ_B` verifies under the copied key, `σ_A` verifies under Alice's key, and both parties derive the same key: Alice records the peer as Eve and Bob records the peer as Alice. Revealing Alice's key then gives Bob's key, even though the two sessions do not match.

The formal setup states that each verification key "is certified and uniquely bound to identity P" (p. 28), which excludes this registration. The defect is therefore an identity-binding gap under a certification policy that admits duplicate keys, not a break inside the stated game.

### Reproducing

```sh
make -C kex-04
python3 kex-04/reproduce_reflection_and_alias.py
```

On all three prebuilt DKEX libraries, the script requires the relayed exchange to complete with equal keys while the two parties name different peers. As a control, it requires pass 3 to reject when Eve's certificate carries her own independently generated key. It runs in under a second and also prints the separate reflection verdict for kex-04-4.

## kex-04-6: AVX2 matrix sampling reads past its stack buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEX-128 and DKEX-256 optimized (AVX2) implementation; DKEX-512 and the reference implementation are not affected
Discovery: Trivial
Exploitation: About 2.5% of 128-level and 10% of 256-level matrix expansions read 4 bytes past a 504-byte stack buffer; the bytes do not affect the output; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #49](https://github.com/ngcc-dev/ngcc-harness/issues/49)

`DKE_gen_matrix` squeezes 504 bytes into a stack buffer (`random_sampling.c:1411`) and passes them to the AVX2 `rej_uniform` (`avx2/rejsample_avx2.c:166`). Its eight-candidate loop tests `pos + 12 <= buflen` but loads 16 bytes (`:241–242`). When at most 248 of the first 328 candidates are accepted, the loop runs at `pos = 492` and reads `buf[492..507]`. Only the first 12 loaded bytes reach the shuffle. This happens for 0.64% of polynomials, 2.5% of 2×2 matrices and 9.8% of 4×4 matrices. Every DKE key generation and encapsulation in the protocol (`adkex_derand.c:60, 83`) expands a matrix.

Built with the `build.sh` flags under GCC AddressSanitizer, DKEX-128 and DKEX-256 report this 4-byte stack overflow within 400 key generations. A copy with 16 spare bytes in `buf` is clean and produces the same public keys.

The tests `ctr <= len - 32` and `ctr <= len - 8` are unsigned. When a polynomial needs a second squeeze (0.83% of polynomials), the remaining `len` is below 32, the tests wrap, and up to 112 further values are stored past `len`. The AVX2 `poly` union is aligned to 256 bytes and occupies 768 bytes (`poly.h:14–17`), so these stores stay inside it and are not read. AddressSanitizer reported no write in 3,000 round trips of the identical DKEM code.

Fix: Test `pos + 16 <= buflen` in the eight-candidate loop, and `ctr + 32 <= len` and `ctr + 8 <= len` in both loops.

### Reproducing

```sh
sh kex-04/reproduce_avx2_rej_uniform.sh
```

For the 128- and 256-bit sets the script checks the cited lines and builds the DKE core of the optimized tree with AddressSanitizer. It runs 400 key generations and requires the 16-byte read past `buf`. A copy with a 16-byte larger `buf` must be clean and give the same public keys. The script calls `DKE_CPA_keygen_derand`; the KEX wrappers are not built. It takes about 35 seconds.

## kex-04-7: DKEX returns an unwritten session-key buffer when its KDF fails and a stale-stack ephemeral key when its seed expansion fails

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEX-128, -256 and -512 reference, optimized and AArch64 NEON KEX implementations (identical source; key generation run on the reference) and the Cortex-M4 trees' `adkex_derand.c` functions (same code by source; no KEX API); the KDF path affects DKEX-512 only; the ML-DSA static keys are not affected
Discovery: Moderate
Exploitation: If one allocation inside the KDF fails, `kex_derive_ss_a` or `kex_derive_ss_b` returns 0 with a 64-byte key equal to the caller's prior buffer contents; no way to force the failure is shown; if the seed-expansion allocation fails in `kex_generate_pass1_msg_a`, the call returns 0 with the DRNG coins published as rho in `m1` and the ephemeral secret sampled from an unwritten noise seed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #108](https://github.com/ngcc-dev/ngcc-harness/issues/108)
Follow-up source: [GitHub issue #217](https://github.com/ngcc-dev/ngcc-harness/issues/217)

Algorithms 18 and 19 derive `ss ← KDF(st; N)` (physical p. 19), and at the 512-bit level the KDF is `pseudoXOF-512` (p. 21; `ADKEX_parameters.h:132–136`). The contest `pseudoXOF` returns an error without writing its output if its message copy or output buffer cannot be allocated (`auxfunc.c:486–498`). `ADKEX_derive_ss_a` is `void`, `ADKEX_derive_ss_b` returns 0 after the call (`adkex_derand.c:129–135, 149–150`), and `kex_derive_ss_a` and `kex_derive_ss_b` set a 64-byte length and return 0 (`KEX_AlgorithmInstance.c:152–154, 167–170`). DKEX-128 and DKEX-256 use `sm3hash`, which does not allocate.

Failing the 132-byte message copy or the 95-byte output buffer once made both calls return 0 with length 64 and the caller's buffer unchanged, for buffers pre-filled with zeros and with `0xA5`. Unfaulted keys agreed and differed from the pre-fill. Both allocations are fixed-size and inside the contest helper. The returned key is whatever the caller's buffer held. That is zero for a freshly cleared buffer and the previous session's key when the buffer is reused, as in the submitted `KAT_KEX.c` (`:108–109, 116`); DKEX does not clear it.

The transcript hash drops the same status (`adkex_derand.c:29`). By source, a failure there changes only one party's binder, so the peer's signature check fails.

Extended on 2026-12-12: ephemeral key generation expands its coins in place with `dke_hash_g`, a `void` wrapper around the contest `pseudoXOF` (`adkex_derand.c:60`; `dke_hash.c:45–50`), at all three levels. When the helper's first allocation fails in `kex_generate_pass1_msg_a`, rho in `m1` is the raw DRNG coins and the noise seed σ is never written, so the ephemeral secret comes from stale stack, and the call returns 0. In 8 of 8 fresh processes per set the coins appeared at rho's offset in `m1` and sessions agreed. Between processes 28, 28 and 53 σ bytes varied, so the faulted DKEX-256 and -512 ephemeral secrets come from at most 2^224 and 2^424 seeds. The ML-DSA static keys of `kex_init_b` make no such allocation. No public value was found in σ and no search was run.

Fix: Return the `pseudoXOF` status from `dke_hash_g`, `adkex_transcript` and both derive functions, clear the output on failure, and return an error from the KEX wrappers.

### Reproducing

```sh
sh kex-04/reproduce_kdf_alloc_failure.sh
sh kex-04/reproduce_keygen_hash_g.sh
```

The witness checks the cited lines in the three DKEX-512 KEX trees, builds the reference DKEX-512 with `build.sh`'s sources and flags (hard-coded, because the harness copy has no `build.sh`) and `malloc` wrapped, and fails each KDF allocation once on both sides. DKEX-128, whose derive calls make no allocation, is the control. It takes about 3 seconds.

The second script fails the seed-expansion allocation in `kex_generate_pass1_msg_a` in 8 fresh processes per set and requires the coins in `m1` and agreeing session keys, with the ML-DSA `kex_init_b` and an unfaulted run as controls; about 3 seconds.

## kex-04-8: Concurrent key generations share the file-scope ML-DSA coin hook and return identical key pairs to two callers

Severity: High
Status: Confirmed
Layer: Implementation
Affected: DKEX-128, -256 and -512: byte-identical `adkex_sig_mldsa.c` and `randombytes.c` in all 12 submitted trees (`Reference_Implementation`, `Optimized_Implementation`, `AArch64_NEON`, and `Cortex-M4`, which exposes `adkex_derand.c` without `KEX_AlgorithmInstance.c`); measured on reference DKEX-128, -256, -512 and optimized DKEX-128, -512 (optimized DKEX-256 fails to compile under GCC 15 `-std=c99` due to a missing `<string.h>` in `poly.c:595`)
Discovery: Moderate
Exploitation: When threads of one process call `kex_init_a` or `kex_init_b` at the same time, roughly 0.01–0.5% of calls return a byte-identical long-term ML-DSA key pair `(pk, sk)` to two distinct callers, letting the second caller impersonate the first in complete authenticated three-pass DKEX sessions against an honest peer
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; concurrent public-API duplicate-key and impersonation analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #333](https://github.com/ngcc-dev/ngcc-harness/issues/333)

Algorithms 13 and 14 generate each party's long-term signing key pair from fresh randomness (physical pp. 16–17). `kex_init_a` and `kex_init_b` draw 32 bytes from `get_random_number` and call `ADKEX_init_{a,b}_derand` (`KEX_AlgorithmInstance.c:33–69`, `adkex_derand.c:34–48`), which calls `adkex_sig_keygen` (`adkex_sig_mldsa.c:55–63`). Rather than passing those coins directly into ML-DSA key generation, `adkex_sig_keygen` publishes them through two unlocked file-scope globals, `g_coin_buf` and `g_coin_remaining` (`adkex_sig_mldsa.c:29–51`), invokes upstream `crypto_sign_keypair` (`dilithium/sign.c:23–35`), and clears both globals on return. Inside `crypto_sign_keypair`, `randombytes` forwards to `adkex_sig_random_hook` (`randombytes.c:30–34`), which checks the globals, calls `memcpy(out, g_coin_buf, 32)`, and only afterward advances `g_coin_buf` and subtracts 32 from `g_coin_remaining` (`adkex_sig_mldsa.c:32–39`). Two threads executing `adkex_sig_random_hook` concurrently before the first writes back `g_coin_remaining = 0` therefore copy the same 32-byte seed and return byte-identical `(pk, sk)`.

We built the reference trees (`-O2`) and optimized trees (`-O3 -mavx2 -flto`) with their shipped `build.sh` flags, without a sanitizer, and strictly serialised the non-thread-safe ICCS placeholder `get_random_number` with a mutex (renaming `drng.c`'s symbol so `-flto` cannot inline past the lock). Running concurrent `kex_init_a` and `kex_init_b` calls across 48 threads on a 28-core host:
- reference DKEX-128: 1–3 cross-thread identical `(pk, sk)` pairs in 19,200 calls; optimized DKEX-128: 1–4 in 19,200–28,800 calls;
- reference DKEX-256: 30–66 cross-thread identical `(pk, sk)` pairs in 14,400 calls (46 in 19,200);
- reference DKEX-512: 19–39 in 14,400 calls (63 in 19,200); optimized DKEX-512: 36–73 in 14,400 calls (and 2 in 9,600 with 16 threads, 19 in 19,200 with 32 threads);
- in every build, the second caller used its legitimately returned secret key to complete an authenticated three-pass DKEX handshake claiming the first caller's public key against an honest responder (`kex_derive_ss_b` returned 0 with matching shared secrets), while an unrelated-key control was rejected;
- 101–260 calls per concurrent batch also saw `g_coin_buf == NULL` or `g_coin_remaining < 32` and silently fell back to `get_random_number`, which breaks determinism in `ADKEX_init_{a,b}_derand`.

Serialised `kex_init_a`/`kex_init_b` calls, and a control build with only `g_coin_buf` and `g_coin_remaining` changed to `_Thread_local`, produced 0 duplicates and exact 1:1 DRNG call counts across 14,400–19,200 calls. Concurrent three-pass sessions on distinct keys (`8 × 200` sessions) had 0 failures because `adkex_sig_sign` calls `crypto_sign_signature_internal` with zero `rnd` and does not touch `randombytes`. The ICCS API does not promise thread safety and the single-threaded game is unaffected, so the severity is High rather than Critical. Rates depend on thread scheduling.

Fix: Pass `coins` directly into a coin-parameterised internal ML-DSA key-generation entry point `crypto_sign_keypair_internal(pk, sk, coins)` (or store `g_coin_buf` and `g_coin_remaining` in `_Thread_local` storage) and remove the process-global hook.

### Reproducing

```sh
sh kex-04/reproduce_concurrent_coin_hook.sh
NGCC_LONG=1 sh kex-04/reproduce_concurrent_coin_hook.sh
```

The script verifies `adkex_sig_mldsa.c` and `randombytes.c` across all 12 trees, builds reference DKEX-256 and -512 and optimized DKEX-128 and -512 with their `build.sh` flags and a strictly serialised `get_random_number`, checks the `_Thread_local`, serial, and concurrent-session controls, and confirms cross-thread identical `(pk, sk)` pairs and full three-pass impersonation (against an unrelated-key control). Counts depend on scheduling; it takes about 15–25 seconds (`NGCC_LONG=1` doubles iterations and adds reference DKEX-128).

## kex-04-9: DKEX-512 adds eight Montgomery products in 16 bits, causing rare silent ephemeral session-key disagreements

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEX-512, Reference_Implementation (scalar) and Optimized_Implementation (both the official -DDKE_NTT512_PACKED packed-assembly AVX2 build and the AVX2 intrinsic fallback); DKEX-128, DKEX-256, AArch64_NEON, and the official Cortex-M4 Plantard build are not affected
Discovery: Moderate
Exploitation: Honest-session correctness failure at a modelled rate of 2^-62.41 per 10-call ephemeral handshake (all tested single-slot wraps silently derive different keys with API status 0, flipping 108–282 of 512 reconciled bits); long-term keys are ML-DSA-87, DKE is strictly ephemeral IND-CPA with sk_e erased after pass-3 signature verification, Theorem 5.1 carries only a single additive δ, and no failure-boosting or reaction oracle applies
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; DKEX-512 Reference/Optimized verification, ephemeral-CPA security analysis and exact protocol distinction from ADKEX by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #351](https://github.com/ngcc-dev/ngcc-harness/issues/351)

DKEX-512 shares the DKE-512 arithmetic core (`DKE_Q = 7681`, `DKE_K = 4`, `DKE_N = 512`): `DKE_polyvec_basemul_acc_montgomery` (`polyvec.c:91–99` in both `Reference_Implementation/DKEX-512` and `Optimized_Implementation/DKEX-512`) sums `DKE_K = 4` degree-2 base-case products with 16-bit `DKE_poly_add` (`poly.c:33–38` in scalar; `avx2/poly_avx2.c:107` `_mm256_add_epi16` in AVX2) before a single trailing `DKE_poly_reduce`. Because each base multiplication adds two signed Montgomery products (`reduce.c:5–18`) per odd coefficient (`ntt.c:115–121`; `avx2/poly_avx2.c:248–285`; `avx2-512p/basemul.S:53–80`), every odd NTT slot adds eight Montgomery products in `int16_t`. Across all four `dkecpa.c` call sites (`:80`, `:168`, `:175`, `:200`), operands lie in `[0, 7680] × [-3840, 3840]`, where `DKE_montgomery_reduce(a · b)` reaches `±4284` at `(7633, ±3834)`, so eight terms reach `±34,272` and wrap by `±65,536 ≡ ∓4088 (mod 7681)` (and `(8149, ±3834)` reaches `±4317`, `±34,536` for eight terms, on unvalidated 13-bit peer `M_1` inputs). Unlike `kex-04-1` (the scalar forward-NTT butterfly overflow, where team commit `8e3417a` only adds forward-NTT reductions and left the official AVX2 path unaffected), this defect also affects the official `-DDKE_NTT512_PACKED` packed-assembly AVX2 build and the AVX2 intrinsic fallback. `DKEX-128`, `DKEX-256` (`q = 3329`), `AArch64_NEON`, and the official `Cortex-M4` Plantard build are not affected.

In `adkex_derand.c`, long-term key generation uses ML-DSA-87 (`:39`, `:47`, zero DKE calls), while DKE is invoked strictly ephemerally for 10 accumulator calls per three-pass handshake: `DKE_CPA_keygen_derand` in pass 1 (`:60`, 4 calls `A · s_e`), `DKE_CPA_enc_derand` in pass 2 (`:83`, 4 calls `A^T · s_B` and 1 call `p_A · s_B`), and `DKE_CPA_dec` in pass 3 (`:114`, 1 call `s_A · p_B`)—strictly after verifying `sigma_B` (`:108`, returning `-1` on failure) and immediately followed by erasing `sk_e` (`memset(sta, 0, ADKEX_STA_MAX_BITS / 8)` at `:120`). Under an independent uniform NTT-operand model over `[0, 7680] × [-3840, 3840]`, exact discrete convolution gives `2^-73.73` per odd slot, `2^-65.73` per call, and `10 × 2^-65.73 = 2^-62.41` per 10-call honest ephemeral handshake.

Both Reference and official Optimized (`-DDKE_NTT512_PACKED`) builds wrapped `256/256` odd slots on `(7633, ±3834)` and `(8149, ±3834)`, versus `0/256` on `(1, 1)` and `0/128` on `DKEX-128`/`DKEX-256` controls. Across 500 honest Optimized sessions, all 10 calls per handshake used `[0, 7680] × [-3840, 3840]` operands with `0` natural wraps (`max|S| = 25,688`). Flipping 1 bit of `sigma_B` caused pass 3 to reject immediately with `rc = -1` and `0` accumulator calls. With zero fault injection across 10 real Optimized ephemeral keys, modifying one wrappable odd slot of `M_2` in-range caused `269/269` (`100%`) CPA reconciliation failures, flipping `104–135` of `512` bits (mean `118.9`). Single-slot wraps caused `10/10` raw call-site silent session-key disagreements (`rc = 0`), and exhaustive single-slot wraps (`256` odd slots × `2` signs) caused `512/512` (`100%`) silent session-key disagreements (`rc = 0`) at all 4 sites versus `0/50` clean, flipping `108–282` of `512` reconciled raw bits with site means `256.1` (`pass1:A*se`), `255.9` (`pass2:AT*sB`), `114.9` (`pass2:pA*sB`), and `115.0` (`pass3:sA*pB`).

Although `2^-62.41` exceeds Table 1–2 and §3.3's stated `2^-167.0` failure rate (physical pp. 21–22), DKEX is rated **Low** (matching `kex-04-1` and `kex-05-16`), in sharp contrast to ADKEX (`kex-01-8`) and DKEM (`kem-13-7`): long-term keys are ML-DSA-87, DKE is strictly ephemeral IND-CPA with `sk_e` erased upon pass-3 completion after responder-signature verification, Theorem 5.1 (physical pp. 28–31) carries only a single additive `δ` term rather than `q_D · δ`, and §5.2.5 (physical p. 36) confirms that failure-boosting and reaction-oracle attacks do not apply without a static DKE key.

Fix: Barrett-reduce after each `DKE_poly_add` inside `DKE_polyvec_basemul_acc_montgomery`, or accumulate in `int32_t` before reducing once (matching the AArch64 NEON backend), in both `Reference_Implementation/DKEX-512` and `Optimized_Implementation/DKEX-512`.

### Reproducing

```sh
sh kex-04/reproduce_dkex512_acc_wrap.sh
```

The script checks the cited lines, builds `Reference_Implementation/DKEX-256` (negative control), `Reference_Implementation/DKEX-512`, and `Optimized_Implementation/DKEX-512` (official `-DDKE_NTT512_PACKED` flags) in a temporary directory, verifies `(7633, ±3834)` and `(8149, ±3834)` wraps against `(1, 1)` and DKEX-256 controls, prints exact discrete-convolution rates, confirms the pass-3 signature gate (`rc = -1`, `0` accumulator calls on 1-bit flipped `sigma_B`) and `sk_e` erasure, confirms 100% uninjected natural 1-slot wrap CPA failures across 10 real Optimized ephemeral keys (`269/269` on the witness's fixed seeds), verifies 500 honest Optimized sessions (`0` natural wraps), and confirms `10/10` raw call-index and `512/512` exhaustive single-slot silent session-key disagreements (`rc = 0`) across all 4 call sites (`20/20` in Reference) versus `0/50` (`0/20`) clean controls. It takes about 12 seconds.

## kex-04-10: Transcript domain-separation labels absorb trailing NUL bytes against Algorithms 16 and 17

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEX-128, -256 and -512 across all 12 submitted trees (`ADKEX_parameters.h` and `adkex_derand.c` are byte-identical across Reference, Optimized, AArch64_NEON, and Cortex-M4)
Discovery: Trivial
Exploitation: Full three-pass public-API exchanges between the submitted code and a specification-literal 15-byte-label peer fail responder signature verification in pass 3 (`rc = -1`, `0/10` in both directions at all three levels versus `10/10` self-interop controls); interoperability and conformance defect only, no confidentiality or authentication break
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `kex-04/pseudocode.md` (Discrepancy 2); independently reported with runtime witness by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #415](https://github.com/ngcc-dev/ngcc-harness/issues/415)

Section 2.4 Algorithms 16–17 and Figure 1 (`kex-04-spec.pdf`, physical pp. 18–20) define the transcript binder as `T ← H(LABEL_A, LABEL_B, pk_A, pk_B, M_1, M_2; N)` with 15-byte ASCII labels `LABEL_A = "DKEX-KSIG-l-A"` and `LABEL_B = "DKEX-KSIG-l-B"` for `l ∈ {128, 256, 512}`, without 128-bit padding or trailing NUL terminators.

Across all 12 submitted DKEX trees, `ADKEX_parameters.h` defines those exact 15-character string literals (`:26–27`, `:33–34`, `:40–41`; `strlen = 15`, `sizeof = 16`) while setting `#define ADKEX_LABEL_BITS 128` (16 bytes, `:119`, `:121`). Consequently, `adkex_derand.c:22–23` executes `memcpy(p, ADKEX_LABEL_A, ADKEX_LABEL_BITS / 8)` and `memcpy(p, ADKEX_LABEL_B, ADKEX_LABEL_BITS / 8)`, copying each literal's trailing `0x00` NUL terminator into `buf` at offsets `15` and `31`. (The copy stays within the 16-byte string literals and does not read out of bounds; by contrast, sibling `kex-01` uses 16-byte labels `"ADKEX-KEMTLS-{128,256,512}"` and absorbs no NUL byte.)

Cross-interoperability testing via `RTLD_LOCAL` shared libraries running full three-pass public-API sessions (`kex_init_a` through `kex_derive_ss_b`) between unmodified (`ADKEX_LABEL_BITS = 128`) and specification-literal (`ADKEX_LABEL_BITS = 120`) peers confirmed `0/10` completions in both directions (`ship(A) <-> spec15(B)` and `spec15(A) <-> ship(B)`) at `DKEX-128`, `DKEX-256`, and `DKEX-512` (every session rejected in `kex_generate_pass3_msg_a` with `rc = -1`), while both self-interop controls (`ship <-> ship` and `spec15 <-> spec15`) passed `10/10` at every level. The submitted code remains internally consistent, and no confidentiality or authentication weakness follows, hence Low.

Fix: Either set `ADKEX_LABEL_BITS = 120` in `ADKEX_parameters.h` (matching Algorithms 16–17 and updating KATs) or document the 16-byte NUL-terminated label encoding explicitly in §2.4 (preserving KATs).

### Reproducing

```sh
sh kex-04/reproduce_transcript_nul_labels.sh
```

The script checks the cited lines in all 12 DKEX trees, confirms `strlen = 15`, `sizeof = 16`, `ADKEX_LABEL_BITS = 128`, and `0x00` bytes at transcript offsets 15 and 31, and builds `RTLD_LOCAL` shared libraries for unmodified and 15-byte-label `DKEX-{128,256,512}` peers to verify `10/10` self-interop controls versus `0/10` cross-interop (`rc = -1` in pass 3) in both directions. It takes about 3 seconds.
