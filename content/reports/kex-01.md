<!-- synchronized report: kex-01/report.md -->
Candidate: ADKEX (Authenticated Ding Key Exchange)
Family: Lattice (unilaterally authenticated KEM-based key exchange)
Archive: [ADKEX.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/ADKEX.zip) (SHA-256: `bbadecca0ce9d3f3131129b17c91e0ab89a81e077710e53f7a569a30475a23f2`)

## kex-01-1: The stated no-matching-session theorem admits trivial distinguishers

Severity: Medium
Status: Confirmed
Layer: Design
Affected: ADKEX security definition and Theorem 5.1
Discovery: Trivial
Exploitation: One ordinary adversarially initiated responder session
Credit: Sun Shuzhou, with GLM-5.3 assistance; additional corruption counterexample by 923930258@qq.com (NGCC PKC Forum sender), with Xuanzhi Cryptography Large Model assistance
Date: 2026-09-29
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AGQTR6256YQJPU76ZTC3RSLY44J7Y6T7/)
Follow-up source: [DKEM / DKEX / ADKEX team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USUZ2CPOFPWB3JST6BFM4XLGDHGY7URA/); [Xuanzhi-assisted ADKEX evaluation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7GVGL2Z2NBJHFZNFP6MNHFWC35GPHMOP/attachment/5/ADKEX-Security-Evaluation-Report.md)

The specification defines a fresh session with no matching session and claims key indistinguishability for every such session (pages 31–32). The proof following Theorem 5.1 says that this case "can be proven similarly" to its matching-session wPFS case. This is false for the responder role. An active initiator claims an honest initiator's identity, satisfying the stated freshness condition, then chooses its ephemeral key and encapsulation, decapsulates the responder's reply, and knows the public transcript. It therefore computes the responder's real session key and distinguishes it from random with advantage `1/2` without a Reveal, StateReveal, or Corrupt query.

This does not attack an honestly matched exchange. It shows that the claimed no-matching-session case fails to account for the deliberately unauthenticated initiator: the theorem needs a role-scoped authentication goal rather than the stated all-session claim.

A later forum evaluation gives another counterexample under the literal freshness predicate: `Corrupt(B)` is an allowed query but is never listed among the exclusions on physical p. 31. With B's static key, an attacker can impersonate B to an honest initiator A and compute both KEM contributions to A's no-matching-session key. This reading depends on the undefined phrase “honest peer”: if it means an uncorrupted peer, the corruption would instead make the session ineligible. The ambiguity concerns the same overly broad no-matching-session claim, not a separate break of an honestly matched exchange.

### Reproducing

Apply the experiment on physical PDF pages 31–32 to a completed responder session created by an active initiator. The session has no matching honest initiator session and remains fresh under the listed exclusions, while the initiator possesses all three inputs to the responder's KDF.

## kex-01-2: ADKEX-512 silently derives different keys in honest sessions

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Submitted ADKEX-512 reference implementation
Discovery: Moderate
Exploitation: Honest-session correctness failure; no confidentiality or authentication attack demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance; independent post-publication confirmation by LK-PQC-Hunter (NGCC PKC Forum sender, 2026-12-27 UTC)
Date: 2026-09-29
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AGQTR6256YQJPU76ZTC3RSLY44J7Y6T7/)
Follow-up source: [DKEM/DKEX/ADKEX team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NRJXWUW3IRBVMQZEGW3DNPUVK6PW7YLG/); [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SJXHUDSXYFHTW6GPYJBNLF53CEMIYRH4/)

ADKEX-512 inherits signed 16-bit arithmetic from its DKEM backend. Rare intermediate overflows make the two parties derive different shared secrets even though every API call reports success. A fresh deterministic run found the first mismatch at trial 148; a separate 3,000-session run found two mismatches. Identical controls over 3,000 ADKEX-128 and ADKEX-256 sessions found none.

This contradicts the specification's correctness condition, which requires matching honest sessions to output the same key except with negligible probability. It is Low because the demonstrated effect is a silent reliability failure, not key recovery or an authentication bypass.

### Follow-up Analysis

The team confirms 20 handshake failures in 20,000 ADKEX-512 reference sessions. Its instrumentation found that overflow and failure depend only on the public received ciphertext, not the long-term secret; the submitted AVX2 backend is unaffected, while NEON and Cortex-M4 share the defect. Separately, [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SJXHUDSXYFHTW6GPYJBNLF53CEMIYRH4/) independently confirmed honest ADKEX-512 mismatches (`3/4096` sessions, first failing seed `1169`), consistent with this finding.

### Proposed fixes

The team's [fix commit](https://github.com/dkemdkex/dkem-dkex/commit/8e3417a) proposes additional forward-NTT reductions in the scalar, NEON, and Cortex-M4 paths. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kex-01 reproduce-correctness
```

The witness uses the submitted API and prints `CONFIRMED kex-01-2` at the first honest ADKEX-512 mismatch.

## kex-01-3: Incoming message lengths are ignored before fixed-size reads

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Submitted ADKEX-128, ADKEX-256, and ADKEX-512 KEX wrappers (byte-identical `KEX_AlgorithmInstance.c` across all 9 Reference, Optimized, and AArch64 NEON trees); ASan witnesses run on Reference ADKEX-128
Discovery: Trivial
Exploitation: Malformed-message or short-key out-of-bounds read and process termination; no disclosure demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance; pass-1 `pkb_len_bytes` extension by LK-PQC-Hunter (NGCC PKC Forum sender, 2026-12-27 UTC)
Date: 2026-09-29
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AGQTR6256YQJPU76ZTC3RSLY44J7Y6T7/)
Follow-up source: [DKEM / DKEX / ADKEX team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USUZ2CPOFPWB3JST6BFM4XLGDHGY7URA/); [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SJXHUDSXYFHTW6GPYJBNLF53CEMIYRH4/)

`kex_generate_pass2_msg_b` discards `m1_len_bytes`, and `kex_derive_ss_a` discards `mb_len_bytes`, before parsing the supplied pointer as a complete fixed-size protocol message (`KEX_AlgorithmInstance.c:79–101` and `121–134`). A one-byte pass-1 allocation reaches a 32-byte read 767 bytes beyond that allocation at `dkecca.c:60`; AddressSanitizer traces it through `ADKEX_pass2_msg_b_derand` and the public pass-2 API.

Without a protected allocator boundary, adjacent heap bytes are consumed by encapsulation, transcript hashing, and key derivation while the API still returns success. The out-of-bounds `ct_S` is also passed to decapsulation at `adkex_derand.c:78`. The returned message contains a KEM ciphertext and derived transcript values rather than the adjacent bytes themselves, and no recovery channel has been demonstrated. The confirmed impact is therefore an attacker-triggered out-of-bounds read, with no demonstrated memory disclosure or control-flow impact, hence Low.

The team independently reproduced the AddressSanitizer finding and reports that the same missing-length pattern was present in DKEX and DKEM.

Extended on 2026-12-28: in addition to the `kex_generate_pass2_msg_b` and `kex_derive_ss_a` paths documented above, `kex_generate_pass1_msg_a` (`KEX_AlgorithmInstance.c:62–77`, byte-identical across all 9 Reference, Optimized, and AArch64 NEON KEX trees) discards `(void)pkb_len_bytes;` at `:69` before forwarding `pkb` into `ADKEX_pass1_msg_a_derand` (`:72`, `adkex_derand.c:52`). Built with AddressSanitizer on Reference `ADKEX-128`, passing a 799-byte `pkb` (`pkb_len_bytes = 799`) triggers an immediate `heap-buffer-overflow` `READ of size 32` at `dkecca.c:60` (`DKE_CCA_enc_derand`, copying the trailing `DKE_SEEDBYTES` from `pk + DKE_PKBYTES - DKE_SEEDBYTES`), whereas a full-length `800`-byte `pkb` control completes an honest 2-pass handshake cleanly (`rc = 0`, matching non-zero 32-byte shared secrets).

### Reproducing

```sh
make -C kex-01 reproduce-truncated
make -C kex-01 clean-reproducers
sh kex-01/reproduce_short_pkb_oob_read.sh
```

The first command builds the submitted ADKEX-128 source with AddressSanitizer, supplies a one-byte message with length one, checks for the heap-buffer-overflow trace, and prints `CONFIRMED kex-01-3`. The standalone shell witness checks 9-tree byte-identity of `KEX_AlgorithmInstance.c` and `dkecca.c:60`, builds Reference `ADKEX-128` with AddressSanitizer in a temporary directory, verifies the `READ of size 32` `heap-buffer-overflow` at `dkecca.c:60` (`DKE_CCA_enc_derand`) on a 799-byte `pkb`, and checks the clean 800-byte honest 2-pass control; it takes about 1 second.

## kex-01-4: A copied certified responder key permits identity misbinding

Severity: Medium
Status: Confirmed
Layer: Design
Affected: ADKEX-128, ADKEX-256 and ADKEX-512 when certification permits duplicate public keys
Discovery: Trivial
Exploitation: One duplicate responder-key registration and one relayed exchange; no break of the distinct-key formal model
Credit: 923930258@qq.com (NGCC PKC Forum sender), with Xuanzhi Cryptography Large Model assistance; native witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-13
Original source: [Xuanzhi-assisted ADKEX evaluation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7GVGL2Z2NBJHFZNFP6MNHFWC35GPHMOP/attachment/5/ADKEX-Security-Evaluation-Report.md)

ADKEX says its transcript hash binds identities and prevents unknown-key shares (specification physical pp. 5, 7). But its specified `T = H(LABEL || pk_B || m1 || m2)` (Algorithm 20, physical p. 23) and all three byte-identical reference binders (`adkex_derand.c:10–25`) contain no identity. If Eve registers Bob's certified public key under Eve's name, an initiator accepting that registration can complete an exchange with Bob while naming Eve as the peer; both derive the same key. This requires duplicate-key certification, outside the specification's distinct-key formal setup, so it is an identity-binding gap rather than an in-model key-recovery attack.

### Reproducing

```sh
make -C kex-01
python3 kex-01/reproduce_identity_alias.py
```

The native witness checks all three levels: a duplicated-key alias agrees with the real responder, while an independently generated responder key used as a control does not produce an equal key.

## kex-01-5: AVX2 matrix sampling reads past its stack buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ADKEX-128 and ADKEX-256 optimized (AVX2) implementation; ADKEX-512 and the reference implementation are not affected
Discovery: Trivial
Exploitation: About 2.5% of 128-level and 10% of 256-level matrix expansions read 4 bytes past a 504-byte stack buffer; the bytes do not affect the output; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #49](https://github.com/ngcc-dev/ngcc-harness/issues/49)

`DKE_gen_matrix` squeezes 504 bytes into a stack buffer (`random_sampling.c:1411`) and passes them to the AVX2 `rej_uniform` (`avx2/rejsample_avx2.c:166`). Its eight-candidate loop tests `pos + 12 <= buflen` but loads 16 bytes (`:241–242`). When at most 248 of the first 328 candidates are accepted, the loop runs at `pos = 492` and reads `buf[492..507]`. Only the first 12 loaded bytes reach the shuffle. This happens for 0.64% of polynomials, 2.5% of 2×2 matrices and 9.8% of 4×4 matrices. Every DKE key generation and encapsulation in the protocol (`adkex_derand.c:35, 49, 52, 75`) expands a matrix.

Built with the `build.sh` flags under GCC AddressSanitizer, ADKEX-128 and ADKEX-256 report this 4-byte stack overflow within 400 key generations. A copy with 16 spare bytes in `buf` is clean and produces the same public keys.

The tests `ctr <= len - 32` and `ctr <= len - 8` are unsigned. When a polynomial needs a second squeeze (0.83% of polynomials), the remaining `len` is below 32, the tests wrap, and up to 112 further values are stored past `len`. The AVX2 `poly` union is aligned to 256 bytes and occupies 768 bytes (`poly.h:14–17`), so these stores stay inside it and are not read. AddressSanitizer reported no write in 3,000 round trips of the identical DKEM code.

Fix: Test `pos + 16 <= buflen` in the eight-candidate loop, and `ctr + 32 <= len` and `ctr + 8 <= len` in both loops.

### Reproducing

```sh
sh kex-01/reproduce_avx2_rej_uniform.sh
```

For the 128- and 256-bit sets the script checks the cited lines and builds the DKE core of the optimized tree with AddressSanitizer. It runs 400 key generations and requires the 16-byte read past `buf`. A copy with a 16-byte larger `buf` must be clean and give the same public keys. The script calls `DKE_CPA_keygen_derand`, which `DKE_CCA_keygen_derand` uses; the KEX wrappers are not built. It takes about 35 seconds.

## kex-01-6: ADKEX returns an unwritten session-key buffer when its KDF fails and stale-stack keys when its seed expansion fails

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ADKEX-128, -256 and -512 reference, optimized and AArch64 NEON implementations (identical source; key generation run on the reference) and the Cortex-M4 trees' `adkex_derand.c` functions (same code by source; no KEX API); the KDF path affects ADKEX-512 only
Discovery: Moderate
Exploitation: If one allocation inside the KDF fails, `kex_derive_ss_a` or `kex_derive_ss_b` returns 0 with a 64-byte key equal to the caller's prior buffer contents; no way to force the failure is shown; if the seed-expansion allocation fails in `kex_init_b` or `kex_generate_pass1_msg_a`, the call returns its normal code with the DRNG coins published as rho and the static or ephemeral secret sampled from an unwritten noise seed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #85](https://github.com/ngcc-dev/ngcc-harness/issues/85)
Follow-up source: [GitHub issue #217](https://github.com/ngcc-dev/ngcc-harness/issues/217)

At ADKEX-512 the session-key KDF is the contest's `pseudoXOF` (`ADKEX_parameters.h:85–89`), which returns an error without writing its output when either of its two allocations fails (`auxfunc.c:486–498`). `ADKEX_derive_ss_a` and `ADKEX_derive_ss_b` are `void` and discard that status (`adkex_derand.c:99, 108`). `kex_derive_ss_a` and `kex_derive_ss_b` then set the key length to 64 bytes and return 0 (`KEX_AlgorithmInstance.c:131–133, 147–149`). ADKEX-128 and ADKEX-256 use a 256-bit `sm3hash`, which does not allocate.

Failing the KDF's 196-byte message copy or its 95-byte output buffer once made both calls return 0 with the caller's buffer unchanged, for buffers pre-filled with `0xA5` and with zeros. Unfaulted controls agreed between the two parties and differed from the pre-fill. Both allocations have fixed sizes and are inside the contest helper. The returned value is not computed by ADKEX: it is whatever the caller's buffer held, which an outsider can predict only if the caller cleared or reused that buffer.

The transcript hash (`adkex_derand.c:25`) drops the same status. Its failure leaves `T` unwritten, but the session key then still depends on `ss_e` and `ss_s`, so by source the effect is a key mismatch.

Extended on 2026-12-12: key generation expands its coins in place with `dke_hash_g`, a `void` wrapper around the contest `pseudoXOF` (`adkex_derand.c:35`, `:49`; `dke_hash.c:45–50`), at all three levels. When the helper's first allocation fails in `kex_init_b` or `kex_generate_pass1_msg_a`, rho in the published static key or in `m1` is the raw DRNG coins and the noise seed σ is never written, so the static or ephemeral secret comes from stale stack. In 8 of 8 fresh processes per call and set, status codes were unchanged, the coins appeared at rho's offset in `pk_B` or `m1`, and sessions agreed. Between processes 31, 31 and 52 σ bytes of the static key and 9, 9 and 41 of the ephemeral key varied. At -128 and -256 the ephemeral σ was 23 zero bytes followed by 9 varying bytes, and 9 bytes of the static σ were copies of the published coins. The session key also needs `ss_s` from B's static key, so a recovered ephemeral key alone does not give it; no search was run.

Fix: Return the `pseudoXOF` status from `dke_hash_g`, `adkex_transcript`, `ADKEX_derive_ss_a` and `ADKEX_derive_ss_b`, clear the output on failure, and return an error from `kex_init_b`, `kex_generate_pass1_msg_a`, `kex_generate_pass2_msg_b` and `kex_derive_ss_*`.

### Reproducing

```sh
sh kex-01/reproduce_kdf_alloc_failure.sh
sh kex-01/reproduce_keygen_hash_g.sh
```

The witness checks the cited lines in the three ADKEX-512 trees, builds the reference with the Makefile's sources and `malloc` wrapped, fails each KDF allocation once, and compares with unfaulted controls. ADKEX-128, whose `kex_derive_ss_b` makes no allocation, is the negative control. It takes about 5 seconds.

The second script fails the seed-expansion allocation in `kex_init_b` and in `kex_generate_pass1_msg_a` in 8 fresh processes per call and set, and requires the coins in the published key, unchanged status codes and agreeing session keys, with an unfaulted control; about 4 seconds.

## kex-01-7: Initiator state is not erased after key derivation, although Figure 1 requires it

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ADKEX-128, ADKEX-256 and ADKEX-512; reference, optimized and AArch64 NEON KEX wrappers (identical source)
Discovery: Trivial
Exploitation: The retained state re-derives the session key for a party that can later read the initiator's memory; no disclosure channel is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #86](https://github.com/ngcc-dev/ngcc-harness/issues/86)

Figure 1 ends the initiator's run with "erase sk_e, m1" (physical p. 24), and Section 5.3 says the ephemeral key "is discarded upon protocol completion" (physical p. 43). The security model's StateReveal returns a session's state only "if the session sid is not completed" (physical p. 31). Algorithm 20, `derive_ss_a` (physical p. 23), has no erase step, and the code follows it.

`kex_derive_ss_a` passes `sta` to `ADKEX_derive_ss_a`, which reads it through a `const` pointer and clears only its local KDF input (`adkex_derand.c:83–102`); the wrapper then returns 0 (`KEX_AlgorithmInstance.c:120–134`). No ADKEX source clears `sta`. After a completed exchange, `st_A = sk_e ‖ ss_s ‖ m1` (3,232, 6,336 and 13,376 bytes at the three levels) is unchanged, and with the public `m2` and `pk_B` it re-derives the session key. The responder's `st_B = ss_e ‖ ss_s ‖ T`, which is the KDF input itself, is likewise left in place by `kex_derive_ss_b` (`adkex_derand.c:104–109`); Figure 1 has no erase step for it.

This is a deviation of the code from a stated requirement. It gives a network attacker nothing, and a caller that clears `sta` itself after derivation is not affected.

Fix: Clear at least `sk_e` and `m1` in `sta` at the end of `kex_derive_ss_a` with a wipe the compiler cannot remove, and add the erase step to Algorithm 20.

### Reproducing

```sh
sh kex-01/reproduce_state_erasure.sh
```

The witness checks the cited source in every tree and the Figure 1 text, builds each reference level, and runs eight honest sessions through the KEX API. In each, `st_A` is unchanged by `kex_derive_ss_a` and a later copy re-derives the key; zeroing `sk_e` and `m1` in the copy, as Figure 1 requires, is the control. It takes about 10 seconds.

## kex-01-8: ADKEX-512 adds eight Montgomery products in 16 bits, so static decapsulation wraps far above the stated failure rate

Severity: High
Status: Proof gap
Layer: Implementation
Affected: ADKEX-512, Reference_Implementation (scalar) and Optimized_Implementation (both the official -DDKE_NTT512_PACKED packed-assembly AVX2 build and the AVX2 intrinsic fallback); ADKEX-128, ADKEX-256, AArch64_NEON, and the official Cortex-M4 Plantard build are not affected
Discovery: Moderate
Exploitation: Under an independent uniform NTT-operand model, static decapsulation DKE_CCA_dec(sk_B, ct_S) wraps at rate 2^-65.73 (2^14.27 expected secret-dependent wraps in 2^80 queries vs §5.2.5's 2^-86.0 bound, pushing DKEM's q_D·δ term in Theorem 5.1 above 1 near 2^65.7 < 2^80), honest sessions with a clean static key wrap at 2^-61.73 (2^-61.41 including fresh static kex_init_b, with 2^-63.73 static keys born permanently broken), and unvalidated peer M_1 coefficients (8149) raise pass-2 pA·sB wraps to 2^-44.78; all tested single-slot wraps silently disagree on session keys with API status 0; no natural wrap was observed in 500 honest sessions and no key recovery was attempted
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; Optimized packed-assembly verification, uninjected real-key wrap tests, and exact call-census/rate refinement by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #351](https://github.com/ngcc-dev/ngcc-harness/issues/351)

In ADKEX-512 (`DKE_Q = 7681`, `DKE_K = 4`, `DKE_N = 512`), `DKE_polyvec_basemul_acc_montgomery` sums `DKE_K = 4` degree-2 base-case products using 16-bit `DKE_poly_add` (`poly.c:33–38` in scalar; `avx2/poly_avx2.c:107` `_mm256_add_epi16` in AVX2) and calls `DKE_poly_reduce` only once after the loop (`polyvec.c:91–99` in both `Reference_Implementation/ADKEX-512` and `Optimized_Implementation/ADKEX-512`). Because each base multiplication adds two signed Montgomery products (`reduce.c:5–18`) per odd coefficient without intermediate reduction (`ntt.c:115–121`; `avx2/poly_avx2.c:248–285`; `avx2-512p/basemul.S:53–80`), every odd NTT slot accumulates eight Montgomery products in `int16_t`. At all four call sites in `dkecpa.c`—`A · sA` (`:80`, 4 calls), `A^T · sB` (`:168`, 4 calls), `pA · sB` (`:175`, 1 call), and `sA · pB` (`:200`, 1 call)—one operand lies in `[0, 7680]` and the other is Barrett-centered in `[-3840, 3840]`. Exhaustively over `[0, 7680] × [-3840, 3840]`, `DKE_montgomery_reduce(a · b)` reaches `±4284` at `(7633, ±3834)`, so eight terms reach `±34,272` (`> 32,767` / `< -32,768`) and wrap by `±65,536 ≡ ∓4088 (mod 7681)` (`+34,272` yields `7141` instead of `3548`; `-34,272` yields `540` instead of `4133`). If an attacker supplies an unvalidated 13-bit peer ephemeral public key `M_1` (`DKE_poly_frombytes` masks `& 0x1FFF`), `(8149, ±3834)` reaches `±4317` per term (`±34,536` for eight terms). Unlike `kex-01-2` (the forward-NTT butterfly overflow), the team's proposed commit `8e3417a` only adds forward-NTT reductions and leaves `DKE_polyvec_basemul_acc_montgomery` wrapping on `[0, 7680] × [-3840, 3840]`, including in the official `-DDKE_NTT512_PACKED` packed-assembly AVX2 build and the AVX2 intrinsic fallback. `ADKEX-128`, `ADKEX-256` (`q = 3329`), `AArch64_NEON` (which accumulates in `int32_t`), and the official `Cortex-M4` Plantard build are not affected.

ADKEX invokes `DKE_CCA_*` across six protocol steps (`adkex_derand.c:35,49,52,75,78,95`): static responder key generation (`:35`, 4 calls), pass-1 ephemeral keygen (`:49`, 4 calls) and static encapsulation (`:52`, 5 calls), pass-2 ephemeral encapsulation (`:75`, 5 calls) and static decapsulation `DKE_CCA_dec(sk_B, ct_S)` (`:78`, 1 CPA decapsulation call plus 5 deterministic FO re-encapsulation calls), and `derive_ss_a` ephemeral decapsulation (`:95`, 1 CPA decapsulation call plus 5 FO re-encapsulation calls)—giving 16 distinct accumulator calls per honest session with a clean static key (20 including fresh static `kex_init_b`, and 30 raw invocations including the 10 FO re-encapsulation calls). Under an independent uniform NTT-operand model over `[0, 7680] × [-3840, 3840]`, exact discrete convolution gives a modelled wrap rate of `2^-73.73` per odd slot and `2^-65.73` per 256-odd-slot call: `2^-65.73` per static decapsulation `DKE_CCA_dec(sk_B, ct_S)`, `2^-63.73` per static `kex_init_b` (4 calls, permanently breaking `pk_B`), `2^-61.73` per 16-call honest session with a clean static key, `2^-61.41` including a fresh static `kex_init_b`, and `2^-44.78` in pass-2 `pA · sB` (`M_1 · rE`) when an attacker supplies unvalidated `M_1` coefficients `8149`.

Both Reference and official Optimized (`-DDKE_NTT512_PACKED`) builds wrapped `256/256` odd slots on `(7633, ±3834)` and `(8149, ±3834)`, versus `0/256` on `(1, 1)` and `0/128` on `ADKEX-128`/`ADKEX-256` controls. Across 500 honest Optimized sessions, all operands lay in `[0, 7680] × [-3840, 3840]` with `0` natural wraps (`max|S| = 26,033`). With zero fault injection across 10 real Optimized static keys, modifying only one wrappable odd slot of an honest `ct_S` in-range triggered unmodified `int16_t` overflow and caused `269/269` (`100%`) CPA reconciliation failures against exact 32-bit accumulation, flipping `101–135` of `512` bits (mean `118.5`). At the full ADKEX API level, single-slot wraps caused `30/30` raw call-site silent session-key disagreements (`rc = 0`), a single `kex_init_b` wrap produced a durably broken `pk_B` causing `20/20` silent disagreements across subsequent honest sessions, and exhaustive single-slot wraps across all 256 odd slots and both signs (`±65,536`) caused `512/512` (`100%`) silent session-key disagreements (`rc = 0`) at all 8 distinct call sites versus `0/50` clean controls.

Table 2 (physical p. 26) states an ADKEX-512 failure rate of `2^-166.0` (derived in §3.3, physical pp. 26–27, as `2δ`), §3.4 (physical p. 27) mandates IND-CCA DKEM specifically because the responder's static key `sk_B` is reused across sessions, Theorem 5.1 (physical pp. 32–36) bounds wPFS security through DKEM's IND-CCA advantage (whose FO reduction carries `q_D · δ`, matching `kem-13-7`), and §5.2.5 (physical pp. 42–43) relies on `q_d δ ≤ 2^-86.0` over `2^80` decapsulation queries so that triggering even a single failure is infeasible. Because a single-slot static decapsulation wrap silently disagrees with probability essentially 1, the modelled `2^-65.73` static decapsulation rate yields `2^14.27` expected secret-dependent wraps in `2^80` queries and pushes DKEM's `q_D · δ` term above `1` near `2^65.7 < 2^80` queries. No key recovery was attempted.

Fix: Barrett-reduce after each `DKE_poly_add` inside `DKE_polyvec_basemul_acc_montgomery`, or accumulate in `int32_t` before reducing once (matching the AArch64 NEON backend), in both `Reference_Implementation/ADKEX-512` and `Optimized_Implementation/ADKEX-512`; validate or reduce unpacked public-key coefficients `< q` in `DKE_poly_frombytes`.

### Reproducing

```sh
sh kex-01/reproduce_adkex512_acc_wrap.sh
```

The script verifies the cited lines, builds `Reference_Implementation/ADKEX-256` (negative control), `Reference_Implementation/ADKEX-512`, and `Optimized_Implementation/ADKEX-512` (official `-DDKE_NTT512_PACKED` flags) in a temporary directory, checks `(7633, ±3834)` and `(8149, ±3834)` wraps against `(1, 1)` and ADKEX-256 controls, prints the exact discrete-convolution wrap rates, confirms 100% uninjected natural 1-slot wrap CPA failures across 10 real Optimized static keys (`269/269` on the witness's fixed seeds), verifies 500 honest Optimized sessions (`0` natural wraps), confirms durable `kex_init_b` wrap disagreements (`20/20` Optimized, `10/10` Reference), and confirms `30/30` raw call-index and `512/512` exhaustive single-slot silent session-key disagreements (`rc = 0`) at all 8 distinct call sites (`20/20` in Reference) versus `0/50` (`0/20`) clean controls. It takes about 11 seconds.

## kex-01-9: Ignored dke_xof and dke_kem_kdf errors in dkecca.c allow active responder impersonation from public data on OOM

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: ADKEX-128, -256 and -512 (`dkecca.c` byte-identical across all 12 submitted trees: Reference, Optimized, AArch64_NEON, and Cortex-M4); public-data responder impersonation via `A_M1` stack overlap reproduced on Reference `ADKEX-{128,256,512}` under shipped `build.sh` GCC `-O2`, GCC `-O3`, and Clang `-O2`, plus `ADKEX-512` under harness `Makefile` flags (`-fno-omit-frame-pointer`); `dke_kem_kdf` (`pseudohash_512`) failure affects `ADKEX-512` only
Discovery: Moderate
Exploitation: When one fixed-size `auxfunc.c:pseudoXOF` allocation fails inside `kex_generate_pass1_msg_a`, `DKE_CCA_enc_derand` reads public matrix `A_M1` bytes left on the stack by `DKE_CCA_keygen_derand` as its encryption seed `r[0..DKE_SEEDBYTES-1]`; an active attacker holding only public `(pk_B, m1)` recovers `ss_s`, impersonates static responder Bob (`pk_B`) to honest Alice, and completes the handshake with `rc = 0` and `ss_alice == ss_eve` (`90/90` across three Reference compiler/flag builds vs `0/9` unfaulted controls); no remote way to force the fixed-size `auxfunc.c` OOM is shown, capping severity at Medium
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (public-data active responder impersonation via `A_M1` stack overlap established during audit verification)
Date: 2026-12-26
Original source: [GitHub issue #414](https://github.com/ngcc-dev/ngcc-harness/issues/414)

All 12 submitted ADKEX trees contain a byte-identical `dkecca.c` (LF SHA-256 `d9a4ca69...`) whose `void` functions discard status returns from two contest-helper calls in `auxfunc.c`:
1. `DKE_CCA_enc_derand` (`dkecca.c:53, 63–67`) leaves `uint8_t r[DKE_SEEDBYTES + DKE_N / 8]` uninitialized, calls `dke_xof(..., r)` (`dke_hash.c:18–23` -> `auxfunc.c:482–498` `pseudoXOF`) discarding its return code, and passes `r` directly to `DKE_CPA_enc_derand`. When either fixed-size allocation in `pseudoXOF` fails (`68`/`95` B at ADKEX-128/-256; `132`/`159` B at ADKEX-512), `pseudoXOF` returns `MEMORY_ALLOCATION_FAILED` (`-2`) without writing `r`.
2. `dke_kem_kdf` (`dkecca.c:31–38`, called at `:71` and `:111`) is `static void` and at ADKEX-512 calls `dke_hash_extended` -> `pseudohash(512, ...)` (`auxfunc.c:224–278`), which returns `-2`/`-3` without writing its output when any of its fixed-size allocations (`66`/`130`/`194` B) fails.

Inside `kex_generate_pass1_msg_a` -> `ADKEX_pass1_msg_a_derand` (`adkex_derand.c:49, 52`), Alice invokes `DKE_CCA_keygen_derand(m1, sk_e, coins)` immediately followed by `DKE_CCA_enc_derand(m1 + ADKEX_PKBITS/8, ss_s, pk_B, ...)` at the same stack depth. In Reference builds under shipped `build.sh` GCC `-O2`, GCC `-O3`, and x86-64 Clang `-O2`, `DKE_CCA_enc_derand`'s unwritten `r[0..DKE_SEEDBYTES-1]` directly overlaps `DKE_CPA_keygen_derand`'s local `polyvec mat[DKE_K]` containing the public matrix `A_M1 = GenMatrix(rho_M1)` derived solely from Alice's published ephemeral key `M_1` in `m1`, at byte offsets `A_off = 2016` (`ADKEX-128`), `8160` (`ADKEX-256`), and `16288` (`ADKEX-512`), and at `A_off = 16304` for `ADKEX-512` under harness `Makefile` flags (`-fno-omit-frame-pointer`). Because `DKE_CPA_enc_derand` computes `(s_B, e_B, p_B, e, k_B)` solely from `r[0..DKE_SEEDBYTES-1]` and publishes the reconciliation signal `sig` in `ct_S` (`dkecpa.c:108–186`), the trailing dither `r[DKE_SEEDBYTES..]` is unnecessary for recovery: an active attacker Eve holding only public `(pk_B, m1)` (with zero knowledge of static `sk_B` or ephemeral `sk_e`) recomputes `A_M1` from `M_1`, confirms `p_B == ct_S[u]`, computes `cpa_ss = DKE_derive_ss(k_B, sig)` and `ss_s = dke_kem_kdf(cpa_ss)`, encapsulates her own `(m2_eve, ss_e)` to `M_1`, and replies with `m2_eve`. Honest Alice then calls `kex_derive_ss_a`, returns `rc = 0`, and derives the exact session key `ss_alice == ss_eve` while believing she authenticated responder Bob (`pk_B`).

Across fresh processes with zero artificial stack spraying, end-to-end active responder impersonation succeeded in `90/90` (`100%`) faulted runs (5 trials × 2 `pseudoXOF` allocations `idx=3,4` × 3 levels × GCC `-O2`, GCC `-O3`, and Clang 21 `-O2`), plus `4/4` on `ADKEX-512` under harness `Makefile` flags (`A_off = 16304`), versus `0/10` unfaulted controls. Optimized AVX2 builds left non-public stack residue / ASLR pointers in `r[]` rather than `A_M1`, so they do not exhibit this public-data overlap. Because every failing allocation is a fixed-size buffer inside the contest's provisional helper `auxfunc.c`, with no attacker-controlled allocation size and single-session impact (long-term `sk_B` is not exposed), severity is capped at Medium.

Separately, on `ADKEX-512`, failing `dke_kem_kdf`'s `pseudohash_512` allocation in `kex_generate_pass1_msg_a` (`idx=5`, `66` B), `kex_generate_pass2_msg_b` enc (`idx=3`, `66` B), or `kex_generate_pass2_msg_b` invalid-`ct_S` rejection (`idx=11`, `130` B) leaves the corresponding 64-byte `ss_s`/`ss_e` slice in `sta`/`stb` completely untouched (`0xA5...`) while returning normal status (`0`/`1`), and failing the nested pass-2 re-encapsulation allocation (`idx=8`, `66` B) causes `DKE_cmov` (`dkecca.c:114`) to copy uninitialized stack `k[64]` into `stb`'s `ss_s` slice, producing silent session-key disagreement (`agree = 0`). This entry is distinct from `kex-01-6`, which covers `adkex_derand.c` (`ADKEX_KDF`/`adkex_transcript`) and `dkecpa.c` (`dke_hash_g`) and leaves `dkecca.c` untouched.

Fix: Propagate `dke_xof` and `dke_kem_kdf` status codes out of `DKE_CCA_enc_derand` and `DKE_CCA_dec` through `adkex_derand.c` and `KEX_AlgorithmInstance.c`, wipe `r`, `k`, and outputs on error, and return a negative error code on any hash or XOF failure.

### Reproducing

```sh
sh kex-01/reproduce_dkecca_oom_impersonation.sh
```

The script checks the cited lines across all 12 ADKEX trees, builds Reference `ADKEX-{128,256,512}` under shipped `build.sh` GCC `-O2`, GCC `-O3`, x86-64 Clang `-O2` (if present), and harness `Makefile` flags (`ADKEX-512`) with `malloc` wrapped, and verifies `100%` active responder impersonation from public `(pk_B, m1)` alone in fresh processes (zero stack spraying) against unfaulted controls, plus all four `ADKEX-512` `pseudohash_512` OOM cases. It takes about 2 seconds.
