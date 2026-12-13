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
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-29
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AGQTR6256YQJPU76ZTC3RSLY44J7Y6T7/)
Follow-up source: [DKEM/DKEX/ADKEX team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NRJXWUW3IRBVMQZEGW3DNPUVK6PW7YLG/)

ADKEX-512 inherits signed 16-bit arithmetic from its DKEM backend. Rare intermediate overflows make the two parties derive different shared secrets even though every API call reports success. A fresh deterministic run found the first mismatch at trial 148; a separate 3,000-session run found two mismatches. Identical controls over 3,000 ADKEX-128 and ADKEX-256 sessions found none.

This contradicts the specification's correctness condition, which requires matching honest sessions to output the same key except with negligible probability. It is Low because the demonstrated effect is a silent reliability failure, not key recovery or an authentication bypass.

### Follow-up Analysis

The team confirms 20 handshake failures in 20,000 ADKEX-512 reference sessions. Its instrumentation found that overflow and failure depend only on the public received ciphertext, not the long-term secret; the submitted AVX2 backend is unaffected, while NEON and Cortex-M4 share the defect.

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
Affected: Submitted ADKEX-128, ADKEX-256, and ADKEX-512 reference implementations
Discovery: Trivial
Exploitation: Malformed-message out-of-bounds read and process termination; no disclosure demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-29
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AGQTR6256YQJPU76ZTC3RSLY44J7Y6T7/)
Follow-up source: [DKEM / DKEX / ADKEX team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USUZ2CPOFPWB3JST6BFM4XLGDHGY7URA/)

`kex_generate_pass2_msg_b` discards `m1_len_bytes`, and `kex_derive_ss_a` discards `mb_len_bytes`, before parsing the supplied pointer as a complete fixed-size protocol message (`KEX_AlgorithmInstance.c:79–101` and `121–134`). A one-byte pass-1 allocation reaches a 32-byte read 767 bytes beyond that allocation at `dkecca.c:60`; AddressSanitizer traces it through `ADKEX_pass2_msg_b_derand` and the public pass-2 API.

Without a protected allocator boundary, adjacent heap bytes are consumed by encapsulation, transcript hashing, and key derivation while the API still returns success. The out-of-bounds `ct_S` is also passed to decapsulation at `adkex_derand.c:78`. The returned message contains a KEM ciphertext and derived transcript values rather than the adjacent bytes themselves, and no recovery channel has been demonstrated. The confirmed impact is therefore an attacker-triggered out-of-bounds read, with no demonstrated memory disclosure or control-flow impact, hence Low.

The team independently reproduced the AddressSanitizer finding and reports that the same missing-length pattern was present in DKEX and DKEM.

### Reproducing

```sh
make -C kex-01 reproduce-truncated
make -C kex-01 clean-reproducers
```

The first command builds the submitted ADKEX-128 source with AddressSanitizer, supplies a one-byte message with length one, checks for the heap-buffer-overflow trace, and prints `CONFIRMED kex-01-3`.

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
