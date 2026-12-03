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
