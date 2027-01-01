<!-- synchronized report: kex-05/report.md -->
Candidate: Loom
Family: Hybrid lattice KEM/signature AKE
Archive: [Loom.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Loom.zip) (SHA-256: `e9e7ff0fb453a371634797febeaeac7c1f081b5fd2438204787c763667482ec4`)

## kex-05-1: The specified decryption-failure rate causes honest-session aborts

Severity: Low
Status: Confirmed
Layer: Design
Affected: LoomKEX-256 construction and submitted reference implementation
Discovery: Non-trivial
Exploitation: Observable honest-session abort at the specified rate; no confidentiality, authentication, or key-recovery consequence
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The Loom specification states a decryption-failure rate of `2^-18.9` for LoomKEX-256 (Table 4, physical PDF page 17) and chooses it deliberately to keep first-flight messages below common MTUs (§1.1, pages 3–5). Its four-pass AKE treats rigid KEM decapsulation failure as a protocol abort, to be handled by a protocol-level retry, rather than recovering internally. The NGCC call sets no numeric failure-rate threshold; it requires an analysis of the failure probability and its security impact ([Submission Requirements](https://www.niccs.org.cn/niccs/Notice/lDop1mav.pdf) §3.3.2(3)), which the specification provides.

A deterministic whole-scheme search found such an abort at global trial index `136129`. Both parties generate honest long-term keys, pass 1 produces 1,352 bytes, and pass 2 produces 1,384 bytes. The initiator's `kex_generate_pass3_msg_a` then returns `-3` because it cannot decapsulate the responder's honestly generated KEM ciphertext. Messages 3 and 4 remain absent and neither party produces a shared secret.

The submitted scalar reference implementation reproduces the recorded seed, keys, states, pass-1/pass-2 messages, failure stage, and return code exactly. The separately submitted optimized implementation produces the same transcript and failure, but it is not required to reproduce this finding.

This confirms the specified correctness/bandwidth trade-off in the submitted code: honest sessions abort at the stated rate. It is a reliability property, not a confidentiality, authentication, or key-recovery result, hence Low.

The complete witness is `security/loom256_failure_witness.txt`; its SHA-256 digest is `b957dac32f2b3dfd0e689c0ea47bf7281cdc1bebbf48303e491be052a9067168`.

### Reproducing

Build the submitted scalar reference implementation and replay only the known witness index:

```sh
make -C kex-05 replay
kex-05/reproduce_failure 136129 1 1 /tmp/loom-witness.txt 0
sha256sum /tmp/loom-witness.txt
```

The replay reports `stage=pass3 code=-3`. The generated reference witness differs from the retained optimized witness only in its `implementation=` metadata line; all cryptographic and protocol fields are byte-identical. The longer deterministic search procedure and cross-check are documented in `security/LOOM_FAILURE_SEARCH.md`.

## kex-05-2: Ephemeral-key reuse recovers the complete Loom-KEM secret key

Severity: High
Status: Confirmed
Layer: Design
Affected: LoomKEX-256 construction; demonstrated with the reference and optimized implementations
Discovery: Non-trivial
Exploitation: 4,532 pass-2 messages processed under one pass-1 state in the deterministic witness; requires reuse of the ephemeral key, which the specification excludes
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [Loom team's 2026-09-29 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/IYWTI3KKQX26OFA7AGT5OJ7L6D5UWUQ2/)

Loom's ephemeral KEM is IND-CPAF secure: it tolerates the adversary observing at most one decapsulation-failure event per key pair (pages 4 and 20), and it omits the Fujisaki–Okamoto re-encryption check. The specification states that the KEM "is intended only for strictly ephemeral use and is not claimed to be secure under static or reused decapsulation keys" (page 33), and its CK-model proof assumes single use. The NGCC evaluation nevertheless takes "security in the case of (temporary) key reuse" into consideration ([Evaluation Criteria](https://www.niccs.org.cn/niccs/Notice/tT7TSQiz.pdf) §1(3)). This finding quantifies that property: if one pass-1 state processes many chosen pass-2 messages, the ephemeral secret is recovered completely.

Loom itself describes the mechanism in §4.4 (physical PDF page 48): reuse exposes an explicit failure oracle, and the text warns that established failure-boundary techniques can recover the reused decapsulation key. The contribution here is a concrete whole-scheme recovery for the submitted LoomKEX-256 implementation, requiring 4,532 chosen pass-2 queries in the deterministic witness.

The attack uses tagged Loom-KEM ciphertexts whose message is known and whose `u` component contains one sparse coefficient. It places one `v` coefficient exactly at the message-decoder boundary. Pass 3 emits a message precisely when the corresponding signed secret coefficient lies on the selected side of that boundary. Two probes identify whether each coefficient is positive, negative, or zero; three further threshold probes recover the magnitude of every nonzero CBD-8 coefficient in `{1,...,8}`. The remaining output coefficients are placed safely within the expected decoding region, so each answer isolates the intended coefficient.

The deterministic run recovers all 1,024 coefficients of the four-polynomial ephemeral secret after 4,532 complete `kex_generate_pass3_msg_a` calls. The recovered key decapsulates an independently generated honest pass-2 ciphertext. The witness then completes honest passes 3 and 4 and derives both parties' shared secrets; applying Loom's KDF to the recovered KEM key produces the identical 32-byte AKE shared secret. The submitted scalar and AVX2 implementations reproduce the same recovered-key digest, query counts, transcript result, and shared secret. With `LOOM_ATTACK_SEED_TWEAK=0` through `7`, all eight independently generated ephemeral keys were recovered and all eight completed-session secrets matched; query counts ranged from 4,481 to 4,592.

The witness reuses the key by restoring a saved copy of the serialized pass-1 state before each query; the NGCC key-exchange API keeps that state in a caller-held buffer for every multi-pass submission. A deployment that consumes each pass-1 state exactly once is not affected. The result shows that Loom provides no security under temporary ephemeral-key reuse: about 4,500 reuses suffice for full recovery, whereas a KEM with a re-encryption check would not leak this way. The NGCC evaluation explicitly takes security under temporary key reuse into consideration ([Evaluation Criteria](https://www.niccs.org.cn/niccs/Notice/tT7TSQiz.pdf) §1(3)); a submission cannot narrow that evaluation target through its own security-model disclaimer. The demonstrated full recovery is therefore High. The additional rollback/snapshot precondition keeps it below Critical.

Follow-up response: the [Loom team's 2026-09-29 post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/IYWTI3KKQX26OFA7AGT5OJ7L6D5UWUQ2/) says the decryption-failure rate is an intentional bandwidth trade-off and treats rollback and state restoration as outside its claimed model. The archived result and NGCC evaluation scope above are unchanged.

### Reproducing

```sh
make -C kex-05 exploit
kex-05/reproduce_state_rollback_key_recovery
```

Set `LOOM_ATTACK_SEED_TWEAK` to a nonnegative integer to generate an independent deterministic key pair for additional trials.

Expected output:

```text
ATTACK kex-05-2 LoomKEX-256 CONFIRMED rollback_queries=4532 accepts=1754 recovered_coefficients=1024 honest_passes=4 shared_secret_match=yes
recovered_ephemeral_sk_digest=cac8fae173f31fe3063ac092df0acf7e90f71a4bc20ae5b6e03168f110cd8d1b
shared_secret=2acee149b895cace5f7ebf94aa6ea9e2c504c7411b6e2e15edb4ad8e40b541f7
```

The reference run takes approximately 4.9 seconds on the development host.
The optimized implementation was independently cross-checked during analysis,
but its separate witness build is not included in the public harness and is not
needed to reproduce this finding.

## kex-05-3: Shuttle signing-key leakage enables permanent responder impersonation

Severity: Critical
Status: Confirmed
Layer: Design
Affected: LoomKEX-128, LoomKEX-256, and LoomKEX-512
Discovery: Non-trivial
Exploitation: 175,000/275,000/300,000 accepted handshakes for full identity-key recovery
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-29
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2OIYBCQOZQCKMO2DCKFMD2A4GE4RR5RM/)
Follow-up source: [Loom team's 2026-10-26 clarification](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/S4BGI5DH4KDW6IV75G6L77VT7QZO64AX/)

Loom embeds Shuttle as its long-term authentication mechanism. At every level, the 13 source files implementing signing, sampling, and response encoding are byte-identical to the corresponding submitted Shuttle reference files. Figure 1, Eq. (8), and §4.1.1 define the transition as returning `y−v` on its selected interval, while Algorithm 22 and `irs.c:382–399` return `y+v` for that event. This reversed sign leaves secret-dependent covariance in accepted responses, and the signing secret's constant first component provides a public anchor for estimating the remaining coefficients. Loom's `loom.c` calls this signer for authentication and verifies the resulting signature in `loom_auth_ver`.

The reported formal-parameter experiment used 175,000, 275,000, and 300,000 accepted handshakes, recovered all 768, 1,536, and 3,072 identity-key coefficients exactly, and impersonated the responder in 20 of 20 fresh handshakes at each level. Restoring the transition sign makes the same estimator fail. We independently verified the byte-for-byte embedding and protocol call path. An independent public driver obtains ordinary signatures, estimates the challenge-conditioned covariance, checks the recovered coefficients through the public-key relation and key-generation bounds, and produces an accepted fresh-message signature using the resulting equivalent key.

Recovering the responder's long-term authentication key yields fresh-session impersonation and directly violates Loom's AKE authentication claim, hence Critical. A submitter response states that decryption-failure behavior and rollback security are out of scope; that position does not affect this independent identity-key recovery.

### Proposed fixes

The Loom team relays the Shuttle team's view that the reversed sign is a specification typo and that correcting the plus/minus sign resolves the reported issue. This statement is recorded without evaluating a revised candidate.

### Reproducing

```sh
python3 kex-05/validate_shuttle_embedding.py
make -C sign-23 exploit
tools/reproduce.sh sign-23
```

The first command checks the exact three-level source embedding and Loom authentication calls. The remaining commands run the public signature-only recovery and accepted-forgery witness against the byte-identical signing module; the original post reports the additional complete Loom handshake and impersonation trials.

## kex-05-4: Loom's ICCS build uses the external DRBG as an XOF

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-128, -256 and -512 ICCS reference builds; the SHAKE build is not affected
Discovery: Trivial
Exploitation: Protocol expansion depends on the particular external RBG stream; the frozen ICCS build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

Loom's ICCS `xof256_init` resets an external `DRNG_ctx` from protocol input, and its squeeze function reads that stream (`loom/symmetric-iccs.c:90–103`). The wrapper is used throughout deterministic matrix, sampler and transcript expansion. A different secure RBG therefore changes the protocol values even though the interface is nominally a randomness source.

The submitted ICCS build works with its bundled `drng.c`, and Loom's SHAKE build supplies a defined XOF. This is a Low implementation/interoperability issue in the ICCS adaptation, not a key-exchange attack.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kex-05-4
```

## kex-05-5: A pre-rounding shift is not losslessly reducible to standard MLWR

Severity: Medium
Status: Proof gap
Layer: Design
Affected: LoomKEX-128, -256 and -512 security argument
Discovery: Moderate
Exploitation: No attack on submitted parameters; the stated same-advantage reduction fails in a small exact instance
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-12

Loom §4.1.1 (physical p. 23) asserts that a public offset added *before* compression gives a Shifted-MLWR distinguisher for standard MLWR with the same advantage. But the standard MLWR sample exposes `Compress(As)`, from which `Compress(As+Δ)` cannot generally be reconstructed: rounding discards the within-bucket position. An exhaustive one-coefficient instance (`q=17`, `k=1`, `ℓ=2`, three-bit compression, `s←CBD₃`, `Δ=(0,8)`) has optimal one-sample distinguishing advantages `0.883682` for ordinary MLWR and `0.891222` for shifted MLWR. Thus the claimed lossless reduction is false in general.

Theorem 4.4 (§4.1.2, physical pp. 24–26) explicitly retains Shifted-MLWR as a separate assumption, so this does not refute that conditional theorem or establish a weakness at Loom's submitted parameters. It leaves the asserted equivalence to standard MLWR, and any parameter justification relying on it, unproved.

### Reproducing

```sh
python3 security/reproduce_shifted_mlwr_toy.py
```

The certificate enumerates the two exact distributions and their total-variation distances; it does not run a full-size attack.

## kex-05-6: A corrupted peer can impersonate into a fresh no-match session

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Loom-AKE-128, -256 and -512 security model and Theorem 4.13
Discovery: Moderate
Exploitation: A trivial distinguishing attack wins the literal Test game after corrupting the claimed peer; no attack on an uncorrupted-peer session is shown
Credit: 923930258@qq.com (NGCC PKC Forum sender), with Xuanzhi Cryptography Large Model assistance; no-match reduction by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-13
Original source: [PKC Forum Loom evaluation, PROOF-001](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7GVGL2Z2NBJHFZNFP6MNHFWC35GPHMOP/attachment/14/Loom-Security-Evaluation-Report.md)

Definition 4.12 (physical p. 32) excludes `Corrupt(Q)` only **if a matching session exists**. The attacker can instead corrupt Q, use Q's signing key to impersonate Q to honest P, and let P complete without any honest session at Q. No Reveal query is needed, so P's session remains fresh under the literal definition. The attacker knows the KEM secret it encapsulated and the public KDF inputs, computes P's key, and distinguishes the Test result from random. Theorem 4.13 claims SK-security for fresh sessions, while its proof treats peer corruption as excluded (physical pp. 38–39).

The specification gives incompatible descriptions of what `Corrupt` returns (physical pp. 30, 31 and 36), but this counterexample needs only Q's long-term signing key, which all descriptions supply. It is a model-scope failure, not a break of the intended uncorrupted-peer exchange.

### Reproducing

```sh
python3 kex-05/reproduce_freshness_corruption.py
```

The certificate checks the frozen freshness wording and the no-match case; the Test-game argument is analytic, not an executed protocol attack.

## kex-05-7: Hard-wired wrapper identities let a registered party misbind honest sessions

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-128, LoomKEX-256 and LoomKEX-512 ICCS wrappers (`KEX_LoomKEX-*.c`, byte-identical in the reference and optimized trees)
Discovery: Moderate
Exploitation: An ordinary registered party replaces one signature with her own and both honest parties accept the same key while naming different peers, at all three levels in both directions. She does not learn the key and no long-term key is compromised
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Loom is a sign-and-MAC protocol. The signatures cover only the session data, `DTBS_I = "0" ‖ (s_I, s_R) ‖ ek ‖ ct_kem` and `DTBS_R = "1" ‖ (s_I, s_R) ‖ ct_kem ‖ ek` (Algorithms 4 and 5, physical p. 8). The identities are bound only by the tags `τ = MAC(mk, "0"/"1" ‖ sid ‖ ID)`, which the specification says "bind the post-specified identities" (physical pp. 13 and 34). The six ICCS wrappers fix the identities at `KEX_LoomKEX-*.c:19–20` with `#define ID_INITIATOR "initiator"` and `#define ID_RESPONDER "responder"`. They use these constants both as each party's own identity (lines 144 and 177) and as the expected peer identity (lines 347 and 398). Every party therefore MACs the same string. The only per-party input left is the signature verification key that the caller supplies.

Eve is a registered party with her own honestly generated key. She forwards the first two messages unchanged. In A's message 3 she replaces `σ_I` with her own signature on the same `DTBS_I`, which contains no identity, and leaves the ID field and `τ_I` unchanged. B verifies the signature under Eve's key and the unchanged tag over `"0" ‖ sid ‖ "initiator"`, and accepts with peer Eve. B's honest message 4 then completes A's session with peer B. A outputs `(A, sid, B)`, B outputs `(B, sid, Eve)`, and both hold the same session key. The responder direction is symmetric: Eve re-signs `DTBS_R`, so A accepts with peer Eve while B names A. Eve never learns the key. The two sessions do not match in the post-specified-peer CK model that Theorem 4.13 claims (physical pp. 30–31 and 34), because their peer identities are not mirrored. A Session-Key Reveal on B's session is therefore allowed, and it distinguishes A's Test session, whose peer B is uncorrupted. In deployment terms this is an identity misbinding: B attributes A's traffic to Eve.

The defect is in the wrappers, not in the `loom.c` core. The core takes per-party identities, and with distinct identities the same substitution must also change the ID field, which invalidates `τ_I` (MAC failure, return code −11). The ICCS KEX interface has no identity parameter. The wrappers could still have derived each identity from the verification key that the interface does pass, for example as a hash of `pka` or `pkb`. Applications that use the submitted wrappers get no identity binding at all. The attack needs no Shuttle weakness: Eve's key and signer are honest.

### Reproducing

```sh
make -C kex-05
python3 kex-05/reproduce_constant_identity_misbinding.py
```

A and B run through the prebuilt `lib/libLoomKEX-*.so`. Eve's Shuttle signer is built at run time from a temporary copy of the submitted reference sources; the script exits with 77 if gcc is missing. The script checks the wrapper lines in all six trees and runs six misbinding sessions (three levels, two directions). It also runs three controls: an honest A–B exchange agrees, the unmodified message is rejected (−10) when the receiver expects Eve, and with distinct identities the `loom.c` core rejects the same substitution with a MAC failure (−11) while an honest exchange with distinct identities completes. It takes about 10 seconds.

## kex-05-8: KEM encryption reuses lifting PRF substreams as the ephemeral secret input

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Loom-KEM encryption in LoomKEX-128, LoomKEX-256 and LoomKEX-512, reference and optimized trees
Discovery: Moderate
Exploitation: Shown at all three levels: inside the responder's encapsulation, the CBD inputs of the ephemeral secret begin with the bytes already used for public-key lifting. The IND-CPA proof premise fails, but no distinguisher or key recovery was built
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Algorithm 11 (physical p. 10) lifts the compressed public key from a single stream, `t_lift = Inv(t′, d_t; PRF(seed_1, 0))`. It then samples `r[i] ← CBD_η2(PRF(seed_1, ctr))` on `ctr = 1, …, k`. Game 2 of the Theorem 4.4 proof (physical pp. 24–25) relies on this separation explicitly: "the counter values ctr0 = 0 and ctr1, …, ctrk ≥ 1 are distinct. Since the PRF outputs on distinct inputs are computationally independent, the lifting randomness and the randomness used to sample r may be treated as independent."

The code does not keep these counters apart. `indcpa_enc` starts with `nonce = 0` and calls `polyvec_invq(&pkpv, coins, nonce++)` (`kem/indcpa.c:351`; `:353` in the optimized tree). That function receives the nonce by value. It calls `prf(buf, GEN_INVQ_RAND_BYTES, seed, nonce++)` once for each of the k public-key polynomials, plus once more each time rejection sampling runs short (`kem/poly_invq.c:97, 102`). The caller's copy advances only once. `r[i]` is then sampled by `poly_getnoise_eta2(sp.vec+i, coins, nonce++)` on nonces 1..k (`indcpa.c:365`; `:367` optimized), which are the same `(seed_1, nonce)` inputs the lifting has already used. The ICCS `prf` is `pseudoXOF(seed_1 ‖ nonce)` (`loom/symmetric-iccs.c:55–62`), which is prefix-consistent. Each such `r[i]` CBD input therefore begins with exactly the bytes that the rejection sampler consumed to lift a public-key polynomial. In the measured encapsulations:

- LoomKEX-128: `r[0..3]` reuse all 64 of their CBD bytes from lifting streams 1–4.
- LoomKEX-256: `r[0..2]` begin with the full 136-byte lifting streams.
- LoomKEX-512: lifting used nonces 0–7, so all four `r[i]` begin with 272 lifting bytes.

Which `r[i]` overlap depends on the rejection refills, but the first k−1 always do. `indcpa.c` is identical across the levels within each tree, and `poly_invq.c` is identical in all six.

In the submitted code, the ephemeral secret `r` and the secret choice of lifted representatives are therefore functions of the same PRF output. Game 2 replaces `t_lift` with a fresh uniform `T` that is independent of `r`, and that step has no justification for this implementation. Theorem 4.4, and through it the IND-CPAF bound of Theorem 4.10 and the SK-security claim of Theorem 4.13, therefore does not cover the submitted KEM. No distinguisher, ciphertext leak or key recovery was found. Separating the counters, for example by sampling `r` on nonces after the last lifting counter or by domain-separating the two uses, would restore the premise. The rating is Medium: a confirmed deviation that removes an explicit independence premise of the proof, without a demonstrated attack.

### Reproducing

```sh
make -C kex-05
python3 kex-05/reproduce_lifting_prf_reuse.py
```

The script copies the reference sources to a temporary directory and builds them. It renames the compiled PRF symbol with `objcopy` and links a wrapper that logs every call to the unchanged PRF. It exits with 77 if gcc, objcopy or nm is missing. As a control, it first checks that for the same DRBG seed the instrumented library produces the same four messages and session key as the prebuilt `lib/libLoomKEX-*.so`. It then checks byte equality between the `r[i]` CBD inputs and the lifting streams during pass 2 at every level, with a second control showing that streams for distinct nonces share no prefix. It takes about 10 seconds. It establishes the stream reuse, not exploitability.

## kex-05-9: Public-key lifting rejection-samples from the secret encapsulation coins

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: LoomKEX-128, -256 and -512; reference and optimized implementations
Discovery: Moderate
Exploitation: Local branch trace of which three-bit groups of the coin-derived stream were rejected; no recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
Encryption lifts the rounded public key back to the larger modulus by adding a random offset inside each rounding bucket. `polyvec_invq` draws the offsets with `prf(seed, nonce)` and a rejection loop: it splits the stream into three-bit values and accepts one only `if (t[j] < BUCKET_SZ[r[ctr]])` (`kem/poly_invq.c:53–88,97`). The seed is the encapsulation coins (`kem/indcpa.c:351`).

The bucket sizes are not powers of two, so a sizeable share of the three-bit values is rejected, and which ones are rejected is visible as a branch pattern. The same PRF substreams are also the input of the ephemeral secret's sampler, as kex-05-8 records, so the pattern is partial information about bits that determine the ephemeral secret. The accepted values are not revealed. No oracle or recovery was built, and the consequence is unresolved.

Constant-time fix (moderate): accept or discard with masks over a fixed number of draws.

### Reproducing

```sh
d="kex-05/Implementations and Test_Vectors/Implementations/Reference_Implementation/LoomKEX-256/kem"
grep -n 'BUCKET_SZ\[r\[ctr\]\]' "$d/poly_invq.c"; grep -n 'polyvec_invq' "$d/indcpa.c"
```

This is a source witness: the rejection test and its call with the encapsulation coins.

## kex-05-10: The code signs `SPI ‖ role ‖ …` where the specification signs `role ‖ SPI ‖ …`

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-128, LoomKEX-256 and LoomKEX-512; reference and optimized trees
Discovery: Trivial
Exploitation: An implementation of Algorithms 4–6 and the submitted code reject each other's signatures in messages 3 and 4, while the submitted trees agree with one another; not executed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, using MechCrypto
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-exchange/kex-05_Loom)

Algorithms 4, 5 and 6 define the signed transcripts as `DTBS_I = "0" ‖ (s_I, s_R) ‖ ek ‖ ct_kem` and `DTBS_R = "1" ‖ (s_I, s_R) ‖ ct_kem ‖ ek` (physical pp. 8–9). The role label comes first and the 8-byte SPI second. The security analysis repeats the role-first order (physical pp. 33, 35 and 39).

`build_DTBS` writes the fields in a different order. It copies the SPI to offset 0 (`loom/loom.c:36–37`), then writes the one-byte role value (`:43` when signing, `:56` when verifying), then the two exchange fields. The comment inside the function states the specified layout, `sig_msg = 0 | SPI | (ek, ect)` (`:40–41`), and the MAC input builder in the same file does put the role byte first (`:97–100`). The same builder serves the signer (`:429`, `:488`) and the verifier (`:188`), so two copies of the submitted code interoperate. `loom.c` is byte-identical in the six submitted trees.

An implementation written from Algorithms 4–6 signs and verifies a different byte string. The submitted responder rejects its message 3 at `crypto_sign_verify` (`:189–190`), and it rejects the submitted code's signatures in turn, so no mixed session completes. The code resolves the order in one way, but the conflict is between two complete layouts and is not a misprint. The specification also does not say how the labels "0" and "1" are encoded; the code uses the bytes 0x00 and 0x01 (`loom/loom.c:43`, `loom/params.h:11–12`).

The effect is limited to interoperability and conformance. Signer and verifier still bind the same fields, and no forgery or key recovery follows.

### Reproducing

```sh
sed -n '33,64p' "kex-05/Implementations and Test_Vectors/Implementations/Reference_Implementation/LoomKEX-128/loom/loom.c"
```

This is a source witness.

## kex-05-11: Optimized LoomKEX-256 compression writes past a stack array, and LoomKEX-128 noise sampling reads past one

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-256 (compression) and LoomKEX-128 (noise sampling) optimized AVX2 implementation; LoomKEX-512 and the reference trees are not affected
Discovery: Trivial
Exploitation: Every LoomKEX-256 pass 1 writes 8 zero bytes past a stack array, and every LoomKEX-128 session reads 8 bytes past one; a Clang build of the LoomKEX-256 KEM fails every honest handshake; no attacker control or disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #58](https://github.com/ngcc-dev/ngcc-harness/issues/58)

`poly_compress_pack4x10` declares `uint16_t v[4]` and stores a 16-byte vector into it (`kem/avx2/poly_compress_avx.c:119–120`). At LoomKEX-256 (n = 256) it packs every four coefficients of the ephemeral public key in pass 1 (`kem/polyvec.c:60`). The upper eight bytes are zero (`compress7681_quant4_d10`, `:53–66`) and land on whatever follows `v` in the frame. At LoomKEX-128, `cbd3_avx` loads 32 bytes at `buf[24*i]` for i = 0 to 3 (`kem/avx2/cbd_avx2.c:112`) from the 96-byte buffer of `poly_getnoise_eta1` (`kem/poly.c:123`). The last load reads 8 bytes past the buffer, and the following permutation discards them.

The test build uses the submitted CMake KAT configuration (`-O3 -mavx2 -mbmi2 -mpopcnt -mfma`, `WEAVER_USE_AVX_COMPRESS`, `WEAVER_USE_AVX_CBD`) with AddressSanitizer. In it, one honest session reports a 16-byte stack write in `poly_compress_pack4x10` at LoomKEX-256 and a 32-byte stack read in `cbd3_avx` at LoomKEX-128. GCC builds complete 20 of 20 handshakes at all three levels.

With the LoomKEX-256 KEM and wrapper built by Clang 21 at the same flags, all 20 honest handshakes failed in pass 3. Rigid decapsulation of the responder's ciphertext fails, and `crypto_loom_auth_init` returns −3 (`loom/loom.c:416–419`). The same build with only `v` widened to eight elements completed all 20. The submitted signer sources do not compile with Clang, so this check builds them with GCC.

Fix: Store with `_mm_storel_epi64`, as `poly_compress_pack4x6` does (`:322`), and load only 24 bytes in the last `cbd3_avx` iteration.

### Reproducing

```sh
sh kex-05/reproduce_avx2_stack_overflow.sh
```

The script requires both AddressSanitizer reports. If an x86-64 Clang is present, it also requires 0 of 20 Clang handshakes to complete, and 20 of 20 with `v` widened. It takes about 25 seconds.

## kex-05-12: A failed DRBG allocation in Loom's XOF wrapper exposes the long-term signing key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-128, -256 and -512 ICCS builds, reference (run) and optimized (same `symmetric-iccs.c`, by source); the fixed key pair at key generation occurs at LoomKEX-256 only
Discovery: Moderate
Exploitation: If one fixed-size DRBG allocation fails during LoomKEX-256 key generation, `kex_init_*` returns a long-term key pair that anyone can reproduce; if it fails during an authentication signature at any level, s1 follows from the public key and that one message, giving fresh-message forgeries; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #104](https://github.com/ngcc-dev/ngcc-harness/issues/104)

The ICCS build implements the Shuttle XOF on the external DRBG, and `xof256_init` casts the status of `init_random_number` to `void` (`loom/symmetric-iccs.c:94`). `SM3_DRNG_Instantiate` zeroes the context and returns if its `seed_material` allocation fails (`drng.c:243–249`). The next squeeze then outputs one public constant Z, whatever the seed. Two calls matter:
- **Key generation.** `expand_seeds` (`sig/polyvec.c:99–111`) gives `seedA ‖ seed_sk ‖ K` for κ = 1 (`sig/sign.c:246`). At LoomKEX-256 that candidate passes the norm window (`:300`), so the key pair is fixed, although the specification draws it from a random ξ (physical p. 12). At the other levels key generation retries with a working DRBG.
- **Signing.** `expand_signing_seeds` (`sig/polyvec.c:116–137`, `sign.c:461`) sets `seed_y = Z` in the first iteration, and `seed_y` alone fixes the mask and the rejection-sampling coins (`sign.c:468, 521–523`).

Failing that allocation (55 bytes at LoomKEX-256) made four key generations with different DRBG seeds return 0 with one key pair. An attacker that ran the same faulted key generation completed a session as the victim responder. With the failure in the initiator's pass-3 signature (`loom.c:431`; pass 4 makes the same call at `:490`), all sessions completed. From `pk_A` and `m3` alone the attacker matched the verifier's commitment for `y' = CompressY(SampleY(Z))`. It then solved `s1` from `z1 − y'` whenever the challenge was invertible (40, 38 and 39 of 40 sessions), completed the key, and signed a fresh message that verified.

Every failing allocation is a fixed-size buffer in the contest `drng.c`, and Loom's own allocations are checked (`loom.c:224, 263`; `prf_mac.c:88`). The entry is therefore Medium although the exposed key is long-term.

Fix: Check the DRBG statuses in `xof256_*` and `xof128_*` and their callers, and fail key generation and signing.

### Reproducing

```sh
sh kex-05/reproduce_xof_alloc_failure.sh
```

The witness builds the three reference levels and fails only the `seed_material` allocation inside the first `expand_seeds` of `kex_init_b` or the initiator's first `expand_signing_seeds`. Unfaulted key generations and sessions are the controls. It takes about 11 seconds.

## kex-05-13: The KEX wrappers ignore message and key lengths and read past short inputs

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-128, -256 and -512, reference (run) and optimized KEX wrappers (same casts, by source)
Discovery: Trivial
Exploitation: A peer-supplied m1, m2 or m3, or a caller-supplied peer public key or own secret key, shorter than its fixed size is read out of bounds; bytes read past a short m2 enter the initiator's pass-3 MAC tag, against which a malicious responder that sent the short m2 could test k unknown bytes at 2^(8k) cost; no secret disclosure shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #106](https://github.com/ngcc-dev/ngcc-harness/issues/106)
Follow-up source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MDYZJJO3AVRZU5QMXLMY4ONKGOURZWLO/)

The pass and derive wrappers cast `m1_len_bytes`, `m2_len_bytes`, `m3_len_bytes`, `pka_len_bytes` and `pkb_len_bytes` to `void` (`loom/KEX_LoomKEX-128.c:245, 288, 331–332, 379`; the same lines at the other levels). They pass bare pointers to code that copies fixed-size fields (`loom.c:351–353, 412–414`) or unpacks a fixed-size key (`sig/packing.c:154`). Only `mb_len_bytes` is checked (`:385`). The pass wrappers also cast `ska_len_bytes` and `skb_len_bytes` (`:201, 243, 286, 330`); the state unpacker keeps the secret-key pointer (`state_serialize.c:380`), and signing unpacks it at its fixed size (`sig/packing.c:281`).

With AddressSanitizer, at all three levels, a one-byte-short m1, m2, `pka`, `pkb`, `ska` or `skb`, or an m3 24 bytes short, gave a heap-buffer-overflow read: in `respond` (`loom.c:353`), `auth_init` (`:414`), `mac_verify` (`prf_mac.c:136`) and `bytes_to_poly` (`sig/packing.c:102`; from `unpack_sk` in passes 3 and 4 for the secret keys). An m3 up to 23 bytes short completed, because its trailing identity padding is not read.

If m2 is k bytes short, the last k bytes of the responder nonce come from beyond the buffer (`loom.c:414`). Pass 3 checks only the SPI prefix (`:402`), derives the MAC keys from the KEM key and both nonces (`:422`, `:84`), and sends the tag in m3 (`:443`); the signature does not cover the nonces (`:33–50`). With m2 declared one byte short, the next byte changed only the 16-, 32- or 64-byte tag, and m3 equalled that of a full m2 ending in that byte. A peer that supplied m2 knows the other MAC inputs, so it could test the k bytes after the initiator's receive buffer at 2^(8k) cost. No recovery was run, and those bytes are application memory next to the buffer, not Loom state.

Fix: Check every declared length against its fixed size before parsing.

### Reproducing

```sh
sh kex-05/reproduce_short_messages.sh
```

The witness builds the three reference levels with AddressSanitizer, hands each input over, including the own secret key in passes 3 and 4, in an exactly sized short heap buffer, and requires an over-read in the cited function. The unmodified session and an m3 23 bytes short must complete. It then runs the m2 tag check. It takes about 15 seconds.

## kex-05-14: The embedded Shuttle signer's λ-bit masking seed lets a passive observer recover identity keys below every Loom level

Severity: Critical
Status: Probable
Layer: Design
Affected: LoomKEX-128, -256 and -512, specification (SIG normatively instantiated by Shuttle) and the reference and optimized trees; run on the three reference levels with a reduced-width seed
Discovery: Moderate
Exploitation: A passive observer who stores the m3 or m4 signatures of Q handshakes under one identity key finds one masking seed in about 2^λ/Q evaluations of a public function, 2^64, 2^192 and 2^448 at Q = 2^64, and solves s1 from that signature; end to end only with 12- and 16-bit seeds
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; reduced-width search on the embedded code by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #247](https://github.com/ngcc-dev/ngcc-harness/issues/247)

Loom authenticates both parties with Shuttle, "normatively instantiated" at the same level (§2.2.8 and Table 2, physical p. 12). Its signer sources are byte-identical to the submitted Shuttle files: every `sig/*.c` in the reference trees, and all but `poly_ntt.c` in the optimized trees. Shuttle derives `seed_y ← ExpandSigningSeeds(K ‖ rnd ‖ µ ‖ κ, λ/8)` (Shuttle specification, Algorithm 2 line 10, physical p. 17), and the code squeezes `SEEDBYTES = LAMBDA/8` bytes (`loom/sigparams.h:141`, optimized `:156`; `sig/polyvec.c:116–137`). `seed_y` alone fixes `y = SampleY(seed_y)` (`sig/sign.c:461, 468`). So T(pk, seed) = EncodeCom(w_h, w_0), computed from the public key and a seed guess, equals the verifier's commitment of the signature made with that seed. One evaluation tests a guess against all stored signatures, and a hit gives s1 = (z1 − y′1)/c′ from that signature.

Each handshake signs once per party, the initiator at `loom/loom.c:431` and the responder at `:490`, and `loom_auth_write` copies the signature into m3 or m4 in clear (`:142–161`; Algorithms 4–5, physical p. 8). The initiator signs before it has authenticated the responder. With Q handshakes the search needs about 2^λ/Q evaluations: 2^64, 2^192 and 2^448 at Q = 2^64, and 2^48, 2^176 and 2^432 at 2^80. At Loom-128 about Q²/2^129 seed collisions give a second route near 2^64 handshakes. The result is an equivalent identity key and impersonation of its owner, against the SIG UF-CMA that Theorem 4.13 (physical p. 34) assumes. The specification sets no limit on sessions per identity key.

With seed_y cut to its low 12 bits by a link-time wrapper, the unmodified reference code ran 64 handshakes per level between two fixed identities. From the public keys and wire messages alone, enumerating all 2^12 seeds found every signature's seed at all three levels. Each signature with an invertible c′ gave the identity key's exact s1, and the completed keys of both parties signed fresh messages that the unmodified verifier accepted. With 16 bits and 256 handshakes the same held. At the shipped width the true seed of each signature hits its own entry, a changed seed misses, and the enumeration finds nothing. The 2^64-scale search was not run, hence Probable.

Fix: Derive the masking seed with at least λ + 80 bits (for example 2λ) in a separate constant, leaving `SEEDBYTES` for seedA and ξ.

### Reproducing

```sh
sh kex-05/reproduce_mask_seed.sh
NGCC_LONG=1 sh kex-05/reproduce_mask_seed.sh
```

The script checks the byte identity with the Shuttle files, the seed width and both signing calls in all six trees. It builds the three reference levels with a wrapper that records each seed and, in the reduced model, keeps 12 bits (16 with `NGCC_LONG=1`), and enumerates all seeds against 64 handshakes per level (256), with a shipped-width control. About 70 seconds; `NGCC_LONG=1` about 15 minutes.

## kex-05-15: Failed noise-PRF allocations in the initiator's KEM key generation put a rank-one key in msg1

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-128, -256 and -512 ICCS builds, reference (run) and optimized (same wrapper and loop, by source); the SHAKE build does not allocate
Discovery: Moderate
Exploitation: If the helper fails for s_1 to s_{k−1} in one pass-1 key generation, the handshake completes and msg1 carries a key whose secret is (s_0, …, s_0); a passive observer recovers s_0 from msg1 (BKZ, 28 minutes on one core at LoomKEX-128; estimated 2^75.2 and 2^123.9 at -256 and -512) and derives that session's key; no way to force the failures is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; handshake runs, Loom estimates and recovery from msg1 by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #314](https://github.com/ngcc-dev/ngcc-harness/issues/314)

Algorithm 10 (physical p. 10) samples each `s[i]` from `PRF(seed_sk, ctr)` and adds no error. In the ICCS build `prf` is `weaver_iccs_prf` (`loom/symmetric.h:47`), which drops the `pseudoXOF` status (`loom/symmetric-iccs.c:55–62`). `poly_getnoise_eta1` decodes its stack buffer regardless (`kem/poly.c:116–121`), so after a failure `s_i = s_{i−1}`. `crypto_kem_keypair_derand` returns 0 (`kem/kem_cpaf.c:50–56`), and `crypto_loom_init` sends the key in msg1 (`loom/loom.c:310–316`). The session key depends only on the KEM key and the public nonces. The KEM sources `poly.c`, `indcpa.c` and `polyvec.c` are byte-identical to the embedded WeaverKEM at all three levels.

With calls 1 to k−1 failing, all six KEX calls succeeded at every level, and msg1, msg2 and s_0 alone gave the session key. From msg1 alone, BKZ at dimension 279 with block size up to 60 recovered the initiator's s_0 at LoomKEX-128 in about 28 minutes on one core, and with msg2 this gave the session key; the unfaulted control found nothing up to block size 20. The lattice estimator gives 2^43.4, 2^75.2 and 2^123.9 for the three levels against the targets of Table 5 (physical p. 17).

The failing allocations are fixed-size buffers inside the contest helper, the attacker cannot cause them, and what one failure exposes is a single handshake's ephemeral key.

Fix: Propagate the `weaver_iccs_prf` status through `poly_getnoise_eta1`, `indcpa_keypair_derand` and `crypto_kem_keypair_derand`, so that `crypto_loom_init` aborts.

### Reproducing

```sh
sh kex-05/reproduce_kem_prf_alloc_failure.sh
NGCC_LONG=1 sh kex-05/reproduce_kem_prf_alloc_failure.sh
LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kex-05/reproduce_kem_rank1_estimate.py
```

The witness fails the PRF allocations for s_1 to s_{k−1} in the initiator's pass-1 key generation at all three levels, requires every call to return success, and checks that s_0 alone reproduces the session key, with unfaulted controls. About 6 seconds; NGCC_LONG=1 adds the BKZ recovery from msg1 at LoomKEX-128, which needs fpylll and about 30 minutes. The estimator script needs SageMath and the lattice estimator.

## kex-05-16: Embedded LoomKEX-512 adds eight Montgomery products in 16 bits without intermediate reduction

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-512, Reference_Implementation and Optimized_Implementation; LoomKEX-128 and -256 multiply pointwise and are not affected
Discovery: Moderate
Exploitation: About one honest handshake in 2^62.56 wraps and aborts explicitly in pass 3 (`rc = -3`, 0 silent key mismatches); this is 37.8 bits below Table 5's designed 2^-24.8 failure rate and does not enter the ephemeral rigid KEM security proof
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (title reference); Loom verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #324](https://github.com/ngcc-dev/ngcc-harness/issues/324)

LoomKEX-512 embeds the WeaverKEM-512 arithmetic verbatim: `polyvec_basemul_acc_montgomery` (`kem/polyvec.c:487–498` in `Reference_Implementation`; `kem/polyvec.c:544–555` and `kem/avx2/ntt7681_avx.c:451–475` in `Optimized_Implementation`) adds four degree-2 base-case products (`WEAVER_K = 4`, `WEAVER_Q = 7681`, `WEAVER_N = 512`) in `int16_t` with `poly_add` before a single trailing `poly_reduce`. Each odd coefficient sums eight Montgomery products; on valid `[0, 7680] × [-3840, 3840]` operands (`a = 7633, b = 3834`), the sum reaches `34,272 > 32,767` and wraps to `7141` instead of `3548 (mod 7681)` in both trees.

Across honest 4-pass handshakes, `t_lift^T · r` in pass 2 uses centered `[-3840, 3840]^2` operands (`8 × 4059 = 32,472 ≤ 32,767`, cannot wrap), while the remaining nine calls (`4 A · s` in pass 1, `4 A^T · r` in pass 2, `1 s^T · u` in pass 3) use `[0, 7680] × [-3840, 3840]` and wrap with total probability `9 × 2^-65.73 = 2^-62.56` per handshake (`2^-65.73` in pass 3). Unlike WeaverKEM-512 (`kem-39-12`) and DKEM-512 (`kem-13-7`), Loom-KEM-512 is strictly ephemeral (§3.3 physical p. 20, §4.1.5 physical pp. 32–33), rigid (injecting a single wrap delta at pass 1, pass 2, or pass 3 caused `20/20` explicit pass-3 aborts `rc = -3` and `0/20` silent key mismatches in both trees), carries a deliberate `2^-24.8` failure rate in Table 5 (physical p. 17) that dominates `2^-62.56` by 37.8 bits, and does not include `δ` in Theorem 4.10 or Theorem 4.13 (physical pp. 28–30, 34).

Fix: Barrett-reduce after each `poly_add` in `polyvec_basemul_acc_montgomery`, or accumulate in `int32_t` before reducing once, in both Reference and Optimized `LoomKEX-512/kem/polyvec.c`.

### Reproducing

```sh
sh kex-05/reproduce_loom512_acc_wrap.sh
```

Builds both `Reference_Implementation/LoomKEX-512` and `Optimized_Implementation/LoomKEX-512` in a temporary directory, verifies the `(7633, 3834)` wrap witness against a `(1, 1)` control, checks operand ranges across 10 honest handshakes, and confirms `10/10` explicit `-3` pass-3 aborts with `0` silent mismatches when a wrap delta is injected at each wrappable site.

## kex-05-17: loom_prf_derive swaps key K and chaining value against Algorithm 16 and Section 2.3

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: LoomKEX-128, -256 and -512 across all six submitted trees (byte-identical `loom/prf_mac.c` in Reference and Optimized, affecting both default ICCS/SM3 and optional SHAKE builds)
Discovery: Trivial
Exploitation: Derived MAC keys `mkI` and `mkR` diverge from both Algorithm 16 `KDF+` and §2.3 prose on `kex-05-spec.pdf` p. 13, failing MAC verification (`-11`) in pass 4 / pass 3 against any peer implementing either specification formula; shipped peers remain self-consistent and no confidentiality or authentication break follows
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `kex-05/pseudocode.md` (Discrepancies #2 and #9); independently reported with runtime witness by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #422](https://github.com/ngcc-dev/ngcc-harness/issues/422)

On physical page 13 of `kex-05-spec.pdf`, Algorithm 16 (`KDF+(K, salt)`) specifies key-first chained derivation `SS = KDF(K, salt ‖ 0x01)`, `mkI = KDF(K, SS ‖ salt ‖ 0x02)`, and `mkR = KDF(K, mkI ‖ salt ‖ 0x03)`, while the §2.3 prose ("AKE key derivation") on the lower half of the same page omits chaining (`mkI = KDF(K, salt ‖ 0x02)`, `mkR = KDF(K, salt ‖ 0x03)`), contradicting Algorithm 16.

All six submitted LoomKEX trees share a byte-identical `loom/prf_mac.c` (SHA-256 `2f6b676c...`), which runs identically under both the default ICCS/SM3 backend (`loom/symmetric.h:49` maps `shake256` to `weaver_iccs_hash_kr`) and the optional `-DLOOM_USE_SHAKE=1` build. In `loom_prf_derive` (`loom/prf_mac.c:26–62`), step 1 computes `SS = XOF(K ‖ N_I ‖ N_R ‖ 0x01)` (`:26–34`, matching the specification), but steps 2 and 3 transpose key `K` and the chaining value, computing `mkI = XOF(SS ‖ K ‖ N_I ‖ N_R ‖ 0x02)` (`:38–41`) and `mkR = XOF(mkI ‖ K ‖ N_I ‖ N_R ‖ 0x03)` (`:52–55`). Line 52 also copies `mki` using `LOOM_KEM_SSBYTES` rather than `LOOM_MACBYTES` (currently equal at 16, 32, and 64 bytes).

Direct tests across all six builds (`LoomKEX-{128,256,512}` × `{ICCS/SM3, SHAKE}`) confirmed that `SS` matches the specification (`6/6`), whereas `mkI` and `mkR` match neither Algorithm 16 (`0/6`) nor §2.3 prose (`0/6`) and match the swapped order (`6/6`); `loom_mac_verify` returned `0` for shipped tags and `-1` for Algorithm 16 and §2.3 prose tags. In a complete four-pass `LoomKEX-128` ICCS handshake, shipped peers completed with matching shared secrets (`r4 = 1`, `ss_eq = 1`), whereas an initiator deriving keys per Algorithm 16 or §2.3 prose was rejected by the unmodified responder at `kex_generate_pass4_msg_b` with MAC error `-11`. This finding is distinct from `kex-05-10` (`loom/loom.c:build_DTBS` signature transcript ordering).

Fix: Reconcile Algorithm 16 and §2.3 prose on page 13 of the specification, update `loom/prf_mac.c:38–55` to match the normative order, and copy `mki` with `LOOM_MACBYTES` at line 52.

### Reproducing

```sh
sh kex-05/reproduce_prf_derive_swap.sh
```

The script checks `loom/prf_mac.c:36–56` in all six trees, builds and tests `loom_prf_derive` and `loom_mac_verify` across `LoomKEX-{128,256,512}` in both default ICCS/SM3 and SHAKE builds against Algorithm 16, §2.3 prose, and swapped references (with `SS` as the matching control), and runs a full four-pass `LoomKEX-128` ICCS handshake confirming MAC rejection (`-11`) against Algorithm 16 and §2.3 prose initiators. It takes about 3 seconds.

## kex-05-18: GCC `-O3` compiles embedded Shuttle `ntt_ref.c` ternary modular reductions into secret-dependent branches across all reference and optimized trees

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: LoomKEX-128, -256 and -512 Reference_Implementation (CMake `Release` `-O3`) and Optimized_Implementation (where shipped `CMakeLists.txt` unconditionally hardcodes `-O3` and `sig/poly_ntt.c` dispatches directly to `ntt_ref`) under GCC 15.2 `-O3` (all six trees); GCC `-O2` and Clang 21.1.8 (`-O2`/`-O3`) emit branchless `cmov`
Discovery: Moderate
Exploitation: Local branch traces on secret signing polynomials (`yp`, `s1`, `s2`) inside `ntt_ref` and `invntt_tomont_ref` during authenticated Pass 3 (`kex_generate_pass3_msg_a`) and Pass 4 (`kex_generate_pass4_msg_b`) handshake signing (and identity keygen); no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #561](https://github.com/ngcc-dev/ngcc-harness/issues/561)

Every LoomKEX tree embeds Shuttle's reference NTT kernel `sig/ntt/q{15361n256,61441n512,59393n1024}/ntt_ref.c`, which defines ternary modular helpers `addm(a, b)` (`s >= NTT_Q ? s - NTT_Q : s`, line `53` at `-128` and line `52` at `-256`/`-512`) and `subm(a, b)` (`a >= b ? a - b : a + NTT_Q - b`, line `54` / `53`) called inside `ntt_ref` and `invntt_tomont_ref`. Expanding issue #561's scope from the three Reference trees to **all `6 / 6` Reference and Optimized trees**:

- **`Optimized_Implementation` ships hardcoded `-O3` and still dispatches live signing NTTs to `ntt_ref`:** `Optimized_Implementation/CMakeLists.txt:12` unconditionally adds `-O3 -mavx2 -mbmi2 -mpopcnt -mfma`, `Optimized_Implementation/LoomKEX-*/sig/CMakeLists.txt:19` compiles `ntt_ref.c`, and `Optimized_Implementation/LoomKEX-*/sig/poly_ntt.c:64–76` dispatches `poly_ntt` and `poly_invntt_tomont` directly to scalar `ntt_ref` and `invntt_tomont_ref` (as `:94–97,113–118` notes, the `.S` AVX2 kernels are only wired into `poly_ntt_cache` / `test_ntt_avx`). During Pass 3 (`loom_auth_init`) and Pass 4 (`loom_auth_resp`), `mat_mul_2q` (`sig/sign.c`) transforms the secret Gaussian masking vector `yp` through `poly_ntt` -> `ntt_ref` (and Reference builds additionally transform unpacked secret key polynomials and products through `ntt_ref` / `invntt_tomont_ref`).
- **Disassembly (`objdump -d -l`) across all `6 / 6` trees:** Under GCC 15.2 `-O3` — both plain CMake `Release` (`-O3`) on Reference and exact shipped `-O3 -mavx2 -mbmi2 -mpopcnt -mfma` on Optimized (as well as `-O3 -fno-omit-frame-pointer`) — GCC unrolls the butterfly stages without AVX2-vectorizing `ntt_ref` and lowers `addm`/`subm` into conditional jumps (`jbe`/`jae`: `4` jumps per object at plain `-O3` and shipped Optimized `-O3 -mavx2`, `16` jumps with `-fno-omit-frame-pointer`). By contrast, GCC 15.2 `-O2` (harness `Makefile`) and Clang 21.1.8 (`-O2` and `-O3`) if-convert both helpers to branchless `cmov` (`0` conditional jumps across all six trees).

Valgrind 3.26 Memcheck on `LoomKEX-128` confirms `0` errors on untainted controls, **`8` `ntt_ref.c` conditional-jump contexts** (`4` at plain `-O3` without `-fno-omit-frame-pointer`) during public `kex_generate_pass3_msg_a` with only the 32-byte `masterSeed` (`K`) in `ska` tainted on Reference GCC `-O3` versus **`0`** on Reference GCC `-O2` and Clang `-O3`, and **`4` `ntt_ref.c` conditional-jump contexts** on Optimized shipped GCC `-O3 -mavx2` `poly_ntt`/`poly_invntt_tomont` (`0` clean; in full Optimized `kex_generate_pass3_msg_a`, earlier CDT `if` branches in `shuttle128_avx2_sample_y` strip Valgrind's value taint from `y` before `yp` enters `ntt_ref`). Replacing `addm` and `subm` with arithmetic sign-shift masks (`s + ((s >> 31) & (int32_t)NTT_Q)`) reduces `ntt_ref.c` Valgrind contexts to `0` across both Reference and Optimized GCC `-O3` builds. Loom makes no constant-time claim (`kex-05-spec.pdf` §4.3 physical p. 47 disclaims variable-time CPU instructions) and no timing attack or key recovery is shown -> Low.

Fix: Replace the ternary expressions in `addm` and `subm` (`sig/ntt/q*/ntt_ref.c`) across all six Reference and Optimized trees with branchless signed-shift mask arithmetic (guarded by a compiler barrier if needed), or wire constant-time AVX2 NTT kernels into `Optimized_Implementation/.../sig/poly_ntt.c`.

### Reproducing

```sh
sh kex-05/reproduce_gcc_o3_ntt_ref_branch.sh
```

The standalone witness verifies `addm`/`subm`, hardcoded Optimized `CMakeLists.txt` `-O3`, and `Optimized_Implementation/.../sig/poly_ntt.c` -> `ntt_ref` dispatch across all six trees, checks `objdump -d -l` across all six Reference and Optimized trees under GCC `-O2`/`-O3` (and x86-64 Clang `-O3` when present), and runs Valgrind Memcheck on Reference `LoomKEX-128` `kex_generate_pass3_msg_a` and Optimized shipped `-O3 -mavx2` `poly_ntt`/`poly_invntt_tomont` against untainted, GCC `-O2`, Clang `-O3`, and mask-patched controls. It takes about 2 seconds.

## kex-05-19: Clang compiles embedded Shuttle `ApproxLog` masked segment selection into secret-dependent branches during handshake signing

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: LoomKEX-128, -256 and -512 Reference_Implementation and Optimized_Implementation builds under Clang 21.1.8 (`-O2` and `-O3`, including shipped Optimized `-O3 -mavx2 -mbmi2 -mpopcnt -mfma`, all six trees); GCC 15.2 (`-O2`/`-O3`) emits `0` segment-index branches
Discovery: Moderate
Exploitation: Local branch traces on secret 2-bit polynomial-approximation segment indices inside `shuttle_log_fetch_row_ct` (`SamplerU` Gaussian rejection sampling) during Pass 3 and Pass 4 AKE signature generation; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University (standalone Shuttle pattern originally reported on sign-23-5 by Bhabani Sankar Das)
Date: 2026-12-31
Original source: [GitHub issue #562](https://github.com/ngcc-dev/ngcc-harness/issues/562)

All six Reference and Optimized LoomKEX trees embed byte-identical copies of Shuttle's `sig/approx_log.h` and `sig/approx_log_poly.h` (`Optimized_Implementation/CMakeLists.txt:11–12` explicitly matches `GNU|Clang` with `-O3 -mavx2 -mbmi2 -mpopcnt -mfma`). During Pass 3 (`kex_generate_pass3_msg_a` -> `loom_auth_init`) and Pass 4 (`kex_generate_pass4_msg_b` -> `loom_auth_resp`) handshake signing, `SamplerU` (`sig/sampler_u.c`) evaluates `ApproxLog` on secret uniform-rejection variates derived from the signing seed. To avoid secret-indexed table lookups over the four approximation segments, `shuttle_log_fetch_row_ct` (`sig/approx_log.h:186–204`) scans `j = 0 .. 3` and blends coefficients with `uint64_t m = shuttle_log_eqmask(j, sel);` (`:199`), where `sig/approx_log_poly.h:40–47` explicitly states that selection is performed *"never by a conditional jump"*.

As in standalone Shuttle (`sign-23-5`), Clang 21.1.8 pattern-matches the 4-iteration equality-mask accumulator across **all `6 / 6` Reference and Optimized trees** (`LoomKEX-128`, `-256`, `-512`) at both `-O2` and `-O3` (including shipped Optimized `-O3 -mavx2 -mbmi2 -mpopcnt -mfma`), replacing the branchless mask loop in `sig/sampler_u.o` with **`3–4` conditional jumps** (`cmp $0x3; je; cmp $0x2; je; cmp $0x1; jne`) directly on the secret 2-bit segment index `sel`. GCC 15.2.0 (`-O2` and `-O3`) preserves branchless `cmovne` selection (`0` segment-index branches across all six trees).

Under Valgrind 3.26 Memcheck on public `LoomKEX-128` `kex_generate_pass3_msg_a` tainting only the 32-byte `masterSeed` (`K`) in `ska` (`0` errors on untainted Reference and Optimized controls):
- Reference Clang 21.1.8 `-O2`: **`4` `approx_log` conditional-jump contexts**.
- Optimized Clang 21.1.8 `-O3 -mavx2 -mbmi2 -mpopcnt -mfma`: **`5` `approx_log` conditional-jump contexts**.
- Reference GCC 15.2 `-O2`: **`0` `approx_log` contexts**.
- Patched Reference Clang 21.1.8 `-O2` (adding `__asm__ __volatile__("" : "+r"(m));` after `shuttle_log_eqmask(j, sel)` at `sig/approx_log.h:199`): **`0` `approx_log` contexts**.

Because Loom makes no constant-time claim, no physical timing channel or key recovery is shown, and a one-line value barrier restores branchless masking, severity is Low.

Fix: Place an explicit compiler optimization barrier (`__asm__ __volatile__("" : "+r"(m));` under GNU/Clang C) on the mask returned by `shuttle_log_eqmask` in `sig/approx_log_poly.h` / `sig/approx_log.h` across all six Reference and Optimized trees.

### Reproducing

```sh
sh kex-05/reproduce_clang_shuttle_approx_log_branch.sh
```

The standalone witness verifies byte-identity of `sig/approx_log.h` and `sig/approx_log_poly.h` across all six Reference and Optimized trees, checks `objdump -d -l` of `sig/sampler_u.o` across all six trees under Clang `-O2`/`-O3` (`3–4` segment branches) and GCC `-O2`/`-O3` (`0`), and runs Valgrind Memcheck on public `LoomKEX-128` `kex_generate_pass3_msg_a` across Reference Clang `-O2` (`4`), shipped Optimized Clang `-O3 -mavx2` (`5`), Reference GCC `-O2` (`0`), untainted controls (`0/0`), and barrier-patched Reference Clang `-O2` (`0`). It takes about 2 seconds.

## kex-05-20: Lemma 4.8 and Theorem 4.10 underbound `OW-CPAF` message guessing by `|T|/|M| = 2^128..2^512`, making the modular `IND-CPAF` bound vacuous below target on all three Loom-AKE levels

Severity: High
Status: Proof gap
Layer: Design
Affected: LOOM specification §4.1.3 (Lemma 4.8 pp. 28–29, Lemma 4.9 pp. 29–30, and Theorem 4.10 p. 30, feeding Theorem 4.13 pp. 34, 43) across Loom-AKE-128, -256 and -512
Discovery: Moderate
Exploitation: No attack on Weaver-CPAF or Loom-AKE is demonstrated and no direct joint reduction avoiding the intermediate `OW-CPAF` step is established here; Lemma 4.8's stated reduction bound is algebraically false even for a perfectly hiding PKE, underestimates the bad-event probability by `2^128` to `2^512`, and the corrected modular term crosses 1 at `2^63.5`, `2^127.5`, and `2^255.5` queries on Loom-AKE-128, -256, and -512 respectively
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #572](https://github.com/ngcc-dev/ngcc-harness/issues/572)

Section 4.1.3 of `kex-05-spec.pdf` (physical pp. 27–30) proves `IND-CPAF` security of Loom's ephemeral tagged KEM `Weaver-CPAF` modularly via `IND-CPA -> OW-CPAF` (Lemma 4.8) followed by `OW-CPAF -> IND-CPAF` (Lemma 4.9), assembled in Theorem 4.10 and substituted into the main AKE security bound (Theorem 4.13). In the submitted `kem/kem_cpaf.c`, encapsulation encrypts `m` to `c`, attaches `t = H(m || c)`, and derives `K = H(m)`; decapsulation recomputes the tag from decrypted `m'` and outputs `H(m')` only if the tag matches. Table 3 and `loom/kemparams.h` across all six trees fix `|M| = 2^{128,256,512}` and `|T| = 2^{256,512,1024}`. Three compounding errors invalidate the modular proof as written:

1. **Dropped negative event and incorrect `G0/G1` advantage chain (Lemma 4.8, pp. 28–29):** Let `a = Pr[G0 = 1]` be OW-CPAF success and `g = Pr[G1 = 1]`. The specification's random-coin hop gives `a <= 2g`. For the two-invocation IND-CPA reduction, write `r` for the bad invocation's success probability. The exact signed advantage under the stated “exactly one side wins, otherwise random” rule is `(g - r)/2`, not `g(1-r)/2`: the dropped `¬E_good ∧ E_bad` term can cancel the claimed positive advantage. Thus the defensible inequality is `g <= 2 Adv_B + r`, and therefore `a <= 2g <= 4 Adv_B + 2r`. Lemma 4.9 then gives `IND-CPAF <= q_H a <= 4 q_H Adv_B + 2 q_H r`. For a perfectly hiding PKE (`Adv_B = 0`), the printed Lemma 4.8 claims zero OW-CPAF advantage, whereas testing `q_F` candidate messages plus one final guess achieves `(q_F + 1)/|M| > 0`.
2. **`|T|` versus `|M|` domain conflation and modular vacuity (pp. 28–30):** The bad event requires recovering uniform `m_{1-b} ∈ M` given `(c*_b, F_{m_{1-b}}(c*_b))`. Against an ideal keyed oracle, testing `q_F` candidates plus one unqueried guess succeeds with probability up to `min(1, (q_F + 1)/|M|)`, not `q_F/|T|`—an underestimate by `|T|/|M| = 2^128`, `2^256`, and `2^512`. Substitution into the corrected chain gives the additive modular loss **`2 q_H (q_F + 1)/|M|`**, not `4 q_H (q_F + 1)/|M|`. At `q_H = q_F = Q`, the approximate unity crossings are **`2^63.5` on Loom-AKE-128**, **`2^127.5` on Loom-AKE-256**, and **`2^255.5` on Loom-AKE-512**, below the respective `2^80`, `2^128`, and `2^256` targets. At those targets the term is approximately `2^+33`, `2^+1`, and `2^+1`. This `q_H q_F/|M|` bottleneck is an artifact of the printed modular decomposition; no direct joint `IND-CPA -> IND-CPAF` reduction avoiding it is supplied or established in this report.
3. **PRF versus random-oracle model and classical list logging for QPT adversaries (pp. 28–30, 34):** Theorem 4.10 calls `F` a secure PRF while omitting `Adv^{PRF}_F`, although Lemma 4.8 treats tags as independent random-oracle values. Theorems 4.10 and 4.13 also claim QPT reductions while Lemma 4.9 extracts `m*` by inspecting a classical query log `L_H` without QROM/O2H extraction.

Rated `High / Proof gap / Design` under `security/REPORT_CLASSIFICATION.md:109–114,178–194`: the candidate-specific modular bound becomes vacuous below each level's query target, while no concrete attack follows.

Fix: Supply and verify a direct `IND-CPA -> IND-CPAF` proof under one consistent oracle model for `(F,H)`, using O2H extraction for QPT claims and an explicit `Adv^{PRF}_F` hop if `F` is standard-model. If the modular chain is retained, replace `g(1-r)/2` with `(g-r)/2`, propagate `a <= 4 Adv_B + 2r`, and replace `q_F/|T|` with `(q_F + 1)/|M|`, yielding the additive `2 q_H (q_F + 1)/|M|` term.

### Reproducing

```sh
python3 kex-05/reproduce_lemma48_thm410_cpaf_gap.py
```

The standalone witness checks all six `loom/kemparams.h` headers and specification anchors, verifies the exact `(g-r)/2` identity across 60 correlation points and the perfectly-hiding counterexample, and prints the corrected `2 q_H(q_F+1)/|M|` crossings for all three suites (`2^63.5`, `2^127.5`, `2^255.5`) with an `r = 0` control. It does not claim a direct joint reduction or an attack.

## kex-05-21: Lemma 4.7 omits honest decryption-failure tag collisions from passive KEM rigidity, and Theorem 4.13 does not account for per-session `epsilon` accumulation across its run-wide P1 requirement

Severity: Low
Status: Proof gap
Layer: Design
Affected: LOOM specification §4.1.3 (Definition 4.6 & Lemma 4.7 p. 27, Theorem 4.10 p. 30), Definition 4.11 P1 (p. 32), and Theorem 4.13/P1 (pp. 34–35, 43) across Loom-KEM / Loom-AKE-128, -256 and -512
Discovery: Moderate
Exploitation: None; modeling the tag and key hash as random oracles gives strictly nonzero passive rigidity violation probability `delta (1 - 1/|K|) / |T| ≈ 2^-275.7, 2^-530.9, 2^-1048.8` across the three levels, refuting Lemma 4.7's `0` bound at `q_F in {0, 1}` without enabling an attack. The separate session-accounting issue remains Low because even polynomially many sessions leave these concrete values negligible
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #573](https://github.com/ngcc-dev/ngcc-harness/issues/573)

Definition 4.6 (`kex-05-spec.pdf` §4.1.3, physical p. 27) defines `epsilon`-rigidity over an **honest, passive** encapsulation/decapsulation trial `(K_e, ct) <- Encap(pk)`, `K_d = Decap(sk, ct)` as `Pr[K_d != bot ∧ K_d != K_e] <= epsilon`. Lemma 4.7 (p. 27) and Theorem 4.10 (p. 30) state `epsilon <= q_F (q_F - 1) / (2 |T|)`, which evaluates to **`0`** whenever `q_F in {0, 1}`, including Definition 4.6's passive `q_F = 0` experiment.

In the submitted `kem/kem_cpaf.c:22–33,94–169`, `Encap(pk)` encrypts `m` to `c`, attaches **`t = H(m || c)`**, and derives **`K_e = H(m)`**. `Decap(sk, (c,t))` computes `m' = Dec(sk,c)`, checks `H(m' || c) == t`, and outputs **`K_d = H(m')`** on acceptance. Because the underlying lattice PKE has nonzero intentional decryption-failure probability `delta = Pr[Dec(sk, Enc(pk,m)) != m]` (`2^-19.7`, `2^-18.9`, `2^-24.8` in Table 5; cf. `kex-05-1`), an honest failure `m' != m` can be accepted when the independent tag values collide (`1/|T|`) while the key hashes differ (`1 - 1/|K|`). Modeling the distinct-input random-oracle evaluations as independent gives

```text
epsilon_passive = delta · (1 - 1/|K|) / |T| > 0,
```

evaluating to **`≈ 2^-275.7`**, **`≈ 2^-530.9`**, and **`≈ 2^-1048.8`** at Loom-KEM-128, -256, and -512—strictly greater than Lemma 4.7's claimed `0`, though astronomically negligible. Lemma 4.7 also calls `F` a PRF without including an `Adv^{PRF}_F` term.

**Session quantifier accounting.** Definition 4.11 P1 requires that **any two completed matching sessions in a run** derive the same key except with negligible probability. Theorem 4.13 quantifies an adversary activating at most `N_s` sessions but displays only unscaled `+ epsilon`. Its P1 argument considers one matching pair and applies one rigidity error; it does not state a union bound over all matching pairs in the run. Consequently, the displayed theorem does not account for accumulation of per-session rigidity failures across the run-wide P1 event. A conservative repair is to add `N_s · epsilon` (or a tighter explicitly justified matching-pair count), rather than the single unscaled `epsilon`. The specification does **not** contain the previously alleged `G_0 -> G_1` / `N_s · delta` passage, and this finding does not rely on one. The witness's independent-session calculation illustrates strict probability accumulation; it is not an exact Loom matching-pair count. Since even `N_s = 2^64` leaves `N_s · 2^-275.7 < 2^-211.7` at the weakest level, this accounting defect is Low.

Fix: Replace `q_F(q_F-1)/(2|T|)` in Lemma 4.7 and Theorem 4.10 with `delta/|T|` for passive Definition 4.6 rigidity (or `delta/|T| + q_F(q_F+1)/(2|T|)` in an active ROM game, plus `Adv^{PRF}_F` if `F` is a PRF). In Theorem 4.13, explicitly union-bound the run-wide P1 rigidity-bad event, conservatively replacing unscaled `+ epsilon` with `+ N_s · epsilon` or a tighter proved session/pair factor.

### Reproducing

```sh
python3 kex-05/reproduce_lemma47_rigidity_dfr_gap.py
```

The standalone witness checks `WEAVER_TAGBYTES`, `WEAVER_SSBYTES`, `verify()`, and the actual `H(m || c)` tag / `H(m)` key calls in all six `LoomKEX` trees, plus Definition 4.11 P1 and Theorem 4.13's `N_s`/unscaled-`epsilon` wording when the specification is present. It evaluates `delta(1-1/|K|)/|T|` against Lemma 4.7's zero, confirms exact and Monte Carlo agreement (`15/512` versus claimed `0`) on a scaled tagged KEM, illustrates multi-session accumulation without claiming an exact Loom pair count, and verifies a `delta = 0` clean control.

## kex-05-22: `loom/symmetric-iccs.c` discards `pseudoXOF` allocation failures across 69 non-`prf` handshake sites in all six trees

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six submitted LoomKEX trees (`Reference_Implementation` and `Optimized_Implementation` across `LoomKEX-128`, `-256`, and `-512`, default ICCS/SM3 build; all six audited by source, Reference `LoomKEX-128` executed on x86-64)
Discovery: Trivial
Exploitation: Across the 69 non-`prf` `pseudoXOF` calls in a 4-pass handshake, failing site 1 (`weaver_iccs_expand_keypair_seeds` in Pass 1) completes the handshake using unexposed private `SM3_DRNG_Generate` stack residue for `noiseseed`, while failing any of the remaining 68 sites (`iccs_xof_squeeze` matrix expansion and `weaver_iccs_hash_kr` KEM tag / MAC / key derivation) goes unreported at the wrapper call and aborts authentication at Pass 3 (`-3`), Pass 4 (`-11`), or `kex_derive_ss_a`; no public-data recovery is demonstrated (`Q1 = No` on the reviewed paths)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; exhaustive 69-site handshake sweep and Pass-1 stack-taint audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #601](https://github.com/ngcc-dev/ngcc-harness/issues/601)

All six submitted Reference and Optimized `LoomKEX-{128,256,512}` trees share a byte-identical `loom/symmetric-iccs.c` active in the default ICCS/SM3 build (`#ifndef LOOM_USE_SHAKE` in `loom/symmetric.h:9–50`). In addition to `weaver_iccs_prf` (`symmetric-iccs.c:55–62`, already filed as `kex-05-15` at Medium), three `void` wrappers in `loom/symmetric-iccs.c` call contest `auxfunc.c:pseudoXOF` without checking its `int` return code:
- `iccs_xof_squeeze` (`symmetric-iccs.c:32–35`, called via `weaver_iccs_xof_squeezeblocks` during matrix `A` expansion);
- `weaver_iccs_expand_keypair_seeds` (`:45–48`, expanding `publicseed || noiseseed` in `kem/indcpa.c:281`);
- `weaver_iccs_hash_kr` (`:50–53`, computing `Weaver-CPAF` tags/keys in `kem/kem_cpaf.c` and PRF/MAC digests in `loom/prf_mac.c`).

Separating the 6-tree source audit from x86-64 runtime verification on `Reference_Implementation/LoomKEX-128`, a complete 4-pass handshake makes `84` `pseudoXOF` calls (`0` in `kex_init_a`/`kex_init_b`, `15` in `weaver_iccs_prf`, and `69` across the three wrappers above). Failing `malloc` inside `auxfunc.c:pseudoXOF` at each of the `69` non-`prf` sites in turn shows:
- **Site `1` (`weaver_iccs_expand_keypair_seeds` in `kex_generate_pass1_msg_a`):** `pseudoXOF` returns `-2` without writing `uint8_t buf[64]` (`publicseed || noiseseed`), yet `kex_generate_pass1_msg_a` returns `0` and the full 4-pass handshake completes (`rc = (0, 0, 0, 1, 0, 0)`, `ssa == ssb`) under an ephemeral key pair derived from internal stack temporaries left by `SM3_DRNG_Generate` (`randombytes(coins)`). Scanning `m1..m4`, `pka`, `pkb`, and the stepped `drng_algorithm` state found no `noiseseed` (`buf[32..63]`) exposure in the tested transcript (`noiseseed_public_leak = 0`, `Q1 = No` on that path); this is not a proof for every possible stack layout or execution.
- **Sites `2 .. 69` (`68 / 69` sites across `iccs_xof_squeeze` and `weaver_iccs_hash_kr`):** Pass-1 and Pass-2 faults silently return `0` from the faulted pass instead of surfacing an OOM error, and all `68` sites subsequently abort authentication at Pass 3 (`-3`), Pass 4 (`-11`), or `kex_derive_ss_a` (`-11`) when rigid KEM tag or MAC verification mismatches.

Distinct from `kex-05-12` (`drng.c` `xof256_init` OOM in Shuttle, Medium) and `kex-05-15` (`weaver_iccs_prf` OOM producing a rank-1 `epk` recoverable from `msg1`, Medium). Because no public-data recovery was demonstrated across the tested sites (`Q1 = No` on the reviewed paths) and the failing allocations are fixed-size inside contest `auxfunc.c`, severity is Low.

Fix: Change `iccs_xof_squeeze`, `weaver_iccs_xof_squeezeblocks`, `weaver_iccs_expand_keypair_seeds`, and `weaver_iccs_hash_kr` (alongside `weaver_iccs_prf`) to return `int`, propagate nonzero `pseudoXOF` statuses through `kem/` and `loom/`, and clear stack buffers on failure.

### Reproducing

```sh
sh kex-05/reproduce_iccs_xof_oom_unchecked.sh
```

The standalone witness verifies byte-identity of `loom/symmetric-iccs.c` and all unchecked `pseudoXOF` wrappers across all six Reference and Optimized trees by source, then builds `Reference_Implementation/LoomKEX-128` (via space-free symlinks) and runs an exhaustive 69-site non-`prf` `pseudoXOF` OOM sweep verifying site 1's unexposed stack-residue completion and all 68 authentication aborts against an unfaulted control.
