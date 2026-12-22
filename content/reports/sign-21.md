<!-- synchronized report: sign-21/report.md -->
Candidate: ReSolveD-α
Family: Code-based (regular syndrome decoding, VOLE-in-the-head)
Archive: [ReSolveD-alpha.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/ReSolveD-alpha.zip) (SHA-256: `499821538d7f79464cc1ee1468254b0e49f750794a591ffe038938c4cfa11914`)

## sign-21-1: A shared TCCR tweak enables one-signature multi-target key recovery below the claimed levels

Severity: Critical
Status: Confirmed
Layer: Design
Affected: ReSolveD-α-256s/f, -384s/f, and -512s/f; reference and optimized implementations
Discovery: Moderate
Exploitation: One signature; about 2^248.2, 2^375.6, or 2^503.2 TCCR evaluations for full signing-key recovery and forgery
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PH6Q6UHS7YJAN3RHER7YWUNXOHOZYIFF/)
Follow-up source: [ReSolveD-α team's acknowledgment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/WI3PDQ3FGAT6H7TSKV4STFL5X6WCZEQF/), [initial confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GEDCFLSHBQTVSIW5K7ACXWGY7GKOXASI/), [gate-count response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LENFP6BEMJ3FLXKLKGXM4GGTCAC4IAKU/), and [v1.1 notice](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q76DX4P2EIWC4TH3A5W7NKJ2LKRWYCWL/); [Xiong and Wang's reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PIHDF2YFZDOURZJXDI5USKT6KPGTAFC2/)

`BAVC.Commit` expands every internal node of one signature with the same TCCR parameters `(s, iv)`. The reference code passes no node position to `tccr_hash` (`bavc.c:50–69`, `tccr.c:13–51`); the optimized AES and Rijndael paths likewise compute the node position but do not pass it into TCCR (`prgs.hpp:494–516`; the generic fallback is at 521–540). The output-block byte inside TCCR is not a tree-node tweak. A signature reveals `T` sibling nodes, each a public function of a different hidden parent under this one TCCR instance.

An attacker enumerates a parent candidate once and tests its derived child values against all `T` revealed nodes with a hash table. A match identifies a hidden subtree, from which the attacker derives the hidden leaf, reconstructs the complete witness, and signs a fresh message. The expected search is `2^lambda/(T+1)`: median `T` values of 221/217, 330/328, and 437/439 for the small/fast 256-, 384-, and 512-bit sets give about 2^248.2, 2^375.6, and 2^503.2 evaluations. The target mapping is recorded in the archived `Algorithm specifications Addition.pdf`, Table 24; the 160-bit sets target 128 bits and remain above that target.

This directly contradicts §7.1.2's conclusion that no multi-target attack improves on a single target. A fresh `iv` separates different signatures, not the hundreds of targets inside one signature; the specification's own Theorem 8.12 includes a multi-target term proportional to the number of construction queries under a fixed tweak. Each affected set therefore has a concrete classical signing-key recovery bound below its claimed level, hence Critical. The full exponential search was not run, but source/specification reasoning and scaled searches establish the `/T` speedup, the recovery chain, and accepted fresh-message forgeries. The ReSolveD-α team confirms that the missing per-node tweak is a specification bug.

The team later gave a gate-count analysis and Xiong and Wang confirmed its
arithmetic under that model. Their `2^247.66` figure for the 256-bit set uses
the maximum target count and 50% success; the `2^248.2` figure above uses the
median target count and expected work. This approximately half-bit difference
is only a convention. The classification counts attacks in the
specification's own units. §5.1 bounds a coin-enumeration forgery by an
expected work of `2^lambda` trials. §5.2, although headed "Selection of RSD
Parameters", converts the target into gates by charging `lambda^2.3` per
symmetric-key operation and requiring `(lambda + 2.3 log lambda)`-bit
security, about `2^274.4` gates at `lambda = 256`. Charging roughly two
block-cipher operations per TCCR test gives about `2^248.66` operations at the
256-bit level, still about 7.3 bits below the `2^256` trial count, and the
team's `2^262.6`-gate estimate likewise falls below the specification's
gate-equivalent target. Adding a circuit cost only to the attack while leaving
the target in evaluations mixes units; converting both sides preserves the
multi-target advantage. This is a certificational shortfall, not a practical
attack. It shares its root cause, the absence of a per-node tweak, and its
fix with the leaf-commitment multi-target loss; the two are recorded
separately because they refute different claims (§7.1.2 and §7.1.3). Multi-instance PPRF losses and instance-specific tweaks in
MPC-in-the-head signatures are discussed in [Bui et al., ePrint
2024/252](https://eprint.iacr.org/2024/252).

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PH6Q6UHS7YJAN3RHER7YWUNXOHOZYIFF/) proposes adding a node-index/instance tweak to TCCR and the leaf PRG, or increasing `lambda` by `ceil(log2(T_open)) + 1` bits and removing the single-target claim. The [team response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GEDCFLSHBQTVSIW5K7ACXWGY7GKOXASI/) proposes node-index tweaks as in FAEST v2. In a [2026-12-17 notice](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q76DX4P2EIWC4TH3A5W7NKJ2LKRWYCWL/), the team announced Version 1.1 of its specification and code at [resolved.pqcrypto.team](https://resolved.pqcrypto.team/index.html) (no changelog against the submission). Neither the earlier proposals nor Version 1.1 was evaluated here; this entry concerns the Round 1 archive.

### Reproducing

```sh
sh sign-21/reproduce_tccr_multitarget.sh
```

The pinned [reproduction package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/5568023b43000ce9eb38467705bb2731f230c73b/resolved-alpha-tccr-multitarget) builds against the archived reference source with the Keccak backend. It checks the tree relation on real signatures. To make enumeration feasible, its scaled experiment is given all but 20–22 bits of one selected hidden parent, tests every candidate against the complete revealed-node table, finds the selected target, reconstructs the witness from the public transcript, and produces a fresh-message forgery accepted by the unmodified verifier; a one-bit-witness control rejects. It does not demonstrate an unconstrained search in which any revealed node is equally reachable. A separate experiment confirms constant-work hash-table membership and the predicted `2^B/(T+1)` scaling. Only the final `2^248.2` or larger enumeration is extrapolated.

## sign-21-2: A shared leaf-commitment tweak gives one-signature multi-target key recovery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: ReSolveD-α-256s/f, -384s/f, and -512s/f; reference and optimized implementations
Discovery: Moderate
Exploitation: One signature; about 2^250.87, 2^378.27, or 2^505.83 leaf-PRG evaluations for witness recovery and forgery
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Xiong and Wang's original PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PH6Q6UHS7YJAN3RHER7YWUNXOHOZYIFF/)
Follow-up source: [Xiong and Wang's clarification](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TU4TWGKTQ46F5HCMMRX25XMKVQG7JPEX/); [ReSolveD-α team's v1.1 notice](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q76DX4P2EIWC4TH3A5W7NKJ2LKRWYCWL/)

The specified `LeafHash(x,iv)` uses the fixed tweak `0^8` (§4.4.7), while
`BAVC.Open` publishes one hidden-leaf commitment per instance (§4.4.2,
Algorithm 14, line 18). This contradicts §7.1.3 (p. 63), which treats the PRG
calls as separated by distinct counters. The reference code uses zero for every
leaf (`bavc.c:85–90,141–150`). The optimized leaf-hash wrapper discards both
provided tweaks (`vector_com.inc:1090–1097`); its 160/256-bit path supplies zero
(`vector_com.inc:1102–1107`), while its 384/512-bit paths use fixed-tweak
helpers (`vector_com.inc:1112–1115`, `prgs.hpp:2022–2055,2242–2299`).

An attacker enumerates one candidate seed, evaluates the fixed-tweak leaf PRG
once, and tests its commitment against every revealed hidden-leaf target.

With `tau` targets, expected work is about `2^lambda/tau`. The submitted
parameters therefore give exponents 251.5/250.9, 378.9/378.3 and 506.5/505.8
for the small/fast 256-, 384- and 512-bit profiles, respectively. A match
completes one VOLE instance; the public correction then reconstructs the
masked regular-syndrome-decoding witness and permits a fresh-message forgery.
Table 24 of the addition specification maps the 160-bit profiles to a 128-bit
target; their approximately 156-bit costs remain above it.

This is a complete mathematical recovery route below each affected target,
although the final exponential enumeration was not run. A repair that changes
only internal tree-node expansion does not separate `LeafHash`; the leaf PRG
requires its own instance-specific domain input.

The team's later [gate-count response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LENFP6BEMJ3FLXKLKGXM4GGTCAC4IAKU/)
prices each candidate test as a circuit, and [Xiong and Wang](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PIHDF2YFZDOURZJXDI5USKT6KPGTAFC2/)
confirm that arithmetic under the stated model. The response uses maximum
`tau` and 50% success, giving `2^250.33` leaf evaluations at the 256-bit level;
the `2^250.87` value above uses the report's expected-work convention.
Counting primitive evaluations as in §5.1, and charging roughly two
block-cipher operations per test, the attack remains roughly 4–5 bits below
the claimed level. In gates, the team's `2^265.26` estimate also falls below
the `(lambda + 2.3 log lambda)`-bit target that §5.2 applies, about `2^274.4`
gates at `lambda = 256`. Applying the per-test implementation cost
consistently to attack and baseline does not remove the multi-target factor.
This too is a certificational result; no full-width enumeration was attempted.
It shares its root cause, the absence of a per-node tweak, and its fix with
the TCCR multi-target loss; the two are recorded separately because they
refute different claims (§7.1.3 and §7.1.2). See [Bui et
al., ePrint 2024/252](https://eprint.iacr.org/2024/252) for the corresponding
multi-instance PPRF concern and per-instance tweaking in MPC-in-the-head
signatures.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PH6Q6UHS7YJAN3RHER7YWUNXOHOZYIFF/)
proposes assigning every leaf-PRG invocation a node/instance tweak, as in
FAEST v2. In a [2026-12-17 notice](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q76DX4P2EIWC4TH3A5W7NKJ2LKRWYCWL/),
the team announced Version 1.1 of its specification and code at
[resolved.pqcrypto.team](https://resolved.pqcrypto.team/index.html) (no
changelog against the submission). Neither the proposal nor Version 1.1 was
evaluated here; this entry concerns the Round 1 archive.

### Reproducing

```sh
python3 sign-21/reproduce_leaf_commitment_multitarget.py
```

The certificate checks the fixed zero tweak in every submitted reference and
optimized profile and recomputes the multi-target bounds. It explicitly
records that the full exponential search is not executed.

## sign-21-3: Same-key cross-profile access is outside EUF-CMA despite reproduced witness recovery

Severity: Info
Status: Confirmed
Layer: Design
Affected: ReSolveD-α-160/256/384/512 S/F pairs in the optional deterministic mode permitted by the specification
Discovery: Moderate
Exploitation: Outside the evaluated model: two same-message signatures from distinct profiles sharing a key in the optional deterministic mode recover an equivalent witness and permit forgery
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-10-01
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HNQWNWEIP44QKJGMBCNRQIZCRHDLIAZC/) and [pinned attack package](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/d0db6e0e0a28ef7ef41fe5dd826aa17ff743bcba/ReSolveD-alpha)
Follow-up source: [ReSolveD-α team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TE3JLRXYSLPJUTFXC34R5NF7QIAZIQIB/)

ReSolveD-α permits optional deterministic signing by setting `rho = 0^lambda`
(§4.2.2 and §4.9.2); the default path samples `rho` randomly. At each level the
S and F profiles share the key format and RSD relation, while `CoinHash` binds
the secret seed, message digest and `rho` but not the profile
(`voleith_impl.c:167–184`). Consequently, same-key same-message S/F signatures
using that optional mode reuse the root seed and IV under different tree shapes.

The complementary openings recover a hidden leaf, complete the corresponding
VOLE transcript, and reveal an equivalent RSD witness through the public
correction. The reproduced 160-bit attack uses that witness to create a
fresh-message signature accepted by the untouched verifier; different-key,
different-message and different-`rho` controls reject. The submitted API's
ordinary randomized signing path samples fresh `rho` and is not affected
unless randomness repeats.

This conditional composition is outside the isolated single-profile EUF-CMA
experiment: it requires one key to be installed in two profiles and use of an
optional non-default signing mode. The reproduced recovery therefore confirms
the behavior but not an attack on either profile's claimed game, hence Info.
Key reuse across cryptographic contexts is a recognized composition question,
but requires a joint-security model; see Patton and Shrimpton, [*Security in
the Presence of Key Reuse*](https://eprint.iacr.org/2019/519).

The team replies that keys should be generated independently for S and F, that
randomized signing is the intended operational mode, and that deterministic
signing is for implementation checking. The frozen specification nevertheless
expressly defines deterministic signing in §4.2.2 and §4.9.2. The Info
classification rests on cross-profile same-key access being outside EUF-CMA,
not on treating the specified deterministic option as nonexistent. Feussner's
[follow-up](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/K3QX7GB7RL5CPG7NUQ3BXO37PLCRI2YU/)
likewise states that the result does not break ordinary single-profile
EUF-CMA.

### Reproducing

```sh
sh sign-21/reproduce_cross_profile_recovery.sh
```

The wrapper downloads the commit- and hash-pinned package and builds its
minimal reproducer. The paired-signature generator uses the package's
documented `CoinHash` patch; final acceptance is checked by a binary linked to
the untouched submitted verifier. The wrapper requires recovery, an accepted
fresh-message forgery, and all negative controls.

## sign-21-4: The quantum EUF-CMA proof misses every target through its TCCR error term

Severity: High
Status: Proof gap
Layer: Design
Affected: ReSolveD-α-160/256/384/512 S/F
Discovery: Moderate
Exploitation: With one signing query the submitted bound provides only about 22, 117, 116, and 244 bits against the respective 80-, 128-, 192-, and 256-bit quantum targets; no forgery or key recovery is demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-04

Theorem 8.13 (physical p. 114) bounds quantum TCCR advantage with an additive
term `D/2^(lambda-n)`, where `D` is the number of classical construction
queries and `n` is the block size. Lemma 8.11's multi-hiding reduction
(physical pp. 90–91) invokes this bound with
`D = (2 ceil(log2 L) + 5) tau`, a factor two, and `Q` independent commitments.
Theorem 8.5 (physical pp. 91–96) uses it with `Q = Q_sig`, the number of signing
queries.

Ignoring the unstated constant hidden by Theorem 8.13's big-O notation, the
multi-hiding contribution is `2 Q_sig D/2^(lambda-n)`. At `Q_sig = 1`, its
negative base-two logarithm is 22.1/21.7 bits for 160s/f, 117.3/116.9 for
256s/f, 116.6/116.3 for 384s/f, and 244.2/243.8 for 512s/f. Each is below its
80-, 128-, 192-, or 256-bit quantum target. These are proof-error exponents,
not attack costs: because the term is
independent of the adversary's ideal-cipher work, the bound cannot exclude a
negligible-work adversary succeeding with that probability. A `lambda_q`-bit
target requires the term to be at most about `2^-lambda_q`. The small 160-bit
bounds arise because AES has a 128-bit block: with `L = 28,672`, `tau = 14`
and `D = 490` for 160s, or `L = 3,328`, `tau = 21` and `D = 609` for 160f, the
term reaches one near `2^22.1` or `2^21.7` signatures.

The loss accumulates linearly with signing queries. At the call's `2^80`
evaluation budget, the 160-bit bounds are vacuous and the remaining terms are
only about 37, 36, and 164 bits for the 256-, 384- and 512-bit levels. Even the
required `2^64` supported messages leave only about 53, 52, and 180 bits at
those three levels. The separate quantum-list-unpredictability use in Lemma
8.10 has no `tau` factor and is weaker than this multi-hiding loss.

The loss is not a demonstrated attack. A formal chosen-query TCCR distinguisher
does realize the construction's block-birthday behavior: with a fixed right
input and tweak, Equations (87)–(88) make the transformed first output block a
permutation of the left input, while a random function collides after about
`2^(n/2)` queries. Ordinary signatures do not expose that oracle. Tree inputs
are hidden pseudorandom nodes, neither the right key part nor the plaintext
half is chosen or known by the attacker, and every signature uses a fresh
120-bit IV. We found no route from the proof term or component distinguisher to
a signature forgery or signing-key recovery, and do not claim that the bound
is tight.

### Reproducing

```sh
python3 sign-21/reproduce_quantum_tccr_bound.py
```

The certificate derives `L` from the submitted parameter constants, computes
both Lemma 8.10 and Lemma 8.11 query counts and thresholds, checks the block
sizes in the delivered implementations, and demonstrates the supporting TCCR
permutation invariant in a scaled model. It certifies the bound failure, not a
signature attack.

## sign-21-5: A failed buffer allocation drops the message, so a signature on the empty message verifies for long messages

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All eight ReSolveD-alpha reference sets in the default `-DXOF_PSEUDO` build; the optimized trees buffer in a `std::vector`, which throws instead (by source), and the SHAKE build streams its input
Discovery: Moderate
Exploitation: Under a memory limit, a verifier accepts one signature on the empty message for every message long enough that buffering it fails, and the attacker chooses the length
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #127](https://github.com/ngcc-dev/ngcc-harness/issues/127)

Signing and verification compute (µ, s) := MsgHash(pk, msg) = XOF(0x00 ‖ seed_pk ‖ y ‖ msg) (§4.2.2 line 6 and §4.2.3 line 2, physical pp. 28–29; §4.9.1, p. 48), and the default build realizes XOF with the contest's one-shot `pseudoXOF` (§4.9.10, p. 51). `xof.h` therefore collects the input in a heap buffer. `hash_update` grows it with `realloc` and returns without copying the data or reporting anything when that fails (`xof.h:60–75`). `hash_mu_s` absorbs the message last (`voleith_impl.c:160`); only that update needs a large buffer, the next power-of-two multiple of 256 bytes above the buffered length plus |msg|, between |msg| and 2|msg| bytes. If it fails, µ and s are exactly those of the empty message.

At all eight sets, failing that `realloc` once made a signature on "" verify for a 1 MiB message and for the same message with one bit flipped; without the failure both were rejected. A signer whose `realloc` failed returned 0 with a signature that verified for "" and not for its message. At ReSolveD-alpha-256f, with no injected failure, `RLIMIT_AS` made `hash_update`'s 512 MiB request for a 300 MiB message fail, with the same acceptance.

The failing buffer is the candidate's own, and its size is set by the attacker's message, so a long message makes it fail under a memory limit. The accepted messages were never signed; the attacker needs one signature on the empty message, or any signature that a memory-limited signer returns for a long message.

Fix: Return a status from `hash_update` and `hash_squeeze`, check `pseudoXOF`'s result, and reject or fail on error, or hash the message through a streaming front end.

### Reproducing

```sh
sh sign-21/reproduce_dropped_message.sh
```

The script checks the silent return in the eight copies of `xof.h`, the message update in `hash_mu_s` and the `-DXOF_PSEUDO` default, then builds the four "f" sets with `realloc` wrapped to fail the message buffer once per call. It takes about a minute; `NGCC_LONG=1` adds the "s" sets and the `RLIMIT_AS` check (about 5 minutes, 1 GB of memory).

## sign-21-6: The AES key-schedule cache is shared between calls, so concurrent calls fail and generate unusable key pairs

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ReSolveD-alpha-160, -256 and -384 (f and s) reference implementations (byte-identical `enc.c`); run for ReSolveD-alpha-160f and -256f. The 512-bit sets do not reach the cache, and the optimized trees have none.
Discovery: Trivial
Exploitation: While another thread of the process signs or verifies, signatures produced are invalid, honest signatures are rejected, and key generation returns success for key pairs whose secret key cannot sign for the public key; no forged or altered input was accepted
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; signing and key-generation failures by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PGW6YUTY4M6RFM2T3VONKVA7EFZ6NFS5/)
Follow-up source: [GitHub issue #144](https://github.com/ngcc-dev/ngcc-harness/issues/144); [ReSolveD-alpha team's 2026-12-15 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/R65JQAK4MCYTWCE2NEBPXUPWIICGZATU/); [ReSolveD-alpha team's v1.1 notice](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q76DX4P2EIWC4TH3A5W7NKJ2LKRWYCWL/)

`enc()` keeps the last expanded AES-192, AES-256 or Rijndael-256 key schedule and its key in four function-static variables and expands a new schedule only when the key differs (`enc.c:559–583`). The PRG and TCCR calls of the BAVC tree, the leaf commitments and the VOLE expansion go through it (`prg.c:42,47`, `tccr.c:43`), and so does the noise sampling of the RSD one-way function (`rsd.c:42`), which key generation and signing both run (`SIG_AlgorithmInstance.c:58,91`). Nothing locks the cache, so between one call's check or expansion and its encryption another thread can install a different schedule. The 512-bit sets return through SHACAL-2 first (`enc.c:554–557`).

With the Makefile flags (GCC 15.2, `-O3 -march=native`, pseudo-XOF) and the ICCS DRBG serialised, one thread signing while another verified an honest signature under a different key gave invalid ReSolveD-alpha-160f signatures in 6/6 to 20/20 runs and rejected 7/7 to 22/22 verifications; -256f gave 4/4 and 3/3. Key generation next to a verification returned success for key pairs that could never sign for their public key in 4/6 to 10/10 cases at -160f and 5/5 at -256f. While three threads verified honest signatures, a fourth rejected all 360 forged inputs under pk_A (one-bit-altered message, one-bit-altered signature, another key's signature). One thread and a thread-local cache gave no failures.

The ICCS API does not promise thread safety, and the single-threaded security game is unaffected.

In a [2026-12-15 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/R65JQAK4MCYTWCE2NEBPXUPWIICGZATU/), the ReSolveD-alpha team confirms that the cache is not thread-safe and affects the ReSolveD-alpha-160, -256 and -384 reference implementations, and says that its next revision of the reference implementation removes the shared state, keeps the key-schedule reuse and adds concurrent verification to its regression tests, with no change to the specification or the signature format. On 2026-12-17, the team [announced Version 1.1](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q76DX4P2EIWC4TH3A5W7NKJ2LKRWYCWL/) of its specification and code at [resolved.pqcrypto.team](https://resolved.pqcrypto.team/index.html) (no changelog against the submission); the revision was not evaluated here, and this entry concerns the Round 1 archive.

Fix: Keep the expanded key schedule in per-call storage and clear it after use.

### Reproducing

```sh
sh sign-21/reproduce_thread_race.sh
```

The witness checks the cache in all eight reference trees and builds ReSolveD-alpha-160f with the Makefile flags and the DRBG serialised. It runs signing and key generation next to verification, with single-thread and thread-local-cache controls, then counts forged inputs accepted during concurrent verification. It takes about 50 seconds.

## sign-21-7: Noise sampling reads a table and stores noise bits at addresses derived from the secret noise positions

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All eight ReSolveD-alpha parameter sets: the table in the optimized implementation, the store in both implementations
Discovery: Trivial
Exploitation: Local cache or address trace of the secret noise positions during key generation and every signing call; not measured, no key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-11
Original source: [GitHub issue #162](https://github.com/ngcc-dev/ngcc-harness/issues/162)

RSD.SampleNoise expands seed_sk into the regular noise vector e, the signing witness. It reduces one λ-bit PRG output per block modulo ℓbs = 6 and sets that position (physical p. 40). Key generation runs it, and so does every signature, which rebuilds the witness from the secret key (reference `SIG_AlgorithmInstance.c:58,91,94`; optimized `voleith.inc:94`, `voleith_keys.inc:21,48`, `rsd_owf.hpp:513`).

The optimized `reduce_mod_block_size` reduces the output one byte at a time through a 6 × 256-byte table, `r = table[r][bytes[i]]` (`rsd_owf.hpp:64–83`). Each PRG byte and each intermediate residue therefore selects the address, within a table that spans 24 cache lines. Both implementations then set the bit with `ptr_set_bit(e, 6i + pos, 1)`, a read-modify-write of byte (6i + pos)/8 (optimized `rsd_owf.hpp:57–62,117,145,159`; reference `rsd.c:44`, `utils.h:35–40`). The reference reduction is arithmetic and showed no secret-dependent operation. Each file is identical in its eight trees.

With the Makefile flags and only seed_sk marked secret, Valgrind Memcheck reported one secret-indexed load per PRG byte in the optimized `sample_noise`: 6,200, 15,936, 35,616 and 63,360 at 160f, 256f, 384f and 512f (noise weight × λ/8). With the table replaced by arithmetic, one secret-addressed store per block remained (310 at 160f). The reference 512f expansion gave 990, one per block. Unmarked runs gave none. A byte-granular address trace gives the noise positions directly, and a cache observer sees lines selected by the residues and the PRG bytes. No timing was measured and no recovery was attempted.

Fix: reduce arithmetically, for example by multiplying with a reciprocal of 6, and set the bit through masks over the two bytes that block i can occupy.

### Reproducing

```sh
sh sign-21/reproduce_noise_sampling_ct.sh
NGCC_LONG=1 sh sign-21/reproduce_noise_sampling_ct.sh
```

The script checks the cited lines in all 16 trees. It runs the optimized `sample_noise` of the four "f" sets and the reference 512f noise expansion under Valgrind, with the secret seed marked undefined. Unmarked runs are the controls, and a table-free copy isolates the store. It takes about 100 seconds; `NGCC_LONG=1` adds the "s" sets.

## sign-21-8: The reference AES and Rijndael-256 index a 256-byte S-box table with secret keys

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: ReSolveD-alpha-160, -256 and -384 (s and f) reference implementations; the 512-bit sets use SHACAL-2, and the optimized trees use AES instructions
Discovery: Trivial
Exploitation: Local cache observation of S-box lines indexed by seed_sk during key generation and signing, and by secret tree seeds during signing; not measured, no key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-11
Original source: [GitHub issue #162](https://github.com/ngcc-dev/ngcc-harness/issues/162)

The reference block cipher `enc()` implements AES-192, AES-256 and Rijndael-256 with the table `aes_sbox[256]` (`enc.c:46`). `sub_bytes` substitutes every state byte through it (`:74–80`), and the key expansion substitutes key words (`sub_words`, `:122–127`, called at `:157,162`). `enc()` also compares each key with the previous one, kept in static storage, using `memcmp` (`:566`).

The PRG and the TCCR hash call `enc()` with secret keys (`prg.c:24–50`, `tccr.c:13–51`). These are seed_sk when sampling the RSD noise (`rsd.c:42`), in key generation and every signature, and the secret BAVC tree nodes and leaf seeds in every signature (`bavc.c:58,63,90`). `enc.c` is identical in all eight reference trees. The 512-bit sets call SHACAL-2 before reaching the table (`enc.c:554–557`).

With the Makefile flags and only the PRG key marked secret, Valgrind Memcheck reported 813, 1,003 and 1,309 secret-dependent table addresses and branches for two PRG calls at 160f, 256f and 384f. All were in `enc.c`: in `sub_bytes`, the key expansion and the key comparison. Unmarked runs and the 512f SHACAL-2 PRG gave none. A co-resident cache observer therefore sees S-box lines selected by key and state bytes in every signature. No timing was measured and no recovery was attempted.

Fix: use the AES instructions or a bitsliced S-box, as the optimized trees do, and compare keys without an early exit or drop the cache.

### Reproducing

```sh
sh sign-21/reproduce_reference_aes_sbox.sh
```

The script checks the cited lines in all eight reference trees and runs two PRG calls of the 160f, 256f, 384f and 512f trees under Valgrind with the key marked undefined. The unmarked runs and the SHACAL-2 set are the controls. It takes about 15 seconds.

## sign-21-9: The third challenge reserves no bit for the degree-2 QuickSilver check, so a key-free forgery costs 2^(λ−1) hash calls

Severity: Critical
Status: Confirmed
Layer: Design
Affected: ReSolveD-alpha-256s/f, -384s/f and -512s/f, specification and both implementations; the 160-bit sets remain above their 128-bit target
Discovery: Moderate
Exploitation: Fresh-message forgery from the public key, succeeding with probability 2^(1−λ) per third-challenge hash call: about 2^255, 2^383 or 2^511 calls; the full-size search was not run
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #175](https://github.com/ngcc-dev/ngcc-harness/issues/175)

The signer hashes chall2, ã1, ã0 and a counter into the λ-bit chall3, repeating until the last w_grind bits of chall3 are zero (physical p. 28). The remaining λ − w_grind bits open the τ instances, and Δ = chall3 is the QuickSilver challenge (pp. 29–30; §5.3, p. 53). The verifier recomputes ã0 = q̃(Δ) + ã1·Δ and accepts if the hash reproduces chall3 (`quicksilver.c:276–296`, `voleith_impl.c:393,462–466`). The constraints have degree 2 (§5.2, p. 53; `voleith_impl.c:18–21`; optimized `constants.hpp:209`). In all eight sets, the decoder reads exactly λ − w_grind bits and the grinding check reads the other w_grind (`instances.c:33–37`; optimized `parameters.hpp:273`). No checked bit lies outside Δ.

A prover with a non-regular syndrome solution builds every commitment honestly. The verifier's residual is then EΔ² + e1Δ + e0, with E ≠ 0 and every coefficient known to the prover. Setting ã1 = E(z1 + z2) + e1 and ã0 = E·z1z2 + e0 makes the residual vanish at two admissible values z1 and z2. ã1 and ã0 are absorbed before the counter (`voleith_impl.c:228–247`), so each counter value costs one hash call and succeeds with probability 2^(1−λ). Choosing new roots gives fresh counter values. Theorem 8.2 (p. 73) states this error as ε3 = 2/2^λ, while §5.1 (p. 52) requires 2^λ expected work for such a forgery.

The expected cost is 2^255, 2^383 and 2^511 calls, one bit below the 256-, 384- and 512-bit levels. Exhaustive search over a λ-bit key also averages 2^(λ−1) trials, but within any budget well below 2^λ calls this forger succeeds about twice as often. The 160-bit sets need about 2^159 calls. That is above their 128-bit NGCC target (addition specification, Table 24) and one bit below the 160-bit level of §5.2.

Fix: require log2 d = 1 more zero bit of a longer chall3, outside Δ; raising w_grind within λ bits does not change the per-call probability.

### Reproducing

```sh
sh sign-21/reproduce_chall3_degree.sh
```

The script checks the cited lines in all 16 trees. For each reference set it links the shipped decoder and field arithmetic and counts the decoded and zero-checked chall3 bits. It then plants two roots in a random degree-2 residual: both are accepted, no random admissible Δ is, and a degree-1 control accepts one value. An exact GF(2^14) model compares the grind with a 14-bit key search. The script takes about 20 seconds.

## sign-21-10: Section 8.2–8.3 proofs fail on GameUP, GameMH, CoinHash, grinding and programmed forgeries, and cap printed ROM EUF-KO at λ/2 bits

Severity: High
Status: Proof gap
Layer: Design
Affected: All eight ReSolveD-α parameter sets in sign-21-spec.pdf §8.2–§8.3 (ReSolveD-α-{160,256,384,512}{s,f})
Discovery: Moderate
Exploitation: Proof gap independent of sign-21-4 (holds even if AdvTCCR = 0), with no new forgery or key-recovery attack shown from these reductions alone. Lemma 8.10's GameUP proof is refuted by an explicit stage-2 distinguisher with advantage (N_0 - 1)/N_0 >= 127/128 (99.22%–99.98%) on Eq. (35) and an unreversed G_5 on Eq. (38); as printed, Theorem 8.5/8.7's Q_sig^2/2^lambda = 1 is vacuous at Q_sig = 2^80 on ReSolveD-α-160s/f (and 2^-32 at 2^64), Theorem 8.6's Q_{FSHash_3}^2/2^lambda caps classical ROM EUF-KO at lambda/2 bits (80/128/192/256 bits) across all eight sets even at Q_sig = 0, and Theorems 8.4/8.6 print a constant 2^-9.58..2^-8.58 floor from writing lambda instead of 2^lambda
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (ReSolveD-α specification/code audit and bound evaluation, applying the FAEST proof analysis from Anthropic's crypto-notes)
Date: 2026-12-22

Sections 8.2–8.3 of `sign-21-spec.pdf` (132 pages, where physical and printed page numbers coincide; parameter targets in `sign-21-addition-spec.pdf` Table 24, physical p. 1 / printed p. 133) adapt FAEST's QROM/QICM and ROM/ICM security proofs to ReSolveD-α. Applying the FAEST proof analysis from [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/faest-v3-security/tex/spec-issues.tex) together with a direct audit of the printed ReSolveD-α bounds exposes five independent proof failures across all eight parameter sets. Every gap below is **completely independent of `sign-21-4`** (Theorem 8.13's quantum TCCR `O(D/2^(λ-n))` term on p. 114) and persists even if `AdvTCCR = 0` and `ε_SR = 0`; the `CoinHash` failure is likewise distinct from `sign-21-3` (optional deterministic cross-profile S/F key reuse). These are reduction and printed-bound failures only—no new signature forgery or signing-key recovery attack is demonstrated from them.

1. **Broken `GameUP` reduction (FAEST I8 analogue — Def. 8.3 p. 85, Fig. 9 p. 86, Lem. 8.10 pp. 85–89, Eqs. (33)–(38); Thm. 8.5 `G_2` pp. 92–93, Eqs. (44)–(45)).**
   `GameUP` (Fig. 9, line 7) passes the full output `c = (com, decom, (c_α)_{α∈[1,τ)}, u, V)` of `VOLE.Commit` (§4.3.3, p. 31) to the stage-2 adversary `A`, which Theorem 8.5's `G_2` (p. 93, step 3) requires in order to complete the `(i+1)`-th signature. In Lemma 8.10, `G_1` (pp. 86–87, Eq. (34)) replaces `seed_0^0` and the at most `h` off-path nodes adjacent to path `0^h` with uniform values in `{0,1}^λ` while keeping the real leaf commitment `com_0^0 = LeafHash(seed_0^0, iv).com`, and `G_2` (pp. 87–88, Eq. (35)) replaces `com_0^0` by an independent uniform string in `{0,1}^{2λ}`. First, the reduction `A_PRG` (p. 87, step 3) is given only the PRG challenge `y` for `com_0^0` and lacks `seed_0^0`, so it cannot construct `decom`, `u`, `V`, or `(c_α)` to form `c`. Second, an explicit 1-query stage-2 distinguisher `A_UP` (matching Thm. 8.5 `G_2`'s own signing path) runs `BAVC.Open(decom, I, iv)` and opens `seed_0^0` whenever `Δ_0 ≠ 0`. Across the eight submitted parameter sets (`instances.c:33–37`, `bavc.h:29–33`), `N_0 = 2^k` if `0 < τ_1` else `2^(k-1)` gives exact `N_0 ∈ {128, 256, 2048, 4096}` (`2048` for 160s/384s/512s, `4096` for 256s, `256` for 160f/256f/384f, `128` for 512f), so `seed_0^0` is opened with probability `(N_0 - 1)/N_0 ∈ [127/128, 4095/4096]` (`99.22%–99.98%`) for random `Δ_0` (and probability 1 if `A_UP` picks `Δ_0 ≠ 0` directly), distinguishing `G_1` from `G_2` via `LeafHash(seed_0^0, iv).com ≠ com_0^0` (equivalently `BAVC.Verify` rejecting `com`) and refuting Eq. (35). Furthermore, `G_5` (p. 89, Eq. (38)) equates `Pr[G_5 = 1] = Pr[GameUP^1 = 1]` directly after `G_3` (random `com`) and `G_4` (binary measurement) without reversing `G_3 → G_0` back to a consistent `VOLE.Commit` output; because `G_5` hands `A` an inconsistent `(com, decom)` while `GameUP^1` hands `A` a real `c`, the same distinguisher refutes Eq. (38) with advantage at least `(N_0 - 1)/N_0` (`99.22%–99.98%`, and `1 - 2^(-2λ)` for any `Δ_0`).

2. **Broken `GameMH` reduction (FAEST I2 analogue — Fig. 10 p. 90, Lem. 8.11 pp. 90–91, Eqs. (39)–(41)).**
   In `GameMH^1` (Fig. 10, lines 7–9, p. 90), only `((c_α^i)_{α∈[1,τ)}, u^i)` are replaced by uniform values, leaving `com^i` and `decom_{I^i}^i` (which explicitly carries all `τ` punctured leaf commitments `com_{Δ_α^i}^α` in the clear, §4.4.2 p. 36, `bavc.c:186–190`) real outputs of `VOLE.Commit` and `BAVC.Open`. Yet Lemma 8.11's `G_1`/`G_2` (p. 91) replace the punctured leaf seeds (and tree off-path nodes) and every punctured leaf commitment `com_{Δ_α}^α` inside `decom_I` and `com` with uniform strings, and Eq. (41) falsely sets `Pr[G_2 = 1] = Pr[GameMH^1 = 1]` without reversing `G_2 → G_0` on `(com, decom_I)`. The distributions differ: every real `com_{Δ_α}^α` lies in the `≤ 2^λ`-element image of `LeafHash(·, iv)` inside `{0,1}^{2λ}`, and even with zero oracle queries, for `λ ∈ {160, 256, 512}` where `LeafHash` uses block-cipher CTR mode (§4.4.7 p. 39, §4.9.9 p. 51, `prg.c:23–74,97–119`, `enc.c:446–454`), the `2`, `4`, and `4` full `n_b`-bit blocks (`n_b = 128` for AES-192/AES-256; `n_b = 256` for SHACAL-2) are permutation outputs on distinct counters and **never collide** in `GameMH^1`, whereas in `G_2` a uniform `2λ`-bit `com_{Δ_α}^α` suffers a full-block collision with probability `2^-128` (`λ = 160`), `≈ 6·2^-128` (`λ = 256`), and `≈ 6·2^-256` (`λ = 512`) per punctured leaf (and `λ = 384` uses Davies-Meyer TCCR-mode PRG rather than pure CTR, while still having `≥ 1 - 2^-384` image-density separation).

3. **Broken `CoinHash` hop (FAEST I13 analogue — Thm. 8.5 oracle list p. 91 & `G_1` p. 92, Eq. (43)).**
   Theorem 8.5 lists `CoinHash` with `Q_CoinHash` quantum queries (p. 91), yet `G_1` (Eq. (43)) replaces `(r, iv) := CoinHash(sk, μ, ρ)` by fresh uniform `(r, iv)` while charging only `Q_sig^2 / 2^λ` from pairwise `ρ`-collisions—completely omitting `Q_CoinHash` (unlike classical Thm. 8.7 p. 98, which includes `Q_sig·Q_CoinHash / 2^λ`) and omitting any argument preventing `A` from querying `CoinHash(sk, μ, ρ)`. Moreover, the specification explicitly permits optional deterministic signing `ρ = 0^λ` (§4.2.2 pp. 27–28, `ReSolveD-α.Sign` p. 28 line 7, §4.9.2 p. 48), and EUF-CMA (Def. 3.13 / Fig. 3, pp. 18–19) allows repeated `OSig_sk` queries on the same message `msg`. Under `ρ = 0^λ`, two `OSig_sk(msg)` queries produce identical `(r, iv)` and byte-identical signatures in `G_0` with probability 1, whereas in `G_1` independent uniform `(r, iv) ∈ {0,1}^λ × {0,1}^120` coincide with probability `2^-(λ+120)` (and `iv` alone matches with probability `2^-120`), refuting Eq. (43) with advantage `1 - 2^-(λ+120)` in single-profile EUF-CMA.

4. **Broken grinding reprogramming (FAEST I5 — Thm. 8.5 `G_4` pp. 94–95 Eq. (47), Lem. 8.9 & Fig. 8 p. 85) and omitted programmed-point forgery analysis (FAEST I4 — Thm. 8.5 `G_8` p. 96 Eq. (51)).**
   `ReSolveD-α.Sign` (p. 28, lines 20–30; `voleith_impl.c:364–384`) increments `ctr = 0, 1, ...` and queries `FSHash_3(chall_2, ã_1, ã_0, ctr)` repeatedly until both `chall_3[λ - w_grind, λ) = 0^{w_grind}` (`w_grind ∈ {6, 8, 9, 10, 12}`, expected `≥ 2^{w_grind} ∈ [64, 4096]` trials) and `BAVC.Open` does not abort (`≤ T_open` nodes). Yet `G_4` (pp. 94–95, Eq. (47)) applies Lemma 8.9's single-point `GameRP` (Fig. 8, p. 85) with `R = Q_sig` and `Q_{FSHash_3} + Q_sig` queries—reprogramming only one fixed `(chall_2, ã_1, ã_0, ctr)` per signature to an unconstrained uniform `chall_3`, omitting all rejected grinding counters `ctr' < ctr*`, the multi-counter reprogramming multiplicity (`≥ 2^{w_grind}·Q_sig` in expectation, unbounded without a retry cap), and the rejection-sampled distribution later assumed in `G_5` (p. 95); classical Thm. 8.7 (p. 98) similarly omits the grinding factor. At the end of Theorem 8.5, `G_8` (p. 96, Eq. (51)) equates `Pr[G_7 = 1] = Pr[G_8 = 1] = AdvEUFKO^{O, ReSolveD-α}_A(Q_O)` in one sentence without bounding the probability that `A`'s forgery `(msg*, σ*)` (`msg* ∉ M`) hits a reprogrammed point of `FSHash_1`, `FSHash_2`, or `FSHash_3` (where `G_8`'s verifier uses reprogrammed oracles while `GameEUFKO`'s verifier uses unprogrammed `O`) and without adding the simulator's oracle queries to `Q_O` or justifying classical overlays on quantum random oracles; classical Thm. 8.7 (p. 98) makes the same omission.

5. **Vacuous and capped printed bounds, and constant modulo-6 floor (Def. 3.13 pp. 18–19; Thm. 8.4 p. 80 & `G_2` Eq. (25) p. 81; Thm. 8.5 p. 92; Thm. 8.6 pp. 96–97; Thm. 8.7 p. 98).**
   Neither Def. 3.13 nor Theorems 8.5 and 8.7 restricts `Q_sig` to `2^64`: at `Q_sig = 2^80`, the printed `Q_sig^2 / 2^λ` term in Theorem 8.5 (and `Q_sig(Q_sig + Q_CoinHash)/2^λ` in Theorem 8.7) equals `2^160 / 2^160 = 1` (vacuous) on `ReSolveD-α-160s/f`, and remains `2^-32` even at `Q_sig = 2^64` (against 80-bit quantum / 128-bit classical NGCC targets in `sign-21-addition-spec.pdf`, Table 24, phys p. 1 / printed p. 133). Even with **zero signing queries (`Q_sig = 0`)**, classical ROM EUF-KO **Theorem 8.6** (pp. 96–97, inherited by Theorem 8.7) prints `+ Q_{FSHash_3}^2 / 2^λ`, capping the classical ROM bound at **`λ/2` bits (`80`, `128`, `192`, `256` bits)** across all eight parameter sets—`48`, `128`, `192`, and `256` bits below the NGCC classical targets (`128`, `256`, `384`, `512` bits). In addition, **Theorem 8.4** (p. 80), its `G_2` step **Eq. (25)** (p. 81), and **Theorem 8.6** (p. 97) print the `RSD.SampleNoise` (§4.5.2, p. 40; `rsd.c:30–45`) modulo-`ℓ_bs` (`ℓ_bs = 6`) statistical distance term as `(⌊λ/ℓ_bs⌋ + 1)/λ - 1/ℓ_bs`—writing the bit length `λ` instead of the domain size `2^λ` and omitting the `w`-block factor (and per-block TVD `4/(3·2^λ)`). As printed, this imposes a query-independent constant floor even at `Q = Q_sig = 0`: `1/480 ≈ 2^-8.91` (`λ = 160`), `1/768 ≈ 2^-9.58` (`λ = 256`), `1/384 ≈ 2^-8.58` (`λ = 384`), and `1/768 ≈ 2^-9.58` (`λ = 512`). By contrast, unlike FAEST's AES/EM proofs and Lynxer's `sign-14-11`, ReSolveD-α is **unaffected by FAEST I10**: its RSD one-way function is naturally lossy (§5.2 Eq. (7), p. 52: `ℓ_bs^w ≤ 2^(m-k)`), giving a finite lossy-key factor `(1 - 6^w / 2^(m-k))^-1 ∈ [1.156, 1.347]` across all eight sets (`1.188`, `1.184`, `1.347`, `1.156` at `λ = 160, 256, 384, 512`).

### Reproducing

```sh
python3 sign-21/reproduce_faest_proof_gaps.py
```

The standalone pure-Python script reads `parameters.h`, `instances.c`, `bavc.h`, `bavc.c`, `prg.c`, `enc.c`, `rsd.c`, and `voleith_impl.c` directly across all eight reference trees under `sign-21/Implementations/` (with no dependency on specification PDFs and zero writes). It verifies exact `N_0` and `(N_0 - 1)/N_0 ≥ 127/128` (`99.22%–99.98%`) with a scaled `GameUP` distinguisher witness, checks the `GameMH` CTR-mode block non-collision invariant with a scaled witness, verifies `Q_sig^2 / 2^λ = 1` at `Q_sig = 2^80` (`2^-32` at `2^64`) on `160s/f`, checks Theorem 8.6's classical ROM `λ/2`-bit cap (`80/128/192/256` bits), evaluates the printed `(⌊λ/6⌋ + 1)/λ - 1/6` constant floor (`2^-9.58` to `2^-8.58`) alongside the corrected `w·4/(3·2^λ)` bound, and confirms the RSD lossiness factor `(1 - 6^w/2^(m-k))^-1 ∈ [1.156, 1.347]`. It certifies proof gaps rather than a signature attack.
