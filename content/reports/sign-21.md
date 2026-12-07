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
Follow-up source: [ReSolveD-α team's acknowledgment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/WI3PDQ3FGAT6H7TSKV4STFL5X6WCZEQF/), [initial confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GEDCFLSHBQTVSIW5K7ACXWGY7GKOXASI/), and [gate-count response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LENFP6BEMJ3FLXKLKGXM4GGTCAC4IAKU/); [Xiong and Wang's reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PIHDF2YFZDOURZJXDI5USKT6KPGTAFC2/)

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

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PH6Q6UHS7YJAN3RHER7YWUNXOHOZYIFF/) proposes adding a node-index/instance tweak to TCCR and the leaf PRG, or increasing `lambda` by `ceil(log2(T_open)) + 1` bits and removing the single-target claim. The [team response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GEDCFLSHBQTVSIW5K7ACXWGY7GKOXASI/) proposes node-index tweaks as in FAEST v2. This section records those proposals without evaluating them.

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
Follow-up source: [Xiong and Wang's clarification](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TU4TWGKTQ46F5HCMMRX25XMKVQG7JPEX/)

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
FAEST v2. This section records the proposal without evaluating it.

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
Follow-up source: [GitHub issue #144](https://github.com/ngcc-dev/ngcc-harness/issues/144)

`enc()` keeps the last expanded AES-192, AES-256 or Rijndael-256 key schedule and its key in four function-static variables and expands a new schedule only when the key differs (`enc.c:559–583`). The PRG and TCCR calls of the BAVC tree, the leaf commitments and the VOLE expansion go through it (`prg.c:42,47`, `tccr.c:43`), and so does the noise sampling of the RSD one-way function (`rsd.c:42`), which key generation and signing both run (`SIG_AlgorithmInstance.c:58,91`). Nothing locks the cache, so between one call's check or expansion and its encryption another thread can install a different schedule. The 512-bit sets return through SHACAL-2 first (`enc.c:554–557`).

With the Makefile flags (GCC 15.2, `-O3 -march=native`, pseudo-XOF) and the ICCS DRBG serialised, one thread signing while another verified an honest signature under a different key gave invalid ReSolveD-alpha-160f signatures in 6/6 to 20/20 runs and rejected 7/7 to 22/22 verifications; -256f gave 4/4 and 3/3. Key generation next to a verification returned success for key pairs that could never sign for their public key in 4/6 to 10/10 cases at -160f and 5/5 at -256f. While three threads verified honest signatures, a fourth rejected all 360 forged inputs under pk_A (one-bit-altered message, one-bit-altered signature, another key's signature). One thread and a thread-local cache gave no failures.

The ICCS API does not promise thread safety, and the single-threaded security game is unaffected.

Fix: Keep the expanded key schedule in per-call storage and clear it after use.

### Reproducing

```sh
sh sign-21/reproduce_thread_race.sh
```

The witness checks the cache in all eight reference trees and builds ReSolveD-alpha-160f with the Makefile flags and the DRBG serialised. It runs signing and key generation next to verification, with single-thread and thread-local-cache controls, then counts forged inputs accepted during concurrent verification. It takes about 50 seconds.
