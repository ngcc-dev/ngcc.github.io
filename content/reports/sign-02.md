<!-- synchronized report: sign-02/report.md -->
Candidate: BiT
Family: Lattice-based
Archive: [BiT.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/BiT.zip) (SHA-256: `698fbe834279a4100a66c20f3e0b634c738e1150936acf74b55efc6db6975e8d`)

## sign-02-1: A 512-bit unsalted message representative caps forgery security at 256 bits

Severity: Critical
Status: Confirmed
Layer: Design
Affected: BiT-512 specification, reference and optimized implementations
Discovery: Trivial
Exploitation: Approximately 2^256 hash evaluations
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [BiT team's 2026-10-12 PKC Forum update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ONSUXJ3MD4PYXHBRPIVGKBXW5CZ7ONIT/)

BiT-512 claims 512-bit classical security and normatively computes the message representative `mu = H(tr || M)` as a 512-bit value. This fixed unsalted representative has only 256 bits of generic collision resistance.

After finding distinct messages with the same `mu`, an attacker requests a signature on one and transfers it unchanged to the other. Later signing randomness cannot distinguish the already-colliding messages. The reference implementation uses the same 64-byte representative.

This is a specification-level design break of the advertised 512-bit classical EUF-CMA level. It is a generic `2^256` security ceiling, not a computation performed by the harness.

### Proposed fixes

The team reports revising BiT-512 to bind the message and its encoded length directly into the Fiat–Shamir challenge, instead of a fixed-length prehash. It points to [revised materials](https://light-lattice.org/bit/). This proposal is recorded without evaluating the revision.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-02-1
```

The check verifies the normative BiT-512 construction on physical PDF pages 18 and 33–34 and the 64-byte source constant.

## sign-02-2: A shared bimodal sign leaks equivalent BiT-128 and BiT-256 signing keys

Severity: Critical
Status: Confirmed
Layer: Design
Affected: BiT-128 and BiT-256 (Confirmed) and BiT-512 (Probable scope extension, leakage measured but no key recovered); reference and AVX2 implementations
Discovery: Non-trivial
Exploitation: Equivalent-key recovery from 200,000 public BiT-128 signatures and 1,200,000 BiT-256 signatures, each followed by a fresh-message forgery accepted by the unmodified verifier; changed-message controls reject; about 2 million signatures are estimated at BiT-512
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance; extension to BiT-256 and BiT-512 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; BiT-256 recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25
Original source: [Feussner's pqc-forum post and attached analysis](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/84_EKMOtk_M/m/ZNMqLQ07BAAJ)
Follow-up source: [BiT team's 2026-10-12 PKC Forum update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ONSUXJ3MD4PYXHBRPIVGKBXW5CZ7ONIT/) and [GitHub issue #180](https://github.com/ngcc-dev/ngcc-harness/issues/180)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-29 revision, §8](https://eprint.iacr.org/archive/2026/2232/1790653241.pdf)

BiT uses one hidden sign for the entire response, but its rejection rule corrects each coefficient against a *scalar* mixture. The joint response remains a mixture of two product distributions and retains secret-dependent cross-coordinate correlations even when the individual marginals have the intended distribution. The response to the known constant component gives an observation of the common sign, allowing the remaining response components to reveal the signing secret statistically. Figures 2 and 4 specify a single sign bit per signature with coefficientwise rejection; §3.1.3’s assertion that “z is independent of b” fails for the joint response. The reference source has the same pattern (`sign.c:134–153`, `sample.c:124–259`). The mechanism does not depend on a hash weakness.

The released public-transcript attack streams 200,000 signatures from an ordinary signing oracle, statistically recovers a candidate key, repairs low-confidence coefficients by a public search when the candidate fails the compressed public-key relation (in our run, 1,596 candidates over 24 search bits), completes an equivalent key that satisfies the relation, and produces a fresh-message signature accepted by the unmodified BiT-128 verifier. A changed-message control rejects. We reproduced its fixed key-0 experiment in 164 CPU-seconds on a single-threaded `Intel Core Processor (Broadwell, IBRS)` validation VM; the attack never reads or compares the generated secret key. This upgrades the finding from Probable to Confirmed. The authors report three of four fixed keys succeeding at 200,000 signatures and the fourth at 250,000; no success-rate claim beyond those experiments is made.

Follow-up analysis: the [BiT team's 2026-09-29 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/74QWBAYF4KZYN5HDHM2ROENQUDVWAUGT/) confirms this shared-sign issue and says that the distinct compressed-public-key leakage reported for CS also applies to the earlier BiT version. No BiT-specific derivation, transcript, or witness for that second route accompanied the response. Since the confirmed shared-sign route already yields equivalent-key recovery and forgery, the additional statement is retained as follow-up evidence rather than assigned a separate vulnerability ID.

Extended on 2026-12-11: BiT-256 and BiT-512 have the same construction. One sign per attempt (`sign.c:136`; `:135` at BiT-512) negates the whole {0,1} challenge (`sign.c:141`/`:140`, `poly.c:181`/`:176`), and `reject_sample_coeffs` decides each coefficient from |z| and |c·s0| alone (`sample.c:114`/`:100`). The AVX2 trees draw the sign at the same `sign.c` lines, build the challenge at `poly.c:294`/`:283` and reject coefficientwise in `reject_sample_coeffs_pool` (`sample.c:158`/`:154`), and they give byte-identical statistics. From public signatures, the posterior of the sign given z_{1,0} on the challenge support weights the score sign(z)/(γ1 − |z| + 6 or 9) of z_{1,1..3}. The y_0 proposal is triangular, and |z_{1,0,i}| = 15 fixes the sign in 37% of BiT-256 and 59% of BiT-512 signatures. Correlating with c(x^−1) and dividing by the public E[c(x)c(x^−1)] estimates s0 up to scale; from its measured per-signature noise, rounding every coefficient needs about 2^20.7 and 2^21.5 signatures. At BiT-256, 1,200,000 ordinary signatures, half from each tree, left 5 wrong coefficients, all among the 8 least confident. Flipping candidates among the 24 least confident against A_0 s0 − γ_B b_1 = b_0 − e found them after 142 tries; the completed key's fresh-message signature verified, and a changed message was rejected. 1,000,000 signatures left 7 errors, and the search failed. BiT-512 was not run; at the BiT-256 ratio it needs about 2 million signatures. All counts are far below the 2^64 signatures per key.

### Proposed fixes

The team reports replacing coefficientwise rejection with a parabolic rejection sampler over the full response vector, and transmitting the complete public key instead of compressing it. It presents these as responses to the shared-sign and compression routes, respectively. The revision is recorded without evaluation. The team's [page for the revised scheme](https://light-lattice.org/bit/), read on 2026-11-23, names it "BiT: Bimodal Parabolic distribution based lattice signatures" and describes parabolic masking vectors and a separately parameterized parabolic target distribution. It also lists public-key compression and signature hints among the scheme's features. The page links a revised [specification, v2.1](https://light-lattice.org/bit/specifications/20261106/BiT-20261106.pdf) (2026-11-06), with new parameter sets, sizes and timings; it was read but not evaluated.

### Reproducing

```sh
sign-02/reproduce_bimodal_key_recovery.sh
```

The wrapper downloads and hash-checks both Feussner's [attack package at commit `91f2ddf`](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/91f2ddf0590a24ad39afc2ce2ee4f2627ec54726/BiT) and the official BiT submission archive. It runs the fixed 200,000-signature key-0 experiment and requires equivalent-key recovery, fresh-message acceptance and changed-message rejection.

```sh
sh sign-02/reproduce_bimodal_higher_sets.sh
NGCC_LONG=1 sh sign-02/reproduce_bimodal_higher_sets.sh
```

The second script checks the cited lines in the four higher-level trees. At BiT-256 and BiT-512 it requires the leak statistic at Z > 8, the reporter's statistic at Z > 5, a random-sign control at |Z| ≤ 3.5, byte-identical AVX2 statistics, and the public completion of the signer's own s0 into an accepted forgery, with a one-coefficient wrong-s0 control (about 80 seconds). `NGCC_LONG=1` runs the public BiT-256 recovery from 1,400,000 signatures in two processes, in about 16 minutes.

## sign-02-3: Mask-seed collisions and an offline mask-seed search recover an equivalent BiT signing key

Severity: Critical
Status: Probable
Layer: Design
Affected: BiT-128, BiT-256 and BiT-512 specification, reference and AVX2 implementations; seed collisions apply to BiT-128, while an offline search of the κ-bit seed against 2^80 signatures costs about 2^50.5, 2^176.9 and 2^433.6 trials at the three levels (estimated)
Discovery: Moderate
Exploitation: About 2^65.3 BiT-128 signatures contain a usable seed collision with probability 1/2 (0.10 at 2^64); sorting the public commitments finds it, and it gives an equivalent key in about 2^66 time and memory. With 2^80 stored signatures, enumerating the κ-bit seed against the public y_0 candidates gives s0 from a single signature in about 2^50.5, 2^176.9 and 2^433.6 trials at the three levels, with a table of 2^81 entries. Both attacks ran end to end with reduced-width seeds (16 and 24 bits for collisions at BiT-128; 12 and 16 bits for the search at all three levels), including an accepted fresh-message forgery, but not at full size
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Figure 5 (physical p. 19) derives all signing masks from `seed_y ∈ {0,1}^κ := XOF(ρ′ || rnd || µ)`, with κ = 128 for BiT-128. The reference code squeezes `BIT_SEEDBYTES = 16` bytes (32 and 64 at BiT-256 and BiT-512) (`sign.c:99–103`, `params.h:47`), and every mask and rejection coin of a signing call is then expanded from `(seed_y, nonce_y)` (`sample.c:20–25`); the AVX2 tree is the same (`sign.c:101–102`). Two signing calls on different messages that draw the same `seed_y` therefore draw the same sequence of masks `y`, and they return the same `y` whenever their rejection histories coincide. The bimodal sign bit `b` comes separately from the DRBG.

For such a pair, `z_{1,0} = y_0 + (−1)^b c` and `z_{1,1} = y_1 + (−1)^b s_0 c` (`sign.c:148–151`) give `d_0 = z_{1,0} − z′_{1,0} = (−1)^b c − (−1)^{b′} c′` and `z_{1,1} − z′_{1,1} = s_0 · d_0` exactly in `Z_q[X]/(X^n+1)`. A negacyclic linear solve gives `s_0`, and the remaining key material `(e′, b_0′)` follows from the public relation `A_0 s_0 − γ_B b_1 = b_0 − e`. The result is an equivalent signing key. The pairs are found from public data alone: equal `y` gives an equal verifier commitment `w′` (`sign.c:260–262`), so sorting signatures by `w′` finds them.

About 0.22 of seed collisions are usable (112 completed keys from 512 expected collisions, measured in the reduced-width build). Among Q signatures the expected number of usable pairs is therefore about `0.22 · Q²/2^129`. This gives about 10.3% attack success at the mandatory `2^64` signatures per key, 50% success at about `2^65.33` signatures, one expected usable pair at about `2^65.60`, and about `2^28.8` usable pairs at the `2^80` signing-query budget. Sorting the commitments costs about `2^66` time and memory. Theorem 2 (physical p. 24) treats `y` as fresh per signature; its loss term contains no `q_S² · 2^−κ` term for repeated mask seeds. The result is equivalent-key recovery and universal forgery against BiT-128 below its 128-bit EUF-CMA and SUF-CMA target.

The experiment changes only the width of `seed_y`. With 16 bits kept, 8,192 ordinary signatures on distinct messages gave 112 public commitment matches, and all 112 completed equivalent keys. The recovered `s_0` equalled the oracle key, and a fresh-message signature made with the equivalent key was accepted by the unmodified verifier. The shipped 128-bit build produced no match on the same key and DRBG stream, a non-matching pair fails completion, and the changed-message control rejects. The `2^64`-scale collision search itself was not run, so the status is Probable. The equivalent key has a short `e′` consistent with the public key, not the original `e`, but the signatures it produces verify.

Extended on 2026-12-06: the κ-bit seed can also be searched offline, at every level. A call accepted at its first attempt uses y = ExpandMask(seed_y, 0) (Fig. 5 lines 5 and 8; `sign.c:105–106`, `polyvec.c:151–160`) and publishes z_{1,0} = y_0 + (−1)^b c (line 14; `sign.c:143–148`). The challenge c is public and b is a DRBG bit (`sign.c:133–139`), so the attacker stores both candidates z_{1,0} ∓ c of each signature, enumerates seeds, expands y_0 at nonce 0 (one XOF call) and looks it up; y_0 carries about 950, 2,400 and 4,800 bits, so false hits do not occur. A hit fixes the seed and b, and expanding y_1 gives s0 = (z_{1,1} − y_1)/((−1)^b c) in R_q from that single signature; the key is completed as above. With the unmodified code, a share p1 = 0.175, 0.533 and 0.334 of signing calls was accepted at the first attempt (6,983 of 40,000, 21,306 of 40,000 and 6,684 of 20,000), so Q stored signatures need about 2^κ/(p1·Q) trials: 2^50.5, 2^176.9 and 2^433.6 at Q = 2^80, with a table of 2^81 entries, and 2^66.5, 2^192.9 and 2^449.6 at the 2^64 per-key limit, each below its level. With seed_y cut to 12 bits, enumerating all seeds against 256 signatures found exactly the first-attempt signatures (44, 144 and 97); each gave the key's s0, and the equivalent key's fresh-message signature verified, at all three levels. Theorem 2's games sample y directly (physical p. 25), so its bound has no term for seeds guessed offline.

Fix: Derive seed_y with at least κ + 80 bits (for example 2κ), so that within 2^80 signatures neither a collision nor an offline search of the seed reaches the level.

### Reproducing

```sh
sh sign-02/reproduce_seed_collision.sh
NGCC_LONG=1 sh sign-02/reproduce_seed_collision.sh
sh sign-02/reproduce_seed_search.sh
```

The script copies the BiT-128 reference tree to a temporary directory, inserts the seed truncation directly after `seed_y` is squeezed, builds a 16-bit and an unmodified variant, and runs the public collision search, completion and forgery on 8,192 signatures each (about 25 seconds). It requires every match to complete an equivalent key, the forgery to verify, the changed message and a non-matching pair to reject, and the full-width control to find no match. `NGCC_LONG=1` uses 24 bits and 65,536 signatures (about 2.5 minutes). The third script checks the cited lines in all six trees and builds each reference set from the unmodified sources with two link-time wrappers: one counts signing attempts to measure p1, and in the search run the other cuts the squeezed seed_y to 12 bits. From public data it enumerates all 2^12 seeds against 256 signatures and requires exactly the first-attempt signatures to be found, each to give the key's s0, and the equivalent key's fresh-message signature to verify while a changed message is rejected; a full-width control finds nothing. It takes about 30 seconds; `NGCC_LONG=1` uses 16 bits and 2,048 signatures (about 70 seconds).

## sign-02-4: BiT-512 hint bytes have several accepted encodings

Severity: High
Status: Confirmed
Layer: Implementation
Affected: BiT-512 reference and AVX2 implementations; BiT-128 and BiT-256 pack hints differently and were not checked for this
Discovery: Moderate
Exploitation: From one signature, byte-distinct signatures on the same message that the verifier accepts; no new message is signed and no key is recovered
Credit: Xifeng Jin (CertiK), with AI assistance
Date: 2026-11-16
Original source: [Jin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/F4GNQLORBJWXMMKZWFGTLOT7GRTRKXYI/)

Each BiT-512 hint polynomial has 1,024 ternary coefficients, packed five per byte as a base-3 number (`packing.c:104–125`, `params.h:53–58`). 1,024 is not a multiple of five, so the last of the 205 bytes holds four coefficients and an unused fifth digit, which the packer sets to 1. The unpacker stops at coefficient 1,024 without examining that digit (`packing.c:127–162`), and the verifier does not compare the decoded signature with a canonical re-encoding (`sign.c:234–269`). Any of the three values of the unused digit therefore gives the same signature. Complete groups have a second alias: a byte holds five base-3 digits, values up to 242, and the unpacker discards the quotient left after five divisions, so bytes 243–255 decode like 0–12.

With the archived reference code, we rewrote the last hint byte of each of the three hint polynomials with each value of its unused digit. All nine verified for the signed message, and six differ from the original signature. Adding 243 to a complete-group byte of value at most 12 also verified. Every variant was rejected for a different message. The AVX2 source has the same packer and unpacker.

The specification claims strong unforgeability (SUF-CMA, §5.1, Theorem 2, p. 23), which a second accepted encoding of a queried signature contradicts.

### Reproducing

```sh
sh sign-02/reproduce_hint_aliases.sh
```

The witness checks the packer and unpacker in the reference and AVX2 trees, signs one message with the reference build, and requires the nine final-byte variants and one complete-group alias to verify for that message, six of them byte-distinct, and every variant to be rejected for another message.

## sign-02-5: A failed digest allocation leaves the previous digest in the verifier

Severity: High
Status: Confirmed
Layer: Implementation
Affected: BiT-128, -256 and -512; reference and AVX2 implementations (identical by source; the witness runs the reference)
Discovery: Moderate
Exploitation: If a digest allocation fails after an earlier verification in the same process, a signature on the earlier message verifies for a new message; at BiT-128 only messages longer than 4,064 bytes allocate
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; challenge-hash route by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5V3E3JF4EVSU3KCFBH6HKUBRXNDSQI6O/)

Verification hashes `tr ‖ m` into a message digest and later recomputes the challenge from it (Fig. 5, physical p. 19, Verify lines 4 and 8). In BiT-128, `crypto_sign_verify` declares `message_hash` on the stack without initialising it (`sign.c:223`) and fills it with the `void` helper `bit_h256_2` (`:250`). Inputs over 4,096 bytes are copied into `malloc(total)`, and the helper returns without writing when that allocation fails (`symmetric.c:50–51`). BiT-256 and -512 use `bit_h512_2`, which returns the same way (`symmetric.c:88–89`) and also casts the `pseudohash` status to `void` on both paths (`:92,97`); `pseudohash` returns before writing when its own copies fail. The recomputed challenge, `bit_h512(c_prime, …)` (`sign.c:265`), discards the same status.

With the reference code at all three levels, a signature on message A was accepted for a different message B when the targeted allocation failed during the verification of B, immediately after verifying A in the same process. Without the failure, or with the stack scrubbed between the calls, B was rejected. The failing allocation can be the long-message copy (5,032 or 5,064 bytes for a 5,000-byte message) at every level, and at BiT-256 and -512 also the short-path copy (130 bytes for a 64-byte message) or the challenge hash's fixed 1,026- or 1,986-byte copy. BiT-128 hashes short messages with `sm3hash`, which does not allocate.

The long-message copy is sized by the message, so a long attacker-chosen message can make it fail under a memory limit. The candidate's defect is discarding the helpers' status and returning success. Demonstrated acceptance of a signature for a different message is High.

### Reproducing

```sh
sh sign-02/reproduce_stale_digest.sh
```

The witness checks the `void` helpers in all six trees, then builds each reference level with `malloc` wrapped so that exactly one allocation of the targeted size fails, and requires the signature on A to verify for B only in that case.

## sign-02-6: Failed allocations in the BiT XOF helpers make signing use stale masks and leak the signing key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: BiT-128, -256 and -512; reference and AVX2 implementations (identical by source; the witness runs the reference)
Discovery: Moderate
Exploitation: If one fixed-size allocation fails during signing, the call returns a valid signature whose masks come from a stale seed or a stale sampler buffer; s0 was recovered from public data, from one or two mask-seed failures, and each sampler failure gives a difference of two s0 polynomials; a failure in key generation returns a working key with two equal secret polynomials; no remote way to force the failure is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; sampler and key-generation paths by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-19
Follow-up source: [GitHub issue #129](https://github.com/ngcc-dev/ngcc-harness/issues/129)

Signing derives the mask seed `seed_y` from the secret seed, fresh randomness and the message digest (Fig. 5, physical p. 19, Sign line 7). In BiT-128 this is the `void` helper `bit_xof256_3` (`sign.c:99–100`), which casts the `pseudoXOF` status to `void` (`symmetric.c:127`); the other levels are the same. When `pseudoXOF`'s copy of its input fails (68, 132 or 196 bytes at the three levels), `temp_seed_y` keeps whatever its stack slot holds. A completed signing call ends with `secure_zero(temp_seed_y)` (`sign.c:200`), so the next faulty call at the same depth expands its masks from the all-zero seed.

With the reference code at all three levels, sixteen rounds of one ordinary signature followed by one faulty signature gave faulty signatures that verify. From the public key and the faulty signatures alone, s0 was recovered: from a single signature whose mask is the expansion of the all-zero seed (10 of 16 at BiT-128, 13 of 16 at BiT-256), and from pairs of faulty signatures with the same commitment at all three levels. Ordinary signatures gave neither.

Extended on 2026-12-06: the samplers have the same defect. `bit_xof256` and `bit_xof256_nonce` also cast the `pseudoXOF` status to `void` (`symmetric.c:73, 96`; the AVX2 `bit_xof256x4` discards four statuses, `BiT-128-avx2/symmetric.c:271–274`), and every sampler fills a stack buffer through them (`sample.c:24, 54, 97`; `poly.c:73, 77`). When the output allocation fails while `y1[j]` is sampled, the buffer still holds `y1[j−1]`, so the published response satisfies z1[1+j] − z1[j] = ±c·(s0[j] − s0[j−1]). Built with the Makefile flags, 4, 13 and 12 of 24 such signatures at BiT-128, -256 and -512 gave the exact difference from public data: those whose faulted attempt was the published one. Two of them fix s0 up to one polynomial; the lattice estimator puts the remaining rank-1 problem at about 2^65, 2^120 and 2^207, and lower once the coefficients fixed by the differences are removed. In key generation (`sign.c:42–43`) the same failure returned working keys with two equal secret polynomials, at 5 of 6 failure positions under GCC and 2 of 6 under Clang.

The failing allocations have fixed sizes and are not chosen by the attacker; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning a signature or key.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

Fix: Return the `pseudoXOF` status from `bit_xof256`, `bit_xof256_nonce`, `bit_xof256_3` and `bit_xof256x4`, propagate it through the samplers, and make key generation and signing fail and clear their outputs.

### Reproducing

```sh
sh sign-02/reproduce_stale_mask.sh
sh sign-02/reproduce_stale_sampler.sh
```

The first witness checks the `void` seed derivation in all six trees, wraps `malloc` to fail the derivation's copy once per faulty call, and requires the recovered s0 to equal the key's. The second builds each reference level with the Makefile flags and fails one y1-sampler or key-generation sampler allocation; it requires exact public s0 differences from faulted signatures and working keys with equal secret polynomials from faulted key generation, with clean unfaulted controls. It takes about 15 seconds.

## sign-02-7: BiT-256's 13-bit mask sampler truncates every `8i+4` coefficient of `y_2` to 12 bits and overlaps 7 bits with `8i+5`

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: BiT-256 reference and AVX2 implementations; BiT-128 and BiT-512 are unaffected
Discovery: Trivial
Exploitation: None demonstrated beyond `sign-02-2`; every BiT-256 signature loses 1,397.89 bits of `y_2` mask entropy, breaks the `RejectSample` target-independence assumption of Lemma 2 on 1/8 of `y_2` coordinates (TVD 0.3333 from target; secret-dependent TVD 2.005e-4 even without a shared sign), and halves the nonzero rate of public signature hints on every `8i+4` lane
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #332](https://github.com/ngcc-dev/ngcc-harness/issues/332)

Table 9 (physical p. 34) and Figure 5 line 8 (p. 19) specify BiT-256's `y_2` mask as three degree-512 polynomials drawn independently from the triangular distribution `T_{8192}` (`γ_{1,2} = 2^13`), defined as the difference of two uniform 13-bit integers (§1.2 footnote 4, p. 9). Figure 5 line 18 runs `RejectSample(z_2, 8192, e·c, 58)` (Figure 3, p. 13), and Lemma 2's Game 2 ⇝ Game 3 step (pp. 25, 27) claims `ε_3 = 0` on the premise that `RejectSample` maps the `T_{8192}` bimodal source exactly to the secret-independent target `T_{\hat{G}_{8192,58}}`.

In `Reference_Implementation/BiT-256/sample.c:45–87`, `poly_sample_triangular_13bit` unpacks eight 13-bit values per 13-byte (104-bit) half-chunk `lo[0..12]` (and `hi[0..12]`), but starts `a1` at `lo[2] >> 5` (bit 21) instead of `lo[1] >> 5` (bit 13). This completely skips bits 13–20 (8 bits per half-chunk, 3,072 XOF bits per signature) and shifts `a1..a3` eight bits forward. `a4 = (lo[7] >> 4) | (lo[8] << 4)` then reads only 12 bits (bits 60–71), permanently clearing bit 12 and confining every `y_2[8i+4]` coefficient (192 of 1,536 per signature) to `T_{4096}` (`[-4095, 4095]`). `a5 = (lo[8] >> 1) | (lo[9] << 7)` jumps back to bit 65 (`5·13`), re-reading bits 65–71 (`lo[8]` bits 1–7) already consumed as the top 7 bits of `a4`. Consequently `(y_2[8i+4] - 32·y_2[8i+5]) mod 4096 ∈ [-31, 31]` holds identically. The AVX2 tree (`BiT-256-avx2/sample.c:433–462`, `consts.c:827–830`) explicitly notes the non-contiguous scalar layout and deliberately reproduces both defects (`0x0FFF` lane-4 mask and repeated byte `8` in `unpack13_shuf`) to match the scalar KATs.

The pair `(y_2[8i+4], y_2[8i+5])` is a bijection onto `T_{128} × T_{32} × T_{64}`, reducing its joint entropy from 27.4427 to 20.1620 bits (1.0000 bit from truncation and 6.2807 bits of mutual information), or 1,397.89 bits lost per signature. In `check_reject_sample_z2` (`gamma1 = 8192`, `beta2 = 58`), every `|z_2[8i+4]| ≤ 4095 + 58 = 4153 < 8134 = fast_accept_hi`, so upper-tail rejection never runs and the `|z_2| < 58` ratio fails to cancel `T_{4096}`: the accepted `z_2[8i+4]` has statistical distance `0.3333` from `T_{\hat{G}_{8192,58}}` and retains secret dependence (`P_acc(|(ec)_j|=0) = 0.9999000` vs `P_acc(58) = 1.0000000`, `TVD = 2.005 × 10^-4`, vs `0` for `T_{8192}`).

Both unmodified BiT-256 trees gave bit-identical outputs over 32,000 blocks: `max|y_2[8i+4]| = 4064` with `0/32,000 ≥ 4096` (vs ~25% on all other lanes), `32,000/32,000` modular overlap (vs `510/32,000` on lanes 2–3), and complete invariance to flipping bits 13–20; a contiguous 13-bit control on the same XOF bytes reached `8136` (`7,983 ≥ 4096`) and `513/32,000` overlap. The defect is directly visible in public signatures: across 500 verifying BiT-256 signatures (REF and AVX2 identical), public hint `h` had `P(h ≠ 0) = 0.2592`, `P(|h| ≥ 2) = 0.00688` and `E[h^2] = 0.2801` on lane 4 vs `0.4864`, `0.03662` and `0.6204` on lanes 0–3 and 5–7. BiT-128 and BiT-512 controls were uniform across all eight lanes. No separate key recovery from this bias was attempted.

Fix: Unpack all eight 13-bit lanes contiguously at bit offsets `13k` (`k = 0..7`) in `BiT-256/sample.c` (correcting `a1..a4` and `b1..b4`) and update `unpack13_shuf`, the lane shifts, and lane 4's mask (`0x1FFF`) in `BiT-256-avx2/{consts.c,sample.c}`. Because this changes `y_2` on every signature, the BiT-256 KATs must be regenerated.

### Reproducing

```sh
sh sign-02/reproduce_bit256_triangular13.sh
```

The script checks the source lines in both BiT-256 trees, tests `poly_sample_triangular_13bit` over 32,000 blocks against a contiguous 13-bit control and skipped-bit flips, measures public hint statistics over 500 signatures (REF and AVX2) against BiT-128 and BiT-512 controls, and checks the exact entropy and rejection-sampling divergence. About 12 seconds.

## sign-02-8: `bit_sig_sign` reuses `y_2` across `z_0`/`z_1` rejections, diverging from Figure 5 and Lemma 2 alongside a false per-coefficient reuse claim in §6.1

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six submitted BiT trees ({Reference,Optimized}_Implementation/BiT-{128,256,512}{,-avx2}) and all six embedded BiT copies in CreTAKE (kex-03, reaching 18/25 Reference and 18/25 Optimized instances)
Discovery: Moderate
Exploitation: None demonstrated; 100% of z_0/z_1 retries reuse y_2 verbatim (changing 45.2%–80.7% of signatures vs normative Figure 5), Lemma 2's R_q^n uniformity heuristic fails by 2,852–14,301 bits when Δy_2 = 0 (leaving HighBits(A_0 y_0 + A_1 y_1 + y_2) smoothing unproved), and spec §6.1 (physical p. 32) makes a provably false per-coefficient mask-reuse claim (8.40% exact w_1 collision at i=1 for BiT-128, 4.17% for BiT-256/512). Rated Low because no forgery, key leakage, or black-box output bias was shown (each fresh (y_0, y_1) carries 8,448–44,032 bits of min-entropy against ~4,059–8,624 bits of w_1, and a 10,000-signature BiT-128 sweep observed 0 w_1 collisions and |z| < 1.4 across tested statistics)
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in sign-02/pseudocode.md; §6.1 false-claim refutation, Lemma 2 entropy analysis, 10,000-signature ROM bias test and CreTAKE kex-03 verification); independently reported with runtime verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #373](https://github.com/ngcc-dev/ngcc-harness/issues/373)

Previously noted qualitatively as Discrepancy (a) in `sign-02/pseudocode.md`. In `sign-02-spec.pdf` (39 physical pages), normative Figures 2 (p. 9), 4 (p. 16), 5 (p. 19), and 9 (pp. 25–27) resample the entire masking vector `y = (y_0, y_1, y_2)` whenever any rejection check restarts signing.

In every submitted BiT implementation, however, `bit_sig_sign` resamples only `(y_0, y_1)` and reuses `y_2` verbatim whenever `check_reject_sample_z0z1()` rejects: in `Reference_Implementation` (`BiT-128/sign.c:154–158`, `BiT-256/sign.c:152–156`, `BiT-512/sign.c:151–155`, calling `polyvecy_sample_y0` and `polyvecy_sample_y1`) and `Optimized_Implementation` (`BiT-128-avx2/sign.c:159–162`, `BiT-256-avx2/sign.c:152–155`, `BiT-512-avx2/sign.c:151–154`, calling `polyvecy_sample_y0y1_avx`). All four later rejection branches (`z_2`, `HighBits`, norm, and hint) resample all three components `(y_0, y_1, y_2)`. The identical `sign.c` partial-resampling branch is embedded in all six BiT copies inside CreTAKE (`kex-03/Implementations/{Reference,Optimized}_Implementation/Common/primitives/sig/BiT-{128,256,512}/sign.c`, Reference `:153–157`, `:151–155`, `:151–155` and Optimized `:159–162`, `:152–155`, `:151–154`), affecting 18 of 25 Reference and 18 of 25 Optimized CreTAKE instances; a live 600-handshake K2S audit across `128/256/512` observed `671/671`, `169/169`, and `489/489` (`100%`) `y_2` reuse on `z_0`/`z_1` retries.

Specification §6.1 ("Optimization notes", physical p. 32 / printed p. 31) attempts to justify partial reuse with a much stronger—and provably false—*per-coefficient* claim: *"if the `i`-th coefficient is rejected, the algorithm updates the first `i` coefficients and reuses the remaining ones"*, asserting that unrejected coefficients remain hidden and independent of earlier rejections. This contradicts both the normative Figures and `sign.c`'s block-level reuse, and fails immediately at small `i`: resampling only `i = 1` coefficient (`y_{0,0}`) yields `Pr[Δy_{0,0} = 0] = 344/4096 = 8.40%` for BiT-128 (`γ_{1,0} = 8`) and `2736/65536 = 4.17%` for BiT-256/512 (`γ_{1,0} = 16`), producing exact `w` and `w_1` collisions and repeated challenges `c`; even at `i = 30` coefficients of `y_0`, the exact collision probability remains `2^-107.2` (BiT-128) and `2^-137.5` (BiT-256/512).

The *implemented* block-level reuse is nevertheless rated Low rather than Medium because no forgery, key recovery, or measurable black-box output bias has been demonstrated. Although `y_2` enters `w_1 = HighBits(A_0 y_0 + A_1 y_1 + y_2)` and therefore indirectly influences the challenge `c` checked in `check_reject_sample_z0z1` (so conditional independence of `y_2` from `z_0`/`z_1` rejections is not proved without a smoothing or leftover-hash argument for `HighBits(A_0 y_0 + A_1 y_1)`), each retry resamples the full `(y_0, y_1)` block with input min-entropy `H_∞(y_0, y_1) = 8,448 / 20,480 / 44,032` bits compared with the `~4,059 / 6,850 / 8,624`-bit `w_1` output space, and our 10,000-signature empirical test below detected no output bias (`|z| < 1.4`). Two proof and engineering gaps remain: Lemma 2 (pp. 25–26) models `A(y − y')` as uniform over `R_q^n` (`log_2 |R_q^n| = 11,300.6 / 25,903.4 / 58,333.2` bits), leaving a `2,852.6 / 5,423.4 / 14,301.2`-bit entropy deficit whenever `Δy_2 = 0`; and feeding the same secret `y_2` through unmasked `polyveck_compute_w_ntt` across consecutive retries (up to a streak of 26 in 10,000 BiT-128 calls) contrasts with §5.3's physical-leakage remarks.

In broader audit sweeps across all six `sign-02` trees (1,000 signatures/tree, Reference and AVX2 byte-identical), `80.7% / 45.2% / 65.5%` of BiT-128/-256/-512 signatures triggered `z_0`/`z_1` retries with `3,947/3,947`, `789/789`, and `1,958/1,958` (`100%`) `y_2` reuse versus `0%` in a patched full-`y` control (which alters output digests on every affected signature and adds `+5.3%` to `+25.7%` SM3 signing wall-time). Over a 10,000-signature BiT-128 ROM bias sweep (`7.68M` coefficients each, Unmodified vs Patched and Fresh vs Reused `y_2`), `37,642/37,642` (`100%`) `z_0`/`z_1` retries reused `y_2` (max streak `26`, `0` `w_1` collisions) and all distribution and rejection statistics (`z_2` rate, `E[y_2]`, `E[|y_2|]`, `E[y_2^2]`, `P(h ≠ 0)`, `P(|h| ≥ 2)`) remained within `|z| < 1.4`.

Fix: Resample full `y = (y_0, y_1, y_2)` (`polyvecy_sample_triangular` / `polyvecy_sample_y0y1_avx` + `polyvecy_sample_y2_avx`) on `check_reject_sample_z0z1` rejection and regenerate the KATs, and delete the invalid per-coefficient reuse claim in §6.1; alternatively, document block-level `y_2` reuse in Figure 5 and prove `HighBits` min-entropy directly in Lemma 2 without assuming uniformity in `R_q^n`.

### Reproducing

```sh
sh sign-02/reproduce_bit_y2_reuse.sh
```

The witness checks the `check_reject_sample_z0z1` and four later rejection branches across all six `sign-02` trees (and all six embedded BiT copies in `kex-03` when present), verifies the exact §6.1 collision probabilities and Lemma 2 entropy deficits, and runs 300 BiT-128 and 200 BiT-256 Reference signatures with read-only linker wrappers against a patched full-`y` control: unmodified runs observe `1,147/1,147` (`224/300` signatures, max streak `19`) and `129/129` (`81/200` signatures, max streak `5`) verbatim `y_2` reuse on `z_0`/`z_1` retries with `0` reuse on later retries and `0` `w_1` collisions, while the patched control observes `0/1,072` and `0/126` reuse with altered signature digests. About 4 seconds.

## sign-02-9: AVX2 rejection sampling uses secret-dependent fast-accept skips, `tzcnt` loops, indexed loads, lazy XOF refills and short-circuiting

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All three AVX2 optimized implementations (`Optimized_Implementation/BiT-{128,256,512}-avx2/sample.c`), plus all three embedded AVX2 BiT copies in CreTAKE (`kex-03/Implementations/Optimized_Implementation/Common/primitives/sig/BiT-{128,256,512}/sample.c`); the three Reference trees share the scalar per-coefficient rejection branches previously noted in `sign-02/constant_time.md`
Discovery: Trivial
Exploitation: Secret-dependent SIMD fast-accept skips, sparse `tzcnt` loops, secret-indexed coefficient loads, lazy XOF initialization/refills and polynomial short-circuiting execute on secret intermediate `z` and strictly secret `c*s` / `c*e` products in every signing attempt (`+21,017` to `+39,690` Callgrind `Ir` on a single boundary coefficient in the default SM3 build); no physical timing or cache attack or key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) for the prior Reference `sample.c` triage in `sign-02/constant_time.md`; Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance for the AVX2 `sample.c` finding and dynamic reproduction
Date: 2026-12-26
Original source: [GitHub issue #431](https://github.com/ngcc-dev/ngcc-harness/issues/431)

In all three AVX2 trees (`Optimized_Implementation/BiT-{128,256,512}-avx2/sample.c`), `reject_sample_coeffs_pool` (`:291` / `:158` / `:154`), `reject_sample_coeffs_sparse_pool` (`:383` / `:248` / `:244`), `check_reject_sample_z0z1` (`:456` / `:321` / `:319`, called from `sign.c:159` / `:152` / `:151`) and `check_reject_sample_z2` (`:486` / `:347` / `:345`, called from `sign.c:174` / `:164` / `:163`) implement triangular rejection sampling with five layered secret-dependent control-flow and memory-access patterns:

1. an AVX2 fast-accept bitmap (`_mm256_movemask_epi8` -> `vpmovmskb`) that skips entire 16- or 8-coefficient blocks whenever `if (mask == 0xFFFFFFFFu) continue;` (`BiT-128-avx2/sample.c:328–330`, `BiT-256-avx2:196–198`, `BiT-512-avx2:192–194`);
2. a sparse `while (fail_bits)` loop extracting set-bit indices via `__builtin_ctz(fail_bits)` (`tzcnt`/`bsf`) only for boundary coefficients (`BiT-128-avx2:332–336`, `BiT-256-avx2:200–204`, `BiT-512-avx2:196–200`);
3. secret-indexed loads `z->coeffs[idx]` and `v[idx]` (`BiT-128-avx2:339–340`) followed by per-coefficient branches on `val >= gamma1`, `val < beta2` and the acceptance ratio (`:342, 348, 349, 364, 366, 372`);
4. lazy XOF stream initialization and refill (`if (pos + 3 > REJECT_POOL_BYTES)` / `if (!st_inited)`), which in the default SM3 build (`BIT_USE_SHAKE == 0`) runs zero XOF calls when all coefficients fast-accept and initializes/squeezes a stateful SM3 stream upon the first boundary coefficient; and
5. polynomial-level short-circuiting (`if (!rej && reject_sample_coeffs_pool(...))` in `check_reject_sample_z0z1` at `:477–480` / `:338–341` / `:336–339` and `check_reject_sample_z2` at `:505–507` / `:363–365` / `:361–363`).

These branches operate both on secret intermediate `z` (never published on rejected signing attempts) and on strictly secret `v = c*s` / `c*e` (never published even on accepted signatures). The exact same AVX2 rejection code is embedded in all three Optimized BiT copies inside CreTAKE (`kex-03/Implementations/Optimized_Implementation/Common/primitives/sig/BiT-{128,256,512}/sample.c`), while the three Reference trees (`Reference_Implementation/BiT-{128,256,512}/sample.c`, previously noted in `sign-02/constant_time.md`) share the scalar per-coefficient fast-accept skip, boundary branches, on-demand XOF refill and polynomial short-circuit loops (`reject_sample_coeffs` at `:124/:114/:100`, `check_reject_sample_z0z1` at `:235/:238/:224`, `check_reject_sample_z2` at `:263/:263/:249`). `sign-02-spec.md` §5.3 (lines 1197–1231) notes that implementations should treat these intermediate values as sensitive without claiming the submitted code is already physically hardened.

Disassembly of `sample.o` across all three AVX2 trees confirms `vpmovmskb` (`1`–`3`) and `tzcnt`/`bsf` (`1`–`2`) across GCC 15.2 (`-O2`, shipped `-O3 -march=x86-64 -mavx2 -fomit-frame-pointer`, `-Os`) and Clang 21.1.8 (`-O2`, `-O3`, `-Os`). Under Valgrind 3.26.0 Memcheck (`ctgrind`) on `check_reject_sample_z0z1`, an untainted boundary control reports `0` errors across all three sets, tainting `z.vec[1].coeffs` (with one boundary coefficient) reports `22` (`BiT-128-avx2`), `70` (`BiT-256-avx2`) and `134` (`BiT-512-avx2`) errors under GCC `-O2`/`-O3` (`23`, `71`, `135` under Clang `-O3`), and keeping `z` concrete at a boundary value while tainting only strictly secret `c_s.vec[0].coeffs[0]` reports `1` error on every set under both compilers (matching Reference `BiT-128`'s `0` control, `259` tainted `z` and `1` tainted `c_s`). Under Callgrind on shipped GCC `-O3` (default SM3 backend), moving a single coefficient of `z.vec[1]` from the fast-accept interior to the boundary triggers lazy SM3 XOF initialization/squeeze and jumps instruction count by `+21,017` to `+21,208 Ir` (`BiT-128-avx2`), `+21,099` to `+21,290 Ir` (`BiT-256-avx2`) and `+39,499` to `+39,690 Ir` (`BiT-512-avx2`) (whole-binary vs toggled `check_reject_sample_z0z1` `Ir`).

Although no physical wall-clock timing or cache trace on full `sig_sign` and no key recovery were demonstrated, making rejection sampling constant-time has no established local repair: removing the fast-accept skip, sparse `tzcnt` loops, and lazy XOF consumption requires a substantial constant-time rewrite that unconditionally evaluates every coefficient and squeezes 3 bytes per coefficient across every polynomial (increasing XOF volume from ~45 B to 768–3,072 B per polynomial and changing KATs). Under the side-channel remediation-burden floor (material rewrite using known moderate-cost techniques), this is rated Medium.

Fix: Evaluate every coefficient of every polynomial unconditionally without `vpmovmskb` skips, `tzcnt` sparse loops, or polynomial short-circuiting; replace per-coefficient branches with constant-time masked arithmetic; and unconditionally consume fixed-size XOF randomness per coefficient (updating both Reference and AVX2 trees and regenerating KATs).

### Reproducing

```sh
sh sign-02/reproduce_avx2_reject_sample_leak.sh
```

The standalone shell witness checks the cited patterns in all three `sign-02` AVX2 trees (and the three embedded `kex-03` AVX2 copies when present), verifies `vpmovmskb` and `tzcnt`/`bsf` in `sample.o` across GCC and x86-64 Clang (`-O2`, `-O3`, `-Os`), and runs `check_reject_sample_z0z1` across `BiT-{128,256,512}-avx2` under Valgrind Memcheck (`control=0`, `secret_z=22/70/134` GCC and `23/71/135` Clang, `secret_cs=1`) and Callgrind (`+21,208` / `+21,290` / `+39,690 Ir` on a single boundary coefficient). It takes about 12 seconds.

## sign-02-10: AVX2 key generation indexes 2–4 KiB `rej_s1_vals` and 256-byte `rej_s1_cnt` tables with secret-derived bytes

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All three `sign-02` AVX2 optimized implementations (`Optimized_Implementation/BiT-{128,256,512}-avx2/{poly.c,consts.c}`); the three `sign-02` `Reference_Implementation` trees and all six embedded BiT copies in CreTAKE (`kex-03`) do not contain `rej_s1_vals` or `rej_s1_cnt` (they use scalar `map_S1[4]` plus per-2-bit rejection branches, noted in `sign-02/constant_time.md`); `Additional_Implementation` is empty
Discovery: Trivial
Exploitation: Secret-indexed loads into 2–4 KiB (`32`–`64` cache lines) `rej_s1_vals` and 256-byte `rej_s1_cnt` tables, plus secret-dependent store offsets `a + ctr` and scalar tail branches, execute on strictly secret keygen bytes during one-shot `bit_sig_keygen` across GCC and Clang (`-O2`, shipped `-O3`, `-Os`, and `-flto`); no physical timing/cache trace or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #522](https://github.com/ngcc-dev/ngcc-harness/issues/522)

In all three `sign-02` AVX2 optimized trees (`Optimized_Implementation/BiT-{128,256,512}-avx2`), `bit_sig_keygen` (`sign.c:42` / `:38` / `:42`, with no keygen discard loop) draws strictly secret `secret_seed` from the second `get_random_number` call (after public `seed_A`) and expands the long-term secret polynomials `(s_0, e)` via `polyvec_sample_S1_avx(&s_0, &e, secret_seed, &nonce)`. Under the default SM3 build (`BIT_USE_SHAKE=0`), `polyvec_sample_S1_avx` (`polyvec.c:30–31` at `BiT-128-avx2`; `polyvec.c:63–64` via `:42,47` at `BiT-256-avx2`; `polyvec.c:38–39` via `:19,24` at `BiT-512-avx2`) calls `poly_sample_S1` directly, whereas `poly_sample_S1_x4` and `poly_sample_S1_x2` are compiled only under `#if BIT_USE_SHAKE`; both paths invoke `rej_S1`.

Inside `rej_S1`, every secret-derived XOF byte `b = buf[pos++]` directly indexes two lookup tables and advances a secret-dependent store offset `a + ctr`, followed by per-2-bit scalar tail branches and a refill loop in `poly_sample_S1`:

- `BiT-128-avx2/poly.c:14–33`: `__builtin_memcpy(a + ctr, rej_s1_vals[b], 8)` (`:20`, `consts.c:603`, `const int16_t rej_s1_vals[256][4]` = `2,048` B = `32` cache lines), `ctr += rej_s1_cnt[b]` (`:21`, `consts.c:734`, `const uint8_t rej_s1_cnt[256]` = `256` B), scalar tail branches (`:27–30`), and refill loop (`:61–65`).
- `BiT-256-avx2/poly.c:16–35`: `__builtin_memcpy(a + ctr, rej_s1_vals[b], 16)` (`:22`, `consts.c:672`, `const int32_t rej_s1_vals[256][4]` = `4,096` B = `64` cache lines), `ctr += rej_s1_cnt[b]` (`:23`, `consts.c:803`, `256` B), scalar tail branches (`:29–32`), and refill loop (`:83–88`).
- `BiT-512-avx2/poly.c:16–35`: `__builtin_memcpy(a + ctr, rej_s1_vals[b], 16)` (`:22`, `consts.c:949`, `4,096` B = `64` cache lines), `ctr += rej_s1_cnt[b]` (`:23`, `consts.c:1080`, `256` B), scalar tail branches (`:29–32`), and refill loop (`:83–88`).

By contrast, all three `sign-02` `Reference_Implementation/BiT-{128,256,512}/poly.c` trees and all six embedded BiT copies inside CreTAKE (`kex-03/Implementations/{Reference,Optimized}_Implementation/Common/primitives/sig/BiT-{128,256,512}/poly.c`) do not contain `rej_s1_vals` or `rej_s1_cnt`; they use scalar `map_S1[4]` plus per-2-bit rejection branches (Reference `BiT-128` gave `0` clean vs `3,591` tainted Memcheck errors in `rej_S1`, previously noted in `sign-02/constant_time.md`). `Additional_Implementation` is empty. This finding is distinct from `sign-02-9`, which covers signing-time rejection sampling in `sample.c`.

Disassembly (`objdump -dr poly.o`) confirms secret-indexed references to both `rej_s1_vals` and `rej_s1_cnt` across all 18 compiler/flag/level combinations: GCC 15.2 (`-O2`: `1/1`, shipped `-O3 -march=x86-64 -mavx2 -fomit-frame-pointer`: `2/2`, `-Os`: `1/1`) and Clang 21.1.8 (`-O2`: `1/1`, `-O3`: `4/4`, `-Os`: `1/1`); linking `BiT-128-avx2` with shipped GCC `-O3 -flto` likewise retains indexed loads from both tables. Under Valgrind 3.26.0 Memcheck (`ctgrind`) at shipped `-O3`, all untainted controls report `0` errors across all builds, while tainting `secret_seed` reports secret-dependent `Use of uninitialised value of size 8` and branch errors in `poly.c` (`:20–21,27–30` / `:22–23,29–32` and `:61` / `:83`) under both compilers and `-flto`: on the witness seeds, direct `polyvec_sample_S1_avx` reports `1,051 / 2,062 / 4,119` tainted errors (`1,051` under `-flto` at 128) and full public-API `bit_sig_keygen` (tainting only the second DRNG output `secret_seed` while leaving public `seed_A` defined) reports `1,025 / 2,063 / 4,095` tainted errors (`1,033 / 2,060 / 4,153` direct and `1,028 / 2,053 / 4,149` keygen on the verification seed; GCC and Clang match identically per seed, with small seed-to-seed variation from the rejection count). Rated Low because evidence is source, disassembly, and Valgrind taint on one-shot key generation with no measured physical channel or key recovery demonstrated.

Fix: Replace `rej_S1` in `Optimized_Implementation/BiT-{128,256,512}-avx2/poly.c` (and remove `rej_s1_vals`/`rej_s1_cnt` from `consts.c`) with constant-time oblivious compaction over `BIT_SAMPLE_S1_BUFLEN` (`136 / 256 / 512` B)—eliminating the secret-indexed table loads, the secret-dependent store address `a + ctr`, and the scalar tail branches—to preserve KATs; if KAT changes are acceptable, replacing `S_1` rejection sampling with a fixed-work distribution avoids variable-count compaction altogether.

### Reproducing

```sh
sh sign-02/reproduce_avx2_keygen_s1_tables.sh
```

The standalone shell witness audits all three `sign-02` AVX2 trees (plus the three `sign-02` Reference trees and six embedded `kex-03` BiT copies as negative scope controls), verifies `rej_s1_vals` and `rej_s1_cnt` references in `poly.o` across GCC and x86-64 Clang (`-O2`, `-O3`, `-Os`) plus GCC `-O3 -flto`, and runs Valgrind Memcheck on both direct `polyvec_sample_S1_avx` (`clean=0`, `taint=1,051/2,062/4,119` GCC/Clang and `1,051` `-flto`) and full `bit_sig_keygen` (`clean=0`, `taint=1,025/2,063/4,095` GCC/Clang, tainting only `secret_seed` while keeping `seed_A` defined). It takes about 9 seconds.

## sign-02-11: With GCC, `unpack_bits` compiles `b0` sign extension into a conditional jump on every unpacked secret sign bit during signing

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Four of six `sign-02` trees (`Reference_Implementation/BiT-{256,512}/packing.c` and `Optimized_Implementation/BiT-{256,512}-avx2/packing.c`) when compiled with GCC (`-O2`, `-O3`, and shipped `-O3 -flto`); host x86-64 Clang 21.1.8 and both `BiT-128` trees (`Reference_Implementation/BiT-128` and `Optimized_Implementation/BiT-128-avx2`) are unaffected
Discovery: Moderate
Exploitation: Under GCC `-O2`, `-O3`, and `-O3 -flto`, a local branch-trace observer learns all `1,536` (`BiT-256`) or `3,072` (`BiT-512`) sign bits of the secret key component `b_0` during `unpack_sk` at the start of every `sig_sign` call; no physical timing measurement or key recovery is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #621](https://github.com/ngcc-dev/ngcc-harness/issues/621)

In four of the six `sign-02` trees — `Reference_Implementation/BiT-256/packing.c` (SHA-256 prefix `07651d74f4e7d1b9`, lines `51–55`), `Reference_Implementation/BiT-512/packing.c` (`4f91944d9a44ac8c`, lines `63–67`), `Optimized_Implementation/BiT-256-avx2/packing.c` (`fd1af5129e1aba1e`, lines `54–58`), and `Optimized_Implementation/BiT-512-avx2/packing.c` (`9a7bb2fe257ed935`, lines `63–67`) — `unpack_bits` sign-extends unpacked `bits`-wide coefficients with an explicit conditional statement:

```c
if (sign_extend && (v & (1U << (bits - 1)))) {
    coeffs[i] = (int32_t)(v | ~mask);
} else {
    coeffs[i] = (int32_t)v;
}
```

At the start of every `bit_sig_sign` (`sig_sign`) invocation (`sign.c:93` in `BiT-256` Reference), `unpack_sk` calls `unpack_poly_b0` (`packing.c:73` in `BiT-256` Ref, `:85` in `BiT-512` Ref, `:76` in `BiT-256-avx2`, `:85` in `BiT-512-avx2`), which invokes `unpack_bits(r->coeffs, a, BIT_N, BIT_POLY_B0_BITS, 1)` (`BIT_POLY_B0_BITS = 6`) across all `BIT_K = 6` secret polynomials of `b_0` (`6 × 256 = 1,536` coefficients in `BiT-256`; `6 × 512 = 3,072` coefficients in `BiT-512`). Under x86-64 GCC 15.2.0 (`-O2`, `-O3`, and the AVX2 Makefile's shipped `-O3 -march=x86-64 -mavx2 -flto -fomit-frame-pointer`), GCC lowers this sign-extension check into a per-coefficient conditional jump (`test $0x20, %al; je` around `or $0xffffffc0, %eax` when specialized at `-O3`/`-O3 -flto`, and `test; je` inside `unpack_bits.constprop.0` at `-O2`) directly on the MSB of every secret `b_0` coefficient.

By contrast, both `BiT-128` trees (`Reference_Implementation/BiT-128/packing.c` and `Optimized_Implementation/BiT-128-avx2/packing.c`) omit `unpack_bits` and sign-extend `b_0` via branchless arithmetic shifts (`(int16_t)(t0 << 12) >> 12`), and x86-64 Clang 21.1.8 (`-O2` and `-O3`) lowers `unpack_bits` branchlessly across all six trees (`0` conditional jumps at the sign-extension lines). Consistent with `sign-02-9`, the same `BiT-256` and `BiT-512` `unpack_bits` implementation is also embedded in `24 / 50` CreTAKE (`kex-03`) instances (`12 / 25` Reference and `12 / 25` Optimized `{K2S,S2K,S2S} × {PLAC,ZEN} × {256,512}` trees under `Common/primitives/sig/BiT-{256,512}/packing.c`, where the Optimized files are byte-identical to `sign-02` AVX2). This embedded `24 / 50` count is a source-only cross-reference; the standalone witness does not compile or execute the CreTAKE instances. `sign-02-spec.pdf` claims that BiT facilitates a constant-time implementation and stronger side-channel protection. Because remediation is a single-line local arithmetic mask or shift (matching `BiT-128` and `sign-07-15`) and no physical timing measurement or key recovery is demonstrated, severity is Low.

Line-mapped disassembly (`objdump -d -l`) confirms conditional jumps at `packing.c:51/63/54/63` across all four `BiT-256`/`BiT-512` trees under GCC `-O2` (`2` `jcc`) and `-O3` (`3` `jcc`, plus `test $0x20` retained in the full `-O3 -flto` `BiT-256-avx2` binary) versus `0` under Clang 21.1.8 `-O2`/`-O3`. Under Valgrind 3.26.0 Memcheck with only the packed `b_0` tail of `sk` marked undefined (`BIT_K * BIT_POLY_B0_BYTES` bytes), isolated `unpack_sk` reports `0` errors on untainted controls, `0` on `BiT-128` Reference under GCC `-O2`, and `0` across all `BiT-256`/`BiT-512` Clang `-O2`/`-O3` builds, versus exact `1,536` errors on `BiT-256` Reference (`-O2`) and `BiT-256-avx2` (`-O3 -flto`) and exact `3,072` errors on `BiT-512` Reference (`-O2`) and `BiT-512-avx2` (`-O3`) under GCC. Full public-API `sig_sign` on `BiT-256` Reference and `BiT-256-avx2` (`-O3 -flto`) with `b_0`-only taint likewise hits `packing.c` under GCC (`0` under Clang, `sig_verify == 0`), and a local branchless sign-mask control with a compiler value barrier reduces `packing.c` hits to `0` under GCC `-O3 -flto` with identical unpacked `b_0` coefficients.

Fix: Replace the `if (sign_extend && (v & (1U << (bits - 1))))` branch in `unpack_bits` across `BiT-256` and `BiT-512` (`packing.c`, and embedded copies) with a constant-time arithmetic shift or bit-mask protected by a compiler value barrier (`uint32_t smask = 0U - ((v >> (bits - 1)) & (uint32_t)(sign_extend != 0));` followed by `coeffs[i] = (int32_t)(v | (smask & ~mask));`).

### Reproducing

```sh
sh sign-02/reproduce_gcc_unpack_bits_signext_branch.sh
```

The standalone shell witness audits `packing.c` across all six `sign-02` trees, verifies `objdump -d -l` sign-extension conditional jumps across `BiT-256`/`BiT-512` Reference and AVX2 under GCC (`-O2`, `-O3`, and `-O3 -flto`) versus `0` under host x86-64 Clang (`-O2`, `-O3`), and runs Valgrind Memcheck on isolated `unpack_sk` (`BiT-128=0`, `BiT-256=1,536`, `BiT-512=3,072` under GCC vs `0` under Clang and `0` on the branchless patch) and full `BiT-256` `sig_sign` (`sig_verify == 0`). It takes about 7 seconds.
