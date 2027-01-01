<!-- synchronized report: sign-07/report.md -->
Candidate: CS
Family: Lattice (Module-LWE, Fiat-Shamir)
Archive: [CS.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/CS.zip) (SHA-256: `c790d31cd4a288990f3d692381ed721a06641938a02dfc2e0435b7d323475cef`)

## sign-07-1: Trivial signature malleability violates SUF-CMA

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all three parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The signature contains a fixed-size rANS encoding area and an encoded byte count. `sigDecode` consumes only the indicated meaningful bytes and does not require the unused tail to be zero or otherwise canonical.

Changing the last unused signature byte produces a distinct signature that continues to verify for the same public key and message. This transformation needs neither the secret key nor a signing query beyond the original valid signature.

The result is not a new-message forgery and therefore does not alone violate EUF-CMA. It directly violates the submitted strong-unforgeability claim, which forbids producing a second accepted signature for an already signed message.

Verification must enforce a unique encoding, including the complete fixed-size tail.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C sign-07
tools/ngcc_attack sig-malleable sign-07/lib/libCS-128.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## sign-07-2: Verifier challenge-sign blindness enables universal forgery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CS-128, CS-256, and CS-512
Discovery: Non-trivial
Exploitation: Approximately 2^108.08, 2^212.46, and 2^394.18 hash trials, respectively
Credit: Kris Kwiatkowski <contact@amongbytes.com>
Date: 2026-09-21
Original source: [ngcc-harness PR #1](https://github.com/ngcc-dev/ngcc-harness/pull/1)

CS samples a weight-`tau` challenge over `{0,+1,-1}` and credits all `tau` sign bits in its challenge-entropy calculation. In both specification Algorithm 12 and `CS_Verify`, however, the challenge reaches verification only through parity: the `-q*c` term is identical for `+1` and `-1` modulo `2q`, and the other hash input retains only `LSB(z0-c)`. Verification therefore sees the challenge support but not its signs.

The verifier also imposes no independent weight or norm bound on the hint. For any chosen support, an attacker can set `z0=z1=0` and choose an encodable hint so that every norm and reconstruction check passes. Grinding the free hint until the hash selects that support costs `binomial(n,tau)`, rather than the `binomial(n,tau)*2^tau` challenge space used in Table 3. Independently recomputed costs are 108.08, 212.46, and 394.18 bits, below every claimed classical level; generic quantum search halves those exponents.

The complete submitted-size grinds were not executed. The reproducer proves the free-transcript construction at every submitted parameter set and runs the same attack to completion on a scaled CS-128 instance with `tau` reduced from 23 to 3. Compensating `B0`, `B1`, `B2`, and `M0` adjustments preserve the `z0` and `z1` bounds and tighten the `z2'` bound from 2812 to 2521. The submitted verifier compiled with those scaled parameters accepted the forged signature without a signing query or secret key. Binding the challenge signs into a verifier-visible equation and bounding the hint are both necessary repairs.

### Reproducing

```sh
make -C sign-07 libs exploit
sign-07/forgery_CS-128-scaled-tau3 \
  sign-07/lib/libCS-128-scaled-tau3.so --threads 4 --verbose
sign-07/forgery_CS-128 sign-07/lib/libCS-128.so \
  --control --threads 4 --trials 200000 --verbose
sign-07/forgery_CS-256 sign-07/lib/libCS-256.so \
  --control --threads 4 --trials 200000 --verbose
sign-07/forgery_CS-512 sign-07/lib/libCS-512.so \
  --control --threads 4 --trials 200000 --verbose
```

## sign-07-3: Compressed signatures enable practical equivalent-key recovery and forgery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CS-128 full compressed scheme (Confirmed); CS-256 and CS-512 (Probable scope extension, leakage measured but no key recovered); reference and optimized implementations (identical by source)
Discovery: Non-trivial
Exploitation: 2.3 million ordinary signatures for the demonstrated fixed key; 65.7 aggregate CPU minutes reported; at CS-256 and CS-512 an estimated 2^32.6 and 2^31.6 signatures at most (about 2^22 at CS-256 when a stage-1 estimate drives stage 2); no recovery was run there
Credit: Xianhui Lu and Yijian Liu, with AI assistance; practical completion by Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance; extension to CS-256 and CS-512 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-24
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PNQJ4PBNVDPNY624PDPCOO7ZL2GXIP6H/)
Follow-up source: [Feussner's PKC Forum post and reproducer](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/YHC7FIZTNPJBTYDCH2H5JAYBR7Z4FEYH/) and [GitHub issue #182](https://github.com/ngcc-dev/ngcc-harness/issues/182)

In the full compressed scheme, §3.4 (Correctness) derives the verifier-visible relation `z2' = z2 - c_r·b_0 + (-LowBits_h(w,α)+LSB(w))/2 (mod ±q)`, where `b_0` is the secret low part of the public-key relation and `c_r` aggregates hidden bimodal signing signs. Liu reports estimating `E[c_r | z0,c]` from public signature fields, then using its correlation with `z2'` to recover all coefficients of `b_0`; a second cross moment reportedly recovers `s1`, from which the remaining short key follows. The cited experiment used `2^27` CS-128 signatures and reported exact 768-coefficient recovery after normalization.

Feussner's follow-up turns this into an end-to-end attack on one deterministic, ordinary CS-128 key. One million calibration signatures produce a rough public low-term estimate. For 1.3 million further signatures, posterior scoring tests all 64 hidden block-sign choices and regression produces a nearly correct ternary `s1`; a fixed public ladder completes an equivalent signing key. The submitted verifier accepts its signature on a fresh message. The immediately preceding 1.2-million refinement checkpoint fails.

The frozen sufficient statistics replay against source that is byte-identical to the archive after line-ending normalization. Replacing every secret-dependent diagnostic truth array with unrelated values leaves the first public success, completed key, and forgery unchanged, establishing that the recovery consumes only the public key and ordinary signature fields. We independently rebuilt and replayed that evidence. The experiment covers one preselected key and does not estimate success probability across keys. A practical fresh-message forgery nevertheless violates CS-128's EUF-CMA claim and is Critical.

Extended on 2026-12-11: CS-256 and CS-512 share the code path (`cs.c:120–129` is identical in all six trees). On ordinary signatures accepted by the unmodified `CS_Verify`, with z2' recomputed from (pk, sig) as in `cs.c:161–205`, both stages were measured on our own keys, on the shipped code and on a copy in which ExpandS gives each polynomial its own nonce. Stage 1 uses chunk signs from z0, which are right 51.0% and 51.4% of the time. It correlates with t0 − s2 at r = −0.63 at CS-256 (60,000 signatures) and −0.17 at CS-512 (20,000); rounding every coefficient would need about 2^32.6 and 2^31.6 signatures. Given t0, stage 2 recovers 96.7% and 69.6% of the chunk signs and correlates with s1 at r = 0.70 and 0.18, with rounding at about 2^21.0 and 2^24.5. At CS-256, a stage-1 estimate from 30,000 signatures gave 81–84% of the signs on other signatures, for about 2^22.1; at CS-512, 10,000 signatures did not. s1 completes the key on its own, because A·s1 − 2^β·t1 = t0 − e is public and small; the completed key's fresh-message signature verified at both sets. Measured the same way, CS-128 gives 2^27.9, 2^21.2 and 2^22.4, where the demonstrated attack used 2^21.1. No recovery was run at the higher sets. All counts are far below the 2^64 signatures per key.

### Reproducing

Download the reproducer pinned at commit `c66f8b06b9033d0be076db7a8bdaebb2158ad493` (archive SHA-256 `0fe62b6b330b3ece432013ca14a1ee35f3e2315ff36d6ac776e1a9134ad67b39`) and run its frozen evidence replay:

```sh
T=$(mktemp -d)
curl -fL -o "$T/cs.tar.gz" \
  'https://github.com/martinfeussner/NGCC-Signature-Audit/archive/c66f8b06b9033d0be076db7a8bdaebb2158ad493.tar.gz'
printf '%s  %s\n' \
  '0fe62b6b330b3ece432013ca14a1ee35f3e2315ff36d6ac776e1a9134ad67b39' \
  "$T/cs.tar.gz" | sha256sum -c -
tar -xzf "$T/cs.tar.gz" -C "$T"
cd "$T"/NGCC-Signature-Audit-*/CS/reproducer
CFLAGS='-O3 -flto -fcommon -std=gnu11 -Wno-error=implicit-int' \
  ./verify_evidence.sh
```

The extra warning flag lets current GCC accept two pre-existing implicit-`int` declarations in the archived source. The replay verifies all evidence and submitted-source hashes, recomputes the posterior/refinement ladder, requires rejection through 1.2 million refinement signatures and an accepted fresh-message forgery at 1.3 million, then repeats with poisoned diagnostic truth. `run_full.sh` performs the approximately 2.3-million-signature collection instead.

```sh
sh sign-07/reproduce_compressed_leak_higher_sets.sh
NGCC_LONG=1 sh sign-07/reproduce_compressed_leak_higher_sets.sh
```

The local script measures both stages at CS-256 on 8,000 signatures against random-sign controls, then completes the signer's own s1 into an accepted forgery at CS-256 and CS-512, with a changed-s1 control, in about 1 minute. `NGCC_LONG=1` adds CS-512 (12,000 signatures) and CS-256 with the ExpandS nonce repaired in a temporary copy, about 5 minutes more.

## sign-07-4: A missing nonce collapses every secret and error polynomial to one value

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: CS-128, CS-256, and CS-512, reference and optimized implementations
Discovery: Moderate
Exploitation: Public-key recovery estimates of about 2^42.6, 2^114.7, and 2^95.5 operations
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-04
Original source: [Sun Shuzhou's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2OEX5VKCOX3NZV2DFKG3DF7B3OA6Z3FC/)

The specification says that `ExpandS` derives a child seed for each component of `s1` and `s2` (physical p. 9). `RejBoundedPoly` writes the intended two-byte nonce at `rho[HBYTES]`, but seeds the ICCS DRBG expander with only `SEEDBYTES+2` bytes (`sampling.c:240–253`). Since `HBYTES=2*SEEDBYTES`, the nonce lies outside the consumed prefix. All `l+k` calls therefore return the same ternary polynomial `p`; fresh keys confirm that every packed `s1` and `s2` block is identical. The bug is byte-identical in all six submitted source trees.

The public relation consequently collapses from module-LWE to one secret polynomial. If `A_ij` are the public matrix entries and `2^beta*t1_i+t0_i=sum_j A_ij*s_j+e_i`, then

```text
2^beta*t1_i = (1 + sum_j A_ij)*p - t0_i  (mod q),
```

where every coefficient of the public-key rounding residual `t0_i` is bounded by `2^(beta-1)`. Here `beta` denotes the implementation's rounding exponent, not the unrelated parameter β in the specification. Scalarizing these public negacyclic equations gives ordinary bounded-error LWE with dimension `n` and `k*n` samples, instead of the submitted MLWE instance.

At pinned `lattice-estimator` commit `53da598`, the ADPS16/Core-SVP model gives best costs of about 42.6, 114.7, and 95.5 bits for CS-128/256/512. The post's independent models give 43.7/113.3/94.0 bits under its Core-SVP settings and 68.8/135.9/118.0 with MATZOV costing. All are far below the respective 128-, 256-, and 512-bit targets claimed on physical pp. 33 and 35. The estimates are heuristic lattice costs rather than completed full-size runs; the post reports exact recovery on otherwise faithful `n=32` and `n=64` scaled instances. The exact public reduction plus the large modeled shortfalls violate the claimed levels and are Critical.

### Reproducing

```sh
make -C sign-07 libs
python3 sign-07/reproduce_expand_s_collapse.py
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  /path/to/sage/python sign-07/reproduce_expand_s_estimate.py
```

The first witness generates fresh submitted keys, requires every packed secret/error polynomial to be identical, checks a changed-seed control, and verifies the faulty seed length in all source copies. The Sage witness checks the estimator commit and reproduces the three independent Core-SVP estimates; it does not perform full-size key recovery.

## sign-07-5: 32-bit message lengths give long-message forgeries

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: CS-128, CS-256 and CS-512 reference implementation (the optimized `cs.c` and `symmetric.h` are identical)
Discovery: Trivial
Exploitation: A signature on a 32-byte message verified on fresh messages of 2^29 + 32 and 2^32 + 32 bytes at all three levels; one signing query
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

CS computes µ := H(H(pk), M) in signing and verification (§3.3, Algorithm 11 line 3, p. 20, and Algorithm 12 line 4, p. 21) and claims sUF-CMA security (§4.2, Theorem 4.1, p. 28). `CS_Sign` and `CS_Verify` take the message length as `int len` (`cs.c:65–68,151–154`), although the wrapper passes the 64-bit `m_len_bytes` (`SIG_AlgorithmInstance.c:46–61`). The hash is the macro `H(OUT, OUTLEN, IN, INLEN) pseudoXOF((OUTLEN) * 8, IN, (INLEN) * 8, OUT)` (`symmetric.h:10`), which multiplies the length by 8 in 32-bit `int`, and µ is computed as `H(mu, HBYTES, buf, HBYTES + len)` (`cs.c:86–89,173–177`). At `|M| = 2^29 + j` the bit length wraps to `8 · (HBYTES + j)`. At `|M| = 2^32 + j` the conversion to `int len` already truncates the message to `j` bytes. In both cases µ depends only on `H(pk) ∥ M[:j]`.

A signature on any short message `m` therefore also verifies on every message of `2^29 + |m|` or `2^32 + |m|` bytes that begins with `m`. Both lengths are within the call's required message range of up to `2^63` bits ([Submission Requirements](https://www.niccs.org.cn/niccs/Notice/lDop1mav.pdf) §2(2)). This is a one-query fresh-message EUF-CMA forgery and also breaks the sUF-CMA claim.

Natively, `lib/libCS-128/256/512.so` accepted the 32-byte message's signature on `m ∥ 0^(2^29)`, on `m ∥ 0xa5^(2^29)` and on `m ∥ 0^(2^32)`. With the first byte changed, those long messages were rejected, as were `m ∥ 'x'` and the `2^32 + j + 1`-byte message (which hashes `m ∥ 0x00`). For `2^28 ≤ HBYTES + |M| < 2^29` the bit length is negative and `pseudoXOF` fails. The verifier then uses µ = H(pk), but the signer leaves µ uninitialized, so honest signatures in that range fail to verify; no forgery is claimed there. The length must be carried as `size_t` and the bit length computed in 64 bits.

### Reproducing

```sh
python3 sign-07/reproduce_message_length_overflow.py
```

The script signs a 32-byte message at each level and verifies the long forgeries, held in anonymous `mmap` buffers, and their controls, each in a fresh process. It takes under 10 seconds and needs about 1 GiB of memory.

## sign-07-6: Signing masks use only half of the mask seed, and about 2^65 CS-128 signatures give the signing key

Severity: Critical
Status: Probable
Layer: Implementation
Affected: CS-128, CS-256 and CS-512, reference and optimized implementations; mask collisions apply to CS-128, while at CS-256 and CS-512 an offline search of the truncated seed against 2^80 signatures costs about 2^177 and 2^433 trials (estimated)
Discovery: Moderate
Exploitation: About 2^64.9 CS-128 signatures on any messages contain a same-mask pair with probability 1/2 (0.19 at 2^64); sorting the public LSB(z0 − c) finds the pair, which gives s1 and an equivalent signing key in about 2^65 time and memory. With 2^80 stored signatures, an offline search of the λ kept seed bits gives the key in about 2^48.8, 2^177 and 2^433 trials at the three levels. The attacks ran end to end with 16- and 12-bit seed stand-ins, including a fresh-message forgery, but not at full size
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; repeated-mask key recovery from GitHub issue #132 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-15
Follow-up source: [GitHub issue #132](https://github.com/ngcc-dev/ngcc-harness/issues/132)

Algorithm 11 derives a 2λ-bit mask seed `ρ′` and expands every mask from it (line 5, physical p. 20; §2.3, physical p. 9). `CS_Sign` computes `rhoprime[HBYTES]` = H(K ‖ rnd ‖ µ) with 2λ fresh DRBG bits (`cs.c:91–95`). `ExpandMask`, however, copies only the first `SEEDBYTES` = λ/8 bytes of it (`cs.c:99`, `sampling.c:668–676`, `params.h:88–89`). The upper half reaches only the sign coins of `SampleSign` (`sampling.c:865–871`). Since K and rnd are secret, chosen messages do not help, and collisions follow the birthday bound on λ bits.

Two signatures whose `ρ′` agree in the first λ bits, and that are accepted at the same attempt, share the mask y. Then z0 − z0′ = c_eff − c_eff′ is short and known, and z1 − z1′ = (z0 − z0′)·s1 gives s1 by exact division. The pair is found by sorting on LSB(z0 − c) = LSB(y0), which the verifier recomputes (Algorithm 12 line 10, physical p. 21; `cs.c:170, 192`). Solving t0′ − e′ = A s1 − 2^β t1 with |e′| ≤ η gives an equivalent key, and the unmodified `CS_Sign` signs with it. The proof of Lemma 4.3 assumes a commitment min-entropy of at least n (physical p. 29); here it is at most λ bits.

At CS-128, 1,672 of 4,000 lower-half pairs were accepted at the same attempt. Q signatures therefore hold about 0.418·Q²/2^129 usable pairs: 0.21 at 2^64 and 2^29.7 at the 2^80 query ceiling. With 16 seed bits kept, 2,048 signatures gave 32 collisions and 12 public matches, and all 12 gave the key's s1. A fresh-message signature made with the equivalent key verified. Pairs that agreed only in the upper half never shared a mask.

The truncated seed can also be searched offline. For each guess of the λ kept bits, the attacker expands y0 with counter 0 and looks LSB(y0) up among the stored signatures. A hit on a signature accepted at its first attempt (about half of them) gives c_eff = z0 − y0 and then s1 by the same division. With 2^80 signatures this costs about 2^λ/2^79 trials: 2^48.8 at CS-128, 2^177 at CS-256 and 2^433 at CS-512, each below its level, with a table of 2^80 entries. With a 12-bit stand-in, the search found the seed of every first-attempt signature at all three levels, and solved single signatures gave the key's s1.

Fix: Pass all `HBYTES` bytes of `ρ′` into the `ExpandMask` seed, as its comment and Algorithm 11 specify.

### Reproducing

```sh
sh sign-07/reproduce_mask_seed_collision.sh
```

The witness checks the cited lines in all six trees. It wraps `pseudoXOF` at link time so that pairs of signatures share the lower half of `ρ′`, with a control run sharing the upper half. From public data it finds every same-mask pair and solves s1, then requires the equivalent key's fresh-message signature to verify and to be rejected on a changed message, at all three levels. CS-128 also runs the 16-bit birthday search and a 12-bit offline seed search (all levels with `NGCC_LONG=1`). It takes about 30 seconds.

## sign-07-7: The zero-knowledge simulator uses part of the secret key

Severity: Medium
Status: Proof gap
Layer: Design
Affected: All three CS parameter sets; Lemma 4.3 and the reduction to Theorem 4.1
Discovery: Moderate
Exploitation: The paHVZK step of the security proof is not established as written; no forgery or key recovery follows
Credit: Xifeng Jin (CertiK), with AI assistance
Date: 2026-11-16
Original source: [Jin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SHC42EUTFQL7IQWFX4JAJKQAZLU5S34Q/)

Definition 4.4 (physical p. 26) requires a simulator `Sim(x)` that is given only the public instance. Key generation splits `b = A′s1 + s2` into `b1 = HighBits(b, β)` and `b0 = LowBits(b, β)`, puts `b1` in the public key and keeps `b0` in the secret key (Algorithm 10, physical p. 19). The simulator in the proof of Lemma 4.3 starts "with only the public key, `b0`, and the ability to control the hash function". It computes `w = Az − qcj − 2c_r b0 mod 2q` in step 4 and uses `b0` again for the hint in step 6 (physical pp. 29–30).

No way of obtaining `b0` from the public key is given, so the displayed simulator does not satisfy Definition 4.4. Lemma 4.3 feeds the reduction behind Theorem 4.1, which therefore does not establish paHVZK as stated. A simulator using only the public key may exist; the proof does not supply one.

### Reproducing

```sh
pdftotext -f 19 -l 19 -layout sign-07/sign-07-spec.pdf - | grep 'pk = (ρ0\|sk = ('
pdftotext -f 29 -l 30 -layout sign-07/sign-07-spec.pdf - | grep -B1 -A1 'b0'
```

This is a specification witness: `pk = (ρ0, b1)`, `sk = (…, b0)`, and the simulator's use of `b0`.

## sign-07-8: The specified rANS coder does not round-trip its input

Severity: Low
Status: Confirmed
Layer: Design
Affected: The written rANS algorithms (§2.6) and their use in Algorithm 12, all three parameter sets; the submitted C code uses a different coder and is not shown to be affected
Discovery: Moderate
Exploitation: A verifier written from the specification decodes some encodings to the wrong sequence; no forgery demonstrated
Credit: Xifeng Jin (CertiK), with AI assistance
Date: 2026-11-16
Original source: [Jin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SHC42EUTFQL7IQWFX4JAJKQAZLU5S34Q/)

Section 2.6 states that rANS decoding recovers the original symbol sequence. Algorithm 2 starts the encoder at `x0 = 0`, and Algorithm 3 decodes while its state is positive and then sets `m = i − 1` (physical p. 12). The forum post's example uses `t = 2`, four symbols with `g(s) = 1` and `CDF(s) = s`. Encoding `[1]` gives `x1 = 1`. Decoding takes one step to state 0 and then returns the empty sequence, since `m = 0`. Encoding `[0, 1]` also gives 1, so changing `m = i − 1` to `m = i` would still leave the encoding ambiguous: a leading zero-valued symbol leaves the state at 0. We checked the arithmetic.

Algorithm 12 decodes the response components `z0` and `z1` with `rANS.Decode`, and the correctness argument of Theorem 3.1 assumes they come back unchanged. The written algorithms do not justify that. The submitted C code starts from a nonzero normalized state and decodes a fixed number of coefficients, so this concerns the specification only.

### Reproducing

```sh
pdftotext -f 12 -l 12 -layout sign-07/sign-07-spec.pdf - | grep -A20 'Algorithm 2 rANS encoding'
```

This is a specification witness for Algorithms 2 and 3; the counterexample follows by hand from lines 2, 4 and 8.

## sign-07-9: Rejected verifications leak the message buffer, and the reference API wrapper ignores key and signature lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CS-128, -256 and -512; all six trees by source for the leak, the reference API wrapper for the key and signature lengths (the optimized tree has no wrapper)
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running verifier fed invalid signatures, and out-of-bounds reads of caller-supplied signature, public-key or secret-key buffers shorter than expected (page-boundary crash); no disclosure or forgery shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; extension to public- and secret-key lengths by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GJYAU25KUS55A23YWEK6BP6HGH4XI76I/)
Follow-up source: [GitHub issue #423](https://github.com/ngcc-dev/ngcc-harness/issues/423)

`CS_Verify` allocates `buf = malloc(len + HBYTES)` (`cs.c:157`) and frees it only on the accepting path; its four `return false` exits (decoding failure, the two norm bounds and the challenge mismatch) leak it. At all three levels, 100 rejected verifications of a 28-byte message, by challenge mismatch or by a decoding failure, left 100 blocks of 60, 92 or 156 bytes; 100 accepted ones left none.

The reference `sig_verify` passes the signature to `CS_Verify` without its length. Honest signatures end in unused padding (11, 17 and 23 bytes in the run), so a buffer one byte short of the full length is not over-read, but a buffer one byte shorter than the bytes the rANS fields occupy, declared at that length, is read past its end in `sigDecode` under AddressSanitizer. Callers that pass complete honest signatures are unaffected by this part.

Extended on 2026-12-26: the same reference wrapper `SIG_AlgorithmInstance.c` (byte-identical across CS-128, CS-256 and CS-512; absent from the optimized trees) also ignores `sk_len_bytes` in `sig_sign` (`:46–53`) and `pk_len_bytes` in `sig_verify` (`:55–61`), forwarding `sk` directly to `CS_Sign` (`:52`, calling `skDecode` at `cs.c:79` and `encodings.c:145`) and `pk` directly to `CS_Verify` (`:60`, calling `pkDecode` at `cs.c:161` and `encodings.c:45`). Passing a 1-byte-short public key (`PUBLICKEYBYTES - 1`: 975, 1759 or 4287 bytes) to `sig_verify` or a 1-byte-short secret key (`SECRETKEYBYTES - 1`: 1887, 3967 or 7807 bytes) to `sig_sign` crashed with `SIGSEGV` against a `PROT_NONE` guard page under unsanitized GCC `-O2` in all 6/6 combinations, and triggered an AddressSanitizer `heap-buffer-overflow` `READ of size 1` inside `SimpleBitUnpack` at `conversion.c:130` (`b == 10`, CS-128), `conversion.c:120` (`b == 9`, CS-256) and `conversion.c:145` (`b == 11`, CS-512). All 3/3 full-length key controls (`976`/`1888`, `1760`/`3968` and `4288`/`7808` bytes) succeeded cleanly under both guard pages and AddressSanitizer. No secret disclosure or forgery follows.

Fix: Free `buf` on every error exit of `CS_Verify`, and reject calls where `pk_len_bytes != PUBLICKEYBYTES`, `sk_len_bytes != SECRETKEYBYTES`, or `sn_len_bytes != SIGNATUREBYTES` in `SIG_AlgorithmInstance.c`.

### Reproducing

```sh
sh sign-07/reproduce_verify_memory.sh
sh sign-07/reproduce_short_key_oob_read.sh
```

The first script measures the per-rejection heap leak and the short-signature over-read; the second tests all 6 short-key (`pklen - 1`, `sklen - 1`) cases and 3 full-length controls across the three reference trees under both `PROT_NONE` guard pages (`-O2`) and AddressSanitizer.

## sign-07-10: The CS-512 module-LWE parameters fall below 512 bits against the dual-hybrid attack

Severity: Medium
Status: Proof gap
Layer: Design
Affected: CS-512 parameters (Tables 3 and 4) and the security argument of Theorem 4.1; the published compressed key is not affected; CS-128 and CS-256 were not re-estimated
Discovery: Moderate
Exploitation: Estimated 2^487.1 (core-SVP) and 2^501.7 (MATZOV) for the MLWE instance the proof relies on; the published key costs 2^602.5 core-SVP, and no key recovery or forgery is shown
Credit: Sun Shuzhou, with GLM-5.3 assistance; lattice-estimator figures by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [Sun Shuzhou's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2OEX5VKCOX3NZV2DFKG3DF7B3OA6Z3FC/)
Follow-up source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 15

Theorem 4.1 (physical p. 30) reduces unforgeability to MLWE, MSIS and BSTMSIS. Section 4.3 and Table 4 (pp. 31, 33) rate the CS-512 MLWE instance at 518.88 bits for the primal attack and 515.67 bits for the plain dual attack, in core-SVP. The instance (Definition 4.1, p. 25; Table 3, p. 24; `CS-512/params.h:56–62`) has n = 512, q = 64513, k = 6 and ℓ = 5, with ternary secret and error; scalarised, it has secret dimension 2560 and 3072 samples. The lattice-estimator's dual-hybrid attack (commit `53da598`) on this instance costs 2^487.1 in ADPS16 core-SVP, the specification's metric (block size 1667). In the default MATZOV gate-count model it costs 2^501.7 (block size 1671). With these parameters, Theorem 4.1 does not support the 512-bit claim.

The public key carries only `b1 = HighBits(b, 32)` (Algorithm 10, p. 19). Recovering the key from it alone adds the remainder `b0` to the error. For that instance the same estimator gives 2^602.5 (dual hybrid) and 2^647.1 (uSVP) in core-SVP. The figure below 512 therefore applies to `b` itself. The proof uses `b`: the secret key holds `b0`, and both signing (Algorithm 11, line 18, p. 20) and the simulator of Lemma 4.3 (pp. 29–30) use it. No way of obtaining `b0` for CS-512 was tried, so no key recovery or forgery is shown. The estimates rely on the dual-attack heuristics the estimator adopts, and block sizes near 1670 are far beyond experiment.

Fix: Choose CS-512 module-LWE parameters whose dual-hybrid estimate exceeds 512 bits in both models.

### Reproducing

Install Martin Albrecht's [lattice-estimator](https://github.com/malb/lattice-estimator) at commit `53da5982597709ba0fdf94ea37a84d822310fd84`, then run with a Python interpreter that provides `sage.all`:

```sh
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  mamba run -n sage python sign-07/reproduce_mlwe_dual_hybrid.py
```

The script checks the CS-512 parameters and the estimator commit, and prints the dual-hybrid cost of the Table 4 instance in both models. As a control it prints the core-SVP cost of the published compressed key, which must stay above 512; the block-size cap is raised for the control only. It takes about five minutes.

## sign-07-11: A full-length signature with an oversized rANS count makes verification read past it

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CS-128, -256 and -512; reference and optimized trees
Discovery: Trivial
Exploitation: A signature of exactly SIGNATUREBYTES with a crafted in-band count makes the verifier read past it (811, 1,761 or 2,906 bytes when zeros follow) before rejecting; a signature that ends at a page boundary crashes the verifier; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #60](https://github.com/ngcc-dev/ngcc-harness/issues/60)

Each rANS section of the signature begins with a 2-byte count of its bytes. `sigEncode` bounds the count by the section size (`encodings.c:1472, 1484, 1491`). `sigDecode` copies the count from the signature and passes it to `decode_rans` unchecked (`:1520` or `:1526`, `:1537`, `:1544`). `decode_rans` sets `buf_end = buf + len` (`:1420`), and `RansDecAdvance` checks `*pptr < end` only on entry before renormalizing (`rans.h:145–149`; see also `sign-07-14`). With a count of 0xFFFF, `buf_end` lies far past the signature, so only the number of symbols stops it.

We set the `z2` count of an honest signature to 0xFFFF, zeroed that section, and gave the decoder a valid initial state. Placed so that it ends at an inaccessible page, the crafted signature crashed `CS_Verify` in all six trees, while the honest signature in the same position verified. With zero-filled memory after it, verification read 811, 1,761 and 2,906 bytes past the signature at CS-128, -256 and -512 and then rejected it. AddressSanitizer reports a heap-buffer-overflow read in `decode_rans` on an exactly sized heap copy. By source, the `z0` and `z1` counts are equally unchecked; only `z2` was exercised. The read length depends on the bytes that follow. The data read only steers the decoder, and the result is a rejection.

Fix: Before decoding, reject any count larger than its section size minus 2 or smaller than 4, and enforce `ptr < end` on every renormalization iteration in `RansDecAdvance` (see `sign-07-14`).

### Reproducing

```sh
sh sign-07/reproduce_rans_count_overread.sh
```

The script checks `sigDecode` in all six trees and measures the over-read with a guard page and a binary search on the slack. It requires the honest control to verify, and requires the AddressSanitizer report. It takes about a minute.

## sign-07-12: A failed hash allocation makes signing reuse the previous call's masks, or verification accept a keyless forgery

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: CS-128, CS-256 and CS-512; reference and optimized implementations (identical `cs.c` and `symmetric.h`; the witness runs the reference)
Discovery: Moderate
Exploitation: If one fixed-size allocation fails while signing, the call returns a valid signature whose masks are those of the previous signing call; with that previous signature it gives the secret polynomials from public data; no way to force the failure is shown; if the fixed-size input copy of the verifier's final challenge hash fails, a signature built from the public key alone verifies for a chosen message
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; key recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to verification by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #132](https://github.com/ngcc-dev/ngcc-harness/issues/132)
Follow-up source: [GitHub issue #200](https://github.com/ngcc-dev/ngcc-harness/issues/200)

Algorithm 11 derives the mask seed ρ′ from K and µ, or freshly at random, and expands every mask from it (lines 5–8, physical p. 20). `CS_Sign` computes `H(rhoprime, HBYTES, buf, 2 * HBYTES + SEEDBYTES)` over K ‖ rnd ‖ µ (`cs.c:92–95`), where `H` is a macro that discards the `pseudoXOF` status (`symmetric.h:10`). `pseudoXOF` returns before writing when it cannot allocate its 84-, 164- or 324-byte copy of the input, or its output buffer (`auxfunc.c:486–497`). `ExpandMask` and `SampleSign` then read the unwritten stack array `rhoprime` (`cs.c:76,99,120`), and `CS_Sign` returns 0 (`cs.c:136`).

`rhoprime` lies in `CS_Sign`'s own frame and is not cleared, so a call that follows another directly still holds the previous seed. Built as the README describes (`gcc *.c -O2`, with `-fcommon` and the harness `NTT.h` stand-in), eight rounds of an ordinary signature followed at once by a faulted one gave eight valid faulted signatures at each level. In 4, 4 and 5 rounds at CS-128, -256 and -512, both signatures were accepted at the same attempt and so had the same masks. Then z0 − z0′ = c_eff − c_eff′ is a known short polynomial, and z_{j+1} − z′_{j+1} = (z0 − z0′)·s_j gives each s_j by exact division, equal to the key. Clang 21 builds gave the same counts, and ordinary pairs never shared a mask.

The failing allocation is a fixed-size buffer in the contest's helper, and the attacker cannot cause it. What the seed holds depends on what ran between the two calls. The candidate's defect is discarding the status and returning a signature.

Extended on 2026-12-12: verification has the same defect. `CS_Verify` writes µ = H(H(pk), M) into `mu[0..HBYTES)` (`cs.c:173–177`), appends w1 and the parity of z0 − c, and hashes the array in place, `H(mu, HBYTES, mu, sizeof(mu))` (`:197`), before comparing it with c̃ (`:198`; Algorithm 12 line 12, physical p. 21). When that call's 548-, 900- or 2,116-byte input copy or its output buffer cannot be allocated, `mu` still holds the public µ and the comparison no longer binds w1. A forger with the public key sets c̃ = µ and z0 = z1 = 0, and for each coefficient chooses the w1 value nearest HighBits(v) within the z2 bound. With that allocation failed, `sig_verify` accepted such a signature on a never-signed message at all three levels. It was rejected without the failure; under the failure, the same bytes on a message differing in one byte and an honest signature were rejected. The allocation has a fixed size, so the attacker cannot cause it, and the forgery works only in that verification.

Fix: Make `H` and `G` functions that return the `pseudoXOF` status, check it in `CS_Sign`, `ExpandMask`, key generation and verification, hash the verifier's challenge into a separate buffer, and clear `sig` on failure.

### Reproducing

```sh
sh sign-07/reproduce_stale_mask_seed.sh
sh sign-07/reproduce_verify_challenge_fault.sh
```

The witness checks the macro and seed derivation in all six trees, builds each reference set with `malloc` wrapped, signs eight ordinary/faulted pairs back to back, and solves every same-mask pair for s from public data, compared with the key. A run without failures is the control. About 8 seconds.

The second script fails the input copy of the verifier's challenge hash in one verification per level and checks the forgery against three controls; about 5 seconds.

## sign-07-13: The MSIS_2B security assumption in Theorem 4.1 and Lemma 4.1 falls below the 128-, 256- and 512-bit classical targets

Severity: Medium
Status: Proof gap
Layer: Design
Affected: CS-128, CS-256 and CS-512 parameters (Tables 3 and 4, `params.h`) and the security reductions of Theorem 4.1 (`sUF-CMA` via Lemma 4.3) and Lemma 4.1 (classical ROM); EUF-CMA `MSIS_B` and quantum targets are not below target
Discovery: Moderate
Exploitation: Modeled `MSIS_2B` infinity-norm costs are 2^109.21, 2^232.92 and 2^484.72 in Table 4 classical core-SVP (reproduced as 2^109.21, 2^233.02 and 2^484.72 in `lattice-estimator` ADPS16/LGSA) and 2^136.90, 2^255.71 and 2^504.40 in MATZOV/GSA gate-count; no forgery or second-signature attack follows
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #411](https://github.com/ngcc-dev/ngcc-harness/issues/411)

Section 5.2 of `sign-07-spec.pdf` (physical p. 35 / printed p. 34) claims that CS-128, CS-256 and CS-512 correspond to approximately 128, 256 and 512 bits of classical core-SVP security strength, referring to Table 4. Theorem 4.1 (physical pp. 30–31 / printed pp. 29–30) bounds `sUF-CMA` advantage using `MSIS_{n,q,k,ℓ+1,2B2'}` from Lemma 4.3's Computational Unique Response (CUR) proof (physical pp. 29–30 / printed pp. 28–29), and Lemma 4.1 (physical p. 26 / printed p. 25) incurs the same factor-of-2 norm loss when reducing `BSTMSIS_{B2'}` to `MSIS_{2B2'}` in the classical ROM (although §4.3 models `BSTMSIS_{B2'}` directly as `MSIS_{B2'}`). Across all six `params.h` files and `cs.c:165,206`, the verification infinity-norm bounds `(B0', B1', B2') = (B0 - N, B1 - τ, B2 - τ + α/4 + 1 + τ·2^{β-1})` match Table 3 (physical p. 24 / printed p. 23): `(110, 2756, 2812)` at CS-128 (`2B2' = 5624`), `(263, 5341, 7358)` at CS-256 (`2B2' = 14716`), and `(241, 12675, 12550)` at CS-512. At CS-512, `B1' = 12675 > B2' = 12550`, so the actual infinity-norm bound on `z - z'` in Lemma 4.3 is `2B1' = 25350` rather than `2B2' = 25100`.

Table 4 (physical p. 33 / printed p. 32) itself reports the parenthesized `2B` infinity-norm classical core-SVP strengths as `109.21` (`b = 374`, `−18.79` bits below 128), `232.92` (`b = 797`, `−23.08` bits below 256), and `484.72` (`b = 1660`, `−27.28` bits below 512), while bolding only the larger `B` figures (`128.81`, `267.47`) and the CS-512 dual entry. Independent modeling with `lattice-estimator` commit `53da598` (`SIS.lattice`, `m = (k + ℓ + 1)n`, infinity norm) reproduces the ADPS16/LGSA core-SVP costs as `2^109.21` (`β = 374`), `2^233.02` (`β = 798`, vs Table 4's `232.92` at `b = 797`), and `2^484.72` (`β = 1660` at `2B1' = 25350`, confirming Table 4 used `2B1'`; `2B2' = 25100` gives `2^485.60`, `β = 1663`). Under the estimator's default MATZOV/GSA gate-count model, CS-128 exceeds 128 at `2^136.90` (`β = 375`), whereas CS-256 (`2^255.71`, `β = 798`, `−0.29` bits) and CS-512 (`2^504.40`, `β = 1681` at `2B1'`, `−7.60` bits; `2^505.56`, `β = 1685` at `2B2'`, `−6.44` bits) still fall below target. By contrast, the EUF-CMA `MSIS_B` controls (`B2' = 2812`, `7358`, and `B1' = 12675`) exceed 128, 256 and 512 in both models (`2^128.77`/`2^157.35`, `2^267.47`/`2^290.07`, `2^548.67`/`2^560.81`), and Table 4's quantum `MSIS_2B` entries (`95.86`, `204.47`, `425.46`) all exceed the 80-, 128- and 256-bit quantum targets.

All lattice costs above are modeled heuristic estimates rather than full-size attacks. As with `sign-07-10`, no EUF-CMA forgery or second-signature attack follows: solving homogeneous `MSIS_{2B}` neither forges on a fresh message nor directly yields a second valid signature on an already-signed message, because shifting an honest `z` by a nonzero `x` with `‖x‖_∞ ≤ 2B` still requires `z + x` to lie inside the verification box of half-width `B`. Table 4's CS-128 dual entry `119.94` (`b = 445`) is a typographical misprint for `0.292 × 445 = 129.94` and is excluded from this finding per prior 2026-12-03 triage.

Fix: Adjust parameters so `MSIS_{2B}` meets the claimed 128-, 256- and 512-bit classical targets (and use `max(B0', B1', B2') = B1'` explicitly at CS-512 in Lemma 4.3), or scope the headline security claim to EUF-CMA under `BSTMSIS_B` and state the `sUF-CMA` reduction slack explicitly.

### Reproducing

```sh
python3 -B sign-07/reproduce_table4_msis_2b_gap.py
```

The script verifies `params.h`, `conversion.h` and `cs.c` across all six trees, checks `B0'`, `B1'`, `B2'`, `2B1'` and `2B2'`, checks Table 4's `0.292 · b` core-SVP shortfalls (and Table 4 text when `sign-07-spec.pdf` and `pdftotext` are present), and prints the saved `lattice-estimator` (`53da598`) ADPS16/LGSA and MATZOV/GSA figures. Passing `--live-estimator` with a Sage Python environment and `LATTICE_ESTIMATOR_PATH` pinned at commit `53da598` recomputes those estimates live.

## sign-07-14: RansDecAdvance checks its buffer bound only on entry, causing a 1-byte out-of-bounds read on valid rANS counts

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CS-128, CS-256 and CS-512; all six reference and optimized trees (`rans.h` and `encodings.c` are byte-identical across all six)
Discovery: Moderate
Exploitation: A full-length `SIGNATUREBYTES` signature with a valid in-bounds `z2` count (`POLYZ2_PACKEDBYTES - 2`: 153, 163 or 938) reads 1 byte past the signature buffer, crashing `CS_Verify` with `SIGSEGV` at a page boundary; with 1 byte of slack it always rejects (`0/256` tail-byte values accepted); no disclosure, oracle or forgery follows
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #398](https://github.com/ngcc-dev/ngcc-harness/issues/398)

Separate from `sign-07-11`'s unchecked section counts in `sigDecode` (`encodings.c`), `RansDecAdvance` (`rans.h:145–149`) checks `*pptr < end` only once before entering its renormalization loop: `if (x < RANS_BYTE_L && *pptr < end) { uint8_t* ptr = *pptr; do x = (x << 8) | *ptr++; while (x < RANS_BYTE_L); *pptr = ptr; }`. Because the loop condition does not recheck `ptr < end`, a renormalization step that begins at `*pptr == end - 1` and still has `x < RANS_BYTE_L` (`2^23`) after shifting the final in-bounds byte reads one more byte from `end`.

In `sigDecode` (`encodings.c:1509–1548`), the `z2` section starts at `SIGNATUREBYTES - POLYZ2_PACKEDBYTES` (1393, 2999 and 5035 bytes), so the valid maximum count `cnt = POLYZ2_PACKEDBYTES - 2` (153, 163 and 938 bytes — which passes the count validation recommended for `sign-07-11`) places `buf_end = buf + cnt` at `sig + SIGNATUREBYTES` (`encodings.c:1420`). Setting `z2`'s initial state to `0x20000000` followed by zero bytes drives the decoder to renormalize two bytes from `buf_end - 1`, reading `sig[SIGNATUREBYTES]`. Every symbol across all nine decoder tables (`dsyms_z0`, `dsyms_hb_z1`, `dsyms_z2` at all three levels) has `freq >= 1`, so whenever `*pptr < end` holds on entry, `x >= 2^23` guarantees `freq * (x >> scale_bits) >= 2^12` and at most two shifts per call, bounding the over-read past `buf_end` to at most 1 byte whenever `cnt <= section_size - 2`. (`RansDecInit` at `rans.h:111–126` also reads `ptr[0..3]` without checking `end - ptr >= 4`, though for full-length signatures `POLYZ2_PACKEDBYTES - 2 >= 153` keeps `cnt < 4` inside `SIGNATUREBYTES`.)

Across all six trees (`Reference_Implementation` and `Optimized_Implementation` for CS-128, CS-256 and CS-512), under both GCC `-O2` and `/usr/bin/clang -O2`, placing the crafted full-length signature immediately before a `PROT_NONE` guard page (`slack = 0`) crashed `CS_Verify` with `SIGSEGV`, while an honest signature at `slack = 0` was accepted. With `slack = 1`, `CS_Verify` rejected cleanly for all 256 tail-byte values (`0/256` accepted) because `decode_rans` subsequently fails `size_used != len` (`encodings.c:1436`). Under AddressSanitizer (`-O1 -g -fsanitize=address`), all six trees reported `heap-buffer-overflow` `READ of size 1` at `rans.h:147` (`0 bytes after` the `SIGNATUREBYTES`-byte buffer), while honest controls passed cleanly. A patched-loop control adding `&& ptr < end` to `rans.h:147` rejected the crafted signature cleanly at `slack = 0` in all six trees.

Fix: Enforce `ptr < end` on every iteration of `RansDecAdvance` (`rans.h:147`), fail decoding if the input ends before `x >= RANS_BYTE_L`, and verify `end - *pptr >= 4` in `RansDecInit` (`rans.h:111–126`), alongside the count bounds of `sign-07-11`.

### Reproducing

```sh
sh sign-07/reproduce_rans_advance_oob_read.sh
```

The script checks `rans.h` and `encodings.c` in all six trees and tests GCC `-O2` and `/usr/bin/clang -O2` guard-page crashes, `slack = 1` rejection across all 256 tail-byte values, AddressSanitizer `READ of size 1` at `rans.h:147`, honest controls, and a patched-loop control. It takes about 15–20 seconds.

## sign-07-15: With Clang, MultiplyPoly branches on secret challenge and bimodal chunk signs during signing

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: CS-128, CS-256 and CS-512; all six reference and optimized trees (`ntt.c`, `cs.c` and `sampling.c` are byte-identical across all six) when built with Clang `-O2` or `-O3`; GCC builds (`-O0` through `-O3` and `-Os`) and Clang `-O0`/`-O1`/`-Os` are not affected
Discovery: Moderate
Exploitation: Under Clang `-O2`/`-O3`, a local branch-trace observer learns the nonzero challenge signs on rejected attempts in `SampleSign` and all `N` unpublished bimodal chunk-sign bits (`k·τ` evaluations) on every accepted signature in `ScalarMulVector`; no physical timing measurement or key recovery is shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #490](https://github.com/ngcc-dev/ngcc-harness/issues/490)

`MultiplyPoly` (`ntt.c:226–246`, byte-identical across all six Reference and Optimized trees for CS-128, CS-256 and CS-512; LF SHA-256 `67a0f83ec178c11c8f86f922dc690a64471cc9acf5e7c6b8194930ab5979ebf7`) attempts branchless signed multiplication by `a->coeffs[s] ∈ {-1, +1}` using `t = (-a->coeffs[s]) >> 31;` (`:235`), adding `(b->coeffs[n - s + j] ^ t) - t` (`:238`), flipping `t = -t - 1;` (`:240`), and adding `(b->coeffs[j - s] ^ t) - t` (`:243`). The submission provides no Makefile; `README.txt` specifies `-O2`. GCC 15.2.0 (`-O0` through `-O3` and `-Os`) compiles this branchlessly (`test; setg; neg; xor; add`), as does Clang 21.1.8 at `-O0`, `-O1` and `-Os`. Under Clang 21.1.8 at `-O2` and `-O3`, however, LLVM turns the mask arithmetic into conditional branches on the sign of `a->coeffs[s]`: vectorized `test; jg/jle` branches inside the inner loops at `-O2` (`ntt.c:238,243`), and a hoisted `test; jle` branch per nonzero coordinate at `-O3` (`ntt.c:235`).

Two signing paths invoke `MultiplyPoly`, and the second exposes secret bits on **every accepted signature**, beyond issue #490's focus on rejected attempts:
- **Rejected attempts in `SampleSign` (`sampling.c:902,921`).** `MultiplyPoly` multiplies challenge chunks of `c` by secret polynomials `s[j]`; on rejected attempts, `c` is never published.
- **Every accepted signature in `ScalarMulVector` (`cs.c:126` -> `ntt.c:434`, calling `MultiplyPoly` at `ntt.c:440`).** At the end of each accepted chunk iteration, `SampleSign` mutates `c` in place (`sampling.c:966–969`), negating the chunk's coefficients whenever the unpublished bimodal sign bit `bit = rho[0] & 1` is `1` (the same hidden `c_r` signs targeted in `sign-07-3`). `CS_Sign` then passes that mutated `c` to `ScalarMulVector(b, c, coordinates, t0)` (`cs.c:126`), which calls `MultiplyPoly` `k` times across all `τ` nonzero coordinates (`ntt.c:434–442`, call at `:440`). Under Clang `-O2`/`-O3`, `MultiplyPoly` therefore branches directly on all `N` unpublished bimodal chunk-sign bits (`k·τ` evaluations) during every accepted signature. (Separately, `sign-07/constant_time.md` records all-compiler secret-dependent branches and `fre_*[]` table lookups inside `SampleSign`.)

Valgrind 3.26.0 Memcheck (`ctgrind`, with untainted controls reporting `0` errors throughout) confirms the behavior across separate full-matrix audit runs (GCC 15.2.0 `-O0` through `-O3` and `-Os`, Clang 21.1.8 `-O0`/`-O1`/`-O2`/`-O3`/`-Os` across all three sets, and Optimized builds sharing byte-identical `ntt.c`/`cs.c`/`sampling.c`) and the representative subset executed by the standalone witness script below:
- **Standalone `MultiplyPoly`** (only `c.coeffs[coords[i]]` tainted): Clang 21.1.8 reports `714`, `2,777` and `7,446` errors at `-O2` and exact `2·τ` (`46`, `88` and `236`) errors at `-O3` for CS-128, CS-256 and CS-512, versus `0` for GCC 15.2.0 (`-O2`/`-O3` in the witness; `-O0` through `-O3` and `-Os` in full-matrix audit runs) and `0` for Clang `-O0`/`-Os` (CS-128 in the witness; `-O0`/`-O1`/`-Os` across all sets in full-matrix audit runs).
- **Isolated accepted-signature `ScalarMulVector`** (Reference CS-128, untainted `cwave`, one chunk flipped branchlessly by one tainted secret bimodal bit): Clang reports `372` (`-O2`) and `24 = 2·k·taup` (`-O3`) errors versus `0` for GCC `-O2`/`-O3`.
- **End-to-end `CS_Sign`** (Reference CS-128, tainting only `K` inside `sk`): Clang `-O3` hits `MultiplyPoly` (`ntt.c:235`) from both `SampleSign` (`sampling.c:902,921`) and `ScalarMulVector` (`ntt.c:440`), whereas GCC `-O3` reports `0` `MultiplyPoly` hits; signatures verify in both builds.

Rewriting `t = (-a->coeffs[s]) >> 31` in unsigned arithmetic alone (`uint32_t m0 = 0u - ((uint32_t)(-a->coeffs[s]) >> 31)`) without a compiler value barrier still compiles to `test; jle` (`46` Memcheck errors on Reference CS-128) under Clang 21.1.8 `-O3` because LLVM LoopUnswitch splits the loops on the loop-invariant mask. Adding a compiler value barrier (`__asm__ volatile("" : "+r"(m0))` and likewise on `m1 = ~m0`) removes the branches cleanly (`0` Memcheck errors under Clang `-O3`) while producing bit-identical polynomial output.

Fix: Compute the negation masks `m0` and `m1` in unsigned arithmetic in `MultiplyPoly` (`ntt.c:235–245`) and pass both through a compiler value barrier (e.g., inline assembly `"+r"` or a `volatile` read) across all six trees so LLVM cannot unswitch or branch on `a->coeffs[s]`.

### Reproducing

```sh
sh sign-07/reproduce_clang_multiplypoly_branch.sh
```

The script checks that `ntt.c`, `cs.c` and `sampling.c` are byte-identical across all six Reference and Optimized trees, checks Reference CS-128 `MultiplyPoly` disassembly under Clang and GCC `-O2`/`-O3`, runs Valgrind Memcheck on Reference standalone `MultiplyPoly` (CS-128/256/512 under Clang and GCC `-O2`/`-O3`, plus CS-128 Clang `-O0`/`-Os` negative controls), Reference CS-128 accepted-signature `ScalarMulVector` (Clang and GCC `-O2`/`-O3`), and Reference CS-128 end-to-end `CS_Sign` (Clang and GCC `-O3`) against untainted controls, and verifies both the unsigned-only LoopUnswitch failure and the value-barrier fix on Reference CS-128 under Clang `-O3`. It takes about 3–5 seconds.

## sign-07-16: The proof of Theorem 3.2 reverses the AM-GM inequality across all three parameter sets

Severity: Low
Status: Proof gap
Layer: Design
Affected: CS-128, CS-256 and CS-512 specification (§3.4 Proof of Theorem 3.2, physical p. 23 / printed p. 22); all six Reference and Optimized implementations use conservative `M0[]` constants that preserve `p_i <= 1`
Discovery: Trivial
Exploitation: None; setting M_i (M0[] in params.h) to the larger reciprocal-GM expression defines a conservative rejection constant so p_i <= 1 holds across all coordinates in sampling.c, leaving signing correctness and rejection-step indistinguishability unaffected
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #555](https://github.com/ngcc-dev/ngcc-harness/issues/555)

In `sign-07-spec.pdf` §3.4 Proof of Theorem 3.2 (physical p. 23 / printed p. 22; `sign-07-spec.md:747`), the derivation of the per-chunk rejection-sampling repetition constant $M_i$ (needed to enforce $p_i \le 1$ in Lemma B.4) reverses the AM–GM inequality when taking reciprocals, writing

$$M_i \ge \frac{2A^i}{A^{i+1}}\frac{g(\mathbf{x})}{g(\mathbf{x} + \mathbf{r}) + g(\mathbf{x} - \mathbf{r})} \ge \frac{A^i}{A^{i+1}}\frac{g(\mathbf{x})}{\sqrt{g(\mathbf{x} + \mathbf{r})g(\mathbf{x} - \mathbf{r})}}$$

instead of $\le$. Because $\frac{1}{2}(g(\mathbf{x} + \mathbf{r}) + g(\mathbf{x} - \mathbf{r})) \ge \sqrt{g(\mathbf{x} + \mathbf{r})g(\mathbf{x} - \mathbf{r})}$ with equality if and only if $g(\mathbf{x} + \mathbf{r}) = g(\mathbf{x} - \mathbf{r})$, the true inequality on reciprocals is strictly $<$. Evaluated on the exact 1D Centered Multinomial distributions $f_0, f_1, f_2$ (`CM(a_p, b_p)` from `params.h`), the printed $\ge$ step fails strictly across 100% of nonzero interior coordinates $x \in [1, B_p - 1]$ on `CS-128`, `CS-256`, and `CS-512` (`115/115`, `277/277`, and `260/260` on $y_0$ at $r = 1$, max gaps `1.984e-2`, `5.265e-3`, `3.895e-3`; `2778/2778`, `5384/5384`, and `12792/12792` on $y_1$ at $r = \tau'$; `1961/1961`, `2568/2568`, and `9770/9770` on $y_2$ at $r = \tau'$). On the same page, the factored display equation for $M'_i(\mathbf{x})$ (`sign-07-spec.md:759`) omits the outer square root (printing $(M'_i)^2$, while `:735, :765, :771` write $g_i(\mathbf{x}^i + \mathbf{r}^i)$ with a stray subscript and closing parenthesis), whereas `params.h`'s `M0[]` table includes the square root.

Because the true direction is $\le$, setting $M_i$ to at least a verified upper bound on the reciprocal-GM right-hand side (`2^64 / M0[i]` in `params.h`, applied via `Approx(&A, A, M0[i])` at `sampling.c:952–957` across all six Reference and Optimized trees) defines a conservative rejection constant. For each of the $N \in \{6, 15, 20\}$ chunk iterations of `CS-128`, `CS-256`, and `CS-512`, the witness forms a product of coordinate-wise maxima $B_{i,\mathrm{RHS}}$ and verifies `2^64 / M0[i] >= B_{i,RHS}`. This product **upper-bounds** $\sup_{\mathbf{x}} M'_{i,\mathrm{RHS}}(\mathbf{x})$; it is not an exact coordinate-wise supremum of the product. Together with the pointwise AM–GM reversal checked above, this supports $p_i \le 1$ across the sampled coordinates in `sampling.c`. The earlier exact-`sup` notation and numerical acceptance-overhead percentages are withdrawn: the witness does not compute the exact supremum of the product or an exact acceptance overhead.

Fix: Replace the second $\ge$ in the proof of Theorem 3.2 (physical p. 23) with $\le$ (explaining that choosing $M_i$ at or above a verified upper bound on the larger right-hand side suffices to guarantee $p_i \le 1$), restore the outer square root on the factored $M'_i(\mathbf{x})$ product, and remove the stray subscript and parenthesis on $g_i(\mathbf{x}^i + \mathbf{r}^i))$.

### Reproducing

```sh
python3 -B sign-07/reproduce_thm32_amgm_reversal.py
```

The pure-stdlib witness audits `params.h` (`M0[]`) and `sampling.c` across all six Reference and Optimized CS trees (and `sign-07-spec.md` when present), computes the exact 1D Centered Multinomial PMFs $f_0, f_1, f_2$, confirms strict AM–GM reversal across 100% of nonzero interior points at all three levels alongside the $r = 0$ equality control, and verifies `2^64 / M0[i]` against product-of-maxima RHS upper bounds across all chunk iterations, without claiming exact suprema or acceptance overhead, in under a second.

## sign-07-17: `SampleSign` performs secret-indexed lookups into up to 201.6 KiB of Centered Multinomial tables and early-exits `CheckNormPoly` per secret coefficient

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: CS-128, CS-256 and CS-512; all six Reference and Optimized implementations (`sampling.c` and `bits-hints.c` are byte-identical across all six)
Discovery: Trivial
Exploitation: Secret-indexed reads across `43.7`–`201.6` KiB (`700`–`3,227` aggregate 64-byte-line equivalents from `ceil(total_bytes/64)`, not measured physical cache-line footprints) of `.rodata`/`.data` Centered Multinomial tables (`fre_0*`, `fre_1*`, `fre_2*`, `bytelen`) and per-coefficient early-exit branches in `CheckNormPoly` and `bitlength`/`Approx` execute on both rejected and accepted signing attempts (including unpublished partial chunk sums and never-published `z_2`); no physical timing/cache measurement or key recovery is demonstrated; rated Medium under the remediation-burden floor
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) for the prior SampleSign table and early-return triage in sign-07/constant_time.md; Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University for the compiled-code and Valgrind reproduction
Date: 2027-01-01
Original source: [GitHub issue #608](https://github.com/ngcc-dev/ngcc-harness/issues/608)

Across all six Reference and Optimized trees (`{Reference,Optimized}_Implementation/CS-{128,256,512}`), `sampling.c` (SHA-256 prefix `bfd6abad31099e2a`) and `bits-hints.c` (`ec4f0b82d400a707`) are byte-identical. During every signing call (`CS_Sign` at `cs.c:120`), `SampleSign` (`sampling.c:859–973`) executes `N ∈ {6, 15, 20}` sequential chunk iterations (`i = 0 .. N - 1`), accumulating `y ± c^{(i)} · s` across `1 + l + k` polynomials and indexing precomputed lookup tables directly by secret magnitudes `ri = |y[j + 1].coeffs[u] ∓ t.coeffs[u]|` and `|y[j + 1].coeffs[u]|` (`sampling.c:889–896`, `908–915`, `927–934`), followed by `bitlength`/`Approx` (`sampling.c:815–857`), which early-returns on the highest nonzero byte of 128-bit intermediate products and indexes `static int bytelen[256]` (`1,024` B):

| Parameter set | `fre_0` + `fre_0_coe` | `fre_1` + `fre_1_coe` | `fre_2` + `fre_2_coe` | `bytelen` | Total secret-indexed tables |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `CS-128` | `936` + `117` B | `22,240` + `2,780` B | `15,704` + `1,963` B | `1,024` B | **`44,764` B (`43.7` KiB, `700` aggregate line-equivalents)** |
| `CS-256` | `2,232` + `279` B | `43,088` + `5,386` B | `20,560` + `2,570` B | `1,024` B | **`75,139` B (`73.4` KiB, `1,175` aggregate line-equivalents)** |
| `CS-512` | `2,096` + `262` B | **`102,352`** + `12,794` B | **`78,176`** + `9,772` B | `1,024` B | **`206,476` B (`201.6` KiB, `3,227` aggregate line-equivalents)** |

The line-equivalent figures are only `ceil(sum of symbol sizes / 64)`; the witness does not use symbol addresses or alignment to measure physical cache-line footprints.

These secret-dependent accesses leak secret state on **both rejected and accepted** signing attempts:
1. For chunks `i < N - 1`, `y[j + 1]` holds unpublished partial chunk sums even when the overall attempt succeeds.
2. Even on the final chunk `i = N - 1` of an accepted signature, `SampleSign` indexes `fre_1[ri]` / `fre_1_coe[ri]` both before and after adding `c^{(N-1)} s_1[j]` (exposing `|c^{(N-1)} s_1[j]|` alongside public `z_1`), and for `j = l .. l + k - 1` (`fre_2`, `78,176` B at `CS-512`), `z_2 = y_2 ± c · e` is **never published in the signature** (only coarse hints are encoded at `cs.c:126–130`).
3. Before each table pass, `CheckNormPoly` (`bits-hints.c:57–76`, called at `sampling.c:885, 904, 923`) returns `1` at the first coefficient exceeding `bnd`. Its comment claiming per-coefficient overflow probability is independent of secret data was copied from uniform-mask Dilithium and does not hold for CS's non-uniform Centered Multinomial mask `y`, where coordinate rejection probability depends on `|c^{(i)} s[j][u]|`. (`AddorSubPoly` at `ntt.c:205` and `sampling.c:966` also branch on the unpublished bimodal chunk bit `bit = rho[0] & 1`.)

`sign-07-spec.pdf` explicitly claims good side-channel resistance, and this all-compiler `SampleSign` leakage is distinct from `sign-07-15` (Clang-only `MultiplyPoly` sign branch). Under Valgrind 3.26.0 Memcheck on `CS-128`, untainted controls report `0` errors across all builds, whereas tainting secret `s` in `SampleSign` reports `64,512` errors (including 8-byte secret-indexed `fre_1`/`fre_2` loads, `CheckNormPoly`, and `bitlength`) identically across GCC 15.2.0 (`-O2`, `-O3`) and Clang 21.1.8 (`-O2`, `-O3`), and full public-API `sig_sign` (`sig_verify == 0`) reports `69,916` (GCC `-O2`) and `76,309` (Clang `-O2`) errors.

**Correction to issue #608's distribution model and suggested fix:** Issue #608 mischaracterizes `fre_1` and `fre_2` as discrete Gaussian tables and proposes replacing them with Falcon's `expm_p63` Gaussian polynomial approximation. In reality, CS samples from the **Centered Multinomial distribution** `CM(a_p, b_p)` (`D_{a_p,b_p}`, `sign-07-spec.pdf` §2.3–§3.2), and `fre_0`/`fre_1`/`fre_2` tabulate exact scaled combinatorial Centered Multinomial probabilities `2^{fre_p_coe[x]} · Pr[D_{a_p,b_p} = x]`, whose tails diverge from `exp(-c x^2)` and are coupled to Theorem 3.2's `M0[i]` rejection constants (`p_i <= 1`). At `CS-512`, the two `uint64_t` `fre_1`/`fre_2` arrays contain `22,566` entries (`45,132` across all four arrays including the two byte `*_coe` arrays). A full, non-early-rejected pass has `20 × 5 × 512 = 51,200` `fre_1` and `20 × 6 × 512 = 61,440` `fre_2` coefficient visits, with three lookups per visit: `153,600` lookups to each `fre_1`/`fre_1_coe` array and `184,320` to each `fre_2`/`fre_2_coe` array. Naive independent full scans of just the two `fre` arrays would visit `3,766,333,440` elements; including the `*_coe` arrays raises this to `7,532,666,880` individual element visits. Early returns can reduce actual work, but the full-pass total still supports the billions-scale remediation concern. True constant-time remediation therefore requires either a constant-time multinomial/binomial sampler redesign or a verified constant-time piecewise polynomial/rational approximation to Centered Multinomial `log_2` PMF ratios (with re-verified `M0[i]` bounds and regenerated KATs), together with branchless full-polynomial `CheckNormPoly` accumulation and CLZ-based `Approx`, placing this on the Medium remediation-burden floor.

Fix: Replace the `fre_0*`, `fre_1*`, `fre_2*` table lookups and `bytelen`-based `bitlength`/`Approx` in `SampleSign` with either a constant-time linear sweep (where feasible) or a constant-time Centered Multinomial ratio approximation / sampler redesign with re-verified `M0[i]` bounds, accumulate `CheckNormPoly` branchlessly across all `n` coefficients, and mask the `bit` sign flips in `AddorSubPoly` and `sampling.c:966`.

### Reproducing

```sh
sh sign-07/reproduce_samplesign_cdt_checknorm_sidechannel.sh
```

The standalone shell witness verifies byte-identity of `sampling.c` and `bits-hints.c` across all six Reference and Optimized trees, checks four sampled CS-128 `fre_1` ratios against Centered Multinomial `CM(a_1, b_1)` at relative error `< 1e-15` plus a separate Gaussian-tail divergence check (not every table/level), checks exact `nm -S` table byte sizes (`44,764` / `75,139` / `206,476` B across `CS-128`/`256`/`512`), and runs Valgrind Memcheck on isolated `CheckNormPoly`, `SampleSign` (`0` clean vs `64,512` tainted across GCC and host x86-64 Clang `-O2`/`-O3`), and full `CS-128` `sig_sign` (`sig_verify == 0`). It takes about 3 seconds.

## sign-07-18: Unchecked `init_random_number` OOM in `sampling.c` enables single-fault `sig_verify` universal forgery and `sig_keygen` full signing-key recovery

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: CS-128, CS-256 and CS-512; all six Reference and Optimized implementations (`sampling.c`, `cs.c` and `symmetric.h` are byte-identical across all six)
Discovery: Moderate
Exploitation: A single `init_random_number` allocation failure on `SampleInBall` inside `sig_verify` zeroes the DRNG state and accepts a 0-key universal forgery computed from `pk` alone on any chosen message (`sig_verify == 0`); persistent/targeted allocation failure across `ExpandS` in `sig_keygen` deterministically zeroes `(s, e)` expansion so anyone recovers the complete signing key from `pk = (rho_0, t_1)` alone and produces universal unfaulted forgeries (`sig_verify == 0`); capped at Medium because the failing fixed-size allocation is in contest helper `drng.c`
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University (unchecked init_random_number OOM sites in sampling.c); Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (sig_verify single-fault universal forgery and sig_keygen persistent-OOM full signing-key recovery)
Date: 2027-01-01
Original source: [GitHub issue #625](https://github.com/ngcc-dev/ngcc-harness/issues/625)

In all six Reference and Optimized CS trees (`{Reference,Optimized}_Implementation/CS-{128,256,512}`), `symmetric.h:14–15` aliases `H_Init` and `G_Init` directly to contest `init_random_number` (`drng.c`), and `sampling.c` discards their return codes at all four internal XOF/sampler initialization sites:

1. `SampleInBall` (`sampling.c:19`, `H_Init(&state, rho, HBYTES);`), invoked by both `CS_Sign` (`cs.c:118`) and **`CS_Verify` (`cs.c:169`)**;
2. `RejNTTPoly` (`sampling.c:172`, `G_Init(&state, rho, SEEDBYTES + 2);`), invoked `k · l` times by `ExpandA` (`sampling.c:284`) in `CS_KeyGen`, `CS_Sign`, and `CS_Verify`;
3. `RejBoundedPoly` (`sampling.c:252`, `H_Init(&state, rho, SEEDBYTES + 2);`), invoked `l + k` times by `ExpandS` (`sampling.c:294, 297`) in `CS_KeyGen` (`cs.c:35`); and
4. `SampleSign` (`sampling.c:871`, `H_Init(&state, rho, HBYTES + 2);`), invoked in `CS_Sign` (`cs.c:120`).

When `SM3_DRNG_Instantiate` (`drng.c:238–263`) fails its fixed-size `55`-byte `seed_material = malloc(...)` at line `244`, it has already executed `memset(drng, 0, sizeof(*drng))` (`:243`) and returns `DRNG_MEMORY_ALLOCATION_FAILED`, which `sampling.c` ignores before squeezing deterministic stream bytes from the all-zero `DRNG_ctx = {0}` via non-allocating `get_random_number`.

Issue #625 tested single-call `ExpandA[0][0]`, single-call `ExpandS[0]`, and `sig_sign`, proposing `Medium` for silent key-generation corruption and invalid `rc = 0` signatures. Extending the analysis to `CS_Verify` and full `ExpandS` establishes **two independent public-data (`Q1 = Yes`) breaks** across all parameter sets, which support the **Medium** rating under the allocation-failure rules:

1. **0-key single-fault universal forgery in `sig_verify` (`CS_Verify`, `cs.c:169`).** In `CS_Verify`, `ExpandA(A, rho)` executes `k · l` `init_random_number` calls (`9` at `CS-128`, `9` at `CS-256`, `30` at `CS-512`), and call `k · l + 1` is `SampleInBall(&cp, coordinates, cwave)`. When that single `55`-byte `malloc` fails, `SampleInBall` expands the all-zero `DRNG_ctx` into a fixed, publicly precomputable challenge polynomial `c_0` **completely independent of `cwave`**. Against any completely unfaulted honest public key `pk` (with zero access to `sk` and zero observed signatures) and **any chosen message `M`**, setting `z = 0` (`z_0 = 0, z_1 = 0, h = 0`) makes `CS_Verify` compute `cp = z_0 - c_0 = -c_0` (`cs.c:170`) and `w_0 = A z_1 - z_0 (t_1 · 2^\beta) = 0` (`cs.c:182–187`). Precomputing `w_1 = HighBitsVector(ExchangeModulus(0, -c_0))` (`cs.c:188–191`), `cp_par = CheckParityPoly(-c_0)`, and `cwave = H(H(H(pk) || M) || w1Encode(w_1) || SimpleBitPack(cp_par))` (`cs.c:173–197`) and encoding `forged_sig` via `sigEncode(forged_sig, cwave, 0)` (`sigEncode == 0`) satisfies both `mu == cwave` (`cs.c:198`) and the final `CheckNormVector` bound (`cs.c:206`), so `sig_verify` returns `0` (valid)!
2. **Complete signing-key recovery from `pk` alone under `ExpandS` OOM in `sig_keygen` (`cs.c:35`).** `CS_KeyGen` publishes `rho_0` verbatim inside `pk = (rho_0, t_1)` (`cs.c:46`). If OOM persists across `ExpandS`'s `l + k` `RejBoundedPoly` calls (`calls k · l + 1 .. k · l + l + k`, i.e., `6` calls at `CS-128`/`CS-256`, `11` at `CS-512`), `sig_keygen` returns `0` with every secret `(s[i], e[j])` polynomial sampled from `DRNG_ctx = {0}`. From **public `pk` alone**, an attacker decodes `rho_0`, expands `A_0 = ExpandA(rho_0)` and `(s_0, e_0)` from `DRNG_ctx = {0}` (matching `t_1` in `pk`), packs `sk_rec`, and signs arbitrary messages accepted by **completely unfaulted honest `sig_verify` (`rc == 0`)**.

Live C verification with `-Wl,--wrap=init_random_number,--wrap=malloc` across `Reference_Implementation/CS-128` (GCC 15.2.0 and Clang 21.1.8 `-O2`), `Optimized_Implementation/CS-128` (GCC `-O2`), and `Reference_Implementation/CS-256` (GCC `-O2`) confirmed both attacks (`unfaulted_v = 1`, `single_oom_v = 0` with `ooms = 1` on `sig_verify`; `kg_rc = 0`, `t1_match = 1`, `sign_rc = 0`, `unfaulted_verify = 0` on `sig_keygen`). Under the repository's allocation-failure classification rules, public-data forgery/key-recovery (`Q1 = Yes`) triggered through a fixed-size allocation inside contest provisional helper `drng.c` (`Q2 = contest helper`) is capped at **Medium** (distinct from `sign-07-12`, which covers `auxfunc.c:pseudoXOF` OOM in `H()` and candidate `malloc` NULL dereferences in `cs.c:74, 157`).

Fix: Change `SampleInBall`, `RejNTTPoly`, `ExpandA`, `RejBoundedPoly`, `ExpandS`, and `SampleSign` to check every `H_Init` / `G_Init` (`init_random_number`) return value, zeroize partial outputs on failure, and propagate a non-zero error code out of `CS_KeyGen`/`sig_keygen` and `CS_Sign`/`sig_sign` (and `false` / non-zero out of `CS_Verify`/`sig_verify`).

### Reproducing

```sh
sh sign-07/reproduce_sampling_rng_oom_forgery_keyrec.sh
```

The standalone shell witness audits `sampling.c`, `cs.c`, and `symmetric.h` across all six Reference and Optimized trees and runs live linker-wrapped OOM verification on `Reference_Implementation/CS-128` (GCC and host x86-64 Clang), `Optimized_Implementation/CS-128`, and `Reference_Implementation/CS-256`, demonstrating both single-fault 0-key `sig_verify` universal forgery against an unfaulted honest keypair and `ExpandS`-OOM full signing-key recovery from `pk` alone verified by unfaulted `sig_verify`. It takes under 2 seconds.
