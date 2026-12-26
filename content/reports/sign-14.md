<!-- synchronized report: sign-14/report.md -->
Candidate: Lynxer
Family: VOLE-in-the-head signature
Archive: [Lynxer.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Lynxer.zip) (SHA-256: `34d863f7df8979c4a5e27fcfe657ed54e81905115c0afc8ef749f50af432f928`)

## sign-14-1: A degenerate QuickSilver witness gives universal public-key-only forgeries

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Lynxer-256s/f, -384s/f, and -512s/f; the 160-bit sets use different constraints
Discovery: Non-trivial
Exploitation: Comparable to one honest signature; full-size forgeries reproduced at all six affected parameter sets
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-27
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JMTZL5V7ROPXSFJQWRHIOKLORGI5AJSN/) and [pinned public analysis and reproducer](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/d03848f40a49a1d1d146e33c88ce251ac092439d/Lynxer)
Follow-up source: [Lynxer team's confirmation and fix](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TJ3HPFROBMZMNMEHDEC3IQRO7R7QHQAQ/)

Additional reference: [Liu et al., ePrint 2026/2235](https://eprint.iacr.org/2026/2235)

The specified QuickSilver relation fails to enforce two nonzero conditions. Set the purported Lynx key to the public constant `c3` and the first S-box output `v1` to zero. Every term in the first constraint then vanishes; the final constraint loses the public target because both its products contain either `v1` or `k+c3`. The attacker publicly evaluates the second S-box to satisfy the sole remaining constraint. This gives a false witness for every public key and message without a signing query or Lynx preimage.

We reran the pinned attack against all six affected full reference parameter sets. Each secret-key buffer was erased before attack construction, direct Lynx evaluation confirmed that the forged key was not a victim preimage, the ordinary submitted verifier accepted the fresh-message signature, and a changed-message control rejected. The 160-bit relations differ and do not have this branch.

The Lynxer team confirms the flaw and reports that the Center for Cryptology Study at Tsinghua University found it independently. The archived Round 1 submission remains the target of this finding.

Liu et al. independently formalize the same null-branch witness mechanism, prove public-key-only forgery for the affected 256-, 384-, and 512-bit Lynxer relations, and report accepted fresh-message forgeries. Their separate Lynx-192 analysis concerns another upstream variant and does not extend this finding to the archived NGCC 160-bit sets.

On 2026-09-29 the Lynxer team also [released a targeted modification note](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3HMAZXK7HD6JDLF5BJVYWDECM2SF5N3M/) for its later revision, not the archived Round 1 package tested here.

### Proposed fixes

The [Lynxer team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TJ3HPFROBMZMNMEHDEC3IQRO7R7QHQAQ/) proposes replacing the original S-boxes with inversion as described in [ePrint 2026/1099](https://eprint.iacr.org/2026/1099). Its later [targeted-modification note](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3HMAZXK7HD6JDLF5BJVYWDECM2SF5N3M/) describes an additional proposal for the revised construction. This section records the proposals without evaluating them.

### Reproducing

```sh
make -C sign-14 exploit-public-forgery
```

The wrapper checks out the pinned public reproducer, verifies the official source-archive hash, compiles against the archived reference code, and runs all six positive and changed-message controls. It requires Git, curl, unzip, and a C compiler.

## sign-14-2: A shared TCCR tweak enables one-signature multi-target key recovery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Lynxer-256s/f, -384s/f, and -512s/f; the 160-bit sets remain above their 128-bit target
Discovery: Moderate
Exploitation: About 2^248.2, 2^375.6, and 2^503.2 TCCR evaluations from one signature
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UG3RQWO5YK7WWMXM5KRTAE457PKIAI62/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/fffffb85983e71188430446f526ede3a211aded0/lynxer-bavc-tccr-multitarget)
Follow-up source: [Lynxer team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LI25TET2FFYRZPAZQLLQAYHDN7V7NGOJ/)

Within one BAVC tree, every expansion uses the same `(s,iv)` tweak; the bit entering `TCCR` selects an output block, not a node position (reference `tccr.c:13–55`, `bavc.c:50–64`; optimized `prgs.hpp:494–540`). The non-padding nodes published in `decom_I`, at most `T_open`, are therefore simultaneous targets for one enumeration of a hidden parent. A hit reconstructs the hidden leaf, `u_0`, the witness, and its first `lambda` bits—the OWF signing key. This contradicts the single-target argument in §8.2.2 (physical pp. 68–69); the construction and opening are specified in §§5.4.1 (p. 34) and 5.9.8 (p. 51).

For a signature containing `T` actual targets this costs about `2^lambda/(T+1)`. The `T_open` maxima give optimistic thresholds near `2^248.2`, `2^375.6`, and `2^503.2`; a concrete transcript must use its actual target count. Each candidate parent changes the TCCR key `x_R||iv`, so a candidate test costs about one key schedule and one block-cipher call (§5.9.8, physical p. 51). The pinned package checks the tree relations and separately demonstrates a scaled key recovery and fresh-message forgery by targeting the public leaf commitments. The full-width tree-node enumeration is a theoretical below-target attack, not a practical forgery demonstration; its costs miss the 256-, 384-, and 512-bit claims, hence Critical. For the 160-bit profiles the analogous cost is about `2^153`, above the NGCC 128-bit target but below Lynxer's stated 160-bit aim (§6.1, physical p. 53).

### Proposed fixes

The Lynxer team proposes redefining the tweaks as node-index tweaks. Xiong and Wang's [follow-up](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MMFK7Z4EON66VU7Z3DCJ4QGVFDWMRYCB/) additionally proposes making the node index an actual TCCR input. These proposals are recorded without evaluating them.

### Reproducing

```sh
./sign-14/reproduce_tccr_multitarget.sh
```

## sign-14-3: Fixed leaf-commitment tweaks enable multi-target key recovery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Lynxer-256s/f, -384s/f, and -512s/f; the 160-bit sets remain above their 128-bit target
Discovery: Moderate
Exploitation: About 2^251.5/2^250.9, 2^378.9/2^378.3, and 2^506.5/2^505.8 evaluations for the s/f profiles
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance; leaf-commitment extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UG3RQWO5YK7WWMXM5KRTAE457PKIAI62/), [leaf-index follow-up](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MMFK7Z4EON66VU7Z3DCJ4QGVFDWMRYCB/), and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/fffffb85983e71188430446f526ede3a211aded0/lynxer-bavc-tccr-multitarget)

The independent leaf commitment discards any node identity and calls `prg_2_lambda(seed,iv,0)` for every leaf (`bavc.c:85–91,142–150`; archived optimized `vector_com.inc:1090–1115`). One signature publishes a hidden-leaf commitment for each of `tau` VOLE instances (§5.4.7, physical p. 38; §8.2.3, physical p. 69). An enumeration can therefore test each candidate against all `tau` public commitments at once. A hit reconstructs the hidden leaf; the public correction values then give `u_0` and the witness, whose first `lambda` bits are the signing key.

The resulting cost is about `2^lambda/tau`, below the 256-, 384-, and 512-bit claims by about 4.5–6.2 bits. The leaf commitment is computed by a separate PRG call, not by the TCCR tree expansion, so this route does not depend on the tree's TCCR tweak. For the 160-bit profiles the cost is about `2^156`, above the NGCC 128-bit target but below Lynxer's stated 160-bit aim (§6.1, physical p. 53). No full-width search was run.

### Proposed fixes

Xiong and Wang propose including the leaf index in `LeafHash`. This records the proposal without evaluating it.

### Reproducing

```sh
./sign-14/reproduce_tccr_multitarget.sh
```

The scaled run searches against the public hidden-leaf commitment, recovers the key, and forges. The `1/tau` full-size multi-target accounting is a counting certificate.

## sign-14-4: The quantum EUF-CMA proof misses every target through its TCCR error term

Severity: High
Status: Proof gap
Layer: Design
Affected: Lynxer-160/256/384/512 S/F
Discovery: Moderate
Exploitation: At one signing query the submitted bound gives about 22, 117, 116, and 244 proof-error bits against 80-, 128-, 192-, and 256-bit quantum targets; no attack follows
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-05

Theorem 9.13 (physical p. 115) includes a quantum TCCR term `O(D/2^(lambda-n))`, independent of the attacker's work, where `n` is the block size: 128 for the 160/256-bit profiles and 256 for the 384/512-bit profiles (Table 7, physical p. 57). Lemma 9.11 (physical pp. 91–92) uses `D=(2 ceil(log2 L)+5) tau`, doubles the TCCR advantage, and multiplies by the number of commitments. Theorem 9.5 (physical pp. 92–93) sets that number to the signing-query count `Q_sig`.

Ignoring the hidden constant, this contributes about `2 Q_sig D/2^(lambda-n)` to the quantum EUF-CMA bound. At `Q_sig=1` its negative base-two logarithm is 22.1/21.7, 117.3/116.9, 116.6/116.3, and 244.2/243.8 bits for the s/f profiles. All miss their target, and the term grows with signatures. These are proof-error exponents, not attack costs. The bound is not shown tight, and this finding demonstrates no forgery or key recovery.

### Reproducing

```sh
python3 sign-14/reproduce_quantum_tccr_bound.py
```

## sign-14-5: The 160-bit sets add the first Lynx constant to both S-box inputs

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Lynxer-160s and Lynxer-160f; reference and optimized implementations
Discovery: Trivial
Exploitation: The implemented one-way function differs from the specified one, and a signer or verifier written from the specification does not interoperate; no attack shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, using MechCrypto
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-14_Lynxer)

Lynx is specified as `v1 = S1(k + c1)` and `v2 = S2(L0(k) + c2)` (Eq. 5 and 6, physical p. 22). `Lynx.SampleMatVec` derives `c1` and `c2` as two separate slices of the expanded `iv_owf` (§5.5.1, physical p. 39), and `Lynx.ExtendWitness` adds `c2` to `L0·k` for λ = 160 (§5.5.2 line 4, physical p. 40).

The 160-bit code never uses the second constant. `owf_lynx_160` loads only `mats.C0` and computes `v1 = S1(k + c0)` and `v2 = S2(L0k + c0)` (`owf.c:600–605`). The witness extension does the same (`owf.c:763–766`), and the QuickSilver prover and verifier for λ = 160 load only `C0` (`quicksilver.c:335,396`). `lynx_init` still squeezes both constants (`lynx_matrices.c:484–485`), so `C1` is generated and discarded. The paths for 256, 384 and 512 bits use `C0` for the first S-box and `C1` for the second (`owf.c:654–661`). The optimized tree makes the same choice and says so in a comment, "160-bit: S2 uses c0 (same as S1)" (`lynx_owf.hpp:50–51`).

Key generation, signing and verification in the submitted code agree with each other, and the KATs were produced by this function. An implementation of the specified Lynx-160 computes a different public value `t` from the same `(iv_owf, k)` and cannot verify the submitted signatures. The two S-box inputs share one constant where the design has two independent ones; no consequence for one-wayness was derived. The specification states `c2` in three places, so this is a conflict and not a misprint.

### Reproducing

```sh
sed -n '600,605p' sign-14/Implementations/Reference_Implementation/Lynxer-160f/owf.c
grep -n -A1 '160-bit: S2 uses c0' sign-14/Implementations/Optimized_Implementation/Lynxer-160f/lynx_owf.hpp
```

This is a source witness.

## sign-14-6: The sampled linear layers are read with the wrong row stride, which puts Lynxer-160 key recovery at about 2^141.5

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Lynxer-160s/f (key recovery below the design level); Lynxer-256s/f and Lynxer-384s/f (rank loss, no attack below target); reference and optimized implementations; Lynxer-512s/f are unaffected
Discovery: Non-trivial
Exploitation: Key recovery from the public key in about 2^141.5 bit operations at Lynxer-160: 2^100 guesses, each solved by degree-3 XL, run at full size for the correct guess on two keys; below the specified 160-bit level, above the 128-bit NGCC target; no route below target at 256 or 384 bits
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance; rank measurement and key-recovery route by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-14_Lynxer)

The specification samples `L0`, `L1` and `L2` as invertible λ×λ binary matrices (footnote 4, physical p. 23; physical p. 60). `lynx_init` stores them in `uint64_t L[512][8]`, eight words per row (`lynx_matrices.h:15–23`), but the one-way function and the QuickSilver constraints read them with ⌈λ/64⌉ words per row (`owf.c:595–597,648–650,678–680`; `quicksilver.c:325–327,786–788,1038–1040`). Only λ = 512 is read as stored; `L3` is copied in contiguously. The optimized tree and the KATs share the behaviour (`owf_proof.inc:169–182`). As read, the matrices have rank 100 of 160, 128 of 256 and 382 to 384 of 384, and adding a kernel vector of `L0` to the key leaves the second S-box output `v2` unchanged.

At λ = 160 this gives a key-recovery route. Guessing `u = L0(k)`, one of 2^100 values, fixes `v2 = S2(u + c0)` and `L2(v2)`, so the output `y = L1(v1)·L2(v2) + L3(k + v1 + v2)` is linear in `(k, v1)` and leaves 60 unknowns. The inverse S-box `v1 = (k + c0)^-1` gives the relations `x·v1 = 1`, `x²v1 = x`, `xv1² = v1`, `x⁴v1 = x³` and `xv1⁴ = v1³` with `x = k + c0`: 800 quadratic equations, which plain XL solves at degree 3. On two keys from the submitted code, the correct guess solved to the secret key in 2^35.5 word operations, about 14 seconds, and a wrong guess was inconsistent. The total is about 2^141.5 bit operations, against the specified 160-bit level and the 2^184.6 of Table 14 (physical p. 63). The guess-and-determine argument (physical p. 64) assumes that guessing an S-box input costs 2^λ.

The route stays above the NGCC target for this set, 128 bits classical; a Grover search over the guesses with a degree-2 oracle is estimated at about 2^85.6 gates, against 80 bits quantum. At λ = 256 the 2^128 guesses leave 384 unknowns because of the `(k + c2)^-1` factor, and no per-guess solver below 2^128 was found. The 2^100 enumeration was not run.

### Reproducing

```sh
sh sign-14/reproduce_matrix_stride.sh
sh sign-14/reproduce_lynx160_key_recovery.sh
```

The first script measures the ranks in Lynxer-160f, -256f, -384f and -512f built from the unmodified sources, and checks the invariance of `v2` through the exported `lynx_extend_witness` (about 30 seconds). The second builds the submitted Lynxer-160f code and the XL solver `sign-14/reproduce_lynx160_xl.c`, solves the system for the correct guess from the public key, and requires the secret key, the same `y`, and rejection of a wrong guess (about 35 seconds per seed; OpenMP and BMI2).

## sign-14-7: A failed buffer allocation drops the message, so a signature on the empty message verifies for long messages

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All eight Lynxer reference sets in the default `-DXOF_PSEUDO` build; the optimized trees buffer in a `std::vector`, which throws instead (by source), and the SHAKE build streams its input
Discovery: Moderate
Exploitation: Under a memory limit, a verifier accepts one signature on the empty message for every message long enough that buffering it fails, and the attacker chooses the length
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #127](https://github.com/ngcc-dev/ngcc-harness/issues/127)

Signing and verification compute (µ, s) := MsgHash(pk, msg) = XOF(0x00 ‖ iv_owf ‖ t ‖ msg) (§5.2.2 line 6 and §5.2.3 line 3, physical pp. 27–28; §5.9.1, p. 49), and the default build realizes XOF with the contest's one-shot `pseudoXOF` (§5.9.10, p. 52). `xof.h` therefore collects the input in a heap buffer. `hash_update` grows it with `realloc` and returns without copying the data or reporting anything when that fails (`xof.h:60–75`). `hash_mu_s` absorbs the message last (`voleith_impl.c:151`); only that update needs a large buffer, the next power-of-two multiple of 256 bytes above the buffered length plus |msg|, between |msg| and 2|msg| bytes. If it fails, µ and s are exactly those of the empty message.

At all eight sets, failing that `realloc` once made a signature on "" verify for a 1 MiB message and for the same message with one bit flipped; without the failure both were rejected. A signer whose `realloc` failed returned 0 with a signature that verified for "" and not for its message. At Lynxer-256f, with no injected failure, `RLIMIT_AS` made `hash_update`'s 512 MiB request for a 300 MiB message fail, with the same acceptance.

The failing buffer is the candidate's own, and its size is set by the attacker's message, so a long message makes it fail under a memory limit. The accepted messages were never signed; the attacker needs one signature on the empty message, or any signature that a memory-limited signer returns for a long message.

Fix: Return a status from `hash_update` and `hash_squeeze`, check `pseudoXOF`'s result, and reject or fail on error, or hash the message through a streaming front end.

### Reproducing

```sh
sh sign-14/reproduce_dropped_message.sh
```

The script checks the silent return in the eight copies of `xof.h`, the message update in `hash_mu_s` and the `-DXOF_PSEUDO` default, then builds the four "f" sets with `realloc` wrapped to fail the message buffer once per call. It takes about a minute; `NGCC_LONG=1` adds the "s" sets and the `RLIMIT_AS` check (about 5 minutes, 1 GB of memory).

## sign-14-8: The AES key-schedule cache is shared between calls, so concurrent signing and verification fail

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Lynxer-160, -256 and -384 (f and s) reference implementations (byte-identical `enc.c`); run for Lynxer-160f and -384f. The 512-bit sets do not reach the cache, and the optimized trees have none.
Discovery: Trivial
Exploitation: While another thread of the process signs or verifies, signatures produced are invalid and honest signatures are rejected; no forged or altered input was accepted
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; signing failures by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ZDOIGLXDENYBAJ7W6KOP7SND3YY4U3HL/)
Follow-up source: [GitHub issue #144](https://github.com/ngcc-dev/ngcc-harness/issues/144); [Lynxer team's 2026-12-15 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4T2KDJVEJJVRVZXP7GOTF2EGRMZLP2WG/)

`enc()` keeps the last expanded AES-192, AES-256 or Rijndael-256 key schedule and its key in four function-static variables and expands a new schedule only when the key differs (`enc.c:559–583`). The PRG and TCCR calls of the BAVC tree, the leaf commitments and the VOLE expansion all go through it (`prg.c:42,47`, `tccr.c:43`), in signing and in verification. Nothing locks the cache, so between one call's check or expansion and its encryption another thread can install a different schedule. The 512-bit sets return through SHACAL-2 first (`enc.c:554–557`).

With the Makefile flags (GCC 15.2, `-O3 -march=native`, pseudo-XOF) and the ICCS DRBG serialised, one thread signing while another verified an honest signature under a different key gave invalid Lynxer-160f signatures in 6/6 to 20/20 runs and rejected 7/8 to 18/18 verifications; Lynxer-384f gave 4/4 and 6/7. In an instrumented copy, about a quarter of the signer's block encryptions used another call's schedule. While three threads verified honest signatures, a fourth rejected all 360 forged inputs under pk_A (one-bit-altered message, one-bit-altered signature, another key's signature). One thread, a thread-local cache and Lynxer-512f gave no failures.

The ICCS API does not promise thread safety, and the single-threaded security game is unaffected.

In a [2026-12-15 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4T2KDJVEJJVRVZXP7GOTF2EGRMZLP2WG/), the Lynxer team confirms that the cache is not thread-safe and affects the Lynxer-160, -256 and -384 reference implementations, and says that its next revision of the reference implementation removes the shared state, keeps the key-schedule reuse and adds concurrent verification to its regression tests, with no change to the specification or the signature format.

Fix: Keep the expanded key schedule in per-call storage and clear it after use.

### Reproducing

```sh
sh sign-14/reproduce_thread_race.sh
```

The witness checks the cache in all eight reference trees and builds Lynxer-160f with the Makefile flags and the DRBG serialised. It runs signing next to verification with single-thread and thread-local-cache controls, then counts forged inputs accepted during concurrent verification. It takes 30–45 seconds.

## sign-14-9: The third challenge reserves no bit for the degree-2 QuickSilver check, so a key-free forgery costs 2^(λ−1) hash calls

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Lynxer-256s/f, -384s/f and -512s/f, specification and both implementations; the 160-bit sets remain above their 128-bit target
Discovery: Moderate
Exploitation: Fresh-message forgery from the public key, succeeding with probability 2^(1−λ) per third-challenge hash call: about 2^255, 2^383 or 2^511 calls; the full-size search was not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; the same rule in ReSolveD-alpha was reported by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #175](https://github.com/ngcc-dev/ngcc-harness/issues/175)

The signer hashes chall2, ã1, ã0 and a counter into the λ-bit chall3 until its last w_grind bits are zero (Lynxer.Sign lines 20–30, physical p. 27). The other λ − w_grind bits open the τ instances (§5.3.1, pp. 29–30; §6.2, p. 54), and all of chall3 is the QuickSilver key Δ. The verifier recomputes ã0 = q̃(Δ) + ã1·Δ and accepts if the hash reproduces chall3 (p. 28; `quicksilver.c:951–977`, `voleith_impl.c:430,497–504`). The constraints have degree 2 (§5.6.1, p. 41; `voleith_impl.c:17–20`; optimized `constants.hpp:169`). In all eight sets the decoder reads exactly λ − w_grind bits and the grinding check the other w_grind (`instances.c:33,37`; optimized `parameters.hpp:272`). No checked bit lies outside Δ.

A prover without the key extends another key's witness and commits honestly. The verifier's q̃(Δ) is then EΔ² + e1Δ + e0, with E ≠ 0 and every coefficient known to the prover. Setting ã1 = E(z1 + z2) + e1 and ã0 = E·z1z2 + e0 makes the check hold at two admissible values z1 and z2 whose openings fit T_open. ã1 and ã0 are absorbed before the counter (`voleith_impl.c:219–238`; optimized `voleith.inc:342–346`), so each counter value costs one hash call and succeeds with probability 2^(1−λ). Theorem 9.2 (p. 76) states this error as ε3 = 2/2^λ, while §6.1 (p. 53) requires soundness at the classical level.

The expected cost is 2^255, 2^383 and 2^511 calls, one bit below the 256-, 384- and 512-bit levels. Exhaustive key search has the same mean, but within any budget well below 2^λ calls this forger succeeds about twice as often. The 160-bit sets need about 2^159 calls, above their 128-bit NGCC target.

Fix: require log2 d = 1 more zero bit of a longer chall3, outside Δ; raising w_grind within λ bits does not change the per-call probability.

### Reproducing

```sh
sh sign-14/reproduce_chall3_degree.sh
NGCC_LONG=1 sh sign-14/reproduce_chall3_degree.sh
```

The script checks the cited lines in all 16 trees and counts the decoded and zero-checked chall3 bits. For each reference set it runs the shipped QuickSilver prover and verifier: an honest proof is accepted; another key's witness leaves the residual EΔ² with E ≠ 0; both planted roots are accepted, other admissible Δ are not, and a degree-1 control plants one root. A GF(2^14) model compares the grind with key search. It takes about 100 seconds; `NGCC_LONG=1` tests 32 random Δ per check instead of 4.

## sign-14-10: The Lynxer-160 S2 constraint holds for any output at a zero input, so most public keys admit a key-free forgery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Lynxer-160s and Lynxer-160f as specified; the reference and optimized trees encode the same constraint, but the submitted build reads L0 at rank 100 and does not reach the branch; the 256-, 384- and 512-bit S2 constraints have the same form (specification reading only)
Discovery: Moderate
Exploitation: Fresh-message forgery from the public key alone, at about the cost of one signature, for 61% of keys; 100 of 100 full forgeries accepted by the reference verifier with L0 read as sampled
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #187](https://github.com/ngcc-dev/ngcc-harness/issues/187)

For λ = 160, QS.LynxProve and QS.LynxVerify check z1 = v1·(k + c1) + 1, z2 = (L0(k) + c2)·v2 + L0(k)^(2^67) + c2^(2^67) and z3 = L1(v1)·L2(v2) + L3(k + v1 + v2) + t (lines 9, 15 and 21, physical pp. 41–42; lines 14, 20 and 26, p. 44). With x = L0(k) + c2, z2 = x·v2 + x^(2^67) fixes v2 only for x ≠ 0. §4.1 requires honest keys to avoid zero S-box inputs (p. 23); the relation does not. L0 is invertible and derived from iv_owf (§5.5.1, pp. 38–39), so k* = L0^−1(c2) is public, z1 fixes v1 = (k* + c1)^−1, and z3 becomes the GF(2)-linear system L1(v1)·L2(v2) + L3(v2) = t + L3(k* + v1). If it is consistent, (k*, v1, v2) satisfies all three constraints without a Lynx preimage. Both reference trees (`quicksilver.c:366–372,428–438`) and both optimized trees (`owf_proof.inc:290–300`) encode z2 this way. The S2 constraints of the 256-, 384- and 512-bit sets (pp. 42–43, lines 33, 52 and 72) also vanish at a zero input; this was read from the specification and not run.

A random 160 × 160 system is consistent with probability 0.610. In copies of Lynxer-160f with L0 to L2 read as stored, 4,896 of 8,000 keys (61.2%) gave a witness, and 4,885 of 8,000 (61.1%) with c2 in S2 as specified; the ranks matched random matrices. For 60 such keys at Lynxer-160f and 40 at -160s, the tree's prover signed a fresh message with the witness and the public t, and its verifier accepted every signature; a flipped message bit and a flipped bit of v2 were rejected, and k* was never a preimage of t.

The submitted code reads L0 with three words per row from rows stored with eight (`owf.c:595`, `quicksilver.c:325,392`), so L0 has rank 100 as read, and c0 lay outside its image for all 2,000 keys tested. Any reader that uses the sampled matrices reaches the branch. The other 39% of keys are not forged this way.

Fix: Constrain the S2 input to be nonzero, for example by committing to (L0(k) + c2)^−1 and checking that its product with L0(k) + c2 is one, or use an S-box whose constraint is strict.

### Reproducing

```sh
sh sign-14/reproduce_lynx160_null_branch.sh
NGCC_LONG=1 sh sign-14/reproduce_lynx160_null_branch.sh
```

The script checks the cited lines in the 160-bit reference and optimized trees and builds temporary copies of Lynxer-160f as submitted, with L0 to L2 read as stored, and also with c2 in S2. From each public key alone it solves for the witness, forges with the tree's prover and verifier, and runs the controls; the submitted build must show no zero S2 input. It takes about 30 seconds; `NGCC_LONG=1` runs 2,000 keys and 20 forgeries per mode and adds Lynxer-160s (about 11 minutes).

## sign-14-11: Section 9.2–9.3 proofs fail on GameUP, GameMH, CoinHash, grinding, programmed forgeries and an unimplemented 3/4 keyspace, and cap printed ROM EUF-KO at λ/2 bits

Severity: High
Status: Proof gap
Layer: Design
Affected: All eight Lynxer parameter sets in sign-14-spec.pdf §9.2–§9.3 (Lynxer-{160,256,384,512}{s,f})
Discovery: Moderate
Exploitation: Proof gap independent of sign-14-4 (holds even if AdvTCCR = 0), with no new forgery or key-recovery attack shown from these reductions alone. Lemma 9.10's GameUP proof is refuted by an explicit stage-2 distinguisher with advantage (N_0 - 1)/N_0 >= 127/128 (99.22%–99.98%) on Eq. (35) and an unreversed G_5 on Eq. (38); as printed, Theorem 9.5/9.7's Q_sig^2/2^lambda = 1 is vacuous at Q_sig = 2^80 on Lynxer-160s/f (and 2^-32 at 2^64), and Theorem 9.6's Q_{FSHash_3}^2/2^lambda caps the classical ROM EUF-KO proof bound at lambda/2 bits (80/128/192/256 bits) across all eight sets even at Q_sig = 0
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (Lynxer specification/code audit and bound evaluation, applying the FAEST proof analysis from Anthropic's crypto-notes)
Date: 2026-12-22

The security proofs in §9.2–§9.3 of `sign-14-spec.pdf` (134 pages; physical and printed page numbers coincide throughout) inherit six structural proof failures identified in the FAEST security-proof audit in [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/faest-v3-security/tex/spec-issues.tex) (see also [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/tree/main/notes/000006-faest)), together with vacuous and λ/2-capped printed terms. Every failure below is completely independent of `sign-14-4` (the quantum TCCR `O(D/2^(λ-n))` term in Theorem 9.13, p. 115, Eq. (91)): all six persist unchanged even if `AdvTCCR = 0` identically. No new forgery or key-recovery attack follows from these broken reductions alone.

1. **Broken `GameUP` reduction (FAEST I8 analogue — Def. 9.3 p. 86, Fig. 8 p. 87, Lem. 9.10 pp. 87–91, Eqs. (33)–(38); Thm. 9.5 `G_2` pp. 93–94, Eqs. (44)–(45))**: `GameUP` passes the full output `c = (com, decom, {c_α}, u, V)` of `VOLE.Commit` (§5.3.3, pp. 30–31) to stage-2 `A`. In Lemma 9.10, `G_1` (Eq. (34), p. 88) replaces `seed_0^0` and at most `⌈log L⌉` off-path nodes by uniform values while computing the real `com_0^0 = LeafHash(seed_0^0, iv_sig).com`, and `G_2` (Eq. (35), p. 89) replaces `com_0^0` by an independent uniform `2λ`-bit value. The claimed PRG reduction `A_PRG` is ill-formed because it does not know the preimage `seed_0^0` of its PRG challenge `y`, which is still required for `VOLE.ConvertToVOLE` (`u`, `V`, `{c_α}`) and `decom`. Moreover, `G_1` vs. `G_2` is directly refuted: in Theorem 9.5 `G_2` (p. 94), `A_UP` uses `c` to answer the `(i+1)`-th signing query, whose BAVC opening reveals `seed_0^0` whenever `Δ_0 ≠ 0`. Across all eight parameter sets, `N_0 ∈ {128, 256, 2048, 4096}` (`128` on 512f; `256` on 160f/256f/384f; `2048` on 160s/384s/512s; `4096` on 256s), so a 1-query stage-2 distinguisher checking `LeafHash(seed_0^0, iv_sig).com == com_0^0` via `BAVC.Verify` distinguishes `G_1` from `G_2` with advantage `(N_0 - 1)/N_0 · (1 - 2^(-2λ)) ≈ (N_0 - 1)/N_0 ∈ [127/128, 4095/4096]` (`99.22%–99.98%`; or `1 - 2^(-2λ)` when opening `Δ_0 = 1` directly in `GameUP`). Separately, `G_5` (p. 90, Eq. (38)) equates `Pr[G_5 = 1] = Pr[GameUP^1 = 1]` without reversing `G_3 -> G_0`: `com` remains an independent uniform `2λ`-bit string decoupled from `{com_i^α}`, refuting Eq. (38) with advantage at least `(N_0 - 1)/N_0` (and `1 - 2^(-2λ)` directly against `BAVCHash`).
2. **Broken `GameMH` final hop (FAEST I2 — Lem. 9.11 pp. 91–92, Fig. 9 p. 92, Eqs. (39)–(41))**: `GameMH^1` (`b = 1` in Fig. 9) resamples only `({c_α^i}, u^i)` and leaves `com^i` and `decom_{I^i}^i` (including every punctured leaf commitment `com_{Δ_α}^α` and opened tree node) real. Yet Lemma 9.11 replaces punctured seeds and off-path nodes in `G_1` (Eq. (40)) and replaces each `com_{Δ_α}^α` with a uniform `2λ`-bit value in `G_2` (Eq. (41)), then falsely asserts `Pr[G_2 = 1] = Pr[GameMH^1 = 1]` without reversing those changes. For `λ ∈ {160, 256, 512}`, `LeafHash` evaluates a block cipher in counter mode (§5.4.7 p. 38, §5.9.9 p. 52, `prg.c:24–72`), so distinct full blocks of `com_{Δ_α}^α` can never collide in `GameMH^1` (probability `0`), whereas in `G_2` uniform full blocks collide with probability `2^-128` (`λ = 160`, 2 full 128-bit AES blocks), `6·2^-128` (`λ = 256`, 4 full 128-bit AES blocks), and `6·2^-256` (`λ = 512`, 4 full 256-bit SHACAL-2 blocks) per commitment.
3. **Broken `CoinHash` hop (FAEST I13 — Thm. 9.5 `G_1` p. 93, Eq. (43))**: Theorem 9.5 lists `CoinHash` with `Q_CoinHash` queries, yet `G_1` replaces `(r, iv_sig)` by uniform values at a claimed cost of `Q_sig^2 / 2^λ`, omitting `Q_CoinHash` altogether (contrast classical Theorem 9.7, p. 99, which charges `Q_sig(Q_sig + Q_CoinHash)/2^λ`). In addition, under the specification's optional deterministic mode `ρ = 0^λ` (§5.2.2 pp. 26–28, `Lynxer.Sign` p. 27 line 7, §5.9.2 pp. 49–50), two signing queries on the same message reuse `(r, iv_sig)` with probability `1` in `G_0` versus `2^-(λ+120)` in `G_1`, giving statistical distance `1 - 2^-(λ+120)` (and an observable `iv_sig` distinguisher with advantage `1 - 2^-120`).
4. **Grinding reprogramming (FAEST I5 — Thm. 9.5 `G_4` pp. 95–96 Eq. (47), Lem. 9.9 p. 86 Fig. 7 p. 87) and omitted programmed-point forgery analysis (FAEST I4 — Thm. 9.5 `G_8` p. 97 Eq. (51))**: `Lynxer.Sign` (p. 27, lines 20–30; §6.2, p. 54) queries `FSHash_3` across a multi-counter grinding loop until both the `w_grind`-bit zero suffix and the `T_open` opening bound hold. Yet `G_4` invokes single-point `GameRP` with `R = Q_sig` and `Q = Q_{FSHash_3} + Q_sig`, ignoring all rejected grinding counter queries, and `G_5` (p. 96) omits `ctr` completely. Then `G_8` (Eq. (51), p. 97) equates `Pr[G_7 = 1] = Adv^{EUF-KO}_A(Q_O)` in one sentence without bounding the probability that a fresh-message forgery hits any of the reprogrammed `FSHash_{1,2,3}` points or adding the simulator's oracle queries to `Q_O`. Classical Theorem 9.7 (p. 99) has the same omission.
5. **Vacuous and `λ/2`-capped printed bounds**: Neither Definition 3.13 (pp. 21–22) nor Theorems 9.5/9.7 restricts `Q_sig` to `2^64`. As printed, Theorem 9.5 and Theorem 9.7's `Q_sig^2 / 2^λ` term equals `1` (vacuous) at `Q_sig = 2^80` on `Lynxer-160s/f`, and is still `2^-32` at `Q_sig = 2^64`. Even at `Q_sig = 0`, classical ROM EUF-KO Theorem 9.6 (pp. 97–98) prints `Q_{FSHash_3}^2 / 2^λ`, capping the classical ROM proof bound at `λ/2` bits (`80/128/192/256` bits across `Lynxer-160/256/384/512`), 48–256 bits below the 128/256/384/512-bit NGCC classical targets.
6. **Unimplemented 3/4-keyspace assumption (FAEST I10 — §2.2.3 p. 13, §9.2 p. 82, Thm. 9.4 `G_3` p. 84 Eq. (28))**: The QROM EUF-KO proof relies on `k[0] · k[1] = 0` so that `|dom(Lynx_R)|/|codom(Lynx_R)| = 3/4` and `1 - |dom|/|codom| = 1/4`, yielding the factor `4` in Eq. (28). Without this restriction, `|dom| = |codom| = 2^λ` and Eq. (28) divides by `0`, producing no bound. Yet §5.2.1 (p. 26), §5.6 (pp. 41–45), all eight Reference trees (`SIG_AlgorithmInstance.c:32–60`; three constraints in `quicksilver.c`), and all eight Optimized trees (`ngcc_api.hpp:28–47`, `voleith_keys.inc:40–118`, `constants.hpp:150–165` with `OWF_NUM_CONSTRAINTS = 3`) sample `k` uniformly over all `2^λ` values and omit the QuickSilver bit constraint. The specification's heuristic (pp. 13, 82) that higher key min-entropy implies security without the constraint does not hold generically.

### Reproducing

```sh
python3 sign-14/reproduce_faest_proof_gaps.py
```

The standalone Python 3 script checks `parameters.h`, `instances.c`, `bavc.h`, `prg.c`, `voleith_impl.c`, `SIG_AlgorithmInstance.c` and `quicksilver.c` across all eight Reference trees and `ngcc_api.hpp`, `voleith_keys.inc`, `constants.hpp` and `voleith.inc` across all eight Optimized trees. It confirms exact `N_0` and `(N_0 - 1)/N_0 >= 127/128` (`99.22%–99.98%`) across all eight sets, CTR-mode `LeafHash` block collision counts, absence of `k[0] · k[1] = 0` in all 16 trees, the vacuous `Q_sig^2 / 2^λ = 1` bound at `Q_sig = 2^80` on `Lynxer-160s/f`, and the classical ROM `λ/2`-bit cap (`80/128/192/256` bits) across all eight sets.

## sign-14-12: Same-key cross-profile access in optional deterministic mode is outside EUF-CMA despite reproduced secret-key recovery

Severity: Info
Status: Confirmed
Layer: Design
Affected: Lynxer-160/256/384/512 S/F pairs in the optional deterministic mode permitted by the specification (submitted NGCC sig_sign always samples random rho)
Discovery: Moderate
Exploitation: Outside the evaluated EUF-CMA model (cross-profile shared key plus optional deterministic mode rho = 0^lambda not exposed by NGCC sig_sign): two same-message S/F signatures under one key with rho = 0^lambda share (r, iv, mu, s), expose internal GGM parents of F's hidden leaves, recover the exact raw secret key k, and produce fresh-message forgeries verified (0) by unmodified sig_verify on both S and F
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (adapting the cross-profile deterministic VOLEitH attack from Martin Feussner's sign-21-3 / sign-12-3 analysis and Anthropic's crypto-notes two_sets.py to Lynxer)
Date: 2026-12-22

Lynxer permits optional deterministic signing by setting `ρ = 0^λ` (`sign-14-spec.pdf` §5.2.2 pp. 26–28, `Lynxer.Sign` p. 27 line 7, and §5.9.2 pp. 49–50). In the submitted code, the top-level NGCC `sig_sign` wrapper always samples fresh random `ρ` (Reference `SIG_AlgorithmInstance.c:78,93–94`; Optimized `ngcc_api.hpp:59`), while the internal `voleith_sign` entry point accepts a caller-provided `ρ` and neither `MsgHash` nor `CoinHash` (`hash_r_iv`) includes a parameter-set or profile identifier (Reference `voleith_impl.c:139–175,311–327`; Optimized `voleith.inc:69–108`). Across all four security levels, each S/F pair has identical public-key and secret-key formats and sizes (`40/64/96/128` bytes; Table 5, p. 56; `parameters.h`) and identical Lynx relations, while the fast profile's BAVC leaf count satisfies `L_f < L_s / 2` (`3328 < 14336`, `4864 < 24576`, `7296 < 34816`, and `9216 < 47104`).

Consequently, if the same secret key is installed in both the S and F profiles at a given level and signs the same message in the optional deterministic mode (`ρ = 0^λ`), both signatures compute the exact same `(µ, s)` and `(r, iv_sig)` and expand the same upper pcGGM tree (`bavc.c:50–64`). Every parent `p ∈ [L_f/2, L_f - 1]` of a leaf in F's tree lies strictly below `L_s / 2` in S's tree and receives the identical node seed `r_p`. Any such parent not lying on one of S's `τ_s` hidden-leaf paths is reconstructed from S's public BAVC opening `decom_I`, allowing an attacker with only `(pk, msg, σ_S, σ_F)` to evaluate `tccr_hash_x0_x1` on `r_p`, recover and commitment-verify hidden leaves of F, reconstruct `u_0`, unmask `w = d ⊕ u_0[0, ℓ_wit)`, and read off the exact raw secret key `k = w[0, λ)` (adapting the cross-profile VOLEitH attack in `sign-21-3` and [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/faest-v3-security/python/misuse/two_sets.py)).

On unmodified Reference `Lynxer-160s` and `Lynxer-160f`, one `sig_keygen` key pair signing one message via `voleith_sign` with `ρ = 0^20` produced identical `iv_sig`, exposed all `21/21` internal parents of `160f`'s hidden leaves in `160s`'s opening (`21/21` hidden-leaf commitments verified), recovered the exact 20-byte raw secret key `k` (exact 40/40-byte `sk` match), and produced fresh-message signatures verified (`0`) by untouched `sig_verify` on both `Lynxer-160s` and `Lynxer-160f`, with wrong-message controls rejected. The negative control using the ordinary randomized NGCC `sig_sign` path yielded distinct `iv_sig`, `0/21` verified hidden leaves, and `0` key recovery.

As in `sign-21-3`, this conditional composition lies outside the evaluated isolated single-profile EUF-CMA game: it requires reusing one key across two distinct parameter sets and invoking the optional non-default deterministic mode not exposed by the submitted NGCC `sig_sign` API. The reproduced full key recovery and fresh-message forgeries therefore confirm the cross-profile hazard rather than a break of any single profile's EUF-CMA claim, hence Info. Cross-context key reuse requires a joint-security model; see Patton and Shrimpton, [*Security in the Presence of Key Reuse*](https://eprint.iacr.org/2019/519).

Fix: bind a parameter-set identifier into `MsgHash` and `CoinHash`, and do not share keys across profiles.

### Reproducing

```sh
sh sign-14/reproduce_sf_deterministic_reuse.sh
```

The standalone POSIX shell witness checks the cited source lines across all 16 trees and verifies identical `pk`/`sk` sizes and `L_f < L_s / 2` across all four levels from `parameters.h`. It builds unmodified Reference `Lynxer-160s` and `Lynxer-160f` in a temporary directory, runs the `ρ = 0^20` same-key same-message recovery and fresh-message forgery check against untouched `sig_verify` on both `160s` and `160f` (with wrong-message controls), and runs the randomized NGCC `sig_sign` negative control. It takes about 15 seconds.

## sign-14-13: Reference AES and Rijndael routines use secret-indexed S-box table lookups and a secret-key memcmp cache check

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Lynxer-160s/f, -256s/f and -384s/f reference implementations (byte-identical `enc.c` across six of eight reference trees); reference Lynxer-512s/f (SHACAL-2) and all optimized trees (AES-NI) are unaffected
Discovery: Trivial
Exploitation: Secret-indexed 256-byte `.rodata` table lookups (`aes_sbox`) and a secret-key `memcmp` branch execute on BAVC, VOLE, PRG and TCCR seeds during every signing call (`8,491,289` Valgrind errors in end-to-end `Lynxer-160f` `sig_sign` at `-O2`, `8,491,947` at `-O3`, versus `0` untainted and `0` in `Lynxer-512f` `enc.c`); no physical cache-timing attack or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #403](https://github.com/ngcc-dev/ngcc-harness/issues/403)

All eight Reference Lynxer trees (`Reference_Implementation/Lynxer-{160,256,384,512}{s,f}`) ship a byte-identical `enc.c` (SHA-256 prefix `d43fb0c3044ed914`). For `csp ∈ {160, 256, 384}`, `enc()` (`enc.c:553–584`) implements AES-192, AES-256 and Rijndael-256 using a 256-byte lookup table `static const bf8_t aes_sbox[256]` (`:46–63`) indexed directly by secret key and cipher-state bytes in `sub_bytes()` (`:74–80`, lookup at `:77`, called from `aes_encrypt()` at `:237,244`) and `sub_words()` (`:122–127`, lookups at `:123–126`, called from `expand_key()` at `:158,162`). Before encrypting, `enc()` also branches on a secret-key-dependent `memcmp(key_cache, key, keylen) != 0` check at `:566` (the same unsynchronized static key-schedule cache behind `sign-14-8`). During `sig_sign`, `enc()` is called on secret BAVC, VOLE, PRG and TCCR seeds from `prg.c:42,47` (`prg_aes_counter_mode`, `160/256`), `tccr.c:43` (`tccr_hash_nblock2`, reached from `prg.c:86,91` for `384` and `bavc.c:58,63`), `bavc.c:90` (`prg_2_lambda` leaf commitments) and `vole.c:36,41` (`convert_to_vole`). (`sig_keygen` evaluates Lynx and does not invoke `enc()`.) By contrast, `Lynxer-512{s,f}` dispatches `csp == 512` directly to ARX `shacal2_encrypt()` (`enc.c:554–557`), and `Optimized_Implementation` implements AES/Rijndael via AES-NI (`avx2/aes_impl.cpp`).

Disassembly of `enc.o` confirms that `aes_sbox` remains a 256-byte `.rodata` table accessed via secret-indexed byte loads across GCC 15.2 (`-O2`, `-O3`, `-Os`, and the shipped Makefile `-O3 -march=native`) and Clang 21.1.8 (`-O2`, `-O3`, `-Os`). By contrast, compiling `Optimized_Implementation/Lynxer-256f/avx2/aes_impl.cpp` at its shipped `-O3 -std=c++23 -march=x86-64 -mavx2 -maes -mpclmul` emits AES-NI instructions (`aesenc`/`aeskeygenassist`, `3,021`–`4,587` depending on mnemonic grouping) and `0` S-box symbols.

Under Valgrind 3.26.0 Memcheck (`ctgrind`, tainting only the secret key or seed), isolated cipher and PRG calls report `224` (`aes192`), `276` (`aes256`), `560` (`rij256`), `406` (`prg(160)`), `502` (`prg(256)`) and `655` (`prg(384)`) errors under GCC `-O2` (`224`, `276`, `560`, `407`, `504`, `656` under Clang `-O2`), hitting `enc.c:77`, `:123–126`, `:158`, `:162`, `:237`, `:244` and `:566`, versus `0` errors for untainted `prg(256)` and `0` errors for tainted `prg(512)` (SHACAL-2). In end-to-end `Lynxer-160f` `sig_sign()` (`-DXOF_PSEUDO`, tainting only the secret OWF key half `sk + 20`), the untainted control produces `0` errors while the tainted run produces `8,491,289` errors (`83` contexts) at `-O2` (and `8,491,947` at `-O3`), directly hitting `enc.c:77` and `:566` via `bavc.c`, `prg.c`, `tccr.c` and `vole.c`; `Lynxer-512f` produces `0` hits in `enc.c`, `owf.c`, `quicksilver.c`, `prg.c` or `tccr.c`.

`sign-14-spec.md` makes no constant-time claim for Reference `enc.c`. No physical cache-timing attack or key recovery is demonstrated, and two factors keep the remediation within Low (matching `sign-28-10`, `sign-21-8`, and `sign-05-2`): (1) `Optimized_Implementation` already ships a constant-time AES-NI fast path (`avx2/aes_impl.cpp`, verified `0` S-box symbols) on x86-64 and Reference `Lynxer-512{s,f}` already uses ARX `shacal2_encrypt()`, so the leak is confined to the non-fast reference block-cipher file rather than the protocol or advertised fast path; and (2) all three affected primitives (AES-192, AES-256 and Rijndael-256) sit behind the single standalone `enc()` entry point (`enc.c:553–584`), where replacing `aes_sbox[256]` in `sub_bytes()`/`sub_words()` with a standard portable bitsliced `GF(2^8)` S-box circuit (e.g., Boyar–Peralta or Käsper–Schwabe) and removing the `enc.c:566` cache `memcmp` (already required for `sign-14-8`) is confined to `enc.c` with zero protocol, caller, format, or KAT changes. Hence Low.

Fix: Replace the table-driven AES-192, AES-256 and Rijndael-256 implementation in Reference `enc.c` with a constant-time bitsliced implementation (or AES-NI where available), and remove the static key-schedule cache and its secret-key `memcmp` at `enc.c:566` (matching `sign-14-8`).

### Reproducing

```sh
sh sign-14/reproduce_ref_aes_sbox_leak.sh
```

The standalone shell witness verifies byte-identical `enc.c` across all eight Reference trees, checks `.rodata` `aes_sbox` and indexed byte loads across GCC (`-O2`, `-O3`, `-Os`, `-O3 -march=native`) and x86-64 Clang (`-O2`, `-O3`, `-Os`) against an Optimized `Lynxer-256f/avx2/aes_impl.cpp` AES-NI control, and runs Valgrind Memcheck on isolated `aes192`/`aes256`/`rij256`/`prg(160,256,384)` (with untainted and `prg(512)` SHACAL-2 controls) and end-to-end `Lynxer-160f` `sig_sign()`. It takes about 25 seconds.
