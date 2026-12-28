<!-- synchronized report: sign-26/report.md -->
Candidate: SQIsign2D-push1/2
Family: Isogeny-based signature
Archive: [SQIsign2D-push12.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/SQIsign2D-push12.zip) (SHA-256: `98b7e4ffddfe31b5fb0f448345b49228c8d8a7c87078688ba1656b28631448c5`)

## sign-26-1: Prime sizing assumes a superseded square-root isogeny cost

Severity: High
Status: Lead
Layer: Design
Affected: Level-1 has a well-supported path to a below-target attack; all four levels use the superseded prime-sizing rationale
Discovery: Moderate
Exploitation: Published analysis of a nearby prime and current parameter-selection work indicate a serious Level-1 shortfall, but no candidate-specific below-target cost or full-size key recovery has been established
Credit: Yintong Luo (GitHub @yintong16); concrete reassessment by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; underlying algorithm by Benjamin Wesolowski
Date: 2026-09-23
Original source: [GitHub issue #10](https://github.com/ngcc-dev/ngcc-harness/issues/10)

Section 5.1 chooses the prime size from the then-best classical `p^1/2` endomorphism-ring/isogeny attack; §6.4.1 uses the same estimate for key recovery. [Wesolowski, ePrint 2026/1486](https://eprint.iacr.org/2026/1486) improves the underlying supersingular-isogeny problem to `p^(1/3+o(1))` time and memory. [Ouyang, Wei and Xu](https://arxiv.org/abs/2610.21488) subsequently proved the smoothness property used by the algorithm, making that asymptotic result unconditional.

[Mamah's concrete analysis](https://eprint.iacr.org/2026/1821) estimates `2^[138.78,143.51]` gates for the old 250.3-bit SQIsign Level-I prime with at most `2^80` stored entries. Level-1 uses a nearby 254.6-bit prime. Scaling only the attack's dominant fixed-memory square-root term would add about `(254.6-250.3)/2 = 2.2` bits, suggesting `2^[140.9,145.7]` gates. This is context rather than a candidate-specific attack estimate: it does not recompute the smoothness or root-finding factors, its midpoint is above the roughly `2^143`-gate AES-128 reference, and its interval crosses that reference.

Publication update: [ePrint 2026/1821](https://eprint.iacr.org/2026/1821) was revised on 2026-10-30. Its [revised Table 4](https://eprint.iacr.asia/2026/1821.pdf) still gives `2^[138.78,143.51]` for that old Level-I prime; it does not provide a new calculation for this submitted Level-1 prime. The first-order extrapolation above remains a lead, not a measured candidate-specific attack.

[SQIsign v3](https://sqisign.org/spec/sqisign-20260901.pdf) now uses approximately 326-, 505- and 669-bit primes for 128-, 192- and 256-bit targets. Its deliberately attacker-favourable model supports the seriousness of the parameter concern, but gives a lower bound used for parameter selection rather than an executable attack cost. The higher submitted profiles use the same superseded sizing rule, but no candidate-specific concrete below-target cost is asserted for them here. No full-size key recovery or forgery was run.

Reclassified from Medium to High on 2026-10-16. The status remains Lead because a candidate-specific below-target cost has not been established.

### Reproducing

Compare §5.1 and §6.4.1 of `sign-26-spec.pdf`, especially their `p^1/2` premise, with the cited papers and current parameter analyses. Level-1 has `log2 p = 254.63`; the published concrete row uses `p = 5·2^248-1`, with `log2 p = 250.32`.

## sign-26-2: Missing challenge grinding drops Levels 1 and 3 below their targets

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push1/2 Level-1 and Level-3 reference implementations
Discovery: Moderate
Exploitation: One valid signature, then about 2^123.63 or 2^247.25 hash trials for a fresh-message forgery
Credit: Sun Shuzhou, with GLM-5.3 assistance; Level-1 extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-01
Original source: [Sun Shuzhou's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TUR2W3S22UGBUJXFZYT25VO44PHNFAOJ/)
Follow-up source: [Sun Shuzhou's Level-1 confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BT6OPELMKDHUTECWKMVPWDI2VCMPAAIG/)

Section 5.1(4) compensates for a challenge space smaller than `2^lambda` by iterating the hash `ceil(2^lambda / 3^e2)` times. This is 21 iterations at Level-1 and 430 at Level-3. The four delivered source trees instead contain the same `hash_to_challenge` function, with one XOF call and no grinding loop (`sign.c:738–769`); signing and verification each call it once (`sign.c:819,1132`).

Given one valid signature, an attacker keeps its public geometric response and searches for a fresh message whose recomputed challenge matches the transmitted challenge. Without the specified compensation, this costs `3^78 = 2^123.63` trials at Level-1 and `3^156 = 2^247.25` at Level-3, below the claimed 128- and 256-bit classical levels. Sun Shuzhou reported the Level-3 shortfall; the same calculation shows that Level-1 is also affected. Levels 2 and 4 have challenge spaces above their respective targets even without grinding. This is a concrete one-query EUF-CMA bound below target, not merely a KAT or encoding mismatch, and therefore is Critical.

Sun Shuzhou subsequently confirmed the Level-1 cost `2^123.63`, which is 4.37
bits below its declared classical target.

The signer and verifier must implement the same `k`-fold hash construction specified in §5.1(4).

### Reproducing

```sh
python3 sign-26/reproduce_grinding_shortfall.py
```

The script reads each submitted exponent and the shared challenge function, checks that exactly one XOF call is made with no grinding loop, and recomputes the four challenge-space bounds and required iteration counts.

## sign-26-3: A failed final split can accept an altered signature in a reused verifier process

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push Level-1 through Level-4 reference verifiers share the byte-identical path; runtime acceptance tested only at Level-3
Discovery: Moderate
Exploitation: An altered signature was accepted for the original message after a valid verification in the same process; changed-message verification failed. No fresh-message forgery is shown.
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/RXZVBGNRTMJFB2AKGZNCVR3Y3ZMTKC5C/)

`splitting_comput` writes `last_step.B.null_point` only when the final split succeeds (`src/hd/ref/hdx/theta_isogenies.c:1375–1376`). The balanced-chain caller ignores its failure result and uses `last_step.B` to compute the codomain (`:1744–1748`). The verifier then hashes that codomain (`src/sqisigndim2/ref/sqisigndim2x/sign.c:1070,1124,1132`). A failed split can therefore consume uninitialized, process-state-dependent data instead of rejecting the signature.

In an NGCC local Level-3 reference run, a valid signature verified, and flipping its first byte then also verified for the *same* message in that process. This runtime acceptance is our observation; the packaged certificate checks only the source path, while the linked forum post is the original report. A changed-message control rejected; an intervening signing call also removed the acceptance. The observed signature alias and process-state dependence merit Medium; they do not establish a fresh-message forgery or a claimed SUF-CMA break. Reject a failed split before using its output.

### Reproducing

```sh
python3 sign-26/reproduce_failed_split.py
```

The certificate checks the unchecked failure path in the submitted source. The process-state-dependent Level-3 acceptance was separately reproduced with a native build; the certificate does not itself replay that run.

## sign-26-4: Noncanonical field, matrix and challenge encodings create aliases

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push Levels 1, 2, 3 and 4 (all four libraries; the decoders are byte-identical across levels)
Discovery: Trivial
Exploitation: Byte-distinct signatures and public keys verify for the same message; no fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

SQIsign2D-push claims EUF-CMA (§6.4, p. 39) and states that it cannot provide strong unforgeability (§6.4.3, p. 42). Its decoders nevertheless accept noncanonical encodings that a canonical parser would reject. `fp_decode` reduces an `FP_ENCODED_BYTES` integer modulo `p` without a range check (`gf/ref/gfx/fp.c:195–208`). It decodes the signature's auxiliary-curve coefficient and the public-key curve coefficient (`sqisign.c:307–313,349–378`). `signature_decode` also reduces the four basis-change matrix entries modulo `2^e` and the challenge modulo `3^f` instead of rejecting out-of-range values (`sqisign.c:358–373`). Adding `p` to a curve coordinate, or `3^f` to the challenge field, therefore leaves the decoded signature unchanged. The negated matrix `−M mod 2^e` also verifies.

Native tests at all four levels accepted these aliases for the honest message: signature curve coordinate plus `p`, public-key coordinate plus `p`, challenge plus `3^f`, and `−M`. A changed message, a curve coordinate plus 1 in the signature and in the public key, the challenge plus 1 and a matrix entry plus 1 were all rejected. Appending 16 bytes was also rejected, because `sqisign_verify` checks the signature length (`sqisign.c:666`). Each verification ran as the first library call in its own fresh process, so stale verifier state does not explain the result.

The aliases yield no signature on a new message. They do add byte-level malleability of public keys and of the encoding itself, beyond the response-isogeny malleability that the specification acknowledges. Under the EUF-CMA-only claim this is Medium. A canonical decoder should reject field elements `>= p`, matrix entries `>= 2^e` and challenges `>= 3^f`, and should fix the sign convention of `M`.

### Reproducing

```sh
python3 sign-26/reproduce_encoding_aliases.py
NGCC_LONG=1 python3 sign-26/reproduce_encoding_aliases.py
```

The default run covers Levels 1–3 in about 20 seconds. `NGCC_LONG=1` adds Level 4, whose key generation and signing take about a minute; the full run takes a little over 2 minutes. Every alias and control is verified in a fresh child process.

## sign-26-5: Signing uses a 16-entry process registry instead of the encoded secret key, and concurrent key generations can share one key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push Levels 1–4 (byte-identical `sqisign.c`); concurrent key generation tested at Level 1
Discovery: Moderate
Exploitation: In about 1% of concurrent `sig_keygen` pairs in one process (9 of 840, with the ICCS DRBG serialised), both callers received the same public key and only one caller's secret key signed for it, so that caller can sign, under the other's public key, messages the other never signed; single-threaded, valid keys are only refused
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; concurrent key-generation analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-04
Original source: [GitHub issue #70](https://github.com/ngcc-dev/ngcc-harness/issues/70)

`sqisign_signature` never decodes `sk`. It looks the bytes up in a static 16-entry registry and fails on a miss (`sqisign.c:172–173,587–590`), and `sig_sign` then returns −3 (`SIG_AlgorithmInstance.c:67–69`). `sqisign_keypair` generates each key into a registry slot and records its encoding (`sqisign.c:561–568`). When all slots are used, the oldest is overwritten (`:281–288`). At all four levels, a valid key stopped signing after 16 later key generations and in a fresh process; regenerating the same key bytes there restored it. The unused `secret_key_decode` (`:496–550`) rebuilt a different secret ideal and transporter at Levels 1–3, and signing with its output did not finish within 60–90 seconds.

Key generation marks its slot occupied only after encoding (`:291,568`), so a concurrent call takes the same slot. Both calls then write one `secret_key_t`, and each copies its public curve from it (`keygen.c:184`). The ICCS DRBG is itself not thread-safe and stands in for a perfect DRBG, so its `get_random_number` was serialised and only the candidate's state was shared. We then ran 840 Level-1 trials of two simultaneous `sig_keygen` calls, each in a fresh process:
- 419 gave both callers the same public key;
- in 9 of these, only one caller's secret key produced verifying signatures under it;
- 148 did not finish within 8 seconds, and many shared keys produced signatures that did not verify.

Without serialising the DRBG, the cross-key outcome occurred in 20 of 1,090 trials over four runs. Sequential pairs gave distinct working keys. A patched copy with one slot per call gave no shared key and no refusal in 880 trials, although its concurrent keys still mostly failed to verify.

If callers A and B receive the same public key and only B's secret key works, B can sign messages that A never signed, and they verify under A's public key. That forgery is the High consequence under the concurrent-calls rule, and it needs no attacker input to key generation. The registry defect without concurrency would be Low.

The ICCS API does not promise thread safety, and the single-threaded security game is unaffected. Without concurrency, the lookup needs all `SECRETKEY_BYTES` to match, so it refuses keys but never signs with another.

Fix: Define a complete secret-key encoding, decode it in `sqisign_signature`, and remove the registry.

### Reproducing

```sh
sh sign-26/reproduce_secret_key_registry.sh
NGCC_LONG=1 sh sign-26/reproduce_secret_key_registry.sh
```

The script builds Levels 1–3 with the submitted flags, with the ICCS DRBG serialised, and checks eviction, a fresh process and same-key regeneration. It then repeats concurrent Level-1 key generations, with a sequential control, until a shared key appears; that takes 90 seconds to a few minutes. A fixed run of 840 pairs takes about four minutes. `NGCC_LONG=1` adds Level 4 and the one-slot-per-call control, about 13 minutes in all.

## sign-26-6: Every verification and every signature leaks the isogeny chain's step array

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push Levels 1–4 (byte-identical `theta_isogenies.c` and `sign.c`); measured at Levels 1–3
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running verifier or signer, 0.3 to 1.2 MB per call; verification leaks the same amount whether it accepts or rejects; no disclosure or corruption
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #125](https://github.com/ngcc-dev/ngcc-harness/issues/125)

`theta_chain_comput_balanced` allocates the step array of the (2^n,2^n)-isogeny chain with `out->steps = malloc((n − 1) * sizeof(theta_isogeny_t))` (`src/hd/ref/hdx/theta_isogenies.c:1643`). Its two live callers keep the chain in a local `theta_chain_t isog` and return without freeing the array: the verifier `protocols_verif` (`src/sqisigndim2/ref/sqisigndim2x/sign.c:1070,1124,1146`) and `push_rand_iso` (`:424,474,519`), which signing calls (`:931`). No `free` of a chain's steps exists in the tree.

Built with the Makefile flags (`-O2 -DNDEBUG`), each verification after a warm-up call left one block live: 295,656 bytes at Level 1, 647,280 at Level 2 and 1,199,688 at Level 3, the same for an accepted signature and for one rejected because the message changed. Each signature left a block of similar size and under 2 kB of GMP data. Valgrind reports each verification's block as definitely lost from `theta_chain_comput_balanced` via `protocols_verif`. A copy that frees the array before `protocols_verif` returns leaves 0 bytes per verification. Anyone who can submit signatures to a long-running verifier grows its memory by about 1 GiB per 3,600 Level-1 attempts.

Fix: Free `isog.steps` before `protocols_verif` and `push_rand_iso` return.

### Reproducing

```sh
sh sign-26/reproduce_chain_leak.sh
```

The script builds Levels 1–3 with the Makefile flags, wraps `malloc`, `calloc`, `realloc` and `free` at link time, and counts GMP's allocations separately. It requires more than 100 kB per signature and per verification, equal amounts for accepted and rejected verifications, and 0 bytes per verification in the patched Level-1 control. It takes about 45 seconds; `NGCC_LONG=1` adds Level 4.

## sign-26-7: An unchecked signature byte sets the verifier's chain length, and a short chain overruns its stack arrays

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push Levels 1 and 2; Levels 3 and 4 share the byte-identical code, but one byte cannot shorten their chains enough
Discovery: Moderate
Exploitation: One edited byte of any valid signature makes the verifier write past a one-element stack array and then never return; in the CMake Release build at Level 2 the write overwrites live pointers and the verifier dies with SIGSEGV; no forgery or chosen overwrite shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; CMake Release pointer-corruption analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #134](https://github.com/ngcc-dev/ngcc-harness/issues/134)

Algorithm 28 reads `nrsp` and `v` from the signature and computes a chain of length `e_rsp + v − nrsp` (physical p. 35, lines 1 and 20). `signature_decode` copies both from the last two signature bytes without a range check (`src/sqisign.c:375–376`), and `protocols_verif` passes `size_d − nrsp` to `theta_chain_comput_balanced` (`src/sqisigndim2/ref/sqisigndim2x/sign.c:1124–1125`); its point-order checks are `assert`s, which the Release build removes. For a length n ≤ 2, `stack1` and `stack2` get one element (`src/hd/ref/hdx/theta_isogenies.c:1701–1704`). `theta_chain_comput_rec` stops only at lengths 0 and 1 (`:1572–1575`), so it stores `P1[stacklen]` past the array (`:1597`) and calls itself with the same negative length forever. For n < 0, `ibz_pow(2, n)` makes GMP raise SIGFPE (`:1683`). With `e_rsp` = 128 and 188 one byte reaches every n ≤ 2; at Levels 3 and 4, n stays at least 5.

We changed only `nrsp` in honest signatures. With the Makefile flags (gcc and clang `-O2`), and with the CMake Release flags (`-O3 -DNDEBUG`) at Level 1, n = 2, 1 and 0 gave no verdict, with one core busy and constant memory; n = 3 and a changed message were rejected. AddressSanitizer reports a 256-byte `dynamic-stack-buffer-overflow` write at `theta_isogenies.c:1597`. In the CMake Release build at Level 2, gcc inlines the recursion, the write lands on its spilled `R1` and `P1` pointers and length, and the next copy through them faults with SIGSEGV. The bytes written are theta-point coordinates computed from the signature and public key; no chosen value was attempted.

The write is unauthenticated: one byte of any signature submitted for verification triggers it, it spans 256 bytes, and in the submitted CMake Release build it overwrites live pointers that the verifier then dereferences. That is more than a plain denial of service, hence Medium. High would need control over the written values or an effect beyond termination, and neither was shown.

Fix: Reject a signature whose `v` byte exceeds 1 or whose chain length is below 3, and replace the order `assert`s with checks.

### Reproducing

```sh
sh sign-26/reproduce_nrsp_chain_length.sh
```

The script builds Level 1 with the Makefile flags, Level 2 with the CMake Release flags and Level 1 with AddressSanitizer, and verifies each edited signature in a child process with a 5-second limit. It requires the honest, changed-message and n = 3 controls, the hangs and SIGFPE at Level 1, SIGSEGV at Level 2 and the ASan write; with gdb it also prints the corrupted pointers. It takes about 45 seconds; `NGCC_LONG=1` adds Level 2 with the Makefile flags and Level 1 with the CMake flags.

## sign-26-8: Every signature runs GMP's variable-time extended Euclid on the secret ideal

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: SQIsign2D-push1/2 Levels 1–4, by source (byte-identical `sign.c`)
Discovery: Moderate
Exploitation: Source-level branch and loop trace of the secret ideal's Hermite normal form, repeated in every signature; no channel measured, no key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Every signature evaluates the secret 3-adic matrix at the challenge vector (`sign.c:820`) and intersects the challenge ideal with the secret ideal `sk->secret_ideal_two` through `quat_lideal_inter` (`sign.c:823`; `ideal.c:312–323`). The intersection runs `quat_lattice_intersect` and `quat_lattice_hnf` (`lattice.c:101–116,329–345`). That Hermite normal form (`ibz_mat_4x8_hnf_core`) eliminates with `ibz_xgcd`, which is GMP's `mpz_gcdext` (`dim4.c:296`; `intbig.c:841–843`). GMP's extended Euclid branches and loops on its operands.

The trace depends on the secret ideal and repeats in every signature. No timing was measured and no key material was recovered. The specification makes no constant-time claim. The rest of the signer's GMP-based quaternion arithmetic on the secret ideal is also variable-time; this entry rates the cited call site, whose repair is not local: a Hermite normal form over fixed-width integers in constant time is a moderate rewrite.

Fix: Compute the intersection's Hermite normal form with constant-time fixed-width arithmetic, without GMP's data-dependent extended Euclid.

### Reproducing

```sh
sh sign-26/reproduce_secret_ideal_hnf.sh
```

This is a source witness. It checks the cited calls in the four level directories and prints them; no timing is measured.

## sign-26-9: The verifier omits Algorithm 28's condition (a), so the special-soundness theorem does not cover it

Severity: Medium
Status: Proof gap
Layer: Implementation
Affected: SQIsign2D-push1/2 Levels 1–4 (byte-identical `sign.c`)
Discovery: Moderate
Exploitation: The shipped verifier accepts transcripts that violate condition (a) for the public statement E0, whose endomorphism ring is known; two of them with distinct challenges extract only a scalar; no forgery under an honest key is demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #188](https://github.com/ngcc-dev/ngcc-harness/issues/188)

Section 4.5 (physical p. 32) requires the verifier to reject when ker(φ̂rsp ∘ φchl) contains Epk[3]. Algorithm 28 implements this by pushing K3, a generator of Echl[3] ∩ ker φ̂chl, through both chains and rejecting K3′ = O (lines 9, 15, 20 and 22, p. 35). The proof of Theorem 3 uses that test (p. 40). The submitted `protocols_verif` evaluates the challenge isogeny on no point (`src/sqisigndim2/ref/sqisigndim2x/sign.c:1048`), feeds only 2-power torsion to the 2^nrsp step and the (2,2)-chain (`:1077–1114`), and accepts on the challenge comparison alone (`:1124–1133`).

For the public statement E0 we built transcripts whose commitment is E0 and whose response is the challenge isogeny composed with a small odd scalar. The shipped verifier accepted 4 of 4 at each of the four levels; a copy whose `protocols_verif` adds lines 9, 15, 20 and 22 rejected them with K3′ = O, while it accepted every honest signature tested (309 across Levels 1–4), with K3 of order 3 and K3′ ≠ O. Changed messages were rejected by both. Two such transcripts with one commitment and distinct challenges give only a scalar endomorphism, so Theorem 3 does not hold for the shipped acceptance predicate.

We did not produce a forgery under an honest key.

Fix: Implement Algorithm 28 lines 9, 15, 20 and 22, which needs one extra point evaluated through the (2,2)-chain.

### Reproducing

```sh
sh sign-26/reproduce_condition_a.sh
NGCC_LONG=1 sh sign-26/reproduce_condition_a.sh
```

The script checks the cited lines, builds the submitted verifier and a copy with lines 9, 15, 20 and 22 added, and verifies honest signatures and E0 transcripts with both, with one-bit message changes as the control. The default covers Level 1 (20 honest signatures and 4 E0 transcripts, about 15 seconds); `NGCC_LONG=1` adds Levels 2, 3 and 4 (about 5 minutes).

## sign-26-10: Algorithm 28 picks the wrong kernel generator, so a verifier written from the specification rejects honest signatures

Severity: Low
Status: Confirmed
Layer: Design
Affected: SQIsign2D-push1/2 specification, all four levels; the submitted signer and verifier agree with each other
Discovery: Moderate
Exploitation: A verifier following Algorithm 28 as printed rejected 77 of 309 honest signatures across Levels 1–4; no forgery or key recovery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #189](https://github.com/ngcc-dev/ngcc-harness/issues/189)

When nrsp ≠ 0, Algorithm 28 (physical p. 35) multiplies P_chl when `Mrsp[0][0]` or `Mrsp[0][1]` is even and Q_chl otherwise (lines 11–14). Line 8 forms `(P_chl, Q_chl) = (P̃_chl, Q̃_chl)·Mrsp`, so P_chl = M00·P̃ + M10·Q̃. When M00 and M10 are both even, P_chl has reduced order and the resulting 2^nrsp-isogeny is wrong. The rule also fails under the row convention of Algorithm 6 (p. 11). The submitted verifier instead uses Q_chl exactly when M00 and M10 are both even (`src/sqisigndim2/ref/sqisigndim2x/sign.c:1092`), and the signer produces matrices consistent with that rule.

We made honest signatures through the ICCS API and verified each one in a fresh process, with the shipped verifier and with a copy in which only that condition follows lines 11–14. The shipped verifier accepted all 309. The spec-rule copy rejected 50 of 200 at Level 1, 14 of 45 at Level 2, 6 of 40 at Level 3 and 7 of 24 at Level 4. Every rejection was a signature with nrsp ≠ 0 whose first column was even. Signatures on which the rules disagree the other way, where both points have full order, were accepted, and changed messages were rejected.

An independent implementation of the specification therefore fails on honest traffic. There is no security consequence.

Fix: In line 11, test M00 and M10 (use P_chl when either is odd), and state the matrix index convention.

### Reproducing

```sh
sh sign-26/reproduce_kernel_rule.sh
NGCC_LONG=1 sh sign-26/reproduce_kernel_rule.sh
```

The script checks the cited lines, builds the submitted verifier and a copy in which only line 1092 follows Algorithm 28 lines 11–14, and verifies honest signatures (one key per process) in child processes with both, with one-bit message changes as the control. The default covers Level 1 (4 keys × 10 signatures, about 20 seconds); `NGCC_LONG=1` adds Levels 2, 3 and 4 (about 5 minutes).

## sign-26-11: Honest signing dies with SIGFPE or never returns when the auxiliary degree is negative or too small

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push Levels 1–4 (byte-identical `sign.c`); measured at Level 2 (3.8% of signatures), Level 1 (0.16%) and Level 3 (0.05%), the last two non-termination only; none of 40 Level-4 signatures failed
Discovery: Moderate
Exploitation: About one honest Level-2 signature in 26 kills the signer with SIGFPE or never returns, for any key; anyone who can request signatures stops a Level-2 signing process after a few dozen requests; no wrong signature or disclosure
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12

`protocols_sign` sets `q_aux = 2^(e_rsp+v−nrsp) − q_odd` without checking it (`src/sqisigndim2/ref/sqisigndim2x/sign.c:863,869`), and `composed_rand_isog_faster` asks `represent_integer` for an element of norm `n = q_aux·q_odd·T` (`:312–316`). When 50 draws find no response below `2^e_rsp`, `sample_response` keeps the LLL vector (`:714–717`). At Level 2 (`e_rsp` = 188, `√p ≈ 2^189`) its degree can exceed the bound; `n` is then negative and `mpz_sqrt` raises SIGFPE (`src/klpt/ref/klptx/tools.c:458–459`). For large `nrsp`, or `q_odd` just below the bound, `n` is too small: `represent_integer` fails, its result is ignored (`sign.c:316`; only an `assert` at `:318`), and `quat_to_isog_power_of_odd_minus` (`:337`) searches a degenerate ideal for a generator up to norm 1024 (`src/quaternion/ref/generic/ideal.c:207`). If `4n < p`, the first sampling interval is empty and `ibz_rand_interval` never returns (`src/intbig/ref/generic/intbig.c:452–466`).

With the Makefile flags, one fresh key per process and honest signatures through `sig_sign`, Level 2 failed in 66 of 1,730 attempts, up to 20 per key: 12 SIGFPE and 54 without a result after 30 s (the slowest of 2,481 completed signatures took 12.4 s). 66 of 120 keys failed, at signature indices spread over 0–19, as a per-signature rate predicts. A copy of `sign.c` that only adds prints followed the same path on 60 of these keys: each SIGFPE came after a fallback with `q_aux < 0`, each hang after `represent_integer` failed (25; `nrsp` 3–12) or `4n < p` (2). At Level 1, 8 of 4,863 attempts (200 keys) never returned, all after `represent_integer` failed (`nrsp` 4–13). At Level 3, 2 of 4,387 attempts (240 keys) gave no result within 60 s, both after `represent_integer` failed, and 40 Level-4 signatures (8 keys) all completed.

The outcome depends on the signer's randomness, not on the message or key. No wrong signature was produced.

Fix: Restart with a new commitment when `sample_response` finds no response below the bound, when `q_aux ≤ 0`, or when `represent_integer` fails.

### Reproducing

```sh
sh sign-26/reproduce_signing_sigfpe.sh
NGCC_LONG=1 sh sign-26/reproduce_signing_sigfpe.sh
```

The script builds Level 2 with the Makefile flags and a copy of `sign.c` that only adds prints. Three fixed keys die with SIGFPE and two give no result within 30 seconds; a control key makes eight verifying signatures. It takes about 75 seconds; `NGCC_LONG=1` adds a non-terminating Level-1 signature, a non-terminating Level-3 signature, an empty-interval case and a 30-key Level-2 sample (about 14 minutes in all).

## sign-26-12: Concurrent verifications and signatures share the file-scope kernel-point array, so valid signatures are rejected

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SQIsign2D-push Levels 1–4 (byte-identical `kps.c`, `xisog.c`, `xeval.c` and `isog_chains.c`); run at Level 1
Discovery: Trivial
Exploitation: Two threads verifying at once reject valid signatures, and two signing at once return non-verifying signatures as successes; no invalid signature was accepted and nothing was exposed
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; signing and control measurements by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #299](https://github.com/ngcc-dev/ngcc-harness/issues/299)

Every odd-degree isogeny step keeps its kernel points in the file-scope `ec_point_t K[500000]` (`src/ec/ref/ecx/kps.c:6`). `kps_t` writes them (`:61–65`), and `xisog_t` and `xeval_t` read them back (`xisog.c:104–109`, `xeval.c:132–134`). The verifier computes its 3^f challenge isogeny this way (`src/sqisigndim2/ref/sqisigndim2x/sign.c:1047–1048`, `isog_chains.c:241–246`). Signing (`sign.c:169,281,360,506,905`) and key generation (`keygen.c:149`, through `doublepath.c`) do the same. Nothing locks the array, so another call's kernel point can replace the one a step has just written.

We built Level 1 with the Makefile flags and serialised the ICCS DRBG. Threads then verified a rotation of two valid signatures and three invalid ones: a wrong message, another key's signature, and a flipped first byte. A single thread accepted exactly the valid cases. In 16 processes of two threads × 100 verifications, 842 of 1,280 valid verifications were rejected, and four threads rejected 120 of 120. None of 1,920 invalid verifications was accepted. In 12 concurrent `sig_sign` pairs, all 24 signatures were returned with status 0 and none verified. With `K` declared `_Thread_local` and nothing else changed, all 480 concurrent valid verifications and every concurrent signature verified.

A corrupted step mixes the verifier's own curve with another call's kernel point. Its codomain is then hashed with the message and the public key (`sign.c:1132–1133`). We see no way to steer it to a curve whose challenge matches. The ICCS API does not promise thread safety, and the single-threaded game is unaffected. Whether the faulty signatures reveal anything about the secret key was not examined.

Fix: Keep the kernel points in a per-call array passed to `kps`, `xisog` and `xeval`.

### Reproducing

```sh
sh sign-26/reproduce_concurrent_verify.sh
NGCC_LONG=1 sh sign-26/reproduce_concurrent_verify.sh
```

The script checks the global and its byte-identical copies at Levels 1–4. It builds Level 1 with the Makefile flags and a serialised DRBG, then runs a single-thread control, four two-thread verification processes, and concurrent and sequential signing pairs. It then rebuilds a copy with `K` thread-local, which must give no wrong result. It takes about a minute on 2 jobs; NGCC_LONG=1 runs 16 verification processes.

## sign-26-13: Unverified subexponential quantum EndRing proposal targets SQIsign2D-push1/2's prime sizing across all four levels

Severity: Low
Status: Lead
Layer: Design
Affected: SQIsign2D-push1/2 Level-1 (`254.63` bits), Level-2 (`378.03` bits), Level-3 (`510.25` bits) and Level-4 (`1040.53` bits)
Discovery: Moderate
Exploitation: Unverified preprint lead; no concrete non-moduli quantum circuit cost for SQIsign2D-push1/2's `2^e1·3^e2 − 1` primes has been computed and no key recovery has been run
Credit: Anthropic (underlying unverified preprint `hexagon:2612.05516v1`); SQIsign2D-push1/2 parameter-set mapping by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Reference: [Anthropic, *A subexponential quantum algorithm for the supersingular endomorphism ring problem*, `hexagon:2612.05516v1` (December 2026)](https://hexagonmath.org/2612.05516v1); see [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html) for the shared evaluation of the preprint's unverified status, Rankin–Selberg GRH / external dependencies, non-rigorous Estimate B caveats, and idealized G-cost model.

This entry assesses only the parameter-set impact of `hexagon:2612.05516v1` on SQIsign2D-push1/2, separate from the peer-verified classical `p^(1/3)` lead in `sign-26-1`. SQIsign2D-push1/2's public key is a supersingular curve `E_pk` resting on `EndRing`, and §5.2 claims 128 classical bits (Level-1), 80 quantum bits (Level-2), 256 classical / 128 quantum bits (Level-3), and 512 classical / 256 quantum bits (Level-4).

Under Rankin–Selberg GRH, Theorem A/E (`L_p[1/2, sqrt(3/8)]` logical gates, `L_p[1/2, 1/sqrt(6)]` qubits) applies asymptotically to all four levels, superseding the `p^(1/4)` quantum sizing rationale. Because the primes `p = 2^e1·3^e2 − 1` have `2^e1 ≈ sqrt(p)` rather than Theorem D's `c_0·2^f − 1` form, Estimate B's level-2 theta circuit does not apply verbatim without adapting to mixed `2^e1 3^e2` moduli or smooth levels. As bit-length context only, Estimate B's unbounded-depth G-cost counts on `c_0·2^f − 1` primes give `2^(73±5)` gates at 326 bits and `2^(83±5)` at 505 bits (with Level-1 smaller at `254.63` bits, Level-2 bracketed at `378.03` bits near its 80-bit quantum target, and Level-3 at `510.25` bits well below its 128-bit quantum target), and `2^106` at 1024 bits (near Level-4 at `1040.53` bits, far below its 256-bit quantum target).

### Reproducing

Compare §5.1 and §5.2 of `sign-26-spec.pdf` against `hexagon:2612.05516v1` and [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html), verifying `log2(2^e1·3^e2 − 1)` for `(e1, e2) ∈ {(131, 78), (191, 118), (263, 156), (527, 324)}`.

## sign-26-14: GCC compiles Fiat-Crypto fiat_p*_sub into secret-dependent conditional branches across all four levels

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: SQIsign2D-push1/2 Levels 1–4 (`Implementations/sqisign2d_lvl{1..4}/src/gf/ref/lvl{1..4}/fp_{13178,191118,263156,527324}.c`, byte-identical across all four copies) when built with GCC using the candidate's shipped CMake Release flags (`.cmake/flags.cmake:28–31`: `-O3 -std=c99 -fvisibility=hidden -funroll-loops`) or static/executable `-O2`/`-O3` builds (Level-1 static `-O2` in the registered witness; static `-O3` in separate audit checks); NGCC harness `-O2 -fPIC -shared` builds (without `-fvisibility=hidden`) and Clang 21.1.8 builds remained branchless in tested runs
Discovery: Moderate
Exploitation: Local branch-trace observer observes secret-dependent borrow branches in `fp_sub` → `fiat_p*_sub` across elliptic-curve scalar multiplications (`xDBLMUL`, `xMUL`, `ec_ladder3pt`) and isogeny routines called on secret curves and scalars during key generation and signing; no timing measurement or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #496](https://github.com/ngcc-dev/ngcc-harness/issues/496)

All four submitted `sqisign2d_lvl{1..4}` trees contain byte-identical copies of the Fiat-Crypto prime-field sources `fp_13178.c` (SHA-256 `34f3f89a...`), `fp_191118.c` (`f3f80ad1...`), `fp_263156.c` (`735ee4db...`), and `fp_527324.c` (`320f32e7...`) (the archived repository file digests differ from those listed in issue #496, while the cited source lines match exactly). In each file, `fp_sub` (`:1871`, `:3418`, `:5502`, `:21339`) calls `fiat_p*_sub` (`:908`, `:1693`, `:2750`, `:11153`), which performs a multi-limb subtraction with borrow, passes the top borrow bit into `fiat_p*_cmovznz_u64` (`:137`) to form an all-zeros or all-ones mask, and adds the masked prime `p` via `fiat_p*_addcarryx_u64` (`:62`, `:66`). Signing and key generation invoke `fp_sub` throughout elliptic-curve and isogeny routines on secret curves and scalars (`src/sqisigndim2/ref/sqisigndim2x/sign.c:329,347–349,387–389,884,921–923`; `doublepath.c:240,291,531,567`).

Whether GCC emits conditional branches depends on symbol visibility and build configuration:
- **Candidate's shipped CMake Release configuration (`.cmake/flags.cmake:28–31`):** passes `-O3 -std=c99 ... -fvisibility=hidden -funroll-loops`, which disables ELF interposition of the non-static helpers `fiat_p*_cmovznz_u64` and `fiat_p*_addcarryx_u64`. GCC 15.2.0 inlines them into `fiat_p*_sub` and lowers the masked conditional addition of `p` into secret-dependent conditional jump (`je`) instructions across all four levels. Static/executable GCC `-O2` (verified on Level 1 in the registered witness) and `-O3` builds (verified in separate audit runs) exhibit the same lowering.
- **NGCC harness shared-library build (`sign-26/Makefile` + `api/link_rules.mk`):** compiles with `gcc -O2 -fPIC -funroll-loops -shared` without `-fvisibility=hidden`, leaving `fiat_p*_cmovznz_u64` and `fiat_p*_addcarryx_u64` interposable. Disassembly of prebuilt `sign-26/lib/libSQIsign2D-lvl{1..4}.so` confirms out-of-line calls to `fiat_p*_cmovznz_u64` and `0` non-stack-canary conditional jumps in `fiat_p*_sub`, and a `-O2 -fPIC -funroll-loops -shared` control without `-fvisibility=hidden` produces `0` Valgrind errors on tainted Level-1 inputs.

Live verification under Valgrind memcheck and `objdump` confirmed:
- **Isolated `fiat_p*_sub` across Levels 1–4 (GCC 15.2.0, shipped CMake Release flags `-O3 -std=c99 -fPIC -fvisibility=hidden -funroll-loops`):** tainting the input field elements yields `2`, `4`, `4`, and `9` conditional-jump errors (`2`, `4`, `4`, and `9` contexts; clean untainted controls `0`) for Levels 1–4 respectively, with `objdump -d` in the witness confirming `2` `je` jumps on the secret borrow bit in Level-1 `fiat_p13178_sub`. GCC static `-O2` on Level 1 likewise yields `2` errors.
- **Level-1 EC scalar-multiplication propagation (GCC 15.2.0, `-O2 -funroll-loops -DNDEBUG`):** tainting only the secret scalar(s) propagates through `fiat_p13178_sub` to `28,086` errors (`100` contexts) in `xDBLMUL`, `18,360` (`100` contexts) in `xMUL`, and `9,216` (`72` contexts) in `ec_ladder3pt` (clean control `0`).
- **Controls:** Clang 21.1.8 produces `0` Valgrind errors across all four levels under the exact same CMake Release flags and `0` errors across Level-1 `xDBLMUL`, `xMUL`, and `ec_ladder3pt` (separate audit disassembly confirmed branchless `cmov` emission). On Level 1, adding a single inline-assembly compiler value barrier (`__asm__ volatile("" : "+r"(x2));`) after mask construction in `fiat_p13178_cmovznz_u64` removes both `je` jumps under GCC `-O3 -fPIC -fvisibility=hidden -funroll-loops` (`0` conditional jumps in `objdump -d`, `0` Valgrind errors) with identical field output.

This finding is distinct from `sign-26-8` (Medium, variable-time GMP `mpz_gcdext` in secret-ideal Hermite normal form). The specification makes no constant-time claim. No timing measurement or key recovery was performed.

Fix: Insert a compiler value barrier (such as `__asm__ volatile("" : "+r"(x2));` on GCC/Clang, or a `volatile` mask read) in `fiat_p*_cmovznz_u64` across `fp_13178.c`, `fp_191118.c`, `fp_263156.c`, and `fp_527324.c`, and verify the remaining Fiat-Crypto `cmovznz` callers remain branchless under GCC `-O3 -fvisibility=hidden`.

### Reproducing

```sh
sh sign-26/reproduce_gcc_fiat_sub_branch.sh
```

The script verifies all four byte-identical `sqisign2d_lvl{1..4}` trees, `.cmake/flags.cmake`, and prebuilt `sign-26/lib/libSQIsign2D-lvl{1..4}.so` disassembly (when present); builds isolated `fiat_p*_sub` across Levels 1–4 under GCC (and x86 Clang when available) with the shipped CMake Release flags (`-O3 -std=c99 -fPIC -fvisibility=hidden -funroll-loops`), alongside Level-1 `objdump` and Level-1 controls for static `-O2`, `-O2 -fPIC -shared` (without `-fvisibility=hidden`), and the 1-line inline-asm barrier in `fiat_p13178_cmovznz_u64`; and (when GMP is available) verifies Level-1 EC scalar-multiplication propagation (`xDBLMUL`, `xMUL`, `ec_ladder3pt`) under GCC `-O2 -funroll-loops -DNDEBUG` (and Clang when available) via Valgrind memcheck. Static `-O3` builds and Clang `cmov` disassembly were verified in separate audit runs. The script requires `gcc`, `objdump`, `valgrind`, and `valgrind/memcheck.h` (plus GMP for the Level-1 EC propagation check), and runs in about 14 seconds.
