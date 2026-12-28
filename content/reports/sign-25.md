<!-- synchronized report: sign-25/report.md -->
Candidate: SQIsign2D2
Family: Isogeny
Archive: [SQIsign2D2.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/SQIsign2D2.zip) (SHA-256: `cf635de5eebbdeb7b2212e84f349da4ca878889e0a4a59b463d0c8cdfdb8eeab`)

## sign-25-1: Verifier verdict is decided by stale stack contents

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, Level 1, 2 and 3 efficiency and security variants: uncompressed instances accept signatures for other messages, compressed ones accept modified signatures; which instances accept depends on the build's stack layout; Level 5 not observed
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The uncompressed verifiers accept a full-length all-zero signature, and accept a valid
signature after the message is changed, when either is verified after another
verification in the same process. The same all-zero signature is rejected when
the stack below the verifier is overwritten first. The verdict is therefore not a
function of the signature.

`protocols_verif_internal` is compiled with `-DNDEBUG`, which removes the point-order
and codomain `assert`s that the verification path relies on, and several further checks
are commented out in the shipped source. For a malformed signature the dim-2 isogeny
chain leaves its codomain partly unwritten, and the final j-invariant comparison then
reads whatever the previous call left on the stack. Two independent tests confirm the
mechanism: overwriting the stack between calls, and rebuilding the instance with
`-ftrivial-auto-var-init=zero`, each make both forgeries reject.

`-DNDEBUG` is the candidate's own default release configuration: the shipped sqisign
Makefiles set `BUILD ?= release` and `RELEASE_CFLAGS := -O2 -DNDEBUG`. The harness mirrors
that default; it did not introduce the assert removal.

A verifier normally processes signatures one after another, so the accepting state is
the ordinary one: an attacker can submit an all-zero signature for a message of their
choice without making any signing query. Acceptance depends on process state rather
than on the attacker's input, which makes the behaviour unpredictable rather than safe.

Which instances accept depends on the build's stack layout. In the harness's shared
libraries, all eight uncompressed instances were tested with the primed-versus-scrubbed
witness, and only Level2-eff uncompressed accepted the all-zero signature; the compressed
Level2-eff control rejected it. Static executables built with the candidate's release
flags (GCC 15, `-O2 -DNDEBUG`) show more. After an honest verification of an unrelated
signature, all six uncompressed Level 1, 2 and 3 instances accept a signature on another
message and an all-zero signature. In all twelve Level 1, 2 and 3 instances, compressed
ones included, a valid signature with one bit flipped is accepted right after the
unmodified signature was verified, which breaks strong unforgeability. Every one of these
verdicts is a rejection in a fresh process or after the stack is overwritten. The Level 5
instances rejected every input in both builds.

The verifier must initialise every value its decision reads, enforce the specified point,
order and codomain conditions unconditionally rather than through `assert`, and reject
zero or malformed decoded responses before protocol verification.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C sign-25
tools/ngcc_attack sig-uninit-verdict sign-25/lib/libSQISign2Dsquare-Level2-eff_uncompressed.so
```

The check verifies one all-zero signature twice, once after a genuine verification and
once after overwriting the stack, and reports the two verdicts. The compressed instance
is run as a control and rejects both. `tools/reproduce.sh` runs this together with the
other supported runtime witnesses and their controls. See `tools/README.md`.

```sh
sh sign-25/reproduce_stale_verdict.sh
```

This witness builds all sixteen instances as static executables with the release flags,
prints each one's fresh, primed and scrubbed verdicts, and takes about 20 seconds.

## sign-25-2: Isogeny prime sizing relies on the former square-root attack cost

Severity: High
Status: Lead
Layer: Design
Affected: Level1-eff has a well-supported path to a below-target attack; all eight parameter sets use the superseded prime-sizing rationale
Discovery: Moderate
Exploitation: Published analysis of a nearby prime and current parameter-selection work indicate a serious Level1-eff shortfall, but no candidate-specific below-target cost or full-size key recovery has been established
Credit: Yintong Luo (GitHub @yintong16); concrete reassessment by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; underlying algorithm by Benjamin Wesolowski
Date: 2026-09-23
Original source: [Related SQIsign parameter issue #10](https://github.com/ngcc-dev/ngcc-harness/issues/10)

SQIsign2D2 §4.1 chooses `log2 p ≈ 2λ` because it prices generic classical attacks at `p^1/2`. [Wesolowski, ePrint 2026/1486](https://eprint.iacr.org/2026/1486) improves the underlying supersingular-isogeny problem to `p^(1/3+o(1))` time and memory. [Ouyang, Wei and Xu](https://arxiv.org/abs/2610.21488) subsequently proved the smoothness property used by the algorithm, making that asymptotic result unconditional.

[Mamah's concrete analysis](https://eprint.iacr.org/2026/1821) estimates `2^[138.78,143.51]` gates for the old 250.3-bit SQIsign Level-I prime with at most `2^80` stored entries. Level1-eff uses a nearby 254.6-bit prime. Scaling only the attack's dominant fixed-memory square-root term would add about `(254.6-250.3)/2 = 2.2` bits, suggesting `2^[140.9,145.7]` gates. This is context rather than a candidate-specific attack estimate: it does not recompute the smoothness or root-finding factors, its midpoint is above the roughly `2^143`-gate AES-128 reference, and its interval crosses that reference.

Publication update: [ePrint 2026/1821](https://eprint.iacr.org/2026/1821) was revised on 2026-10-30. Its [revised Table 4](https://eprint.iacr.asia/2026/1821.pdf) still gives `2^[138.78,143.51]` for that old Level-I prime; it does not provide a new calculation for this submitted Level1-eff prime. The first-order extrapolation above remains a lead, not a measured candidate-specific attack.

[SQIsign v3](https://sqisign.org/spec/sqisign-20260901.pdf) now uses approximately 326-, 505- and 669-bit primes for 128-, 192- and 256-bit targets. Its deliberately attacker-favourable model supports the seriousness of the parameter concern, but gives a lower bound used for parameter selection rather than an executable attack cost. For Level1-sec and the higher submitted profiles, the old sizing rationale is superseded but no candidate-specific concrete below-target cost is asserted here. No full-size key recovery or forgery was run.

Reclassified from Medium to High on 2026-10-16. The status remains Lead because a candidate-specific below-target cost has not been established.

### Reproducing

Compare §4.1 and §4.2 of `sign-25-spec.pdf` with the cited attack papers and current parameter analyses. Level1-eff has `log2 p = 254.63`; the published concrete row uses `p = 5·2^248-1`, with `log2 p = 250.32`.

## sign-25-3: Detached compact challenge enables one-query message-retargeting forgeries

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All eight compact SQIsign2D2 parameter sets; uncompressed mode is not affected by this attack
Discovery: Moderate
Exploitation: One signing query, followed by one public commitment reconstruction and hash per fresh-message forgery
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-28
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2M2QPP46J6K3E623EXZXGCU2QFZFDIL6/)

The compact verifier reconstructs the challenge curve from the response and the commitment curve from the encoded dual path before it reads the transmitted challenge. It then checks only that

`chall = H(pk || j(E_com) || message)`.

The challenge is not used to verify that the reconstructed forward challenge isogeny has the recovered challenge curve as its codomain, or that it is compatible with the encoded dual path. Thus the geometric acceptance predicate is independent of both the transmitted challenge and the message.

After obtaining one signature `(response,path,chall_0)` on any message, an attacker publicly reconstructs the same `E_com`, hashes it with an arbitrary fresh target message, and replaces only `chall_0` with that digest. Every geometric check is unchanged and the final hash comparison now holds for the target. This is a direct one-query EUF-CMA forgery, not signature malleability. It violates the submission's claimed EUF-CMA security at every level and is therefore Critical.

The pinned artifact performs three fresh-message forgeries for each of the eight compact reference instances. All 24 forgeries were accepted; controls verify the original signature, reject it on the target before modification, reject each retargeted signature on the source message, and confirm that no byte outside the serialized challenge field changed. The attack uses only the public key, signature, and target message. The original 2025 CompactSQIsign2D2 construction includes an additional forward-to-dual binding equality and is outside this result.

Verification must use the hash-derived challenge to construct the forward challenge kernel and check that its codomain and dual-kernel relation agree with the path reconstructed from the response.

### Reproducing

```sh
sh sign-25/reproduce_compact_retarget.sh
```

The wrapper downloads and checks out the [pinned public artifact](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/a30462dce48bd484d7c8c4d5b1f971e7dfebacfd/SQIsign2D2), builds the unmodified compact implementations from this candidate directory, and requires eight `status=PASS` result lines.

## sign-25-4: Noncanonical field encodings create signature and public-key aliases

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All 16 SQIsign2D2 reference libraries (Levels 1, 2, 3 and 5; eff and sec; compressed and uncompressed)
Discovery: Trivial
Exploitation: Byte-distinct signatures and public keys verify for the same message; no fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

SQIsign2D2 claims EUF-CMA security (§1, p. 8; §9.1, p. 106), not strong unforgeability. Its decoders accept several byte strings for one value. `fp_decode` loads `FP_ENCODED_BYTES` little-endian bytes and converts them to Montgomery form without checking that the integer is below `p` (`fp.c:169–182`; Level2-eff `fp.c:183–196`). Curve coefficients in signatures and public keys are decoded this way (`pack.c:190–206,295–359`). An encoding of `x + p` is therefore read as `x` whenever `x + p` fits in the field width, which holds for a large fraction of coordinates at every level. `sig_verify` discards `sn_len_bytes` (`sqisign/SIG_AlgorithmInstance.c:58–67`), so bytes appended to a signature are ignored. In the uncompressed format the negated basis-change matrix `−M mod 2^e` also verifies.

Native tests on all 16 libraries accepted each of the following for the honest message: a signature whose curve coordinate was replaced by its value plus `p`; a public key edited the same way; and the signature with 16 bytes appended. The eight uncompressed libraries also accepted `−M`. A changed message, a signature coordinate plus 1, an independent public key and, in uncompressed form, a matrix entry plus 1 were all rejected. Each verification was the first library call in its own fresh process, so stale verifier state does not explain the acceptances.

These aliases do not yield a signature on a new message. They do break canonical signature and public-key identity, which matters to applications that deduplicate, cache or index signatures or keys by their bytes. Following the precedent for encoding aliases under an EUF-CMA-only claim, this is Medium. The decoders should reject field encodings `>= p`, nonzero trailing signature bytes (or any `sn_len_bytes != SIGNATURE_BYTES`) and matrix entries outside a canonical sign convention.

### Reproducing

```sh
python3 sign-25/reproduce_encoding_aliases.py
```

For each of the 16 libraries the script makes one key pair and signature, builds the aliases above and verifies every alias and control in a fresh child process. It takes about one minute. Public keys whose curve coefficient is edited by `+1` are not used as controls, because the compressed verifiers do not return on such a key.

## sign-25-5: Key generation, signing and verification leak hundreds of kilobytes per call

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All sixteen instances, reference and optimized, by source; measured on Level1-eff uncompressed
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running process; verification leaks the same amount whether it accepts or rejects; no disclosure or corruption
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/IYHNEW5TKVL2WYXZDRZL5CSRBBBE77BU/)

Three routines allocate without freeing: `ibz_rand_interval` (`intbig.c`), `fp2_batched_inv` (`fp2.c` contains no `free`) and `theta_chain_comput_strategy` (`theta_isogenies.c:1620,1661–1664`). Built with the candidate's `-O2 -DNDEBUG`, each Level1-eff uncompressed call after a warm-up call left a fixed amount live: 234,212 bytes per key generation, 971,348 per signature and 473,426 in 16 blocks per verification, the same for an accepted and a rejected signature. GMP's own allocations account for at most 200 bytes of this.

### Reproducing

```sh
sh sign-25/reproduce_leak.sh
```

## sign-25-6: Verification ignores the declared signature length and reads past a short signature

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All sixteen instances (Levels 1, 2, 3 and 5; eff and sec; compressed and uncompressed), reference and optimized implementations, by source
Discovery: Trivial
Exploitation: A signature declared one byte short, or as one byte, makes Level1-eff verification read past it and fault at a guard page; no disclosure, forgery or key recovery
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-25_SQIsign2D2)

`sig_verify` casts `pk_len_bytes` and `sn_len_bytes` to `void` and calls `protocols_verif(sn, pk, m, m_len_bytes)` (`sqisign/SIG_AlgorithmInstance.c:58–67`). `protocols_verif` passes the two pointers to `public_key_from_bytes` and `signature_from_bytes` (`sqisign/sign.c:1290–1300`), and neither takes a length. In both the compressed and the uncompressed branch, `signature_from_bytes` first decodes a curve coefficient (`pack.c:295–333`) through `fp2_decode`, which calls `fp_decode` at offsets 0 and `FP_ENCODED_BYTES` (`fp2.c:82–88`). `fp_decode` copies `FP_ENCODED_BYTES` bytes from the source pointer (`fp.c:169–173`). That constant is 32 at Level1-eff and between 34 and 134 at the other levels (`ec_arithmetic/include/encoded_sizes.h:7`). The remaining fields are read at fixed offsets up to `SIGNATURE_BYTES`.

A caller that holds a signature shorter than `SIGNATURE_BYTES` and declares its true length therefore has the verifier read beyond the buffer before any validity check. If the memory after the buffer is unmapped, the process terminates instead of returning the invalid-signature result. A short public key is read the same way. All eight reference and all eight optimized source directories contain the same wrapper and decoder.

Only reads are involved, and the bytes read are not returned to the caller. With Level1-eff built from the unmodified sources, uncompressed and compressed, an honest signature whose bytes end at an inaccessible page verifies. Declared one byte short or as a single byte, the same placement terminates the verifier with a segmentation fault, as the reporters describe for the one-byte case. Callers that always pass full-length buffers are unaffected.

### Reproducing

```sh
sh sign-25/reproduce_short_signature.sh
```

The script checks the wrapper and `fp_decode` in all 16 source directories, then builds Level1-eff in both variants with `sign-25/reproduce_short_signature.c` and verifies a full-length, a one-byte-short and a one-byte signature placed before a `PROT_NONE` page. It needs GMP and runs in about 20 seconds.

## sign-25-7: Every signature runs variable-time GMP arithmetic on the secret ideal and its norm

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All sixteen instances (Levels 1, 2, 3 and 5; eff and sec; compressed and uncompressed), reference and optimized implementations, by source
Discovery: Moderate
Exploitation: Source-level branch and loop trace of the secret ideal and its norm, repeated in every signing attempt; no channel measured, no key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Key generation picks the secret ideal's norm N_sk as a random prime (`sqisign/keygen.c:53,60`); it is not part of the public key. Every signing attempt calls `auxiliary_path` (`sqisign/sign.c:820` in Level1-eff), which calls `computing_mu` on the secret ideal (`:529`). That function inverts a value modulo N_sk and takes a square root modulo N_sk (`:466,469`). `ibz_invmod` is GMP's `mpz_invert` (`intbig.c:913–915`). `ibz_sqrt_mod_p` (`intbig.c:1048`) chooses its method by N_sk mod 4 and mod 8 (`:1093,1098`) and runs loops whose counts depend on the 2-adic valuation of N_sk − 1 and on the least non-residue modulo N_sk (`:1121,1127`). Its `mpz_powm` exponents are derived from N_sk. Every signature also intersects the commitment–challenge ideal with the conjugate of the secret ideal (`sqisign/sign.c:798–800` in Level1-eff). The intersection's Hermite normal form (`lattice.c:342`; `ibz_mat_4x8_hnf_core`, `dim4.c:265–296`) eliminates with `ibz_xgcd`, which is GMP's `mpz_gcdext` (`intbig.c:875–877`). All sixteen source directories contain these calls.

The trace is fixed per key and repeats in every signature. A branch or timing observer learns N_sk mod 8, the 2-adic valuation of N_sk − 1 and the size of the least non-residue, together with GMP's inversion trace. No timing was measured and no key material was recovered. The specification makes no constant-time claim and notes that side-channel resistance of signing is hard to build (§1.2.2, physical p. 8). The inverse and square root have a local repair, but the Hermite normal form over the secret ideal does not: a constant-time version over fixed-width integers is a moderate rewrite, which sets the rating.

Fix: Compute the secret-ideal intersection's Hermite normal form with constant-time fixed-width arithmetic, and use GMP's side-channel-silent `mpn_sec_invert` and a fixed square-root path (`mpz_powm_sec`, with a non-residue stored alongside the key).

### Reproducing

```sh
sh sign-25/reproduce_secret_norm_arith.sh
```

This is a source witness. It checks the cited calls, including the Hermite normal form, in all sixteen directories and prints them; no timing is measured.

## sign-25-8: A crafted public key keeps the compressed verifier in an endless basis search

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight compressed SQIsign2D2 instances (Levels 1, 2, 3 and 5; eff and sec), reference and optimized implementations by source, run on the reference libraries; the uncompressed verifiers reject the same keys promptly
Discovery: Trivial
Exploitation: Any public key whose curve coefficient is not a valid one, together with any signature, keeps sig_verify running on one core; the attacker must supply the public key; no forgery, disclosure or memory corruption
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

`public_key_from_bytes` decodes the curve coefficient and hint without checking the curve (`pack.c:190–205`), and `sig_verify` passes the key on unchanged (`sqisign/SIG_AlgorithmInstance.c:58–66`). In the compressed verifier the challenge comparison only updates `verif` (`sqisign/sign.c:1205` in Level1-eff). The function then always calls `ec_curve_to_basis_3(&B3, &pk->curve)` (`:1208`). That routine (`basis.c:339–449`) tries x = 1 + i·k for k = 1, 2, …, multiplies each rational point by (p+1)/3^b, and leaves its `while (1)` loops only when at most `POWER_OF_3` triplings reach the identity. Such a point is guaranteed only on the scheme's supersingular curves. On other curves the cleared point generally keeps an order prime to 3, and nothing bounds the loop. All sixteen source directories contain this code.

We changed only the public key, using the libraries built with the candidate's release flags (`-O2 -DNDEBUG`). The honest key and signature verified in 0.05–0.81 s at all eight compressed instances; a changed message, and a signature whose curve coefficient was edited, were rejected. Public keys with the real part of A increased by one, with A = 3, or with A a random F_{p^2} element did not return within 5 s at Levels 1–3, or within 20–24 s at Level 5. This held with the honest signature and with an all-zero signature. A debugger stopped the call in `xTPL` under `ec_curve_to_basis_3`. The uncompressed instances rejected the same edited key within 0.05 s.

No valid signature is needed; the loop uses one core and constant memory. An application that verifies signatures under keys received from others can be stalled by one crafted key. An honest key with a crafted signature does not trigger it.

Fix: Validate public keys (for example, check that the decoded basis has full order) and bound the search, returning failure when it is exhausted. Return as soon as the challenge comparison fails.

### Reproducing

```sh
python3 sign-25/reproduce_public_key_loop.py
NGCC_LONG=1 python3 sign-25/reproduce_public_key_loop.py
```

The script checks the cited code in all sixteen directories and runs every case in a child process with a timeout, using the libraries in `sign-25/lib`. The default covers Level1-eff and Level2-eff in about 11 seconds; `NGCC_LONG=1` covers all eight levels in about 100 seconds.

## sign-25-9: A torsion-basis hint that needs index 128 or more is encoded as 0 and cannot be decoded

Severity: Low
Status: Confirmed
Layer: Design
Affected: All sixteen instances (Levels 1, 2, 3 and 5; eff and sec; compressed and uncompressed), reference and optimized implementations, and Algorithms 2.1 and 2.2 of the specification
Discovery: Moderate
Exploitation: No attacker action: about one honest 2^a basis in 2^58 (Level1-eff) to 2^70 (Level5-sec) gets hint index 0, and the signature, or in compressed mode every signature under such a public key, does not verify; no forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Algorithm 2.1 (physical p. 17) derives the 2^a-torsion basis from a search index h and sets h ← 0 when h ≥ 128 (lines 18–19). Algorithm 2.2 has no fallback. It decodes every h directly, as x_P = −A/(1 + i·h) when A is a square and x_P = h·A otherwise. For h = 0 this gives x_Q = −x_P − A = 0, or x_P = 0: the point (0, 0) of order 2. A verifier written from the specification therefore cannot rebuild the basis. The code encodes in the same way: `find_nA_x_coord` and `find_nqr_factor` return 0 when the index exceeds 127 (`basis.c:502,566`), and signing and key generation store the hint unchecked (`sqisign/sign.c:893,895,960` and `sqisign/keygen.c:150` in Level1-eff). Its decoder returns 0 for index 0 without writing the basis (`basis.c:638`). The four verifier calls ignore that result (`sqisign/sign.c:1054,1056,1141,1142` in Level1-eff) and continue with the unwritten basis.

When A is a square, only indices b with 1 + b² a non-residue modulo p can succeed. Below 128 there are 57, 65, 60, 67, 64, 60, 60 and 69 of them at Level1-eff, Level1-sec, Level2-eff, Level2-sec, Level3-eff, Level3-sec, Level5-eff and Level5-sec. If each succeeds with probability one half, a basis falls back with probability about 2^-57 to 2^-69, or about 2^-127 when A is not a square. The 206 square-coefficient hints among 400 honest Level1-eff bases support that model: 103, 58, 23, 9, 7, 3 and 3 of them were at the first to seventh usable index. A signature carries two such hints when uncompressed and one when compressed, and about half the coefficients are squares. Over the 2^64 signatures a key must support, Level1-eff therefore expects about 128 (uncompressed) or 64 (compressed) honest signatures that do not verify. Level2-eff, Level3-sec and Level5-eff expect about 8–16, and the other levels at most one. A compressed public key falls back with probability about 2^-58 at Level1-eff, and then no signature under it verifies.

No honest fallback was produced. Built with the release flags, the Level1-eff decoder returned 0 for index 0 on honest curves and left a pattern-filled basis untouched, and signatures with the index cleared were rejected.

Fix: Specify and implement a decodable fallback (for example, resume the search at index 128 when the index is 0), and reject when decoding fails.

### Reproducing

```sh
sh sign-25/reproduce_hint_fallback.sh
NGCC_LONG=1 sh sign-25/reproduce_hint_fallback.sh
```

The script checks the cited code in all sixteen directories and the specification text, and counts the usable indices for the eight primes. It then builds Level1-eff in both modes with the release flags and `sign-25/reproduce_hint_fallback.c`, decodes index 0 on honest curves, and verifies honest and cleared-index signatures in child processes. It tabulates the hints of 24 signatures per mode (200 with `NGCC_LONG=1`). It needs GMP and takes about 15 seconds (30 with `NGCC_LONG=1`).

## sign-25-10: Replacing the last small-degree step of the auxiliary isogeny gives another valid signature

Severity: Medium
Status: Probable
Layer: Design
Affected: All sixteen SQIsign2D2 instances (Levels 1, 2, 3 and 5; eff and sec; compressed and uncompressed), reference and optimized implementations, by source and specification; not run
Discovery: Non-trivial
Exploitation: Public transformation of a signature into further same-message signatures in O(ℓ) ℓ-isogeny evaluations when a prime ℓ divides the auxiliary degree 2^a − q; not demonstrated; no fresh-message forgery
Credit: Dustin Ray (Anchorage Digital), following an observation by Luca De Feo; application to SQIsign2D2 by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [Ray, *Auxiliary Isogeny Freedom in SQIsign's Two-Dimensional Representation*, ePrint 2026/1305](https://eprint.iacr.org/2026/1305), §6, Proposition 6.1

Signing builds an auxiliary isogeny φ_aux: E_A → E_aux of degree d = 2^a − q (Algorithm 3.2, lines 25–26, physical p. 50; `sqisign/sign.c:373,820` in Level1-eff), and the challenge hash covers only j(E_com), j(E_A) and the message (`:319–320`). The uncompressed verifier takes E_aux and its hint from the signature and accepts when the (2^a, 2^a)-isogeny on E_chl × E_aux has a codomain factor with j(E_A) (p. 52; `:1035,1056,1061,1101`). The compressed verifier takes E_diag, which ends an isogeny of degree d from E_chl (E3 of Algorithm 3.5, p. 55), selects E_chl from the codomain with a signature bit and compares the hash (Algorithm 3.6, p. 56; `:1138,1141,1166,1205`).

By Kani's lemma, any isogeny of degree d in place of the transmitted one keeps the E_A or E_chl factor. If a prime ℓ divides d, anyone can try each ℓ-isogeny ρ from the transmitted curve, recover the rest of the isogeny as ℓ^-1·ρ on its 2^a-torsion images and compose it with another ℓ-isogeny ρ′. Re-encoding needs only public data (a hint, a matrix and, compressed, the bit hint_curve), and the 3-torsion checks see only the unchanged response. Algorithm 2.26 requires d prime to 3 (p. 45), so ℓ ≥ 5; heuristically about 58% of such d have a prime factor between 5 and 47.

SQIsign2D2 claims EUF-CMA only (physical pp. 8 and 106), which these signatures do not break; under that claim same-message signatures are Medium. No rerouted SQIsign2D2 signature was built or verified.

Fix: State that SQIsign2D2 is not strongly unforgeable; removing the freedom would need a prime auxiliary degree that the verifier can check, and the signature does not carry q.

### Reproducing

```sh
sh sign-25/reproduce_aux_reroute.sh
```

This source witness checks the cited lines in all sixteen source directories and the specification text on physical pp. 8, 45, 50, 52, 55 and 56, and prints the Level1-eff lines. It shows that the auxiliary-side curve comes from the signature and is not hashed; it builds and verifies no signature.

## sign-25-11: Shipped q-search restarts on ~1 in 700 Level2-eff signatures and 5 of 8 sets miss §3.2.2's 2^-64 target, while Chapter 9 assumes a failure-free signer

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Specification §3.2.2 (p. 48), Algorithms 3.2 and 3.5 (pp. 50, 55), §8.3.2 and Table 8.1 (p. 105), and Chapter 9 (pp. 106–110); `sqisign/sign.c` and `ec_arithmetic/include/klpt_constants.h` in all 16 reference and optimized trees, compressed and uncompressed (restarts directly observed on Level2-eff; geometric rate misses 2^-64 on Level1-sec, Level2-eff, Level2-sec, Level5-eff and Level5-sec)
Discovery: Moderate
Exploitation: Proof gap; honest signing restarts on about 1 in 693 Level2-eff attempts (2^-9.44, both modes) using a secret-dependent ideal lattice while Chapter 9 proves SHVZK and EUF-CMA only for a failure-free signer; all signatures verify and no transcript bias, key recovery or forgery is demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; exact Table 8.1 identification, degenerate even-norm lattice mechanism, and `3 | q` observation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #317](https://github.com/ngcc-dev/ngcc-harness/issues/317)

Section 3.2.2 (physical p. 48) states that SQIsign2D2's algorithmic trial bounds are chosen so that failure probability is smaller than 2^-64. The response-degree search cap `FINDq_num_trial` (`ec_arithmetic/include/klpt_constants.h:7`, equal to 1636, 144, 75, 218, 542342, 496, 303 and 64 across Level{1,2,3,5}-{eff,sec} in all 16 trees) appears nowhere in the 117-page specification. Section 8.3.2 (p. 105) instead estimates N_id = π²·2^a/(f·3^b) distinct short equivalent ideals of norm below 2^a and prints Table 8.1, whose eight entries equal (1 − 2/9)^N_id to 0.00 bits (`2^-593.15`, `2^-52.07`, `2^-26.95`, `2^-78.72`, `2^-196636.81`, `2^-179.82`, `2^-109.66`, `2^-20.74`); three of the eight already miss 2^-64.

In `sample_response` (`sqisign/sign.c:253`), the code sets `FINDq_num_trial` to ⌈N_id⌉ (64 at Level5-sec) and samples with replacement from a 4D bounding box around the LLL basis of the secret-dependent ideal lattice `lattice_hom_pk_to_chall = lideal_chall_commit ∩ conj(sk->secret_ideal)` (`:801–803`). On exhaustion, `protocols_sign_internal` restarts the outer `while (!found)` loop (`:753–760, 814–816`), drawing a fresh commitment and challenge (discarding the iteration count at `:1012, 1282`). Two distinct defects push the shipped restart rate far above Table 8.1 and 2^-64:

- **Budget misaccounting in 15 of 16 trees.** Only Reference Level1-eff increments `count++` inside `if (found)` (`sign.c:267`, loop at `:251`), charging only norm-short candidates; the other 15 trees, including Optimized Level1-eff, increment at the bottom of the loop (`:290`), charging ~65–70% out-of-ellipsoid box draws against `FINDq_num_trial` (while `3 | content(x)` rejections at `:275–281` `continue` past `count++`). Measured across all eight reference trees (and Optimized Level1-eff) at the submitted `-O2 -DNDEBUG` flags, per-charged-trial success is 0.113–0.127 in the affected trees against 0.319 in Reference Level1-eff (on identical seed and 250 signatures, Reference and Optimized Level1-eff executed the exact same 2,254 iterations and 781 short hits, with 781 vs 2,168 charged trials). Even under an optimistic i.i.d. geometric model `(1 − p_ch)^FINDq_num_trial`, five of eight sets miss 2^-64: Level1-sec (`2^-26.0`), Level2-eff (`2^-13.5`), Level2-sec (`2^-42.6`), Level5-eff (`2^-55.4`) and Level5-sec (`2^-11.7`); Level3-sec (`2^-91.8`), Level1-eff and Level3-eff remain below 2^-64. Note also that `check_eideal_norm` comments out the `3 ∤ q` test (`sign.c:371–372`; `:369–370` in Ref Level1-eff) and `:275–281` checks only `3 ∤ content(x)`, so 33–41% of accepted signatures across all eight sets have `3 | q`, contrary to §8.3.2 and Theorem 9.2 (and raising per-short-candidate acceptance from 2/9 to ~0.31–0.34).
- **Degenerate small-ball lattices.** Directly measured on shipped Reference Level2-eff (`FINDq_num_trial = 75`), signing restarted **21 times in 16,021 uncompressed attempts** across 8 seeds / 160 keys (`2^-9.58`, Poisson 95% CI `2^-10.27..2^-8.96`) and **5 times in 2,005 compressed attempts** (`2^-8.65`), or **26 restarts in 18,026 attempts (`2^-9.44`, about 1 per 693)**, with 18,000/18,000 signatures verifying. Observed survival over geometric `(1 − p_ch)^n` rises from 0.92× at n = 8 to 1.58× at n = 32, 7.45× at n = 64 and 15.03× at n = 75. Moving `count++` inside `if (found)` did not eliminate these restarts (2 restarts in 4,002 attempts at `lim = 75`, and 2/2,002 at `lim = 2000`; shipped `count++` at `lim = 5000` still restarted 3/2,003 times on seed 11). Inspecting `seed=11, key=2, sig=71` showed `first_zero_index = 1`, `b_bound = [31, 0, 0, 0]` and `gram[0][0]/2 ≡ 0 (mod 2)`: every nonzero point in the sampler's search space has even `q`, so no finite trial cap can succeed without restarting or widening the search (and an unbounded retry as written in Algorithm 3.2 steps 19–23 would not terminate).

Chapter 9 opens (physical p. 106): "Note that we analyze a version of SQIsign2D² where its subroutines do not fail: we address the impact of algorithm failures on the security of the protocol in Section 8.3.2." Section 8.3.2 ends immediately after Table 8.1 with no security analysis of failures anywhere in the specification. Theorems 9.7 (SHVZK, p. 109) and 9.9 (EUF-CMA, p. 110) therefore assume a failure-free signer with unconditioned commitment distribution (Assumption 9.3, p. 108), whereas the shipped signer conditions published transcripts on `sample_response` succeeding over a secret-dependent lattice, restarting after ~2^9.4 signatures at Level2-eff (and well inside both the 2^64 per-key requirement and the 2^80 query budget on five sets).

Controls: pristine and instrumented Level2-eff `KAT_SIG.c` produce byte-identical canonical KAT SHA-256 matching `sign-25/kat.sha256`; forcing `lim = 8` on Level2-eff caused 527 restarts in 1,527 attempts with 1,000/1,000 signatures still verifying. Multi-key binomial homogeneity tests across 20 keys (Level2-eff `lim = 8` and Level1-eff `lim = 4`) showed no statistically significant per-key restart-rate dispersion (p = 0.53 and p = 0.81), and no attack, measurable transcript bias or forgery is demonstrated, hence Medium / Proof gap.

Fix: Enlarge the response norm margin (or sample across full 4D short vectors rather than truncating at `first_zero_index` with a small bounding box) so that degenerate zero-solution lattices occur with probability below 2^-64, charge `count++` only on norm-short candidates in all 16 trees, enforce `3 ∤ q` as specified, document `FINDq_num_trial` and the commitment-level restart in §3.2.2 and Algorithms 3.2/3.5, and supply the missing rejection-sampling / failure-impact analysis in §8.3.2 and Chapter 9.

### Reproducing

```sh
sh sign-25/reproduce_q_search_restarts.sh
NGCC_LONG=1 sh sign-25/reproduce_q_search_restarts.sh
```

The script checks `FINDq_num_trial`, `count++` placement, the commented-out `3 ∤ q` test and the outer restart loop in all 16 trees, verifies the exact Table 8.1 formula `(1 − 2/9)^(π²·2^a/(f·3^b))` and specification pages 48, 105 and 106, builds Level2-eff (pristine/instrumented KAT control, uncompressed, compressed, `lim=8`, `lim=5000`, and `count++`-moved control) and Level1-eff (reference vs optimized) in a temporary directory with `-O2 -DNDEBUG`, and verifies the restarts and degenerate even-norm lattice (`first_zero_index = 1`). It requires GMP and takes about 4 minutes (`NGCC_LONG=1` runs an 8-seed / 16,000-signature Level2-eff parallel sweep).

## sign-25-12: Unverified subexponential quantum EndRing proposal targets SQIsign2D2's prime sizing across all eight parameter sets

Severity: Low
Status: Lead
Layer: Design
Affected: All eight SQIsign2D2 parameter sets (Level1-eff/sec: `254.63`/`270.14` bits, Level2-eff/sec: `319.09`/`331.54` bits, Level3-eff/sec: `510.25`/`522.35` bits, Level5-eff/sec: `1023.06`/`1069.46` bits)
Discovery: Moderate
Exploitation: Unverified preprint lead; no concrete non-moduli quantum circuit cost for SQIsign2D2's `f·2^a·3^b − 1` primes has been computed and no key recovery has been run
Credit: Anthropic (underlying unverified preprint `hexagon:2612.05516v1`); SQIsign2D2 parameter-set mapping by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Reference: [Anthropic, *A subexponential quantum algorithm for the supersingular endomorphism ring problem*, `hexagon:2612.05516v1` (December 2026)](https://hexagonmath.org/2612.05516v1); see [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html) for the shared evaluation of the preprint's unverified status, Rankin–Selberg GRH / external dependencies, non-rigorous Estimate B caveats, and idealized G-cost model.

This entry assesses only the parameter-set impact of `hexagon:2612.05516v1` on SQIsign2D2, separate from the peer-verified classical `p^(1/3)` lead in `sign-25-2`. SQIsign2D2's public key is a supersingular curve `E_A` whose endomorphism ring yields an equivalent signing key, and §4.2 claims quantum security levels `λ_q = 64`, `80`, `128` and `256` bits for Levels 1, 2, 3 and 5.

Under Rankin–Selberg GRH, Theorem A/E (`L_p[1/2, sqrt(3/8)]` logical gates, `L_p[1/2, 1/sqrt(6)]` qubits) applies asymptotically to all eight parameter sets, superseding the `p^(1/4)` quantum sizing rationale. Because SQIsign2D2 uses primes `p = f·2^a·3^b − 1` with `2^a ≈ sqrt(p)` rather than Theorem D's `c_0·2^f − 1` form, Estimate B's level-2 theta circuit does not apply verbatim without adapting to mixed `2^a 3^b` moduli or smooth levels. As bit-length context only, Estimate B's unbounded-depth G-cost counts on `c_0·2^f − 1` primes give `2^(73±5)` gates at 326 bits (bracketing Level2-eff/sec at `319.09`/`331.54` bits against `λ_q = 80`, with Level1-eff/sec smaller at `254.63`/`270.14` bits), `2^(83±5)` at 505 bits (near Level3-eff/sec at `510.25`/`522.35` bits against `λ_q = 128`), and `2^106` at 1024 bits (near Level5-eff/sec at `1023.06`/`1069.46` bits against `λ_q = 256`).

### Reproducing

Compare §4.1 and §4.2 of `sign-25-spec.pdf` against `hexagon:2612.05516v1` and [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html), verifying `log2(f·2^a·3^b − 1)` for the eight submitted parameter sets.

## sign-25-13: hash_to_challenge ignores pseudohash failures, leaves malloc unchecked, and copies one byte of counter

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All sixteen SQIsign2D2 instances (Levels 1, 2, 3 and 5; eff and sec; compressed and uncompressed), reference and optimized implementations
Discovery: Trivial
Exploitation: Under memory pressure (RLIMIT_AS), sig_sign silently returns 0 with an invalid signature rejected by both honest and RLIMIT_AS-bounded uncompressed verifiers, leaks a safe-linked glibc heap pointer and up to 5–51 bytes of freed commit() scratch into compressed sig->chall on -sec sets (0 secret-key matches) or hangs indefinitely, and crashes with SIGSEGV if buf or temp allocation fails; no new forgery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance.
Date: 2026-12-26
Original source: [GitHub issue #390](https://github.com/ngcc-dev/ngcc-harness/issues/390)

Across all sixteen submitted SQIsign2D2 source trees (Reference and Optimized × Levels 1, 2, 3, and 5 × `eff` and `sec`), `void hash_to_challenge(...)` (`sqisign/sign.c:309–352` in Reference Level1-eff; `:311–354` in the other 15 trees; called from `protocols_sign_internal` at `:757`/`:760` and `protocols_verif_internal` at `:1039,1204`, `:1042,1207`, or `:1041,1210`) contains three error-handling and serialization defects:

1. **Discarded `pseudohash()` error returns:** both calls to `pseudohash(...)` (`:338,340` in Reference Level1-eff; `:340,342` in the other 15 trees) ignore the return status from `auxfunc.c` (`pseudohash_{512,768,1024}` at `auxfunc.c:224–432`, byte-identical across all 16 trees). Each `pseudohash_*` routine allocates two simultaneous message-sized buffers and returns `MEMORY_ALLOCATION_FAILED` (`-2`) or `HASH_FAILED` without modifying `temp`. When the initial message-sized `pseudohash` fails, `hash_to_challenge` continues on uninitialized or stale heap bytes in `temp` — discarding `(E_com, pk, message)` — either iterating `HASH_num_iter − 1` times on the four `-eff` sets (`HASH_num_iter ∈ {32, 256, 512, 128}`) or copying raw unhashed `temp & res` straight into `out` on the four `-sec` sets (`HASH_num_iter = 1` in `ec_arithmetic/include/klpt_constants.h`).
2. **Unchecked `malloc()` calls and `void` return:** neither `buf = malloc(...)` (`:316`/`:318`) nor `temp = malloc(...)` (`:333`/`:335`) checks for `NULL`, immediately dereferencing `NULL` (`SIGSEGV`) on allocation failure, and `hash_to_challenge` returns `void` so signing and verification cannot propagate failure.
3. **One-byte `counter` copy:** `memcpy(buf + FP2_ENCODED_BYTES + FP2_ENCODED_BYTES + length, &counter, 1)` (`:337`/`:339`) copies only the lowest-addressed byte of `size_t counter`. Modeled under uniform digests across the eight parameter sets (`p_rej = 1 − 3^b / 2^bitlen(3^b) ∈ [0.2278, 0.4710]`), little-endian 256-iteration wrap has probability at most `2^-278.0` (`Level2-sec`). On big-endian targets (note `intbig.c:492` carries `#ifdef TARGET_BIG_ENDIAN`), `&counter` reads constant `0x00` for `counter < 2^56`, so any first-iteration rejection (`22.8%–47.1%` of calls) enters an infinite loop.

Direct `hash_to_challenge()` unit tests (`-Wl,--wrap=malloc`, Reference Level1-eff and Level1-sec at shipped `-O2 -DNDEBUG` flags) confirm deterministic unfaulted output across `0x33` vs `0x77` heap priming, `SIGSEGV` (`signal 11`) when `buf` or `temp` allocation fails, stale-heap hashing when message-sized `pseudohash` fails on Level1-eff (`HASH_num_iter = 32`), and verbatim raw-heap challenge output plus an infinite hang (`SIGALRM` under `0xFF` priming) on Level1-sec (`HASH_num_iter = 1`).

End-to-end `SIG_AlgorithmInstance` tests under a real `RLIMIT_AS = 180 MiB` limit with zero fault injection and 64 MiB attacker-chosen messages (`m1 = 'A'*64M`, `m2 = 'B'*64M`, running each call in a fresh child process to avoid `sign-25-1` stale-stack effects) confirmed:
- Unlimited controls (1 MiB messages) pass `sig_keygen = 0`, `sig_sign(m1) = 0`, `sig_verify(m1) = 0`, and `sig_verify(m2) = -1` across Level1-eff and Level1-sec (`COMPRESSED = 0, 1`).
- Under `RLIMIT_AS = 180 MiB`, `buf` and `temp` succeed while `auxfunc.c:232` fails `cascade_0200_msg`, and `sig_sign(m1)` silently returns `0` across all four Level1-eff/Level1-sec (`COMPRESSED = 0, 1`) builds.
- Both unfaulted `sig_verify` and `RLIMIT_AS`-bounded `sig_verify` reject (`-1`) on `m1` and `m2` across all four builds: in fresh `sig_sign` processes `temp` (64 B) reuses a dirty tcache chunk left by `commit()` (43–48/64 nonzero bytes starting with a per-process ASLR safe-linked glibc heap pointer), whereas in fresh `sig_verify` processes `temp` is all-zero (`0/64` nonzero), so signer and verifier disagree on the fallback challenge.
- On the four `-sec` sets (`HASH_num_iter = 1`) in compressed mode (`pack.c:235–238` serializes `sig->chall` of `17, 21, 33, 67` bytes directly), real `RLIMIT_AS = 180 MiB` either leaks a safe-linked glibc heap pointer in `sig->chall[0..7]` and up to 5–51 bytes of freed `commit()` heap scratch (observed on Level1-sec and `5/5` Level3-sec trials, including 17 freed scratch bytes in `sig->chall[16..32]` on trial 0, with `0` 4-byte matches against `sk`) or hangs indefinitely when the uninitialized top word satisfies `(out & res) >= THREEpF` (observed on Level2-sec and Level3-sec, hitting `SIGALRM` after 15 s and `>3.1M` `auxfunc.c:232` OOM messages).

Because the faulted signature is rejected by honest verifiers and by `RLIMIT_AS`-bounded uncompressed verifiers (no secret-key bytes are exposed, and compressed mode already admits unconditional message retargeting without OOM under `sign-25-3`), and every non-crash wrong-result or hang path originates from allocation failure in contest helper `auxfunc.c` (while candidate-owned `buf`/`temp` OOM only causes `SIGSEGV`), this is rated Low (matching the `sign-27-12` precedent).

Fix: Check `buf` and `temp` against `NULL`, check the return value of every `pseudohash()` call, change `hash_to_challenge()` to return an error status propagated by `protocols_sign_internal` and `protocols_verif_internal` (returning failure instead of `0` and clearing partial outputs), and encode `counter` in fixed-width little-endian form (e.g., 4 or 8 bytes) instead of copying 1 byte of `&counter`.

### Reproducing

```sh
sh sign-25/reproduce_hash_to_challenge_oom.sh
```

The script verifies `hash_to_challenge`, `HASH_num_iter`, and `auxfunc.c` across all 16 reference and optimized trees, prints the exact analytical `p_rej` and `p_rej^256` table across all eight parameter sets, runs direct `hash_to_challenge()` fault-injection tests on Reference Level1-eff and Level1-sec (deterministic control, `buf`/`temp` `SIGSEGV`, stale-heap output, and Level1-sec verbatim raw-heap output + `SIGALRM` hang), and runs zero-fault-injection `RLIMIT_AS = 180 MiB` end-to-end `SIG_AlgorithmInstance` checks on Reference Level1-eff (uncompressed) and Level1-sec (uncompressed and compressed) in fresh child processes. It needs `gcc`, `python3`, and GMP and takes about 25 seconds.

## sign-25-14: xDBLMUL_3 branches on secret scalars via memcmp across all sixteen implementations

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All sixteen SQIsign2D2 source trees (Reference and Optimized × Levels 1, 2, 3 and 5 × `eff` and `sec`, compressed and uncompressed) share byte-identical `ec.c` (verified statically across 16/16 trees; dynamically verified under GCC and Clang on 3 representative trees—Optimized `Level1-eff`, Reference `Level5-eff`, and Reference `Level1-eff`—plus disassembly of prebuilt `Level1-eff` and `Level5-eff` uncompressed harness shared libraries)
Discovery: Moderate
Exploitation: Local branch-trace observer learns zero-scalar equality and (for `NWORDS_ORDER_3 ∈ {3..9}` by source audit, dynamically verified at `NWORDS_ORDER_3 = 8` on Reference `Level5-eff`) low-word zero prefixes on secret `mu`-derived 3-torsion scalars in every signing attempt; no timing measurement or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #497](https://github.com/ngcc-dev/ngcc-harness/issues/497)

All sixteen submitted SQIsign2D2 source trees (Reference and Optimized × Levels 1, 2, 3, and 5 × `eff` and `sec`) share a single byte-identical `ec.c` (SHA-256 `ba9af4c4708f...`). Inside `xDBLMUL_3` (`ec.c:489`, called by `ec_biscalar_mul_3` at `:1282`/`:1288`), the zero-scalar guard branches via `if (memcmp(k, one, NWORDS_ORDER_3 * 8) == 0)` (`:520`) and `if (memcmp(l, one, NWORDS_ORDER_3 * 8) == 0)` (`:529`), unlike the `2^a`-torsion sibling `xDBLMUL` (`:393–397`). This function is reached twice on every signing attempt through `protocols_sign_internal` (`sqisign/sign.c:820` in Reference `Level1-eff`; `:823` in the other 15 trees) → `auxiliary_path` (`:494`/`:497`) → `computing_mu(&mu, norm_mu, &(sk->secret_ideal))` (`:529`/`:532`) → `quat_to_isogeny_dlog_three` (`id2iso.c:250`; `sign.c:554,595` / `:557,598`) → `ec_biscalar_mul_3` (`sign.c:559,598` / `:562,601`) on secret `mu`-derived 3-torsion scalars.

Verification highlighted two additional observations beyond issue #497:
1. **Dead `THREEpF` copy / `select_ct` overwrite on `k == 0` or `l == 0` (`ec.c:520–539`):** when `k == 0` (or `l == 0`), `:521–522` (`:530–531`) copy `THREEpF` into `k_t` (`l_t`) and set `maskk = -1` (`maskl = -1`), after which `select_ct(k_t, k_t, k, maskk, NWORDS_ORDER_3)` (`:538–539`; `mp.c:99–105`, where `mask == -1` selects `b`) immediately overwrites `k_t = THREEpF` back with `k = 0`. Live checks against independent `xMULv2` show that leaving `k_t = 0` (`maskk | is_k_zero`) still computes the expected `0·P + l·Q = l·Q` (and `k·P`, `O`) across tested zero-scalar pairs (`6/6` in the witness; `40/40` random multi-word pairs in separate audit checks), whereas naively selecting `k_t = THREEpF` *after* parity derivation (`bitk0 = k[0] & 1`, `:505–517`) without updating parity/sigma shifts the result by `+P` (`+Q` for `l == 0`) because `THREEpF = 3^b` is odd.
2. **Multi-word short-circuiting prefixes and Reference `Level1-eff` `fp_p255.c:293`:** for `Level1-sec` through `Level5-sec` (`NWORDS_ORDER_3 ∈ {3, 4, 5, 8, 9}`, 24–72 bytes in `fp_constants.h`, audited across all 16 trees and dynamically verified on Reference `Level5-eff` with `NWORDS_ORDER_3 = 8` plus prebuilt `Level5-eff` uncompressed `.so` disassembly), `memcmp` compiles to a multi-word short-circuiting compare loop or `bcmp`/`memcmp` call, leaking low-word zero prefixes as well as zero equality. In addition, in `Reference_Implementation/SQISign2Dsquare-Level1-eff` under GCC `-O2`, `fiat_p255_mul_uint128` (`ec_arithmetic/fp_p255.c:293`, `keep_t ? ...`) emits `5,776` / `3,072` additional GCC-only conditional-branch errors in `xDBLMUL_3` / `ec_ladder3pt` (absent under Clang 21.1.8 and in Optimized `Level1-eff`, which uses `fp_p255_asm.S`).

Disassembly confirms `je`/`jne` branches in `xDBLMUL_3` inside prebuilt `sign-25/lib/libSQISign2Dsquare-Level1-eff_uncompressed.so` (`6` conditional jumps) and `libSQISign2Dsquare-Level5-eff_uncompressed.so` (`12` conditional jumps). Valgrind memcheck tainting only `k` and `l` (clean untainted controls `0` errors) on three representative built trees confirmed:
- **Optimized `Level1-eff` (`-O3 -mavx2 -flto -DSQISIGN_FP2_ASM_P255 -DNDEBUG`):** GCC 15.2.0 reports `2` errors (`2` contexts at `ec.c:520,529`) in the witness (`2–6` errors across GCC build/flag variants including `bcmp` in separate audit runs) and Clang 21.1.8 reports `2` errors (`2` contexts at `ec.c:520,529`); `ec_biscalar_mul_bounded` and `ec_ladder3pt` controls report `0` errors under both compilers.
- **Reference `Level5-eff` (`-O2 -DNDEBUG`, `NWORDS_ORDER_3 = 8`, 64 bytes):** GCC 15.2.0 reports `2` errors (`2` contexts, unrolled multi-word `jne` at `ec.c:520,529`) and Clang 21.1.8 reports `6` errors (`6` contexts, `bcmp` + `ec.c:520,529`); `ec_biscalar_mul_bounded` and `ec_ladder3pt` controls report `0` errors under both compilers.
- **Reference `Level1-eff` (`-O2 -DNDEBUG`):** Clang 21.1.8 reports `2` errors (`2` contexts at `ec.c:520,529`; `0` on `ec_ladder3pt`), whereas GCC 15.2.0 hits `ec.c:520,529` plus `fp_p255.c:293` (`5,778` total on `xDBLMUL_3`, `3,072` on `ec_ladder3pt`).
- **Branchless control:** Replacing `:520–539` with an OR-reduction zero mask (`is_k_zero`, `is_l_zero`) and `select_ct(k_t, k_t, k, maskk | is_k_zero, NWORDS_ORDER_3)` yields `0` Valgrind errors on Optimized `Level1-eff` GCC `-O3 -mavx2 -flto`, identical output on nonzero scalars, and `6/6` zero-scalar matches against `xMULv2`.

This finding is distinct from `sign-25-7` (Medium, variable-time GMP arithmetic on the secret ideal and norm). The specification makes no constant-time claim (§1.2.2, physical p. 8). No timing measurement or key recovery was performed.

Fix: Replace the `memcmp` branches at `ec.c:520–539` with a constant-time OR-reduction zero mask and `select_ct(k_t, k_t, k, maskk | is_k_zero, NWORDS_ORDER_3)` (or substitute `THREEpF` before parity and `sigma` derivation at `:505–517`), and replace the ternary selection at `ec_arithmetic/fp_p255.c:293–296` with a branch-free masked select.

### Reproducing

```sh
sh sign-25/reproduce_xdblmul3_memcmp_branch.sh
```

The script performs a static source audit across all 16 Reference and Optimized trees (byte-identical `ec.c`, signing reachability, and `NWORDS_ORDER_3` widths), disassembles prebuilt `Level1-eff` and `Level5-eff` uncompressed `.so` libraries (when present), builds 3 selected trees (Optimized `Level1-eff`, Reference `Level5-eff`, Reference `Level1-eff`) plus a branchless patched Optimized `Level1-eff` copy under GCC (and x86 Clang when available), runs Valgrind memcheck tainting only `k` and `l` alongside `ec_biscalar_mul_bounded`/`ec_ladder3pt` controls, and verifies `6/6` zero-scalar correctness against `xMULv2` (the `40/40` random multi-word check and GCC `bcmp` flag variant were run separately). It requires AVX2, `gcc`, `objdump`, `valgrind`, `valgrind/memcheck.h`, and GMP, and runs in about 14 seconds.
