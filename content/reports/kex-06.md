<!-- synchronized report: kex-06/report.md -->
Candidate: MAMBA-NIKE
Family: Lattice-based NIKE
Archive: [MAMBA-NIKE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MAMBA-NIKE.zip) (SHA-256: `79b53ff726121ccb1ce970003c06b605e973c4e4f452dbe780e70cd4c40ca018`)

## kex-06-1: MAMBA-NIKE-384 and -512 use only 256 secret-seed bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: MAMBA-NIKE-384 and MAMBA-NIKE-512 reference implementations
Discovery: Trivial
Exploitation: Approximately 2^256 secret-seed trials, against a static key or passively against any single session
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The MAMBA-NIKE specification samples each static secret polynomial from the full centered-binomial distribution. The MAMBA-NIKE-384 and MAMBA-NIKE-512 implementations instead derive that polynomial deterministically from one 32-byte `noiseseed`.

For the public `rho` stored with a target key, an attacker can enumerate all `2^256` noise seeds, regenerate the secret polynomial and public value `b`, and compare `b` with the target. A match recovers the static secret. The independent `rho` seed is public and does not increase the secret-search exponent.

This limits both implementations to at most `2^256` secret-seed trials, below their respective 384- and 512-bit classical claims. It is an implementation/specification conformance break, not a limitation of the normative secret distribution.

Extended on 2026-10-17: the initiator's per-session secret has the same width. Algorithm 2 (`MAMBA-NIKE.Pass1`, physical p. 8) samples a fresh ephemeral `r` from the full centered-binomial distribution, but `nike_sharedb` in both trees draws only the public 32-byte `mu` and a 32-byte `noiseseed` (`nike.c:230–242`). It expands both `r` (`poly_getnoise(&sp,noiseseed,0)`, `nike.c:250`) and the HelpRec random bits (`helprec(&c,&v,noiseseed,3)`, `nike.c:261`) from that one `noiseseed`. `mu` is the first 32 bytes of `M1` and fixes the dithers. A passive adversary holding `(pk_B, M1)` can therefore enumerate the `2^256` noise seeds, recompute `M1` as the guess test, and then recompute `ν` and the 48- or 64-byte session key. This attacks the passive real-or-random game of Definition 6.1 (physical p. 15) directly, needs no static-key recovery, and costs the same `2^256` per session. A native test with the unmodified `nike.c` confirms on both levels that exactly 64 random bytes are drawn per session, that the correct `noiseseed` reproduces `M1` and the responder's key, and that a one-bit-wrong guess reproduces neither. The full `2^256` search was not run.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id kex-06-1
```

The check traces `noiseseed[32]` through `poly_getnoise` and checks the normative KeyGen description on physical PDF pages 7–15.

For the per-session consequence, run:

```sh
sh kex-06/reproduce_ephemeral_seed.sh
```

The script checks the `nike_sharedb` source lines, then builds the unmodified MAMBA-NIKE-384 and -512 `nike.c` in a temporary copy with a test `nike_randombytes`. It checks honest agreement, that a session draws only `mu` and the 32-byte `noiseseed`, that the correct seed reproduces `M1` and the session key, and that a one-bit-wrong seed does not. It takes about 2 seconds and exits 77 without gcc.

## kex-06-2: Static-key reconciliation allows active key recovery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All five MAMBA-NIKE parameter sets
Discovery: Hard
Exploitation: Complete static-key recovery through the deployed hashed-key responder from 213–666 session-key reveals, depending on the set; the raw-reconciliation oracle recovers MAMBA-NIKE-128 and -384 in 71 queries
Credit: Zhenyu Xiong and Mingsheng Wang; deployed-API recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-27
Reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-29 revision, §6](https://eprint.iacr.org/archive/2026/2232/1790653241.pdf)

The static responder applies D4 reconciliation to an unvalidated attacker-chosen one-pass message under the same long-term secret. Its intermediate product is linear in that secret, while the dither is derived from the attacker's public `mu`. Chosen monomial messages therefore turn each reconciliation group into a small lookup problem over four secret coefficients.

The pinned artifact uses the reference implementation's `STATISTICAL_TEST` path, which returns the raw reconciliation bits rather than their hash. A fixed 71-query probe set recovers complete MAMBA-NIKE-128 and -384 secrets; local runs recovered 1/1 and 5/5 keys.

The deployed responder `kex_derive_ss_b` returns only `SHAKE256("MAMBA-NIKE-KDF20" ‖ ν ‖ pk_B ‖ M1)` and checks the initiator key only for length (`KEX_AlgorithmInstance.c:336–366`). With `û` close to a constant, each reconciliation bit is a known threshold predicate of four secret coefficients. Each query makes all but 12 group bits predictable, and the attacker resolves the remaining bits by testing 2^12 candidates offline against the revealed key. The recovered secret reproduces `pk_B` exactly and derives an honest initiator's session key; a secret with one wrong coefficient is rejected. The revealed sessions are attacker-originated non-test sessions, which CK and eCK allow, and B's key is never corrupted, so B's other sessions stay fresh.

The specification's Appendix B limits its theorem to passive security and disclaims active and key-reuse security. The NGCC [Evaluation Criteria](https://www.niccs.org.cn/niccs/Notice/tT7TSQiz.pdf) §1(1), however, require key-exchange protocols to satisfy a suitable security model such as CK, CK+, eCK, or eCK-PFS. Reclassified from High / Lead to Critical / Confirmed on 2026-10-31 after the deployed-API recovery. With only a key-confirmation equality bit, the same method needed 2,542–4,949 queries for MAMBA-NIKE-128, -192 and -384; the rating does not rest on that model.

An actively secure static NIKE cannot reconcile arbitrary unauthenticated peer input under a reused secret and then expose key confirmation. The construction needs transcript binding and an active-security transform rather than only the passive theorem it currently supplies.

### Reproducing

```sh
sh kex-06/reproduce_reaction_recovery.sh
```

The wrapper fetches the [pinned artifact](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/e724a12a834bfc063dc0d2959d864842f269eb1e/mamba-nike-key-recovery), builds it against the archived reference sources here, and runs the demonstrated 128- and 384-bit raw-oracle recoveries.

```sh
sh kex-06/reproduce_hashed_key_recovery.sh     # NGCC_LONG=1 runs all five sets
```

This builds `kex-06/reproduce_hashed_key_recovery.c` against the unmodified reference sources without `STATISTICAL_TEST` and queries only `kex_derive_ss_b`. Victim keys come from `kex_init_b` with OS randomness, so query counts vary slightly between runs: about 215 for MAMBA-NIKE-128 (under a minute), 250 for -192, 345 for -256, 415 for -384 and 630–670 for -512. The full run takes about 30 minutes.

## kex-06-3: Reconciliation leakage makes the passive-security bound vacuous

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Passive-security proof for all five MAMBA-NIKE parameter sets
Discovery: Moderate
Exploitation: The stated real-or-random bound is approximately one; no efficient distinguishing or key-recovery attack demonstrated
Credit: Manoj Gyawali, with AI assistance
Date: 2026-10-01
Original source: [Gyawali's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/F3VFGJZMVVPWZMHYK25ID4RAHEDI4X4K/)

Definition 6.2 defines `epsilon_rec` as the statistical distance of the initiator's raw key from uniform after conditioning on the complete public transcript. Given that transcript, the parties' independent private randomness remains independent, so their raw keys are conditionally independent. If their disagreement probability is `rho_key`, this implies

`epsilon_rec >= 1 - rho_key - 2^-kappa`.

Consequently the `epsilon_rec + rho_key` term in Theorem 6.1 and Theorem B.1 is at least `1 - 2^-kappa`: essentially one for the submitted `kappa=256` and `512`. The displayed bound therefore establishes no nontrivial passive real-or-random security, and Appendix C.1 analyzes agreement errors rather than the statistical distance needed to close this gap.

This is a proof failure, not evidence of computational insecurity. No efficient distinguisher or recovery attack follows from the argument, so the finding is Medium rather than Critical.

### Reproducing

```sh
python3 kex-06/reproduce_reconciliation_bound.py
```

The script checks the submitted dimensions and prints the unavoidable lower bound on the proof's additive term.

## kex-06-4: `poly_uniform()` unpacks contiguous 13-bit chunks instead of Section 8.5's 16-bit little-endian masked words

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All ten submitted MAMBA-NIKE trees ({Reference,Optimized}_Implementation/MAMBA-NIKE-{128,192,256,384,512})
Discovery: Trivial
Exploitation: Pure deterministic interoperability defect with zero statistical bias or security loss (q = 8192 = 2^13 makes both unpackings exactly uniform); poly_uniform() consumes 13*N/8 SHAKE-128 bytes instead of 2*N bytes, matching a[0] while diverging on ~1,023/1,024 or ~2,047/2,048 coefficients and producing 0/200 (0%) bidirectional KEX shared-secret agreement against a Section 8.5-compliant peer (vs 200/200 self-agreement)
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in kex-06/pseudocode.md; Ref/Opt equivalence check, independent SHAKE-128 verification and 200-session bidirectional KEX test across all 10 trees); independently reported with runtime verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #371](https://github.com/ngcc-dev/ngcc-harness/issues/371)

Section 8.5 of `kex-06-spec.pdf` (34 pp., physical = printed; p. 22) specifies that SHAKE-128 expands the 32-byte public seed `ρ` into `a ∈ R_q` by reading *"16-bit little-endian words and masked modulo q"*, using the same rule for the public dithers, and Section 8.11 (p. 24) mandates deterministic Reference/KAT matching. Every submitted parameter set uses `PARAM_Q = 8192 = 2^13`, with `N = 1024` for MAMBA-NIKE-128/-192/-256 and `N = 2048` for MAMBA-NIKE-384/-512. Across all ten submitted trees, however, `poly_uniform()` takes its `#if PARAM_Q == 8192` branch (`poly.c:48–75` in the five byte-identical Reference trees; `poly.c:51–78` in the five byte-identical Optimized trees) and unpacks contiguous 13-bit LSB-first chunks (`acc & 0x1FFF; acc >>= 13; bits_in_acc -= 13`). It therefore consumes `13·N/8` SHAKE-128 bytes — 1,664 bytes (10 rate-168 blocks) for `N = 1024` and 3,328 bytes (20 blocks) for `N = 2048` — rather than Section 8.5's `2·N` bytes: 2,048 bytes (13 blocks) and 4,096 bytes (25 blocks). As a clean control in the same trees, `poly_dither()` (`nike.c:108–132`) reads 16-bit little-endian words (`pos += 2`), matching Section 8.5 (13 and 25 blocks). This deviation was first noted qualitatively in `kex-06/pseudocode.md`.

Because `q = 2^13` divides `2^16` and every 13-bit slice of an unbiased SHAKE-128 stream is uniform on `{0, …, 8191}`, both unpackings yield the exact uniform distribution over `R_q` with zero statistical bias or security loss. The defect is purely deterministic interoperability: coefficient `a[0]` always matches (both read the low 13 bits of the first two bytes), while `a[1..N-1]` diverge with probability `8191/8192` per coefficient. Across all ten trees (20 deterministic trials per tree, 200 sessions total), Reference and Optimized transcripts agree byte-for-byte on all five parameter sets; unmodified `poly_uniform()` has 0 coefficient differences against independent Python `hashlib.shake_128` 13-bit unpacking and squeezes 10/20 SHAKE-128 blocks, while `poly_dither()` has 0 differences against independent 16-bit little-endian masked words (13/25 blocks). Against Section 8.5's 16-bit little-endian masked words, `a[0]` matches 20/20 per tree (200/200 total), while coefficients diverge on a mean of `1022.95/1024` (`20,459/20,480` per tree) for MAMBA-NIKE-128/-192/-256 and `2046.80/2048` (`40,936/40,960` per tree) for MAMBA-NIKE-384/-512. In end-to-end KEX via `KEX_AlgorithmInstance.c`, `impl <-> impl`, `indep_13bit + §8.5_dither <-> impl`, and `§8.5 <-> §8.5` all agree 200/200 (100%), whereas pairing an unmodified peer with a Section 8.5 peer yields **0/200 (0%)** shared-secret agreement in both directions (`§8.5(A) <-> impl(B)` and `impl(A) <-> §8.5(B)`).

Fix: Either replace `poly.c:48–75` (Reference) and `:51–78` (Optimized) with 16-bit little-endian masked reads matching Section 8.5 (and regenerate the KATs), or update Section 8.5 to document contiguous 13-bit LSB-first unpacking.

### Reproducing

```sh
sh kex-06/reproduce_poly_uniform_13bit.sh
```

The script checks `poly.c`, `nike.c` and `params.h` across all ten trees, builds all five Reference and five Optimized trees directly from `kex-06/Implementations/` into a temporary directory, compares `poly_uniform()` and `poly_dither()` against independent Python `hashlib.shake_128` (both 13-bit contiguous and Section 8.5 16-bit little-endian), checks Reference/Optimized transcript equivalence, and runs 200 bidirectional KEX sessions (20 per tree) verifying all controls (`200/200`) and both cross-interoperability directions (`0/200`). It takes about 4 seconds.
