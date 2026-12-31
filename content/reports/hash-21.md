<!-- synchronized report: hash-21/report.md -->
Candidate: Neulaser
Family: Symmetric (PRNG-based iterated hash)
Archive: [Neulaser.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Neulaser.zip) (SHA-256: `ffa76faaf6ae1c939ef6b1a726d6bcef19f0f0df63daddfe74a82e2831c4c6b3`)

## hash-21-1: A local feedback collision merges complete Neulaser states

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Neulaser-512, Neulaser-768, and Neulaser-1024
Discovery: Moderate
Exploitation: Trivial after a 175,493-input local search
Credit: Cryptanalysts001 (ISCAS) <yufei2021@iscas.ac.cn>
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/ENAQP4ZG7BMA4R4VTSXAWS74ARE7D7SX/)

For a register module whose only nonzero word is its discarded first stage, the feedback map sends both `00002743` and `0002ad84` to `8c41db68`. The global mixing function does not read that stage, so states differing only by these words become identical after one initialization round. All later rounds and the final digests are then identical.

The reporters give equal-length fixed-IV messages `00^d || BE32(x) || 00^60`, with `d=56,88,120` bytes for the three instances and `x` chosen from the colliding pair. The submitted Neulaser-512 implementation maps both 120-byte messages to `f899bf50663e6e04fa5374baf28886153ea332bf25443817eb2abbca88072458dbd7a077712aae99fb112b7672c85a705700e027b348516cc45f8fff537713d3`; full-round collisions reproduce for all three instances.

Further analysis: [Yufei Yuan et al., *Structural Analysis of Seven Hash Functions Submitted to the NGCC*](https://eprint.iacr.org/archive/2026/2152/20260923:103749), Section 4 (2026-09-23), derives this local-feedback collision and its fixed-IV message pairs. This finding concerns the feedback merger rather than the separate modular-reduction mechanism described below.

### Reproducing

The same candidate-local witness checks both collision families against all
three submitted libraries:

```sh
make -C hash-21 reproduce
```

## hash-21-2: Reduction modulo 2^32-5 creates reachable state mergers

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Neulaser-512, Neulaser-768, and Neulaser-1024
Discovery: Moderate
Exploitation: Trivial
Credit: Tsinghua Hash Lab <cuihr26@mails.tsinghua.edu.cn>
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XQYQ4KEDXJKCSRQT6DY5XNA4WIHGJB4J/)

Neulaser loads unrestricted 32-bit message words but overwrites stages 8, 12, and 15 after reduction modulo `p=2^32-5`. Each value `y` from 0 through 4 therefore has two encodings, `y` and `y+p`. Stages 8 and 12 do not enter any other tap feeding that round, so choosing the two pre-reduction values makes the entire state merge after one round.

The public comment supplies deterministic one-block collisions for every parameter set. For Neulaser-512, two otherwise-zero 888-bit messages place `45d27672` and `ba2d8989` at bytes 24–27; both produce the published digest beginning `a4cfaefc283b5d78`. Four independently mergeable words give 16-message multicollisions. This modular-reduction merger is independent of the local-feedback collision described above.

### Reproducing

The witness verifies both published collision families, including the exact full digests, against all three submitted libraries:

```sh
make -C hash-21 reproduce
```

## hash-21-3: Secret state indexes a 256-byte S-box

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference Neulaser-512/768/1024
Discovery: Trivial
Exploitation: Cache side-channel dependent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

`nl_sbox_word` reads `NL_SBOX` at four indices derived from an evolving 32-bit state word (`CryptHash_AlgorithmInstance.c:85-90`). The 256-byte table spans cache lines, so the lookup address depends on secret message content. The source also computes state-derived `x % (2^32-5)` (`:60-63`), whose timing requires target-specific code inspection; the report does not rely on it. No preimage-recovery exploit is claimed. See [constant_time.md](../constant-time/hash-21.md).

Constant-time fix (easy, hence Low): the S-box is field inversion followed by an affine map, hence affine-equivalent to the AES S-box. It can be computed with `aesenclast` between two `pshufb` bit-matrix transforms (the technique used for SM4 on AES-NI), with GFNI `gf2p8affineinvqb`, or with a bitsliced inversion circuit. The modular reduction also needs a branch-free form.

### Reproducing

Inspect the four `NL_SBOX` accesses in any reference variant and compare indices for unequal state words; they select different table lines.

## hash-21-4: Long random messages admit second preimages in one scan

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Neulaser-512, Neulaser-768, and Neulaser-1024
Discovery: Moderate
Exploitation: The reporter's one-pass scans of 12 GB random targets had approximately 60% success
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-04
Original source: [Sun Shuzhou's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/6YCZ2YOTJLU6NGXZJZCSYOAACDCYNGJZ/)

The modular reduction used at state positions 8 and 12 has five double fibers: for `p=2^32-5`, each `y` in `{0,...,4}` has the two 32-bit representatives `y` and `y+p`. The round value XORed into either position is independent of that position's current word (`CryptHash_AlgorithmInstance.c:140–172`; the specified tap update is on physical p. 8). For a random message word, the pre-reduction value therefore lands in one of the ten fiber inputs with probability `10/2^32`; replacing it by the other representative makes the complete states merge after that round.

Each full message block exposes 4, 5, or 6 such independently loaded words in Neulaser-512/768/1024. A 12,000,000,111-byte random target therefore contains about 400, 395, or 391 million eligible positions, giving exact success probabilities `1-(1-10/2^32)^T` of 60.60%, 60.11%, and 59.79%. The replacement changes four bytes, preserves the message length, and leaves the remaining chaining path and full digest unchanged. The post reports end-to-end same-length second preimages for 4/4, 1/4, and 2/4 preregistered targets, with independent rehash controls.

These messages are far below the required maximum length, and Table 1 claims 512-, 768-, and 1024-bit second-preimage security (physical p. 5). The attack is one linear scan of the target. Treating each eligible word as an independent opportunity gives geometric expected positions equivalent to about `2^26.7`, `2^26.4`, or `2^26.1` message blocks before the first merger; these are not the cost of scanning the complete 12 GB target used for the reported success rates. Either accounting violates every claimed and required second-preimage target.

### Reproducing

```sh
make -C hash-21 reproduce
python3 hash-21/reproduce_long_second_preimage.py
```

The submitted-library witness confirms planted modular-reduction mergers at every tier and rejects byte-flipped controls. The second command checks the source dependencies, counts the message-loaded merge positions, and recomputes the long-target probabilities and work factors. It does not allocate or rehash a 12 GB message.

## hash-21-5: Lengths just below 2^64 − 64 return success without writing a digest

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Neulaser-512, -768 and -1024; reference and optimized implementations
Discovery: Moderate
Exploitation: For declared lengths in the last few hundred values below 2^64 − 64 the call returns 0 and leaves the output buffer untouched; such a message needs 2^61 bytes, so the case is not reachable in practice
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7BQDTODFXUIOLN6JVFZN45OYHVVIAVD5/)

`CryptHash` computes `total_bits = msg_len_bits + 1 + zero_bits + 64` and the block count in 64-bit arithmetic (`CryptHash_AlgorithmInstance.c:362–364` in the reference, `:392–394` in the optimized source), and writes the digest only inside the block loop (`:375–378`, `:405–408`). For lengths from 2^64 − 320, 2^64 − 1,088 and 2^64 − 576 up to 2^64 − 65 at Neulaser-512, -768 and -1024, the sum wraps below one block, no block is processed, and the call returns 0 with the digest untouched and the message unread. The witness passes an inaccessible page as the message and a filled output buffer in all six instance directories; the empty-message control writes the digest.

### Reproducing

```sh
sh hash-21/reproduce_length_wrap.sh
```

## hash-21-6: Message words in the shifted-out stage admit second preimages in 2^17 work

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Neulaser-512, Neulaser-768 and Neulaser-1024; reference and optimized implementations
Discovery: Moderate
Exploitation: A same-length second preimage of a given message, with probability about 63% per usable word, for 2^17 half-evaluations of the feedback (about 50 ms) per word
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 18

The state is loaded word by word from `V ‖ K` (`CryptHash_AlgorithmInstance.c:237–250`, reference), so the first stage `s0` of a module holds a message word at the following positions:
- bytes 56–59 of each 120-byte block at Neulaser-512;
- bytes 24–27 and 88–91 of each 152-byte block at Neulaser-768;
- bytes 56–59 and 120–123 of each 184-byte block at Neulaser-1024.

In the first round, `s0` is read only by the local feedback Φ: as `8193·s0` in the linear core, and as input `R3` of `F` (physical pp. 6–7; `:140–149`). It is then shifted out (`:166–169`). The global function reads stages 14, 9, 6 and 1 (physical p. 7). Any other word with the same Φ therefore gives the same state after one round, whatever the chaining value, and so the same digest.

`F` swaps the 16-bit halves of `R0 + R1` and `R2 ⊕ R3` (`:93–102`), so the two halves of `s0` reach separate S-box branches. Because `2^32 ≡ 5 (mod p)`, the carry of the final addition contributes only a multiple of 5. Φ is therefore `f1(high) + f2(low) − 5c (mod p)` with `c ∈ {0, 1}`. A sorted table of the 2^16 low halves and 2^16 lookups find every other preimage of Φ. About one is expected per word, so one exists with probability `1 − 1/e ≈ 63%`.

On 1,000 random 64-byte targets per instance, 651, 622 and 612 usable words had a second preimage. So did all 20 random 512-byte targets per instance. Every replacement gave the target digest under the submitted `CryptHash`. Messages shorter than 60, 28 and 60 bytes respectively contain no usable word. Table 1 (physical p. 5) claims `min{n, v − λ}`-bit second-preimage resistance, which is n bits for short messages.

### Reproducing

```sh
sh hash-21/reproduce_feedback_second_preimage.sh
```

The script checks the cited lines in all six trees. It builds a driver around each unmodified source in a temporary directory, and searches 100 random 64-byte targets and five random 512-byte targets per instance, verifying every replacement with `CryptHash`. In the controls, a one-bit change elsewhere changes the digest, and random replacement words never collide. It takes 20–40 seconds; `NGCC_LONG=1` runs 1,000 and 20 targets.

## hash-21-7: Section 5.4 applies fixed-arity QROM lifting directly to multi-block H_n[F] without single-step localization and treats F-dependent C_M as fixed in Theorem 7

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Neulaser specification (hash-21-spec.pdf §5.4 Lemma 1, Theorems 5–7, and Table 3, pp. 19–22) across Neulaser-512, Neulaser-768, and Neulaser-1024
Discovery: Moderate
Exploitation: Proof gap in the idealized-component QROM security proofs; no below-generic quantum attack is shown from these reductions, while Neulaser is already broken classically by hash-21-1, hash-21-2, hash-21-4, and hash-21-6
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #574](https://github.com/ngcc-dev/ngcc-harness/issues/574)

In `hash-21-spec.pdf` §5.4 (`Quantum Security`, pp. 19–22), Lemma 1 (p. 20) states Yamakawa–Zhandry QROM lifting (`Γ_ρ(q) = (2q + 1)^{2ρ}`) for a fixed search relation `R` whose winning predicate is determined by a constant `ρ` input–output pairs of the single-step random function `F : {0, 1}^{v+k} → {0, 1}^{v+n}`. Theorems 5 (collision, pp. 20–21), 6 (preimage, p. 21), and 7 (second preimage, pp. 21–22) misapply Lemma 1 in three ways:

1. **Direct `ρ = 2` / `ρ = 1` lifting on variable-length multi-block `H_n[F]` without single-step localization:** Theorem 5 sets `ρ = 2` (*"any classical collision verifier for two candidate messages uses two classical evaluations to check the final equality"*) and Theorem 6 sets `ρ = 1` directly on `Adv_{H_n}^{coll}` and `Adv_{H_n}^{pre}`. Evaluating `H_n^F(M)` and `H_n^F(M')` on `ℓ`- and `ℓ'`-block messages actually requires `ℓ + ℓ'` (`>> 2`) queries to `F` (lifting the full `2ℓ`-call relation directly makes `Γ_{2ℓ}(q) · 2^-512` cross `1` at `q ≈ 2^63` already for `ℓ = 2` and at `q = 1` for `ℓ >= 129`), rather than first localizing a multi-block collision or preimage to single-step compression relations on `F` (`R_final`, `R_chain`, `R_root`) and charging `+ ℓ + ℓ'` (or `+ ℓ`) classical extraction/verification queries inside `Γ_ρ(·)`.
2. **Lifting an adaptive multi-query indifferentiability game with `N`-independent `ε_ind` (Theorem 5, pp. 20–21):** Theorem 5 lifts `Adv_{H_n}^{coll}(B_coll) <= ε_ind + 2^-n` (from §5.3.1 Theorem 2, an adaptive multi-query game against `(H_n[F], F)`) and asserts `ε_ind = O(2^-v)` as a constant, ignoring Theorem 1's (p. 14) quadratic dependence `N(N + 1) / 2^{v+1}` on the total number of `F`-evaluations `N` across the verified messages (and standard quantum indifferentiability's `O(N^3 / 2^v)` scaling).
3. **`F`-dependent target chaining set `C_M` and omitted query/constant factors in Theorem 7 (pp. 21–22):** Lemma 1 requires the lifted relation `R` to be fixed independently of the random oracle `F`, yet Theorem 7 treats `CONNECT` to `M`'s intermediate chaining set `C_M = {V̄_0, …, V̄_{α-1}}` — which depends on `α = ℓ` evaluations of `F` along `Pad(M)` — as a fixed `ρ = 1` relation while omitting both `+ α` and `+ ℓ'` in the query count and misquoting §5.3.3 Theorem 4's transcript bound `2 q̄ / 2^n + 2 α q̄ / 2^v` (pp. 18–19, which yields `<= 2 / 2^n` rather than `1 / 2^n` at `q̄ = 1` even for `α = 1`, though a fresh single query to a conditioned uniform random function has hit probability `2^-n + α 2^-v`).

No below-generic quantum attack is shown, and for bounded message lengths `ℓ, α ≪ 2^{n/4}` a repaired reduction that first conditions on `M`'s `α`-block path and localizes to single-step `F`-relations preserves the asymptotic `O((q + ℓ + ℓ')^4 (2^-n + 2^-v))` and `O((q + α + ℓ')^2 (2^-n + α 2^-v))` scales of Table 3 across `Neulaser-512/768/1024`.

Rated `Medium / Proof gap / Design`: direct `ℓ = ℓ' = 2` lifting has `ρ = 4` and an approximate `q ~ 2^63` crossing, versus Table 3's 128-bit quantum collision scale for Neulaser-512. `High` is not established because single-step localization can preserve Table 3's scales and no below-generic attack is demonstrated.

Fix: Prove an explicit multi-block-to-single-step localization lemma from `H_n[F]` to `F`-relations (`R_final`, `R_chain`, `R_root`) before invoking Lemma 1, condition explicitly on `M`'s `α` `F`-queries prior to lifting `CONNECT`/`BAD` in Theorem 7, and include `+ ℓ + ℓ'`, `+ ℓ`, and `+ α + ℓ'` in the lifted query counts.

### Reproducing

```sh
python3 hash-21/reproduce_sec54_qrom_lifting_gap.py
```

The standalone script binds `p->n`, `p->k`, `p->v`, and `p->mu` inside each digest-specific block of all six Reference and Optimized `CryptHash_AlgorithmInstance.c` files (correctly `(960,576,3)`, `(1216,832,4)`, and `(1472,1088,5)`), checks PDF/Markdown anchors when present, demonstrates multi-block `Γ_{2ℓ}` blowup (`q ≈ 2^63` at `ℓ = 2`, `q = 1` at `ℓ >= 129`), `N(N + 1) / 2^{v+1}` growth in `ε_ind`, and `C_M`'s `F`-dependence plus a per-variant `n/v` Theorem 4 versus Theorem 7 factor-of-2 check against the single-block (`ℓ = 1`) clean control (< 1 second).
