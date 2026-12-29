<!-- synchronized report: hash-32/report.md -->
Candidate: ZC-EDMC
Family: Symmetric (sponge)
Archive: [ZC-EDMC.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/ZC-EDMC.zip) (SHA-256: `235157f178c0ec885dad4062ee232cdc0d16e95474f05c6f93038fd951ca3712`)

## hash-32-1: The specified and implemented ZC-EDMC mappings differ

Severity: Low
Status: Confirmed
Layer: Design
Affected: All six ZC-EDMC parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Cryptanalysts001, Institute of Software, Chinese Academy of Sciences <yufei2021@iscas.ac.cn>
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/6BKFT5FXW3PL3ZXWNQFTLEIQOJSXZTWK/)
Follow-up source: [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/)

The construction prose and Algorithm 3 define the compression mapping with two different six-round halves, `h(g(X) xor (0^r || X_c))`. A displayed equation instead uses `h(h(X) xor ...)`, and the reference implementation invokes the same last-six-round function twice. It therefore implements the displayed equation rather than Algorithm 3.

The submitted permutation constants introduce a second deterministic mismatch: rounds 5--7 and 9--11 of the code's twelve-round schedule are permuted relative to the specification table. The submitters independently modeled the code schedule and reproduced its KATs, and report that changing the inner call from `h` to `g` changes all 22 tested digests for each of the six instances. This is an interoperability and analysis-target defect, not a demonstrated collision or preimage attack.

The [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/) (2026-12-09) corrects the displayed formula and the implementation to Algorithm 3's `h(g(X) xor (0^r || X_c))`, and Table 1.1 to the implemented round-constant order. The revision was not evaluated; this entry concerns the Round 1 archive.

### Reproducing

The local checker verifies both calls in every reference instance and the exact submitted constant schedule:

```sh
make -C hash-32 reproduce-forum
```

## hash-32-2: Message modification gives a conditional 2^288 collision estimate

Severity: Critical
Status: Lead
Layer: Design
Affected: ZC-EDMC-1536-768 and -1024; full-round attacks remain conditional
Discovery: Non-trivial
Exploitation: Conditional 2^288 later-round candidate tests for -768 after affine three-round message modification; no full-round collision
Credit: Qinghe Crypto Group; three-round message-modification extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-29
Original source: [Qinghe Crypto Group's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/4KRD3W3LRMJDQQNL7TYTBCW66P4UUWOY/)
Follow-up source: [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/); [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/)

For ZC-1536, the input difference `Delta A_0[0] = 0x1111111111111111` survives the linear layer. At each of its 16 active bit positions, the sequential χ mapping preserves the difference exactly when the two other input bits are `0,1`, a probability of `1/4`; the one-round trail therefore has weight 32. The intermediate capacity feed-forward leaves this rate difference unchanged, and later message-block differences can cancel it and merge the states. The same local trail applies to both mappings present in the archived specification and implementation because it is independent of the round constants and of whether the first six-round half is named `g` or `h`.

The original post's independent-round model gives `2^224`, `2^352`, and `2^384` for 7, 11, and 12 rounds. Further extension: rate-only linear message modification enforces the first three trail rounds. For ZC-EDMC-1536-768, a prefix satisfying 16 capacity conditions and a valid-message collision of the reduced two-plus-two-round hash were demonstrated from the zero IV; a later message block merges the states. For -1024, the systems are soluble on tested chaining states after imposing 32 capacity conditions, but no corresponding prefix was constructed. Assuming independent `2^-32` transitions over rounds 4–12 gives about `2^288` accepted pairs needed for a collision. The later-round and full-round steps remain open. For the -768 rate, each prefix costs about `2^16` trials and its affine solution space has 153 free bits; all 300 sampled pairs held the first three rounds. Sampling from that space adds only polynomial work per pair, while fresh prefixes supply further spaces. The conditional `2^288` later-round test estimate is therefore below the 384-bit collision target, hence Critical / Lead. No full-round collision was demonstrated.

Follow-up: [Niu, Peyrin, Zhang, and Zhou's issue #36](https://github.com/ngcc-dev/ngcc-harness/issues/36), posted 2026-11-01, supplies a reachable first-three-round certificate for the submitted -768 EDMC implementation's repeated last-six-round schedule. Its attached verifier reconstructs the certificate and proves at least `2^415` distinct three-round pairs. That is enough candidate supply, but its specified sampler uses at most `2^64` three-round proposals per accepted pair in expectation. For that separate sampler, `2^288` accepted pairs could take up to `2^352` proposals in expectation before full-round tests. This does not price the affine message-modification generator above. It does not cover the specification's alternative `h(g(X) xor ...)` schedule or show a full-round collision.

### Proposed fixes

The [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/) (2026-11-20) revises the shift offsets in the linear layers of the ZC-1280 and ZC-1536 permutations, which ZC-EDMC also uses. The [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/) (2026-12-09) makes the same permutation changes in ZC-EDMC. The revision was not evaluated; this entry concerns the Round 1 archive.

### Reproducing

```sh
python3 security/zc_iterative_differential.py
```

The certificate exhausts the three-bit χ inputs and checks both reported masks against the linear rotations: the 16-active-position mask used above has weight 32 per round, while the all-ones mask used for the reported ZC-1280 reduced-round trail has 64 active positions and weight 128 per round. It then prints the unresolved multi-round limitation.

Run `python3 security/zc_message_modification.py` for the extension's rate-only systems and a replay of the reduced-round collision against the submitted permutation. The witness does not rerun the long search. Its reduced rounds use the reference code's last-round-constant convention, not the first four rounds of the full schedule.

## hash-32-3: Sparse ZC-1280 trail gives a conditional 2^144 collision estimate

Severity: Critical
Status: Lead
Layer: Design
Affected: Submitted ZC-EDMC-1280-512 implementation; the alternate specified mapping and larger-output instances are not covered
Discovery: Non-trivial
Exploitation: Conditional 2^144 candidate trials with polynomial generation and storage; no twelve-round collision
Credit: Zhongfeng Niu, Thomas Peyrin, Liu Zhang, and Chunning Zhou
Date: 2026-11-02
Original source: [Niu, Peyrin, Zhang, and Zhou's issue #37](https://github.com/ngcc-dev/ngcc-harness/issues/37)
Follow-up source: [CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/NVJUXBKSSV4OQU7AZCYH5TGLLUUHH4FR/); [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/); [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/); [Tsinghua Hash Lab's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/33SYPLWFME24PM2VBYZERRRG7ZBIZ3DH/)

The submitted ZC-EDMC-1280-512 implementation uses `h(h(X) XOR cap(X))`, where both `h` calls use the last six submitted round constants. The reported rate-only difference occupies eight distinct χ columns and is fixed by the linear layer. Its exact one-round rate on a uniform state is `2^-16`. A legal common prefix from the zero IV fixes eight capacity conditions; an exact affine construction enforces the first three rounds of the inner half, leaving a 278-dimensional family, or `2^277` distinct unordered pairs. Sampling it costs polynomial work per pair.

The midpoint capacity feed-forward preserves the difference, but changes the absolute condition bits; the attachment includes this adjustment. If each of the nine remaining rounds, across both halves, passes its actual 16-bit condition with conditional probability `2^-16` on the constructed family, the expected cost is `2^144` candidates. A later rate-block difference then merges the states, giving a collision below the `2^256` digest birthday bound. The tail probability is unproved, so this is a Lead without a full-round collision. The attachment shows a collision only for an explicitly defined two-plus-two-round reduction; its saved messages have different full twelve-round digests. This analysis does not resolve the submitted specification's different inner-function mapping.

### Proposed fixes

The [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/) (2026-11-20) revises the shift offsets in the linear layers of the ZC-1280 and ZC-1536 permutations, which ZC-EDMC also uses. The [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/) (2026-12-09) makes the same permutation changes in ZC-EDMC. In a follow-up analysis of that v1.1 revision ([CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/33SYPLWFME24PM2VBYZERRRG7ZBIZ3DH/), 2026-12-29), Tsinghua Hash Lab (`cuihr26`) notes that v1.1 leaves `ρ[3] = ρ'[3] = (0, 1)` unchanged on plane `A_3` of `ZuD-1280`, preserving the capacity-lane all-ones iterative invariant `Δ = A_3[2] = 0xFFFFFFFFFFFFFFFF` and reporting a concrete 10/12-round (`g_4 + h_6`) collision plus an independent-round heuristic `O(2^256)` 12/12-round free-start compression-function collision estimate on `ZC-EDMC-1280` v1.1; the heuristic is not certified by the NGCC witness (see `hash-32-6` and `hash-32-7` for the corresponding Round-1 impacts). This entry concerns the Round 1 archive.

### Reproducing

```sh
python3 security/zc1280_issue37.py
```

The hash-pinned verifier checks the full-schedule three-round family and the reduced hash with padding and merging. The wrapper also checks saved full-round digests against the submitted native C implementation. No check establishes the remaining-round probability or a twelve-round collision.

## hash-32-4: Six round constants are applied in a different order from Table 1.1

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six ZC-EDMC instances (ZC-1280 and ZC-1536 at 512, 768 and 1024 bits); reference implementation and the shared permutation headers
Discovery: Moderate
Exploitation: An implementation that follows the specification computes a different function and reproduces none of the KATs; the twelve constants stay distinct, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19
Follow-up source: [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/)

Table 1.1 (physical p. 11) lists the twelve round constants, and ι XORs c_i into A0[0] in round i = −11, …, 0 (Algorithms 1 and 2, Figure 1.3). The shared permutation headers (`lib/low/ZuD-1280/ZuD1280.h:25–36`, `ZuD-1536/ZuD1536.h:25–36`) define `rc8, rc7, rc6` = 0x120, 0x14, 0x60 and `rc4, rc3, rc2` = 0x380, 0xF0, 0x1A0, and the permutation applies `rc12` down to `rc1`. So c_−7, c_−6, c_−5 and c_−3, c_−2, c_−1 are each rotated by one position against the table's 0x60, 0x120, 0x14 and 0xF0, 0x1A0, 0x380; the other six constants agree.

As shipped, every instance reproduces all 4,097 KAT_2_12 vectors. With only those six definitions put in the Table 1.1 order, every instance reproduces none.

The [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/) (2026-12-09) corrects Table 1.1 to the order the implementation uses; the implementation is unchanged.

### Reproducing

```sh
sh hash-32/reproduce_spec_mismatch.sh
```

The witness regenerates each KAT_2_12 file with the shipped NGCC generator and uses it only if its canonical SHA-256 equals the official file's entry in `hash-32/kat.sha256`.

## hash-32-5: Section 3.5.2 misstates ZC-1536's inverse algebraic degree as 3^r instead of 2^r, overstating full-round zero-sum complexity

Severity: Low
Status: Confirmed
Layer: Design
Affected: ZC-EDMC-1536-512, -768 and -1024 specification §3.5.2 (physical/printed p. 25) and the underlying 12-round ZC-1536 permutation (used in full during squeezing per §1.3 p. 13; plain, 32bit, AVX2 C/.S backends); ZC-1280's naive 5+7 bound in §3.5.2 uses the right 3^5 inverse degree but is also lowered by the CP-kernel construction
Discovery: Non-trivial
Exploitation: Permutation-level zero-sum distinguisher only (no hash collision, preimage, or second-preimage break); full 12-round ZC-1536 zero-sum complexity drops from §3.5.2's stated 2^242.74 backward-only (2^244 full) to 2^64 backward-only (2^65 full) with a naive 6+6 split and 2^32 backward-only (2^33 full) with a CP-kernel linear-middle split (and 2^80.74 backward-only / 2^82 full for 12-round ZC-1280)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (CP-kernel linear-middle bounds and normalization analysis established during audit verification)
Date: 2026-12-28
Original source: [GitHub issue #512](https://github.com/ngcc-dev/ngcc-harness/issues/512)

Section 3.5.2 of `hash-32-spec.pdf` (physical/printed p. 25) derives a full 12-round zero-sum distinguisher for `ZC-1280` by fixing `1280 − 244 = 1036` bits after 5 rounds so that the 5-round inverse has algebraic degree at most `3^5 = 243` and the 7-round forward direction at most `2^7 = 128`, costing `O(2^244)` evaluations of the 5-round inverse, which it normalizes to `2^244 × 5/12 ≈ 2^242.74` full permutation calls. It then claims verbatim: *"An identical argument applies to ZC-1536, yielding a full-round zero-sum distinguisher of the same normalized complexity `2^242.74` permutation calls."* Although ZC-EDMC splits absorption into two 6-round halves (`hash-32-1`), squeezing still invokes the full 12-round `ZC-1536` permutation unchanged (§1.3, p. 13), and §3.5.2 explicitly makes this full-round `ZC-1536` claim.

That claim applies `ZC-1280`'s 5-bit `χ_5` inverse degree (`3`) to `ZC-1536`, whereas §1.1.2 (p. 8) and Figure 1.3 Algorithm 2 (p. 10) define `ZC-1536` with the 3-bit column nonlinear layer `χ_3` (`y_i = x_i ⊕ (¬x_{i+1} ∧ x_{i+2})`, `i mod 3`). In the submitted reference code (`ZC-EDMC/Implementations/lib/low/ZuD-1536/plain/ZuD1536-plain.c:219–243`, core `:227–229`), the in-place sequential `χ_3` equals the parallel specification formula on all 8 inputs, realizes the lookup table `[0, 3, 6, 1, 5, 4, 2, 7]`, and is a **quadratic involution** (`χ_3^{-1} = χ_3`, ANF degrees `fwd_deg = [2, 2, 2]`, `inv_deg = [2, 2, 2]`). By contrast, `ZC-1280`'s 5-bit `χ_5` (`lib/low/ZuD-1280/plain/ZuD1280-plain.c:207–228`, core `:217–221`) is non-involutive with `fwd_deg = [2, 2, 2, 2, 2]` and `inv_deg = [3, 3, 3, 3, 3]`. All submitted backends (`plain`, `32bit`, `AVX2` C and `.S`) implement the identical 12-round permutations (`256/256` random states match) and are byte-identical across `hash-30`, `hash-31`, and `hash-32`. Because round constants add degree-0 affine terms only, these degree bounds hold identically regardless of the Table 1.1 constant-order discrepancy (`hash-32-4`).

Accounting for `χ_3`'s quadratic inverse (and separating §3.5.2's backward-only normalization `2^dim × r_b / 12` for generating the input set `S` from full input-plus-output evaluation cost `2^dim × (r_b + r_f) / 12 = 2^dim`):

- **Keeping the 5b+7f split (`ZC-1536`):** backward degree `<= 2^5 = 32` and forward degree `<= 2^7 = 128` yield `dim = 129`, costing `2^129` full calls (`2^129 × 5/12 ≈ 2^127.74` backward-only).
- **Naive balanced 6b+6f split (`ZC-1536`):** symmetric quadratic degrees cap both 6-round halves at `2^6 = 64`, giving a deterministic full 12-round zero-sum at `dim = 65` (`2^65` full calls / `2^64` backward-only).
- **CP-kernel linear-middle 6b+6f split (`ZC-1536`, audit extension):** placing the middle state `W` between `ρ_1` and `θ` of round 6 and varying `W_0[x] = W_2[x]` on the even lanes `x ∈ {0, 2, 4, 6}` (256 free bits, with `W_1` and odd lanes fixed) leaves column parity constant (so `θ` adds a constant) and places active bits in disjoint columns (even vs. odd `x`) at both `χ_6^{-1}` (via `ρ_1^{-1}`) and `χ_7` (via `ρ_2`), making both `χ_6^{-1}` and `χ_7` affine (degree 1). Both 6-round halves therefore have algebraic degree at most `2^5 = 32`, lowering deterministic full 12-round `ZC-1536` zero-sum complexity to `dim = 33` (`2^33` full calls / `2^32` backward-only — over 210 bits below §3.5.2's `2^242.74`).
- **Analogous CP-kernel 5b+7f split (`ZC-1280`):** placing `W` between `ρ_1` and `θ` of round 5 and varying `W_0[x] = W_1[x]` on even lanes `x ∈ {0, 2}` (128 free bits) makes both `χ_5^{-1}` and `χ_6` affine, capping the two halves at `3^4 = 81` and `2^6 = 64` and lowering deterministic full 12-round `ZC-1280` zero-sum complexity from `dim = 244` (`2^244` full / `2^242.74` backward-only) to `dim = 82` (`2^82` full / `2^80.74` backward-only).

Reduced-round runtime tests (8r and 10r) against unmodified `ZuD1536-plain.c` and `ZuD1280-plain.c` (alongside `256/256` full 12-round inverse consistency checks; full 12-round zero-sum enumerations at `2^33` and `2^82` were not executed) support the analytical full-round bounds: on 8 rounds (`4b+4f` via `Permute_Nrounds(·, 8)`), `ZC-1536` at `dim = 17` gives `nz_in = 0/24`, `nz_out = 0/24` vs. tight control `dim = 16` (`nz_in = 16/24`, `nz_out = 0/24`) and `ZC-1280` control `dim = 17` (`nz_in = 20/20`, `nz_out = 0/20`, isolating `χ_5`'s cubic inverse); on 10 rounds (`5b+5f` via `ZuD1536_plain_Permute_Nrounds(·, 10)`), the `ZC-1536` CP-kernel construction at `dim = 17` gives `nz_in = 0/24`, `nz_out = 0/24` across `3/3` random seeds vs. tight control `dim = 16` (`nz_in = 24/24`, `nz_out = 0/24` across `3/3` seeds); and on 8 rounds (`3b+5f` via `ZuD1280_plain_Permute_Nrounds(·, 8)`), the `ZC-1280` CP-kernel construction at `dim = 17` gives `nz_in = 0/20`, `nz_out = 0/20` vs. `dim = 16` (`nz_in = 0/20`, `nz_out = 20/20`).

This is a permutation-level zero-sum distinguisher and specification analysis defect only; it does not by itself yield a collision, preimage, or second-preimage attack on ZC-EDMC.

Fix: Correct Section 3.5.2 to reflect `ZC-1536`'s quadratic involutive 3-bit `χ_3` (inverse degree `2^r` rather than `3^r`), distinguish full input-plus-output cost from backward-only normalized cost, and report the CP-kernel linear-middle zero-sum complexities for both `ZC-1536` (`2^33` full / `2^32` backward-only) and `ZC-1280` (`2^82` full / `2^80.74` backward-only) — or increase the permutation round count if a higher zero-sum margin is desired.

### Reproducing

```sh
sh hash-32/reproduce_zc1536_inverse_degree.sh
```

The standalone witness compiles unmodified `ZuD1536-plain.c`, `ZuD1280-plain.c`, `ZuD1536-32bit.c`, and `ZuD1280-32bit.c` (plus `AVX2.c` and `AVX2.S` when supported by the host) in a temporary directory, extracts `χ_3` and `χ_5` directly from 1-round `Permute_Nrounds` to verify ANF degrees and involution properties, checks `256/256` 12-round inverse consistency and backend equivalence, and executes the live 8-round (`4b+4f`), 10-round (`5b+5f` CP-kernel, 3 seeds), and `ZC-1280` 8-round (`3b+5f` CP-kernel) zero-sum tests alongside their tight `dim = 16` and `ZC-1280` controls. It takes about 3 seconds.

## hash-32-6: Unkeyed outer h_6 peel-off exposes full 12-round ZC-EDMC compression-function zero-sums in 2^5–2^9 free-start and 2^16–2^17 fixed-IV valid-block calls

Severity: Low
Status: Confirmed
Layer: Design
Affected: All six Round-1 ZC-EDMC instances (ZC-EDMC-1280-{512,768,1024} and ZC-EDMC-1536-{512,768,1024}), across all three Round-1 schedules: shipped h_6(h_6(X) xor (0^r || X_c)) with code round constants, hybrid h_6(g_6(X) xor (0^r || X_c)) with code round constants, and literal frozen-spec Algorithm 3 h_6(g_6(X) xor (0^r || X_c)) with Table 1.1 round constants (unlike hash-30 ZC-DM and hash-31 ZC-DMC, whose feed-forward wraps all 12 rounds)
Discovery: Non-trivial
Exploitation: Live-executed full 12/12-round compression-function distinguisher on h_6^-1(F_12(X)) requiring 2^5 = 32 (ZC-EDMC-1536-{512,768,1024}) or 2^9 = 512 (ZC-EDMC-1280-{512,768,1024}) free-start calls, 2^16 = 65,536 (ZC-EDMC-1536-{512,768,1024}) or 2^17 = 131,072 (ZC-EDMC-1280-{512,768,1024}) calls on valid framed 1-block messages from official C_0 = 0^c, and 2^17 = 131,072 calls (with 2^16 sufficing on 8/9 tested ZC-1536 schedule/tier pairs) on genuinely reachable 2-block states C_1 != 0^c, verified by exhaustive cube summation over greedy pairwise R_1:chi-screened bases; requires the full 1280/1536-bit compression output F_12(X) and demonstrates no hash collision, preimage, or second-preimage break
Credit: Tsinghua Hash Lab (cuihr26) on ZC-EDMC v1.1; verified and adapted to all six frozen Round-1 ZC-EDMC instances and all three schedules by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-29
Original source: [Tsinghua Hash Lab's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/33SYPLWFME24PM2VBYZERRRG7ZBIZ3DH/)

While `hash-32-5` lowers zero-sum bounds on the unsplit 12-round `ZC-1536` (`2^33`) and `ZC-1280` (`2^82`) permutations, ZC-EDMC's absorption step (`hash-32-spec.pdf` §1.3, Algorithm 3, physical pp. 13–15; `CryptHash_AlgorithmInstance.c:83–95`) places capacity feed-forward at the 6-round midpoint: `F_12(X) = h_6(P_in(X) xor (0^r || X_c))`, tested across all three Round-1 schedules — (i) shipped `P_in = h_6` with code RC order, (ii) hybrid `P_in = g_6` with code RC order (`hash-32-1`), and (iii) literal Algorithm 3 `P_in = g_6` with Table 1.1 RC order (`hash-32-4`; contrast `hash-30` ZC-DM and `hash-31` ZC-DMC, whose feed-forward wraps all 12 rounds). Because the outer 6-round permutation `h_6` is unkeyed and public, any caller observing the full 12-round compression state `F_12(X)` computes `h_6^-1(F_12(X)) = P_in(X) xor (0^r || X_c)`, reducing the full 12-round compression map to a 6-round quadratic permutation plus a linear capacity term:

1. **Free-start full 12/12-round zero-sums (`2^5 = 32` calls on `ZC-EDMC-1536-*`, `2^9 = 512` calls on `ZC-EDMC-1280-*`):** Placing active variables exclusively in plane `A_1` immediately after `R_mid : χ` (`R_mid = 2` inside `0..5` for `ZC-1536`, `R_mid = 1` inside `0..5` for `ZC-1280`) makes both `R_mid : χ^-1` (`χ_3^-1(0, y_1, 0) = (0, y_1, y_1)`, `χ_5^-1(0, y_1, 0, 0, 0) = (0, y_1, 0, 0, y_1)`) and `R_{mid+1} : χ` affine. On `ZC-EDMC-1536-{512,768,1024}`, both backward (`X`, hence `X_c`) and forward (`P_in(X)`) paths have algebraic degree `<= 2^2 = 4`, so summing over a 5-dimensional subspace (`2^5 = 32` calls) produces `1536/1536` exact zero bits on both `XOR X` and `XOR h_6^-1(F_12(X))` (`dim = 4` control nonzero). On `ZC-EDMC-1280-{512,768,1024}`, backward degree is `<= 3^1 = 3` and forward degree is `<= 2^3 = 8`, so `2^9 = 512` calls produce `1280/1280` exact zero bits (`dim = 8` control nonzero) across all three Round-1 schedules.
2. **Official fixed-IV (`C_0 = 0^c`) valid framed 1-block (`2^16–2^17` calls) and reachable 2-block non-zero capacity (`C_1 != 0^c`, `2^16–2^17` calls):** Varying message bits strictly inside bytes `0 .. rateBytes − 2` (preceding the valid `01 || pad10*1` delimiter byte `0x61` at `rateBytes − 1`, `CryptHash_AlgorithmInstance.c:173–198`) holds `(0^r || C)` constant across the affine cube so `(0^r || C)` cancels over any positive-dimensional affine cube (odd or even dimension), both for official Block-0 `C_0 = 0^c` and for genuinely reachable 2-block chaining capacities `C_1 != 0^c` produced by absorbing a full `rateBytes` Block-0 message prefix from `C_0 = 0^c` (with 2-block framing and multi-block squeezing verified byte-for-byte against `CryptHash()` across all six shipped `h_6 + h_6` Reference instances; the hybrid and Table-1.1 `g_6 + h_6` schedules are specification mappings not implemented by `CryptHash()`). Screening candidate message bits by greedy pairwise second-derivative cancellation at the base state after `R_0 : χ` and `R_1 : χ` serves as a heuristic low-degree basis filter (it cancels pairwise second derivatives at the origin without excluding cubic or quartic `R_0`–`R_1` monomials, so each resulting zero-sum is established directly by exhaustive cube summation rather than an analytical degree proof):
   - Across all three Round-1 **`ZC-EDMC-1536-{512,768,1024}`** instances (`rateBytes = 120, 88, 56`) and all three schedules, exhaustive summation over the `16`-dimensional greedy bases on **official 1-block `C_0 = 0^c`** yields `1536/1536` exact zero bits in **`2^16 = 65,536` calls** across all `3 × 3 = 9` schedule/tier pairs (`dim = 15` controls nonzero), and exhaustive summation over the `17`-dimensional greedy bases on **reachable 2-block `C_1 != 0^c`** yields `1536/1536` exact zero bits in **`2^17 = 131,072` calls** across all `9/9` schedule/tier pairs (`8/9` also vanish on their 16-bit prefix at `2^16`; the witness reports aggregate per-schedule counts and does not assert a named tier exception).
   - Across all three Round-1 **`ZC-EDMC-1280-{512,768,1024}`** instances (`rateBytes = 88, 56, 24`) and all three schedules, exhaustive summation over the `17`-dimensional greedy cubes (`17`-element bases) within `(rateBytes − 1) * 8` message bits gives `1280/1280` exact zero bits on `XOR h_6^-1(F_12(X))` in **`2^17 = 131,072` calls** for both `C_0 = 0^c` and reachable 2-block `C_1 != 0^c` (`dim = 16` controls nonzero).

Because computing `h_6^-1(F_12(X))` requires the untruncated 1280- or 1536-bit compression output state rather than a squeezed hash digest, this is a compression-function distinguisher only (`Low / Confirmed / Design`).

### Proposed fixes

Tsinghua Hash Lab's forum post originally established these `h_6^-1(F_12)` zero-sums against the submitters' proposed `ZC-EDMC` v1.1 revision ([v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/), `ZC-EDMCv1.1.pdf`), reporting the same `2^5 = 32` and `2^9 = 512` free-start complexities and `2^15 = 32,768` (`1536-512`), `2^16 = 65,536` (`1536-768`), and `2^17 = 131,072` (`1536-1024` and `1280-{512,768,1024}`) empirical valid 1-block complexities. Because v1.1 keeps the `6 + 6` midpoint feed-forward `h_6(g_6(X) xor (0^r || X_c))`, it does not remove this compression-function property.

Fix: Wrap capacity (or full-state) feed-forward around the entire permutation rather than splitting 12 quadratic rounds into `6 + 6` with an unkeyed outer `h_6`, or substantially increase the inner/outer half-round counts.

### Reproducing

```sh
sh hash-32/reproduce_edmc_midpoint_zerosum.sh
```

The standalone witness compiles unmodified `ZuD1536-plain.c`, `ZuD1280-plain.c`, and all six shipped Reference `CryptHash_AlgorithmInstance.c` files in a temporary directory, verifies 256 forward/inverse 6-round checks and byte-for-byte 2-block `0x61` framing equivalence against `CryptHash()` across all six shipped Reference instances, and executes the live `2^5` / `2^9` free-start, `2^16` / `2^17` fixed-IV (`C_0 = 0^c`) valid 1-block, and `2^17` reachable 2-block (`C_1 != 0^c`) full 12/12-round `h_6^-1(F_12)` cube zero-sums (alongside lower-dimensional nonzero controls) across all six Round-1 instances and all three schedules. It runs in about 5 seconds.

## hash-32-7: Capacity-lane all-ones iterative invariant and midpoint feed-forward peeling yield a 9/12-round concrete and heuristic 2^384 12/12-round free-start compression collision on ZC-EDMC-1280

Severity: Low
Status: Lead
Layer: Design
Affected: ZC-EDMC-1280-512, -768, and -1024 compression mapping F_12 across all three Round-1 schedules (shipped h_6(h_6(X) xor (0^r || X_c)), hybrid h_6(g_6(X) xor (0^r || X_c)) with code round constants, and literal Algorithm 3 h_6(g_6(X) xor (0^r || X_c)) with Table 1.1 round constants, with independent-round heuristic 12-round estimate below ZC-EDMC-1280-1024's 2^512 digest birthday bound); no fixed-IV ZC-EDMC hash collision is demonstrated, and ZC-EDMC-1536-* is not covered
Discovery: Non-trivial
Exploitation: Concrete live-verified 9/12-round (3 + 6) full 1280-bit free-start compression-function and squeezed-digest collision across ZC-EDMC-1280-{512,768,1024} (certified in live C using unmodified ZuD1280-plain.c permutation primitives plus a generated test wrapper for the code-RC schedules, and in the Python step model for literal Table-1.1 RC), together with an unconditionally proved 2^323-unordered-pair affine 3-round slice (and >= 2^195 unordered pairs per fiber across all 24 tested 256-bit outer assignments; >= 2^451 unordered / >= 2^452 ordered only if every one of the 2^256 outer fibers is consistent and has rank <= 316) and an unverified independent-round heuristic O(2^384)-time, O(1)-memory full 12/12-round (6 + 6) free-start compression-function collision estimate (128 bits below ZC-EDMC-1280-1024's 2^512 birthday bound); requires a nonzero capacity input difference (Delta A_3[2] = 1^64), and no fixed-IV hash collision is demonstrated
Credit: Tsinghua Hash Lab (cuihr26) on ZC-EDMC v1.1 (10/12-round concrete collision and a reported, unverified independent-round heuristic O(2^256) 12/12-round free-start CF collision estimate); Round-1 ZC-EDMC-1280 adaptation and v1.0-vs.-v1.1 subspace/R_4-solver verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-29
Original source: [Tsinghua Hash Lab's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/33SYPLWFME24PM2VBYZERRRG7ZBIZ3DH/)

In `ZC-EDMC-1280-{512,768,1024}`, the outer half `h_6` of `F_12(X) = h_6(P_in(X) xor (0^r || X_c))` (`P_in ∈ {h_6, g_6}`) is a bijection on `{0, 1}^1280`, so `F_12(X) = F_12(X')` holds **if and only if** `P_in(X) xor P_in(X') = (0^r || ΔX_c)` — peeling all 6 outer rounds of `h_6` for free whenever an inner 6-round iterative capacity-only differential `Δ = (0^r || ΔX_c) -> (0^r || ΔX_c)` is satisfied.

In `ZuD-1280` (`hash-32-spec.pdf` §1.1.1, Figure 1.3 Algorithm 1, physical pp. 7–10; `ZuD1280-plain.c:155–228`), plane `A_3` uses intra-lane rotation `ρ[3] = (0, 1)` (`x`-shift `0`, bit rotation `1`) in both plane shifts. Consequently, the single-lane all-ones difference `Δ = A_3[2] = 0xFFFFFFFFFFFFFFFF` (lane `14`, state bytes `112..119`, which lies strictly inside the capacity `bytes[rateBytes .. 159]` for **all three** tiers: `rateBytes = 88, 56, 24` for `-512, -768, -1024`) is fixed by `ρ_1` and `ρ_2`, lies in `ker(θ)` (`ROTL64(1^64, 5) xor ROTL64(1^64, 14) = 0`), is untouched by `ι` (which modifies `A_0[0]`), and propagates `Δ -> Δ` through `χ_5` if and only if `A_2[2] = 1^64` and `A_4[2] = 0^64` (`128` bit conditions per inner round, probability `2^-128` on a uniform state).

On the **frozen Round-1 `ZC-EDMC-1280` archive** (`ρ' = ρ`), anchoring at the middle round `r_0 + 1` of three inner rounds `(r_0, r_0 + 1, r_0 + 2)`, fixing `{A_2[2], A_3[0], A_3[1], A_3[3]} = 1^64` and `A_4[2] = 0^64`, choosing 64-bit values on the **4 disjoint outer lanes `[(0, 0), (0, 1), (0, 3), (1, 3)]`**, and varying the **8 pairwise non-adjacent `S_2` lanes `[(2, 0), (4, 0), (2, 1), (4, 1), (0, 2), (3, 2), (2, 3), (4, 3)]`** (`512` `GF(2)` variables) makes `χ_5` affine in the `512` variables and enforces all three consecutive inner rounds via a `320`-equation `GF(2)` linear system. Because `(3, 2)` is the `Δ` lane itself, flipping `(3, 2)` by `1^64` maps `X <-> X xor Δ`, so every unordered colliding pair `{X, X xor Δ}` corresponds to **two** ordered solution vectors (`v` and `v xor D`):
- On the 10-lane (`640`-bit) slice `VAR_LANES + [(0, 0), (0, 1)]` (fixing `(A_0[3], A_1[3]) = (0, 0)`), the `320` conditions are jointly `GF(2)`-affine in all `640` bits of exact rank `316`, unconditionally proving **`2^324` ordered representations = `2^323` distinct unordered 3-round pairs**. Across all `24` tested corner and random `256`-bit assignments to `[(0, 0), (0, 1), (0, 3), (1, 3)]`, every tested fiber is consistent of rank `<= 316` (`>= 2^196` ordered = `>= 2^195` unordered pairs per tested fiber). The all-outer totals are conditional, not measured: **if every one of the `2^256` outer fibers is consistent and has rank `<= 316`**, then there are **`>= 2^452` ordered and `>= 2^451` unordered pairs**. The 24 tests do not establish that universal premise.
- **Concrete 9/12-round (`3 + 6`) full 1280-bit free-start collision:** Solving the 3-round linear system yields explicit distinct 160-byte states `(X, X' = X xor Δ)` satisfying `F_9(X) = F_9(X')` across all 1,280 bits — and colliding identically after multi-block `Permute_12rounds` squeezing across `ZC-EDMC-1280-{512,768,1024}` — **certified in live C using unmodified `ZuD1280-plain.c` permutation primitives plus a generated test wrapper** for all three code-RC schedules (pure `Permute_Nrounds(3) + FF + Permute_6rounds`, shipped `h_3 + FF + h_6` via `Permute_Nrounds(3)` vs `Permute_Nrounds(6)`, and hybrid `g_3 + FF + h_6` via `Permute_Nrounds(9)` vs `Permute_Nrounds(12)`), and verified in the **Python step model** for literal Algorithm 3 + Table 1.1 `RC[0..2]` + `RC[6..11]` (since the shipped primitives hardcode `RC_CODE`). The generated wrapper implements the test feed-forward/squeeze harness; this is not certification of the entire official compression implementation.
- **Heuristic full 12/12-round (`6 + 6`) free-start compression collision estimate on `ZC-EDMC-1280-1024`:** Under this unified `(A_2, A_4)` parameterization on Round-1 `ZuD-1280` (`ρ' = ρ`), linearizing one further round (`S_3` lanes `{3, 5, 6, 7, 13, 17}`) imposes `128` independent equations on all three Round-1 schedules (leaving `196 − 128 = 68` `R_3`-affine degrees of freedom, so the 128 `R_4` equations are overdetermined and dimension counting alone does not guarantee a solution). Across `100` random family samples per schedule, all `384/384` remaining inner-round condition bits vary (both `0` and `1` observed). Because non-stuck variation alone does not prove bit-level uniformity or cross-round independence across `r_0 + 3, r_0 + 4, r_0 + 5`, the resulting **`O(2^384)`-time, `O(1)`-memory** full 12/12-round free-start `F_12` collision figure (`128` bits below `ZC-EDMC-1280-1024`'s `2^512` digest birthday bound and `256` bits below the `2^640` compression birthday bound) is an **unverified independent-round heuristic estimate**. Moreover, `Δ = A_3[2] = 1^64` requires a nonzero capacity difference at compression input (incompatible with single-block fixed-IV `C_0 = 0^c`), and no multi-block fixed-IV hash collision is demonstrated (`Low / Lead / Design`).

### Proposed fixes

Tsinghua Hash Lab discovered this attack on the submitters' proposed **`ZC-EDMC` v1.1** revision ([v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/), `ZC-EDMCv1.1.pdf`). Although v1.1 changed `ρ'` on planes `A_1, A_2, A_4` to block `hash-32-3`'s 8-column rate trail, it left `ρ[3] = ρ'[3] = (0, 1)` unchanged, preserving `Δ = A_3[2] = 1^64`. Under the **identical** `(A_2, A_4)` `S_2` parameterization above, v1.1's new `ρ'` offsets collapse the `R_3`-linearization rank on `S_3` lanes `{3, 6, 7, 13, 17}` from Round-1's `128` equations down to `65`, leaving a `131`-dimensional `R_3`-affine fiber on which the **fourth** inner round (`R_4`) reduces to an explicit `128 × 131` `GF(2)` linear system.

The witness enumerates the **complete nullspace of every consistent coset encountered in its 16 deterministic target samples**, rather than truncating to three nullspace vectors or to the first coset. Six sampled targets were consistent: trials `0, 5, 8, 12` had `R_4` rank `127` (nullity `4`), each giving `16` ordered representations and `8` distinct unordered `10/12`-round `g_4 + h_6` colliding pairs; trials `6, 7` had rank `126` (nullity `5`), each giving `32` ordered representations and `16` distinct unordered pairs. Across those six sampled consistent cosets, the run verified **`128` ordered representations and `64` distinct unordered pairs**, checking every compression collision and every `Δ` swap in the Python v1.1 step model. These are measured sample counts, not a universal per-coset count or an enumeration of all possible cosets. The same witness separately matches all `160` state bytes and full `64 / 96 / 128`-byte squeezed digests of Tsinghua Hash Lab's posted v1.1 witness byte-for-byte.

Tsinghua Hash Lab also reports an **unverified independent-round heuristic `O(2^256)`** full **12/12-round (`g_6 + h_6`)** free-start compression collision estimate for v1.1. This witness does not certify that heuristic or a precise early-abort equivalent; the earlier precise `F_12`-equivalent figure is withdrawn because the enumerated fibers do not supply a validated full-round cost model.

Fix: Replace the `6 + 6` midpoint feed-forward with full-permutation feed-forward (or substantially more rounds per half) and change `ZuD-1280`'s plane-3 `x`-shift so `ρ[3]` / `ρ'[3]` no longer fix a single all-ones capacity lane.

### Reproducing

```sh
python3 -B hash-32/reproduce_edmc_freestart_cf_collision.py
```

The standalone script verifies the `Δ = A_3[2] = 1^64` 1-round iterative invariant (`2^-128`), computes the exact `316/320` rank on the `640`-bit affine slice (`2^324` ordered = `2^323` unordered pairs) and checks `24` corner and random `256`-bit outer fibers (`v` vs `v xor D` swap verified), and compiles unmodified `ZuD1280-plain.c` permutation primitives with a generated test wrapper to certify concrete 160-byte **9/12-round (`3 + 6`)** full 1280-bit compression and `512/768/1024`-bit squeezed-digest collisions in live C for the three code-RC schedules. Literal Table-1.1 RC is checked only in the Python step model, which also confirms `S_3` rank `128` and `384/384` non-stuck variation across all three Round-1 schedules. In the Python v1.1 step model, it verifies the `128 -> 65` `S_3` rank collapse, fully enumerates every consistent coset among 16 deterministic samples (six consistent cosets; `128` ordered representations and `64` unique unordered `10/12r` pairs in total, with per-coset ranks and counts printed), and matches all `160` state bytes and full `64 / 96 / 128`-byte digests of Tsinghua Hash Lab's posted v1.1 witness byte-for-byte. It does not execute the Round-1 heuristic `2^384` search, certify the reported v1.1 `O(2^256)` heuristic, or assert a universal all-outer/all-coset total.
