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
Follow-up source: [CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/NVJUXBKSSV4OQU7AZCYH5TGLLUUHH4FR/); [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/); [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/)

The submitted ZC-EDMC-1280-512 implementation uses `h(h(X) XOR cap(X))`, where both `h` calls use the last six submitted round constants. The reported rate-only difference occupies eight distinct χ columns and is fixed by the linear layer. Its exact one-round rate on a uniform state is `2^-16`. A legal common prefix from the zero IV fixes eight capacity conditions; an exact affine construction enforces the first three rounds of the inner half, leaving a 278-dimensional family, or `2^277` distinct unordered pairs. Sampling it costs polynomial work per pair.

The midpoint capacity feed-forward preserves the difference, but changes the absolute condition bits; the attachment includes this adjustment. If each of the nine remaining rounds, across both halves, passes its actual 16-bit condition with conditional probability `2^-16` on the constructed family, the expected cost is `2^144` candidates. A later rate-block difference then merges the states, giving a collision below the `2^256` digest birthday bound. The tail probability is unproved, so this is a Lead without a full-round collision. The attachment shows a collision only for an explicitly defined two-plus-two-round reduction; its saved messages have different full twelve-round digests. This analysis does not resolve the submitted specification's different inner-function mapping.

### Proposed fixes

The [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/) (2026-11-20) revises the shift offsets in the linear layers of the ZC-1280 and ZC-1536 permutations, which ZC-EDMC also uses. The [ZC-EDMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FIOHKFUTHSXAEONT53F6L4QSUPDASN6P/) (2026-12-09) makes the same permutation changes in ZC-EDMC. The revision was not evaluated; this entry concerns the Round 1 archive.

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
