<!-- synchronized report: hash-31/report.md -->
Candidate: The ZC-DMC Hash Function
Family: Symmetric (feed-forward sponge)
Archive: [ZC-DMC.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/ZC-DMC.zip) (SHA-256: `b6da323d388d3411b882228152f25626999502b8c246cc0c9b64a0a9d72eaaac`)

## hash-31-1: Cross-domain distinguisher between same-width ZC-DMC instances

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specified ZC-DMC construction: every pair of instances of one width (ZC-DMC-1536-512, -768 and -1024; ZC-DMC-1280-512, -768 and -1024)
Discovery: Moderate
Exploitation: Moderate
Credit: Tsinghua Hash Lab <cuihr26@mails.tsinghua.edu.cn>; extension to the other five same-width pairs by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/CVL24T5A4ILSD6V2GACF73MENNFQC3JB/)
Follow-up source: [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/); [GitHub issue #196](https://github.com/ngcc-dev/ngcc-harness/issues/196)

The two instances share the same 1536-bit permutation and zero initial state, while moving the rate/capacity feed-forward boundary. Further extension to Tsinghua Hash Lab's analysis: take a common first 704-bit block (zero-extended to 960 bits for the 512 profile), then a zero block. After these two absorptions the states differ only at bits 704–959, by `D = P(B1)[704:960]`. Putting `D` in that region of the 512 profile's third block makes both final permutation inputs equal. Feed-forward leaves their first 704 state bits equal, so the first 64-bit squeeze blocks agree. The first-block counter value 13 gives the four-bit suffix needed to make both final blocks valid under the mandatory `M || 01 || 10*1` padding.

The official 512- and 768-bit `CryptHash` libraries return the same first eight digest bytes, `7a07b396b47dfec4`, for the constructed messages. A one-bit control differs. This is a cross-profile distinguisher (ideal probability `2^-64`), **not** a same-instance or full-digest collision.

Extended on 2026-12-12: the construction does not depend on the 512/768 pair. For two instances of one width with rates r_A > r_B (960, 704 and 448 bits for ZC-1536; 704, 448 and 192 bits for ZC-1280), the first block is LE32(ctr) ∥ 0 (zero-extended for A), the second is zero, and the third is B's padded final block, followed for A by D = P(B1 ∥ 0)[r_B : r_A]; ctr is the smallest value for which D ends in 0111. The official libraries return equal first eight digest bytes for all five other pairs: 1536-512/-1024 `e4568afac285c271` (ctr 13), 1536-768/-1024 `3124444bde29506d` (ctr 17), 1280-512/-768 `be06bae6a08585b6` (ctr 3), 1280-512/-1024 `741c19d4193f47c3` (ctr 3) and 1280-768/-1024 `00edb8faa9787168` (ctr 1). One-bit controls differ, and bytes 8–15 differ in every pair.

Follow-up analysis: the [Iphe Algorithm Group's cross-rate note, posted by 崔灏睿 on 2026-09-23](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/BWXG6OPAIQL32FMWWYJ3C4D6QMRGHGP4/) gives an independent three-block ZC-DMC witness. The [ZC-DMC team's response on 2026-09-23](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/R4Y2U6SYSDUPFSVPGYIYSXGWVGQKVIDJ/) acknowledges the relation; this report concerns the archived zero-IV submission.

### Proposed fixes

The [ZC-DMC team's response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/R4Y2U6SYSDUPFSVPGYIYSXGWVGQKVIDJ/) proposes distinct three-bit IV tags for the profiles. This section records the proposal without evaluating it. The [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/) (2026-12-09) adopts it: the final three bits of the initial state are 001, 010 and 100 for the 512-, 768- and 1024-bit digests. The revision was not evaluated; this entry concerns the Round 1 archive.

### Reproducing

From the repository root, run `make -C hash-31 exploit`. The witness uses only the two official archived hash libraries for its verdict and prints `CONFIRMED hash-31-1`. `make -C hash-31 exploit-all` runs the same check for all six same-width pairs with hard-coded values of D, each computed with one call of the archived permutation; its verdict uses only the six official libraries.

## hash-31-2: Message modification gives a conditional 2^288 collision estimate

Severity: Critical
Status: Lead
Layer: Design
Affected: ZC-DMC-1536-768 and -1024; full-round attacks remain conditional
Discovery: Non-trivial
Exploitation: Conditional 2^288 later-round candidate tests for -768 after affine three-round message modification; no full-round collision
Credit: Qinghe Crypto Group; three-round message-modification extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-29
Original source: [Qinghe Crypto Group's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/UPLLMJ35VZ5K7U2BZ7RHJMVYG2ZSRN2Z/)
Follow-up source: [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/); [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/)

For ZC-1536, the input difference `Delta A_0[0] = 0x1111111111111111` survives the linear layer. At each of its 16 active bit positions, the sequential χ mapping preserves the difference exactly when the two other input bits are `0,1`, a probability of `1/4`; the one-round trail therefore has weight 32. Capacity-only feed-forward leaves this rate difference unchanged, after which a message-block difference can cancel it and merge the states.

The original post's independent-round model gives `2^224`, `2^352`, and `2^384` for 7, 11, and 12 rounds. Further extension: rate-only linear message modification enforces the first three rounds. For ZC-DMC-1536-768, a prefix satisfying 16 capacity conditions and a valid-message collision of the four-round reduced hash were demonstrated from the zero IV; the next block cancels the remaining rate difference. For -1024, the analogous systems are soluble on tested chaining states with 32 capacity conditions imposed, but a prefix reaching one was not constructed. Assuming independent `2^-32` transitions over rounds 4–12 gives about `2^288` accepted pairs needed for a collision. The independence and full-round steps remain open. For the -768 rate, each prefix costs about `2^16` trials and its affine solution space has 153 free bits; all 300 sampled pairs held the first three rounds. Sampling from that space adds only polynomial work per pair, while fresh prefixes supply further spaces. The conditional `2^288` later-round test estimate is therefore below the 384-bit collision target, hence Critical / Lead. No full-round collision was demonstrated.

Follow-up: [Niu, Peyrin, Zhang, and Zhou's issue #36](https://github.com/ngcc-dev/ngcc-harness/issues/36), posted 2026-11-01, supplies reachable first-three-round certificates for the full-schedule -768 and 11-round -512 DM/DMC cases. Its attached verifier reconstructs them and proves at least `2^415` distinct three-round pairs for each -768 certificate. That is enough candidate supply, but its specified sampler uses at most `2^64` three-round proposals per accepted pair in expectation. For that separate sampler, `2^288` accepted pairs could take up to `2^352` proposals in expectation before full-round tests. This does not price the affine message-modification generator above. The issue's 11-round -512 count of `2^255` accepted candidates likewise is not a below-birthday work bound with that sampler. No full-round collision is shown.

### Proposed fixes

The [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/) (2026-11-20) revises the shift offsets in the linear layers of the ZC-1280 and ZC-1536 permutations, which ZC-DMC also uses. The [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/) (2026-12-09) makes the same permutation changes in ZC-DMC. The revision was not evaluated; this entry concerns the Round 1 archive.

### Reproducing

```sh
python3 security/zc_iterative_differential.py
```

The certificate exhausts the three-bit χ inputs and checks both reported masks against the linear rotations: the 16-active-position mask used above has weight 32 per round, while the all-ones mask used for the reported ZC-1280 reduced-round trail has 64 active positions and weight 128 per round. It then prints the unresolved multi-round limitation.

Run `python3 security/zc_message_modification.py` for the extension's rate-only systems and a replay of the reduced-round collision against the submitted permutation. The witness does not rerun the long search. Its reduced permutation uses the reference code's last-four-round constants, not the first four rounds of the full schedule.

## hash-31-3: An 8-column iterative trail gives an estimated 2^125 collision

Severity: Critical
Status: Lead
Layer: Design
Affected: ZC-DMC-1536-512 and -768
Discovery: Non-trivial
Exploitation: Estimated 2^125.1 (-512) and 2^129 (-768) work, conditional on independence over ten probabilistic rounds; collisions executed for three and four rounds only
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-31
Follow-up source: [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/); [OceanWay University's seven-round collisions](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/KHX6YVI3UC32VI7TWT6E6CBTF7U4C3KW/); [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/)

Fix a bit position `z` and let `D` have plane 0 active on the odd lanes and plane 2 active on the even lanes, all at `z`. The plane-2 ρ offset `(5, 0)` has no z-rotation, so after the first ρ the active bits share columns, θ sees zero column parity, and the second ρ maps the even lanes back onto themselves: the linear layer fixes `D` exactly. Each active χ column keeps its difference with probability 1/4; consecutive rounds are correlated, and the measured rate is 2^-12 per round from every start round.

In the first block, a rate difference on plane 0 at `z` becomes `W` (planes 0 and 2, all lanes) and then `D`. After a prefix fixes 9 (-512) or 13 (-768) capacity bits, message modification makes the first two rounds free, so the block costs about 2^120. The second block cancels the rate part of `D` and follows `D → D` for all twelve rounds; its output difference is rate-only, and a third message block cancels it. Its own 5 or 9 capacity conditions repeat the first block 2^5 or 2^9 times, giving about 2^125.1 and 2^129 against collision targets of 2^256 and 2^384.

The 2^-12 rate was measured for single rounds at every start and for windows of up to four rounds; independence across ten consecutive probabilistic rounds is assumed. No full-round collision was attempted.

[OceanWay University's 2026-11-25 post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/KHX6YVI3UC32VI7TWT6E6CBTF7U4C3KW/) gives one colliding message pair each for ZC-DMC-1536-512 and -768, with every permutation call reduced to its last seven rounds, the convention used above, found by an unpublished method. It targets the Round 1 archive with the zero IV, without the three-bit IV tags announced on 2026-09-23. Both pairs reproduce on the submitted reference code and in the independent model, and their twelve-round digests differ. The messages of each pair differ in two of their rate blocks. Without the method, the pairs do not show that this entry's trail, or its independence assumption, holds over more rounds, so the entry stays a Lead.

### Proposed fixes

The [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/) (2026-11-20) revises the shift offsets in the linear layers of the ZC-1280 and ZC-1536 permutations, which ZC-DMC also uses. The [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/) (2026-12-09) makes the same permutation changes in ZC-DMC. The revision was not evaluated; this entry concerns the Round 1 archive.

### Reproducing

```sh
sh security/zc_column_trail.sh
python3 security/zc_seven_round_collisions.py
```

The first script checks that the reference linear layer fixes the trail patterns at every `z` and measures the one-round rate at each start round. It then finds fresh three-round collisions for ZC-DM and ZC-DMC at -512 and -768 from the zero IV with padding, replays stored four-round -512 collisions, and checks every pair with the independent Python mode model. The full twelve-round digests differ. It uses the reference code's last-R-round convention and runs in about 10 seconds. The second replays the posted seven-round pairs on the submitted reference code, built as submitted and with a seven-round permutation, and in the model; it takes about 3 seconds.

## hash-31-4: Sparse ZC-1280 trail gives a conditional 2^144 collision estimate

Severity: Critical
Status: Lead
Layer: Design
Affected: ZC-DMC-1280-512; the 768- and 1024-bit-output instances are not covered
Discovery: Non-trivial
Exploitation: Conditional 2^144 candidate trials with polynomial generation and storage; no twelve-round collision
Credit: Zhongfeng Niu, Thomas Peyrin, Liu Zhang, and Chunning Zhou
Date: 2026-11-02
Original source: [Niu, Peyrin, Zhang, and Zhou's issue #37](https://github.com/ngcc-dev/ngcc-harness/issues/37)
Follow-up source: [CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/NVJUXBKSSV4OQU7AZCYH5TGLLUUHH4FR/); [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/); [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/)

The ZC-1280-512 state has a 704-bit rate. The reported difference occupies eight distinct χ columns wholly in that rate and is fixed by the submitted linear layer. Each column requires two bit conditions for the difference to persist, giving an exact one-round rate of `2^-16` on a uniform state. A common legal prefix from the zero IV fixes eight capacity conditions; the next message block selects the rate bits. An exact affine construction then enforces the first three rounds, leaving a 274-dimensional family, or `2^273` distinct unordered message pairs. Sampling it costs polynomial work per pair.

ZC-DMC feeds back only capacity bits. After twelve successful rounds, the two chaining states still differ by the rate-only difference. A later message-block difference cancels it and merges the states; identical padding then gives a full-digest collision. If each of the nine remaining rounds independently passes its 16-bit condition with conditional probability `2^-16` on the constructed family, the expected cost is `2^144` candidates, below the `2^256` digest birthday bound. That tail probability has not been established for this generated distribution; the estimate is therefore a Lead, not a completed full-round attack. The attachment demonstrates a valid four-round collision and confirms that the same messages have different twelve-round digests.

### Proposed fixes

The [ZC-DM team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/FD53WOZRD7B4DESDOW563QRPKPC4O6NC/) (2026-11-20) revises the shift offsets in the linear layers of the ZC-1280 and ZC-1536 permutations, which ZC-DMC also uses. The [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/) (2026-12-09) makes the same permutation changes in ZC-DMC. The revision was not evaluated; this entry concerns the Round 1 archive.

### Reproducing

```sh
python3 security/zc1280_issue37.py
```

The hash-pinned attachment verifier checks the entire three-round affine family and the reduced-round collision, including the later-block merge and padding. The wrapper compares both saved messages' full twelve-round digests against the submitted native C hash. These checks establish the opening and reduced example, not the remaining-round probability or a full-round collision.

## hash-31-5: Six round constants are applied in a different order from Table 1.1

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six ZC-DMC instances (ZC-1280 and ZC-1536 at 512, 768 and 1024 bits); reference implementation and the shared permutation headers
Discovery: Moderate
Exploitation: An implementation that follows the specification computes a different function and reproduces none of the KATs; the twelve constants stay distinct, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-11-19
Follow-up source: [Yang et al.'s formal verification report, finding 4](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7RGEIZ5TI5BTESVHWRVJMTQHX5CMYUB5/attachment/4/FormalVerificationReportonNGCCHashCandidates.pdf); [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/)

Table 1.1 (physical p. 9) lists the twelve round constants, and ι XORs c_i into A0[0] in round i = −11, …, 0 (Algorithms 1 and 2, Figure 1.3). The shared permutation headers (`lib/low/ZuD-1280/ZuD1280.h:25–36`, `ZuD-1536/ZuD1536.h:25–36`) define `rc8, rc7, rc6` = 0x120, 0x14, 0x60 and `rc4, rc3, rc2` = 0x380, 0xF0, 0x1A0, and the permutation applies `rc12` down to `rc1`. So c_−7, c_−6, c_−5 and c_−3, c_−2, c_−1 are each rotated by one position against the table's 0x60, 0x120, 0x14 and 0xF0, 0x1A0, 0x380; the other six constants agree.

As shipped, every instance reproduces all 4,097 KAT_2_12 vectors. With only those six definitions put in the Table 1.1 order, every instance reproduces none.

The [ZC-DMC team's v1.1 notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WQQOEYRIFH64YAY7TQCM3NUBMNZGV53D/) (2026-12-09) corrects Table 1.1 to the order the implementation uses; the implementation is unchanged.

### Reproducing

```sh
sh hash-31/reproduce_spec_mismatch.sh
```

The witness regenerates each KAT_2_12 file with the shipped NGCC generator and uses it only if its canonical SHA-256 equals the official file's entry in `hash-31/kat.sha256`.

## hash-31-6: Section 3.5.2 misstates ZC-1536's inverse algebraic degree as 3^r instead of 2^r, overstating full-round zero-sum complexity

Severity: Low
Status: Confirmed
Layer: Design
Affected: ZC-DMC-1536-512, -768 and -1024 specification §3.5.2 (physical/printed p. 25) and the underlying 12-round ZC-1536 permutation (plain, 32bit, AVX2 C/.S backends); ZC-1280's naive 5+7 bound in §3.5.2 uses the right 3^5 inverse degree but is also lowered by the CP-kernel construction
Discovery: Non-trivial
Exploitation: Permutation-level zero-sum distinguisher only (no hash collision, preimage, or second-preimage break); full 12-round ZC-1536 zero-sum complexity drops from §3.5.2's stated 2^242.74 backward-only (2^244 full) to 2^64 backward-only (2^65 full) with a naive 6+6 split and 2^32 backward-only (2^33 full) with a CP-kernel linear-middle split (and 2^80.74 backward-only / 2^82 full for 12-round ZC-1280)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (CP-kernel linear-middle bounds and normalization analysis established during audit verification)
Date: 2026-12-28
Original source: [GitHub issue #511](https://github.com/ngcc-dev/ngcc-harness/issues/511)

Section 3.5.2 of `hash-31-spec.pdf` (physical/printed p. 25) derives a full 12-round zero-sum distinguisher for `ZC-1280` by fixing `1280 − 244 = 1036` bits after 5 rounds so that the 5-round inverse has algebraic degree at most `3^5 = 243` and the 7-round forward direction at most `2^7 = 128`, costing `O(2^244)` evaluations of the 5-round inverse, which it normalizes to `2^244 × 5/12 ≈ 2^242.74` full permutation calls. It then claims verbatim: *"An identical argument applies to `ZC-1536`, yielding a full-round zero-sum distinguisher of the same normalized complexity `2^242.74` permutation calls."*

That claim applies `ZC-1280`'s 5-bit `χ_5` inverse degree (`3`) to `ZC-1536`, whereas §1.1.2 (p. 8) and Figure 1.3 Algorithm 2 (p. 11) define `ZC-1536` with the 3-bit column nonlinear layer `χ_3` (`y_i = x_i ⊕ (¬x_{i+1} ∧ x_{i+2})`, `i mod 3`). In the submitted reference code (`ZC-DMC/Implementations/lib/low/ZuD-1536/plain/ZuD1536-plain.c:219–243`, core `:227–229`), the in-place sequential `χ_3` equals the parallel specification formula on all 8 inputs, realizes the lookup table `[0, 3, 6, 1, 5, 4, 2, 7]`, and is a **quadratic involution** (`χ_3^{-1} = χ_3`, ANF degrees `fwd_deg = [2, 2, 2]`, `inv_deg = [2, 2, 2]`). By contrast, `ZC-1280`'s 5-bit `χ_5` (`lib/low/ZuD-1280/plain/ZuD1280-plain.c:207–228`, core `:217–221`) is non-involutive with `fwd_deg = [2, 2, 2, 2, 2]` and `inv_deg = [3, 3, 3, 3, 3]`. All submitted backends (`plain`, `32bit`, `AVX2` C and `.S`) implement the identical 12-round permutations (`256/256` random states match) and are byte-identical across `hash-30`, `hash-31`, and `hash-32`. Because round constants add degree-0 affine terms only, these degree bounds hold identically regardless of the Table 1.1 constant-order discrepancy (`hash-31-5`).

Accounting for `χ_3`'s quadratic inverse (and separating §3.5.2's backward-only normalization `2^dim × r_b / 12` for generating the input set `S` from full input-plus-output evaluation cost `2^dim × (r_b + r_f) / 12 = 2^dim`):

- **Keeping the 5b+7f split (`ZC-1536`):** backward degree `<= 2^5 = 32` and forward degree `<= 2^7 = 128` yield `dim = 129`, costing `2^129` full calls (`2^129 × 5/12 ≈ 2^127.74` backward-only).
- **Naive balanced 6b+6f split (`ZC-1536`):** symmetric quadratic degrees cap both 6-round halves at `2^6 = 64`, giving a deterministic full 12-round zero-sum at `dim = 65` (`2^65` full calls / `2^64` backward-only).
- **CP-kernel linear-middle 6b+6f split (`ZC-1536`, audit extension):** placing the middle state `W` between `ρ_1` and `θ` of round 6 and varying `W_0[x] = W_2[x]` on the even lanes `x ∈ {0, 2, 4, 6}` (256 free bits, with `W_1` and odd lanes fixed) leaves column parity constant (so `θ` adds a constant) and places active bits in disjoint columns (even vs. odd `x`) at both `χ_6^{-1}` (via `ρ_1^{-1}`) and `χ_7` (via `ρ_2`), making both `χ_6^{-1}` and `χ_7` affine (degree 1). Both 6-round halves therefore have algebraic degree at most `2^5 = 32`, lowering deterministic full 12-round `ZC-1536` zero-sum complexity to `dim = 33` (`2^33` full calls / `2^32` backward-only — over 210 bits below §3.5.2's `2^242.74`).
- **Analogous CP-kernel 5b+7f split (`ZC-1280`):** placing `W` between `ρ_1` and `θ` of round 5 and varying `W_0[x] = W_1[x]` on even lanes `x ∈ {0, 2}` (128 free bits) makes both `χ_5^{-1}` and `χ_6` affine, capping the two halves at `3^4 = 81` and `2^6 = 64` and lowering deterministic full 12-round `ZC-1280` zero-sum complexity from `dim = 244` (`2^244` full / `2^242.74` backward-only) to `dim = 82` (`2^82` full / `2^80.74` backward-only).

Reduced-round runtime tests (8r and 10r) against unmodified `ZuD1536-plain.c` and `ZuD1280-plain.c` (alongside `256/256` full 12-round inverse consistency checks; full 12-round zero-sum enumerations at `2^33` and `2^82` were not executed) support the analytical full-round bounds: on 8 rounds (`4b+4f` via `Permute_Nrounds(·, 8)`), `ZC-1536` at `dim = 17` gives `nz_in = 0/24`, `nz_out = 0/24` vs. tight control `dim = 16` (`nz_in = 16/24`, `nz_out = 0/24`) and `ZC-1280` control `dim = 17` (`nz_in = 20/20`, `nz_out = 0/20`, isolating `χ_5`'s cubic inverse); on 10 rounds (`5b+5f` via `ZuD1536_plain_Permute_Nrounds(·, 10)`), the `ZC-1536` CP-kernel construction at `dim = 17` gives `nz_in = 0/24`, `nz_out = 0/24` across `3/3` random seeds vs. tight control `dim = 16` (`nz_in = 24/24`, `nz_out = 0/24` across `3/3` seeds); and on 8 rounds (`3b+5f` via `ZuD1280_plain_Permute_Nrounds(·, 8)`), the `ZC-1280` CP-kernel construction at `dim = 17` gives `nz_in = 0/20`, `nz_out = 0/20` vs. `dim = 16` (`nz_in = 0/20`, `nz_out = 20/20`).

This is a permutation-level zero-sum distinguisher and specification analysis defect only; it does not by itself yield a collision, preimage, or second-preimage attack on ZC-DMC.

Fix: Correct Section 3.5.2 to reflect `ZC-1536`'s quadratic involutive 3-bit `χ_3` (inverse degree `2^r` rather than `3^r`), distinguish full input-plus-output cost from backward-only normalized cost, and report the CP-kernel linear-middle zero-sum complexities for both `ZC-1536` (`2^33` full / `2^32` backward-only) and `ZC-1280` (`2^82` full / `2^80.74` backward-only) — or increase the permutation round count if a higher zero-sum margin is desired.

### Reproducing

```sh
sh hash-31/reproduce_zc1536_inverse_degree.sh
```

The standalone witness compiles unmodified `ZuD1536-plain.c`, `ZuD1280-plain.c`, `ZuD1536-32bit.c`, and `ZuD1280-32bit.c` (plus `AVX2.c` and `AVX2.S` when supported by the host) in a temporary directory, extracts `χ_3` and `χ_5` directly from 1-round `Permute_Nrounds` to verify ANF degrees and involution properties, checks `256/256` 12-round inverse consistency and backend equivalence, and executes the live 8-round (`4b+4f`), 10-round (`5b+5f` CP-kernel, 3 seeds), and `ZC-1280` 8-round (`3b+5f` CP-kernel) zero-sum tests alongside their tight `dim = 16` and `ZC-1280` controls. It takes about 3 seconds.
