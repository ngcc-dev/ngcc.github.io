<!-- synchronized report: hash-19/report.md -->
Candidate: MoFang Hash Function
Family: Symmetric (block-cipher-based)
Archive: [MoFang.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/MoFang.zip) (SHA-256: `dfdd7dd54361fb09e6d0bc47ae6245a9f992f284c56b04ff55d528e2339c9acc`)

## hash-19-1: Round-key cancellation gives deterministic full-round collisions

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All six MoFang hash and XOF instances
Discovery: Moderate
Exploitation: Trivial
Credit: Tsinghua Hash Lab <cuihr26@mails.tsinghua.edu.cn>
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IK33PEQPGZ4WVC4EZPOPK62ITTYN37ZD/)
Follow-up source: [MoFang team's revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MKUGDOEMKQFY4M7UWJT5EF5AMOCUKITQ/); [Zhang and Liu's ePrint 2026/2886](https://eprint.iacr.org/2026/2886)

MoFang uses the two 576-bit halves of each message block as cipher keys. Both key schedules move words 5 and 7 identically, never apply the S-box to them, and rotate them only by odd amounts. Applying the same two-periodic XOR difference to the corresponding words in both halves therefore cancels from every combined round key, for every chaining value and all 16 rounds.

As a concrete collision, let `M` be 120 zero bytes and let `M'` set bytes 40--47 and 112--119 to `ff`. MoFang-512 maps both to `ebbc07cddba0f381917c62cf0954fd63eb3e162065f61b14baef1a8d09982e5fbbd9f6ce5aac1e7d36d979126e11358c0635f4a8d2bda29e037ed733e1a9aca4`; the same pair collides in every other submitted instance. Because the cancellation is independent of the base key, it also supplies a same-length second preimage for every message of at least 960 bits. Independent differences in words 5 and 7 give 16 equivalent choices per complete message block and multicollisions across blocks.

Further analysis: [Yufei Yuan et al., *Structural Analysis of Seven Hash Functions Submitted to the NGCC*](https://eprint.iacr.org/archive/2026/2152/20260923:103749), Section 3 (2026-09-23), proves the cancellation for the fixed-output and XOF variants.

The frozen Round 1 archive above remains the target of this finding.

### Proposed fixes

The [MoFang team's revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MKUGDOEMKQFY4M7UWJT5EF5AMOCUKITQ/) proposes making the later block's S-box consume the second row rather than the first, regenerating the implementations and KATs, and correcting an Algorithm 4 assignment typo. This section records the proposal without evaluating it.

Zhang Zhihong and Liu Fengyaxuan's [ePrint 2026/2886](https://eprint.iacr.org/2026/2886) (received 2026-11-13) reports that the revised reference implementation keeps the per-round key cancellation, and gives explicit collisions for all six revised variants. The relocated S-box now receives the second half's word-5 difference, so cancellation depends on that half's values. When its words other than 0, 5 and 7 are zero, the difference passes the S-box unchanged, and every input has 16 round-key-equivalent inputs for any common chaining value; outside that domain, classes have at most four. Its colliding 144-byte message pair and digests were checked against the reference C code at commit `bfdc6a89` of the submitters' GitHub repository. The results concern that code rather than the revised specification, whose Algorithm 3 writes the row-1 S-box output into row 0. This entry records the claim without evaluating it.

### Reproducing

The local witness checks the published pair and a nonzero-base second preimage against all six submitted libraries:

```sh
make -C hash-19 reproduce
```

## hash-19-2: Short-message outputs of MoFang-768 and MoFang-1024 are public byte permutations

Severity: Medium
Status: Confirmed
Layer: Design
Affected: MoFang-768 and MoFang-1024 specification; reference and optimized implementations
Discovery: Moderate
Exploitation: Trivial; for every message of at most 1151 bits, one digest determines 96 bytes of the other; no collision or preimage on a single profile
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

MoFang-768 and MoFang-1024 both use the Hirose double-block-length compression function `CF(L, R, M)`, whose second cipher call encrypts `L ⊕ 1` under the same key `R ∥ M` as the first call on `L` (Algorithm 6, lines 1-5, physical PDF page 18). The instances differ only in their domain values in the last four bits of `L`, `1010` and `1011` (§2.6 and Table 7, page 16; Algorithm 6, lines 7 and 9). Both start with `R = 0`. In the submitted code these are `in_g[2][2] = 10` and `11` (reference `MoFang-768/CryptHash_AlgorithmInstance.c:264` and `MoFang-1024/CryptHash_AlgorithmInstance.c:263`; optimized `:279` and `:278`). The two domain values therefore differ in exactly the bit that the Hirose construction flips between its branches.

A message of at most 1151 bits pads to a single 1152-bit block, so only the final call `CF(L ⊕ 2, R, M_1)` is made (Algorithm 6, line 15). The two instances make the same two cipher calls in the opposite order, so their output halves `L'` and `R'` are swapped. The 768-bit digest keeps the first 48 bytes of each half (line 16). Hence

`MoFang-768(M) = MoFang-1024(M)[64:112] ∥ MoFang-1024(M)[0:48]`.

For longer messages the first block leaves the two chaining states swapped, so the second block uses different keys (`R ∥ M_2`) and the relation stops.

The two named functions are therefore not independent on short inputs, although the specification claims that MDPH achieves optimal indifferentiability from a random oracle (§3, page 20). This is a cross-profile relation of the kind a domain separation is meant to rule out. MoFang-768-XOF uses `1111` and is not related in this way. The relation does not by itself give a collision, preimage or second preimage on one profile.

### Reproducing

```sh
python3 hash-19/reproduce_768_1024_relation.py
```

The script checks the identity through the submitted libraries for every length from 0 to 1151 bits on random and all-zero messages. It requires zero hits from 1152 to 1399 bits and no relation for the MoFang-768-XOF control, and checks the four cited domain constants in the source. It runs in under one second.

## hash-19-3: Fixed-output wrappers ignore the requested digest length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MoFang-256, -512, -768 and -1024; reference and optimized implementations
Discovery: Trivial
Exploitation: A caller that sizes the output buffer from a shorter requested length receives a write beyond it; no secret disclosure or cryptographic break shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported by LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Follow-up source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/5TTUBC7JEUGTBRABYD53LMM7SHGF664T/), posted after this entry was published

`hash_MDP` and `hash_MDPH` take the requested output length but never read it (reference signatures at `:201`, `:237` and `:236` for the 256/512, 768 and 1024 sources), so `CryptHash` returns 0 and always writes the full 32-, 64-, 96- or 128-byte digest. All eight fixed-output builds do this for 8- and 256-bit requests. The XOF builds honour the requested length.

Fix: return an error unless `digest_len_bits` equals the instance's digest length.

### Reproducing

```sh
sh hash-19/reproduce_digest_length.sh
```

The driver never writes out of bounds itself; it measures the write extent inside a larger buffer.

## hash-19-4: The key expansion applies the specified block transpositions in exchanged positions

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MoFang-256, -512, -768 and -1024 and the two XOFs; reference implementation (run on MoFang-256 and -768)
Discovery: Moderate
Exploitation: An implementation that follows the printed key expansion computes a different function and reproduces none of the KATs; no security consequence identified
Credit: Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-11-19
Original source: [Yang et al.'s formal verification report, finding 1](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7RGEIZ5TI5BTESVHWRVJMTQHX5CMYUB5/attachment/4/FormalVerificationReportonNGCCHashCandidates.pdf)
Follow-up source: [MoFang team's revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MKUGDOEMKQFY4M7UWJT5EF5AMOCUKITQ/); [Yang et al.'s revised CryptVerify report, item cv-e5bcab1b34](https://cryptverify-ngcc.github.io/)

Figure 5 (§2.4, physical p. 9) numbers each message word (x, y) with x the column and y the row, the convention under which the code's rotation tables equal Tables 3 and 6. In that convention Algorithm 3 (§2.4.4, p. 14) transposes the first block with C[x,y] = B[y, 2x+y] (line 7) and the second with C[x,y] = B[x+2y, x] (line 18). The reference `MessageExpansion1`, which stores word (x, y) as `key[y][x]`, does the opposite: the first block uses `key0[j][(j+2*i)%3]` (`CryptHash_AlgorithmInstance.c:138`, B[x+2y, x]) and the second `key1[(i+2*j)%3][i]` (`:150`, B[y, 2x+y]). Algorithm 4 (p. 15, lines 4, 12 and 23) for MoFang-768 and -1024 is exchanged the same way on all three blocks. Line 23 of Algorithm 4 also assigns `B[x, y] ← A[y, 2x + y]`, which discards the S-box output of lines 18–20 and leaves line 26 rotating the second block's `C`, whereas the code transposes the third block's own words; the [MoFang team's revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MKUGDOEMKQFY4M7UWJT5EF5AMOCUKITQ/) (2026-09-29) corrects the line to `C[x, y] ← B[y, 2x + y]` as a typographical error. The two maps are inverse permutations, and the code's choice fits the printed formulas only if B[x,y] is read as row x, column y, contrary to Figure 5; Table 5 (p. 13) fits either reading.

The shipped MoFang-256 and -768 reproduce all 4,097 KAT_2_12 vectors. With only the transposition expressions changed to the printed formulas in the Figure 5 convention, they reproduce none.

### Reproducing

```sh
sh hash-19/reproduce_spec_mismatch.sh
```

The witness regenerates each KAT_2_12 file with the shipped NGCC generator and uses it only if its canonical SHA-256 equals the official file's entry in `hash-19/kat.sha256`.

## hash-19-5: MoFang-768-XOF output lengths other than 768 bits do not follow Algorithm 6

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MoFang-768-XOF for requested lengths other than 768 bits; reference and optimized implementations; specification Algorithm 6, lines 16–22
Discovery: Moderate
Exploitation: A request for more than 768 bits returns output that differs from Algorithm 6 from bit 768 onward, and a shorter request returns the first ℓ bits of L, then R, instead of ℓ/2 bits of each half; Algorithm 6 itself returns the requested length only for multiples of 768 and leaves odd lengths undefined; the 768-bit KATs are unaffected; no security consequence identified
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance; comparison with the code by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to requests shorter than 768 bits by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/hash-function/hash-19_MoFang-Hash-Function)
Follow-up source: [Yang et al.'s revised CryptVerify report, item cv-d580cf8103](https://cryptverify-ngcc.github.io/)

Algorithm 6 (physical p. 18) extends MoFang-768-XOF beyond 768 bits by repeating `(L, R) ← CF(L ⊕ 2_n, R, 0)` (line 20) and appending `MSB_t(L) ‖ MSB_t(R)`. Here `t` is 384, except in the last of `λ = ⌊ℓ/768⌋` iterations, where `t = ℓ mod 384` (lines 18–22). Each iteration appends `2t` bits. For `ℓ = 768λ + r` the algorithm returns `768λ + 2(r mod 384)` bits, which equals `ℓ` only when `r = 0`. For `ℓ = 1000` it returns 1,232 bits.

The submitted code returns exactly `⌈ℓ/8⌉` bytes. It emits 96-byte blocks, 48 bytes of L followed by 48 bytes of R, and cuts the last block at the requested length (`MoFang-768-XOF/CryptHash_AlgorithmInstance.c:292–321`). A partial last block therefore comes from L first, not from equal parts of L and R. Before each further compression the code XORs the constant 2 into `in_h`, the R half (`:297`), while line 20 and the code's own absorbing loop (`:267`) apply it to L. The optimized source does the same (`:312`).

With the reference source built unchanged, a 1,000-bit request for "abc" writes 125 bytes, equal to the first 125 bytes of a 1,536-bit request. Moving the constant at line 297 to the L half, as line 20 specifies, changes the 1,536-bit output from byte 96 onward and leaves the first 96 bytes unchanged.

Extended on 2026-12-12: for ℓ < 768, Algorithm 6 keeps the XOF domain 1111 (lines 10–11), skips the loop and returns MSB_{ℓ/2}(L) ‖ MSB_{ℓ/2}(R) (line 16); for odd ℓ the split is undefined. The code returns the first ⌈ℓ/8⌉ bytes of its L-then-R stream, so ℓ ≤ 384 comes from L alone. Built unchanged, a 256-bit request for "abc" returns the first 32 bytes of the 768-bit output, where line 16 gives bytes 0–15 and 48–63; 512- and 640-bit requests differ likewise, while the 768-bit output reproduces the KATs.

The instance's digest length is 768 bits, so the submitted KATs do not exercise the continuation, and the call does not require an XOF. The reporters identified the output-length error of Algorithm 6.

### Reproducing

```sh
pdftotext -f 18 -l 18 -layout hash-19/hash-19-spec.pdf - | grep -n "mod 384\|CF(L ⊕ 2n , R, 0)"
sed -n '292,321p' "hash-19/MoFang/Implementations/Reference_Implementation/MoFang-768-XOF/CryptHash_AlgorithmInstance.c"
sh hash-19/reproduce_xof_short_output.sh
```

The first two commands are a source witness. The script regenerates KAT_2_12 with the submitted generator, checks it against `hash-19/kat.sha256`, and compares 256-, 512- and 640-bit requests with line 16 of Algorithm 6 (under a second).

## hash-19-6: Rotations by zero shift by 64, giving wrong digests that expose message words in Clang builds

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: MoFang-256, -512, -768, -1024, -256-XOF and -768-XOF reference implementations and the scalar MoFang-256, -512 and -256-XOF optimized implementations, built by Clang 21.1.8 at `-O2` or above, and by Apple Clang 21.0.0 on ARM64 as reported; GCC 15 builds and the SSE2 optimized trees are not affected; other compiler versions were not tested
Discovery: Moderate
Exploitation: Clang 21.1.8 builds of the nine scalar trees return wrong digests; in the three scalar optimized trees, 64 (MoFang-256, -256-XOF) or 192 (MoFang-512) digest bits are XORs of words of the last message block
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; message-word analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #43](https://github.com/ngcc-dev/ngcc-harness/issues/43)
Follow-up source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/Z4YT5OVB72XTGRXISXTL22JTXJYA7VFK/)

`rotl(x, shift)` returns `(x << shift) | (x >> (64 - shift))`, at reference `CryptHash_AlgorithmInstance.c:54` for MoFang-256 and -512 and optimized `:59–60`; the other scalar sources are the same. The rotation tables contain zeros: `rhoy0[0][0]`, `rhoy1[0][0]`, `rhok[0][1][1]` and `rhok[1][2][0]` (reference MoFang-512 `:19–44`). ShiftRows and the key expansion (`:121,128,143,156`) therefore shift a 64-bit word by 64 in every round, which is undefined in C.

Clang 21.1.8 at `-O2`, with the harness defaults, and with the ICCS guide's performance flags fails to reproduce the KAT_2_12 vectors in all nine scalar trees. GCC 15, and Clang at `-O0` and `-O1`, reproduce them. The SSE2 trees use `_mm_srli_epi64`, which defines a shift by 64. In Clang builds of the optimized MoFang-256, -512 and -256-XOF, the rounds no longer reach the zero-rotation words. Digest words 0, 4 and 6 (those in the digest) then equal word w XOR word w + 9 of the last padded 1152-bit block, whatever the earlier blocks. This held in 192 of 192 one-block checks and 600 of 600 multi-block checks for MoFang-512. The digest thus reveals message bits, and only 320 of MoFang-512's digest bits depend on earlier blocks (192 of MoFang-256's). A generic collision search on those bits would cost about 2^160 (2^96); it was not run. Masking both shift counts with `& 63` restores the vectors. A follow-up report finds that Apple Clang 21.0.0 at `-O2` and `-O3` on ARM64 fails the same nine trees. x86-64 Clang 21.1.8 reproduces every empty-message digest prefix it quotes.

Fix: mask the shift counts in `rotl`, or special-case a zero rotation.

### Reproducing

```sh
sh hash-19/reproduce_rotate_zero.sh
```

The witness needs an x86-64 Clang. For all twelve trees it builds with GCC and with Clang `-O2`, generates KAT_2_12 files with the submitted generator, compares them with `kat.sha256`, and tests the digest-word relation. The SSE2 trees and masked-`rotl` copies are the controls. It takes about 20 seconds.

## hash-19-7: Declared lengths within 1,152 bits of 2^64 wrap the padded-buffer size

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six MoFang reference and six optimized implementations
Discovery: Trivial
Exploitation: AddressSanitizer reports a memcpy of about 2^61 bytes into a zero-byte allocation only when the caller declares a message of at least 2^64 − 1152 bits that it does not supply; such a message cannot be held in memory
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #136](https://github.com/ngcc-dev/ngcc-harness/issues/136)

`hash_MDP` computes `padded_input_len_bits = ((input_len_bits + 1152) / 1152) * 1152`, allocates a buffer of that many bits (in bytes) and copies `input_len_bits / 8` message bytes into it (reference `MoFang-512/CryptHash_AlgorithmInstance.c:202,204,211`; the same in the other eleven trees). For declared lengths from 2^64 − 1152 to 2^64 − 1 bits the sum wraps to zero, `malloc(0)` returns a pointer that passes the `NULL` check, and `memcpy` writes about 2^61 bytes into it. One bit length lower, the 2^61-byte allocation fails and the call returns −1. The call requires messages of up to 2^64 − 1 bits, but such a message cannot be held in memory, so only a caller that declares a length it does not supply reaches this.

Fix: Return an error when `input_len_bits > UINT64_MAX − 1152`, or compute the block count as `input_len_bits / 1152 + 1`.

### Reproducing

```sh
sh hash-19/reproduce_length_wrap.sh
```

The witness builds all twelve trees with AddressSanitizer, passes a 4 KiB buffer with declared lengths 2^64 − 1152 bits (the memcpy must write past a 1-byte region) and 2^64 − 1153 bits (must return −1), and takes about five seconds.

## hash-19-8: MoFang-256-XOF keys each further output block with the last message block instead of the zero block of Algorithm 5

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MoFang-256-XOF for requested lengths above 256 bits; reference and optimized implementations; specification Algorithm 5, line 16
Discovery: Moderate
Exploitation: A request for more than 256 bits returns output that differs from Algorithm 5 from bit 256 onward; the 256-bit KATs are unaffected; no security consequence identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-12-12
Follow-up source: [Yang et al.'s revised CryptVerify report, item cv-42b655d883](https://cryptverify-ngcc.github.io/) ([announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/OROKGTVREGTRN7RVWQLZLRY6TYLDLNGV/))

Algorithm 5 (physical p. 17) extends MoFang-256-XOF beyond 256 bits by repeating `I ← CF(I ⊕ 1_n, 0)` (line 16), which compresses a zero message block, and appending `MSB_t(I)`. The reference code keeps the key array `K` of the absorbing loop (`MoFang-256-XOF/CryptHash_AlgorithmInstance.c:221–241`). It then calls `MoFang_BC_1_DM(state, K)` again for each further block (`:249–253`), so every continuation is keyed by the last padded message block. The optimized source clears `K` only inside the absorbing loop (`:236`) and does the same (`:260`).

Two builds of the reference source were compared: unchanged, and with `K` cleared before the output loop. On 768-bit requests for "abc" and for the empty message they agree in the first 256 bits and differ in bits 256 to 767. A 768-bit request is used because Algorithm 5 selects the MoFang-512 domain when ℓ = 512 (lines 3–4). The instance's digest length is 256 bits, so the submitted KATs do not exercise the continuation, and the call does not require an XOF.

Fix: Clear `K` before the output loop in both sources, so that each continuation compresses a zero block.

### Reproducing

```sh
sh hash-19/reproduce_xof256_continuation.sh
```

The script builds the reference source as shipped and with `K` cleared, and compares their 768-bit outputs. It takes under a second.

## hash-19-9: XOF output requests near 2^31 bits return success without output

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MoFang-256-XOF and MoFang-768-XOF reference and optimized implementations (all four XOF trees, under harness flags `-fwrapv` and at `-O0`, GCC 15 and Clang 21; GCC 15 `-O2`/`-O3` without `-fwrapv` still returns 0 with 0 bytes at `INT_MAX` and truncates MoFang-256-XOF at `INT_MAX − 254`); the eight fixed-length builds ignore `digest_len_bits` (`hash-19-3`)
Discovery: Trivial
Exploitation: A request for one of the top 255 (MoFang-256-XOF) or 767 (MoFang-768-XOF) positive `int` output lengths, about 256 MiB of output, returns 0 and leaves the output buffer untouched
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #336](https://github.com/ngcc-dev/ngcc-harness/issues/336)

The XOF `CryptHash` forwards `digest_len_bits` to `hash_MDP` (`MoFang-256-XOF`) or `hash_MDPH` (`MoFang-768-XOF`), which compute `output_blocks` and `output_len_bytes` in signed 32-bit `int`: `(output_len_bits + 255) / 256` and `(output_len_bits + 7) / 8` in `MoFang-256-XOF` (reference `CryptHash_AlgorithmInstance.c:246–249`, optimized `:254–257`), and `(output_len_bits + 767) / 768` and `(output_len_bits + 7) / 8` in `MoFang-768-XOF` (reference `:292–295`, optimized `:307–310`). Every positive request above `INT_MAX − 255` bits (`MoFang-256-XOF`) or `INT_MAX − 767` bits (`MoFang-768-XOF`) overflows the signed addition. The overflow is undefined; in the harness build (`-fwrapv`, GCC 15 and Clang 21) and at `-O0` (GCC 15 and Clang 21), `output_blocks` wraps negative (`-8,388,608` and `-2,796,202`), the output loop does not run, `padded_input` is freed, and `CryptHash` returns `0` without writing to `digest`. The specification defines both XOFs for an arbitrary output length `ℓ` (§2.2 and Table 1, physical p. 5; Algorithms 5 and 6, physical pp. 17–18), and a 256 MiB output buffer is an ordinary allocation.

Hashing `"abc"` into a `0xA5`-filled buffer under harness flags and `-O0`, all four XOF trees returned `0` with `0` bytes changed at `INT_MAX − 254` (`2,147,483,393`) and `INT_MAX` (`2,147,483,647`) bits for `MoFang-256-XOF`, and at `INT_MAX − 766` (`2,147,482,881`) and `INT_MAX` bits for `MoFang-768-XOF`. One bit shorter (`2,147,483,392` and `2,147,482,880` bits), both reference and optimized builds wrote the identical full ~268 MB stream (`267,385,676 / 268,435,424` and `267,387,688 / 268,435,360` non-`0xA5` bytes). Without `-fwrapv`, GCC 15 `-O2` and `-O3` truncated `MoFang-256-XOF` at `INT_MAX − 254` to 32 and 64 bytes and wrote 0 bytes at `INT_MAX` for all four trees (where `output_len_bytes` also overflows), whereas Clang 21 `-O2` without `-fwrapv` widened the arithmetic and wrote the full stream.

Fix: Reject non-positive output lengths and compute `output_blocks` and `output_len_bytes` in `size_t` or `uint64_t` (or reject requests above a supported maximum).

### Reproducing

```sh
sh hash-19/reproduce_xof_int_overflow.sh
NGCC_LONG=1 sh hash-19/reproduce_xof_int_overflow.sh
```

The witness builds all four reference and optimized XOF trees with the harness flags and at `-O0`, requires `rc = 0` with no byte written at the first failing length and at `INT_MAX`, checks a 4,096-bit control, and requires the full stream one bit shorter (`NGCC_LONG=1` adds the ~256 MiB boundary control for `-O0`). It needs about 260 MB of memory and takes about 26 seconds.

## hash-19-10: MoFang-512 and MoFang-256-XOF domain encodings collide under the MDP final-block permutation

Severity: Medium
Status: Confirmed
Layer: Design
Affected: MoFang-512 and MoFang-256-XOF specification (§2.6, Table 7, Algorithm 5); reference and optimized implementations
Discovery: Moderate
Exploitation: Trivial; for every single-block message (0–1,151 bits), MoFang-512(M) exposes 512 of 576 bits of MoFang-256-XOF's block-1 chaining state and MoFang-256-XOF(M, 256) equals 256 bits of MoFang-512's block-1 chaining state; combined with hash-19-8, MoFang-256-XOF(M, 512)[32..63] equals MoFang-512(pad(M) ‖ M)[0..31]; no single-profile collision or preimage shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `hash-19/pseudocode.md` (Discrepancy 2, 2026-09-21); independently reported with runtime witness by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #400](https://github.com/ngcc-dev/ngcc-harness/issues/400)

Section 2.6 (*Domain separation*) and Table 7 (physical p. 16) place a 4-bit domain encoding in the low four bits of the 576-bit IV (`0110` for `MoFang-512` and `0111` for `MoFang-256-XOF`, with the remaining 572 IV bits zero) and explicitly require that *"The domain encoding should be different from the last permutation in MDP construction to avoid losing its functionality."* Algorithm 5 (`MoFang-256/512(M, ℓ)`, physical p. 17) applies the MDP final-block permutation `I ← CF(I ⊕ 1_n, M_s)` (line 11). Both reference and optimized implementations do the same in `hash_MDP`: `state[2][2] = 6` (`MoFang-512/CryptHash_AlgorithmInstance.c`, reference `:225`, optimized `:230`), `state[2][2] = 7` (`MoFang-256-XOF/CryptHash_AlgorithmInstance.c`, reference `:222`, optimized `:230`), and `if (t == blocks - 1) state[2][2] ^= 1;` (reference `:229`/`:226`, optimized `:234`/`:234`).

Because `0110 ⊕ 0001 = 0111` and `0111 ⊕ 0001 = 0110`, the two domain encodings differ in exactly the bit flipped by the MDP final-block permutation. For every single-block message `M` (`0 ≤ |M| ≤ 1,151` bits), the final-block chaining input of `MoFang-512` is bit-for-bit identical to the initial chaining value of `MoFang-256-XOF`, and vice versa:

`MoFang-256-XOF(M, 256) = MSB_256(CF(IV_0110, pad(M)))` and `MoFang-512(M) = MSB_512(CF(IV_0111, pad(M)))`.

Across five single-block test messages (`0`, `1`, `24` (`"abc"`), `576`, and `1,151` bits) in both the reference and optimized implementations (which agree `5/5`), `MoFang-256-XOF(M, 256)` matched `MSB_256` of `MoFang-512`'s block-1 chaining value `5/5` (prefix `d1f467f7e5414fc2b908a91caa512c89` for `"abc"`), and `MoFang-512(M)` matched `MSB_512` of `MoFang-256-XOF`'s block-1 chaining value `5/5` (prefix `69c6a986bec10c2153c5183d90e85c5e` for `"abc"`). Loading the eight public 64-bit words of `MoFang-512(M)` plus only the single truncated 64-bit word `state[2][2]` (`cv_xof[2][2] ^ 1`) and compressing block 2 (`pad("XYZ")`) reproduced unmodified `MoFang-256-XOF(pad(M) ‖ "XYZ", 256)` bit-for-bit on `5/5` cases in both reference and optimized builds. Thus, given a single-block secret-prefix `MoFang-512(K ‖ m)` digest and one `MoFang-256-XOF(pad(K ‖ m) ‖ M_2, 256)` query, only the 64-bit word `state[2][2]` remains unknown; a modeled `2^64` offline search (not executed) would recover the complete 576-bit `MoFang-256-XOF` chaining value and predict arbitrary continuations, below the 128-/256-bit XOF claims (§3, Table 8, p. 20).

In addition, when combined with `hash-19-8` (where `MoFang-256-XOF`'s continuation squeeze reuses `K = pad(M)` rather than `0`), unmodified shipped `CryptHash` exhibits a direct public-API output collision: `MoFang-256-XOF(M, 512)[32..63]` equals `MoFang-512(pad(M) ‖ M)[0..31]` bit-for-bit on `5/5` single-block messages in both reference and optimized builds (prefix `e73900e7e461a3d6b19ba906c83d1b85` for `"abc"`). The core chaining-value collision holds independently of `hash-19-8` under exact Algorithm 5.

As controls, `MoFang-256` (`0101 ⊕ 0001 = 0100`) is disjoint on `5/5` cases, and multi-block messages (`1,152` and `1,200` bits) do not collide (`2/2` disjoint). This finding is distinct from `hash-19-2`, which concerns `MoFang-768` and `MoFang-1024` under Hirose DBL's intra-compression `L ⊕ 1` flip in `hash_MDPH` / Algorithm 6 (whose MDP `⊕ 2` maps `{1010, 1011, 1111}` to disjoint `{1000, 1001, 1101}`). Like `hash-19-2`, it violates cross-profile domain separation and MDP length-extension isolation without by itself yielding a single-profile collision or preimage.

Fix: Assign DM domain encodings whose images under the MDP final-block permutation are disjoint from the domain set (for example, choosing even domain values when `π = ⊕ 1`, or changing `π` to a bit mask outside the domain set such as `⊕ 8`).

### Reproducing

```sh
sh hash-19/reproduce_mdp_domain_collision.sh
```

The witness checks the domain constants and builds clean shared libraries for reference and optimized `MoFang-512`, `MoFang-256-XOF`, and `MoFang-256` (plus a `-Dstatic=` probe library for reference `MoFang_BC_1_DM`), verifying both chaining-value directions, cross-profile length extension, the combined public-API output equality, Ref/Opt agreement, and the `MoFang-256` and multi-block controls in about one second.

## hash-19-11: Sections 2.4.1, 6.2.2, and 7.1.1 print parallel S-box equations defining a non-bijective 6/8 map contradicting Table 2 and all implementations

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification §2.4.1 (normative, p. 10), §6.2.2 (p. 25), and §7.1.1 (p. 28), all MoFang instances; Table 2 and all 12/12 submitted Reference and Optimized C trees implement the bijective sequential S-box
Discovery: Trivial
Exploitation: An implementation following the printed parallel equations in §2.4.1, §6.2.2, or §7.1.1 obtains a non-bijective 6/8 S-box under every uniform bit ordering, contradicting Table 2 and block-cipher invertibility; the submitted code is not affected and no break of the submitted implementations follows from this discrepancy
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `hash-19/pseudocode.md` (Discrepancy 1, 2026-09-21); independently reported by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #518](https://github.com/ngcc-dev/ngcc-harness/issues/518)

Normative §2.4.1 (*Specification of S-box*, `hash-19-spec.pdf`, physical/printed p. 10), §6.2.2 (*Basic Components Properties*, physical/printed p. 25), and §7.1.1 (*S-boxes*, physical/printed p. 28) all print the 3-bit S-box as three parallel equations in the original input bits `(x0, x1, x2)`: `y0 = (x1 ∧ x2) ⊕ x0`, `y1 = (x2 ∧ x0) ⊕ x1`, `y2 = (x0 ∨ x1) ⊕ x2`. In addition, §6.2.2 labels those same parallel equations as the S-box's *"algebraic normal form (ANF)"* while also stating that `x0` is the most significant bit.

Evaluating the printed parallel map yields a non-bijective function of image size `6/8` under every uniform bit-order permutation (`0/6` permutations of `(x0, x1, x2)` are bijective). Under LSB-first ordering (`x0` = LSB), it evaluates to `[0, 5, 6, 7, 4, 3, 3, 0]` (collisions `0, 7 → 0` and `5, 6 → 3`), contradicting Table 2 on p. 10 (`[0, 5, 6, 7, 4, 3, 1, 2]`) at `x = 6` (`3` vs `1`) and `x = 7` (`0` vs `2`). Under MSB-first ordering (`x0` = MSB), it evaluates to `[0, 1, 3, 6, 5, 6, 7, 0]` (collisions `0, 7 → 0` and `3, 5 → 6`).

By contrast, the sequential SEA S-box `y0 = (x1 ∧ x2) ⊕ x0`, `y1 = (y0 ∧ x2) ⊕ x1`, `y2 = (y0 ∨ y1) ⊕ x2` with `x0` = LSB is bijective (`8/8`) and matches Table 2 identically on all eight inputs. Its exact LSB-first GF(2) ANF is `y0 = x0 + x1x2`, `y1 = x1 + x0x2 + x1x2`, `y2 = x0 + x1 + x2 + x0x1` (degree 2; the printed `y1` omits `x1x2`, and `y2` is not expanded to ANF). Evaluating the sequential S-box with `x0` = MSB yields `[0, 1, 3, 4, 5, 6, 7, 2] ≠ Table 2`, confirming that §6.2.2's `x0 = MSB` statement also contradicts Table 2 and the code. All `12/12` submitted C trees — all six Reference `CryptHash_AlgorithmInstance.c` files (`:64–66` in `MoFang-256-XOF`, `:65–67` in `MoFang-256`/`-512`, `:67–69` in `MoFang-768`/`-1024`/`-768-XOF`) and all six Optimized `CryptHash_AlgorithmInstance.c` files (SSE2 `:78–80` in `MoFang-768`/`-1024`/`-768-XOF`, and scalar key-schedule/state sites in `MoFang-256`/`-512`/`-256-XOF`; `Additional_Implementation/` has no source files) — implement the sequential LSB-first S-box matching Table 2.

For historical context, an earlier external report (MechCrypto, ePrint 2026/3050) treated this parallel reading as a collision attack on MoFang; that claim does not affect the submitted implementations, which use the bijective sequential S-box, while the underlying normative specification contradiction is recorded here as a Low design finding (distinct from `hash-19-1`–`hash-19-10`).

Fix: Replace the parallel equations in §2.4.1 (p. 10) and §7.1.1 (p. 28) with the sequential SEA equations `y0 = (x1 ∧ x2) ⊕ x0`, `y1 = (y0 ∧ x2) ⊕ x1`, `y2 = (y0 ∨ y1) ⊕ x2` with `x0` explicitly defined as LSB, and update §6.2.2 (p. 25) to state `x0` is LSB together with the true GF(2) ANF `y0 = x0 + x1x2`, `y1 = x1 + x0x2 + x1x2`, `y2 = x0 + x1 + x2 + x0x1`.

### Reproducing

```sh
python3 -B hash-19/reproduce_sbox_parallel_spec.py
```

The witness evaluates the printed parallel equations of §§2.4.1, 6.2.2, and 7.1.1 under LSB-first, MSB-first, and all six uniform bit permutations (`0/6` bijective, image size `6/8`), verifies the sequential LSB-first control against Table 2 (`8/8`) and the sequential MSB-first mismatch, computes the exact LSB-first GF(2) ANF, and checks all 12 submitted C trees (under 1 second).

## hash-19-12: Greedy active-S-box trails and an estimated 300–400 range are used as lower bounds for full-round security assurance without a valid lower-bound argument

Severity: Medium
Status: Proof gap
Layer: Design
Affected: MoFang specification §6.2.3 (`hash-19-spec.md:776–782`), the 16-round margin discussion at `:786`, and the full-round quantum-collision assurance at `:800`
Discovery: Moderate
Exploitation: None demonstrated. The 9-round 574-active-S-box constructive trail and the estimated 300–400 range do not certify a lower bound on the optimal trail. No sparser trail, distinguisher, or below-generic attack is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #544](https://github.com/ngcc-dev/ngcc-harness/issues/544)

Section 6.2.3 says MILP became impractical beyond three rounds and that greedy search does not guarantee optimality, but then calls its results `meaningful lower bounds`, gives a 574-active-S-box 9-round constructive trail, and estimates an optimal-path lower bound of approximately 300–400. A constructive trail proves `minimum <= A`, not `minimum >= A`, and the 300–400 estimate is not accompanied by a certified lower-bound argument. The later statement that no full-round differential trial beats any of the three generic quantum collision attacks (`:800`) therefore lacks the claimed supporting bound.

`Medium / Proof gap / Design` records the unsupported candidate-specific safety argument, not a demonstrated attack. No High or Critical rating is supported without a sparser trail, distinguisher, or concrete below-target attack.

Fix: Label the constructive trail and 300–400 range as heuristic upper-bound/search evidence only, and withdraw or independently certify the full-round security assurance and any associated probability claim.

### Reproducing

```sh
python3 -B hash-19/reproduce_active_sbox_proof_gap.py
```

The source-audit witness locates the MILP limitation, greedy disclaimer, 574-trail and 300–400 estimates, `meaningful lower bounds` wording, and subsequent full-round assurance. It prints `PROOF-GAP`; it does not claim to exhibit a sparser trail or an attack.
