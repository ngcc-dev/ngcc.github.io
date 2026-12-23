<!-- synchronized report: hash-35/report.md -->
Candidate: Wish
Family: Symmetric (AES-derived sponge hash)
Archive: [Wish.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Wish.zip) (SHA-256: `f878ea89f5b5929c26445a4b1967f21139c74600d5779e4eb5d0bd7f97bea4b5`)

## hash-35-1: Secret-indexed S-box and variable-time field multiplication

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference Wish512 and Wish1024
Discovery: Trivial
Exploitation: Cache or branch side-channel dependent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

Every permutation round reads `S_Box[s[i]]` with an evolving secret state byte (`wish.c:98`). Its 256-byte table spans cache lines. `GF_Mul` also loops until a secret-dependent multiplier becomes zero and branches on each multiplier bit (`:86-91`). This gives both memory-address and control-flow leakage; no full preimage recovery is claimed. See [constant_time.md](../constant-time/hash-35.md).

Constant-time fix (easy, hence Low): use `aesenc`/`vaeseq` as the specification intends, with a `pshufb` or bitsliced AES fallback; `GF_Mul` becomes a fixed eight-step shift and masked-XOR multiplication.

### Reproducing

Inspect `wish.c:86-99` in either reference variant. With multiplier `b=1`, `GF_Mul` executes one iteration; with `b=128`, it executes eight.

## hash-35-2: Unsupported digest lengths corrupt heap memory in the reference implementation

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference Wish512 and Wish1024
Discovery: Trivial
Exploitation: A request for an unsupported digest length writes past a heap allocation, or reads and writes far outside it; the bytes written are zeros, counters and constants, not message data; no control-flow hijack demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported by LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Follow-up source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/3ML3M6J66GFEZSKRHVY2S4C2J3X23S7K/), posted after this entry was published

The reference `CryptHash` passes `digest_len_bits` and twice that value to `Wish_hash` without any check (`CryptHash_AlgorithmInstance.c:18-24`). `Wish_hash` allocates a state of ⌊2d/128⌋ 16-byte lanes and then clears ⌊2d/8⌋ bytes (`wish.c:168-169`). Whenever d is not a multiple of 64 the `memset` runs past the allocation: 66 bytes into a 64-byte block for 264 bits, 125 into 112 for 500, 250 into 240 for 1000.

Other lengths fail differently. Below 64 bits the lane count is zero, so the round constants and block counter are XORed into a zero-byte allocation and one bit is written at `state[num_lanes-1]`, far outside it; an 8-bit request aborts or faults. Lengths below 1024 other than 512 also read the mixing table past the state, so a 256-bit request returns 32 bytes that differ from call to call. A 2048-bit request reads past the table and faults, a zero request divides by zero, and a negative one starts a memset of hundreds of megabytes.

Under AddressSanitizer both reference builds report the heap overflow for 264-, 500- and 1000-bit requests. The supported lengths are unaffected.

Fix: reject every length other than the instance's own before allocating.

### Reproducing

```sh
sh hash-35/reproduce_digest_length.sh
```

The witness needs AddressSanitizer for this part. It also checks `hash-35-3`.

## hash-35-3: Optimized wrappers ignore the requested digest length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Wish512 and Wish1024, x86 performance- and resource-optimized implementations; the ARM wrappers are identical by source
Discovery: Trivial
Exploitation: A caller that sizes the output buffer from a shorter requested length receives a write beyond it; no secret disclosure or cryptographic break shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported by LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Follow-up source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/3ML3M6J66GFEZSKRHVY2S4C2J3X23S7K/), posted after this entry was published

The optimized wrappers discard the parameter with `(void)digest_len_bits;` (`CryptHash_AlgorithmInstance.c:17`), return 0 and always write the full 64- or 128-byte digest. All four x86 builds do this for 8- and 256-bit requests.

Fix: return an error unless `digest_len_bits` equals the instance's digest length.

### Reproducing

```sh
sh hash-35/reproduce_digest_length.sh
```

## hash-35-4: Aligned SSE loads crash the x86 implementations on unaligned buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Wish512 and Wish1024 x86 resource- and performance-optimized implementations built with their Makefile flags; the reference, AVX builds and ARM implementations are not affected
Discovery: Trivial
Exploitation: Valid calls crash: the resource-optimized builds on short messages and on unaligned ones, the performance-optimized builds on messages not aligned to 16 bytes; no memory corruption
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/3JLPLVQZRQWTWUOYIEKX73LE5OVHXMGE/)

All four x86 `wish.c` files define `LOAD(p)` as `_mm_load_si128` (`wish.c:17`), which requires 16-byte alignment, and apply it to the caller's message blocks and to the stack array `padded_block`, which has no alignment attribute (Wish512 `:157–167`, Wish1024 `:181–191`). Built by GCC 15 with the Makefile flags (`-march=x86-64 -maes`, legacy SSE), the resource-optimized builds crashed on an aligned 24-bit message, because `padded_block` was placed at 8 mod 16, and the performance-optimized builds crashed on one- and two-block messages at offsets 1 and 8 while matching the reference on aligned ones. Clang builds with the same flags also crashed on unaligned messages. The API places no alignment requirement on the message; unaligned loads and an aligned `padded_block` avoid both crashes.

### Reproducing

```sh
sh hash-35/reproduce_sse_alignment.sh
```

## hash-35-5: The block-index tweak is encoded little-endian, not big-endian as specified

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Wish512 and Wish1024; reference implementation (the optimized implementations reproduce the same KATs)
Discovery: Moderate
Exploitation: An implementation that follows the specification computes a different digest for every message longer than one block; tweaks stay distinct, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-11-19
Follow-up source: [Yang et al.'s formal verification report, finding 8](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7RGEIZ5TI5BTESVHWRVJMTQHX5CMYUB5/attachment/4/FormalVerificationReportonNGCCHashCandidates.pdf)

Section 3.3.2 (physical p. 6) defines the tweak of block i as τ_i = enc64(i) ‖ 0^64, where enc64 is "the big-endian 64-bit encoding of the block index", and Algorithm 2 line 5 XORs it into the state before every block. The reference `wish.c` (identical in both instances) writes `tweak[b] = (byte)(blk >> (b * 8))` (`:177–179`), which puts the least significant byte first. The two encodings agree only for block 0.

As shipped, both instances reproduce all 4,097 KAT_2_12 vectors. With only that line changed to the big-endian order, every single-block vector still matches and every longer one fails: 512 of 4,097 match for Wish512 and 1,024 for Wish1024.

### Reproducing

```sh
sh hash-35/reproduce_spec_mismatch.sh
```

The witness regenerates each KAT_2_12 file with the shipped NGCC generator and uses it only if its canonical SHA-256 equals the official file's entry in `hash-35/kat.sha256`.

## hash-35-6: Algorithm 2 sets the final-block constant to 1^c, while Section 3.4 and the code use 0^(c−1)1

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification Algorithm 2, Wish512 and Wish1024; all submitted implementations follow Section 3.4
Discovery: Trivial
Exploitation: An implementation written from Algorithm 2 feeds a different value into the final permutation call of every message; shown for the empty message of Wish512; no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, using MechCrypto
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/hash-function/hash-35_Wish)

Section 3.4 (physical p. 7) defines the separation constant as `θ = 0^(c−1)1` and XORs it into the capacity part of the final block. Algorithm 2, which Section 3.5 presents as the pseudo-code of the hash function, sets `θ = 1^c` on line 3 and applies it on line 8 (physical p. 9). The exponent is typeset as a superscript, like `0^c` on the same line, so the line reads as the all-ones string of `c` bits. The two values differ in `c − 1` bits.

The reference implementation uses the Section 3.4 value: `theta[15] = 0x01` is XORed into the last lane when the last block is processed (`Wish512_reference/wish.c:185–190`; `Wish1024_reference/wish.c` is the same file). The eight trees under `Optimized_Implementation` and `Additional_Implementation` define the same constant.

θ enters every hash computation, because every message has a final block. For the empty message the Wish512 reference returns a digest beginning `91981d2518ab20a5`. A copy of the reference in which only the constant is changed, to all-ones over the four capacity lanes, returns a digest beginning `faad7e6c551e40fb`. An implementation written from Algorithm 2 therefore does not interoperate with the submitted code.

Either value puts a non-zero constant into the capacity of the final block only, which is what the length-extension argument of the specification uses (physical p. 15). The prose definition and all submitted code agree, and only the one assignment in Algorithm 2 differs; the specification contains no test vectors.

### Reproducing

```sh
sed -n '185,190p' "hash-35/Wish/Implementations/Reference_Implementation/Wish512_reference/wish.c"
pdftotext -f 7 -l 9 -layout hash-35/hash-35-spec.pdf - | grep -e 'Separation constant' -e 'θ = 1c'
```

This is a source witness.

## hash-35-7: Full 18-round heuristic related-tweak limited-birthday distinguisher on Wish-512's `Wish-P_tau` permutation and `F_tau` compression map

Severity: Low
Status: Lead
Layer: Design
Affected: Wish-512's 1024-bit tweakable permutation `Wish-P_tau` (all 9 steps / 18 rounds) and capacity-feed-forward map `F_tau`; Wish-512 fixed-IV hash claims and Wish-1024 (2048-bit, 12 steps / 24 rounds) are unaffected
Discovery: Non-trivial
Exploitation: Heuristic related-tweak limited-birthday distinguisher at `O(2^528)` table operations (`2^529` raw) and `O(2^136)` memory against generic bounds `2^768` (`2^752` relaxed), requiring free chosen capacity inputs and related tweaks; exceeds Wish-512's 512-bit preimage target and gives no fixed-IV collision or preimage
Credit: Tsinghua Hash Lab (`cuihr26`); independent verification, 408-bit + `SB_7^-1` repair of the `AT_3` syndrome slip, and little-endian tweak observation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23
Original source: [Tsinghua Hash Lab's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/DGZ7VEM4VWDBQWSEOGNMKXER55XRZMX2/)

Wish-512 (`hash-35-spec.pdf` §§3.1–3.5, physical pp. 5–9) iterates 9 steps (18 keyless AES rounds) over eight 128-bit lanes mixed by `Mix_1024`, XORing `tau_i = enc64(i) || 0^64` into lane `L_4` at the start of each step; Theorem 4.1 (§4.3, physical p. 12) models `{Wish-P_tau}` as an ideal tweakable permutation family.

Tsinghua Hash Lab constructs a full 18/18-round related-tweak limited-birthday distinguisher (LBD) using `Delta_tau = 0x01 || 0^120` (tweak byte 0 / state byte 64) split into 6 backward outbound rounds (`R1..R6`), a 5-round inbound (`R7..R11`), and 7 forward outbound rounds (`R12..R18`):
- **Right 3 inbound rounds (`R9 -> R10 -> Mix_4 -> AT_5 -> SB_11`):** Verified on exact `Mix_1024` from `wish.c` to decouple into 8 completely disjoint 16-byte supports at `SB_11` (128/128 bytes covered; `AT_5` byte 64 confined to lane 0), yielding eight lane tables `T_L` of size `2^128`.
- **Left 2 inbound rounds (`MC_7^-1 <- SR_7^-1 <- ... <- SB_8^-1 <- SR_8^-1 <- MC_8^-1 <- Mix_3^-1`):** Backward-6 support (`Mix_2(R6(R5(AT_2))) XOR AT_3`) activates 17 row-0 bytes at `S_in[R7]`, giving 17 active `MC_7` columns (68 `SB_8` bytes, 51 inactive bytes inside those columns). Under exact `Mix_1024`, `MC_8` columns mod 4 partition into the four disjoint lane pairs `G_0 = (0, 4)`, `G_1 = (2, 6)`, `G_2 = (1, 5)`, `G_3 = (3, 7)`, each owning exactly 17 active `SB_8` bytes (`2^136` assignments).
- **Correction to the post's `AT_3` linear syndrome (zero-cost repair):** The forum post states a 52-byte (416-bit) linear syndrome after `MC_7^-1` requiring the 51 inactive bytes to vanish *and* `MC_7^-1[64] == Delta_tau[0]`. In both Algorithm 1 and `wish.c:199–206`, `AT_3` is applied *before* `SB_7`, whereas `MC_7^-1` lands *after* `SB_7`; enforcing `MC_7^-1[64] == Delta_tau[0]` fails `AT_3` cancellation with probability `254/256` for `Delta_tau[0] = 0x01` (`AES DDT(0x01 -> 0x01) = 2`) and `100%` for the post's suggested `0x02` (`AES DDT(0x02 -> 0x02) = 0`). Dropping byte 64 from the 4-Sum and matching only the exact **51-byte (408-bit) linear zero-syndrome** gives a uniform-list model expectation of `2^(544 − 408) = 2^136` matches per outer choice in the same modeled Schroeppel–Shamir cost (`2^273` raw / `O(2^272)` table operations and `O(2^136)` memory). Reconstructing the concrete byte-64 pair `(U_64, U'_64)` linearly from the 4 groups' disjoint supports and filtering by `SB_7^-1(U_64) XOR SB_7^-1(U'_64) == Delta_tau[0]` works for every nonzero `Delta_tau[0]` (including `0x01` and `0x02`) and adds a modeled `2^136` post-filter operations (negligible relative to `2^272`), giving a model estimate of `2^128` valid inbound pairs per outer choice (`2^384` expected across `2^256` forward-boundary choices, total `2^529` / `O(2^528)` modeled table operations). The accompanying witness verifies the linear reconstruction and `SB_7^-1` filter on one concrete state pair, not the full-scale search counts.
- **Feed-forward coset & tweak-endianness interaction (`hash-35-5`):** The 16 active `Wish-P` output bytes (8 rate, 8 capacity) exclude byte 64, so `F_tau` adds `0x01` only at byte 64 and preserves a 128-dimensional affine output coset. Against generic LBD bounds `2^768` (`2^752` relaxed 136-dim subspace), the modeled exponent margins are 240 and 224 bits. Note also that while `Delta_tau = 0x01 || 0^120` corresponds to block-index difference `2^56` (outside `< 2^64`-bit messages) under §3.3.2's big-endian `enc64`, all shipped C implementations encode the tweak little-endian (`hash-35-5`), making `Delta_tau = 0x01 || 0^120` consecutive block difference `Delta i = 1` in the submitted code.

Because the outbound probability `2^-128 · 2^-256` and the 4-Sum match counts rest on heuristic column-independence and uniform-list models, and the primitive-level distinguisher requires free chosen capacity inputs and `O(2^528) > 2^512` modeled work without affecting any fixed-IV Wish-512 hash security claim (Table 4), this is classified as `Low / Lead`.

Fix: Use a nonlinear tweak schedule and re-evaluate the step count of `Wish-P_tau`.

### Reproducing

```sh
python3 hash-35/reproduce_rt_lbd_structure.py
```

The script parses `S_Box` and `mix_1024` directly from `Wish512_reference/wish.c`, verifies the 8-lane right-3 decoupling, the 17-column / 68-byte / 4-way disjoint `Mix_1024` left-2 separation, the `AT_3`/`SB_7` DDT slip (`DDT(1,1)=2`, `DDT(2,2)=0`), single-pair linear byte-64 reconstruction and `SB_7^-1` filtering, the 16-byte output coset excluding byte 64, the little-endian `wish.c` tweak encoding, and the generic LBD bounds. It checks structural properties on a single state pair rather than running the `O(2^528)` search, and runs in under a second.
