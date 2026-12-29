<!-- synchronized report: hash-27/report.md -->
Candidate: Vedak
Family: Symmetric (sponge hash)
Archive: [Vedak.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Vedak.zip) (SHA-256: `dc1fa5612337e0aae3e236606c3e46322a513c21b1550ac8f20753790892637e`)

## hash-27-1: Secret state indexes an eight-bit substitution table

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference Vedak-512/768/1024
Discovery: Trivial
Exploitation: Cache side-channel dependent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

Every `apply_S` call reads the 256-byte `S_BOX_8` at eight indices from each evolving state word (`CryptHash_AlgorithmInstance.c:167-180` in Vedak-512, `:165-178` in Vedak-768/1024); the table is declared at `:57` in Vedak-512. These accesses select cache lines according to secret message-dependent state. The separate source-level `if (bit)` in `set_bit_msb_first` is *not* part of this finding: GCC `-O2` compiles it to `cmovne`, whereas GCC `-O3` and Clang retain the branch as tracked in `hash-27-4`. No preimage-recovery exploit is claimed. See [constant_time.md](../constant-time/hash-27.md).

Constant-time fix (easy, hence Low): the specified S-box is 4-bit, so use a 16-entry in-register `pshufb` lookup or a bitsliced circuit instead of the merged 256-byte table.

### Reproducing

Inspect `apply_S` in any reference variant and its call from `vedak_p40` (`CryptHash_AlgorithmInstance.c:243` in Vedak-512, `:241` in Vedak-768/1024); the S-box index is computed from state bytes rather than a public loop index.

## hash-27-2: Declared lengths within one rate of 2^64 wrap the padded size, and the bit copy writes past it

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Vedak-512, -768 and -1024 reference implementation; the optimized and additional implementations stream the message and are not affected
Discovery: Trivial
Exploitation: A declared length within one rate of 2^64 bits makes the reference copy the caller's message bytes onto the heap past a block of at most 192 bytes until a read faults; the call never returns, and only a caller that declares a message of about 2^61 bytes that it does not supply reaches this
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #210](https://github.com/ngcc-dev/ngcc-harness/issues/210)

`vedak_hash_bits` rounds `msg_len_bits + 2` up to a multiple of the rate r (1,536, 1,024 and 512 bits for Vedak-512, -768 and -1024) in `size_t` without an overflow check, allocates `padded_bits / 8` bytes, and copies the message into the block bit by bit up to the declared length (`Vedak-512/CryptHash_AlgorithmInstance.c:269–272,275–277`; two lines earlier in -768 and -1024). From 2^64 − 1,025 bits (Vedak-512 and -768) or 2^64 − 513 bits (Vedak-1024) up to 2^64 − 1, `padded_bits` wraps. The block is 64 bytes for most of the Vedak-512 range and 0 bytes for the other two, 0 bytes at 2^64 − 2, and one rate (192, 128 or 64 bytes) at 2^64 − 1, and the loop writes past it. One length lower the 2^61-byte `calloc` fails and the call returns an allocation error. The specification hashes any M ∈ {0,1}* (physical p. 6), but such a message cannot be held in memory.

Under AddressSanitizer, a 4 KiB buffer declared at the first length of each range, at 2^64 − 2 and at 2^64 − 1 bits gave a heap overflow in the copy loop at the cited line in all three instances; one length below and a 32,768-bit message gave none. Unlike a `memcpy`, the loop reads and writes in step, so in plain GCC 15 `-O2` builds the 512 bytes after the block were all overwritten with the caller's message bytes before the read of an inaccessible page after the 4 KiB message faulted; a larger caller buffer moves the fault further.

Fix: Return an error when `msg_len_bits > SIZE_MAX − r − 2`, or stream the message as the optimized implementation does.

### Reproducing

```sh
sh hash-27/reproduce_length_wrap.sh
```

The witness builds each reference instance with AddressSanitizer, and requires the overflow in the copy loop at three lengths of the range, rc −3 one length below and a clean 32,768-bit control; a plain `-O2` build with a sentinel after the block (calloc wrapped) must show the sentinel overwritten with message bytes. It takes about 2 seconds.

## hash-27-3: Section 2.4.3 writes the ψ rotation with the left-shift symbol, while Section 3.2.3 and the code rotate right

Severity: Low
Status: Confirmed
Layer: Design
Affected: Vedak-512, -768 and -1024; specification §2.4.3 against §3.2.3 and §8; reference implementation
Discovery: Moderate
Exploitation: An implementation that rotates left, as §2.1 defines the symbol, computes a different permutation for 7 of the 10 rows and reproduces none of the KATs or §8 examples; no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-12-12
Follow-up source: [Yang et al.'s revised CryptVerify report, item cv-8f94431748](https://cryptverify-ngcc.github.io/) ([announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/OROKGTVREGTRN7RVWQLZLRY6TYLDLNGV/))

Section 2.1 (physical p. 4) defines `⋘ m` as a "left cyclic shift by m bits", and its subscript-32 form `⋘_32 m` only as a "blockwise 32-bit cyclic shift by m bits". Section 2.4.3 (p. 9) builds each row map P^(i) from the word permutation P_w^(i) and `⋘_32 m_i` (Table 2). Section 3.2.3 (p. 16) instead describes "a unified nibble cyclic right shift amount" for each row, and the code rotates right: `apply_P` performs `L = rotr32(L, shift); R = rotr32(R, shift);` with `shift = 4·RHO[i]` (Vedak-512 `CryptHash_AlgorithmInstance.c:227–228`, -768 and -1024 `:225–226`). The amounts 16, 4, 12, 0, 28, 0, 20, 12, 20, 4 agree with Table 2. Left and right rotations coincide only for 0 and 16, which are rows 0, 3 and 5.

As shipped, each instance reproduces all 4,097 KAT_2_12 vectors. The first of them is §8's example for the empty Vedak-512 message (physical pp. 36 and 38, `3C1C2861280A7089…`). With left rotations by the same amounts, each instance reproduces none. The specification's own test vectors follow the code.

Fix: Write the ψ rotation in §2.4.3 as a right rotation, and state the direction of the blockwise symbol in §2.1.

### Reproducing

```sh
sh hash-27/reproduce_psi_direction.sh
```

The script regenerates the three KAT_2_12 files with the submitted generator and checks them against `hash-27/kat.sha256`. It then compares the shipped builds with left-rotating builds on every vector. It takes about 5 seconds.

## hash-27-4: Message-copy branch in `set_bit_msb_first` survives GCC `-O3` and Clang, leaking message bits in timing and instruction count

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference_Implementation of Vedak-512, Vedak-768 and Vedak-1024 when compiled with Clang (-O0 through -O3) or GCC (-O0, -O1, -O3); GCC -O2/-Os and the Optimized (AVX2) and Additional (AVX-512) trees are not affected
Discovery: Moderate
Exploitation: Local timing and instruction-count dependence on every bit of the secret message (exact -1 instruction per message 1-bit under GCC -O3 and Clang -O3, and ~253k–284k cycle all-zero vs random timing difference across 4,096-byte messages, isolated from hash-27-1's S-box via a branchless control); no message recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; exact single-call Callgrind slope (-1/bit) and S-box-isolated timing controls by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #354](https://github.com/ngcc-dev/ngcc-harness/issues/354)

`vedak_hash_bits` copies every input bit into the padded buffer via `set_bit_msb_first`, which branches on `if (bit)` (`Reference_Implementation/Vedak-512/CryptHash_AlgorithmInstance.c:160–165`, called from the message-copy loop at `:275–277` via `CryptHash` at `:312–320`; two lines earlier in `Vedak-768` and `Vedak-1024` at `:158–163`, `:273–275`, `:310–318`). The `Vedak/` submission ships no Makefiles, so callers choose their own compiler and optimization flags. The `Optimized_Implementation` (AVX2) and `Additional_Implementation` (AVX-512) trees stream messages with `memcpy` and byte masks and do not contain `set_bit_msb_first`.

Compiler behavior splits cleanly: GCC `-O2` and `-Os` lower `if (bit)` to a branchless `cmovne` (`cj=0` under Valgrind Memcheck), whereas GCC `-O0`, `-O1`, `-O3` and Clang `-O0`, `-O1`, `-O2`, `-Os`, `-O3` emit a conditional jump (`bt; jae`, `cj=1` at `set_bit_msb_first`). Under Valgrind Callgrind on a single `CryptHash` call over 4,096-bit messages of Hamming weight `w`, instruction counts follow exact linear laws: GCC `-O3` executes `409,260 - 1·w` (`405,163` at `w = 4,096`) and Clang 21 `-O3` executes `422,198 - 1·w`, while GCC `-O2` is constant (`422,490`), Clang 21 `-O2` is constant (`398,211`) due to 2-vs-2 instruction symmetry across the two arms even though it still branches, and a branchless-mask control is constant across all four builds.

Local `__rdtscp` cycle measurements on 4,096-byte messages isolate the branch channel from `hash-27-1`'s `S_BOX_8` lookups: all-zero vs random messages differ by `-280k` / `-253k` / `-263k` cycles (`t = -1,380` / `-1,185` / `-1,064`), all-zero vs all-ones by `+6,315` / `+2,511` cycles, and `p=0.125` vs `p=0.875` by `+3,224` / `+6,968` / `+8,347` cycles. All of these signals vanish (`|t| < 2.3`) in branchless-mask controls that keep `S_BOX_8` intact, as well as in the Optimized AVX2 implementation. See [constant_time.md](../constant-time/hash-27.md).

Fix: replace the branch in `set_bit_msb_first` with `buf[bit_index >> 3] = (u8)((buf[bit_index >> 3] & (u8)~mask) | ((u8)(-(bit & 1)) & mask));`, or copy byte-aligned prefixes with `memcpy`.

### Reproducing

```sh
sh hash-27/reproduce_set_bit_branch_timing.sh
```

The witness checks the cited source lines across all three reference instances and the AVX2 control, builds reference `Vedak-512` with GCC `-O3`, GCC `-O2` (control), a branchless-patched GCC `-O3` control (with `S_BOX_8` intact), and Clang `-O3`/`-O2` when available, requires Valgrind Memcheck `cj=1` at `set_bit_msb_first` vs `cj=0` on the controls and the exact `-1` instruction/bit Callgrind slope under `-O3` vs zero slope on the controls, and prints a local cycle timing summary for information. It needs Valgrind.

## hash-27-5: Section 4 lacks a complete quantum proof for Vedak's stated 256/384/512-bit preimage claims, including truncated and multi-block outputs

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Vedak-512, Vedak-768, and Vedak-1024 quantum preimage security argument in hash-27-spec.pdf §4 ("Security Analysis", physical/printed p. 17)
Discovery: Moderate
Exploitation: Candidate-specific proof-coverage gap only; no new attack is demonstrated by this filing. Section 4 combines [ACMT25] with generic black-box results, but the primary single-squeeze theorem is stated for full-r-bit output and no applicable truncated d < r or multi-block reduction is supplied. Bhaumik's repaired Eq. (7)/(9)/(11) gives conditional C = 1, minimal-length illustrations at 2^168.78, 2^170.67, and 2^82.33; these are not unconditional vacuity thresholds because the paper does not specify C >= 1
Credit: Ritam Bhaumik (arXiv:2612.43068v1, identifying the [ACMT25] indifferentiability comparison gap and Theorems 1–2 bounds); Vedak §4 proof-coverage audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-29

Reference: [Ritam Bhaumik, *Quantum Indifferentiability of the Sponge and Duplex Constructions*, `arXiv:2612.43068v1` (December 2026)](https://arxiv.org/abs/2612.43068). Primary scope comparison: [Alagic et al., *The Sponge is Quantum Indifferentiable*, `arXiv:2504.16887` / ePrint 2025/731](https://arxiv.org/abs/2504.16887), Theorems 2.1–2.2.

In `hash-27-spec.pdf` §2.2 (p. 6) and Reference `CryptHash_AlgorithmInstance.c` (`r = 2560u - 2 * digest_len_bits`, multi-block squeezing loop `while (copied_words < out_words)`), Vedak fixes state width `b = 2560` bits (`c = 2ℓ`, `r = 2560 − 2ℓ`), giving `(r, c, min(r, c), s) = (1536, 1024, 1024, 1)`, `(1024, 1536, 1024, 1)`, and `(512, 2048, 512, 2)` for Vedak-512, Vedak-768, and Vedak-1024, where `s = ceil(ℓ / r)`. Section 4 (**"Security Analysis"**, p. 17) cites [ACMT25] and generic Grover/Ambainis/BHT results [11, 12, 13], then concludes `256`-, `384`-, and `512`-bit quantum preimage security.

1. **Indifferentiability: corrected bound, padding hypotheses, and conditional illustrations.** References [11], [12], and [13] concern unstructured black-box functions, not directly an iterated sponge over a public invertible permutation `(π, π^-1)`. Bhaumik identifies the [ACMT25] comparison gap and proves Theorems 1–2 (Eqs. 7, 9–11, pp. 30–31):
   `Adv^(qindiff)_(Sp)(q, ℓ_bar, s) <= min{1, C ℓ_bar^6 s^3 q^3 δ_sp + C 2^-b}` with `δ_sp = sqrt(b 2^-c + 2^-r)`.
   Theorem 2 also requires efficient padding, image membership and inversion, and injectivity of `(x, j) |-> PAD(x) || 0^(r j)`. Vedak's `pad10*1` rule is decodable by inspection: the final 1 in `PAD(x)` marks the end of the padded message, the following zero blocks determine `j`, and scanning back over the padding suffix recovers `x`. The same marker supports efficient image membership and inversion in linear time. The script checks representative round-trips; the structural argument, not a finite sample alone, is the injectivity evidence.
   The paper leaves `C` as an unspecified positive absolute constant and does not state `C >= 1`. For normalized `C = 1` and minimal nonempty `ℓ_bar = s`, the displayed-term crossovers are approximately **`2^168.78`** (Vedak-512), **`2^170.67`** (Vedak-768), and **`2^82.33`** (Vedak-1024, where `ℓ_bar = s = 2` contributes `ℓ_bar^6 s^3 = 2^9`; `δ_sp^(-1/3) = 2^85.33`). These are illustrative normalized calculations, not unconditional theorem-vacuity thresholds. If one additionally assumes `C >= 1` and `ℓ_bar >= s`, monotonicity makes them conditional upper ceilings for a non-vacuous bound for every such choice; Bhaumik does not state that extra assumption. Without it, the values are not unconditional vacuity thresholds or concrete security levels. A compatible reduction and query model is still required to transfer black-box lower bounds.
2. **Direct preimage bound: full-`r` and single-squeeze scope.** Bhaumik notes (§1.3, printed p. 24; §7.5, printed p. 69) that [ACMT25, §VI]'s direct collision/preimage arguments are unaffected by the comparison gap. The primary [ACMT25] Theorems 2.1–2.2 state those bounds for full `r`-bit output (`y ∈ {0,1}^r`). Thus the `2^204.80` scale on Vedak-512/-768 is a full-`r` reference value, not proof for their shorter `ℓ = 512` and `ℓ = 768` outputs. No truncated-output reduction is supplied here. Vedak-1024 additionally uses two squeeze blocks (`ℓ = 1024 = 2r`), outside the stated single-squeeze theorem; its full-`r` single-squeeze reference scale would be `2^102.40`, but that is not an applicable certificate for the shipped two-block output. The proof gap is the missing applicable truncated/multi-block argument, not a demonstrated attack or an unconditional numerical cap.

Because Section 4 leaves candidate-specific reduction, truncated-output, and multi-squeeze steps incomplete, this entry is classified as `Medium / Proof gap / Design` under `REPORT_CLASSIFICATION.md:207-217,257-265,479-480`. No new attack is demonstrated by this filing.

Fix: Distinguish generic black-box targets from proved quantum random-permutation lower bounds; supply applicable truncated-output and multi-squeeze reductions with explicit theorem hypotheses and constants; and retain Bhaumik's corrected Eq. (7) and Theorem 1–2 factors without presenting normalized calculations as unconditional vacuity proof.

### Reproducing

```sh
python3 -B hash-27/reproduce_quantum_sponge_proof_gap.py
```

The standalone script inspects all three Reference `CryptHash_AlgorithmInstance.c` files (and §4 text when present) to confirm `r = 2560 − 2ℓ`, `c = 2ℓ`, and 1/1/2-block squeezing. It checks representative `pad10*1` decode/extension round-trips, while the report supplies the structural injectivity and efficient-inversion argument. It evaluates Eq. (7) and normalized `C = 1`, minimal-length Eq. (9)/(11) expressions at the claimed preimage exponents and prints the illustrative displayed-term crossovers `2^168.78`, `2^170.67`, and `2^82.33` alongside `δ_sp^(-1/3)`; any `C >= 1`, `ℓ_bar >= s` ceiling is explicitly conditional. Intermediate calculations use `Decimal`; displayed logarithms are rounded floating-point values. The script does not determine `C`, prove unconditional vacuity, or establish truncated-output coverage. It uses only the Python 3 standard library and takes under 1 second.
