<!-- synchronized report: hash-07/report.md -->
Candidate: Dragon Hash Family
Family: Symmetric (feed-forward sponge, ARX permutation)
Archive: [Dragon.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Dragon.zip) (SHA-256: `088759817e3193e0ca02c3a3669fd05ac70e833b0447f336666268b61846b26c`)

## hash-07-1: The reference XOF implementation branches on each output bit, with a measurable timing dependence

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference Dragon-XOF-256, -384 and -512, x86 and ARM trees, when built with Clang (`-O0` to `-O3`, `-Os`), or with GCC at `-O0`, `-O1` or `-O3` (and GCC 13 at `-Os`); GCC 15 at `-O2` and `-Os` (and GCC 13 at `-O2`) is not affected
Discovery: Moderate
Exploitation: Under the project's potentially-secret hash input/internal-state model and a local observer, running time depends on aggregate copied-output Hamming weight; Callgrind shows an affine relation on six measured messages at GCC `-O0` and `-O3` (with separately audited compiler cases); branch directions can reveal output bits in that local model. The registered test uses one 1280-bit block and does not establish independent per-block values in multi-block outputs or any output recovery
Credit: aimir (GitHub @aimir); timing measurement by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; GCC `-O1`/`-O3`/`-Os` optimization-level extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [GitHub issue #40](https://github.com/ngcc-dev/ngcc-harness/issues/40)
Follow-up source: [Dragon team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MZGRNYSEX6NDIXNGY4KML4ULM2FXMKX3/); [GitHub issue #543](https://github.com/ngcc-dev/ngcc-harness/issues/543)

The XOF squeezes each block into a buffer and copies it bit by bit into the output with `copy_bits_msb` (`CryptHash_AlgorithmInstance.c:94–107`, called at `:228`). The helper writes each bit with `if (src_bit) dst |= mask; else dst &= ~mask;` (`:101`), so the control flow follows the value of every output bit. Under `security/REPORT_CLASSIFICATION.md`'s hash portability rule, hash inputs and internal states are treated as potentially secret. That is the precondition for this finding, not a claim that every XOF output is public or secret in every deployment.

GCC 15.2.0 turns the conditional into `cmovne` on x86-64 at `-O2` and `-Os`, but keeps (or re-introduces) the secret-dependent conditional branch at `-O0`, `-O1` and `-O3` (`bt` / `je` or `jae` across all six reference XOF translation units in `Dragon-x86` and `Dragon-ARM`); GCC 13.4.0 emits `cmovne` only at `-O2` and retains the branch at `-O0`, `-O1`, `-O3` and `-Os`. Ubuntu Clang 21.1.8 keeps the branch across all five optimization levels (`-O0` to `-O3` and `-Os`): in the full x86 Dragon-XOF-256 and -512 translation units it leaves a `bt` on the output bit followed by `jae` inside the inlined copy loop, and the same helper compiled for AArch64 has a `tbz` on that bit. Issue #40 reports the same behaviour for Apple Clang 17 on ARM64 and x86-64 at `-O0`, `-O2` and `-Os`. All twelve archived copies of the helper, including the self-assessment trees, have the same source line. With the message marked as undefined under Valgrind's memcheck, this is the only secret-dependent branch reported in any tree; all 60 fixed-output reference, optimized and additional translation units omit `copy_bits_msb` and are clean with both compilers.

The channel is measurable. On reference Dragon-XOF-256 with one 1280-bit output block:

- On six measured messages, GCC `-O0` and `-O3` (and the separate GCC 13 `-Os`/Clang 21 `-O3` audit runs) show an affine Callgrind instruction-count relation with output Hamming weight (two retired instructions per bit in the registered GCC runs), whereas GCC `-O2` is constant (`42,049`) in that sample. This is a measured six-message relation, not a universal proof for all inputs.
- Over 300,000 random messages in the initial audit, the nominal correlation statistic `|r|√n` was 17.6 at GCC `-O0`, 62.7 at Clang `-O2`, and 1.9 at GCC `-O2`. In separate 60,000-message GCC 15.2.0 audit runs for `#543`, it was 16.3 at `-O1` and 31.2 at `-O3` (24.2 and 44.3 over 150,000 messages in separate audit runs), against 0.5 at `-O2`. The corresponding slopes were 0.24, 0.25, 0.25, and 0.53 cycles per output 1-bit as printed in the audit notes. These are nominal `|r|√n` values, not validated significance levels.

The timing figures vary with the host and code layout. Under the local potentially-secret-input precondition, the registered test establishes only aggregate copied-output Hamming weight for one 1280-bit block, not independent per-block values in multi-block outputs. An observer of branch directions could see the bits themselves in that model. No output was recovered.

Constant-time fix (easy): insert the bit arithmetically, for example `dst[i] = (dst[i] & ~mask) | (mask & -src_bit)`, or copy whole bytes when the offset is byte-aligned. The repair is local; the rating is Medium because the channel is measured.

### Proposed fixes

The [Dragon team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MZGRNYSEX6NDIXNGY4KML4ULM2FXMKX3/) replaces the conditional bit assignment in the reference XOF implementations with an arithmetic one, and recommends the optimized implementations, or the revised reference implementations, for deployment. This section records the proposal without evaluating it. The response attaches a revised package, `Dragon_Implementations_Update.zip`, which was not evaluated.

### Reproducing

```sh
sh hash-07/reproduce_xof_output_timing.sh
```

The registered witness covers one x86 XOF-256 translation unit, local GCC `-O0` through `-O3`, optional Clang `-O2`, six Callgrind messages, and informational 60,000-message timing runs. Exit 0 does not verify the all-TU/compiler matrices, GCC 13 `-Os`, Clang `-O3`, or all 60 fixed-output TUs. The quoted numerical timing figures above come from separate audit runs; this script's own informational 60,000-message measurements are host/run dependent and are not expected to reproduce them exactly. The affine check is on six measured messages, not a universal proof. Issue #40's attachment gives the Apple Clang matrix and a branch-free patch.

## hash-07-2: Fixed-output wrappers ignore the requested digest length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Dragon-512, -768 and -1024; reference, optimized and additional implementations
Discovery: Trivial
Exploitation: A caller that sizes the output buffer from a shorter requested length receives a write beyond it; no secret disclosure or cryptographic break shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported by LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Follow-up source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IMWDGRNB2DU7SUEW75S4AJTJILCGQFFW/), posted after this entry was published; [Dragon team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MZGRNYSEX6NDIXNGY4KML4ULM2FXMKX3/)

`CryptHash` takes `digest_len_bits`, but the fixed-output implementations never read it. They return 0 and always write the instance's full 64-, 96- or 128-byte digest. A request for 256 bits from Dragon-512, with a 32-byte buffer, is therefore written 64 bytes. The three XOF instances honour the requested length, so the behaviour differs within the same submission.

The witness builds all 18 fixed-output trees and calls each with requests for 256 bits and for 8 bits, in a large sentinel-filled buffer. Every call returns 0, writes the full digest, and the bytes equal those of a full-length request. The XOF builds write exactly the 32 requested bytes.

Fix: return an error unless `digest_len_bits` equals `DIGEST_BIT_LENGTH`.

### Proposed fixes

The [Dragon team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MZGRNYSEX6NDIXNGY4KML4ULM2FXMKX3/) adds an entry check to all 18 fixed-output implementations of Dragon-512, -768 and -1024, in the reference, optimized and additional trees of both the x86 and ARM directories: `CryptHash` returns −1 when `digest_len_bits` differs from `DIGEST_BIT_LENGTH`, before it reads the message or writes any output. This is the fix given above. The response attaches a revised package, `Dragon_Implementations_Update.zip`, which was not evaluated.

### Reproducing

```sh
sh hash-07/reproduce_digest_length.sh
```

The driver never writes out of bounds itself; it measures the write extent inside a larger buffer.

## hash-07-3: Theorem 2's indifferentiability bound does not hold for Dragon-XOF-256 and -384, whose squeezing rate exceeds the capacity

Severity: Low
Status: Proof gap
Layer: Design
Affected: Theorem 2 as applied to Dragon-XOF-256 and Dragon-XOF-384, and the reference XOF code of the x86 and ARM trees, which follows the mode; Dragon-XOF-512 and the fixed-output instances are not affected
Discovery: Moderate
Exploitation: A generic distinguisher beats the printed bound, but needs about 2^319 (XOF-256) and 2^447 (XOF-384) queries for advantage 1/2, above the claimed levels; no attack below a claimed level is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #87](https://github.com/ngcc-dev/ngcc-harness/issues/87)

Theorem 2 (§4.1.3, physical p. 21), cited from [GHJ+25], bounds the indifferentiability advantage by `1/2^c + (4c+2)Q²/2^b + (12Q+14Q²)/2^c + 5Q log2 Q/2^(b−c)`, assuming only `c ≥ 3` and `Q ≥ 8`. The squeezing rate `r'` does not appear. Fig. 1 (physical p. 5) outputs `Z[i] = right_r'(X)` and then sets `X ← P(X) ⊕ (0^r ‖ right_c(X))`. With `(c, r') = (576, 1280)` and `(832, 1152)` (Table 6, physical p. 13), each output block contains the whole capacity, and only `b − r'` = 320 or 448 state bits `H` stay hidden. The next block is `right_r'(P(H ‖ Z[i])) ⊕ (0^(r'−c) ‖ right_c(Z[i]))`, as in the reference code (`CryptHash_AlgorithmInstance.c:109–114, 221–242`).

A distinguisher makes one construction query on a random one-block message, and `Q − 1` permutation queries on guesses `H ‖ Z[1]`. It predicts `Z[2]` with probability about `(Q−1)/2^(b−r')`, while in the ideal world it succeeds with probability at most `Q/2^|M| + Q/2^r'`. At `Q = 2^128` its advantage is at least 2^−192.0 (XOF-256) and 2^−320.0 (XOF-384), against printed bounds of 2^−316.2 and 2^−572.2. The bound fails for every `Q` from 8 up to 2^252.2 and 2^380.2 respectively. The XOFs' only indifferentiability argument thus does not cover these parameters, although the distinguisher stays 64 bits above each claimed level. In Dragon-XOF-512 (`r' < c`), 576 bits stay hidden, and guessing them stays below the printed bound.

Fix: Restrict Theorem 2 to `r' ≤ c`, or prove a bound with a `Q/2^(b−r')`-type term for `r' > c`.

### Reproducing

```sh
sh hash-07/reproduce_xof_squeeze_bound.sh
```

For each XOF in both reference trees, the witness links the unmodified code and rebuilds the one-block absorption state, checked against `Z[1]`. It predicts `Z[2]` and `Z[3]` from the published blocks and the hidden bits, with one flipped hidden bit as the control. It then evaluates the printed bound against the distinguisher. It takes about five seconds.

## hash-07-4: One round of Dragon-p has linear approximations with correlation 1, against the certified one-round bound

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification §4.2.3 (Table 8, one-round linear row) and Appendix A (Tables 18 and 19); Dragon-p, and so all six instances
Discovery: Moderate
Exploitation: A one-round linear approximation holds for every state where Table 8 certifies |C| ≤ 2^-1; the two-round certificates rest on the same trail model and are unverified; no distinguisher on two or more rounds is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #94](https://github.com/ngcc-dev/ngcc-harness/issues/94)
Follow-up source: [Dragon team's corrected trail search](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/45JFBMV3H7OBEFSC32A3SFYYGKSRUK2B/)

Section 4.2.3 (physical pp. 24–25) searches single trails of reduced-round Dragon-p, with additions modelled by Wallén's automaton. Table 8 gives, for one round, the best linear trail 2^-1 and the certified bound |C| ≤ 2^-1; the UNSAT entries "provide certified bounds within the exact model". In the round R_0 = φ ∘ ι_0 of §2.4 (pp. 6–7), with lane index ℓ = x + 5y, the input mask α = (ℓ1: 0x1, ℓ7: 2^40, ℓ13: 2^31, ℓ19: 0x1, ℓ20: 0x1) on Diag_4 and the output mask β = (ℓ0, ℓ2: 0x1; ℓ7: 0x400; ℓ10: 0x2000000000001; ℓ12: 0x802000000000001; ℓ20: 0x2000000000000; ℓ22: 0x802000000000000) satisfy ⟨α, S⟩ = ⟨β, R_0(S)⟩ for every state S. The masks meet 8 of the 50 additions, each only in bit 0 of the sum and of both operands, where z_0 = x_0 ⊕ y_0; each transition has weight 0 in the section's own model. Exactly three nonzero one-round approximations have correlation ±1, and two rounds have none.

The printed trails also fail on the specified permutation. Table 19's one-round linear trail (|C| = 2^-1, p. 38) samples at C = −0.0012 over 2^22 states. Neither round transition of Table 18's two-round differential trail (2^-45, p. 37) occurred in 2^26 samples, although one of them would need probability at least 2^-22.5. Table 17's one-round differential holds at 2^-2.000, which confirms the reading of the tables. The trail model therefore does not describe the specified permutation: the two-round certificates (p < 2^-32, |C| < 2^-20) and the three- and four-round concatenations built on it are unsupported, though not shown false. Nothing here extends beyond one round.

The [Dragon team's corrected trail search](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/45JFBMV3H7OBEFSC32A3SFYYGKSRUK2B/) (2026-12-09) attributes the error to an indexing error in the search models of §4.2.3, which passed the diagonal words as S[j,0], …, S[j+4,4] instead of the S[0,j], …, S[4,j+4] of §2.4.1. With corrected models that count each diagonal or column layer as half a round, it reports exact two-round minimum trail weights of 35 and 26 (differential) and 16 and 13 (linear) for the two starting layers, no 2.5-round trail of weight up to 52, 44, 26 and 26 in the same four cases, and no three-round differential trail of weight up to 58 starting with the diagonal layer. The corrected searches were not checked.

Fix: Validate the trail model against the reference permutation, then correct Table 8's one-round entries and Tables 18 and 19 and rerun the two-round certificates and concatenations.

### Reproducing

```sh
sh hash-07/reproduce_one_round_linear.sh
```

The witness checks its own model of §2.4 against the unmodified reference `permutation()` and proves the approximation by exact backward mask propagation. A GF(2) kernel of random second derivatives, whose members are each proved exact, shows that one round has exactly three such approximations and two rounds none. It then samples Tables 17 to 19 and the round transitions of Table 18. It takes about 50 seconds.
