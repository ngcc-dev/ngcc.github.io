<!-- synchronized report: hash-33/report.md -->
Candidate: Thunder Hash Family
Family: Symmetric (feed-forward sponge)
Archive: [Thunder.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Thunder.zip) (SHA-256: `db6970d54250084ea73cc1a47bd56c868e5e478cdfa3746ff7b69d30c690b0c8`)

## hash-33-1: The reference XOF implementation branches on each output bit, with a measurable timing dependence

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference Thunder-XOF-256, -384 and -512, x86 and ARM trees, when built with Clang (`-O0` to `-O3`, `-Os`), or with GCC at `-O0`, `-O1` or `-O3` (and GCC 13 at `-Os`); GCC 15 at `-O2` and `-Os` (and GCC 13 at `-O2`) is not affected
Discovery: Moderate
Exploitation: Under the project's potentially-secret hash input/internal-state model and a local observer, running time depends on aggregate copied-output Hamming weight; Callgrind shows an affine relation on six measured messages at GCC `-O0` and `-O3` (with separately audited compiler cases); branch directions can reveal output bits in that local model. The registered test uses one 1280-bit block and does not establish independent per-block values in multi-block outputs or any output recovery
Credit: aimir (GitHub @aimir); timing measurement by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; GCC `-O1`/`-O3`/`-Os` optimization-level extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [GitHub issue #40](https://github.com/ngcc-dev/ngcc-harness/issues/40)
Follow-up source: [Thunder team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7X4B7OYKSJLRGQCNSH6QWJ4PXGAPMKT2/); [GitHub issue #543](https://github.com/ngcc-dev/ngcc-harness/issues/543)

The XOF copies each squeezed block into the output bit by bit with `copy_bits_msb`, which writes each bit with `if (src_bit) dst |= mask; else dst &= ~mask;` (`CryptHash_AlgorithmInstance.c:187`). The control flow therefore follows the value of every output bit, and XOF output is secret whenever it is used as key material.

GCC 15.2.0 turns the conditional into `cmovne` on x86-64 at `-O2` and `-Os`, but keeps (or re-introduces) the secret-dependent conditional branch at `-O0`, `-O1` and `-O3` (`bt` / `je` or `jae` across all six reference XOF translation units in `Thunder-X86` and `Thunder-ARM`); GCC 13.4.0 emits `cmovne` only at `-O2` and retains the branch at `-O0`, `-O1`, `-O3` and `-Os`. Ubuntu Clang 21.1.8 keeps the branch across all five optimization levels (`-O0` to `-O3` and `-Os`): in the full x86 Thunder-XOF-256 and -512 and ARM Thunder-XOF-384 translation units compiled for x86-64 it leaves a `bt` on the output bit followed by `jae` inside the inlined copy loop, and the same helper compiled for AArch64 has a `tbz` on that bit. Issue #40 reports the branch for Apple Clang 17 on ARM64 at `-O2` and `-Os` for all three sets, and on x86-64 for Thunder-XOF-256. All twelve archived copies of the helper, including the self-assessment trees, have the same source line. With the message marked as undefined under Valgrind's memcheck, this is the only secret-dependent branch reported in any tree; all 60 fixed-output reference, optimized and additional translation units omit `copy_bits_msb` and are clean with both compilers.

The channel is measurable. On reference Thunder-XOF-256 with one 1280-bit output block:

- On six measured messages, GCC `-O0` and `-O3` (and the separate Clang 21 `-O3` audit run) show an affine Callgrind instruction-count relation (`constant − 2 × HW` at `-O0`; `constant − 1 × HW` at `-O3`), whereas GCC `-O2` is constant (`50,183`) in that sample. This is a measured six-message relation, not a universal proof for all inputs.
- Over 300,000 random messages in the initial audit, the nominal correlation statistic `|r|√n` was 18.5 at GCC `-O0`, 24.8 at Clang `-O2`, and 0.0 at GCC `-O2`. In separate 60,000-message GCC 15.2.0 audit runs for `#543`, it was 18.8 at `-O1` and 5.6 at `-O3` (10.6 over 150,000 messages in a separate audit run), against 0.2 at `-O2`. The corresponding slopes were 0.22, 0.24, 0.18, and 0.05 cycles per output 1-bit as printed in the audit notes. These are nominal `|r|√n` values, not validated significance levels.

The timing figures vary with the host and code layout. Under the local potentially-secret-input precondition, the registered test establishes only aggregate copied-output Hamming weight for one 1280-bit block, not independent per-block values in multi-block outputs. An observer of branch directions could see the bits themselves in that model. No output was recovered.

Constant-time fix (easy): insert the bit arithmetically, for example `dst[i] = (dst[i] & ~mask) | (mask & -src_bit)`, or copy whole bytes when the offset is byte-aligned. The repair is local; the rating is Medium because the channel is measured.

### Proposed fixes

The [Thunder team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7X4B7OYKSJLRGQCNSH6QWJ4PXGAPMKT2/) replaces the conditional bit assignment in the reference XOF implementations with an arithmetic one, and recommends the optimized implementations, or the revised reference implementations, for deployment. This section records the proposal without evaluating it. The revised package, `Thunder_Implementations_Update.zip`, is attached to a [follow-up post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/DH2EXXECKGKQP6CHRYU5NJV776TPFVLM/) and was not evaluated.

### Reproducing

```sh
sh hash-33/reproduce_xof_output_timing.sh
```

The registered witness covers one x86 XOF-256 translation unit, local GCC `-O0` through `-O3`, optional Clang `-O2`, six Callgrind messages, and informational 60,000-message timing runs. Exit 0 does not verify the all-TU/compiler matrices, GCC 13 `-Os`, Clang `-O3`, or all 60 fixed-output TUs. The quoted numerical timing figures above come from separate audit runs; this script's own informational 60,000-message measurements are host/run dependent and are not expected to reproduce them exactly. The affine check is on six measured messages, not a universal proof. Issue #40's attachment gives the Apple Clang matrix and a branch-free patch.

## hash-33-2: Fixed-output wrappers ignore the requested digest length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Thunder-512, -768 and -1024; reference, optimized and additional implementations
Discovery: Trivial
Exploitation: A caller that sizes the output buffer from a shorter requested length receives a write beyond it; no secret disclosure or cryptographic break shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported by LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Follow-up source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/EUPFONLIJ4JNGA2CWTHK4BMXRBKXMMTD/), posted after this entry was published; [Thunder team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7X4B7OYKSJLRGQCNSH6QWJ4PXGAPMKT2/)

`CryptHash` takes `digest_len_bits`, but the fixed-output implementations never read it. They return 0 and always write the instance's full 64-, 96- or 128-byte digest. A request for 256 bits from Thunder-512, with a 32-byte buffer, is therefore written 64 bytes. The three XOF instances honour the requested length, so the behaviour differs within the same submission.

The witness builds the 17 fixed-output trees that compile and calls each with requests for 256 bits and for 8 bits, in a large sentinel-filled buffer. Every call returns 0, writes the full digest, and the bytes equal those of a full-length request. The eighteenth, the X86 `Additional_Implementation/Thunder-1024` directory, does not compile as shipped, because its header and source both define `IV`. The XOF builds write exactly the 32 requested bytes.

Fix: return an error unless `digest_len_bits` equals `DIGEST_BIT_LENGTH`.

### Proposed fixes

The [Thunder team's 2026-11-24 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7X4B7OYKSJLRGQCNSH6QWJ4PXGAPMKT2/) adds an entry check to all 18 fixed-output implementations of Thunder-512, -768 and -1024, in the reference, optimized and additional trees of both the x86 and ARM directories: `CryptHash` returns −1 when `digest_len_bits` differs from `DIGEST_BIT_LENGTH`, before it reads the message or writes any output. This is the fix given above. The revised package, `Thunder_Implementations_Update.zip`, is attached to a [follow-up post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/DH2EXXECKGKQP6CHRYU5NJV776TPFVLM/) and was not evaluated.

### Reproducing

```sh
sh hash-33/reproduce_digest_length.sh
```

The driver never writes out of bounds itself; it measures the write extent inside a larger buffer.

## hash-33-3: Theorem 2's indifferentiability bound does not hold for Thunder-XOF-256 and -384, whose squeezing rate exceeds the capacity

Severity: Low
Status: Proof gap
Layer: Design
Affected: Theorem 2 and the collision and preimage bounds derived from it, as applied to Thunder-XOF-256 and Thunder-XOF-384, and the reference XOF code of the x86 and ARM trees, which follows the mode; Thunder-XOF-512 and the fixed-output instances are not affected
Discovery: Moderate
Exploitation: A generic distinguisher beats the printed bound, but needs about 2^319 (XOF-256) and 2^447 (XOF-384) queries for advantage 1/2, above the claimed levels; no attack below a claimed level is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #124](https://github.com/ngcc-dev/ngcc-harness/issues/124)

Theorem 2 (§4.2, physical p. 22), cited from [GHJ+25, Sect. 6], bounds the indifferentiability advantage by `1/2^c + (4c+2)Q²/2^b + (12Q+14Q²)/2^c + 5Q log2 Q/2^(b−c)`, assuming only `c ≥ 3` and `Q ≥ 8`. The squeezing rate `r'` does not appear. Fig. 2 (physical p. 5) outputs `Z[i] = right_r'(X)` and then sets `X ← P(X) ⊕ (0^r ‖ right_c(X))`. With `(c, r') = (576, 1280)` and `(832, 1152)` (Table 7, physical p. 12), each output block contains the whole capacity, and only `b − r'` = 320 or 448 state bits `H` stay hidden, as §3.1 (p. 14) states. The next block is `right_r'(P(H ‖ Z[i])) ⊕ (0^(r'−c) ‖ right_c(Z[i]))`, as in the reference code (`CryptHash_AlgorithmInstance.c:195–200, 335–368`).

A distinguisher makes one construction query on a random one-block message, and `Q − 1` permutation queries on guesses `H ‖ Z[1]`. It predicts `Z[2]` with probability about `(Q−1)/2^(b−r')`, while in the ideal world it succeeds with probability at most `Q/2^|M| + Q/2^r'`. At `Q = 2^128` its advantage is at least 2^−192.0 (XOF-256) and 2^−320.0 (XOF-384), against printed bounds of 2^−316.2 and 2^−572.2. The bound fails for every `Q` from 8 up to 2^252.2 and 2^380.2 respectively, and the collision and preimage bounds that follow the theorem add the same terms. The XOFs' only indifferentiability argument thus does not cover these parameters, although the distinguisher stays about 64 bits above each claimed level. In Thunder-XOF-512 (`r' < c`), 576 bits stay hidden, and guessing them stays below the printed bound.

Fix: Restrict Theorem 2 to `r' ≤ c`, or prove a bound with a `Q/2^(b−r')`-type term for `r' > c`.

### Reproducing

```sh
sh hash-33/reproduce_xof_squeeze_bound.sh
```

For each XOF in both reference trees, the witness links the unmodified code and rebuilds the one-block absorption state, checked against `Z[1]`. It predicts `Z[2]` and `Z[3]` from the published blocks and the hidden bits, with one flipped hidden bit as the control. It then evaluates the printed bound against the distinguisher. It takes about three seconds.
