<!-- synchronized report: hash-17/report.md -->
Candidate: MasterCube
Family: Symmetric (sponge, AndRX permutation)
Archive: [MasterCube.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/MasterCube.zip) (SHA-256: `1f9773b8ece90152a6a9adc632a7112c9afc670a5d28b7f1e9ac111e5eea8f13`)

## hash-17-1: Trivial collisions at every rate boundary

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All submitted reference, optimized and additional implementations, all three parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [MasterCube team's confirmation and erratum](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/); [MasterCube team's 2026-12-23 confirmation](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/)

The following collision was verified against MasterCube-512:

- Input 1: 958 one bits, encoded in 120 bytes of `ff` with length 958 bits
- Input 2: 959 one bits, encoded in the same buffer with length 959 bits

Both produce:

`847a067d6eb9078d5c3ce3e3f08fbfd3a1488eb6e89909144db1a76d5fcb9a097fef21b4927bb6fe0a1bb2769ef0f249734550c1e8acfa0023a1281d12131bf6`

The implementation attempts to apply `pad10*1` in a single rate block. When the message length is `r-1 mod r`, only one bit remains. The opening and closing delimiter bits are ORed into the same position instead of emitting the additional block required by the specification.

Consequently, for any prefix `P` of length `r-2 mod r`, the implementation gives `H(P) = H(P || 1)`. The same defect was reproduced at 702/703 bits for MasterCube-768 and 446/447 bits for MasterCube-1024. It directly violates the claimed 256-, 384-, and 512-bit collision strengths and is an implementation error rather than an attack on the specified permutation.

The MasterCube team subsequently confirmed the one-bit padding error. The archived Round 1 implementation assessed here remains affected.

The runtime witness exercises the three reference builds; source inspection confirms the identical padding helper in every submitted optimized and additional tree.

### Proposed fixes

The [MasterCube team's response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/) proposes emitting an additional block when only one bit remains for `10*1` padding and adding that case to the specification. This section records the proposal without evaluating it. The response attaches an erratum and a revised package, `MasterCubeV2.1.zip`, which were not evaluated. The team's [2026-12-23 follow-up](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/) reiterates that `MasterCubeV2.1.zip` and `erratum.pdf` address this issue (still not evaluated).

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C hash-17
tools/ngcc_attack hash-collide-rate hash-17/lib/libMasterCube-512.so 959
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## hash-17-2: The specified and implemented inverse rounds do not invert the forward round

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specification and reference/optimized implementations, all parameter sets
Discovery: Moderate
Exploitation: Construction and conformance failure; no collision demonstrated
Credit: ISCAS (archive sender `Cryptanalysts001`)
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/2XVZUBVVMVXYKMSOBJOKY2IFHFMQUNEK/)
Follow-up source: [MasterCube team's confirmation and erratum](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/); [MasterCube team's 2026-12-23 confirmation](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/)

As [reported on the CryptHash mailing list](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/2XVZUBVVMVXYKMSOBJOKY2IFHFMQUNEK/), the inverse in Algorithm 2 does not invert the published forward round, and the implementation differs from Algorithm 2 but still fails the inverse identity. In the code, the nonlinear calls are already reversed correctly, yet an extra exchange of the two slices remains; additionally, the forward `MixColumns` is reused although its inverse is `J MixColumns J`, where `J` exchanges the slices.

This matters to the complete hash: MasterCube's `Cube-f` transformation XORs the forward branch with a branch explicitly designed as its inverse, while the reference and optimized hashing paths execute the defective branch. Correcting the two operations changes the transformation and resulting digests. The finding invalidates conformance and the archived inverse-branch description, but it does not establish noninjectivity of the forward permutation or by itself give a hash collision or preimage attack.

The MasterCube team confirmed that the old Algorithm 2 was not a genuine inverse because its pseudocode omitted the slice swap.

### Proposed fixes

The [MasterCube team's response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/) proposes adding the missing slice swap to Algorithm 2 and explaining how to reuse `MixColumns` for the inverse. This section records the proposal without evaluating the team's further claims about its effect on proofs, design rationale, or performance. The response attaches an erratum and a revised package, `MasterCubeV2.1.zip`, which were not evaluated. The team's [2026-12-23 follow-up](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/) reiterates that `MasterCubeV2.1.zip` and `erratum.pdf` address this issue (still not evaluated).

### Reproducing

The witness uses the submitted MasterCube-512 round functions. On the mailing-list state `(left,right)=(1,0)`, a forward round followed by the submitted inverse returns `(0,1)`; the corrected inverse returns the input exactly.

```sh
cc -O2 -std=c99 -Ihash-17/MasterCube/Implementations/Reference_Implementation/MasterCube-512 \
  hash-17/reproduce_inverse.c -o /tmp/mastercube-inverse
/tmp/mastercube-inverse
```

Expected output:

```text
CONFIRMED: forward round followed by submitted inverse swaps the slices
CONTROL: corrected inverse recovers the input exactly
```

## hash-17-3: Seven declared lengths just below 2^64 wrap the last-block copy size

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MasterCube-512, -768 and -1024; reference, optimized and additional x86 resource-optimized implementations; additional ARM and AVX-512 implementations by source
Discovery: Trivial
Exploitation: AddressSanitizer reports a memcpy of about 2^64 − 2^61 bytes into the stack array `last_block` only when the caller declares one of the bit lengths 2^64 − 7 to 2^64 − 1 without supplying the message; such a message cannot be held in memory
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #206](https://github.com/ngcc-dev/ngcc-harness/issues/206)
Follow-up source: [2026-12-18 AArch64 follow-up on GitHub issue #206](https://github.com/ngcc-dev/ngcc-harness/issues/206#issuecomment-7841015718); [MasterCube team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/)

`_sponge_absorb_helper` computes `message_bytes = (message_bits + 7) / 8` in `uint64_t` and copies the final partial block with `memcpy(last_block, message + last_index, message_bytes - last_index)`, where `last_index` is the offset of the last full block and `last_block` is a 136-byte stack array (reference `MasterCube-512.c:310,312,315–316`; the same lines in -768 and -1024). For the seven declared lengths from 2^64 − 7 to 2^64 − 1 bits the sum wraps, `message_bytes` is 0 and the copy size becomes about 2^64 − 2^61; byte-aligned lengths do not wrap. The optimized (`MasterCube-512.c:371,377`, `MasterCube-768.c:372,379`, `MasterCube-1024.c:377,383`) and additional implementations use the same expression. The specification allows messages of up to 2^64 − 1 bits (physical p. 9), but such a message cannot be held in memory, so only a caller that declares a length it does not supply reaches this.

Under AddressSanitizer, a 4 KiB buffer declared as 2^64 − 1 and 2^64 − 7 bits overflowed `last_block` at the cited `memcpy` in all nine x86 trees, while 2^64 − 8 did not; `"abc"` hashed with one digest per instance across the trees. On x86-64 the source address is non-canonical, so plain builds fault on the first read before writing: GCC 15 `-O2` with the distribution's default `_FORTIFY_SOURCE` aborts with "buffer overflow detected", and builds without it and Clang 21 end in SIGSEGV.

Extended on 2026-12-19: source inspection confirms that on AArch64 the three `ARM/Resource_Optimized_Implementation` trees enable `MCUBE_USE_SSE2NEON` (`MasterCube-{512,768,1024}.c:7–9`) and execute the same wrap and `memcpy(last_block, message + last_index, message_bytes - last_index)` (`MasterCube-512.c:1172,1178`, `MasterCube-768.c:936,942`, `MasterCube-1024.c:922,928`; scalar fallback at `:448,454`, `:448,454`, `:437,443`). Exact arithmetic confirms `last_index = 2^61 − δ` (`0x1fffffffffffffe0`, `0x1fffffffffffffe8`, `0x1ffffffffffffff0`, so `δ = 32, 24, 16` bytes for `-512`, `-768`, `-1024`), whose low 56 bits equal `−δ` (mod 2^56), so under Linux AArch64 Top Byte Ignore (TBI, ignoring bits 63:56) `message + last_index` resolves to `message − δ`. In the 2026-12-18 follow-up, the reporter supplies a `qemu-aarch64` reproducer (`-O2 -static -D_FORTIFY_SOURCE=0`) reporting 7,376–7,640 caller-canary bytes overwritten before `SIGSEGV` for 2^64 − 1 and 2^64 − 7 bits (0 for byte-aligned controls 2^64 − 8 and 2^64 − 16) across the reference and ARM resource-optimized trees, with `_FORTIFY_SOURCE` still aborting and `memcpy` never returning. This host has no AArch64 cross-compiler or `qemu-aarch64`, so that run was not executed here; severity remains Low.

Fix: Compute `message_bytes = message_bits / 8 + (message_bits % 8 != 0)`, or reject lengths above `UINT64_MAX − 7`, and copy at most one block into `last_block`, in every tree.

### Proposed fixes

In their [2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/), the MasterCube team states that this issue is fixed in `MasterCubeV2.1.zip` and documented in `erratum.pdf`. This section records the team's statement without evaluating V2.1.

### Reproducing

```sh
sh hash-17/reproduce_length_wrap.sh
```

The witness builds the reference, optimized and additional x86 resource-optimized trees of all three instances with AddressSanitizer, and requires the `last_block` overflow at a `memcpy(last_block, …)` line for 2^64 − 1 and 2^64 − 7 bits, none at 2^64 − 8, and one `"abc"` digest per instance. It takes about 7 seconds.

## hash-17-4: AddConstant applies the eight round-constant words in the reverse of the order given in Section 2.1.4

Severity: Low
Status: Confirmed
Layer: Design
Affected: MasterCube-512, -768 and -1024; specification §2.1.4 against Appendix A; reference implementation
Discovery: Moderate
Exploitation: An implementation that follows §2.1.4 computes a different function and reproduces none of the KATs or Appendix A vectors; the constants stay distinct, and no security consequence was identified
Credit: Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-12-12
Original source: [Yang et al.'s revised CryptVerify report, item cv-6078b328f9](https://cryptverify-ngcc.github.io/) ([announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/OROKGTVREGTRN7RVWQLZLRY6TYLDLNGV/))
Follow-up source: [MasterCube team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/)

Section 2.1.4 (physical p. 7) defines RC[i] = [0x243F ⊕ i, 0x6A88 ⊕ i, 0x85A3 ⊕ i, 0x08D3 ⊕ i, 0x1319 ⊕ i, 0x8A2E ⊕ i, 0x0370 ⊕ i, 0x7344 ⊕ i] and XORs it into the first row of A0xy. Section 2.1.2 (p. 6) writes a row as [r0 … r7], and Figure 4 fixes its orientation: MixRows updates r0 from the first, third and seventh cells, and ShiftRows moves the rows of A0xy towards r0. `AddConstant` (`MasterCube-512.c:202–216`, the same in the other instances) reads the byte table `44 73 70 03 … 88 6A 3F 24` through a `uint16_t` pointer, so `row[0][0..7]` receive 0x7344, 0x0370, …, 0x243F: the printed vector reversed. ShiftRows (`:55–88`) and MixRows (`:90–113`) use `row[y][j]` as r_j in the printed orientation, so the reversal is not a relabelling of the columns.

As shipped, each instance reproduces all 4,097 KAT_2_12 vectors and both Appendix A vectors (physical p. 27). With only the byte table in the printed order, each reproduces none, and the empty-message MasterCube-512 digest begins `3e39417a836cd364` instead of `5e2373009fd9c5b7`. The specification's own test vectors therefore follow the code. The table is also read through a `uint16_t` cast, so the code gives these digests only on little-endian hosts.

Fix: Print RC[i] in the order the code applies it, or state that the first listed word goes to r7.

### Proposed fixes

In their [2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/), the MasterCube team states that this issue is fixed in `MasterCubeV2.1.zip` and documented in `erratum.pdf`. This section records the team's statement without evaluating V2.1.

### Reproducing

```sh
sh hash-17/reproduce_round_constant_order.sh
```

The script regenerates the three KAT_2_12 files with the submitted generator, checks them against `hash-17/kat.sha256`, and compares the shipped and printed-order builds on every vector and on Appendix A. It takes about 6 seconds.

## hash-17-5: Algorithm 4 gives the inverse branch of Cube-f the constants RC[0..8], while the code and Appendix A use RC[17..9]

Severity: Low
Status: Confirmed
Layer: Design
Affected: MasterCube-512, -768 and -1024; specification Algorithm 4 against Appendix A; reference implementation
Discovery: Moderate
Exploitation: An implementation that follows Algorithm 4 computes a different function and reproduces none of the KATs or Appendix A vectors; no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-12-12
Follow-up source: [Yang et al.'s revised CryptVerify report, item cv-5e1a9a4e79](https://cryptverify-ngcc.github.io/) ([announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/OROKGTVREGTRN7RVWQLZLRY6TYLDLNGV/)); [MasterCube team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/)

Cube-f is a ZIP construction (§2.2, Figure 6): nine forward rounds of the 18-round Cube-p are XORed with the inverse of the other nine. Algorithm 4 (physical p. 9) writes the inverse branch as `for i ← 0 to 8: A′ ← Cube-p-ir(A′, RC[i])`, which applies RC[0], RC[1], …, RC[8] in ascending order: the constants of the forward branch. `_core_inverse` (`MasterCube-512.c:245–277`, the same in the other instances) runs i from 8 down to 0 with `AddConstant(state, i + 9)` (`:248–249`). It applies RC[17], RC[16], …, RC[9], the inverse of rounds 9 to 17. The hard-wired offset 9 holds only for 18 rounds.

As shipped, each instance reproduces all 4,097 KAT_2_12 vectors and both Appendix A vectors (physical p. 27). With only the inverse-branch constants taken as Algorithm 4 prints them, each reproduces none. On the Appendix A message `5D9B`, MasterCube-512 then gives a digest beginning `A0EE2439` instead of `C6ADAAFA`. The specification's own test vectors follow the code.

Fix: Write the inverse branch of Algorithm 4 as `for i ← 8 downto 0: A′ ← Cube-p-ir(A′, RC[i + 9])`.

### Proposed fixes

In their [2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/TR3DZCEEWJK3W4BU7OQUEXDT6BIKG5IA/), the MasterCube team states that this issue is fixed in `MasterCubeV2.1.zip` and documented in `erratum.pdf`. This section records the team's statement without evaluating V2.1.

### Reproducing

```sh
sh hash-17/reproduce_inverse_constants.sh
```

The script regenerates the three KAT_2_12 files with the submitted generator and checks them against `hash-17/kat.sha256`. It then compares the shipped build with one that applies RC[0], …, RC[8] in Algorithm 4's loop order, on every vector and on Appendix A. It takes about 6 seconds.

## hash-17-6: Tables 6 and 7 do not match the specification's own formulas, overstating second-preimage margins by about 17 bits

Severity: Low
Status: Confirmed
Layer: Design
Affected: MasterCube-512, MasterCube-768 and MasterCube-1024 specification (Tables 6 and 7, physical p. 16); no implementation is affected
Discovery: Trivial
Exploitation: None; Table 7 overstates concrete second-preimage margins by 16.59 to 16.89 bits (and Table 6 understates MasterCube-768's preimage formula by 1 bit), but all corrected workloads (2^521.9, 2^777.5 and 2^1032.8) remain 8.8 to 9.9 bits above the 512-, 768- and 1024-bit NGCC targets
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; natural-logarithm root-cause identification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #355](https://github.com/ngcc-dev/ngcc-harness/issues/355)

Table 1 (physical/printed p. 4) fixes the MasterCube-512, -768 and -1024 sponge parameters as rates `r = 960, 704, 448` bits, capacities `c = 576, 832, 1088` bits (`b = r + c = 1536` bits), and hash sizes `n = 512, 768, 1024` bits. Section 2.3 (p. 9) bounds the input message length at `2^64 - 1` bits, and Table 2 and §3.1 (physical/printed p. 10) state the claimed (second-)preimage security levels (`512, 768, 1024` bits) alongside the transformation-sponge workloads `2^{c-1}` and `2^c / |M|`. Sections 4.3.2 (p. 15) and 4.3.3 (pp. 15–16) repeat the theoretical preimage workload `2^n + 2^{c-1}` and second-preimage workload `2^c / |P|` (requiring `n < c - log_2(|P|)` for `|P| < 2^{c/2}`). Tables 6 and 7 (p. 16) then tabulate concrete numerical entries that disagree with these formulas:

- **Table 6 (preimage workload `2^n + 2^{c-1}`).** Because `c - 1 = 575, 831, 1087` exceeds `n` by `63` bits in every instance, `log_2(2^n + 2^{c-1}) = (c - 1) + log_2(1 + 2^{-63}) ≈ c - 1`, giving `2^575`, `2^831` and `2^1087`. Table 6 prints `2^575`, `2^830` and `2^1087`, understating MasterCube-768 by 1 bit.
- **Table 7 (second-preimage workload `2^c / |P|`).** At the maximum message length `2^64 - 1` bits, the maximum block count `|P|` is `(2^64 - 1) / r ≈ 1.922 × 10^16, 2.620 × 10^16, 4.118 × 10^16` (whether evaluated as the exact ratio `(2^64 - 1) / r`, its floor or ceiling, or the `pad10*1`-padded count `⌈(2^64 + 1) / r⌉`; all agree in `log_2(|P|)` to better than `10^-15` bits, with `log_2(|P|) = 54.0931, 54.5406, 55.1926 < c / 2`). Exact arbitrary-precision evaluation of `c - log_2(|P|)` gives `2^521.91`, `2^777.46` and `2^1032.81` (`2^521.9`, `2^777.5`, `2^1032.8`), whereas Table 7 prints `2^538.5`, `2^794.2` and `2^1049.7` — overstating the concrete second-preimage margins by `+16.59`, `+16.74` and `+16.89` bits.
- **Root cause.** Computing `c - ln((2^64 - 1) / r)` with the natural logarithm instead of `log_2` gives `538.5055 → 538.5`, `794.1954 → 794.2` and `1049.7434 → 1049.7`, matching every printed tenth of a bit in Table 7 (omitting `(1 - ln 2) · log_2(|P|) ≈ 0.30685 · log_2(|P|) = 16.59` to `16.89` bits).
- **Control and impact.** Table 8 (p. 17) is unaffected: `max(2^{n-b}, 2^{-n})` evaluates to `2^{-512}`, `2^{-768}` and `2^{-512}`, matching the printed length-extension bounds exactly. All three corrected Table 7 workloads remain `+9.91`, `+9.46` and `+8.81` bits above the claimed `512`-, `768`- and `1024`-bit targets, so the finding is a specification arithmetic error with no attack against any MasterCube instance or implementation.

Fix: Update Table 6's MasterCube-768 concrete workload from `2^830` to `2^831` and Table 7's concrete second-preimage workloads from `2^538.5`, `2^794.2` and `2^1049.7` to `2^521.9`, `2^777.5` and `2^1032.8` (computed with `log_2(|P|)`).

### Reproducing

```sh
python3 -B hash-17/reproduce_table67_arithmetic.py
```

The script checks the printed entries of Tables 1, 6, 7 and 8 and §§2.3, 3.1, 4.3.2–4.3.3 in `hash-17/hash-17-spec.pdf` via `pdftotext` (when available), recomputes Tables 6, 7 and 8 in arbitrary-precision `Decimal` arithmetic, verifies the `c - ln((2^64 - 1) / r)` root cause to 0.1 bits, and confirms that all corrected workloads remain above `n`. It takes under 1 second.

## hash-17-7: Section 4.6 applies invertible-permutation quantum sponge bounds to the non-invertible 1536-bit ZIP transformation Cube-f, with a displayed-term crossover at 2^87.6 queries for MasterCube-1024

Severity: Low
Status: Proof gap
Layer: Design
Affected: MasterCube-512, MasterCube-768, and MasterCube-1024 in hash-17-spec.pdf §4.6 (pp. 17–18)
Discovery: Moderate
Exploitation: Proof gap with no new collision or preimage attack shown (existing breaks are filed in hash-17-1 and hash-17-2). Theorem 2 misstates the 1536-bit unkeyed ZIP function Cube-f as the XOR of two independent 512-bit PRPs and conflates fixed points with differential characteristics; Theorem 3 and Corollaries 1–2 invoke Alagic et al.'s invertible-permutation sponge bound (assuming Cube-f in S_{2^1536} with inverse oracle Cube-f^-1) for a non-invertible ZIP function, and the displayed O(q^5 * n * 2^-min(r,c)) term (which carries an unspecified leading constant) has unit-constant crossovers at 2^113.4, 2^138.9, and 2^87.6 queries—far below the claimed and generic quantum targets
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (MasterCube §4.6 quantum proof audit triggered during quantum sponge / sum-of-permutations cross-review against Anthropic's crypto-notes notes 000094 and 000098); independently reported by LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-22
Follow-up source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/YXQ2X523EQ2X4JMIE6GUPOYNBQSHZJWM/), posted after this entry was published; [MasterCube team's 2026-12-29 UTC Section 4.6 revision reply](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/LTWJGWWWCH4HUNYICTLZEBYHWFSCUILG/)

In `hash-17-spec.pdf` (32 pp., v2.0, June 2026; physical == printed pages), Section 4.6 (pp. 16–18) argues post-quantum collapsing, collision, and preimage security for MasterCube-512, MasterCube-768, and MasterCube-1024. The section does not match MasterCube's actual 1536-bit non-invertible ZIP transformation `Cube-f`, and even its misapplied quantum sponge corollaries fail to certify security anywhere near the claimed or generic quantum levels (audited during quantum sponge and sum-of-permutations proof cross-review against [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/tree/main/notes/000094-sponge-quantum-indifferentiable) and note [000098](https://github.com/anthropics/crypto-notes/tree/main/notes/000098-sum-of-permutations-indifferentiable)):

1. **Non-invertible 1536-bit ZIP construction.** Table 1 and §2 (p. 4) fix a `b = r + c = 1536`-bit state (`r = 960, 704, 448`; `c = 576, 832, 1088`; `n = 512, 768, 1024`), and §2.2 Figure 6 / Algorithm 4 (pp. 8–9) define `Cube-f(A) = P_1(A) ⊕ P_2(A)` as the non-invertible ZIP transformation XORing 9 forward rounds of `Cube-p` with 9 inverse rounds. Sections 3.1 (p. 10) and 4.3.2 (p. 15) explicitly emphasize that `Cube-f` is non-invertible so `f^{-1}` cannot be evaluated. The submitted code matches this 1536-bit ZIP design (`uint16_t row[12][8]` and `N_ROUNDS = 18` in `zip_prf` at Reference `MasterCube-{512,768,1024}.c:279–299`, and `__m256i state[6]` in `zip_prf_avx2` at Optimized `MasterCube-{512,768,1024}.c:333–351`; separately, `hash-17-2` and `hash-17-5` note specification/code defects in the inverse branch).
2. **Theorem 2 and Lemma 1 gaps (p. 17).** Theorem 2 claims `Cube-f` is zero-preimage resistant, but its proof models `Cube-f` as *"the XOR of two independent 512-bit PRPs"* — wrong width (`512` vs `1536` bits), and two fixed unkeyed public 9-round permutations are not independent keyed PRPs. It then characterizes a zero-preimage as `Cube-p(y) ⊕ Cube-p^{-1}(y) = 0`, which is a single-input fixed-point equation `(P_1 ∘ P_2^{-1})(z) = z` rather than a two-input differential characteristic, so differential trail bounds on `Cube-p` do not bound it. Worse, Theorem 1 (citing Unruh `[22]`, ref. p. 27) requires zero-preimage resistance of `Cube-f` **restricted to its `c`-bit capacity (right) half**, not full-state zeros; a random 1536-bit transformation has `~2^r` capacity-zero preimages (`2^{960}`, `2^{704}`, `2^{448}`), reachable by Grover search in `O(2^{c/2})` queries (`2^{288}`, `2^{416}`, `2^{544}`). Immediately after Theorem 2, p. 17 concludes without proof that `Cube-f` is collapsing (never checking Theorem 1's left- and right-half restricted collapsing hypotheses) and states Lemma 1 (*"If Cube-f is a collapsing function, then MasterCube is also a collapsing function"*) without proof while dropping Theorem 1's half-restricted hypotheses.
3. **Theorem 3 and Corollaries 1–2 model mismatch, displayed-term crossovers, and typos (p. 18).** Theorem 3 cites Alagic et al. `[2]` (FOCS 2025 / ePrint `2025/731`, ref. p. 25) solely for lifting single-squeeze quantum indifferentiability to arbitrary squeezing, leaving the core single-squeeze premise conditional and unproved for `Cube-f`. Corollaries 1 and 2 then assume `Cube-f ∈ S_{{0,1}^{r+c}}` is a uniformly random **invertible permutation** with quantum query access to both `Cube-f` and `Cube-f^{-1}` (`A^{Cube-f, Cube-f^{-1}}`), directly contradicting MasterCube's non-invertible ZIP transformation design. Moreover, because the printed `O(q^5 · n · 2^{-min(r,c)})` bound is an asymptotic big-`O` expression with an unspecified leading constant, it gives no concrete certified security level; even setting the omitted constant to `1`, `min(r, c)` equals `c = 576` (`-512`), `r = 704` (`-768`), and `r = 448` (`-1024`), so the displayed term `q^5 · n · 2^{-min(r,c)}` crosses `1` at `q = (2^{min(r,c)} / n)^{1/5}`:
   - **MasterCube-512**: unit-constant crossover **`2^{113.40}`** queries (`2^{115.20}` without `n`), vs generic quantum collision/preimage `2^{170.7}` / `2^{256}` (claimed classical `256` / `512`).
   - **MasterCube-768**: unit-constant crossover **`2^{138.88}`** queries (`2^{140.80}` without `n`), vs generic quantum collision/preimage `2^{256}` / `2^{384}` (claimed classical `384` / `768`).
   - **MasterCube-1024**: unit-constant crossover **`2^{87.60}`** queries (`2^{89.60}` without `n`), vs generic quantum collision/preimage `2^{341.3}` / `2^{512}` (claimed classical `512` / `1024`) — **25.80 bits lower than MasterCube-512** and **51.28 bits lower than MasterCube-768** under the specification's own displayed term.
   - Two formal transcription typos also appear on p. 18: Corollary 1 writes `m = m'` instead of `m ≠ m'` (making the event trivially satisfied with probability `1`), and Corollary 2 targets a single-block digest `y ∈ {0,1}^r` — mismatching MasterCube-768's 2-block (`n = 768 > r = 704`) and MasterCube-1024's 3-block (`n = 1024 > 2r = 896`) squeezing — while binding `m'` in the probability subscript against free `m` inside `MasterCube(m)`.

No new collision or preimage attack on MasterCube is shown from these Section 4.6 proof gaps (existing breaks remain filed in `hash-17-1` and `hash-17-2`), so the finding is rated Low with status Proof gap.

Fix: Replace Section 4.6's invertible-permutation corollaries with a quantum security analysis for a **transformation-based** (or sum-of-permutations / ZIP) 1536-bit sponge (e.g., citing quantum indifferentiability of the transformation sponge and sum-of-permutations results directly, with explicit concrete query bounds), prove Unruh's capacity-half zero-preimage and half-restricted collapsing conditions rather than full-state fixed points of 512-bit PRPs, and correct Corollary 1 (`m ≠ m'`) and Corollary 2 (`y ∈ {0,1}^n`, matching multi-block squeezing and bound variable `m`).

### Proposed fixes

In a [CryptHash Forum reply on 2026-12-29 UTC](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/LTWJGWWWCH4HUNYICTLZEBYHWFSCUILG/) (`2026-12-29 23:24:29 UTC` / `2026-12-30T00:24:29+01:00`), the MasterCube team (`GongZheng`) confirms the Section 4.6 issues (citing `hash-17-7`), notes that MasterCube's design and implementations are unchanged, and attaches a 7-page draft replacement (`MasterCube_Section_4_6_Quantum_Security_Revision.pdf`). The draft replaces the invertible-permutation corollaries and 512-bit PRP argument with: (1) an asymptotic collapsing argument via Unruh `[22, Theorem 16]` (`n >= r`) and Czajkowski et al. `[10, Theorem 23, Lemmas 24–25]` (`d = min(n, r) < r`) when the 1536-bit block function is modeled as a uniform random function `F` or quantum-indistinguishable PRF family (explicitly noting on p. 2 that Algorithm 4's two public branches do not form a secret-key oracle family and disclaiming a collapsing proof for the fixed public transformation `Cube-f`); and (2) explicit Zhandry compressed-oracle bounds (`P_col <= min{1, 18 Q_col^2 (3 Q_col + 1) 2^{-c} + 216 s^{2s} Q_col^3 2^{-n}}` and `P_pre(y) <= min{1, 18 Q_pre^2 (3 Q_pre + 1) 2^{-b} + 18 s^s Q_pre^2 2^{-n}}` for `F`-independent targets `y`, with `Q_col = q + 2h`, `Q_pre = q + h`, `h = ℓ + s - 1`, `s = ceil(n / r)`) modeling `Cube-f` directly as a monolithic uniform random function `F : {0,1}^{1536} -> {0,1}^{1536}` with forward-only quantum oracle `U_F`.

Three scope limits remain in that proposed draft: (i) Lemmas 1 and 2 model `Cube-f` as an opaque monolithic random function `F` rather than proving quantum indifferentiability or reducing the public two-branch ZIP sum `Cube-f(x) = P_1(x) ⊕ P_2(x)` (where a quantum adversary can query the public 9-round component permutations `P_1^{\pm 1}` and `P_2^{\pm 1}` separately) to `F`; (ii) its given-message second-preimage remark (p. 6, for `F`-independent `m_0`) reduces to Lemma 1 at `O(Q^3 2^{-n})` (`~2^{n/3}`) rather than `~2^{n/2}`; and (iii) both Corollary 1 and Lemma 1 assume injective `10*1` padding, which requires the separate `hash-17-1` rate-boundary fix. Recording this proposal does not alter the archived Round-1 assessment (`Low / Proof gap / Design`).

### Reproducing

```sh
python3 -B hash-17/reproduce_zip_qrom_proof_gap.py
```

The script inspects `MasterCube-{512,768,1024}.c` in both `Reference_Implementation` and `Optimized_Implementation` under `hash-17/MasterCube/Implementations/` to confirm the 1536-bit state, 18-round two-branch ZIP source structure (`zip_prf` / `zip_prf_avx2`, without proving non-invertibility from source patterns alone), `(r, c, n)` parameters, and 1/2/3-block squeezing, then recomputes the unit-constant crossovers of the displayed `q^5 · n · 2^{-min(r,c)}` term (`2^{113.40}`, `2^{138.88}`, `2^{87.60}`; without `n`: `2^{115.20}`, `2^{140.80}`, `2^{89.60}`) in arbitrary-precision `Decimal` arithmetic. It checks only the archived Round-1 submission and does not test or validate the 2026-12-29 UTC proposed Section 4.6 draft. It uses only the Python 3 standard library and takes under 1 second.
