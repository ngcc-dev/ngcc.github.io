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
Follow-up source: [MasterCube team's confirmation and erratum](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/)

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

The [MasterCube team's response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/) proposes emitting an additional block when only one bit remains for `10*1` padding and adding that case to the specification. This section records the proposal without evaluating it. The response attaches an erratum and a revised package, `MasterCubeV2.1.zip`, which were not evaluated.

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
Follow-up source: [MasterCube team's confirmation and erratum](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/)

As [reported on the CryptHash mailing list](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/2XVZUBVVMVXYKMSOBJOKY2IFHFMQUNEK/), the inverse in Algorithm 2 does not invert the published forward round, and the implementation differs from Algorithm 2 but still fails the inverse identity. In the code, the nonlinear calls are already reversed correctly, yet an extra exchange of the two slices remains; additionally, the forward `MixColumns` is reused although its inverse is `J MixColumns J`, where `J` exchanges the slices.

This matters to the complete hash: MasterCube's `Cube-f` transformation XORs the forward branch with a branch explicitly designed as its inverse, while the reference and optimized hashing paths execute the defective branch. Correcting the two operations changes the transformation and resulting digests. The finding invalidates conformance and the archived inverse-branch description, but it does not establish noninjectivity of the forward permutation or by itself give a hash collision or preimage attack.

The MasterCube team confirmed that the old Algorithm 2 was not a genuine inverse because its pseudocode omitted the slice swap.

### Proposed fixes

The [MasterCube team's response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IG2TAQNA7YHL4JLOOWBTJGKBVVVESWZK/) proposes adding the missing slice swap to Algorithm 2 and explaining how to reuse `MixColumns` for the inverse. This section records the proposal without evaluating the team's further claims about its effect on proofs, design rationale, or performance. The response attaches an erratum and a revised package, `MasterCubeV2.1.zip`, which were not evaluated.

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
Follow-up source: [2026-12-18 AArch64 follow-up on GitHub issue #206](https://github.com/ngcc-dev/ngcc-harness/issues/206#issuecomment-7841015718)

`_sponge_absorb_helper` computes `message_bytes = (message_bits + 7) / 8` in `uint64_t` and copies the final partial block with `memcpy(last_block, message + last_index, message_bytes - last_index)`, where `last_index` is the offset of the last full block and `last_block` is a 136-byte stack array (reference `MasterCube-512.c:310,312,315–316`; the same lines in -768 and -1024). For the seven declared lengths from 2^64 − 7 to 2^64 − 1 bits the sum wraps, `message_bytes` is 0 and the copy size becomes about 2^64 − 2^61; byte-aligned lengths do not wrap. The optimized (`MasterCube-512.c:371,377`, `MasterCube-768.c:372,379`, `MasterCube-1024.c:377,383`) and additional implementations use the same expression. The specification allows messages of up to 2^64 − 1 bits (physical p. 9), but such a message cannot be held in memory, so only a caller that declares a length it does not supply reaches this.

Under AddressSanitizer, a 4 KiB buffer declared as 2^64 − 1 and 2^64 − 7 bits overflowed `last_block` at the cited `memcpy` in all nine x86 trees, while 2^64 − 8 did not; `"abc"` hashed with one digest per instance across the trees. On x86-64 the source address is non-canonical, so plain builds fault on the first read before writing: GCC 15 `-O2` with the distribution's default `_FORTIFY_SOURCE` aborts with "buffer overflow detected", and builds without it and Clang 21 end in SIGSEGV.

Extended on 2026-12-19: source inspection confirms that on AArch64 the three `ARM/Resource_Optimized_Implementation` trees enable `MCUBE_USE_SSE2NEON` (`MasterCube-{512,768,1024}.c:7–9`) and execute the same wrap and `memcpy(last_block, message + last_index, message_bytes - last_index)` (`MasterCube-512.c:1172,1178`, `MasterCube-768.c:936,942`, `MasterCube-1024.c:922,928`; scalar fallback at `:448,454`, `:448,454`, `:437,443`). Exact arithmetic confirms `last_index = 2^61 − δ` (`0x1fffffffffffffe0`, `0x1fffffffffffffe8`, `0x1ffffffffffffff0`, so `δ = 32, 24, 16` bytes for `-512`, `-768`, `-1024`), whose low 56 bits equal `−δ` (mod 2^56), so under Linux AArch64 Top Byte Ignore (TBI, ignoring bits 63:56) `message + last_index` resolves to `message − δ`. In the 2026-12-18 follow-up, the reporter supplies a `qemu-aarch64` reproducer (`-O2 -static -D_FORTIFY_SOURCE=0`) reporting 7,376–7,640 caller-canary bytes overwritten before `SIGSEGV` for 2^64 − 1 and 2^64 − 7 bits (0 for byte-aligned controls 2^64 − 8 and 2^64 − 16) across the reference and ARM resource-optimized trees, with `_FORTIFY_SOURCE` still aborting and `memcpy` never returning. This host has no AArch64 cross-compiler or `qemu-aarch64`, so that run was not executed here; severity remains Low.

Fix: Compute `message_bytes = message_bits / 8 + (message_bits % 8 != 0)`, or reject lengths above `UINT64_MAX − 7`, and copy at most one block into `last_block`, in every tree.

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

Section 2.1.4 (physical p. 7) defines RC[i] = [0x243F ⊕ i, 0x6A88 ⊕ i, 0x85A3 ⊕ i, 0x08D3 ⊕ i, 0x1319 ⊕ i, 0x8A2E ⊕ i, 0x0370 ⊕ i, 0x7344 ⊕ i] and XORs it into the first row of A0xy. Section 2.1.2 (p. 6) writes a row as [r0 … r7], and Figure 4 fixes its orientation: MixRows updates r0 from the first, third and seventh cells, and ShiftRows moves the rows of A0xy towards r0. `AddConstant` (`MasterCube-512.c:202–216`, the same in the other instances) reads the byte table `44 73 70 03 … 88 6A 3F 24` through a `uint16_t` pointer, so `row[0][0..7]` receive 0x7344, 0x0370, …, 0x243F: the printed vector reversed. ShiftRows (`:55–88`) and MixRows (`:90–113`) use `row[y][j]` as r_j in the printed orientation, so the reversal is not a relabelling of the columns.

As shipped, each instance reproduces all 4,097 KAT_2_12 vectors and both Appendix A vectors (physical p. 27). With only the byte table in the printed order, each reproduces none, and the empty-message MasterCube-512 digest begins `3e39417a836cd364` instead of `5e2373009fd9c5b7`. The specification's own test vectors therefore follow the code. The table is also read through a `uint16_t` cast, so the code gives these digests only on little-endian hosts.

Fix: Print RC[i] in the order the code applies it, or state that the first listed word goes to r7.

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
Follow-up source: [Yang et al.'s revised CryptVerify report, item cv-5e1a9a4e79](https://cryptverify-ngcc.github.io/) ([announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/OROKGTVREGTRN7RVWQLZLRY6TYLDLNGV/))

Cube-f is a ZIP construction (§2.2, Figure 6): nine forward rounds of the 18-round Cube-p are XORed with the inverse of the other nine. Algorithm 4 (physical p. 9) writes the inverse branch as `for i ← 0 to 8: A′ ← Cube-p-ir(A′, RC[i])`, which applies RC[0], RC[1], …, RC[8] in ascending order: the constants of the forward branch. `_core_inverse` (`MasterCube-512.c:245–277`, the same in the other instances) runs i from 8 down to 0 with `AddConstant(state, i + 9)` (`:248–249`). It applies RC[17], RC[16], …, RC[9], the inverse of rounds 9 to 17. The hard-wired offset 9 holds only for 18 rounds.

As shipped, each instance reproduces all 4,097 KAT_2_12 vectors and both Appendix A vectors (physical p. 27). With only the inverse-branch constants taken as Algorithm 4 prints them, each reproduces none. On the Appendix A message `5D9B`, MasterCube-512 then gives a digest beginning `A0EE2439` instead of `C6ADAAFA`. The specification's own test vectors follow the code.

Fix: Write the inverse branch of Algorithm 4 as `for i ← 8 downto 0: A′ ← Cube-p-ir(A′, RC[i + 9])`.

### Reproducing

```sh
sh hash-17/reproduce_inverse_constants.sh
```

The script regenerates the three KAT_2_12 files with the submitted generator and checks them against `hash-17/kat.sha256`. It then compares the shipped build with one that applies RC[0], …, RC[8] in Algorithm 4's loop order, on every vector and on Appendix A. It takes about 6 seconds.
