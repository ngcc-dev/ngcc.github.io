<!-- synchronized report: hash-03/report.md -->
Candidate: C Hash
Family: Symmetric (Rocket-JH / C-Engine)
Archive: [C Hash.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/C%20Hash.zip) (SHA-256: `d6b40f34b4c4af7ab1929816d8613220ed669aace6bfdd8d2e9496d90ddc5438`)

## hash-03-1: A backward tree reduces C-Hash-1024 second-preimage work below 1024 bits

Severity: Critical
Status: Probable
Layer: Design
Affected: C-Hash-1024 VIL/FIL mode for messages of at least 2,944 bits; C-Hash-512 and the short-message LDRH path are outside this finding
Discovery: Non-trivial
Exploitation: About 2^983 C-Engine calls and 2^491 stored states in the two-level model; no full-size second preimage computed
Credit: Bishwajit Chakraborty, with AI assistance; padding-aware extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-09
Original source: [CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/VWOZYVZ5J67G7EDHBFZG4JIEWBLRS3WP/) and [attack package](https://github.com/bishwajitchakrabort/ngcc/tree/main/chash1024-second-preimage)
Follow-up source: [C-Hash team's 2026-10-10 reply](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XSUZURGROTESFGM4FIY6DN27BVBM4PUI/)

The submitted [specification](https://www.niccs.org.cn/niccs/Round1Submissions4/pc/content/content_2101540728942972928.html) claims 2^1024 second-preimage work for C-Hash-1024 (Table 6, physical p. 22; Appendix C.7.2, pp. 58–59). Its CTR-Func VIL round has a 1,472-bit state and a 736-bit message block. Writing `G_i(x) = LMB_1472(C-Engine(x || ctr_i)) XOR x`, the update is `h_i = G_i(x_i) XOR (0 || m_i)`, where `x_i = h_(i-1) XOR (m_i || 0)`. Given a target state, each forward probe for `x_i` therefore yields a predecessor when the left 736 bits of `G_i(x_i)` match the target; its right half determines `m_i`. This is a forward-only test and is not stopped by CTR-Func's feed-forward. The submitted reference code performs precisely these operations (`CryptHash_AlgorithmInstance.c:288–309,551–575` in `CHash_1024`).

With `N` probes at each of two distinct counters, the expected predecessor-tree sizes are `N/2^736` and `N²/2^1472`. Stream `F` reachable prefix states against the second level; a full-state match is expected when `F N²/2^2944` is about one. Taking `F = N ≈ 2^981.33` gives roughly `2^983.33` permutation calls, including the two-block forward prefixes, and about `2^490.67` stored predecessor states. This is a modeled cost, not a completed search; it assumes the full C-Engine outputs and reachable states behave sufficiently like independent random samples.

The reporter's toy chooses every final VIL block freely, but real C-Hash pads the final block. Our extension keeps the challenge's final padded block unchanged and targets the state immediately before it. For any message of at least four full 736-bit blocks (368 bytes), two earlier full blocks supply the forward prefixes and two full blocks form the backward tail. The forged message has the same bit length and padding, reaches the same state before the copied final block, and hence has the same digest. This preserves the cost above. No shorter-message or first-preimage break is claimed.

In a [2026-10-10 reply](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XSUZURGROTESFGM4FIY6DN27BVBM4PUI/), the C-Hash team confirms the backward-tree analysis and says its Appendix C proof missed this strategy. It gives a deeper-tree time exponent approaching 736 before depth overhead; that extension has not been independently assessed here. The modeled full-size search remains unexecuted.

### Proposed fixes

The team proposes reserving 352 zero bits in every 736-bit message block to add a backward-step condition, at a stated throughput cost of about 48%. This proposal is recorded without evaluation; the submitted construction remains the evaluation target.

### Reproducing

```sh
python3 hash-03/reproduce_backward_tree.py
```

The offline witness checks the frozen reference source's mode structure, then finds a distinct padded same-length second preimage in a 20-bit-state toy CTR-Func construction with separate round counters. It includes changed-message and changed-padding controls. The toy substitutes a Feistel permutation for C-Engine; it does not execute the exponential full-parameter search.

## hash-03-2: Declared lengths within 512 bits of 2^64 wrap the padded-buffer size

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: C-Hash-512 and C-Hash-1024, reference and optimized implementations; the alternative implementation under `Others/` (reference, optimized and additional trees, not described in the specification) wraps the same way
Discovery: Trivial
Exploitation: AddressSanitizer reports a memcpy of about 2^61 bytes into a 1-byte allocation only when the caller declares a message of at least 2^64 − 512 bits that it does not supply; such a message cannot be held in memory
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #205](https://github.com/ngcc-dev/ngcc-harness/issues/205)

For messages of at least 1,472 bits, `pad_message` rounds `msg_len_bits + 1` up to a multiple of 736 bits as `total_bits = msg_len_bits + 1 + K` in `uint64_t` without an overflow check, allocates `total_bits / 736 · 92` bytes (at least one) and copies `msg_len_bits / 8` message bytes into the block (reference `CHash_512/CryptHash_AlgorithmInstance.c:484–488,495,500`; `:485`, `:494`, `:499` in `CHash_1024`; `:446`, `:456`, `:462` in both optimized files). Because 2^64 mod 736 is 512, every declared length from 2^64 − 512 to 2^64 − 1 bits makes the sum wrap to 224: the block count is 0, `calloc` gets one byte, and `memcpy` copies about 2^61 bytes into it. One length lower the sum does not wrap and the 2^61-byte `calloc` fails. The code under `Others/` forms the same rounding in `size_t` (`c-hash.c:130` in its 512-bit reference) and gets a 28-byte block, or none at 2^64 − 1. The specification sizes its counter for messages of more than 2^64 bits (physical p. 20), and the call accepts 2^64 − 1 bits, but such a message cannot be held in memory, so only a caller that declares a length it does not supply reaches this.

Under AddressSanitizer, a 4 KiB buffer declared as 2^64 − 512 and 2^64 − 1 bits gave a copy past a 1-byte block at the cited `memcpy` in all four trees, and past a 28- or 1-byte block in the six `Others/` trees; a 32,768-bit message hashed cleanly, with one digest per width across all ten trees. A plain GCC 15 `-O2` build of the C-Hash-512 reference aborts with "buffer overflow detected" under the distribution's default `_FORTIFY_SOURCE` and ends in SIGSEGV without it, as does Clang 21 `-O2`.

Fix: Return an error when `msg_len_bits > UINT64_MAX − 736`, or compute the block count as `msg_len_bits / 736 + 1`, and check the allocation.

### Reproducing

```sh
sh hash-03/reproduce_length_wrap.sh
```

The witness builds the four trees and the six `Others/` trees with AddressSanitizer (AVX2 where needed), and requires the copy past a small block at both ends of the range, no 1-byte block one length below it, and a clean 32,768-bit control with one digest per width. It takes about 7 seconds.
