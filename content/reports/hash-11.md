<!-- synchronized report: hash-11/report.md -->
Candidate: Garnet
Family: Symmetric (AES-derived hash)
Archive: [Garnet.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Garnet.zip) (SHA-256: `9cb659f7e01a64bdcce2a4fea8a7d6e6b5687b2a0ed8ce4ffe5fa86dd3e77646`)

## hash-11-1: Secret state indexes AES T-tables

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference Garnet variants
Discovery: Trivial
Exploitation: Cache side-channel dependent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

Each AES-like round indexes four 1-KiB T-tables with bytes of the evolving hash state (`Garnet_1024.c:278-281`; `Garnet_512.c:322-325`). These indices depend on the message and select different cache lines, exposing state-dependent memory addresses in a shared-cache setting. A two-entry reduction table is also indexed by a state bit. No preimage-recovery exploit is claimed. See [constant_time.md](../constant-time/hash-11.md).

Constant-time fix (easy, hence Low): the round is an AES round, so use the AES instruction (`aesenc`, or ARMv8 `aese`/`aesmc`) as the specification intends, and a `pshufb` vector-permute or bitsliced AES where it is unavailable. The two-entry reduction table becomes a mask.

### Reproducing

Inspect the cited `TE0`–`TE3` loads; identical-length inputs with different first blocks produce different state-derived table indices. This is an address-trace witness, not a timing-extraction benchmark.

## hash-11-2: Garnet-1024a omits the specified rate-state feed-forward

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Reference `Garnet_1024.c` (Garnet-1024a); the optimized assembly was not checked
Discovery: Moderate
Exploitation: The stated Sponge-DM bound does not cover the submitted reference function; no collision or preimage attack is demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported earlier by Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-09
Follow-up source: [Sun Shuzhou's 2026-10-01 CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XMHCJQ5IVIRG7QBFBB3E2BYYYMFJXFGO/), posted before this entry was filed

The specification defines each Sponge-DM absorption as `X = S xor I_r(M)` and `S' = P^12(X) xor X` (§2.5 and Proposition 2, physical pp. 9–10). Proposition 2 explicitly relies on this *full-state* feed-forward. The reference code instead saves only the old capacity, absorbs the message, permutes, then XORs the message and saved capacity (`Garnet_1024.c:665–682, 820–829, 868–873`). Its update is `S' = P^12(X) xor I_r(M) xor (0_r || S_c)`, omitting the old rate state `S_r`. The formulas differ by `I_r(S_r)`.

The native witness checks the difference against the submitted reference functions, including a zero-rate-state control where the formulas agree. A separate local model/KAT check, not part of this reproducer, found that the code's empty-message digest matches its KAT while the specified feed-forward gives a different digest. This is a conformance and proof-applicability gap, not evidence that the implemented hash misses a collision or preimage target.

### Reproducing

```sh
python3 hash-11/reproduce_dm_feedforward.py
```

## hash-11-3: 32-bit byte counts give collisions between 4 GiB messages and crash on 2 GiB messages

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Garnet-512 (all five rate files), Garnet-768 and Garnet-1024 reference implementation; the additional implementation has the same counts by source
Discovery: Trivial
Exploitation: Two different messages of 2^35 + 128 bits collide at Garnet-512 when they agree in their first 16 bytes, and at Garnet-1024 when they differ only in byte 16; 2 GiB messages crash every instance
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool; Garnet-768 and -1024 collisions by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/AS7TAC22MG7IN3CLQCJF647S33ZTDZ2L/)

`pad_message` keeps the message byte count in an `int`, and the absorption loops compare against `(int)byte_num` (`Garnet_512_896.c:578,606,664,682`; the same in the other four 512-bit rate files). At 2^35 + 128 bits (2^32 + 16 bytes) the count wraps to 16, so Garnet-512 absorbs only bytes 0 to 15 followed by the true 64-bit length: messages of that length that agree in their first 16 bytes collide. Garnet-768 and -1024 write their padding at the wrapped offset 16 of the message copy (`Garnet_768.c:671,699`, `Garnet_1024.c:698,726`), so with GCC at `-O2` two Garnet-1024 messages that differ only in byte 16 collide. When the `int` loop counters of those two instances wrap (GCC with `-fwrapv` or without optimization), only the first 2^31 bytes are absorbed; Garnet-768 at plain `-O2` aborts or crashes instead. At 2^34 + 128 bits the count is negative and `pad_message` writes before the buffer, crashing all three sizes.

With GCC at `-O2`, two such Garnet-512 messages differing in bytes 16 and 79, a middle byte and the last byte collided at the 896- and 512-bit rates (and, in separate runs, at the other three), while their 128-bit prefix and 1 KiB controls did not. The additional `hash_garnet_universal.c` uses the same `int` count. It does not compile against the submitted header as shipped (`:1327` drops the `const` of `CryptHash_Garnet.h:37`); built anyway, it pads and byte-reverses the caller's buffer in place (`:1340,1344`), writing one byte past a byte-aligned message.

### Reproducing

```sh
sh hash-11/reproduce_long_message_collision.sh
```

Each call copies the message, so the witness needs about 10 GiB of free memory (it skips with less) and takes about 1.5 minutes.

## hash-11-4: Absorbed block count and length injection differ from the specification

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Garnet-512 at all five rates, Garnet-768 and Garnet-1024; reference implementation
Discovery: Moderate
Exploitation: An implementation that follows the specification computes different digests: at the boundary lengths for the block count, and for every non-empty message for the length injection; the encoding stays injective, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW); independently reported earlier by Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-11-19
Follow-up source: [Sun Shuzhou's 2026-10-01 CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XMHCJQ5IVIRG7QBFBB3E2BYYYMFJXFGO/), posted before this entry was filed; [Yang et al.'s formal verification report, findings 9 and 10](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7RGEIZ5TI5BTESVHWRVJMTQHX5CMYUB5/attachment/4/FormalVerificationReportonNGCCHashCandidates.pdf)

Eq. (1) (§2.2, physical p. 4) pads M to m = ⌊mlength/128⌋ + 1 words of 128 bits, and eq. (2) (§2.5, p. 8) groups them into rate-sized blocks, so ⌈128m/r⌉ blocks are absorbed (p. 9). The code counts `byte_num = ⌈mlength/8⌉` message bytes, absorbs ⌊`byte_num`/W⌋ full blocks and then always absorbs one more (`Garnet_512_640.c:658–709` at r = 640, and the same in the other files). When mlength mod r lies in {r − 7, …, r − 1}, the padding bit already sits in the last full block, and the extra block is all zero. With the specified count the shipped code fails exactly at those lengths, 28 to 56 of the 4,097 KAT_2_12 vectors per variant.

After the last block, §2.5 (pp. 9–10) injects mlength "into the rate part in the same serialized convention", which §2.2 (p. 4) defines as the first 128-bit word going to the lowest-numbered rate word. The code XORs the same word into S0, S5, S10 and S15 (`absorb_message_4x4`). With the length XORed into S0 only, every variant matches only the empty message. The specification does not state the word's width or byte order, but no reading of it places four copies.

As shipped, every variant reproduces all 4,097 vectors.

### Reproducing

```sh
sh hash-11/reproduce_spec_mismatch.sh
```

The witness regenerates each KAT_2_12 file with the shipped NGCC generator and uses it only if its canonical SHA-256 equals the official file's entry in `hash-11/kat.sha256`.

## hash-11-5: The Garnet-768 starting state is computed with digest length 512 instead of 768

Severity: Low
Status: Confirmed
Layer: Design
Affected: Garnet-768 (counter5): specification §2.3 against Appendix A; reference, optimized and additional implementations
Discovery: Moderate
Exploitation: An implementation that derives the Garnet-768 starting state from §2.3 computes different digests (checked for the empty message and "abc"); the printed state, the code and the KATs agree with each other; no security consequence identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-11-19; independently reported by Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, using MechCrypto; independently reported earlier by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW), as finding 11 of their 2026-11-19 formal verification report
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/hash-function/hash-11_Garnet)

Section 2.3 (physical p. 5) loads the initial state with four constants, `t0` in S11 and the variant counter `t1` in S12, where "t0 is the bit-length of the generated digest". The permutation then gives the starting state of the absorbing phase, which may be precomputed. Appendix A (physical p. 36) prints that state for Garnet-768 with counter5, beginning S0 = `0x900e7220fbc0a2a9a81adffbd7e4ecc5`. The reference code hard-codes the same sixteen words (`Garnet_768.c:762–780`), and the optimized assembly and the additional implementation start with the same word (`Garnet_768.S:930`, `hash_garnet_universal.c:861`).

The printed state belongs to `t0 = 512`. Applying the reference round function 15 times to the §2.3 layout with counter5 and `t0 = 512` gives exactly the printed words. With `t0 = 768` it gives S0 = `0xc08d938c1856beefb44b40d16efb6fe8`, and none of the sixteen words agree. As a control, counter0 with `t0 = 512` and 14 rounds reproduces the Garnet-512 state printed on physical pp. 5–6.

Running the rest of the unmodified `Garnet_768` from the `t0 = 768` state gives `442D8D66…` for the empty message. The shipped code and the first KAT_2_12_Garnet_768 vector give `0940355E…`. The digests of "abc" differ as well.

An implementer who computes the starting state from §2.3, instead of copying Appendix A, does not interoperate with the submitted Garnet-768. Both starting states are images of valid initial layouts under the same permutation, and no weakness of either was identified.

### Reproducing

```sh
pdftotext -f 5 -l 5 -layout hash-11/hash-11-spec.pdf - | grep -n "bit-length of the generated digest"
sed -n '762,780p' "hash-11/Garnet/Implementations/API_CryptHash/Implementations/Reference_Implementation/Garnet/Garnet_768.c"
```

This is a source witness. The recomputation of the two states is not part of it.

## hash-11-6: The optimized assembly for Garnet-512 at rates 512 to 896 drops the padding bit of byte-aligned messages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Garnet-512 optimized x86-64 assembly at rates 512, 640, 768 and 896 bits (`Optimized_Implementation/Garnet_512_{512,640,768,896}`; KAT labels `Garnet_512_Cap512` to `Cap896`); the reference implementation and the rate-1024 assembly are not affected; the Garnet-768 and Garnet-1024a assembly was not checked
Discovery: Trivial
Exploitation: For every byte-aligned message whose byte length is not a multiple of 16, including "abc", the four files return a digest that differs from the specification and the reference, failing 480 of the 4,097 KAT_2_12 vectors; the encoding stays injective, and no collision was found
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #137](https://github.com/ngcc-dev/ngcc-harness/issues/137)

Eq. (1) (§2.2, physical p. 4) appends a single 1 bit and zeros up to a multiple of 128 bits. For a byte-aligned message, `pad_message` writes 0x80 at `msg[byte_num]`, in the reference and in each assembly file (`Garnet_512_512.S:539`). The reference `garnet_512` copies the last partial 128-bit word together with that byte, `memcpy(lastblock, message + i, (byte_num & 0xf) + 1)` (`Garnet_512_512.c:687`; `Garnet_512_640.c:690`, `Garnet_512_768.c:691`, `Garnet_512_896.c:691`). The assembly's `.L_copy_last_bytes` loop copies only `byte_num & 0xf` bytes (`Garnet_512_512.S:413–425`, where a comment says an extra `inc rcx` was removed; `Garnet_512_640.S:420–431`, `Garnet_512_768.S:426–437`, `Garnet_512_896.S:433–444`). The padding bit is therefore lost whenever `mlength` is a multiple of 8 and `byte_num` is not a multiple of 16. Other lengths carry the bit inside the last counted byte or take a branch that writes 0x80. The rate-1024 file keeps `inc rcx` (`Garnet_512/Garnet_512.S:439–440`).

Linked through a `CryptHash_512` with the reference adapter's steps and run through the submitted KAT generator, each of the four files gets exactly the 480 byte-aligned vectors with `byte_num mod 16 ≠ 0` wrong and the other 3,617 right. With `inc rcx` inserted, the output matches the `kat.sha256` digest of the official file. The message length is absorbed after the last block, so distinct messages still give distinct permutation inputs. The submitted `CMakeLists.txt` builds only the rate-1024 and Garnet-768 assembly; the four files ship with their own benchmark `main.c`, which hashes a 477-bit message and does not show the defect.

Fix: Copy `(byte_num & 0xf) + 1` bytes when `mlength` is a multiple of 8, as the reference does.

### Reproducing

```sh
sh hash-11/reproduce_asm_padding.sh
```

For each rate the witness regenerates KAT_2_12 from the reference (checked against `hash-11/kat.sha256`), from the unmodified assembly and from a copy with `inc rcx` inserted. It requires the mismatches to be exactly the 480 byte-aligned lengths and the patched copy to match. The rate-1024 assembly is the control. It needs an x86-64 host and takes about 20 seconds.

## hash-11-7: The additional implementation byte-reverses each message, so it matches no reference digest and ignores byte 0 at lengths that are a multiple of 16 bytes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: `CryptHash` in `Additional_Implementation/hash_garnet_universal.c` at Garnet-512 (rate 1024), Garnet-768 and its Garnet-1024 variant, in a build that skips `CryptHash_Garnet.h`; the reference and optimized implementations, the KATs and the additional engine called directly are not affected
Discovery: Trivial
Exploitation: Built with the header skipped, messages whose byte length is a multiple of 16 collide when they differ only in byte 0, and every message longer than 7 bits gets a digest that differs from the reference; the file does not compile against the submitted header as shipped
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; collision lengths and the Garnet-1024 variant by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #303](https://github.com/ngcc-dev/ngcc-harness/issues/303)

The additional `CryptHash` pads the caller's buffer and then reverses its first `byte_len` bytes (`hash_garnet_universal.c:1334–1344`; `garnet_port_reverse_buffer` at `:1313–1322`). For a byte-aligned message, `byte_len` is one more than the message's byte count. The engine then reads the buffer forwards (`:1378`). The padding byte 0x80 is now byte 0, and message byte 0 sits at offset `byte_num`, just past the bytes the engine counts. When `byte_num` is a multiple of 16, the engine absorbs whole words up to `byte_num` and appends a separate 0x80 word (`:1222–1231`), so it never reads message byte 0. Otherwise it copies that byte in place of the padding byte (`:1228`).

`CryptHash` (`:1327`) drops the `const` of `CryptHash_Garnet.h:37`, which GCC and Clang reject as conflicting types. Built with `-DCRYPTHASH_GARNET_H`, it was tested at byte lengths 1 to 300. Pairs of messages differing only in byte 0 collided at exactly the 18 multiples of 16, at all three digest sizes. Pairs differing in byte 1, and the reference on the byte-0 pairs, never collided. At 16 lengths from 0 to 10,000 bits, the additional `CryptHash` matched the reference only at 0, 1 and 7 bits for Garnet-512 and -768. For Garnet-1024 it matched at none, and there it also selects a different variant (`COUNTER_1024_W2048_DM`, `garnet_config.h:13`). The engine called as the submitters' `main.cpp` calls it, with the padded message in forward order, matched the reference at all 16 lengths at Garnet-512 and -768.

The collision needs no work, but only a build that bypasses the submitted header has it.

Fix: Remove the reversal, pad a copy instead of the caller's buffer, and declare `msg` `const` as in the header.

### Reproducing

```sh
sh hash-11/reproduce_additional_reversal.sh
```

The script shows that the shipped file does not compile, then builds it with the header skipped, alongside the reference `CryptHash`. It compares their digests and those of the engine called directly, and tests byte-0 and byte-1 pairs at 1 to 300 bytes. It takes a few seconds.

## hash-11-8: 64-bit wrap in (msg_len_bits + 7) / 8 bypasses calloc and underflows msg[-1] in pad_message

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All seven Garnet reference C files (`Garnet_512.c`, `Garnet_512_{512,640,768,896}.c`, `Garnet_768.c`, `Garnet_1024.c`) and `Additional_Implementation/hash_garnet_universal.c` (when built with `-DCRYPTHASH_GARNET_H`)
Discovery: Trivial
Exploitation: A caller declaring `msg_len_bits` in `[2^64 − 7, 2^64 − 1]` (even with `msg = NULL`) bypasses `calloc`, underflows `temp_msg[-1]`, and triggers glibc `SIGABRT` (Garnet-512) or `SIGSEGV` (Garnet-768/1024) under `-O2` and AddressSanitizer heap-buffer-overflow on all eight files; such a ~2 EiB message cannot be held in memory
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #447](https://github.com/ngcc-dev/ngcc-harness/issues/447)

In all seven reference C implementations under `Garnet/Implementations/API_CryptHash/Implementations/Reference_Implementation/Garnet/`, `CryptHash_{512,768,1024}` compute `size_t msg_len_bytes = (msg_len_bits + 7) / 8;` in 64-bit unsigned arithmetic (`Garnet_512.c:649`, `Garnet_512_512.c:731`, `Garnet_512_640.c:734`, `Garnet_512_768.c:735`, `Garnet_512_896.c:735`, `Garnet_768.c:863`, `Garnet_1024.c:902`) and allocate `calloc(msg_len_bytes + 256, 1)`. `Additional_Implementation/hash_garnet_universal.c:1334` performs the same computation in `CryptHash()`.

For the seven declared lengths `msg_len_bits ∈ [2^64 − 7, 2^64 − 1]`, `msg_len_bits + 7` wraps modulo `2^64` to `[0, 6]`, collapsing `msg_len_bytes` to `0` and `alloc_size` to `256` bytes. In the reference wrappers, `calloc(256, 1)` succeeds and `memcpy` is skipped (even when `msg == NULL`). `pad_message()` then computes `byte_num = (int)(bit_len / 8 + 1) = (int)(2^61) = 0` and reads and writes `msg[byte_num - 1]` = `msg[-1]` (`Garnet_512.c:516,520,522`; `Garnet_512_{512,640,768,896}.c:590–599`; `Garnet_768.c:676,693,695`; `Garnet_1024.c:703,720,722`; `hash_garnet_universal.c:457,463,466`), underflowing 1 byte before the 256-byte heap block.

Under AddressSanitizer (`allocator_may_return_null=1`), all seven reference files return `0` on the `0`-bit control, return `-1` cleanly at the pre-wrap boundary `2^64 − 8` (`calloc` fails with no memory error), and report `heap-buffer-overflow` (`READ of size 1`, `1 bytes before 256-byte region`) in `pad_message` at both `2^64 − 1` and `2^64 − 7` with `msg = NULL`. `Additional_Implementation/hash_garnet_universal.c` does not compile as shipped (`conflicting types for 'CryptHash'`, `hash-11-7`); built with `-DCRYPTHASH_GARNET_H` under ASan, `msg_len_bits = 2^64 − 1` hits the same 1-byte underflow before the caller's 256-byte heap buffer (`0`-bit control `rc = 0`).

Under plain `-O2` without sanitizers (stock glibc), across all seven wrap lengths `[2^64 − 7, 2^64 − 1]` with `msg = NULL`, `Garnet-512` aborts `7/7` with `SIGABRT` (glibc detects the corrupted chunk-size header byte on `free(temp_msg)`), while `Garnet-768` and `Garnet-1024` crash `7/7` with `SIGSEGV` because their absorb loops (`Garnet_768.c:787`, `Garnet_1024.c:812`) compare against 64-bit `u64 byte_num = 2^61` without an `(int)` cast and read past the 256-byte heap block into an unmapped page (`0`-bit control `rc = 0`, `2^64 − 8` control `rc = -1`).

This defect is distinct from `hash-11-3` (32-bit `int byte_num` truncation on real 2–4 GiB messages): widening `byte_num` to `uint64_t`/`size_t` alone does not prevent the 64-bit wrap in `(msg_len_bits + 7) / 8` from bypassing `calloc`. Because a `~2^64`-bit (~2 EiB) message cannot be held in memory, only a caller declaring a length it does not supply reaches this path, so the severity is Low.

Fix: Compute `msg_len_bytes = (msg_len_bits / 8) + ((msg_len_bits % 8) != 0)`, check for overflow before adding `256`, and widen `byte_num` in `pad_message` and the absorb loops to `uint64_t`/`size_t` (also addressing `hash-11-3`).

### Reproducing

```sh
sh hash-11/reproduce_msg_bits_wrap_underflow.sh
```

The witness builds all seven reference C files and `Additional_Implementation/hash_garnet_universal.c` (`-DCRYPTHASH_GARNET_H`) under AddressSanitizer, verifying the `0`-bit and `2^64 − 8` controls alongside the `2^64 − 1` and `2^64 − 7` `pad_message` underflows, and runs plain `-O2` checks across all seven wrap lengths `[2^64 − 7, 2^64 − 1]` for `Garnet-512` (`SIGABRT` `7/7`), `Garnet-768` (`SIGSEGV` `7/7`), and `Garnet-1024` (`SIGSEGV` `7/7`). It takes a few seconds.
