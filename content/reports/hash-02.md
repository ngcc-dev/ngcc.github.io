<!-- synchronized report: hash-02/report.md -->
Candidate: AXIS
Family: Symmetric (stream-cipher-style hash)
Archive: [AXIS.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/AXIS.zip) (SHA-256: `a7c6aa6d30642cc05207acb4d2aa3701dd40945cb21f1bc0e51305ca8f57f81d`)

## hash-02-1: Allocation failure returns a successful all-zero digest

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized AXIS-512/768/1024 bitstring-input paths
Discovery: Moderate
Exploitation: Resource-contingent false-success digest; not a normal-operation cryptanalytic collision
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

For non-byte-aligned input, AXIS reserves memory to store the message bits. If that allocation fails, `axis_core_update_bits` records the failure, `axis_core_final` writes an all-zero digest, and the public `CryptHash` API still returns success. Under a bounded address space, two distinct 16-MiB-minus-one-bit inputs both returned `0` and the same all-zero 512-bit digest. A changed-message control produces distinct digests when memory is available; the ordinary AXIS-512 KAT passes.

This is a resource-contingent implementation failure, not a collision in the successfully executed AXIS construction. A caller that trusts the success return can accept a predictable digest for arbitrary input. Allocation failure must propagate as a nonzero API result, and callers must not use the output on error.

### Reproducing

```sh
make -C hash-02 exploit
```

The Linux witness preallocates the input, caps process virtual memory at its current use plus 4 MiB, checks two distinct messages, and enforces a short timeout if allocation unexpectedly succeeds.

## hash-02-2: Partial-bit AXIS update branches on secret state, with a measurable timing dependence

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference and optimized AXIS-512, AXIS-768 and AXIS-1024 on non-byte-aligned messages, and reference and optimized AXIS-768 and AXIS-1024 on byte-aligned messages as well (only AXIS-512's byte-aligned fast path is branch-free; optimized Clang AVX2 builds are excluded by hash-02-7)
Discovery: Moderate
Exploitation: Running time and instruction count depend on the secret internal state for non-byte-aligned inputs (even when the digest is public), and on the digest Hamming weight for byte-aligned AXIS-768 and AXIS-1024 (a secret-dependent leak when AXIS derives an unexposed output such as an internal key, secret nonce, or KDF/PRF value; reveals nothing extra if the observer also sees the returned digest), measured locally; no message or state recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; byte-aligned AXIS-768 and AXIS-1024 extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-23
Follow-up source: [GitHub issue #353](https://github.com/ngcc-dev/ngcc-harness/issues/353)

For non-byte-aligned input, `axis_core_hash_bits` leaves the bit-sliced byte-aligned fast path (`axis_core.c:1698-1704`). The scalar nonlinear update calls `axis_flip_bit` on state-derived bits (`:160,633-638,685-690`), and the digest is written bit by bit with a branch on each output bit (`axis_write_digest_bit`, `:1152-1158`). GCC `-O2` retains conditional jumps in these paths. For AXIS-512 this does not apply to the ordinary byte-aligned fast path; AXIS-768 and AXIS-1024 still branch on every digest bit as noted below.

The channel is measurable in the reference AXIS-512 built with the submission's own flags. For 501-bit messages the instruction count of a call varied between 2,332,745 and 2,334,747 over six random messages, and an all-zero message ran about 12,900 cycles faster than random ones (Welch t of 84 over 10,000 calls). A 504-bit control had a constant instruction count and no timing difference. The optimized tree showed the same branch and a larger difference. The figures vary with the host, and no message or state was recovered. See [constant_time.md](../constant-time/hash-02.md).

Extended on 2026-12-22: in all six reference and optimized trees, only byte-aligned AXIS-512 packs its output branchlessly (`axis_write_digest512_seq32`); byte-aligned AXIS-768 and AXIS-1024 still call `axis_write_digest_bit` (`Reference_Implementation/AXIS-*/axis_core.c:1152–1158`, branch `:1156`; `Optimized_Implementation/AXIS-*/axis_core.c:1412–1418`, branch `:1416`) on every digest bit via `axis_write_digest768_seq32` (`Ref:1383–1396`, `Opt:2097–2110`) and `axis_write_digest1024_seq32_scalar_order` (`Ref:1196–1202`, `Opt:1477–1483`). When the timing observer also sees the returned digest, this output-packing branch reveals no information beyond the public digest itself; it acts as a secret-dependent side channel specifically when AXIS derives an output hidden from the observer (for example an internal key, secret nonce, mask, or KDF/PRF value, leaking `HW(digest)`), whereas the original non-byte-aligned `axis_flip_bit` state branch above remains secret-dependent even when the final digest is public. Under Valgrind Memcheck on byte-aligned inputs, conditional-jump taint triggers across GCC `-O2`/`-O3`, Clang `-O2`/`-O3`, and optimized `portable`/`avx2`/`best` builds (`cj=3` at AXIS-768, `cj=1` or unrolled `cj=8` at AXIS-1024), while byte-aligned AXIS-512 and branchless-patched AXIS-768/1024 controls are clean (`cj=0`). Over 20 1,024-bit byte-aligned messages under Callgrind, instruction counts follow exact zero-residual laws: for AXIS-1024, `458,683 + 8·HW(digest)` in the reference harness (`456,232 + 8·HW(digest)` under Ref `-std=c99 -O2`, `318,003 + 7·HW(digest)` in the optimized harness, `394,004 + 9·HW(digest)` under Clang `-O2`), and for AXIS-768, `373,256 + 5·s_0 + 8·s_1 + 5·s_2` in the reference harness (about `6·HW(digest)` on a single weight), whereas AXIS-512 is constant (`286,792`) and branchless-patched controls are constant (`376,604` / `467,836`). Local `__rdtscp` cycle timing shows fixed-vs-random differences of `-4,884` / `-5,655` cycles (`t = -819` / `-323`) on the reference harness and `-5,531` / `-7,811` cycles (`t = -3,229` / `-2,447`) on optimized `best`, plus `HW(digest)` regression slopes of `+0.49` / `+0.52` cycles/bit (`t = +9.9` / `+10.6`) on optimized `best`; all vanish (`|t| < 2`) on byte-aligned AXIS-512 and on branchless-patched controls, and the one-line fix also speeds up `opt_best` by about 21%.

Constant-time fix (easy): apply each flip as a masked XOR, `reg[w] ^= (uint64_t)(-(bit & 1)) & mask`, and replace the branch in `axis_write_digest_bit` with `out[byte_index] |= (uint8_t)((bit & 1U) << bit_offset);`; only AXIS-512's byte-aligned bitsliced path is already branch-free. The repair is local; the rating is Medium because the channel is measured.

### Reproducing

```sh
sh hash-02/reproduce_secret_branch_timing.sh
```

The witness requires the taint result and message-dependent instruction count on non-byte-aligned AXIS-512 (with a 504-bit byte-aligned control), plus byte-aligned AXIS-768 and AXIS-1024 taint in `axis_write_digest_bit`, exact Callgrind instruction-count dependence (`8·HW(digest)` on AXIS-1024 and nonzero variation on AXIS-768), and clean taint with constant instruction counts on branchless-patched controls; it prints the timing figures as information. It needs Valgrind.

## hash-02-3: The invertible AXIS state caps AXIS-768 and AXIS-1024 second-preimage security below their claims

Severity: Critical
Status: Confirmed
Layer: Design
Affected: AXIS-768 and AXIS-1024 specification and implementations
Discovery: Moderate
Exploitation: About 2^768 beat evaluations and memory at AXIS-1024 with the plain meet-in-the-middle, 2^751.5 with the 33-beat message window, and 2^743.0–2^743.5 states per side at AXIS-768; no second preimage has been computed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to AXIS-768 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-26
Follow-up source: [GitHub issue #243](https://github.com/ngcc-dev/ngcc-harness/issues/243)

AXIS-1024 claims 1024-bit second-preimage security (Table 2, physical PDF page 12), which a generic meet-in-the-middle on its 1536-bit state violates.

Each beat reads only positions {0, 11, 12, 32, 96, 107, 125} of a 192-bit register, flips only positions {66, 75, 90, 162, 178, 188}, and rotates the register by one bit. The eight registers are updated in order (`def.h:20-34`, `axis_core.c:613-640`). For known message bits the beat is therefore a permutation of the full 1536-bit state, and it can be run backwards. AXIS-1024 supplies one independent message bit per beat, using that bit for both update inputs (`axis_core.c:813,1087,1133` in AXIS-1024). Given a target with a sufficiently long prefix, an attacker computes about 2^768 states forward from the IV over 768 free message bits and about 2^768 states backward from the target's intermediate state over another 768 free bits. Joining a match with the rest of the target keeps the length and the blank and digest beats unchanged. The resulting second preimage costs about 2^768 rather than 2^1024. The specification gives no second-preimage argument beyond setting it "conservatively" equal to the preimage level (page 17).

Extended on 2026-12-12: message bits absorbed in the last 33 beats are not read by any of those beats. The nearest write tap, 66, is first read at position 32 through register j+5, which has already shifted, in the 34th beat; all other taps are further from the read positions {0, 11, 12, 32, 96, 107, 125} (`def.h:20–34`, `axis_core.c:593–694`). For every start state s the state after 33 message beats is therefore F(s) ⊕ L·m, where L places each bit at its six taps in each register it feeds, does not depend on s, and has rank k = 33 at AXIS-1024 and 49 or 50 at AXIS-768. With this window at the junction, forward states reduced modulo span(L) need to match on only 1536 − k bits, and Gaussian elimination then recovers the window bits. One match costs 2^((1536−k)/2) states per side: 2^743.0–2^743.5 at AXIS-768, against its 768-bit claim (Table 2, physical p. 12), and 2^751.5 at AXIS-1024. A state costs 34 beats plus about 50 XORs of 1536-bit vectors, while an AXIS-768 hash of a 1,536-bit message is 2,656 beats, so both sides together cost fewer than 2^744 hash evaluations, with 2^743 stored entries. AXIS-512 stays at 2^735.

### Reproducing

The first witness runs the submission's own `axis_step` forward for random states and message bits, then checks that an independent inverse restores each state for all three variants:

```sh
make -C hash-02 reproduce-inverse
sh hash-02/reproduce_message_window.sh
```

The first prints `ATTACK hash-02-3 CONFIRMED`. The second runs the submitted `axis_step` on random states and requires the state after 33 message beats to be affine in the window bits with a fixed pure-placement L of the stated rank, a 34-beat control to fail, and the 99-bit AXIS-768 digest-start control to hold; it takes about 2 seconds.

## hash-02-4: Digest alignment gives below-target AXIS-768 and AXIS-1024 preimage routes

Severity: Critical
Status: Probable
Layer: Design
Affected: AXIS-768 and AXIS-1024 specification and reference implementation
Discovery: Non-trivial
Exploitation: About 2^891–2^892 digest-state trials at AXIS-1024, each with polynomial overhead, plus a 2^768 meet-in-the-middle; at AXIS-768 about 2^569–2^572 digest-state trials plus a windowed meet-in-the-middle of about 2^743 states per side; no full preimage computed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to AXIS-768 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-09
Follow-up source: [GitHub issue #243](https://github.com/ngcc-dev/ngcc-harness/issues/243)

AXIS-1024 claims 1024-bit first-preimage security (Table 2, physical p. 12; §3.3, physical pp. 16–17). At the start of digest generation, each of the first 133 output bits has a fresh state bit that has not affected earlier outputs. Choosing those bits in sequence typically fixes 132–133 target digest bits; nonlinear gating can prevent one choice. The remaining 891–892 bits then cost about `2^891–2^892` trials under the usual random-remainder assumption. The first 66 positions follow directly from shifted register bits; the submitted digest extraction and update paths are in `axis_core.c:613–701,1150–1262`.

The 1024 blank beats can be inverted to obtain a required state after message absorption. With at least 1536 free message bits, a forward/backward meet-in-the-middle over 768 bits per side reaches that state in about `2^768` time and memory, as in the submitted invertible update. The `2^891–2^892` estimate counts digest-state trials, not bit operations; even a polynomial number of beats per trial remains below the 1024-bit target. The witness verifies 132–133 sequentially fixed bits across three trials and the inverse blank phase against a Python model cross-checked with the submitted C; it does not run either exponential search. The remaining-bit distribution and full-state reachability make the complete cost Probable, not a computed preimage.

Extended on 2026-12-12: at AXIS-768 the first 66 digest beats read only positions 0–65 of the digest-start state. With one output bit on even beats and two on odd beats, choosing reg6[d] and reg7[d] fixes 99 bits, and the sequential solver fixes 196–199, so the remainder costs about 2^569–2^572 trials. Inverting the blank beats gives the required post-absorption state, and a meet-in-the-middle that places the 33 message beats whose bits stay linear at its junction reaches that state in about 2^743 states per side, below the 768-bit preimage claim. AXIS-1024 is unchanged, because its digest side remains the bottleneck.

### Reproducing

```sh
bash hash-02/reproduce_preimage_alignment.sh
sh hash-02/reproduce_message_window.sh
```

The wrapper compiles the unmodified reference core into a temporary library, checks the independent model against 60 full hashes and 300 state steps, then verifies the digest-bit control and inversion. It leaves no build files behind. The second script checks the 33-beat message window and the 99-bit AXIS-768 digest-start control, and runs the sequential solver on the same model at AXIS-768, which fixes 196–199 bits in three trials; it does not run either exponential search.

## hash-02-5: Optimized message packing indexes tables with message bytes

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Optimized AXIS-512/768/1024 when built without BMI2, including the Makefile's portable and AVX2 targets
Discovery: Moderate
Exploitation: Cache side-channel dependent; no timing difference measured and no message recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-17

The optimized byte-aligned path packs each message block into two bit sequences. With BMI2 it uses `pext`. Otherwise it looks up every message byte in 256-entry tables: `axis_pack_even_lsb_table[block[i]]` and its companion table (`axis_core.c:1246-1274` in AXIS-512). `AXIS_HAS_BMI2` requires `AXIS_OPT_LEVEL` 3 and a compiler targeting BMI2 (`:24-28`), and the Makefile's portable and AVX2 targets pass `-mno-bmi2`, so both use the tables. Each table spans four cache lines, and the index is a secret message byte.

With the message marked as undefined under Valgrind's memcheck, a build without BMI2 reports the table reads in `axis_pack_message64_reverse_block` for a byte-aligned message. No running-time difference between an all-zero and random messages was found over 20,000 calls, so this remains a cache-line channel without a measurement.

Constant-time fix (easy, hence Low): compute the even- and odd-bit extraction with shifts and masks, as a portable replacement for `pext`.

### Reproducing

Build the optimized AXIS-512 with `-mno-bmi2` and inspect `axis_pack_message64_reverse_block`; the non-BMI2 branch reads `axis_pack_even_lsb_table` at an index taken from the message.

## hash-02-6: Byte-aligned lengths just below 2^64 give a constant digest

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AXIS-512, -768 and -1024; reference and optimized implementations
Discovery: Moderate
Exploitation: For eight declared lengths below 2^64 the digest does not depend on the message; such a message needs 2^61 bytes, so the case is not reachable in practice
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IXFTGQW4PFWDX4ZQPPGW3ICQQKJJW55L/)

The byte-aligned path computes `padded_bits = message_bits + 2 + zero_count + 64` in 64-bit arithmetic (`axis_core.c:1306–1307` in the reference, `:1966–1967` in the optimized source, with the same expression in the 768- and 1024-bit paths). For the byte-aligned lengths 2^64 − 128 to 2^64 − 72 it wraps to 0, nothing is absorbed and the message is never read; the call returns success with the squeeze of the initial state. The witness passes an inaccessible page as the message and obtains one digest for all eight lengths, different from the empty-message digest, in all six instance directories.

### Reproducing

```sh
sh hash-02/reproduce_length_wrap.sh
```

## hash-02-7: A shift by 32 in the AVX2 squeeze gives wrong, colliding digests in Clang builds

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: AXIS-512, -768 and -1024 optimized implementation built for AVX2 with Clang, or with GCC without optimization; GCC builds with the Makefile flags are not affected
Discovery: Moderate
Exploitation: In Clang AVX2 builds AXIS-768 and -1024 return one constant digest for every byte-aligned message and AXIS-512 returns run-dependent output; the submitted Makefile selects GCC
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool; Clang builds by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IXFTGQW4PFWDX4ZQPPGW3ICQQKJJW55L/)

`axis_soa32_extract_w0_seq32` returns `(w0l >> start_bit) | (w0h << (32 − start_bit))` for `start_bit < 32` (`Optimized_Implementation/AXIS-*/axis_core.c:1874–1879`), and every caller passes `start_bit = 0`: a 32-bit word is shifted by 32, which is undefined. The helper is compiled whenever AVX2 is enabled and produces the digest of every byte-aligned message.

GCC 15 at `-O1` and above, including the Makefile's `portable`, `avx2` and `best` flag sets, gives the reference digests; at `-O0` with AVX2 it gives wrong but distinct digests. Clang 21 with AVX2 at `-O0`, `-O2` and `-O3`, including the Makefile's `avx2` and `best` flags, gave wrong digests for all byte-aligned messages: AXIS-768 and -1024 returned the same digest whatever the message, and AXIS-512 returned what appears to be uninitialised stack data that changed between runs. At `-O1` Clang builds of AXIS-768 and -1024 hang. Builds without AVX2 are correct, and a guard for `start_bit == 0` removes every mismatch.

A Clang build with the submitted flags is a mainstream configuration, and there it loses collision resistance entirely. The Makefile's own GCC builds are correct, so the finding is Medium.

### Reproducing

```sh
sh hash-02/reproduce_avx2_shift.sh
```

The witness needs Clang and an AVX2 CPU, and skips otherwise.

## hash-02-8: Padding omits the 64 specified zero bits when the message length is 62 modulo 64

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AXIS-512, -768 and -1024; reference implementation (the optimized implementations use the same count)
Discovery: Moderate
Exploitation: An implementation that follows the specification computes a different digest for every message whose length is 62 modulo 64; both paddings are injective, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-11-19
Follow-up source: [Yang et al.'s formal verification report, finding 17](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7RGEIZ5TI5BTESVHWRVJMTQHX5CMYUB5/attachment/4/FormalVerificationReportonNGCCHashCandidates.pdf)

Section 2.2 (physical p. 8) and Algorithm 1 line 2 pad M as M ‖ 1 ‖ 0^(s+1) ‖ 1 ‖ Binary64(len(M)) with s = (−len(M) − 3) mod 64, so 1 to 64 zero bits. The reference `axis_core.c` (identical in the three instances) uses `zero_count = (64 − ((len + 2) & 63)) & 63`, 0 to 63 zero bits, at all five sites (`:1050,1096,1306,1401,1465`). The two counts differ only when len(M) mod 64 = 62, where the specification inserts 64 zero bits and the code none.

As shipped, each instance reproduces all 4,097 KAT_2_12 vectors. With the zero count set to s + 1 at the five sites, each fails exactly the 64 vectors with Msg_Len mod 64 = 62.

### Reproducing

```sh
sh hash-02/reproduce_spec_mismatch.sh
```

The witness regenerates each KAT_2_12 file with the shipped NGCC generator and uses it only if its canonical SHA-256 equals the official file's entry in `hash-02/kat.sha256`.

## hash-02-9: axis_reserve_message_bits() integer wraparound and ILP32 truncation cause zero-size allocation, heap overflow, and double-free

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized AXIS-512, AXIS-768, and AXIS-1024 (`axis_reserve_message_bits()` and `axis_core_update_bits()` in all six `axis_core.c` files)
Discovery: Moderate
Exploitation: On LP64, triggering requires declaring a message length in `[2^64 - 7, 2^64 - 1]` bits (~2 EiB, unholdable in memory), causing an immediate heap-buffer-overflow through public `CryptHash` or a double-free through streaming `axis_core_update_bits`/`axis_core_final`; on ILP32 (verified by source and arithmetic analysis only), `(size_t)` truncation at `2^35 + 1` bits (single-shot) or `8 + 2^35` bits (streaming) yields `malloc(0)` and heap overwrite; no impact beyond crash or heap corruption was demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #478](https://github.com/ngcc-dev/ngcc-harness/issues/478)

All six reference and optimized trees (`{Reference,Optimized}_Implementation/AXIS-{512,768,1024}/axis_core.c`) share the identical `axis_reserve_message_bits()` body (`Ref:894–936`, `Opt:1111–1153`) and unchecked `end_bit = ctx->total_message_bits + msg_bit_len` in `axis_core_update_bits()` (`Ref:1622`, `Opt:2448`). `axis_reserve_message_bits()` computes `required_bytes = (required_bits + 7ULL) >> 3` (`Ref:895`, `Opt:1112`) and `new_bytes = (new_capacity_bits + 7ULL) >> 3` (`Ref:913`, `Opt:1130`), checks only `if (new_bytes < required_bytes)`, and passes `(size_t)new_bytes` to `realloc(ctx->message, (size_t)new_bytes)` (`Ref:919`, `Opt:1136`) when `ctx->message_owned != 0` or `malloc((size_t)new_bytes)` (`Ref:921`, `Opt:1138`) otherwise.

For all seven non-byte-aligned bit lengths in `[2^64 − 7, 2^64 − 1]`, both `(required_bits + 7ULL) >> 3` and `(new_capacity_bits + 7ULL) >> 3` wrap modulo `2^64` to `0`, bypassing `new_bytes < required_bytes`. Through the public `CryptHash(DIGEST_BIT_LENGTH, msg, len, digest)` API (`message_owned == 0`), `malloc(0)` succeeds on glibc and AddressSanitizer, returning a zero-sized heap block, and the bit-copy loop in `axis_core_update_bits()` (`Ref:1648–1650`, `Opt:2474–2476`) immediately writes past the allocation on bit 0 inside `axis_set_stored_message_bit()` (`Ref:882–890`, `Opt:1099–1107`). Through the streaming API declared in `axis_core.h`, calling `axis_core_update_bits(ctx, msg, 1)` (allocating an owned 1,024-bit buffer), followed by `axis_core_update_bits(ctx, msg, UINT64_MAX - 1)` (`end_bit = UINT64_MAX`) and `axis_core_final(ctx, digest)`, invokes `realloc(ctx->message, 0)`. On glibc and AddressSanitizer, `realloc(ptr, 0)` frees `ctx->message` and returns `NULL`; `axis_reserve_message_bits()` returns `-1` without clearing `ctx->message` or `ctx->message_owned`, and `axis_release_message()` (`Ref:1141–1148`, `Opt:1401–1408`) frees the same pointer a second time.

Both LP64 failure modes were dynamically confirmed across all six reference and optimized trees under GCC 15.2.0 and Ubuntu Clang 21.1.8: AddressSanitizer reports `heap-buffer-overflow` in `axis_set_stored_message_bit()` for `CryptHash` at `UINT64_MAX` and `UINT64_MAX − 6`, and `attempting double-free` in `axis_release_message()` for the streaming sequence (plain builds crash with `SIGSEGV`, `rc = 139`, and glibc `SIGABRT`, `rc = 134`). As controls, the pre-wrap non-byte-aligned length `UINT64_MAX − 8` (`2^64 − 9`) requests `0x1fffffffffffffff` bytes and fails allocation cleanly with zero AddressSanitizer errors (returning `rc = 0` and an all-zero digest per `hash-02-1`), a normal 21-bit `"abc"` input hashes cleanly, and a patched Reference AXIS-512 build adding overflow and `SIZE_MAX` guards passes all triggers and controls with zero AddressSanitizer errors and an unchanged 21-bit digest.

On 32-bit ILP32 targets (`sizeof(size_t) == 4`), narrowing `new_bytes` to `(size_t)` without a `SIZE_MAX` check triggers a second zero-size allocation path well below `2^64`: single-shot `CryptHash` / `axis_core_hash_bits` at `2^35 + 1` bits doubles `new_capacity_bits` from `1024` to `2^36` (`new_bytes = 2^33`), truncating `(size_t)new_bytes` to `0` (`malloc(0)`) before overflowing in `axis_set_stored_message_bit()`, and streaming `axis_core_update_bits(8)` followed by `axis_core_update_bits(2^35)` likewise doubles to `new_bytes = 2^33`, yielding `malloc(0)` followed by `memset(new_message + 1, 0, (size_t)(new_bytes - 1))` with truncated count `0xFFFFFFFF`. This ILP32 path was verified by exact source and arithmetic analysis only (the audit host lacks 32-bit multilib).

This finding is distinct from `hash-02-1` (allocation failure returning `rc = 0` with an all-zero digest) and `hash-02-6` (byte-aligned fast-path `padded_bits` wrap for `2^64 − 128` to `2^64 − 72` returning a constant digest without entering `axis_reserve_message_bits()`). In the frozen archive, the three Reference `axis_core.c` files are byte-identical with LF line endings (SHA-256 `d19e324f...`; issue #478 quoted the CRLF digest `91e9d0da...`). Severity is Low because LP64 triggers require declaring ~2 EiB, single-shot ILP32 `CryptHash` cannot hold 4 GiB contiguously (though streaming `axis_core_update_bits` can accumulate across calls), and no impact beyond crash or heap corruption was demonstrated.

Fix: Reject `msg_bit_len > UINT64_MAX - start_bit` in `axis_core_update_bits()`, reject `required_bits > UINT64_MAX - 7ULL`, `new_capacity_bits > UINT64_MAX - 7ULL`, and `new_bytes == 0ULL || new_bytes > (uint64_t)SIZE_MAX` in `axis_reserve_message_bits()`, avoid passing size `0` to `realloc()`, and propagate allocation or length errors as a nonzero return from `CryptHash` (see also `hash-02-1`).

### Reproducing

```sh
sh hash-02/reproduce_reserve_bits_wrap.sh
```

The witness builds all six reference and optimized AXIS trees with AddressSanitizer, verifies the `CryptHash` heap-buffer-overflow at `UINT64_MAX` and `UINT64_MAX − 6`, the clean pre-wrap control at `UINT64_MAX − 8`, a clean 21-bit `"abc"` control, the streaming double-free via `axis_core_update_bits`/`axis_core_final`, a patched Reference AXIS-512 control passing all modes cleanly, and the ILP32 truncation arithmetic identities (about 6 seconds).
