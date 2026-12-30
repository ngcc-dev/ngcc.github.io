<!-- synchronized report: hash-18/report.md -->
Candidate: MEGASCON
Family: Symmetric (sponge)
Archive: [Megascon.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Megascon.zip) (SHA-256: `70d0796942e60a1ddd25ad2332dbfe2755052825c301e9585167c90c1fa09d3d`)

## hash-18-1: For short messages, the 384-bit digest is a prefix of the 512-bit digest

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specified construction and reference implementation, MEGASCON digest and XOF profiles
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [Megascon team's revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/2VJXXVHAC7K44UFJ7YLSTJRSIWRJTVAQ/); [Megascon team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XX5N3SPKN5KM4NGV2KBGVSPE36ERFQEX/)

For the 24-bit message hex `616263` (`abc`), MEGASCON-384 returns:

`12a06f59d0c531c20cf4efad19195ba328c2aa92e8ef76b344f7084b98cc88a913f71388bb289e33b76accc9966d7cf4`

MEGASCON-512 returns that exact 48-byte value followed by:

`907761161784fcce7082995b14ee6036`

For every message shorter than 1024 bits, both variants initialize the same zero state, inject identical padded bytes at the same offset, and apply the same 15-round permutation. The digest length or variant identifier is never absorbed; only the amount returned to the caller differs.

The two functions therefore lack cross-variant domain separation and cannot be treated as independent hashes. No explicit specification claim of cross-profile independence was located, so this is reported as a confirmed composition defect rather than a collision-resistance claim violation.

The same missing domain separation affects the XOF profiles. On the audited short messages, the 384- and 512-profile 256-bit XOF outputs are equal, while shorter outputs are prefixes of the longer XOF streams. This follows from the normative zero initialization, common padding and permutation, and `MSB_l` output rule; it is not only a wrapper artifact.

The frozen Round 1 archive remains the target of this finding.

### Proposed fixes

The [Megascon team's revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/2VJXXVHAC7K44UFJ7YLSTJRSIWRJTVAQ/) proposes a distinct four-bit initialization domain for every digest and XOF profile and reports regenerated specifications, implementations, and KATs. The [Megascon team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XX5N3SPKN5KM4NGV2KBGVSPE36ERFQEX/) replaces that four-bit encoding with a 64-bit domain constant in `x_{7,3}` encoding version, mode, rounds, digest size and rate, with regenerated KATs on GitHub. This section records these proposals without evaluating them.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C hash-18
tools/ngcc_attack hash-prefix hash-18/lib/libMEGASCON-384.so hash-18/lib/libMEGASCON-512.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## hash-18-2: The AVX-512 listing defines a noninjective S-box and practical collisions

Severity: High
Status: Confirmed
Layer: Design
Affected: AVX-512 computation printed in Listing 3; all four fixed-output profiles
Discovery: Moderate
Exploitation: Trivial
Credit: Cryptanalysts001 (ISCAS) <yufei2021@iscas.ac.cn>
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/J2WP5X7I7BHCONJCHMDD6ECLNV7D3XQ5/)
Follow-up source: [Megascon team's correction](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/2VJXXVHAC7K44UFJ7YLSTJRSIWRJTVAQ/); [Megascon team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XX5N3SPKN5KM4NGV2KBGVSPE36ERFQEX/)

Listing 3 uses ternary-logic immediates `b4` and `1e` with the wrong operand truth-table order. Its induced S-box has only 175 distinct outputs; in particular, `S_bad(23) = S_bad(24) = 1b`. A local collision can therefore be injected through the rate and makes the complete states equal after the second block's first substitution layer.

For MEGASCON-512, take two 256-byte messages initialized to zero, set `M[192] = 04`, and set `N[128] = N[160] = 04`. Under Listing 3, both hash to:

`2ed13b513054b271a9640e8ccc139d5a363cc69eee4158ec7453b6e39b3549a15a87b8695340271fdcb02903cfe42b79ea8227f074e05599299a318581faf368`

This is a specification-listing failure, not an attack on the archived implementations: the optimized code uses the corrected immediates `a6` and `56`, and the reference code implements the bijective mathematical S-box.

The Megascon team confirms that Listing 3 was a transcription error. The submitted source already uses `a6` and `56`.

### Proposed fixes

The [Megascon team's correction](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/2VJXXVHAC7K44UFJ7YLSTJRSIWRJTVAQ/) proposes replacing Listing 3's `b4`/`1e` immediates by `a6`/`56`. This section records the proposal without evaluating it.

### Reproducing

The local checker verifies the erroneous truth tables, the displayed collision inside the S-box, and bijectivity after correction:

```sh
python3 hash-18/validate_listing3.py
```

The complete-message collision above was independently evaluated in Python and scalar C by the reporters; no native AVX-512 execution is required or claimed.

## hash-18-3: Every reference Megascon instance leaks its padded message buffer on every call

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six Megascon reference instances (384, 512, 768, 1024, 384-XOF and 512-XOF); the optimized implementations stream the message and are not affected
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running process that hashes repeatedly; no disclosure or corruption
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/U4J2DZ433DEVFAAQTETX4FV7UDRBCKIW/)
Follow-up source: [Megascon team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XX5N3SPKN5KM4NGV2KBGVSPE36ERFQEX/)

The sponge functions allocate the padded message with `padded_input = malloc(padded_input_len)` (`MEGASCON-512/CryptHash_AlgorithmInstance.c:148`, returning at `:173`, and the same pattern in the other five) and return 0 without freeing it, so every call leaks a block the size of the padded message. The result of `malloc` is also used without a check, so an allocation failure dereferences a null pointer. With `malloc` and `free` wrapped, 100 calls left 100 live blocks in each of the six reference instances.

Fix: free the buffer before returning.

### Proposed fixes

The [Megascon team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XX5N3SPKN5KM4NGV2KBGVSPE36ERFQEX/) confirms both observations and reports updated reference implementations on GitHub that free the padded buffer before returning and return a non-zero error on allocation failure. This section records the proposal without evaluating it.

### Reproducing

```sh
sh hash-18/reproduce_leak.sh
```

## hash-18-4: The MEGASCON-768 and -1024 reference implementations index messages with int arithmetic and crash on 2 GiB messages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MEGASCON-768 and -1024 reference implementation built with `-fwrapv` (the harness build, GCC or Clang) or without optimization (the compiler default; no build flags are submitted); GCC 15 and Clang 21 `-O2` builds without `-fwrapv` return the correct digest; MEGASCON-384, -512 and the XOF instances are not affected by the 2 GiB crash; the optimized implementation is not affected
Discovery: Trivial
Exploitation: Hashing a message longer than about 2^31 bytes ends in a segmentation fault after reads below the padded buffer; no digest is returned and no write out of bounds was observed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #136](https://github.com/ngcc-dev/ngcc-harness/issues/136)

`hash_Fsponge` copies the message into a padded buffer and absorbs it with `int blocks = padded_input_len / rate;` and `for (int i = 0; i < blocks; i++)`, reading `padded_input[i * rate + j]` (`MEGASCON-768/CryptHash_AlgorithmInstance.c:168,171,173`; `MEGASCON-1024/…:161,164,166`). Once the padded message exceeds 2^31 − 1 bytes, `i * rate + j` overflows `int`, which is undefined. With `-fwrapv`, or without optimization, the index wraps negative and the loop reads below the buffer until it faults. The other instances declare the count and index as `unsigned long long`. The specification defines F-SPONGE for messages shorter than 2^64 bits (Eq. (2), physical p. 4), and the call requires 2^64 − 1 bits.

Built with the harness flags (GCC 15, `-O2 -fwrapv -fno-strict-aliasing`), MEGASCON-768 and -1024 hash a 2,147,000,000-byte message and end in SIGSEGV at 2,147,487,744 bytes (2^31 + 4096). Builds without `-O` and Clang 21 `-O2 -fwrapv` builds crash too. GCC 15 and Clang 21 at `-O2` without `-fwrapv` widen the index and return the digest of the optimized implementation, which streams the message; that result relies on the undefined behaviour.

Fix: Declare `blocks`, `i` and the index as `size_t` or `unsigned long long`, as the 384- and 512-bit instances do.

### Reproducing

```sh
sh hash-18/reproduce_long_message_index.sh
```

The witness builds MEGASCON-768 with the harness flags and requires a 2,147,000,000-byte message to hash and a 2^31 + 4096-byte one to crash. It needs about 3 GiB of free memory and takes about 70 seconds. `NGCC_LONG=1` adds MEGASCON-1024, a build without `-O`, and a GCC `-O2` build compared with the optimized implementation (about 6 more minutes).

## hash-18-5: Declared lengths within one block of 2^64 wrap the padded-buffer size

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six MEGASCON reference instances (MEGASCON-384, -512, -768, -1024, -384-XOF and -512-XOF)
Discovery: Trivial
Exploitation: AddressSanitizer reports a memcpy of about 2^61 bytes into a zero-byte allocation only when the caller declares a message within one block of 2^64 bits that it does not supply; such a message cannot be held in memory
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #136](https://github.com/ngcc-dev/ngcc-harness/issues/136)

The sponge wrappers compute the padded size as `((input_len_bits + rate*8) / (rate*8)) * rate*8` without an overflow check (`MEGASCON-768/CryptHash_AlgorithmInstance.c:153`; `:146` in MEGASCON-384, -512 and -1024; `:142` in the XOF instances), divide that bit count by eight, allocate that many bytes and copy `input_len_bits / 8` message bytes into the buffer (`:159`, `:152` and `:148`). For declared lengths from 2^64 − 8·rate to 2^64 − 1 bits the sum wraps to zero, `malloc(0)` returns a non-null pointer in the tested glibc and AddressSanitizer builds, and `memcpy` copies about 2^61 bytes into it. The specification defines the hash for messages shorter than 2^64 bits (Eq. (2), physical p. 4), and the call requires 2^64 − 1 bits, but such a message cannot be held in memory, so only a caller that declares a length it does not supply reaches this.

Under AddressSanitizer, a 4 KiB buffer declared as 2^64 − 8 bits gave a write past the zero-byte block at the `memcpy` in all six instances, and hashing `"abc"` was clean.

Fix: Return an error when `input_len_bits > UINT64_MAX − 8·rate`, or compute the block count as `input_len_bits / (8·rate) + 1`.

### Reproducing

```sh
sh hash-18/reproduce_length_wrap.sh
```

The witness builds each reference instance with AddressSanitizer, requires the write past the `malloc(0)` block at the cited `memcpy` line for the declared length 2^64 − 8 bits, and requires `"abc"` to hash with return code 0 and no report. It takes about five seconds.

## hash-18-6: Section 2.1 and Table 1 give the permutation 20 and 24 rounds, while the Rounds column and the code use 15 and 16

Severity: Low
Status: Confirmed
Layer: Design
Affected: All six Megascon instances: Megascon-384, -512 and both XOFs (15 rounds), Megascon-768 and -1024 (16 rounds); specification §2.1 and the Algorithm column of Table 1 against the Rounds column; reference implementation
Discovery: Trivial
Exploitation: An implementation that uses the rounds of §2.1 computes a different function and reproduces none of the KATs; the code's counts are those the security analysis uses, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-12-12
Follow-up source: [Yang et al.'s formal verification report, finding 5](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/7RGEIZ5TI5BTESVHWRVJMTQHX5CMYUB5/attachment/4/FormalVerificationReportonNGCCHashCandidates.pdf); [Yang et al.'s revised CryptVerify report, item cv-4cc968ff4c](https://cryptverify-ngcc.github.io/) ([announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/OROKGTVREGTRN7RVWQLZLRY6TYLDLNGV/))

Section 2.1 (physical p. 3) defines a/b as the "number of rounds of the permutation, a = 20 and b = 24". The sponge (Megascon-384, -512 and the two XOFs) uses a; the feed-forward sponge (Megascon-768 and -1024) uses b. Table 1 (p. 4) names the instances SPONGE_{384,1280,20} to F-SPONGE_{1024,960,24}, but its Rounds column gives 15 and 16. The meet-in-the-middle margins of §5.2.2 (p. 11) count 15 and 16 rounds, and Table 3 (p. 17) lists 16 constants. Every reference instance calls `permutation(state, 15)` (Megascon-384 and -512 at `CryptHash_AlgorithmInstance.c:167`, both XOFs at `:163` and `:170`) or `permutation(state, 16)` (Megascon-768 at `:179`, -1024 at `:172`). The constants for rounds beyond 16 follow from the generator of Listing 5 (§7.1.3, p. 16), which the code uses for every round, so 20 and 24 rounds can be computed as written.

As shipped, the four fixed-output instances and the two 2048-bit XOF instances reproduce all 4,097 KAT_2_12 vectors each. With 20 and 24 rounds, each reproduces none.

Fix: Correct §2.1 and the subscripts in Table 1's Algorithm column to a = 15 and b = 16.

### Reproducing

```sh
sh hash-18/reproduce_round_count.sh
```

The script regenerates the six KAT_2_12 files with the submitted generator and checks them against `hash-18/kat.sha256`. It then compares the shipped builds with builds using 20 and 24 rounds on every vector. It takes about 7 seconds.

## hash-18-7: XOF output requests near 2^31 bits return success without output

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MEGASCON-384-XOF and MEGASCON-512-XOF reference implementation (harness flags, `-O0`, and GCC 15 / Clang 21 `-O2` alike); the fixed-length reference instances reject mismatched digest lengths, and the optimized and Verilog implementations have no XOF instances
Discovery: Trivial
Exploitation: A request for one of the top 1,023 (MEGASCON-512-XOF) or 1,279 (MEGASCON-384-XOF) positive `int` output lengths, about 256 MiB of output, returns 0 and leaves the output buffer untouched
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #323](https://github.com/ngcc-dev/ngcc-harness/issues/323)

The XOF `CryptHash` passes `digest_len_bits` to `hash_sponge` as the output length, and the squeeze computes `output_blocks = (output_len_bits + rate*8 - 1) / (rate*8)` and `output_len_bytes = (output_len_bits + 7) / 8` in signed `int` (`MEGASCON-512-XOF/CryptHash_AlgorithmInstance.c:166–168`, `CryptHash` at `:187–190`; the same lines in `MEGASCON-384-XOF`). With rates of 128 and 160 bytes, every positive request above `INT_MAX − 1,023` bits (`MEGASCON-512-XOF`) or `INT_MAX − 1,279` bits (`MEGASCON-384-XOF`) overflows the signed addition. The overflow is undefined; in the harness build (`-fwrapv`), at `-O0`, and in GCC 15 and Clang 21 `-O2` builds it wraps negative, the squeeze loop executes zero iterations, and `CryptHash` returns `0`. The specification defines both XOFs for an arbitrary output bit-size `ℓ` (Eq. (3) and Table 1, physical p. 4; Algorithm 1, physical p. 5), and a 256 MiB output buffer is an ordinary allocation, so an honest caller can make this request.

Hashing `"abc"` into a `0xA5`-filled buffer, requests of `INT_MAX − 1,022` (`2,147,482,625`) and `INT_MAX` (`2,147,483,647`) bits on `MEGASCON-512-XOF` and `INT_MAX − 1,278` (`2,147,482,369`) and `INT_MAX` bits on `MEGASCON-384-XOF` returned `0` and changed no byte, while one bit shorter (`2,147,482,624` and `2,147,482,368` bits) the entire ~268 MB stream was written. Under GCC 15 `-O3` without `-fwrapv`, `MEGASCON-512-XOF` wrote 256 bytes at `INT_MAX − 1,022` and none at `INT_MAX`, while `MEGASCON-384-XOF` wrote the full stream at `INT_MAX − 1,278` and none at `INT_MAX`. The caller receives success and whatever its output buffer already held.

Fix: Reject non-positive output lengths and compute `output_blocks` and `output_len_bytes` in `size_t` or `uint64_t` (or reject requests above a supported maximum).

### Reproducing

```sh
sh hash-18/reproduce_xof_int_overflow.sh
NGCC_LONG=1 sh hash-18/reproduce_xof_int_overflow.sh
```

The witness builds both reference XOF instances with the harness flags and at `-O0`, requires `rc = 0` with no byte written at the first failing length and at `INT_MAX`, checks a 4,096-bit control, and requires the full stream one bit shorter (`NGCC_LONG=1` adds the ~256 MiB boundary control for `-O0`). It needs about 260 MB of memory and takes about 11 seconds.

## hash-18-8: Section 5.5 specifies the F-SPONGE final-block constant as 0^(c-1)1 inside the output window, contradicting Algorithm 2 and all implementations

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification §5.5 item 2 (MEGASCON-768 and MEGASCON-1024 F-SPONGE); Algorithm 2 and all submitted Reference C, Optimized C++, and Additional Verilog implementations agree with each other
Discovery: Trivial
Exploitation: An implementation following §5.5's constant `0^(c-1) ‖ 1` produces incompatible digests (diverging on 94/96 bytes for MEGASCON-768 and 128/128 bytes for MEGASCON-1024 on `"abc"`); no attack on the submitted code was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `hash-18/pseudocode.md` (Discrepancy 3, 2026-09-21); independently reported by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #516](https://github.com/ngcc-dev/ngcc-harness/issues/516)

Algorithm 2 line 7 (`hash-18-spec.pdf`, physical/printed p. 6) defines final-block domain separation for `F-SPONGE_{h,r,b}` as `I ← I ⊕ (M_i ‖ 1 ‖ 0^{2048−r−1})`, setting the first capacity bit at external bit `r` (bit `1216` for MEGASCON-768 and bit `960` for MEGASCON-1024, both outside the `LSB_h` output windows `[1280..2047]` and `[1024..2047]`). In contrast, §5.5 item 2 (*Resistance to Length Extension Attacks*, physical/printed p. 12) states that *"when the last padded message block `M_s` is XORed into the outer part of the state, a constant `1 = 0^{c-1} ‖ 1` is simultaneously XORed into the inner part"*, placing the domain bit at external bit `2047` (`state[255] ^= 0x01`), directly inside `LSB_h` where the capacity feed-forward also flips the last digest bit.

All submitted F-SPONGE implementations follow Algorithm 2 line 7: Reference C `MEGASCON-768/CryptHash_AlgorithmInstance.c:176` and `MEGASCON-1024/CryptHash_AlgorithmInstance.c:169` (`state[rate] ^= 0x80;`); Optimized C++ `MEGASCON-768/CryptHash_AlgorithmInstance_fast.cpp` (scalar `:527` `state.w[4][3] ^= 0x80ULL;`, SSE `:577`, AVX2 `:633`, AVX-512 `:694`) and `MEGASCON-1024/CryptHash_AlgorithmInstance_fast.cpp` (scalar `:524` `state.w[3][3] ^= 0x80ULL;`, SSE `:574`, AVX2 `:631`, AVX-512 `:693`); and Additional Verilog RTL `Additional_Implementation/verilog/MEGASCON768/Megascon.v:46` (`{824'd0, 1'b1, 7'd0, block_in}`) and `MEGASCON1024/Megascon.v:46` (`{1080'd0, 1'b1, 7'd0, block_in}`).

In live compiled tests on `"abc"` (24 bits) and the empty message (0 bits), unmodified Reference C and Optimized C++ agree bit-for-bit on both MEGASCON-768 and MEGASCON-1024. Replacing only `state[rate] ^= 0x80;` with `state[255] ^= 0x01;` in Reference C causes MEGASCON-768 to diverge on `94/96` bytes for `"abc"` (`9228fa42c420b64d...3c` vs `2da27eddcf341038...04`; `96/96` bytes on `""`) and MEGASCON-1024 to diverge on `128/128` bytes for `"abc"` (`f8e7bcb94d5a2558...67` vs `138d0392e44f792b...04`; `128/128` bytes on `""`). Note that §5.5 is in the analysis section while normative Algorithm 2 matches all submitted implementations; this finding is distinct from `hash-18-1`–`hash-18-7`.

Fix: Update §5.5 item 2 (p. 12) so the F-SPONGE final-block inner constant reads `1 ‖ 0^{c-1}` (matching Algorithm 2 line 7 and all submitted implementations).

### Reproducing

```sh
sh hash-18/reproduce_sec55_domain_constant.sh
```

The witness checks the Reference C, Optimized C++, and Additional Verilog sources for Algorithm 2's bit-`r` placement, compiles unmodified Reference C, unmodified Optimized C++, and a single-line `state[255] ^= 0x01` §5.5 variant for MEGASCON-768 and MEGASCON-1024, and verifies Reference/Optimized agreement alongside the `94/96`- and `128/128`-byte divergence on `"abc"` (about 4 seconds).

## hash-18-9: Greedy active-S-box trails are treated as lower bounds and used for full-round security assurance without a valid lower-bound argument

Severity: Medium
Status: Proof gap
Layer: Design
Affected: MEGASCON specification §5.2.1 (`hash-18-spec.md:383–387`), the full-round quantum-collision assurance at `:409`, and the `rigorous security margin` claim at `:436`
Discovery: Moderate
Exploitation: None demonstrated. The 10-round 997-active-S-box constructive trail and the failure to find a sparser 11-round trail in a non-exhaustive greedy search do not certify a global lower bound. No sparser trail, distinguisher, or below-generic attack is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #544](https://github.com/ngcc-dev/ngcc-harness/issues/544)

Section 5.2.1 first acknowledges that tight bounds were not derived even for three rounds and that the greedy approach does not guarantee optimality, but then calls its outputs `meaningful lower bounds`. A valid constructive trail with `A` active S-boxes proves `minimum <= A`, not `minimum >= A`; failure to find a sparser trail in a non-exhaustive search proves no global lower bound. The disclaimer does not cure the later unqualified assurances: §5.3 says no full-round differential trial beats any of the three generic quantum collision attacks (`:409`), and §6 calls the active-S-box margin `rigorous` and says it ensures security (`:436`).

`Medium / Proof gap / Design` records the unsupported candidate-specific safety argument. The issue is not merely terminology: the later full-round security conclusion relies on the invalid lower-bound interpretation. No High or Critical rating is supported without a sparser trail, distinguisher, or concrete below-target attack.

Fix: Describe the greedy outputs only as constructive upper bounds and heuristic search evidence, withdraw the full-round assurance until a certified lower bound and valid probability analysis exist, or supply that certified analysis.

### Reproducing

```sh
python3 -B hash-18/reproduce_active_sbox_proof_gap.py
```

The source-audit witness locates the greedy-search disclaimer, constructive counts, `meaningful lower bounds` wording, and subsequent full-round/`rigorous` assurances. It prints `PROOF-GAP`; it does not claim to exhibit a sparser trail or an attack.
