<!-- synchronized report: hash-20/report.md -->
Candidate: MOZI
Family: Symmetric (sponge)
Archive: [Mozi.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Mozi.zip) (SHA-256: `f68c6b73ff4ac064e6bb8a9b74c4bd8a929594c3c48c89e1a65941e03676ea30`)

## hash-20-1: For short messages, the 384-bit digest is a prefix of the 512-bit digest

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specified construction and reference implementation, MOZI digest and XOF profiles
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [Iphe Algorithm Group's 2026-09-23 forum note](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/BWXG6OPAIQL32FMWWYJ3C4D6QMRGHGP4/); [Mozi team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GRUUNOJEI2E7C77KYIVOBRC56PUMAHDE/)

For the 24-bit message hex `616263` (`abc`), MOZI-384 returns:

`f3aa50e4542947c662f18092b6b4079e489192491a8f13b49ebd108352e49d1da81e938795a675a409083fce63f2eb1f`

MOZI-512 returns that exact 48-byte value followed by:

`69444aab68ec23d14f909ef4ce1b9b63`

For every message shorter than 1024 bits, both variants initialize the same zero state, inject identical padded bytes at the same offset, and apply the same 20-round permutation. The digest length or variant identifier is never absorbed; only the amount returned to the caller differs.

The two functions therefore lack cross-variant domain separation and cannot be treated as independent hashes. No explicit specification claim of cross-profile independence was located, so this is reported as a confirmed composition defect rather than a collision-resistance claim violation.

The same missing domain separation affects the XOF profiles. On the audited short messages, the 384- and 512-profile 256-bit XOF outputs are equal, while shorter outputs are prefixes of the longer XOF streams. This follows from the normative zero initialization, common padding and permutation, and `MSB_l` output rule; it is not only a wrapper artifact.

Follow-up analysis: the [Iphe Algorithm Group's cross-rate note, posted by 崔灏睿 on 2026-09-23](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/BWXG6OPAIQL32FMWWYJ3C4D6QMRGHGP4/) independently identifies this one-block MOZI-384/MOZI-512 prefix relation.

The archived Round 1 ZIP above remains the subject of this report.

### Proposed fixes

The [Mozi team's 2026-09-28 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GLMIC7PHESTDBHE76LMHS47QCAI6I2HT/) proposes a distinct four-bit initialization domain for every variant. The [Mozi team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GRUUNOJEI2E7C77KYIVOBRC56PUMAHDE/) replaces that four-bit encoding with a 64-bit domain constant in the last word of IV encoding version, mode, rounds, digest size and rate, with regenerated KATs on GitHub. This section records these proposals without evaluating them.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C hash-20
tools/ngcc_attack hash-prefix hash-20/lib/libMOZI-384.so hash-20/lib/libMOZI-512.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## hash-20-2: The specified final marker creates cross-rate relations absent from the implementation

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specified MOZI-768 and MOZI-1024 constructions; reference implementation is incompatible
Discovery: Moderate
Exploitation: Moderate
Credit: Tsinghua Hash Lab <cuihr26@mails.tsinghua.edu.cn>
Date: 2026-09-22
Original source: [CryptHashForum report](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/5657BKOE43VZOJSF47X5KAFZ5E6FA6CI/)
Follow-up source: [Mozi team's correction](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GLMIC7PHESTDBHE76LMHS47QCAI6I2HT/); [Mozi team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GRUUNOJEI2E7C77KYIVOBRC56PUMAHDE/)

Algorithm 2 places the final marker at the same absolute state bit for every rate. This permits a three-block suffix under one rate to reproduce the same permutation input as a related suffix under another rate. The submitters report 16/16 cross-rate witnesses in an independent model of the specified construction. This is a relation between different MOZI profiles, not a same-profile collision.

The reference code instead places the marker at the first capacity bit, which is bit 1216 for MOZI-768 and bit 960 for MOZI-1024 rather than the specification's common bit 2047. That rate-dependent placement blocks the reported construction, but makes the code deterministically incompatible with Algorithm 2. The public report did not include its 16 witness messages, so the local check confirms the exact marker discrepancy rather than claiming an end-to-end collision reproduction.

The archived submission remains the target of this finding.

### Proposed fixes

The [Mozi team's 2026-09-28 response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GLMIC7PHESTDBHE76LMHS47QCAI6I2HT/) proposes making the reference code match Algorithm 2, adding per-variant initialization domains, and regenerating the KATs. The [Mozi team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GRUUNOJEI2E7C77KYIVOBRC56PUMAHDE/) updates both specification and code to XOR the F-SPONGE final marker `1` into the least significant bit of the 64-bit domain word without overlapping the domain encoding. This section records these proposals without evaluating them.

### Reproducing

```sh
make -C hash-20 reproduce-forum
```

## hash-20-3: Every reference Mozi instance leaks its padded message buffer on every call

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six Mozi reference instances (384, 512, 768, 1024, 384-XOF and 512-XOF); the optimized implementations stream the message and are not affected
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running process that hashes repeatedly; no disclosure or corruption
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/LRPFLS5ERJWJALDYWIA4UHE5SDPQEVRU/)
Follow-up source: [Mozi team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GRUUNOJEI2E7C77KYIVOBRC56PUMAHDE/)

The sponge functions allocate the padded message with `padded_input = malloc(padded_input_len)` (`MOZI-512/CryptHash_AlgorithmInstance.c:161`, returning at `:186`, and the same pattern in the other five) and return 0 without freeing it, so every call leaks a block the size of the padded message. The result of `malloc` is also used without a check, so an allocation failure dereferences a null pointer. With `malloc` and `free` wrapped, 100 calls left 100 live blocks in each of the six reference instances.

Fix: free the buffer before returning.

### Proposed fixes

The [Mozi team's 2026-12-23 revision notice](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/GRUUNOJEI2E7C77KYIVOBRC56PUMAHDE/) confirms both observations and reports updated reference implementations on GitHub that free the padded buffer before returning and return a non-zero error on allocation failure. This section records the proposal without evaluating it.

### Reproducing

```sh
sh hash-20/reproduce_leak.sh
```

## hash-20-4: The α matrix of Section 2.4.2 and the MUL step of Algorithm 4 define different MixColumn maps

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification §2.4.2, all Mozi instances; the reference and optimized implementations follow Algorithm 4
Discovery: Moderate
Exploitation: An implementation that uses the displayed α matrix computes a MixColumn that differs from the submitted code on 65,280 of 65,536 column inputs; both maps have branch number 5, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, using MechCrypto
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/hash-function/hash-20_MOZI)

Section 2.4.2 (physical p. 8) writes MixColumn as a product `M·(a, b, c, d)` whose entries are built from α and α², and defines α by a 4 × 4 binary matrix that maps a nibble `(x0, x1, x2, x3)` to `(x1, x2, x3, x0⊕x1)`. The same section says that the operation "is given formally in Algorithm 4". Algorithm 4 (physical p. 9) and Listing 1 (physical p. 18) use `MUL` instead, which maps `(x0, x1, x2, x3)` to `(x3, x0⊕x3, x1, x2)`. The reference code implements `MUL` (`MOZI-512/CryptHash_AlgorithmInstance.c:34–38`, called from `bitSliceMDS` at `:41–60`), and so does `mul_row` in the optimized code (`Optimized_Implementation/MOZI-384/CryptHash_AlgorithmInstance.c:73–79`).

The displayed product and the twelve steps of Algorithm 4 are the same circuit: with `MUL` in place of α they agree on all 65,536 column inputs. With α as displayed they differ on 65,280 of them. `MUL` is the transpose of the displayed matrix. The two maps are conjugate under a relabelling of the nibble bits, so both give a matrix of branch number 5, but the nibble bits are the state rows that the S-box also uses, so the relabelling is not available to an implementer and the two readings give different round functions.

The conflict is inside the specification. Algorithm 4, Listing 1 and all submitted code agree, and the text names Algorithm 4 as the formal definition; only the α matrix in the prose disagrees. The specification contains no test vectors that would show which is meant.

### Reproducing

```sh
sed -n '34,38p' "hash-20/Mozi/Implementations/Reference_Implementation/MOZI-512/CryptHash_AlgorithmInstance.c"
pdftotext -f 8 -l 9 -layout hash-20/hash-20-spec.pdf - | grep -A8 -e 'where α transforms' -e 'Function MUL'
```

This is a source witness.

## hash-20-5: The Mozi-768 and -1024 reference implementations index messages with int arithmetic and crash on 2 GiB messages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Mozi-768 and -1024 reference implementation built with `-fwrapv` (the harness build, GCC or Clang) or without optimization (the compiler default; no build flags are submitted); GCC 15 and Clang 21 `-O2` builds without `-fwrapv` return the correct digest; Mozi-384, -512 and the XOF instances are not affected by the 2 GiB crash; the optimized `fast.cpp` is not affected, and the alternative `fast_base.cpp` crashes the same way (run at 768; 1024 by source)
Discovery: Trivial
Exploitation: Hashing a message longer than about 2^31 bytes ends in a segmentation fault after reads below the padded buffer; no digest is returned and no write out of bounds was observed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #136](https://github.com/ngcc-dev/ngcc-harness/issues/136)

`hash_Fsponge` copies the message into a padded buffer and absorbs it with `int blocks = padded_input_len / rate;` and `for (int i = 0; i < blocks; i++)`, reading `padded_input[i * rate + j]` (`MOZI-768/CryptHash_AlgorithmInstance.c:174,177,179`; the same lines in `MOZI-1024`). Once the padded message exceeds 2^31 − 1 bytes, `i * rate + j` overflows `int`, which is undefined. With `-fwrapv`, or without optimization, the index wraps negative and the loop reads below the buffer until it faults. The other instances declare the count and index as `unsigned long long`. The specification defines F-SPONGE for messages shorter than 2^64 bits (Eq. (2), physical p. 3), and the call requires 2^64 − 1 bits.

Built with the harness flags (GCC 15, `-O2 -fwrapv -fno-strict-aliasing`), Mozi-768 and -1024 hash a 2,147,000,000-byte message and end in SIGSEGV at 2,147,487,744 bytes (2^31 + 4096). Builds without `-O` and Clang 21 `-O2 -fwrapv` builds crash too. GCC 15 and Clang 21 at `-O2` without `-fwrapv` widen the index and return the digest of the optimized implementation, which streams the message; that result relies on the undefined behaviour.

Fix: Declare `blocks`, `i` and the index as `size_t` or `unsigned long long`, as the 384- and 512-bit instances do, in `fast_base.cpp` too (`:307,310,312`).

### Reproducing

```sh
sh hash-20/reproduce_long_message_index.sh
```

The witness builds Mozi-768 with the harness flags and requires a 2,147,000,000-byte message to hash and a 2^31 + 4096-byte one to crash. It needs about 3 GiB of free memory and takes about 70 seconds. `NGCC_LONG=1` adds Mozi-1024, a build without `-O`, and a GCC `-O2` build compared with the optimized implementation (about 6 more minutes).

## hash-20-6: Declared lengths within one block of 2^64 wrap the padded-buffer size

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six Mozi reference instances (Mozi-384, -512, -768, -1024, -384-XOF and -512-XOF)
Discovery: Trivial
Exploitation: AddressSanitizer reports a memcpy of about 2^61 bytes into a zero-byte allocation only when the caller declares a message within one block of 2^64 bits that it does not supply; such a message cannot be held in memory
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #136](https://github.com/ngcc-dev/ngcc-harness/issues/136)

The sponge wrappers compute the padded size as `((input_len_bits + rate*8) / (rate*8)) * rate*8` without an overflow check (`MOZI-768/CryptHash_AlgorithmInstance.c:159` and the same line in MOZI-384, -512 and -1024; `:155` in the XOF instances), divide that bit count by eight, allocate that many bytes and copy `input_len_bits / 8` message bytes into the buffer (`:165` and `:161`). For declared lengths from 2^64 − 8·rate to 2^64 − 1 bits the sum wraps to zero, `malloc(0)` returns a non-null pointer in the tested glibc and AddressSanitizer builds, and `memcpy` copies about 2^61 bytes into it. The specification defines the hash for messages shorter than 2^64 bits (Eq. (2), physical p. 3), and the call requires 2^64 − 1 bits, but such a message cannot be held in memory, so only a caller that declares a length it does not supply reaches this.

Under AddressSanitizer, a 4 KiB buffer declared as 2^64 − 8 bits gave a write past the zero-byte block at the `memcpy` in all six instances, and hashing `"abc"` was clean.

Fix: Return an error when `input_len_bits > UINT64_MAX − 8·rate`, or compute the block count as `input_len_bits / (8·rate) + 1`.

### Reproducing

```sh
sh hash-20/reproduce_length_wrap.sh
```

The witness builds each reference instance with AddressSanitizer, requires the write past the `malloc(0)` block at the cited `memcpy` line for the declared length 2^64 − 8 bits, and requires `"abc"` to hash with return code 0 and no report. It takes about five seconds.

## hash-20-7: XOF output requests near 2^31 bits return success without output

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Mozi-384-XOF and Mozi-512-XOF reference implementation (harness flags, no optimization and Clang 21 alike); the fixed-length instances reject other digest lengths, and the optimized implementation has no XOF instance
Discovery: Trivial
Exploitation: A request for one of the top 1,023 (Mozi-512-XOF) or 1,279 (Mozi-384-XOF) positive `int` output lengths, about 256 MiB of output, returns 0 and leaves the output buffer untouched
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #207](https://github.com/ngcc-dev/ngcc-harness/issues/207)

The XOF `CryptHash` passes `digest_len_bits` to `hash_sponge` as the output length, and the squeeze computes `output_blocks = (output_len_bits + rate*8 - 1) / (rate*8)` and `output_len_bytes = (output_len_bits + 7) / 8` in `int` (`MOZI-512-XOF/CryptHash_AlgorithmInstance.c:179–181` and the same lines in `MOZI-384-XOF`; `CryptHash` at `:200–203`). With rates of 128 and 160 bytes, every request above INT_MAX − 1,023 bits (Mozi-512-XOF) or INT_MAX − 1,279 bits (Mozi-384-XOF) overflows the sum. The overflow is undefined; in the harness build (`-fwrapv`), at `-O0`, and in GCC 15 and Clang 21 `-O2` builds it wraps negative, the squeeze loop does not run, and the function returns 0. The specification defines the XOF output for an arbitrary bit length (Table 1 and Algorithm 1, physical pp. 4–5), and a 256 MiB output buffer is an ordinary allocation, so an honest caller can make this request.

Hashing `"abc"` into a 0xA5-filled buffer, requests of INT_MAX − 1,022 and INT_MAX bits (Mozi-512-XOF) and INT_MAX − 1,278 bits (Mozi-384-XOF) returned 0 and changed no byte, while one bit shorter the whole 268 MB stream was written. A GCC 15 `-O3` build wrote 256 bytes at INT_MAX − 1,022 and none at INT_MAX. The caller receives success and whatever its buffer already held.

Fix: Compute `output_blocks` and `output_len_bytes` in `size_t` and reject non-positive requests, or reject requests above a supported maximum.

### Reproducing

```sh
sh hash-20/reproduce_xof_int_overflow.sh
NGCC_LONG=1 sh hash-20/reproduce_xof_int_overflow.sh
```

The witness builds both XOF instances with the harness flags and requires rc 0 with no byte written at the first failing length and at INT_MAX, and the full stream one bit shorter; `NGCC_LONG=1` repeats this for a build without optimization. It needs about 260 MB and takes about 8 seconds.

## hash-20-8: Section 4.3 prints a wrong degree-2 ANF for S-box bit y2, defining a non-bijective 14/16 map contradicting Algorithm 3, Table 2, and all implementations

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification §4.3 (p. 12), all MOZI instances; normative Algorithm 3 (p. 7), Table 2 (p. 8), and all 20 submitted Reference C, Optimized C/C++, and Additional Verilog files agree with each other
Discovery: Trivial
Exploitation: An implementation built from the ANF printed in §4.3 computes a non-bijective 14/16 S-box under both MSB-first and LSB-first bit orderings (and all 24 uniform bit permutations), disagreeing with Algorithm 3, Table 2, and all submitted implementations; no attack on the submitted code was identified
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #517](https://github.com/ngcc-dev/ngcc-harness/issues/517)

Section 4.3 (*Basic Properties*, `hash-20-spec.pdf`, physical/printed p. 12) prints the 4-bit S-box algebraic normal form (with `x0` as MSB) as `y0 = x3x2x0 + x1x0 + x3`, `y1 = x2x1 + x2 + x1 + x0`, `y2 = x3x0 + x2x1 + x1` (degree 2), and `y3 = x3x2 + x1`. Computing the exact GF(2) Möbius transform of normative Table 2 (p. 8: `[0, 8, 6, 13, 5, 15, 7, 12, 4, 14, 2, 3, 9, 1, 11, 10]`, `x0` = MSB) and expanding Algorithm 3 lines 4–7 (p. 7) agree with §4.3 on `y0`, `y1`, and `y3`, but give the degree-3 polynomial `y2 = x1x2x3 + x0x3 + x1x3 + x2x3 + x2`.

Evaluating the printed §4.3 ANF yields a non-bijective `14/16` map under every uniform bit ordering (`0/24` permutations bijective). Under MSB-first (`x0` = MSB, as stated in §4.3), it produces `[0, 8, 4, 13, 7, 15, 5, 12, 4, 14, 0, 3, 11, 1, 9, 10]` with collisions `0, 10 → 0` and `2, 8 → 4`, disagreeing with Table 2 solely in bit `y2` on `6/16` inputs (`x ∈ {2, 4, 6, 10, 12, 14}`). Under LSB-first (`x0` = LSB), it produces `[0, 2, 14, 13, 2, 0, 10, 9, 1, 7, 15, 8, 11, 12, 3, 5]` with collisions `0, 5 → 0` and `1, 4 → 2` (`14/16` mismatches against Table 2).

All `20/20` submitted implementation files agree with Algorithm 3 and bijective Table 2 (`16/16`): all `6/6` Reference C files (`Reference_Implementation/MOZI-*/CryptHash_AlgorithmInstance.c:85–88`), all `10/10` Optimized C/C++ implementation files across `MOZI-{384,512,768,1024}` (SSE2 `out2 = _mm_xor_si128(_mm_and_si128(out1, in3), in2)` and AVX-512VL `_mm_ternarylogic_epi64` immediates `0x6a`/`0x56`, independently verified to reproduce Table 2 bit-for-bit), and all `4/4` Additional Verilog RTL files (`Additional_Implementation/verilog/MOZI*/MoziSbox.v:13–30`). Note that §4.3 is in the Basic Properties section while normative Algorithm 3 and Table 2 match all submitted code; this finding is distinct from `hash-20-4` (§2.4.2 MixColumn `α` vs Algorithm 4 `MUL`) and `hash-20-1`–`hash-20-7`.

Fix: Replace the printed `y2` equation in §4.3 (p. 12) with the exact degree-3 ANF `y2 = x1x2x3 + x0x3 + x1x3 + x2x3 + x2`.

### Reproducing

```sh
python3 -B hash-20/reproduce_sbox_anf_y2.py
```

The witness verifies Algorithm 3 and AVX-512 `vpternlogq` (`0x6a`/`0x56`) against bijective Table 2 (`16/16`), computes the exact GF(2) Möbius transform of Table 2, proves the printed §4.3 ANF is `14/16` non-bijective under both MSB-first and LSB-first bit orders (and all 24 uniform bit permutations), and audits all 20 submitted Reference C, Optimized C/C++, and Verilog source files (under 1 second).
