<!-- synchronized report: hash-23/report.md -->
Candidate: QILIN
Family: Symmetric (sponge)
Archive: [QILIN.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/QILIN.zip) (SHA-256: `10335345f6a6cca5e4be688ef42230dff983049483acecbd43f38febb7618609`)

## hash-23-1: Unvalidated digest lengths overrun the final-block stack buffer

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All six reference and optimized `CryptHash` wrappers
Discovery: Trivial
Exploitation: A request for an unsupported digest length writes message bytes past a 265-byte stack buffer, or never returns in the reference; no control-flow hijack demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-11-11
Original source: [GitHub issue #38](https://github.com/ngcc-dev/ngcc-harness/issues/38)

`CryptHash` computes the sponge rate from the caller's `digest_len_bits`, `rate_bits = 3136 - 2*digest_len_bits` (reference `CryptHash_AlgorithmInstance.c:70`, optimized `:17`), and never checks it. The supported lengths of 512, 768 and 1024 bits give rates of at most 264 bytes, which fit the fixed `uint8_t last_block[265]` (`:97`, optimized `:53`). A smaller request gives a larger rate. For 256 bits the rate is 328 bytes, and the final message fragment is copied into `last_block` (`:103`, optimized `:59`). A full fragment gives a 328-byte `memcpy` into the 265-byte stack buffer, a 63-byte overflow of message bytes. The reference then absorbs `rate_words*8` bytes from the same object (`:131–135`), so out-of-bounds stack bytes also enter the returned digest. A request for 1568 bits gives a zero rate, and the reference absorption loop never advances. An unsupported length such as 1000 returns success, with 120 output bytes from the reference and none from the optimized tree.

The overflow is reached by an ordinary-looking request for a shorter digest, with attacker-supplied message bytes as the written data. The wrapper should reject every length other than the supported tiers before computing the rate.

### Reproducing

```sh
sh hash-23/reproduce_digest_length.sh
```

The script checks the unvalidated rate computation in all six wrappers. It then builds each unmodified wrapper with AddressSanitizer. As controls, 512-, 768- and 1024-bit requests with a 2623-bit message must run cleanly. A 256-bit request on the same message must give a `WRITE of size 328` in `CryptHash`. A 1568-bit request to each reference build must still be running after five seconds. It does not attempt to exploit the overwrite.

## hash-23-2: A rotation by zero shifts by 64 and gives wrong, colliding digests in Clang LTO builds

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: QILIN-512, -768 and -1024 reference implementation built by Clang 21.1.8 with link-time optimization and tuning for AMD Zen 3, 4 or 5; GCC 15 builds, Clang 21.1.8 builds without LTO or with other tuning, and the optimized implementation are not affected; other compiler versions were not tested
Discovery: Moderate
Exploitation: In affected builds most bytes of a message block do not influence the digest, so messages differing only in those bytes collide at no cost; the submitted Makefiles select GCC
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #41](https://github.com/ngcc-dev/ngcc-harness/issues/41), following [issue #28](https://github.com/ngcc-dev/ngcc-harness/issues/28)

`ROL64(a, offset)` computes `(a << offset) | (a >> (64 - offset))` (`Reference_Implementation/QILIN-*/CryptHash_AlgorithmInstance.h:30`). In the linear layer of `Qilinf`, 12 of the 28 rotation amounts in `m[28]` are zero (`CryptHash_AlgorithmInstance.c:25`). `ROL64(y[n2[j-7]][i], m[j-7])` (`:36`) therefore shifts a 64-bit value by 64, which is undefined in C. The permutation runs on every `CryptHash` call. The optimized implementation unrolls the layer with rotation amounts 1 to 54 only.

Clang 21.1.8 gives digests that differ from the KAT_2_12 vectors for all three instances when built with `-O2 -flto -mtune=znver4`, or with the ICCS guide's performance flags (`-O3 -march=x86-64 -mavx2 -flto …`) tuned for Zen 4. The all-zero one-block message and the same message with byte 8 set to `ff` collide. For QILIN-512, setting any one of 192 to 193 of the 264 rate bytes to `ff` leaves the digest unchanged; with the performance flags the count is 240. The corresponding counts are 144–145 and 168 of 200 for QILIN-768, and 96 and 104 of 136 for QILIN-1024. The `-O2` build's digests also vary between runs. Zen 3 and Zen 5 tuning behave the same way, and the reporters observed the failure with the guide's `-mtune=native` on a Zen 4 host. Generic, Zen 2 and Intel tuning, Clang without LTO, and GCC with the same flags all reproduce the vectors. Masking both shift counts with `& 63` restores the vectors and removes the collisions under the same flags.

Fix: mask both shift counts in `ROL64`, or special-case a zero rotation.

### Reproducing

```sh
sh hash-23/reproduce_rotate_zero.sh
```

The witness needs an x86-64 Clang that links with `-flto`, and skips otherwise. For each instance it generates a KAT_2_12 file with the submitted generator, compares it with `kat.sha256`, and tests the collision. GCC `-O2` and a masked-`ROL64` Clang build are the controls. It takes about 20 seconds.
