<!-- synchronized report: sign-19/report.md -->
Candidate: Phoenix
Family: Hash-based signature
Archive: [Phoenix.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Phoenix.zip) (SHA-256: `ec801791976a10baffa852c479afd12362af3b5fb6420104254fb48814d99918`)

## sign-19-1: Phoenix parameter sets define incompatible signature languages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference/AVX2 pairs SHAKE-128f, SHAKE-128s, SHAKE-192f, and SM3-192s
Discovery: Trivial
Exploitation: Official implementations reject otherwise valid signatures from the same named parameter set
Credit: Qin Zhen
Date: 2026-09-29
Original source: [Qin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3B6IDLJHSE7TD4NACBIGRT4H3JKRPR7J/)

The specification gives no numeric `SPX_TFORS_SIG_MAX`: Algorithm 19 (physical PDF page 35) requires the transmitted TFORS length to equal the length computed from Octopus pruning. The submitted reference and AVX2 trees instead assign different upper bounds to four identically named parameter sets: respectively 2156/2436, 1716/1732, 5372/5396, and 5274/5298 bytes. The reference verifier enforces its extra upper bound at `sign.c:54`, while the AVX2 signer can emit signatures beyond it. Thus the reference implementation is the non-conforming side of the cross-implementation rejection.

For Phoenix-SHAKE-128f, both submitted implementations reproduce their own ten-record KATs and self-verify. The reference signatures are 13,610–13,658 bytes and the AVX2 signatures 13,722–13,946 bytes; the latter also exceed the specification's advertised 13,668-byte Phoenix-SHAKE-128f size. The AVX2 verifier accepts all ten shorter reference signatures, but the reference verifier rejects all ten AVX2 signatures. A fresh rebuild reproduces record zero exactly: 13,658 versus 13,882 bytes, with the same key and message, and the reference verifier rejects the optimized signature.

This is an implementation-level interoperability defect; no forgery or key recovery is demonstrated, hence Low.

### Reproducing

```sh
python3 sign-19/reproduce_interop.py
```

The script builds both submitted Phoenix-SHAKE-128f implementations in a temporary directory, reproduces the first KAT seed and message, checks both self-verification controls, and prints `CONFIRMED sign-19-1` after the asymmetric cross-verification result.

## sign-19-2: SHAKE-384f AVX2 can exceed its declared signature buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Phoenix-SHAKE-384f-avx2 signing
Discovery: Moderate
Exploitation: Some honest signatures write two bytes past a buffer allocated using `sig_get_sn_len_bytes`; no further impact is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HVWF4FETH3YWXDV4F42FLWEDB47XINMU/)

The AVX2 `SPX_BYTES` maximum omits the two-byte TFORS-length prefix that the signer writes (`params/params-phoenix-shake-384f.h:74`; `SIG_AlgorithmInstance.c:65,228,454–456`). The 384f TFORS maximum is reachable exactly, so those signatures total 88,442 bytes against the declared 88,440. The post observed 9/3,752 and 3/1,756 such signatures and an AddressSanitizer heap overwrite; our certificate checks the submitted size arithmetic, not that frequency. Other SHAKE AVX2 tiers retain a margin because their TFORS maxima are not multiples of `SPX_N`. This is a bounded memory-safety defect, not a forgery.

### Reproducing

```sh
python3 sign-19/reproduce_avx2_findings.py --report-id sign-19-2
```

## sign-19-3: AVX2 SM3 chain and tree hashes omit the public seed

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All ten Phoenix-SM3 AVX2 parameter sets
Discovery: Moderate
Exploitation: Per-key hash separation specified for the tweakable hashes is absent; AVX2 and reference SM3 builds derive different public roots from one seed at all ten sets and reject each other's signatures; no forgery or single-key security loss has been established
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; 4-way paths and interoperability failure reported by Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HVWF4FETH3YWXDV4F42FLWEDB47XINMU/)
Follow-up source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KWNINM6AE4WLQBXHKK62M3K3EHDQZADD/)

Phoenix's tweakable hashes take `PK.seed` as an input (specification physical pp. 9–10). The reference SM3 `thash` and `prf_addr` continue from a state pre-absorbing that seed (`Reference_Implementation/Phoenix-SM3-512s/thash_sm3_simple.c:13–27`). AVX2 instead hashes `ADRS || input` or `ADRS || SK.seed` directly; its copied seeded state is unused (`Optimized_Implementation/avx2/Phoenix-SM3-512s-avx2/thash_sm3_simple.c:13–27`, `hash_sm3.c:21–32`). Thus the chain/tree hashes and address PRF are no longer separated by public key. Other uses of `PK.seed`, including message hashing, remain. The consequence for full signature security is unresolved, so no numerical attack claim is made.

The 4-way routines the AVX2 signer uses do the same: `prf_addrx4` hashes `ADRS ‖ SK.seed` (`hash_sm3x4.c:109–134`) and `thashx4` hashes `ADRS ‖ input` through `pseudoXOFx4_avx2_aligned` (`thash_sm3_simplex4.c:11–42`). The 8-way routines are never called (`merkle.c:99` uses `treehashx4`). With one SK.seed and two PK.seed values, the scalar and 4-way outputs are identical at all ten sets, while the reference outputs differ.

The AVX2 and reference SM3 trees therefore compute different functions. From the same seed every AVX2 SM3 build keeps PK.seed but derives another PK.root, and at 128f each implementation rejects the other's signature while both self-verify. Because chain values no longer depend on PK.seed, one SK.seed guess can be checked against the published chain values of many keys at the same address; with U keys this saves up to a factor U, the generic multi-key loss of a scheme without a per-key salt, which is not counted against the per-key level.

### Reproducing

```sh
python3 sign-19/reproduce_avx2_findings.py --report-id sign-19-3
sh sign-19/reproduce_sm3_avx2_seedless.sh
```

The second script builds each SM3 reference and AVX2 tree, checks the cited lines, requires the AVX2 scalar and 4-way hashes to ignore PK.seed (the reference must not), the same seed to give the same PK.seed and another PK.root at all ten sets, and 128f signatures to self-verify but fail across implementations. It takes about 50 seconds.

## sign-19-4: A 256-bit SM3 prehash caps message-retargeting security

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Phoenix-SM3-384s/f and -512s/f, reference and AVX2 implementations
Discovery: Moderate
Exploitation: One signing query and approximately 2^256 SM3 evaluations for a fixed-target second preimage; the full exponential search was not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

Phoenix appends a public counter to the message before `H_msg`. In each affected implementation, `hash_message` first computes a 32-byte SM3 digest of `R || PK || M || counter`, then expands that digest with MGF1-SM3 (reference `Phoenix-SM3-512s/hash_sm3.c:106–165`) or `sm3_xof` (AVX2 `Phoenix-SM3-512s-avx2/hash_sm3.c:100–159`). Although the expanded output is longer, every message-dependent challenge bit is determined by this 256-bit intermediate value. The signer writes `R` and the selected counter into the signature; the verifier reads both and hashes the supplied message with those same values (`sign.c:173–195,280–294` in the reference tree, with corresponding AVX2 calls).

Given a signature on `M`, an attacker fixes its public `R`, public key, and counter, then searches for a distinct `M'` with the same inner SM3 digest. A generic fixed-target second-preimage search costs about `2^256` evaluations. The expanded digest, tree and leaf indices, and all later verification checks are then identical, so the original signature verifies on `M'`. This is below the 384- and 512-bit classical claims. The cost is a *second-preimage* bound: the message-dependent `R` prevents using a pre-signing birthday collision to claim `2^128` work.

### Reproducing

```sh
python3 sign-19/certify_sm3_prehash.py
```

The certificate checks the four affected parameter sets in both submitted implementation families. It verifies the 32-byte intermediate, its expansion, and the signer/verifier reuse of the serialized `R` and counter; it does not execute a `2^256` search.

## sign-19-5: Every high-level SM3 signature exposes part of `SK.prf`

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Phoenix-SM3-384s/f and -512s/f, reference and AVX2 implementations
Discovery: Moderate
Exploitation: One ordinary signature discloses 16 of 48 `SK.prf` bytes at 384 or 32 of 64 at 512; no signing-key recovery or forgery from this disclosure is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

`gen_message_random` computes HMAC-SM3 in a 96-byte local `buf`. The final `sm3(buf, buf, 96)` writes only its 32-byte digest at the start of that buffer. Bytes 32 through `SPX_N−1` still contain the HMAC outer pad, `SK.prf[i] XOR 0x5c`, because the code immediately copies `SPX_N` bytes of `buf` into the public signature randomizer `R` (reference `Phoenix-SM3-512s/hash_sm3.c:82–98`; AVX2 `Phoenix-SM3-512s-avx2/hash_sm3.c:76–92`). Thus a signer using either 48- or 64-byte `SPX_N` publishes those secret-key bytes in every signature. This read stays inside the allocated buffer and does not depend on stack layout.

The certificate obtained valid signatures accepted by the submitted reference verifiers at all four affected sets and matched all 16 leaked bytes at each 384-bit set and all 32 at each 512-bit set. The remaining `SK.prf` bytes, `SK.seed`, and a full forgery were not recovered. This is a direct partial secret-key disclosure, not a full signing-key recovery.

### Reproducing

```sh
python3 sign-19/reproduce_sm3_prf_disclosure.py
```

The script builds and uses all four submitted reference libraries, then prints only match counts, not secret material.

## sign-19-6: Reference high-level SM3 hashes copy past their digest buffers, and Clang builds reject their own signatures

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Phoenix-SM3-384s/f and -512s/f reference implementations
Discovery: Trivial
Exploitation: Under Clang 21 the four reference sets reject every signature they make, and each signature carries stack addresses; GCC 15.2 builds self-verify; no secret disclosure, forgery or key recovery is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Clang self-verification failure reported by Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-10-06
Follow-up source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KWNINM6AE4WLQBXHKK62M3K3EHDQZADD/)

The reference `thash`, `thash_fin` and `prf_addr` helpers allocate a 32-byte SM3 output buffer and then copy `SPX_N` bytes from it (`Phoenix-SM3-512s/thash_sm3_simple.c:16–27,47–76`; `hash_sm3.c:20–37`). `SPX_N` is 48 bytes at the 384-bit level and 64 at the 512-bit level. The extra bytes are read from adjacent stack storage. Another local in these helpers is the completed SM3 state; in a reviewed build the copied excess duplicated digest-state bytes, not a secret. Stack layout is compiler-dependent, so that observation does not make the over-read safe in every build. The AVX2 helpers use an output-length-aware XOF instead, and the lower reference levels have `SPX_N≤32`.

The excess bytes depend on the compiler. Built with Clang 21.1.8 at the submitted `-O3 -std=c99` flags on x86-64, `thash` keeps `outbuf` directly below the saved registers, so bytes 32 to `SPX_N−1` of every chain, tree and TFORS node are the caller's register values. Signing and verification call `thash` from different frames, and all four reference builds reject their own signature from KAT record 0 on. A Phoenix-SM3-384f signature carries about 1,250 eight-byte stack addresses, and a 512s signature about 116. GCC 15.2 builds of the same sources self-verify all ten KAT records, and their signatures contain no such words. Yan et al. saw the failure with Apple Clang on arm64.

The over-read stops four parameter sets from working in a supported build and discloses process addresses. No secret disclosure, forgery or key recovery is demonstrated, hence Low.

### Reproducing

```sh
python3 sign-19/certify_sm3_digest_overread.py
sh sign-19/reproduce_sm3_clang_selfverify.sh
```

The certificate checks the digest and copy sizes in all four affected reference trees; it does not execute a signer. The second script builds the four references with GCC and with Clang, signs one message each, and requires the GCC build to self-verify with no stack-address words and the Clang build to reject its own signature with at least one. It takes about 70 seconds and skips without an x86-64 Clang (`/usr/bin/clang-21` or `NGCC_CLANG`).

## sign-19-7: The index sampler can run out of randomness, and the failure is ignored

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Phoenix-384s (about 2^-27.6 per message digest) and 384f (2^-35.3); 128f, 192s and 256f at 2^-63 or less; SHAKE and SM3, reference and AVX2 implementations
Discovery: Moderate
Exploitation: A digest for which the sampler fails makes signing and verification continue with uninitialised index values; such digests cost about 2^28 hash evaluations to find for 384s. No forgery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

Phoenix derives part of each TFORS index set with `h2_generate_indices`. The function expands the message digest to a fixed 512-byte pool, takes eight bytes per sample, and collects distinct values until it has enough. When the 64 samples are used up it returns −1 (`hash_shake.c:102,112,130`; the SM3 trees are the same). Its only caller, `message_to_indices`, ignores the return value and reads the local array `indices1[]` regardless (`tfors.c:55–73`).

For Phoenix-384s the sampler needs 27 distinct values out of 64, and 64 uniform draws from 64 values fall short with probability 2^-27.6. For 384f the figure is 2^-35.3. In a search over 1.12×10^9 digests the archived 384s sampler failed seven times; the witness replays one such digest.

On failure the indices are whatever the stack held. An honest signer meets this about once in 2^27.6 messages and then opens TFORS leaves at positions that are not bound to the message. A verifier can be driven into the same path by a signature whose randomizer, counter and message were chosen to hit a failing digest. We did not turn this into a forgery; the positional part of each index is still computed from the digest. The consequence is unresolved, hence Medium.

### Reproducing

```sh
sh sign-19/reproduce_h2_exhaustion.sh
```

The witness checks the pool, the failure return and the unchecked call in the reference SHAKE and SM3 384s trees. It then builds the archived Phoenix-SHAKE-384s sampler and requires −1 for one concrete digest and 0 for a neighbouring control. The failure probabilities are exact occupancy calculations and are not recomputed by the witness.

## sign-19-8: SM3 fixed points extend any signed message under its own signature

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Phoenix-SM3-256s/f, -384s/f and -512s/f, and -192s/f when the signed messages are long; reference and AVX2 implementations
Discovery: Moderate
Exploitation: A forgery that reuses one of q collected signatures costs about 2^256/q inverse SM3 compressions, 2^192 at the 2^64 signatures of one key, and about 2^172 if those signatures are on 64 MiB messages; both attacks shown end to end on a 20-bit model, and the full searches were not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23

Reference: [Guo, Cheng, Preneel and Wang, *Provable Security of SHA-256-Based LMS Revisited in the Ideal-Cipher Model*, ePrint 2026/2624](https://eprint.iacr.org/2026/2624), §3.2; [Strenzke, *A Kelsey–Kohno Attack Variant against SHA-2 Message Digests in HSS/LMS and XMSS*, ePrint 2026/2635](https://eprint.iacr.org/2026/2635), §3.2

Phoenix claims its full security level for up to 2^64 signatures per key (physical pp. 4–5). The SM3 sets hash a message as `seed = SM3(R ‖ PK.seed ‖ PK.root ‖ M ‖ counter)` and expand `R ‖ PK.seed ‖ seed` into the digest and indices (reference `hash_sm3.c:141,151,160`; AVX2 `:135,145,154`). The verifier takes `R` and the 4-byte counter from the signature (`sign.c:282–291`). The per-signature `R` is meant to stop one search from serving many signatures.

The candidate's SM3 (`sm3_drng.c`) is a plain Merkle–Damgård hash. Its digest is the last chaining value, and its compression function is `V' = E_B(V) ⊕ V` with `E_B` invertible for every block `B`. So for any chosen `B`, the value `S = E_B^-1(0)` is a fixed point: compressing `B` from `S` gives `S` again.

Collect q signatures and their seeds. Choose a final block `B = D ‖ padding`, where `D` is 51 free bytes followed by a 4-byte counter, and compute `S`. If `S` equals the seed of signature i, then the message `M_i ‖ counter_i ‖ pad ‖ D[0..50]`, with the SM3 padding of the signed input as message bytes and the counter taken from the end of `D`, has the same seed under the same `R_i`. The expansion then has the same inputs, so signature i verifies for the longer message once its counter field is replaced. Shorter signed inputs are reached by repeating `B`, which a fixed point allows. The forged input extends the target's own input, so differing `R` values do not separate the targets, and each trial succeeds with probability q/2^256.

At q = 2^64 the cost is about 2^192 inverse compressions and a table of 2^64 seeds, below the 256-, 384- and 512-bit claims. The 128- and 192-bit sets use the same 32-byte seed, and this attack does not put them below their targets at 2^64 signatures.

Long signed messages lower the cost, because every intermediate chaining state of a signed message is then a target. Strenzke's hourglass attack first uses collisions to merge into one state the states that follow each signature's `R ‖ PK` prefix, with chosen message bytes filling the prefix's last block. A 256-bit state allows this for about 2^164 compressions at 2^64 signatures. An expandable message built from a fixed point then lets one search link into any intermediate state of any signed message, and the rest of that message is copied, so `R`, the length and the counter are unchanged. For 2^k1 signatures on messages of 2^k2 blocks the cost is about `2^(132 + k1/2) + 2^129 + 2^(256 − k1 − k2)` compressions (Equation (4)): 2^172.0 for 2^64 signatures on 64 MiB messages and 2^166.3 on 4 GiB messages. That is also below the 192-bit sets' claim. The paper states these costs for SHA-256, which has the same state width, block size and compression structure as SM3.

### Reproducing

```sh
python3 sign-19/reproduce_sm3_fixed_point.py
```

The witness checks the sixteen source trees, checks an independent SM3 against the standard test vectors, and confirms that `E_B^-1(0)` is a fixed point for 64 padding-compatible blocks and that the forged input reduces to one compression call on the seed. It then runs both attacks on a Davies–Meyer hash with a 20-bit state and the same layout. The fixed-point attack forges four of 64 signed inputs with distinct `R` at about the expected 2^20/64 trials each. The hourglass attack merges 16 long signed inputs into one state and forges three of them, each keeping its `R`, public key, length and counter.

## sign-19-9: Four AVX2 "s" parameter headers set the wrong GWOTS checksum width

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Phoenix-SHAKE-128s, Phoenix-SHAKE-256s, Phoenix-SM3-192s and Phoenix-SM3-256s, AVX2 implementations only
Discovery: Trivial
Exploitation: From the same seed the AVX2 builds derive a public key different from the reference and the submitted KATs, and the implementations reject each other's signatures; no forgery follows
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-04
Original source: [GitHub issue #74](https://github.com/ngcc-dev/ngcc-harness/issues/74)

Specification Table 3 (physical p. 40) gives every "s" profile one 5-bit checksum-offset chain and a 32-value window: [870, 901] for 128s, [1473, 1504] for 192s, and [2077, 2108] for 256s. The reference headers match it (`SPX_GWOTS_CHECKSUM_W 32`, for example `Reference_Implementation/Phoenix-SHAKE-128s/params/params-phoenix-shake-128s.h:65`). Four AVX2 headers set the width to 1 (`Phoenix-SHAKE-128s-avx2/params/params-phoenix-shake-128s.h:60–61`) or 16 (SHAKE-256s, lines 60–61; SM3-192s and SM3-256s, lines 63–64). The window macros follow the width, so AVX2 accepts only checksum 886 at 128s and 16-value windows at the others. Key generation runs the checksum chain to W − 1 steps (`gwotsx4.c:48–54,83`, `gwotsx1.c:39–45,65`), which is zero steps at 128s.

With the official DRNG and KAT records 0–9, the reference SHAKE-128s and SHAKE-256s builds reproduce all ten submitted keys and signatures. The AVX2 builds keep `PK.seed` but derive a different `PK.root` for every record, and each implementation rejects every signature of the other (GCC 15.2 and Clang 21.1.8). Setting only the two header lines to 32 and 5 restores all ten KAT public keys, and the patched SHAKE-256s AVX2 signatures then equal the KAT signatures byte for byte. At SM3-192s and SM3-256s, the AVX2 `PK.root` likewise changes with the header value.

The narrower windows do not weaken GWOTS+C. Advancing a message chain lowers the checksum and its offset digit, so the antichain argument of Proposition 3.1 (physical p. 18) holds for any window as wide as its offset chain, including W = 1. Only signing pays: about 311 counter trials per 128s layer instead of 10, and 32 instead of 16 at the others. Total signing time does not change measurably.

Fix: Set `SPX_GWOTS_CHECKSUM_W 32` and `SPX_GWOTS_CHECKSUM_LOGW 5` in the four AVX2 headers.

### Reproducing

```sh
python3 -B sign-19/reproduce_gwots_checksum_w.py
```

The script checks the cited lines. In a temporary directory it builds the reference, the AVX2 tree, and an AVX2 copy with only the width corrected. On KAT record 0, the reference must reproduce the submitted key and signature, and the corrected copy the submitted key. The AVX2 build must derive another `PK.root` and fail cross-verification in both directions. It takes about 20 seconds.

## sign-19-10: The EU-CMA theorem's single-tweak SM-TCR term does not cover the GWOTS+C counter

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Phoenix specification, all parameter sets
Discovery: Moderate
Exploitation: A tweakable hash meeting the theorem's assumptions admits zero-cost GWOTS+C forgeries; no Phoenix forgery with SHAKE256 or SM3 is shown
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-12-09
Original source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KWNINM6AE4WLQBXHKK62M3K3EHDQZADD/)

GWOTS+C compresses the signed n-byte message with md = F(PK.seed, cAddr, M), where cAddr carries the key-pair index and a 32-bit counter. The signer increments the counter until the checksum of md falls in [L, U]; the verifier accepts whatever counter the signature carries (Algorithms 2 and 3, physical pp. 16–17; reference `sign.c:331,335`, `gwots.c:151,160`). Theorem 7.1 (physical pp. 36–37) covers this step with 3·InSec^SM-TCR(F) + InSec^SM-DSPR(F), and the GWOTS+C argument (physical p. 18) reduces a same-encoding forgery to target-collision resistance. SM-TCR (Definition 8, physical p. 8) asks for a second preimage under the same tweak; a forgery that changes the counter changes the tweak. The specification gives no separate GWOTS+C reduction.

Take an ideal F0 and set F = F0 except F(P, cAddr(kp, 2), M) = F0(P, cAddr(kp, 1), M ⊕ 1). For each fixed tweak, F is F0 with its message relabelled by a bijection, so its SM-TCR and SM-DSPR advantages stay negligible. Yet every honest GWOTS+C signature whose counter is 1, about 28% at the Phoenix-128f profile, is also valid for M ⊕ 1 with counter 2, at no cost. The theorem's hypotheses therefore do not imply the GWOTS+C security its proof uses.

GWOTS+C messages in Phoenix are tree roots and TFORS keys the forger cannot choose, so this does not give a Phoenix forgery even for this F, and nothing follows for SHAKE256 or SM3 modelled as random oracles.

Fix: Prove the GWOTS+C step under a target-collision notion quantified over all counter tweaks (or in the random-oracle model), and count counter trials and H_2 in the query bounds.

### Reproducing

```sh
python3 -B sign-19/reproduce_gwots_counter_tweak.py
```

The script checks the cited verifier lines in the SHAKE and SM3 128f references, then runs GWOTS+C per Algorithms 2 and 3 with the Phoenix-128f profile and SHAKE256 as F0. It checks the relabelling on 256 messages and requires three counter-1 signatures to verify on M ⊕ 1 with counter 2 under F and to fail under F0. It takes under a second.

## sign-19-11: A failed allocation in the AVX2 SM3 hash yields a valid signature that allows grafting forgeries

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All ten Phoenix-SM3 AVX2 parameter sets; forgery run at Phoenix-SM3-128f
Discovery: Non-trivial
Exploitation: One signature made while a 32- or 64-byte allocation fails, plus any ordinary signature through the same top-layer key, lets anyone sign new messages; 2^22 counter trials in our 128f run
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance; grafting forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-09
Original source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KWNINM6AE4WLQBXHKK62M3K3EHDQZADD/)

The AVX2 SM3 signer computes its 4-way chain, tree and TFORS hashes with `thashx4`, which calls `pseudoXOFx4_avx2_aligned` (`thash_sm3_simplex4.c:38`). That `void` function allocates a 32-byte buffer per lane (64 bytes at n = 48, 64) and, if one allocation fails, frees the others and returns without writing its outputs (`pseudoXOF_avx2.c:68–76`). The caller continues with whatever the node buffers held. A 128f signature makes 134,336 such allocations.

We failed one allocation at a time. When the failure is in the layer-15 tree computation, the stale node enters both the root and the authentication path, so the signature verifies, but the top-layer GWOTS+C key signs a non-canonical root. Every ordinary signature through that key carries the canonical one-time signature, so an observer holds two one-time signatures on different messages. The lower chain value of each pair lets the attacker sign any encoding that dominates both, as in the grafting fault attack on SPHINCS (Castelnovi, Martinelli and Prest, PQCrypto 2018). The attacker builds its own hypertree below the top under the victim's PK.seed, picks messages that route through that key (2^4 tries), and searches counters for its own layer-15 root.

At 128f our run needed 24 own signatures and 3,994,772 counter trials, and the grafted signature on an unsigned message verified under the victim's key. Per-trial success was 2^-25.6 for this pair and about 2^-37 at the median sampled fault. For random encoding pairs the median cost is about 2^53 at 192f, 2^65 at 256f, 2^72 at 384s and 2^116 at 512s, all below the levels. The grafted key keeps signing new messages without further faults. The allocation size is fixed and the attacker cannot cause it. The scalar `sm3_xof` also drops the contest `pseudoXOF` status (`sm3_drng.c:229–233`).

Fix: Use stack buffers in `pseudoXOFx4_avx2_aligned`, and propagate any hash failure so that signing aborts.

### Reproducing

```sh
sh sign-19/reproduce_avx2_alloc_graft.sh
NGCC_LONG=1 sh sign-19/reproduce_avx2_alloc_graft.sh
```

The witness builds Phoenix-SM3-128f-avx2 with a `malloc` wrapper, signs once honestly and once with allocation 123,655 failing, and requires both signatures to verify with different top-layer roots. It then grafts, and requires the attacker's own signature to fail before grafting, the grafted one to verify on the new message, and the same bytes to fail on the victim's message. About 7 seconds; NGCC_LONG=1 rescans 1,060 positions (about 50 seconds).

## sign-19-12: The reference SM3 trees ignore failed XOF expansions, so a failed bitmask expansion yields a signature that allows grafting forgeries

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All ten Phoenix-SM3 reference parameter sets (identical `sm3_drng.c` and bitmask handling in `merkle.c`); forgery run at Phoenix-SM3-128f
Discovery: Moderate
Exploitation: One signature made while a fixed-size allocation inside the contest XOF fails in the top-layer bitmask expansion, plus any ordinary signature through the same top-layer key, lets anyone sign new messages; about 2^36 counter trials at the median at 128f
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; grafting forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #234](https://github.com/ngcc-dev/ngcc-harness/issues/234)

The reference SM3 trees expand the H_msg digest, the GWOTS+C bitmask and the H2 index pool with `mgf1_sm3`, a `void` wrapper that discards the status of the contest `pseudoXOF` (`sm3_drng.c:227–231`; callers `hash_sm3.c:160,197` and `thash_sm3_simple.c:41`). `pseudoXOF` returns before writing when its input copy or output block cannot be allocated (`auxfunc.c:486–497`), so the caller's stack buffer keeps old bytes, and signing returns 0 (`sign.c:238`).

In the witness one Phoenix-SM3-128f signature made 183 `pseudoXOF` calls. Failing each in turn never gave an error return. A failure in any of the 17 bitmask expansions, one per layer, gave a signature that does not verify. A failed digest or index expansion repeats the previous trial, which the length bound had rejected, and leaves a valid signature, except in the first trial, where the stack decides; we found no way to use the few-time leaves that the signer then opens. In verification the same failures only reject.

A failed bitmask expansion leaves `merkle_sign` with the previous layer's bitmask, still on the stack (`merkle.c:28,50`; in all 400 signatures we sampled). The signer grinds the counter against it and signs with genuine chain values, because the chains take no bitmask (`gwots.c:29–45`); only their lengths change. Every ordinary signature through the same top-layer key carries the canonical one-time signature, and hashing one chain value against the other gives the faulty lengths without the bitmask. As in sign-19-11, the lower chain value of each pair lets the attacker sign any encoding that dominates both: it builds its own subtrees, grinds the top-layer counter and keeps the victim's authentication path.

At 128f the witness took the cheapest of 24 faulty signatures (per-trial success 2^-27.3); after about 2^27.6 counter trials the grafted signature on an unsigned message verified under the victim's key. The median per-trial success over 400 sampled signatures was 2^-36.3. A failure at a lower layer does the same for a key that fewer signatures use. The failing allocations are fixed-size buffers inside the contest helper, and the attacker cannot cause them.

Fix: Return the `pseudoXOF` status from `mgf1_sm3`, and abort signing and verification when `hash_message`, `h2_generate_indices` or `thash_init_bitmask` fails.

### Reproducing

```sh
sh sign-19/reproduce_ref_mgf1_status.sh
sh sign-19/reproduce_ref_mgf1_graft.sh
```

The first witness fails the input copy of every `pseudoXOF` call of one Phoenix-SM3-128f signature in turn, restoring the DRNG state, and requires every failure to fire and at least one success return with an invalid signature; about 16 seconds. The second signs 24 messages honestly and again with the top-layer bitmask expansion failing, and requires every faulty signature to fail verification and its chain lengths to be recovered from the honest one. It then grafts from the cheapest pair on all CPUs (NGCC_JOBS sets the number), and requires the attacker's own signature to fail before grafting, the grafted one to verify on the new message, and the same bytes to fail on the victim's message; about 10 seconds on 28 cores.

## sign-19-13: Algorithm 19 sets no TFORS length bound, so a verifier written from it accepts subset-resilience forgeries below the level

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Verifiers written from Algorithm 19 for Phoenix-128s, -256f and -512s, with SM3 or SHAKE (the same parameters); the submitted reference and AVX2 verifiers are unaffected
Discovery: Moderate
Exploitation: After the 2^64 signatures one key supports, about 2^126.8, 2^254.2 and 2^507.5 H_msg trials give a fresh-message forgery against such a verifier; with the submitted verifiers' length bound the cost is about 2^131.6, 2^261.9 and 2^519.4; the forgery was not run
Credit: Zhenyu Xiong and Mingsheng Wang, with Anthropic Claude Opus 5.5 assistance; verifier-bound and forced-pruning analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BTLYN5WHC5XIH7IWI44Y6KBIQRCUWZYU/)

Phoenix supports 2^64 signatures per key (§8, physical p. 39). Each signature opens k of the k′·t TFORS leaves of the instance that H_msg selects. A forger hashes fresh (R, M, ctr) until the selected instance was used before and each of its k selected leaves was opened there, builds the TFORS part from the opened leaves and their authentication nodes, and reuses that instance's hypertree signature. §4.4 (pp. 27–28) bounds this coverage probability only for the selection rule without forced pruning.

Algorithm 18 signs only when the TFORS length is at most TFORS_SIG_MAX (physical p. 34), but the specification gives that constant no value, and Algorithm 19 (p. 35) checks only that the transmitted length equals (k + authCount)·n. A verifier written from Algorithm 19 therefore accepts every covered target. Averaging the exact coverage probability over Poisson(2^(64−h)) earlier signatures per instance gives a success probability per trial of 2^−126.8 at 128s, 2^−254.2 at 256f and 2^−507.5 at 512s: 1.2, 1.8 and 4.5 bits below the levels, close to the post's figures.

The submitted verifiers reject a TFORS part longer than `SPX_TFORS_SIG_MAX` (`sign.c:54`; 1,716, 12,036 and 42,054 bytes in the SM3 and SHAKE reference and AVX2 trees, except 1,732 bytes in the SHAKE-128s AVX2 tree). A random digest passes that bound with probability about 2^−13.8, 2^−8.6 and 2^−13.6, and covered targets, which combine positions from several honest signatures, rarely do, so against the submitted code the costs are about 2^131.6, 2^261.9 and 2^519.4 (about 2^132 with the 1,732-byte bound), above the levels.

Fix: Give `TFORS_SIG_MAX` for every set and require the TFORS length to be at most it in Algorithm 19, as the submitted verifiers do.

### Reproducing

```sh
python3 sign-19/reproduce_tfors_itsr.py
NGCC_LONG=1 python3 sign-19/reproduce_tfors_itsr.py
```

The script checks Algorithms 18 and 19, the 2^64 count, and the bound and parameters of the SM3 and SHAKE verifiers, then computes the Algorithm 19 costs in a few seconds. `NGCC_LONG=1` draws earlier signatures from the forced-pruning signer and keeps only covered targets that pass the bound (about five minutes). It needs NumPy.

## sign-19-14: Section 7's printed 2^h leaf-union bound is vacuous for all ten parameter sets; query accounting and the QROM reduction remain incomplete

Severity: High
Status: Proof gap
Layer: Design
Affected: Phoenix specification §7 (EU-CMA security analysis, physical pp. 37–38 / printed pp. 35–36), all ten parameter sets (`128s/f`, `192s/f`, `256s/f`, `384s/f`, `512s/f`, SHAKE and SM3 profiles across all 40 Reference and AVX2 trees)
Discovery: Moderate
Exploitation: None beyond sign-19-13; at q_s = 2^64 and before the outer (q_h + 1) multiplier, all ten printed 2^h bounds miss their classical targets by 59.35–71.78 bits, and the complete printed bound reaches 1 at approximately q_h = 2^56.22 on Phoenix-128s and 2^60.87 on Phoenix-128f; no forgery is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #554](https://github.com/ngcc-dev/ngcc-harness/issues/554)

In `sign-19-spec.pdf` §7 (`Security Proof of Phoenix`, physical pp. 37–38 / printed pp. 35–36), the concrete EU-CMA derivation under Theorem 7.1 bounds interleaved target subset resilience (`P_ITSR`) after $q_s$ signing queries by a $2^h$ leaf union and then an outer $(q_h + 1)$ multiplier:

$$P_{\mathrm{ITSR}} \le 2^h \sum_{\delta=1}^{q_s} \left[1 - \left(1 - \frac{k}{k' t}\right)^\delta\right]^k \binom{q_s}{\delta} \left(\frac{1}{2^h}\right)^\delta \left(1 - \frac{1}{2^h}\right)^{q_s - \delta}, \qquad \text{total bound } (q_h + 1) \cdot P_{\mathrm{ITSR}}.$$

**Query-accounting convention.** Every numerical exponent $b$ below means $P_{\mathrm{ITSR}} \approx 2^{-b}$ **before** the outer $(q_h + 1)$ factor. Thus target comparisons at `q_h = 0` have multiplier one; for general $q_h$, the total bound is approximately $(q_h + 1)2^{-b}$ and reaches one at $q_h + 1 \approx 2^b$.

Evaluated across all 40 shipped `params-phoenix-{sm3,shake}-*.h` headers at Phoenix's supported $q_s = 2^{64}$ per-key signature budget (§8, p. 39):

- **Printed §7 bound (`2^h` included), before `(q_h + 1)`:** All `10 / 10` parameter sets miss their `128 / 192 / 256 / 384 / 512`-bit classical security targets by **`59.35` to `71.78` bits** (`56.22` on `128s`, `60.87` on `128f`, `128.38` on `192s`, `125.70` on `192f`, `189.59` on `256s`, `189.70` on `256f`, `324.65` on `384s`, `317.77` on `384f`, `443.29` on `512s`, `445.37` on `512f`). Including the outer multiplier, $(q_h + 1) P_{\mathrm{ITSR}} \ge 1$ therefore occurs at approximately **`q_h = 2^56.22 < 2^64`** on `Phoenix-128s` and **`q_h = 2^60.87 < 2^80`** on `Phoenix-128f`.
- **Diagnostic with `2^h` removed, still before `(q_h + 1)`:** Section 7's loose un-pruned upper bound falls below target on **`5 / 10`** sets: `128s` (`126.22`), `192s` (`191.38`), `256s` (`255.59`), `256f` (`253.70`), and `512s` (`507.29`). Exact inclusion–exclusion **for the witness's independent-set model** falls below target on **`4 / 10`**: `128s` (`126.85`), `192s` (`191.91`), `256f` (`254.25`), and `512s` (`507.53`); `256s` passes that model at `256.25` even though the loose UB fails. These calculations are not a corrected scheme-wide bound: they do not establish adaptive-leaf security, include forced-pruning acceptance, or supply the missing QROM reduction.

The specification's fresh, uniformly selected target-leaf calculation gives a per-query expectation without an additional $2^h$ factor, suggesting double counting in that restricted model. A finite toy with a fresh uniform target does **not**, however, prove that the $2^h$ factor is spurious under adaptive message/leaf selection; this report therefore does not rely on that stronger claim. The High finding rests on the printed bound's demonstrated vacuity and incomplete query/QROM accounting, not on a claimed forgery. Section 7 also gives only a one-sentence $O(q_h^2 \cdot P_{\mathrm{ITSR}})$ quantum remark rather than a complete QROM EU-CMA proof. See `sign-19-13` separately for Algorithm 19's omitted TFORS length cap versus the submitted C verifiers' `SPX_TFORS_SIG_MAX` enforcement.

Fix: Reanalyze the leaf union and adaptive hash-query accounting, including the outer $(q_h + 1)$ factor explicitly; either justify the $2^h$ multiplier or remove it through a valid reduction rather than the restricted toy model. Incorporate forced-pruning acceptance (`SPX_TFORS_SIG_MAX`, together with the Algorithm 19 repair in `sign-19-13`) into $P_{\mathrm{TFORS}}(\delta)$, re-evaluate all parameters under the resulting valid bound, and supply a complete QROM reduction.

### Reproducing

```sh
python3 -B sign-19/reproduce_sec7_itsr_leaf_union_gap.py
```

The pure-stdlib witness audits `(n, h, d, a, k, k')` and `sign.c`'s `SPX_TFORS_SIG_MAX` check across all 40 SM3 and SHAKE Reference/AVX2 trees (and `sign-19-spec.md` when present). It evaluates 220-digit `Decimal` `Binomial(2^64, 2^-h)` printed `2^h * UB`, diagnostic no-`2^h` loose UB, and independent-set-model exact inclusion–exclusion values, explicitly labeling every result as `P_ITSR` bits before `(q_h + 1)` and deriving the 128s/128f unity crossings. It performs no adaptive-leaf or forgery experiment.
