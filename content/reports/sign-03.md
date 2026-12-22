<!-- synchronized report: sign-03/report.md -->
Candidate: CEDRUS+C
Family: Hash-based (stateless)
Archive: [cedrus+c.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/cedrus%2Bc.zip) (SHA-256: `a31de849cf0a0703a4e57decbdf4d97b100d00dc74756feaded2c04a7593e110`)

## sign-03-1: Hypertree index collapse causes repeated few-time keys

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all eight parameter sets
Discovery: Trivial
Exploitation: Low-query adaptive signature accumulation
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Every submitted `hash_sm3.c` parses the message digest and then assigns `*tree = 0` instead of decoding the hypertree index. The implementation therefore discards the 64- to 67-bit tree selection required by the specification and repeatedly uses only bottom-layer addresses.

An additional missing-parentheses defect in `SPX_BOTTOM_TREE_HEIGHT` makes the leaf mask retain two fewer bits than intended. The resulting numbers of reachable bottom FORS/WOTS addresses are only 4, 64, 8, 64, 16, 128, 32, and 128 for 160f, 160s, 256f, 256s, 384f, 384s, 512f, and 512s. Thus the initially observed 16-key collapse in 160f is actually a four-address collapse.

A same-key experiment with 100 CEDRUSC-160f signatures produced exactly four bottom authentication paths, with multiplicities 23, 25, 26, and 26. The specification models FORS-instance reuse with a probability near `1/2^h`; the implementation instead repeats few-time FORS and associated WOTS keys after only a handful of signatures.

An end-to-end adaptive attack collected 1,000 signatures on distinct chosen messages, combined disclosed FORS leaves from different signatures, and found a covered digest for a new message after 2,046 `H_MSG` trials. Reusing the selected address's fixed hypertree suffix produced a signature accepted by the submitted verifier. The attack completed in about three CPU-minutes.

This invalidates the submitted concrete-security analysis and enables low-query leaf accumulation and signature reuse attacks. The tree index must be decoded from the digest and every height macro must be parenthesized before use in masks.

### Reproducing

```sh
make -C sign-03 exploit
sign-03/reproduce_forgery sign-03/lib/libCEDRUSC-160f.so
```

## sign-03-2: FORS+C accumulation gives a below-target fresh-message forgery

Severity: High
Status: Confirmed
Layer: Design
Affected: All eight CEDRUS+C parameter sets (specification)
Discovery: Moderate
Exploitation: A concrete forgery falls below each set's claimed level just beyond 2^64 signatures (from 2^64.01–2^64.13), and below the 128-bit target of the 160-bit sets with 2^71–2^76 signatures; no below-target route is known within the call's 2^64 per-key operational requirement
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance; extension to the 256-, 384- and 512-bit sets by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-04
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KIMAVVYXPRBYTA4VPSKYF6XKVMMLT23J/)
Follow-up source: [GitHub issue #176](https://github.com/ngcc-dev/ngcc-harness/issues/176)

The [pinned analysis and reproducer](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/6ebb3b4ab00c68d8e72b1c08ba839ed7056dc166/CEDRUS%2BC) validates the following result.

Ordinary independently randomized signatures that reach one complete bottom address disclose different FORS+C leaves and authentication paths under the same address-specific public key (Algorithms 17–18, physical pp. 35–36; §3.2, p. 45). An attacker can combine covered coordinates and retain one valid hypertree suffix. For a fresh message it then enumerates the public serialized `R` and counter fields until `H_msg` selects the accumulated address and covered coordinates; verification has no secret test for how those public values were generated.

For the two 128-bit-target sets, constant-success strategies use about `2^71.220` signing queries plus `2^66.934` target trials for 160f, or `2^75.587` plus `2^71.982` for 160s. This is the few-time degradation already parameterized by `q_sig` in §3.2, combined into a concrete forgery. At exactly `2^64` signatures, however, the one-target success probabilities are only about `2^-160.09` and `2^-160.49`; roughly `2^159.6` and `2^160.0` public target trials are needed for 50% success. We found no specification-only route below `2^128` within the call's `2^64` per-key operational requirement. The broader attack remains inside the separate `2^80` evaluation ceiling, so it is retained as High while that mismatch remains unresolved.

The same evaluation of §3.2, eq. (3.2), with the Table 1.1 parameters (physical pp. 38 and 45; the headers of both submitted trees agree) covers all eight sets. At exactly 2^64 signatures each set is at or above its claimed level: one public trial succeeds with probability 2^-160.49 (160s), 2^-160.09 (160f), 2^-256.17 (256s), 2^-256.70 (256f), 2^-384.86 (384s), 2^-384.78 (384f), 2^-512.30 (512s) or 2^-512.69 (512f). The sets fall below their claims from 2^64.130, 2^64.010, 2^64.022, 2^64.062, 2^64.108, 2^64.044, 2^64.023 and 2^64.054 signatures respectively. At 2^65 signatures the 256-, 384- and 512-bit sets need about 2^248.0, 2^244.8, 2^376.4, 2^365.7, 2^498.4 and 2^499.2 trials; storing those signatures takes 2^79.6 to 2^81.9 bytes. The specification states no per-key signature limit.

The full attack is certificational rather than physically practical. For 160f the fully provisioned table is about `2^79.27` bytes and returned signatures about `2^88.49` bits; for 160s they are about `2^79.73` bytes and `2^91.80` bits. A scaled strict-verifier forgery and native full-parameter coordinate-splicing checks pass.

### Reproducing

```sh
sh sign-03/reproduce_fors_accumulation.sh
python3 sign-03/reproduce_fors_qsig.py
```

The second script reads (h, k, a, a') from all 16 parameter headers, checks them against Table 1.1, reproduces the 160-set values at 2^64 as a control, and evaluates eq. (3.2) exactly for every set in under a second.

## sign-03-3: The WOTS+C zero-bit test checks bits the encoding already uses

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Seven of the eight CEDRUS+C parameter sets (384s is exact); reference and optimized implementations
Discovery: Moderate
Exploitation: Exact 1- to 4-bit reduction on the one-time-signature digest path
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
WOTS+C grinds a counter until the message digest has `zb` zero bits and a fixed checksum, and encodes the remaining 8n − `zb` bits as chain lengths (Algorithms 5 and 6). The code encodes the leading 8n − `zb` bits with `base_w` (`wots.c:49–64`) but tests `digest[SPX_N-1] & (~0U << (8 - WOTS_ZERO_BITS))`, the high `zb` bits of the last byte (`wots.c:116,138`; `merkle.c:35,59`). Unless `zb` is 8, some of the tested bits are bits the encoding has already consumed, and the same number of low bits of the last byte are neither encoded nor tested.

The untested bits number 2, 2, 2, 3, 4, 0, 3 and 1 for 160f, 160s, 256f, 256s, 384f, 384s, 512f and 512s. For 160s and 384f, flipping any of them in a digest that passes the test leaves every chain length and the checksum unchanged; 384s has none. A one-time signature therefore authenticates that many fewer digest bits than specified.

### Reproducing

```sh
d=sign-03/Implementations/Reference_Implementation/CEDRUSC-160s
sed -n '49,64p' "$d/wots.c"; grep -n 'mask =\|& (mask)' "$d/wots.c"
grep -n 'define WOTS_ZERO_BITS' sign-03/Implementations/Reference_Implementation/*/params/*.h
```

This is a source witness: the encoder, the test and the per-set `zb`. The unchanged chain lengths were observed by calling the archived `chain_lengths` on bit-flipped digests and are not part of the witness.

## sign-03-4: CEDRUS+C-512s grinds the WOTS+C digest to digit sum 1566, not the specified 1565

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CEDRUS+C-512s, reference and optimized implementations; the other seven sets agree with the specification
Discovery: Trivial
Exploitation: A signer or verifier that enforces the specified digit sum does not interoperate with the submitted code at 512s; the rounding alone causes no security loss
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 13

Algorithm 5 grinds a counter until the WOTS+C digits `x_i` of the digest lie in `C_s`, the vectors with `Σ x_i = s`, where `s = ⌊Σ_j (w_j − 1)/2⌋` (line 5, physical p. 23; `C_s` on p. 12). The code instead sums the complements, `csum += wots_w[i] - 1 - msg_base_w[i]` (`wots.c:90`). It requires `csum == WANTED_CHECKSUM` in the signer (`merkle.c:62`) and the verifier (`wots.c:138`), with `WANTED_CHECKSUM = ⌊Σ_j (w_j − 1)/2⌋`. The two conditions agree only when `Σ_j (w_j − 1)` is even. At 512s, 101 chains with w = 32 give 3131, so `WANTED_CHECKSUM` is 1565 (`params-cedrusc-sm3-512s.h:22`) and the code enforces digit sum 1566.

The unmodified 512s build and a copy whose only change is `WANTED_CHECKSUM 1566` (digit sum 1565, as specified) signed with the same key. Each verified its own signature and rejected the other's. The two digit-sum sets are exchanged by `x_i ↦ w_i − 1 − x_i`, so they have the same size, and the grinding cost and one-time security are unchanged.

Fix: compare `Σ x_i` with `s`, or set `WANTED_CHECKSUM` to 1566 at 512s.

### Reproducing

```sh
sh sign-03/reproduce_digit_sum_512s.sh
```

The script recomputes both sums for all eight sets in both trees from the headers. It then signs one 512s message with each build from the same seed and cross-verifies. It takes about 90 seconds.

## sign-03-5: The specified OTS verifier omits the zero-bit and digit-sum checks

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Verifiers written from Algorithm 6 or Construction 1, all eight parameter sets; the submitted verifier is unaffected
Discovery: Trivial
Exploitation: From one genuine OTS signature, a geometric mean of about 2^35.4 (160s) to 2^134.7 (512f) hash trials per targeted one-time key and an expected 2^39.3 to 2^144.5, below every claimed level; landing under the signed top-layer leaf adds at most 3 to 8 bits; the forgery was not run
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 14

Algorithm 5 signs only digests with `zb` leading zero bits whose digit vector lies in the constant-sum set `C_s` (lines 5–8, physical p. 23). Constant-sum vectors are incomparable, which is what makes the one-time scheme unforgeable. Algorithm 6 (p. 24) recomputes the digest and digits and walks the chains without either test. So does Ver in Construction 1 (pp. 42–43), which is the object of the security analysis. Algorithm 11 conditions each layer on "ctr_OTS is valid" (lines 5 and 13, p. 30) without defining validity.

A verifier that follows this text accepts a checksum-free Winternitz signature. From one signature with digits `b`, an attacker varies the signed message, and the counter where the verifier hashes it, until the new digits satisfy `x_i ≥ b_i` for every `i`, then advances each chain by `x_i − b_i`. For `b` uniform on `C_s`, the mean log2 trial count is 35.4, 48.9, 57.5, 78.6, 100.4, 115.9, 133.4 and 134.7 for 160s, 160f, 256s, 256f, 384f, 384s, 512s and 512f. The expected trial count, which rare hard vectors dominate, is 2^39.3, 2^51.3, 2^63.5, 2^82.2, 2^107.6, 2^121.2, 2^143.1 and 2^144.5. Both are computed exactly from the submitted chain lengths, against claims of 160 to 512 bits. Applied at the top hypertree layer, the signed message is the root of a lower layer that the attacker chooses freely, so the 2^32 values of the 4-byte counter do not limit the search; reaching the leaf whose signature is known adds at most `floor(h/d)` = 3 to 8 bits. Algorithm 6 also never writes `ctr` into the root-hash address (lines 3–6), so a verifier that follows it hashes every message with counter 0 and rejects almost every honest signature; the forgery then varies the message alone.

The submitted `wots_pk_from_sig` tests both conditions (`wots.c:138`), so existing binaries are not affected.

Fix: State both conditions in Algorithm 6 and set the counter in its root-hash address, define validity in Algorithm 11 by the two conditions, and add them to Ver.

### Reproducing

```sh
python3 sign-03/reproduce_ots_forgery_cost.py
```

PQC-X's script reads the chain lengths of every set from both trees and computes the mean log2 trial count exactly. A dynamic program we added computes the expected trial count. It uses only the standard library and takes about two seconds.

## sign-03-6: The signature API ignores declared key lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight CEDRUS+C parameter sets, reference and optimized implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public or secret key; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QGYQYBRLKEZTTPSFC6PGRXL23FLRKSWY/)

`sig_sign` and `sig_verify` discard `sk_len_bytes` and `pk_len_bytes` (`SIG_AlgorithmInstance.c:53,71`, identical in all 16 trees). `crypto_sign_verify` checks only the signature length (`sign.c:198`). Signing takes the public key from `sk + 2n` (`:101`); both paths pass it to `hash_message` (`:132`, `:217`), which copies `SPX_PK_BYTES` of it (`hash_sm3.c:124`), and verification later compares the computed root with `pk + n` (`sign.c:185, 270`). Under AddressSanitizer, a public or secret key one byte short, in a heap buffer of exactly the declared length, is read past its end at that copy in every tree; full-length keys sign and verify cleanly. The extra bytes enter the message digest and, in verification, the root comparison. Callers that pass complete keys are unaffected.

Fix: reject any `pk_len_bytes` other than `crypto_sign_publickeybytes()` and any `sk_len_bytes` other than `crypto_sign_secretkeybytes()`.

### Reproducing

```sh
sh sign-03/reproduce_short_key.sh
NGCC_LONG=1 sh sign-03/reproduce_short_key.sh   # all 16 trees
```

The witness builds the four f sets of both trees and CEDRUSC-160s with AddressSanitizer, checks a full-length sign and verify, and requires both over-reads. It takes about 50 seconds, or about three and a half minutes for all 16 trees.

## sign-03-7: At n > 32 a failed hash allocation yields a valid signature that allows grafting forgeries

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: CEDRUS+C-384f, -384s, -512f and -512s, reference and optimized implementations by source; run at all four reference sets, forgery at 384f
Discovery: Moderate
Exploitation: A signature made while one fixed-size allocation inside the contest XOF fails in a layer D−2 subtree verifies, but the top-layer one-time key, which every signature uses, has signed a non-canonical root; from 8 such signatures anyone grafts signatures on new messages, 2^23.0 counter trials in our 384f run; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; grafting forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #305](https://github.com/ngcc-dev/ngcc-harness/issues/305)

At n = 48 and 64 the tweakable hash and the secret-seed PRF call the contest `pseudoXOF` and discard its status (`thash_sm3_simple.c:24–31`, `hash_sm3.c:29–36`). `pseudoXOF` returns before writing when its input copy or output block cannot be allocated (`auxfunc.c:486–497`), the callers are `void`, and signing returns 0 (`sign.c:175`). A failed node hash in `treehashx1` leaves the right child as the parent (`utilsx1.c:90–93`). Off the signing leaf's path the stale value enters both the authentication path and the subtree root, so the signature verifies, but the next layer's one-time key signs a non-canonical root.

In the witness, one failed WOTS-chain allocation at each of 8 leaves of the 384f layer-10 subtree gave 8 valid signatures. All were signed by the same top-layer WOTS+C key over roots that differ from the unfaulted one; 512f gave 4 of 4, and 384s and 512s 2 of 2. The digest always selects tree 0 (`hash_sm3.c:172`), so every ordinary signature carries that key's canonical one-time signature. The attacker extends each chain from its lowest disclosed value, as in the grafting fault attack on SPHINCS (Castelnovi, Martinelli and Prest, PQCrypto 2018). A fresh counter succeeds with probability 2^-84.7 to 2^-110.1 per trial with one faulted signature, and 2^-23.5 with eight. The attacker built its own lower hypertree under the victim's PK.seed and needed 2^23.0 counter trials to sign a message the victim never signed; the unmodified verifier accepted it. The grafted key keeps signing without further faults.

Every failing allocation is a fixed-size buffer inside the contest helper. The attacker cannot cause the failure; memory pressure or a resource limit is needed. The optimized trees share the scalar tree hashing, and their 8-way chain and PRF hashes discard each lane's status (`thash_sm3_simplex8.c:82–87`, `hash_sm3x8.c:71`).

Fix: Compute the n > 32 hashes with a non-allocating XOF over fixed stack buffers, or propagate the status through `thash`, `prf_addr`, `thashx8`, `prf_addrx8` and their callers so that signing aborts.

### Reproducing

```sh
sh sign-03/reproduce_thash_alloc_graft.sh
NGCC_LONG=1 sh sign-03/reproduce_thash_alloc_graft.sh
```

The witness checks all 16 trees, then builds the 384f reference with a `malloc` wrapper. It re-signs one message with the DRNG reset and one allocation failing at each of 8 layer-10 leaves, then grafts. It requires the attacker's own signature to fail before grafting, the grafted one to verify on the new message, and the same bytes to fail on the victim's message. About 50 seconds on 2 jobs; NGCC_LONG=1 adds 512f, 384s and 512s (about 3 minutes in all).

## sign-03-8: Allocation failure in message hashing is ignored

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight CEDRUS+C parameter sets, reference and optimized implementations
Discovery: Moderate
Exploitation: Under memory pressure, signing returns success with a valid signature whose randomizer R is whatever the caller's buffer held, not PRF output; a long message makes signing fail instead, and no forgery follows
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #307](https://github.com/ngcc-dev/ngcc-harness/issues/307)

`gen_message_random` allocates `2n + mlen` bytes and, if `malloc` fails, returns without writing R and without an error (`hash_sm3.c:46–50`). At n > 32 it also drops the status of the contest `pseudoXOF` (`:64`), which returns before writing when it cannot allocate (`auxfunc.c:486–497`). The signer passes the signature buffer as R (`sign.c:127`), and the verifier reads R back from it (`:217`). The digest helper checks its own allocation, and signing returns −1 (`hash_sm3.c:116–121`, `sign.c:132–133`), but it drops the `pseudoXOF` status at every n (`hash_sm3.c:132,152`).

With only the randomizer's buffer failing, the 160f and 384f references returned 0 with R equal to a 0xCC or 0x00 prefill. Each signature verified and was rejected for another message; at 384f, failing only the randomizer's `pseudoXOF` copy did the same. Failing both message-sized buffers, as a long message would, made signing return −1. Failing the digest's `pseudoXOF` copy in each of the first 64 counter trials at 160f, and the first 2 at 384f, always gave valid signatures: the unwritten buffer failed the zero-bit test, so the search went on. The faulted signature is valid for the signer's own message and publishes the first n bytes of the caller's buffer as R; no forgery or key exposure follows.

Fix: Give `gen_message_random` an `int` return, check the `pseudoXOF` status in it and in `hash_message`, and abort signing on failure.

### Reproducing

```sh
sh sign-03/reproduce_randomizer_alloc.sh
```

The witness checks the silent return in all 16 trees. It then builds the 160f and 384f references with a `malloc` wrapper and fails, in turn, the randomizer's buffer, its `pseudoXOF` copy, both message-sized buffers and the digest's `pseudoXOF` copies; about 30 seconds.

## sign-03-9: SM3 tweakable hash and PRF in `CEDRUS+C-160` and `-256` omit Table 1.2's 64-byte `PK.seed` padding and 22-byte compressed `ADRS_c`

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CEDRUSC-160s, CEDRUSC-160f, CEDRUSC-256s, and CEDRUSC-256f across both Reference_Implementation and Optimized_Implementation (8 of 16 trees); CEDRUSC-384{s,f} and CEDRUSC-512{s,f} match Table 1.3 and are not affected
Discovery: Trivial
Exploitation: Pure interoperability and conformance defect with no standalone security break (PK.seed and full 32-byte ADRS with addrType at ADRS[19] remain intact); all five tweakable functions (PRF, F, H_Root, H, T_l) and all eight Optimized x8 lanes mismatch Table 1.2 (0/5 Ref, 0/21 Opt match Table 1.2; 5/5 and 21/21 match unpadded PK.seed || ADRS_32 || M), breaking signature verification against any Table 1.2-compliant implementation
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in sign-03/pseudocode.md; full 16-tree + x8 verification, independent SM3 check, security-domain analysis and sign-04 comparison); independently reported with runtime verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #369](https://github.com/ngcc-dev/ngcc-harness/issues/369)

First noted qualitatively in `sign-03/pseudocode.md`, the SM3 tweakable hash and PRF instantiations for `CEDRUS+C-160` (`n = 20`) and `CEDRUS+C-256` (`n = 32`) do not implement specification Table 1.2. In `sign-03-spec.pdf` (53 pp.), §1.5 (pp. 18–20), §1.11 (pp. 36–37), and Table 1.2 (physical p. 39, unnumbered landscape) require `Trunc_n(SM3(PK.seed || toByte(0, 64 - n) || ADRS^c || M))` for `PRF`, `F`, `H_Root`, `H`, and `T_l`, with the 22-byte compressed address `ADRS^c = ADRS[3] || ADRS[8..15] || ADRS[19] || ADRS[20..31]`. Table 1.3 (physical p. 40) specifies unpadded `XOF_SM3(PK.seed || ADRS || M, 8n)` with the full 32-byte `ADRS` for `CEDRUS+C-384` (`n = 48`) and `CEDRUS+C-512` (`n = 64`).

Across all 16 submitted trees, `hash_sm3.c`, `thash_sm3_simple.c`, `address.c`, `address.h`, and `sm3_offsets.h` are byte-identical, and `hash_sm3x8.c` and `thash_sm3_simplex8.c` are byte-identical across all 8 optimized trees. `initialize_hash_function` (`hash_sm3.c:13–16`) is a no-op, and `prf_addr` (`hash_sm3.c:18–37`), `thash` (`thash_sm3_simple.c:13–32`), `prf_addr_lane` (`hash_sm3x8.c:14–37`), and `thash_lane` (`thash_sm3_simplex8.c:15–40`) concatenate `PK.seed` (`SPX_N` bytes), the full 32-byte `ADRS` (`SPX_ADDR_BYTES = 32`), and `M` without `toByte(0, 64 - n)` padding or `ADRS^c` compression, calling `sm3hash(256, ...)` for `SPX_N <= 32` and `pseudoXOF` for `SPX_N > 32`.

Independent verification against a pure-Python GM/T 0004-2012 SM3 implementation (self-checked on Appendix A vectors `"abc"` and `"abcd"*16`) across all 16 trees confirms that all 8 `160`/`256` trees match unpadded `PK.seed || ADRS_32 || M` (`5/5` Ref, `21/21` Opt) and mismatch Table 1.2 (`0/5` Ref, `0/21` Opt); all 8 `384`/`512` control trees match Table 1.3 (`5/5` Ref, `21/21` Opt); the `PRF_MSG` and `H_MSG` controls pass on all 16 trees; and Reference and Optimized outputs are byte-identical on all 8 parameter sets. Because `PK.seed` prefixes block 0 and `ADRS[19]` separates all eight domain roles (`0x00`–`0x07`), multi-target and domain-separation security remain intact (note sibling `sign-04` has the same Table 1.2 omission in `thash_sm3_simple.c` alongside `sign-04-3`); only Table 1.2 interoperability and one-block SM3 midstate reuse are lost.

Fix: Pad `PK.seed` with `toByte(0, 64 - SPX_N)` and compress `ADRS` to 22-byte `ADRS^c` in `hash_sm3.c`, `thash_sm3_simple.c`, `hash_sm3x8.c`, and `thash_sm3_simplex8.c` for `SPX_N <= 32` (and regenerate KATs), or update Table 1.2 and §1.11 to match the submitted code.

### Reproducing

```sh
sh sign-03/reproduce_sm3_padding_adrs.sh
```

The witness verifies byte-identity across all 16 trees, self-checks inline GM/T 0004-2012 SM3, and runs lightweight C probes on all 16 trees (`prf_addr`, `thash`, `prf_addrx8`, `thashx8`, `PRF_MSG`, and `H_MSG`), confirming `0/5` (Ref) and `0/21` (Opt) Table 1.2 matches on `160`/`256`, `5/5` and `21/21` Table 1.3 matches on `384`/`512`, and `Ref == Opt`; about 2 seconds.

## sign-03-10: Hypertree layers serialize `ctr_OTS` after `WOTS || AUTH` instead of leading as specified in Figures 1.10 and 1.11

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All sixteen submitted CEDRUS+C trees ({Reference,Optimized}_Implementation/CEDRUSC-{160,256,384,512}{s,f})
Discovery: Trivial
Exploitation: Pure wire-format interoperability defect with no standalone security break; every hypertree layer writes WOTS || AUTH || ctr_OTS instead of ctr_OTS || WOTS || AUTH (as specified unanimously by Figures 1.10–1.12, Algorithms 5, 6, 8, 9, and Construction 1), so signatures serialized in specification order are rejected 100% of the time by sig_verify (while submitted order verifies 100% and FORS+C ctr_FTS at offset n matches Figures 1.13–1.14)
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in sign-03/pseudocode.md; Algorithms 5–9 consistency check, H_Root cryptographic offset verification across 160f/256f/512f/512s Ref & Opt and FORS+C control); independently reported with runtime verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #375](https://github.com/ngcc-dev/ngcc-harness/issues/375)

First noted qualitatively in `sign-03/pseudocode.md`, every hypertree layer in the submitted code serializes the 4-byte WOTS+C counter `ctr_OTS` at the end of the layer (`WOTS || AUTH || ctr_OTS`) rather than leading (`ctr_OTS || WOTS || AUTH`). In `sign-03-spec.pdf` (physical == printed page numbers), `ctr_OTS` is placed first unanimously across Figure 1.10 (p. 22), Algorithm 5 (`Sign_OTS`, p. 23 line 19 `return ctr || sig`), Algorithm 6 (`pkFromSig_OTS`, p. 24), Figure 1.11 (p. 25), Algorithm 8 (`Sign_XMSS`, p. 26 line 8 `sigma_OTS || Auth`), Algorithm 9 (p. 27), Figure 1.12 (p. 28), Algorithms 10–11 (pp. 29–30), and Construction 1 (p. 43). As a control, `ctr_FTS` is placed right after `R` (offset `n`) per Figures 1.13–1.14 (pp. 29, 34) and Algorithm 18 (p. 36).

Across all 16 submitted trees, `counters.c`, `sign.c`, and `fors.c` are byte-identical, and `merkle.c` is byte-identical within each of the 8 reference and 8 optimized trees. `merkle.c` (`:25` Ref, `:27` Opt) places `WOTS` at `+0` and `AUTH` at `+SPX_WOTS_BYTES`; `save_wots_counter` (`counters.c:14–19`) and `get_wots_counter` (`counters.c:22–29`) place `ctr_OTS` at `+(SPX_WOTS_BYTES + merkle_tree_height * SPX_N)`—after `WOTS || AUTH`, despite misleading comments at `counters.c:21` and `:32`—matching `sign.c:160–165` and `:249–260`. By contrast, `sign.c:134–135` and `:214–219` place `ctr_FTS` at `FORS_COUNTER_OFFSET = SPX_N` (`counters.c:11,37`), matching Figures 1.13–1.14.

Independent runtime verification via `sig_keygen`, `sig_sign`, and `sig_verify`, together with direct cryptographic `H_Root` zero-bit, `WANTED_CHECKSUM`, and Merkle-root reconstruction checks across `CEDRUSC-160f` (Ref & Opt, 17/17 impl vs 0/17 spec), `CEDRUSC-256f` (Ref & Opt, 14/14 vs 0/14), `CEDRUSC-512f` (Ref & Opt, 11/11 vs 0/11), and `CEDRUSC-512s` (Ref, 8/8 vs 0/8), confirms Reference and Optimized signatures are byte-identical, `ctr_FTS` is valid at offset `n`, and reordering all layers—or layer 0 or the top layer alone—to specification `ctr_OTS || WOTS || AUTH` order fails `sig_verify` (`-1`, 100% rejected), while inverting back restores exact verification.

Fix: Write and read `ctr_OTS` at offset `0` of each hypertree layer (`WOTS` at `+4`, `AUTH` at `+4 + SPX_WOTS_BYTES`) in `counters.c`, `merkle.c`, and `sign.c` (and regenerate KATs), or update Figures 1.10–1.12 and Algorithms 5–11 to match the submitted code.

### Reproducing

```sh
sh sign-03/reproduce_ctr_ots_layout.sh
NGCC_LONG=1 sh sign-03/reproduce_ctr_ots_layout.sh   # adds 512f Ref/Opt and 512s Ref
```

The witness checks byte-identity and cited lines across all 16 trees, then builds unmodified Reference and Optimized `CEDRUSC-160f` and `CEDRUSC-256f`, signs 3 messages per set, checks `Ref == Opt`, `ctr_FTS` at offset `n`, cryptographic `H_Root` + checksum + Merkle-root validity at every layer (`17/17` vs `0/17` and `14/14` vs `0/14`), and 100% `sig_verify == -1` rejection under all-layer, layer-0, and top-layer spec reordering; about 3 seconds (about 36 seconds with `NGCC_LONG=1`).
