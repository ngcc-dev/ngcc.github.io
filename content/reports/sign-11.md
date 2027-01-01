<!-- synchronized report: sign-11/report.md -->
Candidate: FlexTree
Family: Hash-based (stateless)
Archive: [Flextree.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Flextree.zip) (SHA-256: `f31d434ac297ef6a8c454bf9d219f125290749de157df3eb90d29ae3b8a0270a`)

## sign-11-1: PORS counter grinding reduces every claimed security level

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All eight parameter sets
Discovery: Moderate
Exploitation: Approximately 2^134 to 2^489 work after 2^64 signing queries
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

FlexTree first derives the PORS instance from `HMSG(R, PK.seed, PK.root, msg)`, then searches a 32-bit counter in `HPORS(R, ctr, md)` until the selected subset passes forced pruning. Verification accepts any successful counter. An attacker can therefore keep the instance fixed while trying up to `2^32-1` different subsets, whereas the submitted bound models every trial as selecting a fresh random instance.

At the unstated `q_sig = 2^64` budget that reproduces the specification's security table, an independent evaluation of the paper's raw attack gives 133.1, 128.9, 225.2, 224.2, 352.2, 352.0, 480.0, and 480.0 bits for the 160s through 512f sets. Accounting for repeated leaves and the forced-pruning condition raises these estimates but still leaves the claims overstated by approximately 20 to 32 bits.

The repair is to bind the counter into the hash that selects the PORS instance, or require and verify the unique minimal acceptable counter.

### Reproducing

```sh
python3 security/flextree_kudinov_validation.py
```

The certificate recomputes the eight raw counter-grinding figures and the repeated-leaf and forced-pruning inputs. The final approximately 20–32-bit adjusted overstatement is taken from Kudinov's analysis rather than independently recomputed by this script.

## sign-11-2: Withdrawn — SM3 evaluation-mode length extension

Severity: Info
Status: Withdrawn
Layer: Evaluation
Affected: Concrete SM3 evaluation instantiation of the deterministic option only
Discovery: Moderate
Exploitation: None under the ideal-primitive model
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

Kudinov observed that the concrete secret-prefix SM3 evaluation function is length-extendable in deterministic mode. However, the FlexTree specification's page-45 warning explicitly treats the Section 1.3 SM3-derived functions as ideal stand-ins and excludes Merkle–Damgård flaws from its security claim. An ideal replacement with the same interface and output length does not reveal a chaining state, so the proposed predictable-randomizer attack does not apply. The shipped signer also uses fresh `optRand`. This ID is retained to record the withdrawal, not as an active vulnerability.

### Reproducing

```sh
python3 security/flextree_kudinov_validation.py
```

The script checks the concrete evaluation construction and hedged-only code path;
it is not a witness against an ideal replacement.

## sign-11-3: The specified OTS verifier omits its encoding checks

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Specification-conformant verifiers, all parameter sets; submitted verifier is unaffected
Discovery: Trivial
Exploitation: About 2^40.4 work for a full FlexTree-160s forgery
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

Algorithm 9 accepts an OTS digest only when its leading `zb` bits are zero and its digit vector has the required constant sum. Algorithm 10 and the abstract verifier in Construction 1 recompute the digits but enforce neither condition. Without those checks, the claimed incomparable encoding becomes an ordinary checksum-free Winternitz encoding.

Given one OTS signature with digits `x`, an attacker searches for a target digest whose digits `x'` satisfy `x' >= x` componentwise, then advances every disclosed chain by `x'-x`. Independent generating-function calculations reproduce Kudinov's per-trial costs of `2^33.35` through `2^128` for all eight specified parameter sets. Reusing the top XMSS signature and freely choosing the lower signature material adds the seven-bit top-layer leaf match for FlexTree-160s, giving about `2^(33.35+7) = 2^40.4` work. The analogous estimate for 160f is about `2^(47.25+3) = 2^50.3`.

The submitted `wots_pk_from_sig` does perform both checks, so existing binaries are not affected. The normative verifier must explicitly enforce the zero-bit and constant-sum conditions.

### Reproducing

```sh
python3 security/flextree_kudinov_validation.py
```

## sign-11-4: Withdrawn — SM3 evaluation-state ceiling

Severity: Info
Status: Withdrawn
Layer: Evaluation
Affected: Concrete SM3 evaluation instantiations of FlexTree-384s/f and FlexTree-512s/f only
Discovery: Trivial
Exploitation: None under the ideal-primitive model
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

The concrete counter-mode SM3 evaluation XOF has a 256-bit internal state regardless of output length. But the specification's page-45 warning explicitly acknowledges this limitation and assumes ideal Section 1.3 functions with the specified external dimensions instead. The internal-state ceiling does not carry over to such a replacement. This ID is retained to record the withdrawal, not as an active vulnerability or a claim that fixed output dimensions alone meet every advertised security level.

### Reproducing

```sh
python3 security/flextree_kudinov_validation.py
```

The script checks the concrete evaluation construction and parameter widths;
it is not a witness against an ideal replacement.

## sign-11-5: Unchecked PORS padding makes signatures malleable

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All parameter sets
Discovery: Trivial
Exploitation: Trivial from one valid signature
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

PORS signatures reserve space for `mMAX` authentication nodes and zero-pad the unused suffix. The verifier recomputes the actual node count and reads only those nodes; neither the specification nor the implementation requires the remaining bytes to be zero. Whenever padding is present, it can be changed freely without invalidating the signature.

The existing 160f harness result is a direct witness: flipping bit 28911 at byte 3613 yields a byte-distinct signature that verifies for the same message and key. Source inspection places that byte in the unused PORS authentication-node suffix. This does not forge a new message and no explicit SUF-CMA claim was found, but it defeats canonical signatures and can break protocols that use a signature or its hash as an identifier.

### Reproducing

```sh
make -C sign-11 lib/libFlextree-160f.so
make -C tools
tools/ngcc_attack sig-pors-padding sign-11/lib/libFlextree-160f.so
```

## sign-11-6: The specified PORS tree reuses leaf hash addresses

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification-conformant implementations; submitted code is unaffected
Discovery: Trivial
Exploitation: One-bit generic multi-target loss and interoperability failure
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

Algorithms 17 and 21 hash a height-1 PORS leaf for secret index `i+s` with `(treeHeight=0, treeIndex=i)`. The same tweak is already used for height-0 leaf `i`, contrary to the specification's distinct-address requirement. Depending on the set, 516 to 95,017 tweaks per instance are reused for two independent secret values.

The collision gives a one-bit generic multi-target advantage on that leaf-preimage path and invalidates the distinct-tweak premise invoked by the security discussion. It also prevents interoperability: the submitted code correctly uses global leaf index `i+s`, so a literal implementation of the algorithms computes a different PORS root whenever a height-1 leaf is revealed. Both algorithms should use `setTreeIndex(i+s)`.

### Reproducing

```sh
python3 security/flextree_kudinov_validation.py
```

The `reused-addresses` column recomputes the collision count for every set.

## sign-11-7: The implementation leaves 1 to 4 OTS digest bits unchecked

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Seven parameter sets; FlexTree-384s has no loss
Discovery: Trivial
Exploitation: Exact 1- to 4-bit reduction on the OTS digest path
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

The code derives OTS digits from the leading `8n-zb` digest bits but tests the high `zb` bits of the final byte. Those regions overlap for seven sets, leaving an equal number of other bits neither encoded nor checked. The effective matched lengths are 157, 159, 252, 255, 384, 382, 511, and 509 bits for 160s through 512f: losses of 3, 1, 4, 1, 0, 2, 1, and 3 bits.

Injectivity is not lost, but this is a concrete implementation-level shortfall from the claimed `8n`-bit OTS digest path. The verifier must check exactly the `zb` bits excluded from digit decoding.

### Reproducing

```sh
python3 security/flextree_kudinov_validation.py
```

## sign-11-8: Complementary constant-sum rounding breaks interoperability

Severity: Low
Status: Confirmed
Layer: Design
Affected: FlexTree-384f and FlexTree-512s specification/code interoperability
Discovery: Trivial
Exploitation: Deterministic interoperability failure; no security loss from the rounding alone
Credit: Mikhail Kudinov <mishel.kudinov@gmail.com>
Date: 2026-09-22

Algorithm 9, the Section 1.7 prose, and Construction 1 explicitly require the OTS digit sum to be `floor(sum_i(w_i-1)/2)`. The specified signer therefore terminates. For FlexTree-384f and FlexTree-512s, those digit sums are 1169 and 1565.

The code's `chain_lengths` instead computes the complementary sum `sum_i(w_i-1-x_i)` and compares it with `WANTED_CHECKSUM` values 1169 and 1565. Consequently, the code accepts digit sums 1170 and 1566, the ceilings rather than the specified floors. A specification-conformant implementation and the submitted implementation therefore reject each other's OTS signatures for these two sets.

The specification also leaves a “valid counter” predicate undefined, uses non-integral byte slices, disagrees with its tables about the `HPORS` argument order, and differs from the code's digit window and compressed-address encoding. These are additional interoperability defects, but the previously reported non-termination claim was incorrect.

### Reproducing

```sh
python3 security/flextree_kudinov_validation.py
```

## sign-11-9: Allocation failure in message hashing is ignored

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All parameter sets; reference and optimized implementations
Discovery: Moderate
Exploitation: Under memory pressure, signing returns success with a randomizer, digest or few-time index set that is not derived from the message; the result verifies for no message, and no forgery follows
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

`gen_message_random` and the message-digest helper allocate a buffer of the message length plus a few hash blocks. If `malloc` fails, each returns without writing its output and without an error (`hash_sm3.c:46–49,79–82`). Both are `void`, so signing continues with unwritten values: the randomizer `R` keeps whatever the output buffer held, and the digest that selects the few-time-signature leaves and the tree address is an uninitialised local.

With allocation made to fail, `sig_sign` returned 0, left the first bytes of the signature buffer as it found them, and produced a signature that did not verify for the message. The signer has nevertheless released few-time secrets for a digest and address not bound to any message, and reports success for an invalid signature. A caller needs a message large enough, or memory scarce enough, for the allocation to fail.

Extended on 2026-12-13: the digest and the PORS index hash also drop the status of the contest `pseudoXOF`, at every n. `hash_message_digest` calls it without a check (`hash_sm3.c:92`), as does `pors_hpors_mod` for each counter trial of the PORS+FP signer (`pors_fp.c:231–233`, called from the counter loop at `:681–700`); `pseudoXOF` returns before writing when its input copy or output block cannot be allocated (`auxfunc.c:486–497`). The same code is in all sixteen trees. In one Flextree-160f reference signature, failing each of its 1,972 `pseudoXOF` calls in turn never gave an error return. The failed digest returned success with a signature that does not verify. Of the 1,971 index-hash trials, the unwritten buffer held stale stack data: 1,970 of the resulting index sets were rejected by the authentication-node bound, and signing went on to a valid signature, and one was accepted, so the signer opened 27 few-time leaves at positions taken from the stack and returned success with a signature that does not verify. As with the failed digest, these are few-time secrets not bound to any message, and no forgery follows.

### Reproducing

```sh
grep -n -A3 'malloc(total_bytes)' sign-11/Implementations/Reference_Implementation/Flextree-160f/hash_sm3.c
sh sign-11/reproduce_digest_alloc.sh
```

The first command is a source witness: the two allocations and their silent returns. The unwritten randomizer was observed by failing `malloc` under a driver and is not part of the witness. The second checks the two `pseudoXOF` call sites in all sixteen trees, then fails the input copy of each `pseudoXOF` call of one Flextree-160f reference signature in turn, with the DRBG re-seeded to the control's state. It requires every failure to fire, no error return, and a success return with an invalid signature for the failed digest; about 20 seconds on 28 cores.

## sign-11-10: The signature API ignores declared key lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight FlexTree parameter sets, reference and optimized implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public or secret key; no disclosure shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #123](https://github.com/ngcc-dev/ngcc-harness/issues/123)

`sig_sign` and `sig_verify` discard `sk_len_bytes` and `pk_len_bytes` (`SIG_AlgorithmInstance.c:53,71`, identical in all 16 trees). `crypto_sign_verify` checks only the signature length (`sign.c:198`). Verification and signing both pass the public key, which signing takes from `sk + 2n`, to `hash_message` (`:213`, `:133`), and `hash_message_digest` copies `SPX_PK_BYTES` of it (`hash_sm3.c:86`). Under AddressSanitizer, a public or secret key one byte short, in a heap buffer of exactly the declared length, is read past its end at that copy in every tree; full-length keys sign and verify cleanly. The extra bytes enter only the message digest. Callers that pass complete keys are unaffected.

Fix: reject any `pk_len_bytes` other than `crypto_sign_publickeybytes()` and any `sk_len_bytes` other than `crypto_sign_secretkeybytes()`.

### Reproducing

```sh
sh sign-11/reproduce_short_key.sh
NGCC_LONG=1 sh sign-11/reproduce_short_key.sh   # all 16 trees
```

The witness builds the four f sets of both trees and Flextree-160s with AddressSanitizer, checks a full-length sign and verify, and requires both over-reads. It takes about 50 seconds, or about three minutes for all 16 trees.

## sign-11-11: At n > 32 a failed hash allocation yields a valid signature that allows grafting forgeries

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: FlexTree-384s, -384f, -512s and -512f, reference and optimized implementations by source; run at FlexTree-384f and -512f (reference)
Discovery: Moderate
Exploitation: A signature made while one fixed-size allocation inside the contest XOF fails in a layer D−2 subtree verifies, but its top-layer one-time key has signed a non-canonical root; with ordinary signatures through that key anyone grafts signatures on new messages; 8 such signatures and 2^21.3 counter trials in our 384f run; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #203](https://github.com/ngcc-dev/ngcc-harness/issues/203)

At n = 48 and 64 the tweakable hash and the secret-seed PRF call the contest `pseudoXOF`, as the PORS index hash does at every n, and all discard its status (`thash_sm3_simple.c:24–30`, `hash_sm3.c:29–35`, `pors_fp.c:231`). `pseudoXOF` returns before writing when its input copy or output block cannot be allocated (`auxfunc.c:486–497`), the callers are `void` or return 0, and `sig_sign` returns 0 (`sign.c:174`). A failed node hash in `treehashx1` leaves the right child as the parent (`utilsx1.c:89–92`); a failed chain step leaves a chain one step short. Off the signing leaf's path the stale value enters both the authentication path and the subtree root, so the signature verifies, but the next layer's one-time key signs a root that differs from the canonical one.

In the witness one failed WOTS-chain allocation at each of 8 leaves of the 384f layer-10 subtree gave 8 valid signatures, all signed by the same top-layer WOTS key over roots that differ from the unfaulted one; 512f gave 4 of 4. Ordinary signatures through that leaf carry the canonical one-time signature, so the attacker can extend each chain from its lowest disclosed value, as in the grafting fault attack on SPHINCS (Castelnovi, Martinelli and Prest, PQCrypto 2018). A fresh counter succeeds with probability 2^-90 to 2^-106 per trial with one faulted signature, and 2^-21.1 with eight. Building its own lower hypertree under the victim's PK.seed, the attacker needed 2^21.3 counter trials to sign a message the victim never signed, and the unmodified verifier accepted it. The grafted key keeps signing without further faults.

Every failing allocation is a fixed-size buffer inside the contest helper; the attacker cannot cause the failure, and memory pressure or a resource limit is needed. The randomizer call at n > 32 and the digest call at every n (`hash_sm3.c:64,92`) drop the same status.

Fix: Compute the n > 32 hashes with a non-allocating XOF over fixed stack buffers, or propagate the status through `thash`, `prf_addr`, `pors_hpors_mod` and their callers so that signing aborts.

### Reproducing

```sh
sh sign-11/reproduce_thash_alloc_graft.sh
NGCC_LONG=1 sh sign-11/reproduce_thash_alloc_graft.sh
```

The driver, adopted from the issue, re-signs one message with the DRBG reset and one WOTS-chain allocation failing at each of 4 leaves of the 384f layer-10 subtree (about 25 seconds). `NGCC_LONG=1` uses 8 leaves, runs the grafting forgery and checks 512f (about 5 minutes).

## sign-11-12: Specification Table 1.1 produces a 36-byte address in ADRS.setCounter and Table 1.2 reads 4 bytes in compressed ADRS.getLayerAddress

Severity: Low
Status: Confirmed
Layer: Design
Affected: FlexTree specification §1.6 Tables 1.1 and 1.2 (physical p. 27), affecting FlexTree-160 and FlexTree-256 compressed-address algorithms (Algorithms 12 and 13) when implemented verbatim; the shipped C implementations are unaffected
Discovery: Moderate
Exploitation: Specification interoperability defect; verbatim implementation of Table 1.2's ADRS.getLayerAddress() returns an out-of-range layer index >= 2^24 at every layer >= 1 (and nonzero on >99.9998% of layer-0 calls) in Algorithms 12 and 13, breaking FlexTree-160/256 signing and verification; no forgery or security weakness follows
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-24
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PMB75PVJONUFHUDQZ3OZC3K7J5ORHFOI/)

Section 1.6 of `sign-11-spec.pdf` contains two verified errata in its address member-function tables on physical/printed p. 27:

- **Table 1.1 Row 9 (`ADRS.setCounter(i)`).** Defines `ADRS ← ADRS[0 : 28] ∥ toByte(i, 4) ∥ ADRS[28 : 32]`, which produces a 36-byte string instead of a 32-byte address and places the 4-byte counter at `[28 : 32]` instead of `[24 : 28]`. This contradicts Figure 1.11 (p. 26), Table 1.1's own `ADRS.counterIncrement()` and `ADRS.getCounter()` (both operating on `ADRS[24 : 28]`), and Table 1.2's compressed `ADRS.setCounter(i)` (`ADRS ← ADRS[0 : 14] ∥ toByte(i, 4) ∥ ADRS[18 : 22]`, preserving 22 bytes). No printed algorithm in the specification invokes `ADRS.setCounter` directly: Algorithm 9 (`Sign_OTS`, p. 30) uses `counterIncrement()` and `getCounter()`, and Algorithm 10 (`pkFromSig_OTS`, p. 31) extracts `ctr` without setting it in `rootHashAddr`.
- **Table 1.2 Row 9 (`i ← ADRS.getLayerAddress()`).** On the 22-byte compressed address `ADRS^c` specified for `FlexTree-160` and `FlexTree-256` (§1.6 p. 26 and §1.12 p. 45), `layerAddr` occupies 1 byte at `ADRS[0 : 1]` (`setLayerAddress(i)` writes `toByte(i, 1) ∥ ADRS[1 : 22]`) and `treeAddr` occupies 8 bytes at `ADRS[1 : 9]` (`setTreeAddress(i)` writes `ADRS[0 : 1] ∥ toByte(i, 8) ∥ ADRS[9 : 22]`). Row 9 nevertheless defines `i ← toInt(ADRS[0 : 4], 4)` instead of `toInt(ADRS[0 : 1], 1)`. Unlike `setCounter`, `ADRS.getLayerAddress()` is invoked directly by Algorithm 12 (`Sign_XMSS`, p. 33 line 1) and Algorithm 13 (`pkFromSig_XMSS`, p. 34 line 8) to index the per-layer tree height `h_i`. Under big-endian `toInt` (Algorithm 1, p. 12), every layer `j >= 1` yields `j · 2^24 + toInt(ADRS[1 : 4], 3) >= 16,777,216` (always outside the valid layer range `0 <= i < d`, where `d ∈ {9, 10, 17}`), and layer `0` yields `idxTree >> 40`, which is nonzero on `1 − 2^{−(h − h_0 − 40)} > 99.9998%` of messages (`h − h_0 = 59, 63, 60, 64` for `FlexTree-160s`, `-160f`, `-256s`, and `-256f`). Because every hypertree signature traverses layers `0` through `d − 1`, a verbatim implementation of the specification fails on 100% of `FlexTree-160` and `FlexTree-256` signatures and verifications.

The shipped C implementations (all 16 reference and optimized trees) are unaffected: every tree defines `SPX_OFFSET_COUNTER 24` (`sm3_offsets.h:18`, used in `merkle.c` and `wots.c`), passes per-layer heights explicitly via `merkle_tree_heights[SPX_D]` (`sign.c`), and uses full 32-byte addresses (`SPX_ADDR_BYTES = 32` in `params/params-flextree-*.h:26`) rather than implementing 22-byte compressed `ADRS^c` (already noted in `sign-11/pseudocode.md`).

Fix: Change Table 1.1 `ADRS.setCounter(i)` to `ADRS ← ADRS[0 : 24] ∥ toByte(i, 4) ∥ ADRS[28 : 32]` and Table 1.2 `ADRS.getLayerAddress()` to `i ← toInt(ADRS[0 : 1], 1)`.

### Reproducing

```sh
python3 -B sign-11/reproduce_adrs_table_errata.py
```

The script checks `sign-11/sign-11-spec.pdf` pp. 26–27, 33–34 and 45 via `pdftotext` for both Table 1.1 and Table 1.2 errata and the `ADRS.getLayerAddress()` call sites in Algorithms 12 and 13, simulates both operations to verify the 36-byte output, the `>= 2^24` layer-1+ indices and the `1 − 2^{−(h − h_0 − 40)}` layer-0 failure rates, and verifies `SPX_OFFSET_COUNTER 24`, `SPX_ADDR_BYTES 32`, and `merkle_tree_heights[SPX_D]` across all 16 shipped C trees. It takes under 1 second.

## sign-11-13: Candidate-owned `malloc` failure in `pors_build_tree` signs `0^SPX_N`, enabling confirmed `O(1)` SUF-CMA forgery and a Lead for expected `2^64..2^68` fresh-message EUF-CMA work

Severity: High
Status: Lead
Layer: Implementation
Affected: All 16 submitted FlexTree trees (`Reference_Implementation` and `Optimized_Implementation` across `Flextree-160f`, `-160s`, `-256f`, `-256s`, `-384f`, `-384s`, `-512f`, and `-512s`; all 16 audited by source, Reference and Optimized `Flextree-160f` executed on x86-64)
Discovery: Trivial
Exploitation: If one candidate-owned fixed-size `malloc` (`188.8 KB` to `54.9 MB`) inside `pors_build_tree` fails during `sig_sign`, signing returns 0 with a valid hypertree authentication of the all-zero PORS root `0^SPX_N`: the raw OOM signature already verifies (`sig_verify == 0`) whenever `auth_len(R, m, 0) > SPX_PORS_FP_MAX_AUTH_NODES`, and setting true `ctr` at `sn[SPX_N .. SPX_N + 3] = 0xFFFFFFFF` produces an immediate `O(1)` second valid signature when that paired raw signature also verifies (confirmed SUF-CMA / sEUF-CMA break). The same faulted signature enables an analytical fresh-message leaf-collision route with expected `2^64..2^68 < 2^80` offline hashes per target message under the ideal-XOF collision model; only a 12-bit reduced-domain graft is executed live, so the full-height EUF-CMA cost remains a Lead, not a demonstrated full-scale break
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; raw-OOM verification, PORS counter offset correction, and analytical fresh-message EUF-CMA leaf-collision route by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #583](https://github.com/ngcc-dev/ngcc-harness/issues/583)

Across all 16 submitted Reference and Optimized FlexTree trees, `pors_build_tree` allocates the full PORS+FP Merkle tree via a **candidate-owned** heap allocation `tree = (unsigned char *)malloc(total_nodes * (size_t)SPX_N);` (`pors_fp.c:441` in Reference; `:607` in Optimized; fixed-size per parameter set from `188,820` bytes at `Flextree-160f` up to `54,946,624` bytes ≈ `52.4 MiB` per signature at `Flextree-512s`) and returns `-1` on `NULL`. Instead of propagating that error, `pors_fp_sign` (`pors_fp.c:706–711` Reference; `:946–951` Optimized) is `void` and executes:

```c
if (pors_build_tree(pk, auth_values, secret_values, indices,
                    auth_nodes, auth_len, ctx, fors_addr) != 0) {
    memset(sig, 0, SPX_PORS_FP_BYTES);
    memset(pk, 0, SPX_N);
    return;
}
```

`crypto_sign_signature` (`sign.c:141–171`) then signs `root = 0^SPX_N` under the layer-0 WOTS+C key and all `SPX_D` hypertree layers, and `sig_sign` returns `0`. Meanwhile, the verifier's `pors_fp_pk_from_sig` (`pors_fp.c:731–749` Reference; `:971–989` Optimized) contains three silent zero-root fallbacks (`memset(pk, 0, SPX_N); return;`) whenever `ctr == UINT32_MAX`, `auth_len > SPX_PORS_FP_MAX_AUTH_NODES`, or `pors_compute_root_from_sig != 0`. Three consequences follow:

1. **Raw unedited OOM signatures already verify (`sig_verify == 0`):** Because `pors_fp_sign` zeroes `sig[0 .. SPX_PORS_FP_BYTES - 1]` (`ctr = 0`) and random `(R, m, ctr = 0)` index sets satisfy `auth_len > SPX_PORS_FP_MAX_AUTH_NODES` with probability `> 99.9%`, unfaulted `sig_verify` reconstructs `pk = 0^SPX_N` at `pors_fp.c:738–741` / `:978–981` and accepts the raw OOM signature as-is (`5/5` paired trials on each of Reference and Optimized `Flextree-160f` in the registered witness).
2. **True `ctr` byte offset correction and `O(1)` public SUF-CMA / sEUF-CMA break:** Issue #583 miscalculated the PORS counter offset as placing `ctr` after the `SPX_PORS_FP_K * SPX_N` secret values. In fact, `ull_to_bytes(sig, COUNTER_SIZE, ctr)` (`pors_fp.c:701` Ref; `:942` Opt) and `bytes_to_ull(sig, COUNTER_SIZE)` (`:731` / `:971`) store `ctr` at the **first 4 bytes** of the PORS signature, **`sn[SPX_N .. SPX_N + 3]`**. Setting `sn[SPX_N .. SPX_N + 3] = 0xFFFFFFFF` (`(uint32_t)-1`) triggers `ctr == UINT32_MAX` unconditionally (`100%` of messages) without reading the remaining `SPX_PORS_FP_BYTES - 4` PORS bytes, letting any observer forge `2^(8 * (SPX_PORS_FP_BYTES - 4))` distinct valid signatures on the signed message in `O(1)` work. The witness counts a second signature only when the **same trial's** raw OOM signature also verifies (`5/5` paired raw and mutated signatures on each of Reference and Optimized `Flextree-160f`); a mutation accepted after a raw rejection would be only a first valid signature and is not counted as SUF-CMA break evidence.
3. **Lead — analytical fresh-message EUF-CMA leaf-collision route with expected `2^64..2^68 < 2^80` offline hashes per target message:** Because `pors_fp_pk_from_sig` with `sn[SPX_N .. SPX_N + 3] = 0xFFFFFFFF` outputs `0^SPX_N` **independently of `mhash'`**, one OOM signature at hypertree leaf `(tree, idx_leaf)` exposes a reusable hypertree authentication of `0^SPX_N`. For any never-signed chosen message `M'`, an attacker can grind `R'` offline until `hash_message(R', pk, M')` lands on the same `SPX_FULL_HEIGHT`-bit `(tree, idx_leaf)` and splice `R' || 0xFFFFFFFF || 0^(SPX_PORS_FP_BYTES - 4) || sig_oom[SPX_N + SPX_PORS_FP_BYTES ..]`. The registered witness executes this graft end-to-end only after masking the leaf address to a **12-bit reduced domain** (`239` trials, `verify = 0`, with an unfaulted negative control rejecting `-1`). Under an ideal-XOF collision model, the expected work per target fresh message is `2^SPX_FULL_HEIGHT`, giving **`2^64` (384f), `2^66` (512f/512s), `2^67` (160f/160s/256s/384s), and `2^68` (256f)**. These are analytical expected costs, not full-height runtime measurements or a one-time total per-`pk` cost; the full-height EUF-CMA route therefore remains `Lead`.

Unlike contest-helper OOMs (`sign-11-9` at Low; `sign-11-11` capped at Medium by `auxfunc.c`), the failing allocation here is candidate-owned. Raw-OOM acceptance and the paired second-signature SUF-CMA break are confirmed. The full-height fresh-message route requires both the fixed-size OOM precondition and the ideal-XOF cost model, so it is not presented as an unfaulted EUF-CMA break; `High / Lead` records the lasting potential `pk` compromise without promoting the analytical cost to a confirmed primary break.

Fix: Change `pors_fp_sign` and `pors_fp_pk_from_sig` to return `int` error codes (never substituting `0^SPX_N` on `pors_build_tree` OOM, `ctr == UINT32_MAX`, or `auth_len > SPX_PORS_FP_MAX_AUTH_NODES`), and abort `crypto_sign_signature` / reject `crypto_sign_verify` whenever PORS signing or root reconstruction returns nonzero.

### Reproducing

```sh
sh sign-11/reproduce_pors_build_tree_oom_forgery.sh
```

The standalone witness audits `pors_build_tree`, the `0^SPX_N` fallbacks, and `SPX_FULL_HEIGHT` (`64..68 < 80`) across all 16 Reference and Optimized trees by source, then builds Reference `Flextree-160f` (and Optimized AVX2 `Flextree-160f` when AVX2 is available) to verify paired raw OOM acceptance and second-signature SUF-CMA forgery via `sn[SPX_N .. SPX_N + 3] = 0xFFFFFFFF` (`5/5` each). It also executes fresh-message leaf-collision grafting only on a 12-bit reduced leaf domain against an unfaulted negative control; the full-height `2^64..2^68` figures are ideal-XOF expected-cost analysis and remain a Lead.

## sign-11-14: Reference `wots_pk_from_sig` zeroes `SPX_PK_BYTES` instead of `SPX_WOTS_BYTES`, hashing 480–6,400 uninitialized or stale stack bytes on malformed counters

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 8 `Reference_Implementation` FlexTree trees (`Flextree-160f`, `-160s`, `-256f`, `-256s`, `-384f`, `-384s`, `-512f`, and `-512s`, `wots.c:100`; all 8 audited by source, `Flextree-160f` executed on x86-64); all 8 `Optimized_Implementation` trees (`wots.c:135`) already zero `SPX_WOTS_BYTES` and are unaffected
Discovery: Trivial
Exploitation: Supplying a signature with an invalid nonzero WOTS+C counter makes Reference `sig_verify` hash 480 to 6,400 trailing stack bytes (`SPX_WOTS_BYTES - SPX_PK_BYTES`) into `thash` and `compute_root` before observed rejection with `-1`; these bytes are uninitialized on first use and can be stale but initialized on later hypertree layers. Honest signatures never enter the branch, and the witness demonstrates no forgery or stack disclosure
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #584](https://github.com/ngcc-dev/ngcc-harness/issues/584)

During verification (`crypto_sign_verify` in `sign.c:186, 248–252`), `wots_pk_from_sig(wots_pk, sig, root, &ctx, wots_addr, counter)` populates the stack array `unsigned char wots_pk[SPX_WOTS_BYTES]` (`SPX_WOTS_LEN * SPX_N = 520` to `6,528` bytes across the eight parameter sets), reused across hypertree layers, before `thash(leaf, wots_pk, SPX_WOTS_LEN, &ctx, wots_pk_addr)` hashes all `SPX_WOTS_BYTES` bytes into the subtree leaf. Across all eight `Reference_Implementation` trees (`wots.c:99–101`), when the WOTS+C counter fails checksum or trailing-zero validation, `wots_pk_from_sig` zeroes only `SPX_PK_BYTES` (`2 * SPX_N = 40` to `128` bytes):

```c
if ((csum != WANTED_CHECKSUM) || (((digest[SPX_N-1]) & (mask)) != 0)) {
    memset(pk, 0, SPX_PK_BYTES);
}
```

This leaves the trailing `SPX_WOTS_BYTES - SPX_PK_BYTES` bytes of `wots_pk` uncleared: uninitialized on first use and potentially stale but initialized on later layers (`480` bytes in `160s`, `760` in `160f`, `1,280` in `256s`, `1,984` in `256f`, `3,600` in `384f`, `4,416` in `384s`, `6,336` in `512s`, and `6,400` in `512f`). All eight `Optimized_Implementation` trees (`wots.c:134–136`) instead execute `memset(pk, 0, SPX_WOTS_BYTES);` and are unaffected.

Separating the 16-tree source audit from x86-64 runtime verification on Reference and Optimized `Flextree-160f` (`SPX_PK_BYTES = 40`, `SPX_WOTS_BYTES = 800`):
- Honest signatures satisfy `csum == WANTED_CHECKSUM` and trailing-zero bits, never enter the `memset` branch, and verify (`0`) identically under `0xAA` and `0x55` stack poisoning (`0` stack-dependent bytes).
- Flipping the layer-0 WOTS+C counter to an invalid nonzero value makes `sig_verify` reject (`-1`) while Reference passes `40` zero bytes followed by `760` stack-dependent uninitialized bytes (`760/760` differing between `0xAA` and `0x55`) into `thash`, whereas Optimized passes `0/760` uninitialized bytes. Valgrind Memcheck (`--track-origins=yes`) flags the uninitialized stack allocation in Reference and reports `0` errors on the Optimized control.

The layer-0 witness observes `sig_verify == -1` and demonstrates no forgery or memory disclosure; it does not prove a universal preimage-resistance assertion for every malformed counter (Low).

Fix: Replace `memset(pk, 0, SPX_PK_BYTES);` with `memset(pk, 0, SPX_WOTS_BYTES);` at `wots.c:100` across all eight `Reference_Implementation` trees (or have `wots_pk_from_sig` return `-1` so `crypto_sign_verify` aborts immediately on an invalid WOTS+C counter).

### Reproducing

```sh
sh sign-11/reproduce_ref_wots_pk_stack_uninit.sh
```

The standalone witness checks all eight Reference `wots.c:100` (`SPX_PK_BYTES`) and eight Optimized `wots.c:135` (`SPX_WOTS_BYTES`) trees by source, mutates the layer-0 counter, verifies `760/760` vs `0/760` first-use stack-poisoned `wots_pk` bytes entering `thash` on Reference and Optimized `Flextree-160f`, and confirms the stack-origin uninitialized read under Valgrind Memcheck when `valgrind` is installed. Later-layer stale-byte behavior is source-derived, not separately executed.
