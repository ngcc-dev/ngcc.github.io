<!-- synchronized report: sign-04/report.md -->
Candidate: CEDRUS-alpha
Family: Hash-based
Archive: [cedrus-alpha.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/cedrus-%CE%B1.zip) (SHA-256: `b90559ca94bda0130420f91fa52eeb242063a57188c766037c1b234ec3af563b`)

## sign-04-1: The 160-bit WOTS implementation authenticates only 128 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: CEDRUSALPHA-160s and CEDRUSALPHA-160f, reference and optimized implementations
Discovery: Trivial
Exploitation: About 2^128 work to replace an authenticated lower-layer root, below the 160-bit claim
Credit: shiyuan (NGCC PKC Forum sender)
Date: 2026-09-22
Original source: [NGCC PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/S5GGRLD7YZQQRH2VPPYET2GWYTHFWKXR/)

Shiyuan reported the defect in the [NGCC PKC Forum](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/S5GGRLD7YZQQRH2VPPYET2GWYTHFWKXR/). The specification converts the complete `n`-byte WOTS message to an integer. In both 160-bit implementations, however, `WOTS_UINT_WORDS` is `SPX_N/8 = 2`, and `chain_lengths()` loads only two eight-byte words. Bytes 16 through 19 of every FORC or child-XMSS root are ignored by WOTS signing and verification.

The implementation therefore authenticates only a 128-bit prefix at these layers, contradicting the stated 160-bit classical strength. An attacker can replace an authenticated lower-layer result by grinding candidate subtree roots until that prefix matches, at about `2^128` work, and then use the replacement subtree for a fresh message. The forum post's separate `2^64` collision figure does not by itself give a `2^64` signature forgery. The `2^128` full-scheme path is nevertheless a concrete attack bound below the 160-bit claim, so the finding is Critical even though the full-size computation has not been run.

### Reproducing

```sh
make -C sign-04 exploit
```

The first control calls the submitted `chain_lengths()` and `wots_pk_from_sig()` on two 20-byte inputs that differ in all trailing 32 bits and obtains identical outputs.

## sign-04-2: FORC chain addresses are truncated to eight bits

Severity: Critical
Status: Probable
Layer: Implementation
Affected: Address aliasing affects all eight reference and optimized sets; the below-target forgery estimate is for CEDRUSALPHA-160f; Probable scope extension: CEDRUSALPHA-256f, -256s, -384f, -384s, -512f and -512s with 2^64 signatures (instance rebuild)
Discovery: Moderate
Exploitation: With 2^64 signatures, conservative models estimate the public target-hash trials per unit success probability of a fresh-message forgery at about 2^123.3 on CEDRUSALPHA-160f and 2^82.8 to 2^212.1 at the 256-, 384- and 512-bit sets, where a key has a rebuildable instance with probability 2^-4.5 to 2^-135.4
Credit: shiyuan (NGCC PKC Forum sender); 2^64-signature accumulation extension and higher-set estimates by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; FORC-instance rebuild by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-09-22
Original source: [NGCC PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DZLVOKPTO2KZTN76AGZ2SST2T5ZCIUB7/)

Shiyuan reported the defect in the [NGCC PKC Forum](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DZLVOKPTO2KZTN76AGZ2SST2T5ZCIUB7/). The specification assigns a full 32-bit `chainAddr` with domain `0..k*2^a-1`. The implementation writes the value only to address byte 27, so indices congruent modulo 256 generate identical PRF and FORC-chain inputs. The intended `k*2^a` leaf secrets consequently draw from at most 256 distinct values inside a fixed FORC address context.

This invalidates the specification's independence model and aliases leaves both within and across FORC trees. Observations from different complete FORC contexts cannot be pooled, so the forum post's original coupon-collector argument alone did not establish a forgery.

### Follow-up Analysis

Follow-up date: 2026-10-04

Further extension to shiyuan's analysis combines the aliases with repeated-address accumulation. For CEDRUSALPHA-160f, `2^64` signatures distributed over `2^66` complete bottom addresses give mean bucket occupancy `1/4`. Inside one bucket, each disclosed chain node is shared by 14 same-parity FORC coordinates. The attacker advances these nodes to leaf endpoints, retains the coordinate-specific authentication siblings disclosed by the signatures, and publicly hashes known child pairs into further Merkle nodes. It then grinds the public `R` on a fresh message until `H_msg` selects a covered address and digest, and reuses that address's authenticated hypertree suffix.

A deliberately conservative deterministic-seed model performs only the first level of this public Merkle closure. Its Poisson mixture estimates success near `2^-123.28` per target trial, hence about `2^123.28` public `H_msg` trials after `2^64` signatures. Independent native and Python audit implementations agree; unrestricted valid closure estimates about `2^109.64`. Because no exact combinatorial proof or full-size verifier forgery has been produced, the extension is `Probable`, not `Confirmed`.

Extended on 2026-12-12, after [PQC-X's follow-up cedrus-alpha-implem-1](https://pqaic.org/ngcc/finding/cedrus-alpha-implem-1.html): a FORC instance (one complete bottom address) has only 256 distinct chains, so its signatures eventually disclose a node of each. From these nodes, PK.seed and the address, a public observer advances every chain to its leaf, recomputes all tree roots and the instance's FORC public key, and signs any fresh digest whose length fields are not below the positions seen. With the submitted `fors_sign` at one address, all 256 chains appeared after 47, 73 and 55 signatures at 160f (three keys), and after 98, 34, 54, 26, 41, 28 and 25 at 160s, 256f, 256s, 384f, 384s, 512f and 512s. In each set the rebuilt key matched and `fors_pk_from_sig` accepted a FORC signature on a fresh digest; one signature earlier the key differed. A fresh message is then ground onto the instance in about 2^h H_msg trials (h = 65 to 68); after 2^65.2 to 2^71.7 signatures, 2^h trials are expected to give one forgery. With exactly 2^64 signatures, a key has a fully disclosed instance only with probability about 2^-19.7, 2^-135.4, 2^-10.2, 2^-34.2, 2^-4.5 and 2^-16.3 at 256f, 256s, 384f, 384s, 512f and 512s. Averaged over keys, the trials per unit success probability are about 2^91.9, 2^212.1, 2^82.8, 2^111.4, 2^88.2 and 2^95.1, all below their levels; at 160f and 160s this route gives 2^162.2 and 2^309.0. The full-scheme forgery was not run: the witness stops at FORC acceptance, and the trial counts come from the model.

### Reproducing

```sh
make -C sign-04 exploit
make -C sign-04 reproduce-q64-alias
sh sign-04/reproduce_forc_rebuild.sh
NGCC_LONG=1 sh sign-04/reproduce_forc_rebuild.sh
python3 sign-04/reproduce_forc_rebuild_cost.py
```

The first command links the submitted address code and SM3 PRF and confirms that indices 0 and 256 produce identical 32-byte addresses and identical secret values. The second runs the conservative `2^64`-signature coverage estimate locally; it does not execute the astronomically large full attack.

The shell script rebuilds one FORC instance from `fors_sign` output and checks a fresh-digest forgery and the one-signature-short control at 160f, 160s and 256f in about 20 seconds, and at all eight sets with `NGCC_LONG=1` in about 6 minutes. The Python script needs NumPy and prints the trial counts of the model.

## sign-04-3: Specified and implemented hash instantiations are incompatible

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight CEDRUSALPHA parameter sets, reference and optimized implementations
Discovery: Trivial
Exploitation: Cross-implementation verification failure; no cryptographic attack demonstrated
Credit: shiyuan (NGCC PKC Forum sender)
Date: 2026-09-22
Original source: [NGCC PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3PASZVC2PGWVNXMF7K5T7S2KZ2RZRZLX/)

Shiyuan documented the mismatch in the [NGCC PKC Forum](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3PASZVC2PGWVNXMF7K5T7S2KZ2RZRZLX/). Specification Section 1.11 pads `PK.seed` to one 64-byte SM3 block, uses the 22-byte compressed address `ADRS^c`, and includes `PK.seed` in `PRF(PK.seed,SK.seed,ADRS)`. The code instead hashes `SPX_N` bytes of `PK.seed` followed by the full 32-byte address, while `prf_addr()` hashes only `SK.seed || ADRS` and receives no public seed.

Thus a conforming implementation of the PDF cannot reproduce the submitted keys, signatures, or verification results. The discrepancy also removes the specified public-seed domain separation from secret-value generation, but no cross-key attack follows from that omission alone.

### Reproducing

```sh
pdftotext -layout sign-04/sign-04-spec.pdf - | grep -A8 'pad the PK.seed'
sed -n '12,30p' sign-04/Implementations/Reference_Implementation/CEDRUSALPHA-160s/hash_sm3.c
sed -n '12,24p' sign-04/Implementations/Reference_Implementation/CEDRUSALPHA-160s/thash_sm3_simple.c
```

## sign-04-4: FORC accumulation gives below-target fresh-message forgeries

Severity: High
Status: Confirmed
Layer: Design
Affected: Specification, all eight parameter sets
Discovery: Moderate
Exploitation: Concrete forgeries use fewer than 2^80 signatures, but the specification-only route remains above the 128-bit target when restricted to 2^64 signatures
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-10-04
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LKP3BFFIZPFG5R5YTRC6WDLY7XPW7CKK/)

The [pinned analysis and reproducer](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/6ebb3b4ab00c68d8e72b1c08ba839ed7056dc166/CEDRUS-alpha) validates the following result.

At a repeated complete bottom address, ordinary independently randomized signatures reveal different FORC chain nodes and authentication paths under the same address-specific public key (Algorithms 20–21, physical pp. 35–36; §3.2, p. 45). Forward-compatible nodes from different signatures can be combined coordinate by coordinate, while one retained hypertree suffix authenticates the mixed FORC result. The fresh-message step enumerates the serialized public `R` until `H_msg` selects covered coordinates; the verifier cannot test whether `R` came from `PRF_msg`.

Across all eight sets, optimized constant-success strategies have signing-query means from about `2^71.2` to `2^77.5`, below the evaluation's `2^80` chosen-message ceiling. Attacker public-`H_msg` work is below `2^77.6`, below every claimed level. This is the few-time degradation already parameterized by `q_sig` in §3.2, combined into a concrete forgery. With exactly `2^64` signatures, the best specification-only 160f route instead has mean one-target success about `2^-161.74`, so it does not break the 128-bit target. The design finding is therefore High while the call's `2^64` operational requirement and `2^80` evaluation ceiling remain unresolved. The separate implementation alias extension above does cross the target with `2^64` signatures.

The full specification attack is certificational rather than physically practical. For 160f the fully provisioned table is about `2^79.18` bytes and returned signatures about `2^88.70` bits. The artifact demonstrates scaled fresh-message forgeries, full-parameter FORC splicing with controls, and the absence of a normative per-key cap that excludes the attack.

### Reproducing

```sh
sh sign-04/reproduce_forc_accumulation.sh
```

## sign-04-5: Allocation failure in message hashing is ignored

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All parameter sets; reference and optimized implementations
Discovery: Moderate
Exploitation: Under memory pressure, signing returns success either with a valid signature whose randomizer is whatever the caller's buffer held, or with a digest not derived from the message, giving a signature that verifies for no message; no forgery follows
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; randomizer and `pseudoXOF` extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-15
Follow-up source: [GitHub issue #306](https://github.com/ngcc-dev/ngcc-harness/issues/306)

`gen_message_random` and the message-digest helper allocate a buffer of the message length plus a few hash blocks. If `malloc` fails, each returns without writing its output and without an error (`hash_sm3.c:53–55,94–96`). Both are `void`, so signing continues with unwritten values: the randomizer `R` keeps whatever the output buffer held, and the digest that selects the few-time-signature leaves and the tree address is an uninitialised local.

With allocation made to fail, `sig_sign` returned 0, left the first bytes of the signature buffer as it found them, and produced a signature that did not verify for the message. The signer has nevertheless released few-time secrets for a digest and address not bound to any message, and reports success for an invalid signature. A caller needs a message large enough, or memory scarce enough, for the allocation to fail.

Extended on 2026-12-20: with only the randomizer's buffer failing, the signature verifies, because the verifier reads R from the signature (`sign.c:198`). The 160f and 384f references returned 0 with R equal to a 0xCC or 0x00 prefill of the caller's buffer; each signature verified and was rejected for another message. Both helpers also drop the status of the contest `pseudoXOF` (`auxfunc.c:486–497`): the randomizer at n > 32 (`hash_sm3.c:69`) and the digest at every n (`:105`). At 384f, failing the randomizer's `pseudoXOF` copy gave the same valid signature. Failing the digest's gave a success return with a signature that does not verify, as did failing both message-sized buffers, as a long message would. In the valid case the signature is canonical for the signer's own message and publishes the first n bytes of the caller's buffer as R.

### Reproducing

```sh
grep -n -A3 'malloc(total_bytes)' sign-04/Implementations/Reference_Implementation/CEDRUSALPHA-160f/hash_sm3.c
```

This is a source witness: the two allocations and their silent returns. The unwritten randomizer was observed by failing `malloc` under a driver and is not part of the witness.

```sh
sh sign-04/reproduce_randomizer_alloc.sh
```

The second witness builds the 160f and 384f references with a `malloc` wrapper and fails, in turn, the randomizer's buffer, its `pseudoXOF` copy, both message-sized buffers and the digest's `pseudoXOF` copies; about 30 seconds.

## sign-04-6: The signature API ignores declared key lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight CEDRUS-alpha parameter sets, reference and optimized implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public or secret key; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/62XQGWDFMBROTPW7FUHDG3ZIFREPZFSS/)

`sig_sign` and `sig_verify` discard `sk_len_bytes` and `pk_len_bytes` (`SIG_AlgorithmInstance.c:53,71`, identical in all 16 trees). `crypto_sign_verify` checks only the signature length (`sign.c:184`). Signing takes the public key from `sk + 2n` (`:95`); both paths pass it to `hash_message` (`:122`, `:198`), which copies `SPX_PK_BYTES` of it (`hash_sm3.c:99`), and verification later compares the computed root with `pk + n` (`sign.c:172, 252`). Under AddressSanitizer, a public or secret key one byte short, in a heap buffer of exactly the declared length, is read past its end at that copy in every tree; full-length keys sign and verify cleanly. The extra bytes enter the message digest and, in verification, the root comparison. Callers that pass complete keys are unaffected.

Fix: reject any `pk_len_bytes` other than `crypto_sign_publickeybytes()` and any `sk_len_bytes` other than `crypto_sign_secretkeybytes()`.

### Reproducing

```sh
sh sign-04/reproduce_short_key.sh
NGCC_LONG=1 sh sign-04/reproduce_short_key.sh   # all 16 trees
```

The witness builds the four f sets of both trees and CEDRUSALPHA-160s with AddressSanitizer, checks a full-length sign and verify, and requires both over-reads. It takes about 45 seconds, or about three and a half minutes for all 16 trees.

## sign-04-7: At n > 32 a failed hash allocation yields a valid signature that allows grafting forgeries

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: CEDRUSALPHA-384f, -384s, -512f and -512s, reference and optimized implementations (identical sources); run at all four, forgery at 384f and 512f
Discovery: Moderate
Exploitation: A signature made while one fixed-size allocation inside the contest XOF fails in a layer D−2 subtree verifies, but its top-layer one-time key has signed a non-canonical root; from 8 such signatures anyone grafts signatures on new messages, 2^10.4 counter trials at 384f and 2^17.4 at 512f in our runs; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; grafting forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #306](https://github.com/ngcc-dev/ngcc-harness/issues/306)

At n = 48 and 64 the tweakable hash and the secret-seed PRF call the contest `pseudoXOF` and discard its status (`thash_sm3_simple.c:23–30`, `hash_sm3.c:32–39`). `pseudoXOF` returns before writing when its input copy or output block cannot be allocated (`auxfunc.c:486–497`), the callers are `void`, and signing returns 0 (`sign.c:162`). A failed node hash in `treehashx1` leaves the right child as the parent (`utilsx1.c:91–94`). Off the signing leaf's path the stale value enters both the authentication path and the subtree root, so the signature verifies, but the next layer's one-time key signs a non-canonical root.

In the witness, one failed allocation at each of 8 leaves of the layer D−2 subtree gave 8 valid signatures at 384f and 512f, and 2 of 2 at 384s and 512s, all signed by the same top-layer key over roots that differ from the unfaulted one. The attacker first picks a message that routes through that key (17 and 90 tries in our runs) and extends each chain from its lowest disclosed value, as in the grafting fault attack on SPHINCS (Castelnovi, Martinelli and Prest, PQCrypto 2018). The constant-sum one-time signature has no counter to grind, so the attacker instead varies the top authentication node of its own layer D−2 block, which the verifier takes from the signature, until the root's chain lengths dominate the disclosed ones. One faulted signature gives 2^-84.7 to 2^-97.8 per root at 384f; eight give 2^-10.6 at 384f and 2^-19.4 at 512f. Our forgeries took 2^10.4 and 2^17.4 trials, and the unmodified verifier accepted both on messages the victim never signed.

Every failing allocation is a fixed-size buffer inside the contest helper. The attacker cannot cause the failure; memory pressure or a resource limit is needed. The optimized trees are identical to the reference apart from their Makefile.

Fix: Compute the n > 32 hashes with a non-allocating XOF over fixed stack buffers, or propagate the status through `thash`, `prf_addr` and their callers so that signing aborts.

### Reproducing

```sh
sh sign-04/reproduce_thash_alloc_graft.sh
NGCC_LONG=1 sh sign-04/reproduce_thash_alloc_graft.sh
```

The witness checks the trees, then builds the 384f reference with a `malloc` wrapper. It re-signs one message with the DRNG reset and one allocation failing at each of 8 layer D−2 leaves, then grafts. It requires the attacker's own signature to fail before grafting, the grafted one to verify on the new message, and the same bytes to fail on the victim's message. About 30 seconds on 2 jobs; NGCC_LONG=1 adds the other three sets and grafts at 512f (about 3 minutes in all).

## sign-04-8: Unsynchronized lazy initialization of WOTS+ DP table aborts or poisons concurrent cold-start calls

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All sixteen submitted CEDRUS-alpha trees ({Reference,Optimized}_Implementation/CEDRUSALPHA-{160,256,384,512}{f,s}) during concurrent cold-start sig_verify, sig_sign, or sig_keygen calls (and later single-threaded calls in a process whose dp[][] was already poisoned by a cold-start race); purely single-threaded or already-warmed processes, and sibling CEDRUS+C (sign-03), are not affected
Discovery: Trivial
Exploitation: Cold-start concurrent sig_verify or sig_sign aborts with SIGABRT at wots.c:146 (80/100 Reference -O2 160f verify runs, 14/20 sign runs, 4/40 Optimized -O3 -flto 256f verify runs), emits non-verifying signatures with rc=0 (43/48 at -O2, 5/200 at -O3), or leaves dp[][] permanently poisoned so later single-threaded verifications reject valid signatures (10–22/100 at -O2, 2/100 at -O3 -flto, 5/40 at Opt 256f); 0 forged or invalid accepts were observed across 35,240 checks (and under the analyzed settled-dp[0] table state, non-aborting calls preserve the constant WOTS+ sum and injectivity, though concurrent C data races remain undefined behavior)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; sig_sign/sig_keygen reachability, Optimized/CEDRUS+C audit, settled-table constant-sum/injectivity analysis and pthread_once control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #367](https://github.com/ngcc-dev/ngcc-harness/issues/367)

All sixteen submitted CEDRUS-alpha trees (`Reference_Implementation` and `Optimized_Implementation` across `CEDRUSALPHA-{160,256,384,512}{f,s}`) share byte-identical `wots.c`. Inside `encode()` (`wots.c:107–151`), `static int done = 0;` (`:110`) and `static wots_uint_t dp[SPX_WOTS_LEN + 1][SPX_WOTS_S + 1];` (`:111`; 221,728 bytes at `160f` up to 11,371,776 bytes at `512s`) are lazily populated without any synchronization (`if (!done) { ... done = 1; }`, `:115–129`), followed by `assert(t!=-1);` (`:146`), which remains active in every shipped `Makefile`. The function is reached from all three public NGCC API entry points: `sig_verify` (`sign.c:232` `wots_pk_from_sig` → `wots.c:180` `chain_lengths` → `:164` `encode`), `sig_sign` (`sign.c:149` `merkle_sign` → `merkle.c:28` `chain_lengths`), and `sig_keygen` (`sign.c:66` `merkle_gen_root` → `merkle.c:60` `merkle_sign` → `merkle.c:28` `chain_lengths`). When multiple threads enter `encode()` on a cold start, concurrent readers and writers race over `dp[][]` and `done`: a thread that reads an incomplete or torn entry fails to find `t`, aborting the process via `assert(t!=-1)`, or multiple writers clobber `dp[][]` before `done = 1`, leaving the static table permanently corrupted for the lifetime of the process.

In our broader unsanitized 8-thread cold-start audit sweep (640 runs total), `CEDRUSALPHA-160f` Reference at `-O2` hit `80/100` `SIGABRT` and `10/100` permanently poisoned `dp[][]` on `cold-verify`, `71/100` `SIGABRT` and `22/100` permanently poisoned on `cold-verify-mixed`, and `14/20` `SIGABRT` with `5/6` surviving runs poisoned (`43/48` non-verifying `rc=0` signatures) on mutex-serialised `sig_sign`. Under the shipped Reference Makefile flags (`-O3 -fomit-frame-pointer -funroll-loops -flto`), `CEDRUSALPHA-160f` hit `1/100` `SIGABRT`, `2/100` permanently poisoned, and `5–10/100` concurrent failures on `sig_verify`, `5/200` non-verifying `rc=0` signatures on concurrent `sig_sign`, and `2/100` permanently poisoned under `-O3 -DNDEBUG -flto`. Under the shipped Optimized Makefile flags (`-O3 -march=native -mavx2 -fomit-frame-pointer -funroll-loops -flto`), `CEDRUSALPHA-256f` (1.10 MB `dp[][]`) hit `4/40` `SIGABRT`, `5/40` permanently poisoned, and `18/40` concurrent failures. All controls were clean: warm-up control (`30/30` clean, `0` ThreadSanitizer warnings) and `pthread_once`-fixed control (`50/50` clean, `0` TSan warnings, versus unpatched TSan `SIGABRT` plus 6 data-race warnings at `wots.c:51,60,67,128`). Sibling `CEDRUS+C` (`sign-03`, all 16 trees) uses WOTS+C counter grinding rather than constant-sum DP encoding and has zero mutable globals (`20/20` plain and TSan runs clean).

No forgery was observed in testing, and under the analyzed settled-table state once initialization completes, corruption of `dp[1..l-1][*]` does not break the WOTS+ constant-sum property: `dp[0][0]` settles to `1` and `dp[0][1..s]` remain `0`, while every `wots_uint_sub` (`:138`) is guarded by `!wots_uint_less` (`:136`), so any non-aborting `encode()` reading a settled `dp[0]` preserves the exact constant WOTS+ sum `Σ out[r] == SPX_WOTS_S` and remains strictly injective (`x_init = Σ_{i=1}^{l-1} Σ_{j=0}^{t_i-1} dp[i][s_i - j]`). Because concurrent C data races have undefined behavior, that settled-table analysis and the empirical observations—`0/1,360` concurrent invalid verifications and `0/33,880` post-race modified or forged inputs accepted across all 640 audit runs (`0/35,240` total)—do not constitute a general proof against all possible compiler or memory-model outcomes. With no forgery demonstrated and purely single-threaded or already-warmed processes unaffected, the severity is Low.

Fix: initialize `dp[][]` via `pthread_once` or C11 `call_once`, or replace the lazy initialization with precomputed `static const` tables per parameter set.

### Reproducing

```sh
sh sign-04/reproduce_wots_dp_race.sh
```

The default witness audits `wots.c`, `sign.c`, `merkle.c`, and `Makefile` across all 16 CEDRUS-alpha trees, then builds unmodified `Reference_Implementation/CEDRUSALPHA-160f` (`-O2 -lpthread`, without sanitizers) alongside a `pthread_once`-fixed copy. After generating a valid keypair and signature in a clean process, it runs a warm-up control (`3` runs × `8` threads), `25` fresh cold-start `8`-thread `sig_verify` subprocesses (6 valid and 2 invalid calls concurrently, plus 1 valid and 20 mutated inputs post-race per surviving run), and `10` fresh cold-start `8`-thread `pthread_once` controls. It requires `SIGABRT` or permanent `dp[][]` poisoning on the unpatched cold-start batch (in our runs, 13–19/25 `SIGABRT` and 4–7/25 permanently poisoned) with `0` invalid accepts, and `0` aborts, failures, or poisoning on both controls. It takes about 5 seconds.
