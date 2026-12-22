<!-- synchronized report: sign-28/report.md -->
Candidate: SYDO
Family: Code-based signature (syndrome decoding, MPC-in-the-head)
Archive: [SYDO.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/SYDO.zip) (SHA-256: `c4ae5b27a188612cd286a786179ce5461e6aca0b8599ba13b8d77b210a940adb`)

## sign-28-1: SYDO enforces two fewer grinding bits than its claimed soundness

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All six 160-, 256- and 512-bit parameter sets, reference and optimized implementations
Discovery: Non-trivial
Exploitation: Generic QuickSilver forgery work about 2^158, 2^254 or 2^510 hash calls; the 256- and 512-bit sets miss their NGCC targets
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HMZS3BAVGCFDQRAQKQU3UZ7DZT7EF524/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/709d5ec64239206effb2667ca853ddcef3c060b4/sydo-grinding-and-padding)

Section 5.2 requires `tau*log2(N) - log2(d) + wgrind >= lambda`, with `d=4`, and Table 5.3 takes equality. Consequently `tau*log2(N) + wgrind = lambda+2`. Algorithms 2 and 3 nevertheless divide a `lambda`-bit `chall3` into `wgrind` checked zero bits and only `lambda-wgrind` bits for `VOLE.DecodeAllChall`, whose specified input needs `tau*log2(N) = lambda-wgrind+2` bits. This two-bit type mismatch holds by construction at all six parameter sets.

Both submitted implementations resolve the mismatch by making `delta_bits = lambda-wgrind+2` and checking only the remaining `wgrind-2` bits for zero. The shipped signatures corroborate the implementation behavior: only 13 of 60 KATs satisfy the specification's full grinding predicate, and their counters match two fewer enforced bits. A degree-four QuickSilver false witness can select four accepting challenge values, so the realized challenge space gives about `2^(lambda-2)` forgery work: `2^158`, `2^254`, and `2^510`. The 160-bit sets remain above the NGCC 128-bit floor, but the 256- and 512-bit sets miss their applicable 256- and 512-bit targets; Theorem 25's own bound is already only about 157.0, 254.3, and 509.9 bits. The reported margins are only two bits and count hash calls rather than a normalized end-to-end gate cost, so a sufficiently expensive trial implementation could close them; the classification applies the policy's strict below-target rule to the stated hash-call model. This is Critical under that rule even though the full-size searches are computationally infeasible. The forum authors do not claim a practical break. The public package verifies the four-root strategy in a scaled exact field model; the full-size searches are not attempted.

### Proposed fixes

The original post proposes lengthening `chall3` by `ceil(log2(d))` bits, increasing every `wgrind` by two, or lowering the stated target by two bits and correcting the parameter tables. This section records those alternatives without evaluating them.

The [team's 2026-10-09 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XT4KSQWTVAZYTA2XG6EUWZATACTHSLAV/) says it revised the grinding table to match the code and counts bit operations per hash evaluation when assessing the security margin. This records its position without evaluating the revision or changing the frozen-submission classification.

### Reproducing

```sh
./sign-28/reproduce_forum_findings.sh
```

The wrapper verifies and unpacks the archived submission, fetches the pinned public package, builds all six reference sets, reads the enforced-bit counts through the submitted library's accessors, checks the KAT predicates and counters, and runs the exact scaled QuickSilver control.

## sign-28-2: The reference verifier ignores required BAVC opening padding

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All six reference parameter sets; the optimized implementations reject the same mutations
Discovery: Trivial
Exploitation: Same-message signature malleability and cross-implementation verifier disagreement; no new-message forgery
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HMZS3BAVGCFDQRAQKQU3UZ7DZT7EF524/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/709d5ec64239206effb2667ca853ddcef3c060b4/sydo-grinding-and-padding)

Algorithm 13 lines 21–22 require the unused tail of the fixed-size BAVC opening to be all zero. The optimized verifier checks every remaining byte in `vector_com.inc:994–1002`; the reference `sydo_ref_bavc_verify` reaches `ok = true` at `bavc_impl.inc:446` without inspecting that tail.

Across three signatures at every parameter set, 16 signatures had nonempty padding. Replacing the complete zero tail with `0xA5` was accepted by the reference verifier in all 16 cases and rejected by the optimized verifier in all 16. A bounded 160f bit-flip sweep found precisely the 1,120 accepted flips expected from its 140-byte padding and no optimized acceptance. SYDO does not claim strong unforgeability, so this is not presented as an EUF-CMA break; the security-relevant result is malleability plus incompatible verdicts on an identical signature.

### Proposed fixes

The original post proposes checking every remaining byte of the fixed-size opening before the reference verifier returns success. This section records the proposal without evaluating it.

The [team says](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XT4KSQWTVAZYTA2XG6EUWZATACTHSLAV/) it added that check in its development version. The revision has not been evaluated here.

### Reproducing

```sh
SETS=160f ./sign-28/reproduce_forum_findings.sh full
```

This cross-verifies three mutated signatures and runs the bounded bit-flip control against both submitted trees. It takes about ten minutes on the reporting host; remove `SETS=160f` to repeat the cross-verification at all six sets.

## sign-28-3: The implementations omit the Hash4 step required by the proof

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All six parameter sets, reference and optimized implementations
Discovery: Moderate
Exploitation: The implementation is outside the stated extraction proof; no concrete forgery demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HMZS3BAVGCFDQRAQKQU3UZ7DZT7EF524/)

Algorithms 2 and 3 derive `iv = Hash4(ivpre)`, carry `ivpre` in the signature, and let the Lemma 19 extractor program `Hash4`. Both implementation trees instead derive `seed || iv` directly with the domain-three hash, serialize `iv`, and feed it directly to reconstruction. There is no candidate `Hash4` call or domain-four hash in either implementation.

The shipped construction is therefore not the construction covered by the stated binding and EUF-KO extraction argument: its `iv` is supplied directly by the signature rather than constrained to be a `Hash4` output. A verifier implemented literally from the specification also disagrees with the shipped KATs. No practical attack from this proof mismatch is claimed.

### Proposed fixes

The [team says](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XT4KSQWTVAZYTA2XG6EUWZATACTHSLAV/) its development versions now compute `iv=Hash4(ivpre)` and include `ivpre` in the signature. This is recorded without evaluating the revision.

### Reproducing

```sh
python3 sign-28/reproduce_static_findings.py
```

The source/specification validator checks the normative `Hash4` steps and extractor dependency, then checks the direct serialization and use of `iv` in representative reference and optimized sources.

## sign-28-4: Reference universal hashing reads beyond an eight-byte stack buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six reference parameter sets during honest signing and verification
Discovery: Trivial
Exploitation: Out-of-bounds stack read and undefined behavior; no disclosure, forgery, or control-flow impact demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HMZS3BAVGCFDQRAQKQU3UZ7DZT7EF524/)

`universal_hashing_impl.inc:447–452` declares `uint8_t tmp[8]` but sets `left = lambda_bytes-byte_off`, passes that value to the partial store, and then reads `tmp[j]` for every `j < left`. On the first word, `left` is 20, 32, or 64 bytes, so ordinary signing and verification read well past the eight-byte object. Later iterations replace the affected output, which explains why the KATs still match, but does not make the access defined. No attacker-controlled disclosure is established.

### Proposed fixes

The original post proposes clamping each processed chunk to eight bytes. This section records the proposal without evaluating it.

The [team says](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XT4KSQWTVAZYTA2XG6EUWZATACTHSLAV/) its development version fixes the over-read. That revision has not been evaluated here.

### Reproducing

```sh
python3 sign-28/reproduce_static_findings.py
```

The validator checks the identical faulty loop in all six reference trees and confirms that the supported security-parameter byte lengths all exceed eight.

## sign-28-5: An undocumented exported helper generates keys from a public constant

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Undocumented `sydo_ref_keygen` and `sydo_ref_sign` helpers in all six reference source trees; submitted NGCC APIs are unaffected
Discovery: Trivial
Exploitation: Trivial reproduction of every key generated through the helper; no submitted API path reaches it
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Sun Shuzhou's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HWARV6IQNFUCAC5OHNURHPKIDNTXTJCQ/)

The exported helper `sydo_ref_keygen` obtains its seed from `rand_bytes` (`sydo.c:645–657`). In every reference tree, `rand_bytes` initializes a static DRBG once with the public 55-byte string `0xA5 XOR i` and never reads operating-system entropy (`randomness.c:10–31`). The first key pair is therefore identical in every fresh process, and the later stream is also publicly computable. The related `sydo_ref_sign` helper uses the same generator (`sydo.c:887–902`). This contradicts Algorithm 1's random `seed_sk` and `seed_pk` and permits complete signing-key reproduction if the helper is used.

Nothing in the submitted trees calls these helpers, they are documented only by declarations in `sydo.h`, and the package does not build a library exposing them. The submitted NGCC `sig_keygen` adapter instead draws an explicit seed from the framework DRNG and calls `sydo_ref_keygen_from_seed`; the optimized path also uses proper entropy. Because the cryptographic failure is confined to unused, undocumented source helpers rather than the candidate API, the finding is Medium rather than Critical.

The helper must obtain cryptographic entropy from the operating system or require a caller-supplied seed through an explicit deterministic interface.

### Proposed fixes

The [team says](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FQP7NYC4OIBY4KGMUL5ZZQMNX4RVLPLJ/) it removed the unused helpers and fixed-seed generator from its forthcoming update. This records the proposal without evaluating the revised implementation.

### Reproducing

```sh
make -C sign-28 reproduce-fixed-rng
```

The witness builds the unmodified SYDO-160s reference core, invokes the helper in two fresh processes, and requires byte-identical public and secret keys. It also checks that the optimized randomness source contains an operating-system entropy path as a scope control.

## sign-28-6: Witness-position expansion branches on the long-term secret

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six reference and all six optimized parameter sets
Discovery: Moderate
Exploitation: Source inspection establishes signing-time branches on secret position bits, and reported instruction profiles vary by key; no timing/cache observation, witness recovery, or forgery is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-17
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4U6TKMOVLA2QGDAEE63QYQS5B7WTXBGG/)
Follow-up source: [SYDO team's PKC Forum reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FT7C5LXUMI6LLLGRZKDIUQ26A5YH4UGE/)

The reference signer rederives and checks its public key on every call. `sydo_ref_derive_public_key` expands the long-term `seed_sk` with `sample_x_positions`, which stores each accepted secret position bit by bit. The inlined `set_bit_lsb_first` selects its set or clear operation with `if (bit)` (`src/sydo.c:99–114,238–292,580–616,700–709`). The six reference copies of this source are byte-identical.

The six optimized copies are also affected. Their signer calls `sydo_detail::compute_witness<P>(u_extended, sk.witness.data())` on every signature (`src/sign.cpp:142`). `compute_witness` reads each raw witness bit and passes it directly to the same branching `set_bit_lsb_first` (`src/keys.inc:83–90,686–716`). All six copies of each optimized file are byte-identical. This path has no XOF-rejection confound: its branch operand is the stored witness bit itself. Thus both implementations execute control flow depending on the long-term witness under every signature made with one key. Replacing the set/clear branch with a masked assignment is a local implementation change.

The forum post reports six distinct callgrind instruction profiles for six keys, stable when changing only the message or signing randomness. That aggregate experiment does not isolate the secret-bit branch: `sample_x_positions` also has variable XOF rejection, and changing the key necessarily changes the public key because hybrid keys failed the signer's consistency check. The source establishes the secret operand, but no wall-clock or cache observation and no recovery map were demonstrated. The finding therefore records the source-level control-flow defect at Low severity rather than treating the aggregate profile as an attack.

### Proposed fixes

The team says its development version signs with the stored witness, samples the witness only during key generation, and encodes its bits without secret-dependent branching. It plans to include these changes in a future update. This is recorded without evaluating the revision.

### Reproducing

```sh
python3 sign-28/reproduce_secret_branch.py
```

The certificate checks the six byte-identical reference sources for the secret-seed dataflow, signing-time public-key derivation, bit-by-bit position encoding and conditional set/clear operation. It separately checks the six byte-identical optimized `sign.cpp` and `keys.inc` copies for the signing-time `compute_witness` call and its conditional write of each raw witness bit. It does not replay the reporter's callgrind measurements.

## sign-28-7: At λ = 160 the VOLE tapes keep 128 of every 160 PRG bits, unlike Algorithm 8

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SYDO-160s and SYDO-160f, reference and optimized implementations; λ = 256 and 512 follow Algorithm 8
Discovery: Moderate
Exploitation: An implementation that follows the specification produces different λ = 160 signatures and reproduces none of their KATs; every tape row is still a Rijndael-192 output under its own counter, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19

Algorithm 20 (§4.2.4, physical p. 27, line 7) sets each leaf's VOLE tape to PRG(sdᵢ, iv, twk; ℓv). Algorithm 8 (§4.2.2, p. 19) builds that string as s₀ ∥ s₁ ∥ …, where sᵢ is the first λ bits of the Rijndael-192 output for counter i. The reference code stores tapes in 128-bit rows and encrypts counter `row / parts` for each row (`src/vole_impl.inc:234,266`). For a 20-byte λ, `prg_output_parts` returns 1 (`:40–46`), so each row is the first 16 bytes of its own block (`:129`), and the tape is t₀[0..127] ∥ t₁[0..127] ∥ …. It departs from Algorithm 8 at bit 128. The 128-bit block size ν (p. 20) belongs to SeedExp, the parity-check expansion, not to this PRG. At λ = 256 and 512 the rows split whole blocks and agree with Algorithm 8.

The shipped reference regenerates both official λ = 160 KAT files, and so do the optimized 160f and 160s builds. With only the row function changed to Algorithm 8's byte stream, keys are unchanged and every signature still verifies, but none of the 20 KAT signatures matches.

### Reproducing

```sh
sh sign-28/reproduce_vole_prg.sh
```

The witness regenerates each KAT file with the shipped NGCC generator and uses it only if its canonical SHA-256 equals the official file's entry in `sign-28/kat.sha256`.

## sign-28-8: Optimized SYDO discards `pseudoXOF` allocation failures, yielding all-zero-witness keys in `sig_keygen` and stack-reused forgery acceptance in `sig_verify`

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All 6 SYDO Optimized_Implementation trees (sydo_160s/f, sydo_256s/f, sydo_512s/f); Reference_Implementation checks pseudoXOF status and fails cleanly with -1
Discovery: Moderate
Exploitation: Failing fixed-size allocations inside contest helper auxfunc.c:pseudoXOF lets sig_keygen return 0 with a publicly recognizable key pair whose secret witness is the fixed all-zero-position witness (enabling arbitrary fresh-message forgeries accepted by unfaulted Optimized and Reference verifiers, independent of stack state), lets sig_verify accept unrelated-key forgeries at GCC -O2/-O3 via delta_block/delta_check stack-slot reuse, and lets single-shot seed_iv failure in sig_sign expose the witness on a zeroed stack; capped at Medium because every silently ignored allocation is inside auxfunc.c
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; sig_keygen all-zero-witness recovery/forgery, sig_verify stack-slot forgery and single-shot sig_sign paths by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #345](https://github.com/ngcc-dev/ngcc-harness/issues/345)

Every hash and XOF call in `Optimized_Implementation` passes through `auxfunc_pseudo_xof_bytes` (`src/hash.hpp:21–28`), which invokes the contest-supplied `lib/auxfunc.c:pseudoXOF` and returns its integer status. `hash_state::finalize` (`src/hash.hpp:157–162`) forwards that status, while `hash_state_x4::finalize` (`:229–268`) discards it outright. Every caller across all six byte-identical Optimized trees discards the return value: `sydo_hash_domain` (`src/keys.inc:37`), `sydo_sample_x_positions_from_seed` (`src/keys.inc:295,306`; called from `src/keygen.cpp:30`), all five `hasher.finalize` calls in `src/sign.cpp:31,46,79,113,200`, all four `hasher.finalize` calls in `src/verify.cpp:28,78,92,146`, leaf-commitment hashing (`src/vole_commit.inc:25,49`), grinding (`src/vector_com.inc:1114`), and leaf-hash IV derivation (`src/vector_com.cpp:13`). When either fixed-size `malloc` inside `lib/auxfunc.c:pseudoXOF` fails, `pseudoXOF` returns `MEMORY_ALLOCATION_FAILED` without writing to its output buffer, and Optimized SYDO continues on untouched memory.

This produces three distinct cryptographic breaks in addition to the reporter's all-fail signing path. First, in `sig_keygen`, `sydo_sample_x_positions_from_seed` value-initializes `stream_block{}` to all zeros (`src/keys.inc:295`) and refills it via `sydo_hash_domain` (`:306`). When `pseudoXOF` fails, `stream_block` stays all zeros regardless of prior stack contents (confirmed with a `0xA5`-painted stack), so every RSD block selects position `0` and `sig_keygen` returns `0` with the fixed all-zero-position witness `w_zero` and public key `(seed_pk, y(seed_pk, 0))`. Anyone seeing `pk` alone can test whether `y == y(seed_pk, 0)`, compute `w_zero`, pack `pk || arbitrary_seed_sk || w_zero`, and forge signatures on arbitrary fresh messages; in our `sydo_160f` witness, the forged signature was accepted (`0`) by both unfaulted Optimized and unfaulted Reference `sig_verify` and rejected (`-1`) on a mutated message. Second, in `sig_verify`, `delta_block` (`src/verify.cpp:103`) is filled from the signature's `delta` (`:113`) and leaves scope at `:133`, immediately before `delta_check` of identical type is declared at `:134`. At GCC `-O2`/`-O3` the compiler reuses the same stack slot, so when `hasher.finalize(&delta_check, ...)` fails at `:146`, `memcmp(delta, &delta_check, sizeof(delta_check))` at `:149` succeeds and accepts an unrelated-key signature under the victim's `pk`. Third, in `sig_sign`, the reporter's all-fail OOM path returns `0` on a zeroed stack with an invalid signature rejected by unfaulted verification (`-1`), while a single-shot failure on only the second `pseudoXOF` call (`seed_iv` at `src/sign.cpp:46`) on a zeroed stack leaves `seed = 0, iv = 0`, returning `0` with a valid signature from which recomputing `u` at `(0, 0)` recovers `74/74` witness bytes verbatim.

In `Reference_Implementation`, `src/hash.c:sydo_ref_xof` checks `pseudoXOF(...) == 0`, so `sig_keygen`, `sig_sign`, and `sig_verify` all return `-1` cleanly on `auxfunc.c` OOM (confirmed on `sydo_160f` and `sydo_160s`). Although the Optimized failure paths yield practical forgeries and witness recovery, every silently ignored allocation is a parameter-bounded allocation inside the contest-supplied `lib/auxfunc.c:pseudoXOF` helper rather than candidate-owned allocator code or an attacker-sized allocation; the finding is therefore capped at Medium.

Fix: Propagate non-zero `pseudoXOF` return codes from `auxfunc_pseudo_xof_bytes`, `hash_state::finalize`, and `hash_state_x4::finalize` through `sydo_hash_domain`, `sydo_sample_x_positions_from_seed`, `vole_commit`, `grind_and_open`, `sydo_keygen`, `sydo_sign`, and `sydo_verify`, aborting and zeroizing secret buffers on error.

### Reproducing

```sh
sh sign-28/reproduce_opt_pseudoxof_oom.sh
```

The script verifies the cited lines across all six Optimized and all six Reference trees, builds Optimized and Reference `sydo_160f` in a temporary directory without candidate Makefiles, and confirms all three Optimized attack paths, the all-fail signing path, cross-implementation verification of the `w_zero` forgery, and the clean `-1` Reference controls.

## sign-28-9: Reference `vole_both` silently returns on `calloc` failure, exposing the long-term signing witness verbatim in returned signatures

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All 6 SYDO Reference_Implementation trees (sydo_160s/f, sydo_256s/f, sydo_512s/f); Optimized_Implementation stack-allocates accum and is not affected
Discovery: Moderate
Exploitation: Failing the fixed-size (160, 256 or 496 B) candidate-owned calloc inside vole_impl.inc:vole_both leaves malloc'd buffer u untouched while sig_sign returns 0 and writes witness XOR u into the signature; on fresh OS-zeroed heap pages (with or without prior sig_keygen) this leaks 100% of the long-term witness verbatim (74/74, 118/118, 224/224 B), and even after prior honest sig_sign calls SYDO's explicit_bzero before free leaves 91.9%–97.3% verbatim, enabling fresh-message forgeries accepted by unfaulted Reference and Optimized verifiers (if an unrelated caller freed dirty memory of the exact chunk size immediately before signing, those bytes mask the witness)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; unprimed fresh-heap and post-honest-sign verbatim witness recovery and end-to-end fresh-message forgery across all 6 Reference trees by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #347](https://github.com/ngcc-dev/ngcc-harness/issues/347)

In all six byte-identical `Reference_Implementation` trees, `static void vole_both` (`src/vole_impl.inc:205,213–216`) allocates its temporary accumulator with a candidate-owned fixed-size `calloc(col_blocks, SYDO_REF_VOLE_BLOCK_BYTES)` (`160` B for `sydo_160s/f`, `256` B for `sydo_256s/f`, `496` B for `sydo_512s/f`) and silently executes `if (!accum) { return; }`. During signing, `sydo_ref_sign_from_seed` allocates `u = malloc(col_bytes)` (`src/sydo.c:714`), passes `u` to `sydo_ref_vole_commit` -> `sydo_ref_vole_sender` (`src/vole_commit_impl.inc:133,141`), and ignores the missing error status because `vole_both` returns `void`. When that single `calloc` fails on iteration `i == 0`, `u` is never written, `sydo_ref_vole_commit` returns `true`, and `sydo.c:771–774` copies `u` into the signature's correction field and XORs it with the long-term RSD witness before `sig_sign` completes and returns `0`.

Because `u` is uninitialized heap memory, what leaks depends on the allocator state, and SYDO's own cleanup makes the leak persist beyond the first call. In fresh exec'd child processes (both without a prior `sig_keygen` and immediately after `sig_keygen`), `u` comes from OS-zeroed pages, so the returned signature exposes `100%` of the long-term witness verbatim: `74/74` B (`sydo_160s`), `118/118` B (`sydo_256s`), and `224/224` B (`sydo_512s`). Even after an earlier honest `sig_sign` in the same process, `sydo.c:852` runs `sydo_explicit_bzero(u, col_bytes); free(u);`, so glibc's tcache overwrites only the 6-byte safe-linked `next` pointer and leaves the rest zeroed: OOM signing still exposes `68/74` B (`91.9%`), `112/118` B (`94.9%`), and `218/224` B (`97.3%`) verbatim. As a precondition control, freeing an `0xA5`-filled buffer of the exact size `col_bytes` immediately before OOM signing masks `58/74` witness bytes with `0xA5`. On `sydo_160s`, reading only the public key and the fresh-heap OOM signature (`correction_offset = 2050`), constructing `pk || arbitrary_seed_sk || recovered_witness`, and running unmodified unfaulted Optimized `sig_sign` produced a fresh-message forgery accepted (`0`) by both unfaulted Reference and unfaulted Optimized `sig_verify` and rejected (`-1`) on a mutated message. Failing `vole_both`'s `calloc` during Reference `sig_verify` cleanly rejected (`-1`), and `Optimized_Implementation` stack-allocates `vole_block accum[COL_LEN<P>]` (`src/small_vole.inc:196`) so it is unaffected. Because a single transient OOM on a candidate-owned fixed-size allocation permanently exposes the long-term signing key, the finding is rated High.

Fix: Stack-allocate `accum` (at most 496 bytes, matching `Optimized_Implementation`) or change `vole_both`, `sydo_ref_vole_sender`, and `sydo_ref_vole_receiver` to return `bool` and propagate allocation failure out of `sydo_ref_vole_commit` and `sydo_ref_sign_from_seed` after zeroizing secret buffers.

### Reproducing

```sh
sh sign-28/reproduce_ref_vole_calloc_oom.sh
```

The script checks all six Reference trees and Optimized `small_vole.inc` in source, builds Reference `sydo_160s`, `sydo_256s`, `sydo_512s` and Optimized `sydo_160s` in a temporary directory, runs fresh-heap, post-keygen, post-honest-sign, and dirty-heap controls in fresh exec'd child processes, verifies the end-to-end fresh-message forgery under both unfaulted verifiers, and confirms clean `-1` rejection in `sig_verify`.

## sign-28-10: Reference AES and Rijndael index S-box and 4-KiB T-tables with secret witness positions and secret tree seeds

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference_Implementation of sydo_160s, sydo_160f, sydo_256s and sydo_256f during sig_keygen and sig_sign; Reference sydo_512s/f (BLAKE2s-512) and all six Optimized_Implementation trees (AES-NI, no signing-time compute_y) are not affected
Discovery: Trivial
Exploitation: Local co-resident cache observation of 256-byte aes_sbox (4 cache lines) and four 1-KiB aes_te tables (64 cache lines) indexed by long-term RSD witness positions under public seed_pk (354 or 564 AES calls per signature) and by unopened BAVC/VOLE tree and leaf seeds; confirmed by Valgrind taint and cache-line traces, with no timing/cache measurement or witness recovery demonstrated (matching sign-21-8 and sign-05-2)
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; leaf-hash and VOLE-tape sub-paths, sig_keygen scope, Lackey cache-line traces and Optimized AES-NI controls by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #357](https://github.com/ngcc-dev/ngcc-harness/issues/357)

All six byte-identical `Reference_Implementation` copies of `src/aes.c` implement AES-192, AES-256, Rijndael-192, and Rijndael-256 with a 256-byte `aes_sbox` (`src/aes.c:43–61`, 4 cache lines) and four 1-KiB `aes_te[4][256]` T-tables (`:86–87,128–169`, 64 cache lines) indexed directly by secret-dependent bytes in `sub_word_u32` (`:117–122`) and `aes_encrypt_words` (`:220–259`). At `λ = 160` and `λ = 256`, secret material reaches these table lookups through four paths during key generation and signing:

- **Path 1 (long-term RSD witness positions under public `seed_pk`)**: `compute_y` (`src/sydo.c:339–436`) encrypts counters derived from each secret position `pos` under the public `seed_pk` (`3 × 59 × 2 = 354` AES-192 calls at `λ = 160`; `3 × 94 × 2 = 564` AES-256 calls at `λ = 256`). This executes both in `sydo_ref_keygen_from_seed` (`:557–563`) and on every signature because `sydo_ref_sign_from_seed` re-derives `pk` via `sydo_ref_derive_public_key` (`:601–604,708`).
- **Paths 2a–2c (per-signature BAVC/VOLE secrets)**: `sydo_ref_sign_from_seed` derives `commit_seed` from `seed_iv` (`src/sydo.c:742,750`) and feeds secret keys into Rijndael-192/256 for (2a) internal GGM tree expansion (`src/bavc_impl.inc:144,156,216`; `src/primitives.c:256,266`), (2b) leaf commitment hashing (`src/bavc_impl.inc:167,230`; `src/primitives.c:292`), and (2c) VOLE tape expansion (`src/vole_commit_impl.inc:113,130–133`; `src/vole_impl.inc:77,80,96,101,264,268,309`), where unopened nodes and leaves remain secret after `sydo_ref_bavc_open` (`src/bavc_impl.inc:262–315`).

Under Valgrind Memcheck taint, isolating Path 1 via `sydo_ref_rsd_compute_y` with `x_positions` marked undefined and `seed_pk` public triggers `1,770` errors (`354 × 5`) in `aes.c` at `sydo_160f` and `2,820` (`564 × 5`) at `sydo_256f`, versus `0` at `sydo_512f` (which uses ARX `BLAKE2s-512`). Tainting `seed_sk` in full `sig_sign` does not reach `compute_y` under Memcheck because `sample_x_positions` stores position bits via the secret-dependent `if (bit)` branch in `set_bit_lsb_first` (`sign-28-6`), laundering dataflow shadow bits. Separately tainting `sseed` in `sydo_ref_sign_from_seed` exercises Paths 2a–2c and reports `aes.c` table-indexing errors across `152` / `208` contexts at 160/256 (`--error-limit=no`, full context dump) versus `0` `aes.c` frames at Reference `sydo_512f` and `0` AES frames in Optimized `sydo_160f` (which uses AES-NI in `src/avx2/aes_impl.cpp` and signs directly from the stored witness without `compute_y`). Independent Valgrind Lackey cache-line traces further confirmed `80.7%` / `82.9%` `aes_te` cache-line divergence across secret witnesses at fixed `seed_pk` and `93.8%` / `94.6%` on root `commit_seed`, against `100%` identical repeat controls. Because no wall-clock timing, hardware cache measurement, or witness recovery was demonstrated, this is rated Low (matching `sign-21-8` and `sign-05-2`).

Fix: Replace table-driven `src/aes.c` with a bitsliced constant-time AES/Rijndael implementation (or use the AES-NI path already shipped in `Optimized_Implementation`), and use the stored public key in `sk` during signing rather than re-running `compute_y` on every signature.

### Reproducing

```sh
sh sign-28/reproduce_ref_aes_tables.sh
```

The script checks the cited source lines across all 12 SYDO trees, builds Reference `sydo_160f`, `sydo_256f`, `sydo_512f` and Optimized `sydo_160f` in a temporary directory, and runs Valgrind Memcheck taint on isolated Path 1 (`sydo_ref_rsd_compute_y`), Path 2 (`sydo_ref_sign_from_seed`), and the Reference 512 and Optimized AES-NI controls. It exits 77 if `valgrind` or `<valgrind/memcheck.h>` is unavailable.

## sign-28-11: Section 6.2–6.5 inherits FAEST v2 proof errors, drops G_6 PRP terms and Q_sig, and leaves SYDO-160 QROM bounds vacuous at 2^80 queries

Severity: High
Status: Proof gap
Layer: Design
Affected: All six SYDO parameter sets in sign-28-spec.pdf §6.2–§6.5 (SYDO-{160,256,512}{s,f}), which claim EUF-CMA up to Q_sig <= 2^80
Discovery: Moderate
Exploitation: Proof gap with no concrete below-target forgery or key-recovery attack shown from these reductions alone (degree-4 grinding shortfall is filed separately as sign-28-1). Under SYDO's claimed Q_sig = 2^80 budget, replacing Lemma 21 / Theorem 38's broken linear QROM unpredictability with repaired FAEST v3 Lemma 10.52 makes SYDO-160s/f vacuous (>1, floor 6*sqrt(3) = 10.39, value 26.15/24.74 at t=1), restoring omitted signer queries (tau+4)*Q_sig into Corollary 39's 10*Q^2/2^lambda also exceeds 1 on SYDO-160 (2^11.66/2^12.49), and restoring Theorem 36's dropped G_6 multi-hiding PRP terms removes 88.9–91.0 bits in ROM and 44.5–45.5 bits in QROM across all six sets
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (SYDO specification audit and concrete bound recomputation, applying the FAEST v2/v3 proof analysis from Anthropic's crypto-notes)
Date: 2026-12-22

SYDO claims ROM and QROM EUF-CMA security up to `Q_sig <= 2^80` signing queries across all six submitted parameter sets `SYDO-{160,256,512}{s,f}` (`sign-28-spec.pdf`, 65 physical pages, printed = physical − 2; explicit `Q_sig <= 2^80` claims in §5.1.2, phys p. 34 / printed p. 32, and §7.2.1, phys p. 57 / printed p. 55; parameter table in Table 5.3, phys p. 36 / printed p. 34). Sections 6.2–6.5 reproduce and adapt the FAEST v2 / FAESTer security proofs (`[BBB+25a, BBB+25b]`, References, phys p. 59 / printed p. 57). Applying the FAEST v2/v3 proof audit documented in [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/faest-v3-security/tex/spec-issues.tex) to `sign-28-spec.pdf` §6.2–§6.5 reveals seven distinct proof defects—six inherited from FAEST v2 (`I2`, `I3`, `I4`, `I7`, `I8`, `I11`) compounded by SYDO-specific transcription and omission errors, plus a degree-4 RBR off-by-one:

1. **Multi-hiding hybrid mismatch and undefined `N_0` (`I2`; Lemma 20, phys pp. 42–43 / printed pp. 40–41; Algs. 8, 11, 15, 20, phys pp. 19, 21, 24, 27 / printed pp. 17, 19, 22, 25)**: In Lemma 20's experiment `G_1^*`, the adversary still receives the genuine `com^j` and `decom_{I^j}` from `VOLE.Commit` while only `(u^j, c_1^j, ..., c_{τ-1}^j)` are replaced with uniform strings, whereas the `[BBB+25a]` final hybrid replaces `PRG` outputs with uniform blocks. Because `PRG` (Alg. 8) and `BAVC.LeafCommit` (Alg. 15) encrypt distinct counter blocks under the same key—via Rijndael-192 truncated to 160 bits at `λ = 160`, Rijndael-256 at `λ = 256`, and the BLAKE2s-512 internal block cipher at `λ = 512`—blocks collide with probability `0` under the full-block ciphers in `G_1^*` versus `2^{-λ}` in the uniform hybrid (and with non-uniform collision bias after 192-to-160 truncation). Lemma 20 also copies `[BBB+25a]`'s separate PRP hops `AdvPRP^{BAVC.LeafCommit}[N_0]` and `AdvPRP^{PRG_{ℓ̂}}[1]` even though `BAVC.Commit` (Alg. 11) and `VOLE.BuildVOLE` (Alg. 20) call `PRG` under the same leaf key `sd_{i,j}` (with different tweaks `i + L - 1` vs. `i + 2^{31}`), and both Lemma 20 (phys p. 43 / printed p. 41) and `Game G_6` (phys p. 52 / printed p. 50) reference `N_0` without ever defining it in `sign-28-spec.pdf`.
2. **Delegated QROM soundness flaw and omitted `Cor. 39` factors and `Q_sig` (`I3`; Def. 33, phys p. 50 / printed p. 48; Lemma 37, phys p. 54 / printed p. 52; Cor. 39, phys p. 55 / printed p. 53)**: Section 6.5 delegates passive-prefix RBR soundness (Def. 33) and compressed-oracle extraction to `[BBB+25a]`, inheriting the `Hash_4` Case 1 flaw in FAEST v2's passive-prefix proof. Independently, Corollary 39 (phys p. 55 / printed p. 53) drops the `(τ + 1)` multiplier from `10 Q^3 2^{-2λ}`, drops the constraint-degree factor `d = 4` (and `τ` factor) from `10 Q^2 2^{-λ}`, and defines `Q = Q_0 + Q_1 + Q_{2,0} + Q_{2,1} + Q_{2,2} + Q_{2,3} + Q_4 + 3τ + 19` with no `Q_sig` term—omitting the simulated signer's own random-oracle queries (at least `(τ + 4) Q_sig` from `τ + 1` calls to `Hash_1` plus `Hash_2^1, Hash_2^2, Hash_2^3`, even before counting `Hash_2^0`, `Hash_4`, and grinding retries). Merely restoring `Q >= (τ + 4) Q_sig` into Corollary 39's printed `10 Q^2 2^{-λ}` term already exceeds `1` at `Q_sig = 2^{80}` on `SYDO-160s` (`10 · 18^2 = 3,240 = 2^{11.66}`) and `SYDO-160f` (`10 · 24^2 = 5,760 = 2^{12.49}`).
3. **Unproved `G_9 -> EUF-KO` oracle-programming handwave and missing `2 Q_sig` in `Thm. 38` (`I4`; Thm. 36, phys p. 53 / printed p. 51; Thm. 38, phys pp. 54–55 / printed pp. 52–53)**: Both Theorem 36 and Theorem 38 terminate their hybrid chain at `G_9` and dismiss the programmed-oracle EUF-KO transition without proof, omitting collisions between a forged transcript and programmed signing queries (`Hash_2^0` collisions and `Hash_2^1/Hash_2^2` outputs hitting programmed `Hash_2^2/Hash_2^3` entries). Additionally, Theorem 38 (phys p. 54 / printed p. 52) prints the `3/2 · sqrt(...)` QROM reprogramming terms for `Hash_2^2` and `Hash_2^3` without the factor `2 Q_sig`, which Corollary 39 (phys p. 55 / printed p. 53) silently restores as `3 Q_sig · sqrt(...)`.
4. **Reversed `G_3` inequality and dropped `G_6` multi-hiding PRP terms (`I7`; Thm. 36, phys pp. 51–53 / printed pp. 49–51)**: `Game G_3` (phys p. 52 / printed p. 50) prints a reversed inequality, `Pr[G_3 = 1] <= e^{...} · (Pr[G_1 = 1] + ...)`, instead of bounding `Pr[G_2 = 1]` in terms of `Pr[G_3 = 1]`. Worse, when combining the games on phys p. 53 / printed p. 51, Theorem 36 keeps `G_6`'s ∞-divergence exponent inside `ρ` (which indeed satisfies `ρ <= 2` across all six sets, with exponent at most `3.81 × 10^{-19}` even at `N_0 = N` and `Q_sig = 2^{80}`), but drops `G_6`'s entire additive multi-hiding PRP term `Q_sig τ (⌈log(L)⌉ · AdvPRP^{PRG_{2λ}}[1] + AdvPRP^{BAVC.LeafCommit}[N_0] + AdvPRP^{PRG_{ℓ̂}}[1])`. Restoring `2 Q_sig τ (D + 2)` (with `D = ⌈log_2(L)⌉`, `L = τ N`, and `ρ <= 2`) removes **88.9–91.0 bits in ROM** and **44.5–45.5 bits in QROM** at `Q_sig = 2^{80}` (leaving only `71.1/70.8`, `166.3/166.1`, and `421.2/421.0` bits in ROM across the six sets), and **72.9–75.0 bits in ROM** (`36.4–37.5` bits in QROM) at `Q_sig = 2^{64}`.
5. **Broken QROM unpredictability makes `SYDO-160` vacuous under repaired Lemma 10.52 (`I8`; Lemma 21, phys p. 43 / printed p. 41; Thm. 38 & Cor. 39, phys pp. 54–55 / printed pp. 52–53)**: Lemma 21 gives the stage-2 adversary the full tuple `C = (com, decom, c_1, ..., c_{τ-1}, u, V)`, where `decom` includes `node_0 = root = r` (Alg. 11 lines 2, 11), and Theorem 38 / Corollary 39 import FAEST v2's unproved linear-in-`AdvPRP` QROM unpredictability bound. Replacing it with repaired FAEST v3 Lemma 10.52 (`2 Q_sig · 3 sqrt(D · AdvPRP^{PRG_{2λ}}[1] + AdvPRP^{BAVC.LeafCommit}[1] + 3 sqrt(Q_1)/2^λ + ...)`) makes **`SYDO-160s` and `SYDO-160f` vacuous (`> 1`) at `Q_sig = 2^{80}`**: even with `Q_1 = 1` and `AdvPRP = 0`, the floor is `6 sqrt(3) = 10.392 > 1`; at `t = 1` (`AdvPRP = t^2/2^λ = 1/2^λ`, `Q_1 = 1`), the term evaluates to `6 sqrt(D + 4) = 26.153` (`SYDO-160s`, `D = 15`) and `24.739` (`SYDO-160f`, `D = 13`). Even at `Q_sig = 2^{64}`, counting the signer's own `Hash_1` queries (`Q_1 >= (τ + 1) Q_sig`) keeps `SYDO-160s/f` vacuous (`20.45` and `22.25`). The pre-IV reprogramming escape hatch `3 Q_sig sqrt((t + Q_sig)/2^{n_{iv}})` is likewise vacuous on `SYDO-160` (`n_{iv} = 160`) from `Q_sig >= 2^{52.28}`. On the higher sets at `Q_sig = 2^{80}`, solving `6 Q_sig sqrt((D + 1) t^2 / 2^λ) = 1` reduces provable quantum security to **43.4 / 43.5 bits** (`SYDO-256s/f`, vs. 128-bit target) and **171.3 / 171.5 bits** (`SYDO-512s/f`, vs. 256-bit target).
6. **Uniform `iv` versus `Hash_4(iv_pre)` mismatch (`I11`; Def. 16, phys p. 40 / printed p. 38; Lemmas 20–21, phys pp. 42–43 / printed pp. 40–41; Alg. 2 line 10, phys p. 16 / printed p. 14; Thms. 36 & 38, phys pp. 51–55 / printed pp. 49–53)**: Definition 16 and Lemmas 20–21 sample `iv` uniformly from `{0, 1}^λ`, whereas Algorithm 2 sets `iv <- Hash_4(iv_pre)` and `Game G_2` samples `iv_pre` uniformly without reprogramming `Hash_4` or charging a `Q_4` term (and Algorithm 2 line 12 hashes `iv_pre` into `chall_1` while `Game G_3` on phys p. 51 / printed p. 49 writes `iv`). This proof-level mismatch is distinct from `sign-28-3`, where the shipped implementations omit `Hash_4` altogether.
7. **Degree-4 RBR soundness off-by-one (Lemma 34, phys p. 50 / printed p. 48; Cor. 35, phys p. 51 / printed p. 49; Thm. 25, phys p. 45 / printed p. 43)**: Lemma 34 states RBR soundness error `(d - 1)/2^λ = 3/2^λ` for SYDO's `d = 4` RSD polynomial checks, propagated into Corollary 35 and Theorem 25. A degree-`d` polynomial over `F_{2^λ}` has up to `d` roots (`d/2^λ = 4/2^λ`), consistent with §5.2's `log_2(d) = 2`-bit requirement and `sign-28-1`.

| Parameter set | `λ` | `τ` | `L = τN` | `D` | `G_6` loss `2^64` (ROM / QROM) | `G_6` loss `2^80` (ROM / QROM) | `G_6` rem. ROM `2^80` | Lem. 10.52 `2^80` (`t=1` / q-bits) | Lem. 10.52 `2^64` (`Q_1=(τ+1)Q_sig`) | Cor. 39 `10Q^2/2^λ` `2^80` |
| --- | ---: | ---: | ---: | ---: | :---: | :---: | ---: | :---: | ---: | ---: |
| `SYDO-160s` | 160 | 14 | 28,672 | 15 | 72.89 / 36.45 | 88.89 / 44.45 | 71.11 | **26.15 (>1)** / vacuous | **20.45 (>1)** | **2^11.66 (>1)** |
| `SYDO-160f` | 160 | 20 | 5,120 | 13 | 73.23 / 36.61 | 89.23 / 44.61 | 70.77 | **24.74 (>1)** / vacuous | **22.25 (>1)** | **2^12.49 (>1)** |
| `SYDO-256s` | 256 | 23 | 47,104 | 16 | 73.69 / 36.85 | 89.69 / 44.85 | 166.31 | 9.53e-14 / **43.37** | 8.17e-14 | 2^-83.17 |
| `SYDO-256f` | 256 | 32 | 8,192 | 13 | 73.91 / 36.95 | 89.91 / 44.95 | 166.09 | 8.79e-14 / **43.51** | 8.85e-14 | 2^-82.34 |
| `SYDO-512s` | 512 | 46 | 94,208 | 17 | 74.77 / 37.39 | 90.77 / 45.39 | 421.23 | 2.87e-52 / **171.33** | 2.84e-52 | 2^-337.39 |
| `SYDO-512f` | 512 | 64 | 16,384 | 14 | 75.00 / 37.50 | 91.00 / 45.50 | 421.00 | 2.66e-52 / **171.46** | 3.08e-52 | 2^-336.50 |

This finding has zero overlap with `sign-28-1` through `sign-28-10` (in particular, it is separate from `sign-28-1`'s concrete two-bit grinding shortfall and `sign-28-3`'s implementation omission of `Hash_4`). No new concrete forgery or key-recovery attack is demonstrated from these proof gaps alone.

Fix: Replace the copied FAEST v2 proofs in §6.2–§6.5 with repaired multi-user / QROM reductions (including the multi-hiding `G_6` terms, `Q_sig` in `Q`, `Hash_4` reprogramming, and `d/2^λ = 4/2^λ` RBR soundness), fix the reversed `G_3` inequality and `Thm. 38` missing `2 Q_sig`, and either lower the claimed `Q_sig` bound or widen `λ` and `n_{iv}` for `SYDO-160` so the concrete QROM bounds remain non-vacuous.

### Reproducing

```sh
python3 -B sign-28/reproduce_faest_proof_gaps.py
```

The script parses and cross-checks all six parameter sets directly from both `Reference_Implementation` and `Optimized_Implementation` under `sign-28/Implementations/`, verifies `ρ <= 2`, recomputes every table value (`I7` `G_6` loss, `I8` repaired Lemma 10.52 vacuity and effective quantum bits, pre-IV threshold, Corollary 39 `Q^2` vacuity with `(τ + 4) Q_sig`, and the degree-4 RBR `3/2^λ` vs. `4/2^λ` discrepancy), and asserts all vacuity and loss bounds without reading the specification PDF.
