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
Layer: Side-channel
Affected: All six reference parameter sets (during sig_keygen and sig_sign) and all six optimized parameter sets (during sig_keygen; signing-time compute_witness compiles down to memcpy under hamming_ball)
Discovery: Moderate
Exploitation: Source inspection, shipped -O3 -flto disassembly, and Valgrind Memcheck taint (plus separate Callgrind Ir deltas) establish secret-dependent witness-position and combinadic branches in reference sig_keygen/sig_sign and optimized sig_keygen across all six parameter sets (including sydo_512s/f); no wall-clock timing/cache observation, witness recovery, or forgery is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; keygen combinadic branch analysis and scope correction by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-10-17
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4U6TKMOVLA2QGDAEE63QYQS5B7WTXBGG/)
Follow-up source: [SYDO team's PKC Forum reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FT7C5LXUMI6LLLGRZKDIUQ26A5YH4UGE/); [GitHub issue #523](https://github.com/ngcc-dev/ngcc-harness/issues/523)

The reference signer rederives and checks its public key on every call. `sydo_ref_derive_public_key` expands the long-term `seed_sk` with `sample_x_positions`, which stores each accepted secret position bit by bit. The inlined `set_bit_lsb_first` selects its set or clear operation with `if (bit)` (`src/sydo.c:99–106,116–120,238–293,580–619,700–710`). The six reference copies of this source are byte-identical.

The six optimized copies are also affected, though an audit of the compiled binary corrects the earlier attribution of the optimized path. Previously this report stated that optimized signing calls `sydo_detail::compute_witness<P>(u_extended, sk.witness.data())` (`src/sign.cpp:142`) and branches in `set_bit_lsb_first` at `src/keys.inc:701–716`. In fact, `src/parameters.hpp:194,206,218,230,242,264` sets `elementary_encoding_v = elementary_encoding::hamming_ball` across all six submitted parameter sets (`sydo_{160,256,512}{s,f}`), so `compute_witness` takes the `if constexpr` branch at `src/keys.inc:693–699`, copies `witness_raw` with `memcpy`, and returns; the entire `hamming_sphere` loop at lines `701–724` (including `set_bit_lsb_first` at `:716,:719`, previously cited as `:701–716`) is compiled out completely (`0` instructions in GCC 15.2.0 and Clang 21.1.8 `-O3 -march=native -mtune=native -flto` disassembly, `0` Valgrind errors on isolated `compute_witness` with tainted `witness_raw`, and `0` `keys.inc` taint hits in optimized `sydo_sign_c` in separate audit checks).

The forum post reports six distinct callgrind instruction profiles for six keys, stable when changing only the message or signing randomness. That aggregate experiment does not isolate the secret-bit branch: `sample_x_positions` also has variable XOF rejection, and changing the key necessarily changes the public key because hybrid keys failed the signer's consistency check. The source establishes the secret operand, but no wall-clock or cache observation and no recovery map were demonstrated. The finding therefore records the control-flow defect at Low severity rather than treating the aggregate profile as an attack.

Extended on 2026-12-28: GitHub issue `#523` identifies the live secret-dependent branches in optimized `sydo_keygen` (`src/keygen.cpp:30,34`) across all six byte-identical optimized trees (`src/keys.inc` SHA-256 `79e90545...`, `src/keygen.cpp` `d3df5605...`, `src/sign.cpp` `637be14f...`, `src/parameters.hpp` `3b2d1da4...` in the frozen archive, matching the same lines as the harness copies), including `sydo_512s/f` (which `sign-28-10` leaves clean). During key generation, `sydo_sample_x_positions_from_seed` and `compute_witness_from_x_positions` execute secret-dependent branches in `write_full_subset_bits` (`src/keys.inc:186,188,195`: loop header `:186`, `if (left == 0)` `:188`, `if (take)` `:195`, plus `if ((n - pos) < left)` `:190`), `write_hamming_ball_bits` (`:211`), and `set_bit_lsb_first` (`:86`, function `:83–90`, called via `store_bits_lsb_first` at `:105,:336` and in `write_full_subset_bits` at `:183,:199`), branching directly on every accepted RSD witness position (which 1-to-1 determines 100% of the secret witness `x`), plus the XOF rejection check at `keys.inc:331` (`v >= 0xFFFFFFFC`, rejection probability `4 / 2^32 = 2^-30` per draw, leaking negligible information about accepted positions). All six byte-identical reference `src/sydo.c` files (`149a945f...`) execute the exact same keygen combinadic branches in `sydo_ref_keygen_from_seed` (`src/sydo.c:553,556` -> `write_full_subset_bits` `:162,169`, `write_hamming_ball_bits` `:182`, `set_bit_lsb_first` `:101` [function `:99–106`, called via `store_bits_lsb_first` at `:118,:289` and in `write_full_subset_bits` at `:157,:172`], and XOF rejection `:285`).

Shipped `-O3 -march=native -mtune=native -flto` disassembly of optimized `sydo_160f` confirms conditional jumps in `sydo_keygen` under GCC 15.2.0 at `keys.inc:186`, `:195` (`cmp; jb`), `:211` (`cmp; jb/jae`), and `:331` (`cmp $0xfffffffb; ja`), and under Clang 21.1.8 at `keys.inc:86` (`jne`), `:186/:195` (`jae`), `:211` (`sub; jb`), and `:331`, with `0` instructions for `keys.inc:701–724` under both compilers. Under Valgrind 3.26.0 Memcheck taint (marking only `seed_sk` undefined while keeping `seed_pk` public, `-mavx2 -mno-avx512f -mno-vaes`, `0` errors on all untainted clean controls), separate full-matrix audit runs across all three security levels and both `-O3`/`-O2` builds established: optimized `sydo_keygen` produced `1,002` / `1,593` / `3,549` errors (`160f`/`256f`/`512f`, GCC `-O3`, hitting `keys.inc:195,211,212,229,331,605,615,619`) and `590` / `940` / `1,790` errors (Clang 21 `-O3`/`-O2`, hitting `keys.inc:86` and `:331`, laundering shadow bits before combinadics); note that the GCC `-O3` Valgrind frame at `keys.inc:532` is a false taint on the public row loop counter (`cmp $0xc0e7`/`$0x2493f`), not a secret branch. In those audit runs, isolated `compute_witness_from_x_positions` with tainted `x_positions` hit `keys.inc:195,211,212,229,605,615` under both GCC 15.2.0 `-O3`/`-O2` (`929` errors) and Clang 21.1.8 `-O3`/`-O2` (`914` errors) versus `0` clean, and reference `sydo_ref_keygen_from_seed` (`160f`/`512f`) triggered `590` / `1,790` errors at GCC `-O3` and Clang `-O3`/`-O2`, and `2,705` / `2,825` at GCC `-O2` (directly hitting `sydo.c:169,182,183` combinadics) versus `0` clean. Separate fixed-`seed_pk` Callgrind runs across two `seed_sk` values (repeat delta `0`) further measured `Ir` deltas of `-4 Ir` (GCC) / `-205 Ir` (Clang) on optimized `160f` and `+358 Ir` (GCC) / `+1,154 Ir` (Clang) on optimized `512f`. The registered standalone witness `sign-28/reproduce_keygen_combinadic_branches.sh` does not invoke `callgrind`; on its own fixed inputs it reproduces the `-O3 -flto` `objdump` checks and representative Memcheck taint subset (`936` GCC / `919` Clang `-O3` isolated `160f` combinadics vs `0` on `compute_witness`; `996`/`3,563` GCC `-O3` on optimized `160f`/`512f` and `590` Clang `-O3` on optimized `160f`; `2,704` GCC `-O2` and `590` GCC `-O3` on reference `160f`; all clean controls `0`). Replacing these branches with masked bit operations and fixed-iteration combinadic scans is a local change, keeping severity Low. No wall-clock timing/cache measurement or witness recovery was demonstrated.

Fix: Replace `set_bit_lsb_first`, `write_full_subset_bits`, and `write_hamming_ball_bits` with branchless bit-masked assignments and fixed-iteration combinadic updates in both `Reference_Implementation/src/sydo.c` and `Optimized_Implementation/src/keys.inc`, and avoid re-deriving the public key from `seed_sk` during reference signing.

### Proposed fixes

The team says its development version signs with the stored witness, samples the witness only during key generation, and encodes its bits without secret-dependent branching. It plans to include these changes in a future update. This is recorded without evaluating the revision.

### Reproducing

```sh
python3 sign-28/reproduce_secret_branch.py
sh sign-28/reproduce_keygen_combinadic_branches.sh
```

The Python certificate checks the static source patterns in all six reference `sydo.c` and six optimized `keys.inc`/`sign.cpp` copies (noting that its `compute_witness` lines `:701–716` check corresponds to the dead `hamming_sphere` branch). The shell witness checks all twelve trees in source, verifies via shipped `-O3 -flto` `objdump` (GCC and host Clang) that `keys.inc:701–724` compiles out completely in `sydo_sign` while `sydo_keygen` retains conditional jumps at `keys.inc:186,:195,:211,:331` (and `:86` under Clang), and runs Valgrind Memcheck taint (with untainted clean controls) on isolated optimized `sydo_160f` `compute_witness` (`0` errors) vs `compute_witness_from_x_positions` (GCC and Clang `-O3`), optimized `sydo_160f`/`sydo_512f` keygen (GCC `-O3`, plus Clang `-O3` on `sydo_160f`), and reference `sydo_160f` keygen (GCC `-O2` and `-O3`). It does not invoke `callgrind`; the Callgrind `Ir` deltas and broader 3-level GCC/Clang `-O2`/`-O3` matrix (`256f`, Clang `256f`/`512f`, Reference `512f`/Clang, and `sydo_sign_c` Memcheck check) were established in separate audit runs.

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

## sign-28-12: Unsynchronized cold-start initialization of `rank_table` in reference `triple_rank8` corrupts QuickSilver proofs and produces invalid signatures

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six SYDO Reference_Implementation trees (sydo_160s/f, sydo_256s/f, sydo_512s/f) under concurrent cold-start signing; Optimized_Implementation has no rank_table and is not affected
Discovery: Moderate
Exploitation: Under unsanitized shipped -O3 builds with mutex-serialized DRNG, concurrent cold-start calls observe memset's 0xff (255) sentinel and read cache->t3[255][b] (byte offset 18,762 + b = 3 × 6,110 + 432 + b, +12,652 B past rsd_row_cache_t, landing at row_caches[row + 3] + 432 + b), silently corrupting QuickSilver proofs in unpaced unmodified sydo_ref_qs_prove_rsd (all-0xFF and real Hamming-ball witnesses) and causing unmodified public-API sig_sign (with delay-only scheduling alignment at sydo_ref_uhash_secpar64_key_init; 0/960 unpaced in separate fixed-budget runs) to return rc=0 with invalid signatures rejected by sig_verify; warmed controls and a static const table yield 0 failures, and no forgery, crash, or secret disclosure was observed in tested runs
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #527](https://github.com/ngcc-dev/ngcc-harness/issues/527)

All six `Reference_Implementation` trees (`sydo_{160,256,512}{s,f}`) share byte-identical `src/quicksilver.c` (frozen SHA-256 `fee4555b...`; all line numbers match the issue). `triple_rank8` (`src/quicksilver.c:1122–1142`) lazily initializes a file-static `static uint8_t rank_table[8][8][8]` behind an unsynchronized `static uint8_t initialized = 0`, and first runs `memset(rank_table, 0xff, sizeof(rank_table))` (`:1126`) before filling the `56` valid symmetric triple ranks `0..55` (`:1127–1138`) and setting `initialized = 1` (`:1139`). Shipped `-O3` disassembly confirms that `memset` is emitted before table population (`rep stos` with `-1` under GCC 15.2.0 `-O3`; `call memset@plt` with `0xff, 512` under Clang 21.1.8 `-O3`). Because `memset` actively writes the out-of-range sentinel `0xff` (`255`) into entries another thread may concurrently read—or may already have populated—this is not a benign idempotent same-constant initialization (unlike `aes_te_init` in `src/aes.c:128–140`). None of the six `Optimized_Implementation` trees has a `rank_table` or equivalent mutable static initialization.

Only the prover calls `triple_rank8`, at `src/quicksilver.c:853,858,863,868` inside `emit_membership_constraints_prover`, indexing `cache->t3[triple_rank8(...)][b]`; `sig_verify` never calls `triple_rank8`. Inside `rsd_row_cache_t` (`sizeof(rsd_row_cache_t) = 6,110` B, `offsetof(t3) = 2,442` B, with `t3[56][64]` ending at byte `6,026`), when a racing thread reads `0xff` (`255`), `cache->t3[255][b]` indexes byte offset `2,442 + 255 × 64 + b = 18,762 + b = 3 × 6,110 + 432 + b`, which is `12,736` bytes past `t3[56][64]` and `+12,652` bytes past the end of `rsd_row_cache_t`. Because `sydo_ref_qs_prove_rsd` allocates `row_caches = calloc(params->rsd_w, sizeof(*row_caches))` (`src/quicksilver.c:1554`), index `255` reads inside `row_caches[row + 3] + 432 + b` for `row <= rsd_w - 4` (silently corrupting `coeff4[1]`) and past the heap allocation starting at `row >= rsd_w - 3`. The corrupted `coeff4[1]` term is VOLE-masked and produces an invalid proof/signature that `sig_verify` rejects; no forgery or secret disclosure was observed in tested runs.

While the issue's unsanitized proof of concept used a synthetic reset-loop copy of `triple_rank8`, separate fixed-budget audit verification runs reproduced unsanitized failures directly on unmodified Reference `sydo_160f` code at shipped flags (`-O3 -DNDEBUG -std=c11 -pthread`, no sanitizer, mutex-serialized `get_random_number`, fresh `fork()`'d cold process per trial, GCC 15.2.0):
- **Unpaced unmodified `sydo_ref_qs_prove_rsd`**: `8/300` trials (`11/2,400` proofs) were silently corrupted on an all-`0xFF` witness (`0/400` warmed controls), and `3/400` trials (`5/4,800` proofs) were silently corrupted on a real Hamming-ball witness from `sig_keygen` (`0/600` warmed controls; Clang 21 `-O3` produced `0/2,400` in 300 trials and `sydo_512f` GCC `-O3` produced `0/800` in 100 trials).
- **Unmodified public-API `sig_sign` -> post-join single-threaded `sig_verify`**: unpaced concurrent `sig_sign` observed `0/960` invalid signatures (`120 × 8`) and aligning at `sydo_ref_qs_prove_rsd` observed `0/4,800` (`400 × 12`) due to pre-work desynchronization. Adding a pure delay-only `pthread_barrier_wait` alignment hook at `sydo_ref_uhash_secpar64_key_init` (`qs_hash_init`, called once immediately before `emit_membership_constraints_prover`, with zero changes to SYDO code or memory) produced `1/150` trials (`2/1,200` signatures; and `1/100` trials, `2/800` signatures in an independent run) where `sig_sign` silently returned `rc = 0` with an invalid signature rejected by `sig_verify`, versus `0/30` (`0/240`) warmed controls and `0` crashes.

By contrast, the registered standalone witness `sign-28/reproduce_ref_rank_table_race.sh` uses early-stop `bad_trials` budgets (stopping once `2` corrupted trials occur within up to `400` trials on all-`0xFF` `qs_prove`, `1` within up to `600` on real Hamming-ball `qs_prove`, and `1` within up to `400` on delay-aligned public-API `sig_sign`, alongside fixed-count warmed and `static const` controls) for fast deterministic reproduction rather than repeating the full fixed-budget rate sweeps above.

Secondary ThreadSanitizer runs (`-O2 -g -fsanitize=thread`) confirmed data races on `initialized` (`quicksilver.c:1125` vs `:1139`) and `rank_table` (`:1141` vs `:1132–1134`); AddressSanitizer on Reference SYDO hits pre-existing `sign-28-4` (`universal_hashing_impl.inc:452`) before reaching `triple_rank8`. Because purely single-threaded and warmed calls are unaffected, the ICCS API does not promise thread safety, and no forgery, crash, or key leak was observed in tested runs, severity is Low (matching `kem-17-12`). This finding is distinct from `sign-28-1` through `sign-28-11` and from the unreachable `prg_cache` in `src/primitives.c`.

Fix: Replace the lazily initialized mutable `static uint8_t rank_table[8][8][8]` and `initialized` flag in `src/quicksilver.c:triple_rank8` with a compile-time `static const uint8_t rank_table[8][8][8]` table.

### Reproducing

```sh
sh sign-28/reproduce_ref_rank_table_race.sh
```

The script checks `src/quicksilver.c` across all six Reference trees and confirms no `rank_table` exists in the six Optimized trees, verifies the shipped `-O3` `0xff` `memset` in `quicksilver.o`, builds unmodified and `static const`-patched `Reference_Implementation/sydo_160f` (`-O3 -DNDEBUG -std=c11 -pthread`, no sanitizer, mutex-serialized `get_random_number`), and uses early-stop `bad_trials` budgets to reproduce corrupted proofs in unpaced `sydo_ref_qs_prove_rsd` (all-`0xFF` and real Hamming-ball witnesses) plus silent `rc = 0` invalid signatures rejected by `sig_verify` in delay-aligned public-API `sig_sign`, against `0`-failure warmed and `static const` controls (plus a secondary ThreadSanitizer check when available). The fixed-budget rate counts cited above (`8/300`, `3/400`, `0/960`, `0/4,800`, `1/150`, `1/100`, Clang `0/2,400`, `sydo_512f` `0/800`) come from separate fixed-budget audit verification runs.

## sign-28-13: Reference binary-field multiplication and VOLE universal hashing perform secret-nibble 1,152-byte table lookups and branches

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All six SYDO `Reference_Implementation` trees (`sydo_{160,256,512}{s,f}`, `src/field.c` and `src/universal_hashing_impl.inc`); `0 / 6` `Optimized_Implementation` C++ trees (which use constant-time `PCLMULQDQ` carry-less multiplication)
Discovery: Trivial
Exploitation: Secret-nibble conditional branches (`if (v != 0u)`), 72-byte-stride lookups into 1,152-byte stack tables `uint64_t table[16][9]` (`18` aggregate 64-byte line-equivalents by `ceil(bytes/64)`, or up to `19` physical lines touched depending on alignment), and bit-skip reduction branches execute on secret QuickSilver witness/VOLE operands in Reference signing across GCC and Clang `-O2`/`-O3`; no physical timing/cache measurement or key recovery is demonstrated, and all six Optimized trees already supply a constant-time `PCLMULQDQ` implementation
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #603](https://github.com/ngcc-dev/ngcc-harness/issues/603)

All six `Reference_Implementation` trees (`sydo_{160,256,512}{s,f}`, including `sydo_512{s,f}` which are unaffected by `sign-28-10`'s AES T-table finding) share byte-identical `src/field.c` (SHA-256 prefix `b2c5208921554782`) and `src/universal_hashing_impl.inc` (`ab8924627b0b9b91`). Their binary-field multiplication and universal-hashing routines allocate a `1,152`-byte stack lookup table `uint64_t table[16][9]` (`18` aggregate 64-byte line-equivalents by `ceil(1152/64)`; the full table can touch `19` physical lines when its base is not 64-byte aligned, and a 72-byte lookup can itself straddle a line), branch on every 4-bit nibble `if (v != 0u)`, and load `table[v]` at 72-byte stride, alongside per-bit branches during carry-less multiplication and modular reduction. These are layout bounds, not measured physical footprints:

1. **QuickSilver secret field multiplications (`src/field.c:84–127, 160` and `src/universal_hashing_impl.inc:367–394`).** `field_mul_wide_words` (`src/field.c:84–104`), called by `sydo_ref_field_mul` and `sydo_ref_field_muladd_wide` (`sydo_ref_uhash_secpar_update`) during QuickSilver constraint folding, extracts 4-bit nibbles `v = get_nibble_words(b_words, n)` from secret witness/VOLE-masked terms, branches on `if (v != 0u)` (`:99`), and indexes `table[v]`. Subsequent reduction in `has_high_bits` / `field_reduce_words` (`field.c:106–127, 160`) branches on nonzero high words and bits (`sydo_{160,256}`).
2. **VOLE consistency check on secret `u` (`src/universal_hashing_impl.inc:111–155, 188, 325–359`).** `field_mul_wide_words_local` (`:111–132`, called by `sydo_ref_vole_hash` inside `sydo_ref_vole_check_sender` at `src/vole_check.c:77`) performs the same `1,152`-byte `table[v]` nibble lookup and `if (v != 0u)` branch on secret VOLE column `u`, while `gf64_mul_wide_low` (`:325–339`) and `gf64_reduce` (`:349–359`) branch per secret bit (`if (((b >> bit) & 1u) != 0u)` and `if (!sydo_ref_get_bit(tmp, bit))`).
3. **Public-value distinction on `sydo_ref_uhash_secpar64_update` (`src/universal_hashing_impl.inc:404–443`).** Issue #603 also lists `sydo_ref_uhash_secpar64_update` as a secret-indexed table lookup. Applying the public-value rule, while `table[16][9]` holds secret `state_words`, the nibble `v = (key->key >> (4u * n)) & 0x0fu` tested by `if (v != 0u)` (`:427`) and used to index `table[v]` (`:428`) derives from Fiat–Shamir challenge `chal2`, which is **public** in every emitted signature (`0` secret-indexed `Use of uninitialised value` errors under Valgrind when `state` and `input` are tainted and `key64` is public). However, line `:432` immediately calls `field_reduce_words_local(product, product_words, ...)` with `product_words = words + 2u <= 10 < 17`, which falls through to `has_high_bits_local` (`:134–155`) and branches on the secret high bits of `state * key64` even at `sydo_512s/f`.

By contrast, **all six `Optimized_Implementation` C++ trees (`0 / 6` affected)** implement binary-field multiplication and universal hashing via hardware carry-less multiplication (`_mm_clmulepi64_si128` / `vpclmulqdq` in `src/avx2/block_impl.hpp`, `src/avx2/polynomials_impl.hpp`, and `src/universal_hash.hpp`) with zero lookup tables and zero secret-dependent branches. Disassembly confirms nibble masking and branches in Reference `field.o` and `universal_hashing.o` across GCC 15.2.0 and Clang 21.1.8 (`-O2`, `-O3`) versus `463` `vpclmul`/`pclmul` instructions in Optimized `sydo_160f`. Under Valgrind 3.26.0 Memcheck, Reference `sydo_512s` reports `0` clean errors versus `12,880` (GCC `-O3`) / `7,120` (Clang `-O3`) errors on isolated `sydo_ref_field_mul` and `1,371,593` / `1,368,077` errors on `sydo_ref_vole_check_sender` (plus `0` table-index errors and `1` reduction-branch error on `sydo_ref_uhash_secpar64_update` with public `chal2`), whereas Optimized `sydo_160f` (`g++` and `clang++` `-O3`) with `u`, `v`, and `u_extended` fully tainted across `sydo_vole_check_sender` and QuickSilver reports **`0` errors from `0` contexts**. Because Optimized already supplies a constant-time `PCLMULQDQ` path across all six parameter sets and portable masked bit-serial / bitsliced GF multiplication in Reference is local, severity is Low (matching `sign-28-6` and `sign-28-10`).

Fix: Replace the `table[16][9]` nibble lookup, `if (v != 0u)` branches, bit-skip `gf64_*` loops, and `has_high_bits*` reduction loops in Reference `src/field.c` and `src/universal_hashing_impl.inc` with branchless masked bit-serial multiplication and fixed-word branchless modular reduction (or use the constant-time `PCLMULQDQ` path already provided in `Optimized_Implementation`).

### Reproducing

```sh
sh sign-28/reproduce_ref_field_uhash_table_branch.sh
```

The standalone shell witness audits `src/field.c` and `src/universal_hashing_impl.inc` across all six Reference trees and `PCLMULQDQ` usage across all six Optimized trees, checks `objdump -d` on Reference `sydo_512s` (`field.o`, `universal_hashing.o`) and Optimized `vpclmul`/`pclmul` emission, and runs Valgrind Memcheck on Reference `sydo_512s` (`sydo_ref_field_mul`, `sydo_ref_vole_check_sender`, and the public-`chal2` `sydo_ref_uhash_secpar64_update` control) alongside the `0`-error Optimized `sydo_160f` (`g++` and host `clang++` `-O3`) negative control. It takes about 12 seconds.

## sign-28-14: Reference QuickSilver prover branches directly on raw secret RSD witness bits across 29 `if (cache->...)` sites

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All six SYDO `Reference_Implementation` trees (`sydo_{160,256,512}{s,f}`, `src/quicksilver.c`); `0 / 6` `Optimized_Implementation` C++ trees (which use branchless SIMD `poly1` masks)
Discovery: Trivial
Exploitation: `16 + 13 = 29` source-level conditional branches in Reference `src/quicksilver.c` execute directly on raw unmasked long-term RSD witness bits (`cache->a0`, `cache->a1`, `cache->u2`, `cache->u3`) during every `sig_sign` call across GCC and Clang `-O2`/`-O3`; downgraded from issue #622's Medium to Low because all six Optimized trees already supply a verified `0`-Valgrind-error constant-time masked QuickSilver prover and replacing the 29 `if` sites in Reference `quicksilver.c` with byte masks is a local single-file fix
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) for the prior quicksilver.c:810–923 witness-branch triage in sign-28/constant_time.md; Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University for adding add_folded_ip_direct_prover and the GCC/Clang Valgrind reproduction
Date: 2027-01-01
Original source: [GitHub issue #622](https://github.com/ngcc-dev/ngcc-harness/issues/622)

All six `Reference_Implementation` trees (`sydo_{160,256,512}{s,f}`) share byte-identical `src/quicksilver.c` (SHA-256 prefix `fee4555b066747d5`). Inside `sydo_ref_qs_prove_rsd` (invoked on every `sig_sign` call), `build_row_cache_prover` (`src/quicksilver.c:755–779`) populates `cache->a0[0..1]`, `cache->a1[0..7]`, pairwise products `cache->u2[0..27]`, and triple products `cache->u3[0..55]` directly from the raw unmasked long-term RSD witness bits `witness_ext`. Two QuickSilver prover routines then branch directly on those secret witness bits:

1. **`emit_membership_constraints_prover` (`src/quicksilver.c:810–923`, 16 `if` sites)**: lines `:830, 833` test `if (cache->a0[0])` and `if (cache->a0[1])`, lines `:851, 856, 861, 866` test `if (cache->a1[...])`, lines `:872, 877, 882, 887, 892, 897` test `if (cache->a1[...] & cache->a1[...])`, and lines `:903, 906, 911, 916` test 3-way conjunctions `if (cache->a1[...] & cache->a1[...] & cache->a1[...])` before copying or XORing MAC terms into `coeff2` / `coeff4`.
2. **`add_folded_ip_direct_prover` (`src/quicksilver.c:1190–1330`, 13 `if` sites)**: lines `:1196, 1215, 1218, 1263, 1266, 1269` test `if (cache->a1[...])`, lines `:1221, 1272, 1275, 1278` test `if (cache->u2[...])`, line `:1281` tests `if (cache->u3[t])`, and lines `:1314, 1317` test `if (cache->a0[i])` before accumulating folded parity-check coefficients.

Line-mapped disassembly (`objdump -d -l` on Reference `sydo_160f` `quicksilver.o`) confirms `test`/`cmp` + `je`/`jne` conditional jumps at **all `16 / 16` membership lines and all `13 / 13` folded inner-product lines** across all four compiler/flag builds (`gcc` 15.2.0 `-O2`: `76 + 38` `jcc`; `gcc -O3`: `87 + 46` `jcc`; Clang 21.1.8 `-O2`: `18 + 20` `jcc`; Clang `-O3`: `18 + 31` `jcc`). Under Valgrind 3.26.0 Memcheck on `sydo_ref_qs_prove_rsd` (`sydo_160f`, tainting only the RSD witness prefix of `witness_ext` while leaving VOLE masks, MACs, `pk`, and `challenge` defined), untainted controls report `0` errors versus `57` (GCC `-O3`) and `47` (Clang `-O3`) top-frame conditional-jump contexts inside `quicksilver.c`.

**Severity downgrade (`Medium` -> `Low`):** All six `Optimized_Implementation` C++ trees (`0 / 6` affected) already implement constant-time masked QuickSilver proving (`src/quicksilver.hpp` and `src/sd_owf_proof.inc`), expanding witness bits into `0x00`/`0xFF` `poly1` masks (`poly1_to_bit_mask`) and accumulating all membership and folded inner-product terms branchlessly via `add_mul_poly1_mask_polysecpar` and `sydo_owf_fold_stage_prover_ct` (`_mm_and_si128` + `_mm_xor_si128`); tainting `u_extended` and `macs_extended` in Optimized `sydo_160f` under both `g++` `-O3` and `clang++` `-O3` produces **`0` Valgrind errors from `0` contexts**. Moreover, replacing all 29 `if (cache->...)` copy/XOR sites in Reference `src/quicksilver.c` with a 6-line `-(uint8_t)(bit & 1u)` masked XOR helper (protected by a compiler value barrier) reduces top-frame `quicksilver_ct.c` Valgrind hits to `0` while producing byte-identical proofs. Because an existing constant-time Optimized path is already shipped, Reference admits a local single-file mask fix, SYDO makes no constant-time specification claim, and no physical timing measurement or key recovery is demonstrated, severity is **Low** (parallel to `sign-28-6`, `sign-28-10`, and `sign-28-13`).

Fix: Replace all 29 `if (cache->...)` conditional `memcpy` / XOR blocks in `emit_membership_constraints_prover` (`src/quicksilver.c:830–916`) and `add_folded_ip_direct_prover` (`src/quicksilver.c:1196–1317`) across the six Reference trees with branchless `0x00`/`0xFF` byte-masked XORs protected by a compiler value barrier (matching `Optimized_Implementation`).

### Reproducing

```sh
sh sign-28/reproduce_ref_quicksilver_witness_branch.sh
```

The standalone shell witness audits all 29 `if (cache->...)` lines across all six Reference `src/quicksilver.c` files and SIMD `poly1` masking across all six Optimized trees, verifies `16 / 16` membership and `13 / 13` folded-IP branch lines in `objdump -d -l` under GCC and host x86-64 Clang (`-O2`, `-O3`), and runs Valgrind Memcheck on Reference `sydo_160f` `sydo_ref_qs_prove_rsd` (`clean=0`, `gcc=57` and `clang=47` top-frame `quicksilver.c` contexts vs `0` on the byte-masked control with byte-identical proof output) and Optimized `sydo_160f` (`g++=0`, `clang++=0`). It takes about 9–14 seconds.
