<!-- synchronized report: kem-07/report.md -->
Candidate: BRQC
Family: Code-based (rank metric)
Archive: [BRQC.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/BRQC.zip) (SHA-256: `2c76bdd4e4df7829bf22fa4949a3c744b9af692425f6f2e5fae5317d41e366ae`)

## kem-07-1: The decoder address trace gives a candidate-specific key-recovery route

Severity: High
Status: Lead
Layer: Side-channel
Affected: Reference implementations, all three parameter sets
Discovery: Non-trivial
Exploitation: Full scaled key recovery from an address-trace oracle; formal-parameter costs are modeled, not executed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; recovery extension by Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-23
Follow-up source: [Sun Shuzhou's PKC Forum post of 2026-10-04](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5ZU7YRLNCOLVVV3RHDBKQFSDETQVTTRY/)

BRQC decryption computes `v-u*y` using private `y` and the public ciphertext (`src/brqc.c:277-288`). The Gabidulin decoder chooses pivot `next` from discrepancies in that word, then uses `next` as the load/store index of `u0` and `u1` (`src/gabidulin.c:185-201`). The address trace is therefore a rank oracle on a secret-key-dependent word. The final KEM ciphertext comparison is masked, but it executes after this leakage.

Further extension to the original analysis: Sun derives secret-support intersection dimensions from chosen ciphertexts and uses them to recover `E_y`; guessing the remaining `x` support then completes the key. The complete chain recovered 3/3 keys on a scaled BRQC instance, with wrong-support, wrong-key, and ciphertext-bit controls. At the submitted dimensions, the modeled adaptive-query costs are about `2^71.4`, `2^86.6`, and `2^119.8`, below the claimed 181-, 295-, and 566-bit classical strengths.

The formal-parameter figures are accounting rather than completed experiments, the complete run changes the field size and dominant index, and no physical cache or wall-clock channel is shown. The stable source-level oracle plus this candidate-specific recovery chain warrants High / Lead. The specification makes an explicit no-leakage claim (physical p. 16), but the side-channel policy reserves Critical for end-to-end recovery at the affected parameters.

Constant-time fix (local-to-moderate; High consequence floor): scan all positions and select `u0[next]` and `u1[next]` with masks. The decoder already computes the pivot and swap masks without branches. The candidate-specific recovery route keeps the classification at High regardless of that remediation cost.

### Reproducing

Inspect `src/kem.c:214`, `src/brqc.c:277-288`, and `src/gabidulin.c:185-201` under `Implementations/Reference_Implementation/BRQC-128/`; the same pivot code is present in BRQC-256/512. See `constant_time.md` for the source trace. The recovery extension has no public reproducer and remains a Lead.

## kem-07-2: Ignored padding bits make ciphertexts malleable without changing the key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: BRQC-128, BRQC-256, and BRQC-512 reference and optimized implementations (the optimized trees by source)
Discovery: Trivial
Exploitation: One decapsulation query on a byte-distinct copy of the challenge ciphertext
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §6](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

The `u` and `v` encodings end with 7, 5, or 1 unused bits per vector, which `rbc_vec_from_string` ignores (`rbc_vec.c:789-809`). Decapsulation compares the re-serialized decoded vectors rather than the received bytes (`kem.c:241-252`), and the key hashes those re-serialized vectors (`kem.c:265-266`). Changing any padding bit yields a different ciphertext with the same key. The submission claims IND-CCA2 security, which is trivially violated.

The specification's Algorithm 9 (§3.4) compares the received `(u, v)` with the re-encryption as algebraic values; it defines no byte parser or rule for accepting alternative wire encodings. The submitted byte parser discards the padding bits before the check, so the implementation never compares the original ciphertext bytes.

Extended on 2026-10-17: the optimized implementations of BRQC-128, BRQC-256, and BRQC-512 use the same parser and comparison. In `Implementations/Optimized_Implementation/BRQC-{128,256,512}/src/`, `kem.c` and `rbc-*/rbc_vec.c` are byte-identical to the reference files (`cmp`). The only other differences are the carry-less multiplication and squaring code in `rbc_elt.c` and the matching element-size macros in the `rbc_*.h` headers. `rbc_vec_from_string` and the helpers it calls (`rbc_elt_set_coefficient_vartime` and the zeroing routines) are unchanged. In BRQC-256 the optimized tree stores each field element in four 64-bit words instead of three (`RBC_163_ELT_SIZE`). The parser still copies the same bytes and sets the same coefficient bits, so it ignores the same padding bits. The optimized builds were checked by source only and were not run.

### Reproducing

```sh
python3 kem-07/reproduce_padding_alias.py
```

## kem-07-3: Secret-key expansion depends on the external DRBG

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BRQC-128, -256 and -512 reference implementations
Discovery: Trivial
Exploitation: A serialized secret key changes meaning if the external RBG implementation changes; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

BRQC stores a seed and reconstructs its secret supports and polynomials by resetting a local `random_source` from that seed (`parsing.c:56–89`). `random_source_seed_with_len` directly calls the external `init_random_number` (`lib/random_source/random_source.c:27–32`). Correct decapsulation therefore depends on the particular ICCS DRBG stream, although this operation is deterministic key expansion rather than fresh randomness.

The archived implementation is internally consistent. The Low impact is key-format and implementation interoperability; the expansion should use a scheme-defined XOF.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-07-3
```

## kem-07-4: Short ciphertexts and public keys reach BRQC's fixed-size parsing

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BRQC-128, -256 and -512 reference and optimized decapsulation and encapsulation
Discovery: Trivial
Exploitation: A caller-supplied short ciphertext or public-key buffer causes an out-of-bounds read; no disclosure or key recovery is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; encapsulation extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BJDASBVXJPRXRQFJCXGSNASJJ32MQ5XI/)
Follow-up source: [BRQC team's 2026-10-07 UTC response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5MLFK3CWBXOOL44LXIKN47FTBXK2MORV/); [GitHub issue #215](https://github.com/ngcc-dev/ngcc-harness/issues/215)

All six `kem_dec` wrappers discard `ct_len_bytes` and pass `ct` to `brqc_decaps`. Its parser reads two fixed-length vectors and the salt at fixed offsets (`src/parsing.c:166–169`), so an actually short buffer is read beyond its allocation. The forum post reports an AddressSanitizer over-read on reference BRQC-128; our certificate checks the same source path in all six trees. Full-length malformed ciphertexts did not crash in the reported tests. No secret disclosure or cryptographic break is demonstrated. The post also points out a negative-degree initialization and an incorrect allocation-result check in the bundled `rbc` library, but establishes no triggering input or memory harm for either; those source-review notes are not classified as separate vulnerabilities here.

The BRQC team acknowledges the missing ciphertext-length validation and the two source-level robustness concerns in its [response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5MLFK3CWBXOOL44LXIKN47FTBXK2MORV/).

Extended on 2026-12-12: all six `kem_enc` wrappers also discard `pk_len_bytes` (`KEM_BRQC-128.c:50`). `brqc_encaps` copies `BRQC_PUBLIC_KEY_BYTES` of the key into the G and H inputs (`src/kem.c:124`, `:136`) and parses it at fixed offsets (`src/parsing.c:122–129`). A public key one byte short, in a heap buffer of exactly the declared length, gives an AddressSanitizer heap-buffer-overflow read of the full key length at `src/kem.c:124` in all six trees, and `kem_enc` returns 0. Full-length keys encapsulate and decapsulate cleanly to equal keys.

### Proposed fixes

The team plans to validate ciphertext lengths, handle negative degree differences, correct the allocation-result check, and review loop bounds and error handling in a future reference-implementation update. This records its proposal without evaluating it.

### Reproducing

```sh
python3 kem-07/reproduce_short_ciphertext.py
sh kem-07/reproduce_short_public_key.sh
```

This source certificate checks the missing length guard and fixed-offset reads; it does not rerun the forum's sanitizer test. The shell script builds the six trees with recoverable AddressSanitizer and requires the public-key over-read and clean full-length round trips; it takes about 30 seconds.

## kem-07-5: Failed hash or seeding allocations give zero coins and public-derived keys

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All three BRQC parameter sets, reference and optimized implementations
Discovery: Moderate
Exploitation: If one helper allocation fails, encapsulation returns success under coins an attacker can compute, or key generation returns a key whose secret is computable from public data; the shared secret follows from the public key and ciphertext; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; zero-state consequences and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/H7VP2CMOT5FZWWUUHU62HGUOT53676NL/)

Encapsulation zero-initialises `theta` and derives it with `pseudohash` without checking the status (`src/kem.c:95,126`). The coin expander is then seeded through `random_source_seed_with_len`, which drops the status of `init_random_number` (`lib/random_source/random_source.c:30`, called at `src/brqc.c:171`). Key generation seeds its secret-key expander through the same function (`src/brqc.c:63`). The contest helpers return an error without writing their output when an internal allocation fails. `theta` then stays zero, or the expander runs from its all-zero initial state, and `kem_enc` or `kem_keygen` returns 0.

In all six trees the witness fails one of these allocations. With the theta hash or the coin seeding failing, an attacker who holds only the public key and the ciphertext runs the public encryptor with the zero-state coins, confirms the result against the ciphertext, decodes the message and computes the returned shared secret. With the secret-key seeding failing, the attacker reproduces the zero-state secret, checks it against the public key and decrypts honest encapsulations. Unfaulted controls fail every check.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-07/reproduce_zero_coins.sh
```

The witness wraps `malloc` to fail exactly the targeted allocation and runs each case with an unfaulted control.

## kem-07-6: A ciphertext computed from the public key drives the BRQC decoder out of bounds

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BRQC-128, -256 and -512, reference and optimized trees
Discovery: Moderate
Exploitation: One full-length ciphertext computed from the public key terminates the decapsulating process; heap reads and writes past an allocation precede the fault, with no effect beyond termination demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-04
Original source: [GitHub issue #72](https://github.com/ngcc-dev/ngcc-harness/issues/72)

The decoder ends with `rbc_qpoly_left_div2(qtmp3, qtmp2, qtmp1, V1_result, t, gc.k)` (`src/gabidulin.c:272`). That routine starts a signed step counter at `k − 1` whatever the divisor's degree (`src/qpoly.c:579`), and loops while the remainder's degree is at least the divisor's (`:580`). It passes the counter to `rbc_qpoly_mul2` as the unsigned bound `p2_degree` (`:595`), which indexes `p2->values[j]` and `o->values[j]` up to that bound without checking the allocations (`:457–465`). The specification's decoder returns ⊥ when the quotient fails its degree check (physical p. 12, Algorithm 1, steps 4–8), but the code has no failure exit.

A sender who knows only `pk` sets `u = 0` and a zero salt, so the decoder input `v − u·y` is `v` for every secret key. Let `A` be the annihilator of `g[0..k−1]`. The sender sets `v[j] = 0` for `j < k` and `v[j] = c·A(g[j])` otherwise, for any nonzero `c`. The first interpolation step clears every later discrepancy, so `V1_result` stays the constant `c⁻¹`, and `A`, of degree `k`, is divided by a constant. Each quotient term has degree `k`, `rbc_qpoly_mul2` truncates it at `k − 1`, and the remainder never shrinks. After `k` steps the counter wraps to `2^32 − 1`.

GCC and Clang builds of all six trees with the Makefile flags die with SIGSEGV. AddressSanitizer reports heap-buffer-overflow reads and writes at `qpoly.c:464`, just past the 976-byte buffer allocated at `qpoly.c:567` (BRQC-128). Honest ciphertexts decapsulate normally, and 0 of 20 random full-length BRQC-128 ciphertexts crashed. `c = 1` crashes too, so the in-place `rbc_elt_inv` call at `qpoly.c:577`, which gives a wrong inverse for every element other than 0 and 1, plays no part.

Fix: Stop the division when the counter is exhausted or the remainder does not shrink, return a decoding failure into the implicit-rejection path, and call `rbc_elt_inv` with distinct arguments.

### Reproducing

```sh
sh kem-07/reproduce_decoder_crash.sh
```

The witness builds each tree with its Makefile flags and checks an honest round trip. It then decapsulates the public-key-derived ciphertext in a child process and requires a fatal signal. A copy of `qpoly.c` whose loop also stops at a negative counter must return normally. It takes about 40 seconds.

## kem-07-7: An unlocked reference count lets concurrent KEM calls free the quotient-ring modulus under each other

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six BRQC reference and optimized implementations (`src/rbc-*/rbc_qre.c`); run for BRQC-128 reference and optimized
Discovery: Trivial
Exploitation: Two threads of one process making KEM calls at once crash the process or make the library call `exit(1)`; every call that completed returned the correct result
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #148](https://github.com/ngcc-dev/ngcc-harness/issues/148)

The quotient-ring modulus and its inverse table are file-scope globals with a plain `static int` reference count (`src/rbc-127/rbc_qre.c:10–13`). `rbc_qre_init_modulus` allocates and fills them when the count is 0 and increments it (`:24–36`); `rbc_qre_clear_modulus` decrements it and frees both when it reaches 0 (`:45–52`). `kem_keygen`, `kem_enc` and `kem_dec` call init on entry and clear on exit (`src/kem.c:47/68,109/154,198/288`), and the `brqc.c` functions they call do so again (`src/brqc.c:46/121,155/235,264/303`). Nothing locks the count, so one call can free or rebuild the modulus while another uses it. A lost update can also leave the count at 0 during a call, and `rbc_qre_mul` or `rbc_qre_inv` then prints "Call to rbc_qre_mul with uninitialized modulus" and calls `exit(1)` (`:344–347,364–367`). The ICCS API does not promise thread safety.

We built BRQC-128 with the Makefile flags (reference `-O2`, optimized `-O3 … -flto`), serialised the ICCS DRBG, and gave each of two threads its own key pair and ciphertext. With both threads decapsulating 100 times at once, 3 of 10 reference processes died of SIGSEGV, and 9 of 10 optimized processes exited through the library's `exit(1)` (one more aborted). Concurrent `kem_enc` ended all 10 reference processes, and concurrent `kem_keygen` 7 of 10. The same calls one after another in one thread, or under a caller-side mutex, never failed (2,000 correct decapsulations per control).

No completed call returned a wrong key, and nothing was exposed.

Fix: Build the modulus once (a constant table or `pthread_once`) instead of per call, and return an error instead of calling `exit(1)`.

### Reproducing

```sh
sh kem-07/reproduce_concurrent_modulus.sh
NGCC_LONG=1 sh kem-07/reproduce_concurrent_modulus.sh
```

The script checks the reference count in all six trees and builds BRQC-128 reference and optimized with the Makefile flags and the ICCS DRBG serialised. For `kem_dec` and `kem_enc`, a one-thread control must be correct and exit normally, and four two-thread processes must die or exit. It takes about a minute; `NGCC_LONG=1` uses ten processes and adds `kem_keygen` (about 2 minutes).

## kem-07-8: Clang compiles `rbc_elt_ur_mul` single-bit masking into secret-bit conditional branches across reference BRQC trees

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BRQC-128, BRQC-256 and BRQC-512 Reference_Implementation builds under Clang 21.1.8 (`-O3` affects all three reference trees; `-O2` affects odd-limb BRQC-128 and BRQC-512 while 4-limb BRQC-256 stays SSE2-masked at `-O2`); GCC 15.2 (`-O2`/`-O3`) and all three Optimized_Implementation PCLMUL trees are unaffected
Discovery: Moderate
Exploitation: Local branch traces on individual bits of a secret first operand (`e1`) inside `rbc_elt_ur_mul`; isolated tests cover the affected Reference trees and a wrapper-limited BRQC-128 decapsulation run confirms a secret-tainted `e1` path at Clang `-O2`, but public-first `rbc_qre_mul` calls are not evidence and no keygen/encapsulation, physical timing, or key-recovery claim is made
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #560](https://github.com/ngcc-dev/ngcc-harness/issues/560)

Both `kem-07-spec.pdf` §5 (physical p. 16, `kem-07-spec.md:586`) and §8 (`kem-07-spec.md:1066`) explicitly claim that both the reference and optimized implementations are constant-time and free of secret-dependent conditional branches. In all three reference trees (`Reference_Implementation/BRQC-{128,256,512}/src/rbc-{127,163,229}/rbc_elt.c`: lines `410–439`, `420–449`, and `422–451`), schoolbook binary-field multiplication `rbc_elt_ur_mul(o, e1, e2)` computes `uint64_t multiplier = (e1[offset] >> shift) & 0x1; o[j+offset] ^= multiplier * shifts[shift][j];`.

The secret-`e1` claim is call-site-specific. In the audited BRQC-128 `brqc.c` calls, key generation uses `rbc_qre_mul(s, h, y)`, encapsulation uses `rbc_qre_mul(u, h, r2)` and `rbc_qre_mul(tmp, s, r2)`, and decryption uses `rbc_qre_mul(tmp, u, y)`. The first polynomial (`h`, `s`, or public ciphertext `u`) is public and flows through `rbc_poly_mulmod_sparse` / `rbc_kar_mul` to the `e1` side; these calls therefore do not themselves establish secret-`e1` leakage even when the second operand is secret. Other decoder/inversion call sites require individual attribution, and the registered end-to-end witness does not print source-call-site labels.

Disassembly (`objdump -d`) across all six submitted trees shows:
- **Clang 21.1.8 `-O3` (all `3 / 3` Reference trees):** hoists `test $0x1,%dl; je` around the inner XOR loop in `BRQC-128`, `BRQC-256`, and `BRQC-512`, branching on every bit of `e1`.
- **Clang 21.1.8 `-O2` (`2 / 3` Reference trees):** SSE2-vectorizes pairs of 64-bit limbs and lowers the odd scalar tail limb to `bt %r9,%r8; jb` on 3-limb `BRQC-128` (`rbc-127`) and 5-limb `BRQC-512` (`rbc-229`), whereas even 4-limb `BRQC-256` (`rbc-163`, `RBC_163_ELT_SIZE + 1 = 4`) vectorizes both limb pairs branchlessly (`pslld`/`psrad`/`pand`/`pxor`, `0` branches at `-O2`, branching at `-O3`).
- **GCC 15.2.0 (`-O2` and `-O3`) and all `3 / 3` Optimized trees:** GCC emits branchless `neg; and; xor`, and `Optimized_Implementation/BRQC-{128,256,512}` uses `_mm_clmulepi64_si128` (`vpclmullqlqdq`) with `0` secret-bit branches under both compilers.

Valgrind 3.26 Memcheck confirms `0` errors on untainted controls and isolated secret-`e1` conditional-jump contexts matching the limb-parity split (`BRQC-128`: Clang `-O2`/`-O3` one each; `BRQC-256`: Clang `-O2` = `0`, `-O3` = one; `BRQC-512`: Clang `-O2`/`-O3` one each; GCC `-O2` = `0`). The registered wrapper-limited public BRQC-128 `kem_dec` run at Clang `-O2`, with `sk_seed` tainted, reports `18` `rbc_elt_ur_mul` contexts against `0` under GCC `-O2` and `0` in the mask-barrier-patched Clang control. This establishes a secret-tainted-`e1` path in that tested decapsulation, but does not attribute the contexts to individual source call sites or test key generation, encapsulation, or public `-O3` decapsulation. The earlier `30`-context / `~9.07M`-hit unwrapped-run and `26`-context public-`-O3` figures are withdrawn because they are not produced by the registered witness. Distinct from `kem-07-1`; the local fix and absence of a demonstrated physical attack support Low.

Fix: Replace `multiplier * shifts[shift][j]` in `rbc_elt_ur_mul` (`src/rbc-{127,163,229}/rbc_elt.c`) with `uint64_t mask = -multiplier;` guarded by a compiler optimization barrier before `mask & shifts[shift][j]`.

### Reproducing

```sh
sh kem-07/reproduce_clang_rbc_ur_mul_branch.sh
```

The standalone witness checks `rbc_elt_ur_mul` across all three Reference trees and `_mm_clmulepi64_si128` across all three Optimized trees (plus `kem-07-spec.md` when present), verifies `objdump -d` across all six trees (`-O3` `3/3` and `-O2` `2/3` with 4-limb `BRQC-256` clean at `-O2`), and runs isolated secret-`e1` Valgrind tests across BRQC-128/256/512. Public decapsulation Memcheck is limited to a wrapper-limited BRQC-128 Reference run at Clang `-O2` against clean, GCC `-O2`, and patched controls; it does not attribute source call sites or claim all-API/all-tree runtime coverage.

## kem-07-9: Decapsulation re-expands the static secret-key seed through variable-time rbc_vec_set_random_from_support, leaking extra SM3-DRBG refill timing

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: BRQC-128, BRQC-256 and BRQC-512; all six Reference_Implementation and Optimized_Implementation trees (Reference/Optimized copies are byte-identical within each parameter set; `src/parsing.c`, `src/brqc.c`, and `src/kem.c` are also identical across levels, while `src/rbc-{127,163,229}/rbc_vec.c` differs in parameter-dependent macros but shares the audited sampler body)
Discovery: Moderate
Exploitation: Repeated static-secret leakage on every `kem_dec` call via secret-dependent branches, secret-indexed writes, and discrete extra SM3-DRBG block refills (24.3%–26.1% of measured `BRQC-256` secret keys trigger 1–2 extra refills during static key expansion, producing a ~6,886–7,526-cycle local RDTSC median timing delta across Reference `-O2` and Optimized `-O3 -mavx2 -mpclmul` builds); full key recovery not demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; initial constant-time review note by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #597](https://github.com/ngcc-dev/ngcc-harness/issues/597)

Both `kem-07-spec.pdf` §5 (physical p. 16, *"The provided implementations are conducted in a constant time way, so that their running time does not leak any information with respect to sensitive data"*) and §8 (physical p. 29) explicitly claim constant-time execution. Reference and Optimized copies are byte-identical within each of the six `BRQC-{128,256,512}` trees. `src/parsing.c`, `src/brqc.c`, and `src/kem.c` are also identical across levels; `src/rbc-{127,163,229}/rbc_vec.c` differs in parameter-dependent macros such as `RBC_127_FIELD_M`, `RBC_163_FIELD_M`, and `RBC_229_FIELD_M`, while the audited sampler body is shared. This makes the finding the direct BRQC sibling of `kem-06-10` (BRA, Medium) and `kem-10-8` (C-Multi-UR-AG, Medium).

On **every** decapsulation (`src/kem.c:214` → `src/brqc.c:276`), `brqc_secret_key_from_string` (`src/parsing.c:54–89`) re-seeds `sk_seedexpander` from the long-term static 64-byte `sk_seed` and invokes `rbc_qre_set_random_from_support` (`rbc_vec_set_random_from_support`, `rbc_vec.c:242–308` in `rbc-163`) twice to reconstruct static `(x, y)` (after `rbc_vspace_set_random_full_rank` at `:69`), plus three additional times on FO re-encryption coins `(r1, r2, e)` in `brqc_pke_encrypt`. Inside `rbc_vec_set_random_from_support` (`copy_flag = 1`), the pivot loop draws `random1_size = 2 * support_size` bytes (`10` B for static `x` with `w_x = 5` and `12` B for static `y` with `w_y = 6` at `BRQC-256`; FO `r2` separately uses `14` B with `w_r2 = 7`), branches on `if (position < size * (256 / size) && rbc_elt_is_zero(o[position % size]))` (`:268`), performs secret-indexed loads and stores at `o[position % size]` (`:268–269`), triggers an extra `random_source_get_bytes` SM3-DRBG refill whenever `j % random1_size == 0 && i != support_size` (`:275–278`), and then branches on `if (rbc_elt_is_zero(o[i]))` (`:287`) and every linear-combination bit `if (random2[k] & 0x1)` (`:290`).

At `BRQC-256` (`BRQC_PARAM_N = 161`, `256 / 161 = 1`), byte-modulo rejection alone discards `95 / 256 = 37.11%` of random bytes before occupancy collisions. Exact occupancy/rejection evaluation of the initial-buffer loop gives extra-refill probabilities `0.133237864259365` for `x` (`w_x = 5`, 10 bytes) and `0.1267113693045241` for `y` (`w_y = 6`, 12 bytes); under the independent-draw model, at least one static expansion needs another buffer with probability `0.24306648134037467` (`24.306648%`) and both need one with probability approximately `0.016883` (`1.6883%`). The `w_r2 = 7` / 14-byte FO expansion is a separate call and is not used for these static-key figures. Empirically, across `1,000` independent `sk_seed`s in the separate audit verification, `261 / 1,000` (`26.1%`) `BRQC-256` secret keys triggered `1–2` extra SM3-DRBG refills (`5:739, 6:244, 7:17`), producing an interleaved `1,000`-pair RDTSC median delta of **`+7,037` cycles (`96.9%` paired wins)** in Reference `gcc -O2` and **`+7,526` cycles (`97.9%` paired wins)** in Optimized `gcc -O3 -mavx2 -mpclmul` (and `1 / 1,000` `BRQC-512` keys [`n = 227`, `11.33%` byte reject] triggered an extra refill with **`+3,083` cycles [`95.7%` wins]**, vs `0 / 1,000` at `BRQC-128` [`n = 119`, `7.03%` byte reject]). In the faster registered witness's `1,000`-seed hash sweep (`300` interleaved RDTSC pairs), `243 / 1,000` (`24.3%`) `BRQC-256` keys triggered extra refills with **`+6,886` cycles (`285 / 300 = 95.0%` paired wins)** in both Reference `-O2` and Optimized `-O3 -mavx2 -mpclmul`. Valgrind Memcheck on `BRQC-256` (`sk_seed` tainted) reports `1,779` errors (`18` contexts, Ref GCC `-O2`) and `2,219` errors (`24` contexts, Ref Clang `-O2`) in `brqc_secret_key_from_string`, and `47,556` errors (`119` contexts) in Optimized end-to-end `kem_dec`, against `0` untainted. Repeated static-`sk` leakage with a measured ~7,000-cycle timing gap and a Moderate KAT- or key-format-changing repair set the severity at Medium (matching `kem-06-10` and `kem-10-8`).

Fix: Store pre-expanded `(x, y)` in `sk` so `kem_dec` does not re-sample static secrets on every call, and replace `rbc_vec_set_random_from_support` (also used in `kem_keygen`, `kem_enc`, and FO re-encryption) with a fixed-consumption constant-time oblivious shuffle/sorting network and bitmasked linear combinations.

### Reproducing

```sh
sh kem-07/reproduce_dec_support_sampler_timing.sh
```

The standalone witness checks Reference/Optimized byte-identity within each parameter set and cross-level identity of `parsing.c`, `brqc.c`, and `kem.c` (and `kem-07-spec.md` when present), runs Valgrind Memcheck on `BRQC-256` static-key expansion (Reference GCC and Clang `-O2`) and end-to-end Optimized `kem_dec` (`-O3 -mavx2 -mpclmul`), and executes a 1,000-seed SM3-DRBG refill sweep plus 300-pair interleaved RDTSC measurement on Reference and Optimized `BRQC-256` (~13 seconds). The timing driver measures isolated `brqc_secret_key_from_string`, not end-to-end `kem_dec` RDTSC timing; its final refill count is parsed from the live sweep rather than hardcoded.
