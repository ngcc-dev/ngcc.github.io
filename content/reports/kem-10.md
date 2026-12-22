<!-- synchronized report: kem-10/report.md -->
Candidate: C-Multi-UR-AG
Family: Code-based (rank metric)
Archive: [C-Multi-UR-AG.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/C-Multi-UR-AG.zip) (SHA-256: `c41e372a55e1dd4aa0e30c6b53d9d7b4f9cd1d7ae431763535e1e61097445e2c`)

## kem-10-1: Malformed ciphertexts crash the C-Multi-UR-AG decapsulator

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All three parameter sets, reference and optimized trees
Discovery: Trivial
Exploitation: Unauthenticated decapsulation request causes process termination; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; optimized trees reported by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-09-23
Follow-up source: [GitHub issue #72](https://github.com/ngcc-dev/ngcc-harness/issues/72)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §17](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

The shipped C-Multi-UR-AG decapsulator does not safely reject malformed ciphertexts. With an honestly generated key, an all-zero ciphertext triggers stack-smash detection in CMultiURAG-128 and a segmentation fault in CMultiURAG-512. A sampled single-bit change to an honest ciphertext segfaults in CMultiURAG-256. All three unmodified reference libraries pass their honest KATs. These are attacker-controlled, fixed-length ciphertexts, not truncated buffers or corrupted secret keys.

For the 128-bit instance, a debugger places the stack-smash in `rbc_elt_mul`, called from `rbc_qpoly_mul2` through `rbc_qpoly_left_div2` and the augmented-Gabidulin decoder. In `src/qpoly.c`, `rbc_qpoly_left_div2` decrements its signed iteration bound without checking exhaustion and passes that value as an unsigned degree to `rbc_qpoly_mul2`, whose loop uses it to index polynomial coefficients. This is a concrete unsafe decoder path; the observed effect is process termination. No secret disclosure, shared-secret recovery, or arbitrary-code execution is established.

The optimized trees fail the same way. With an honest key, the all-zero ciphertext kills CMultiURAG-128 and -512 decapsulation with SIGSEGV, and 5 of 5 random full-length ciphertexts kill CMultiURAG-256; honest ciphertexts decapsulate. A copy of `qpoly.c` whose division loop also stops at a negative counter returns normally in all three. The CMultiURAG-256 random-ciphertext crash comes from the in-place call `rbc_elt_inv(b_lead_coeff_inv, b_lead_coeff_inv)` (`qpoly.c:577`), which gives a wrong inverse for a non-monic leading coefficient. With that call fixed, 0 of 10 random reference ciphertexts crash, against 10 of 10 unfixed.

Reclassified from High to Low on 2026-12-04, on the maintainer's ruling. The demonstrated effect is process termination, and High requires attacker-controlled memory corruption with credible impact beyond termination (`security/REPORT_CLASSIFICATION.md`, High).

Decapsulation must validate decoder bounds and return a defined rejection result on malformed ciphertexts. Merely replacing a process crash with the same unchecked polynomial access is insufficient.

### Reproducing

```sh
make -C security
make -C kem-10 libs
security/ngcc_security kem-10/lib/libCMultiURAG-128.so kem-zero
security/ngcc_security kem-10/lib/libCMultiURAG-256.so kem-ciphertext-flip
security/ngcc_security kem-10/lib/libCMultiURAG-512.so kem-zero
```

Each command runs in its own process because the attack input terminates that process. The 128-bit and 512-bit zero-ciphertext cases, and the 256-bit mutation, reproduced locally; `make -C kem-10 test` passed all three honest-input KAT sets. `sh kem-10/reproduce_decoder_crash.sh` builds the three optimized trees and requires the same crashes, with a bounded-division copy as the control.

## kem-10-2: Secret-derived decoder pivots select memory addresses

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference implementations, all three parameter sets
Discovery: Moderate
Exploitation: Local cache observer; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

C-Multi-UR-AG decryption computes a rank-code word using the private matrix `Y` and the public ciphertext (`src/cmultiurag.c:248-257`). The augmented-Gabidulin decoder derives pivot `next` from discrepancies in that word and uses it directly to load and store `u0` and `u1` (`src/augmented_gabidulin.c:185-201`). This exposes a secret-key-dependent memory-access pattern even though final KEM fallback selection is masked. No complete key recovery or remote timing channel is demonstrated.

Constant-time fix (easy, hence Low): the decoder already follows the constant-time Gabidulin decoding of Bettaieb, Bidoux, Gaborit and Marcatel, PQCrypto 2019: the pivot `next` is computed with masks and the swap is masked. Only the accesses to `u0[next]` and `u1[next]` use the secret index. A masked swap over all n positions removes them; it adds at most n field-element copies per iteration, O(n^2) in total, which is below the decoder's existing q-polynomial work. The specification states that the provided implementations run in constant time (physical PDF page 15), which this access contradicts.

### Reproducing

Inspect `src/kem.c:209-213`, `src/cmultiurag.c:248-257`, and `src/augmented_gabidulin.c:185-201` under `Implementations/Reference_Implementation/CMultiURAG-128/`; the same pivot code is present in the other reference sets. See `constant_time.md` for the fuller trace.

## kem-10-3: Ignored padding bits make CMultiURAG-512 ciphertexts malleable without changing the key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: CMultiURAG-512 reference and optimized implementations (the optimized tree by source); the 128 and 256 encodings have no padding
Discovery: Trivial
Exploitation: One decapsulation query on a byte-distinct copy of the challenge ciphertext
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

With `m = 181`, the `U` and `V` encodings each end with 5 unused bits, which `rbc_vec_from_string` ignores (`rbc_vec.c:789-809`). Decapsulation compares the re-serialized decoded `U, V` with the re-encryption (`kem.c:235-246`), and the key hashes the re-serialized values (`kem.c:257-262`). Each honest ciphertext has 1,023 byte-distinct variants with the same key. The submission claims IND-CCA2 security, which is trivially violated.

The specification's Algorithm 9 (§3.4) compares the received `(U, V)` with the re-encryption as algebraic values; it defines no byte parser or rule for accepting alternative wire encodings. The submitted byte parser discards the padding bits before the check, so the implementation never compares the original ciphertext bytes.

Extended on 2026-10-17: the optimized implementation of CMultiURAG-512 uses the same parser and comparison. In `Implementations/Optimized_Implementation/CMultiURAG-512/src/`, `kem.c` and `rbc-181/rbc_vec.c` are byte-identical to the reference files (`cmp`). The only other differences are the carry-less multiplication and squaring code in `rbc_elt.c` and the matching element-size macros in the `rbc_*.h` headers. `rbc_vec_from_string` and the helpers it calls (`rbc_elt_set_coefficient_vartime` and the zeroing routines) are unchanged. The optimized tree stores each field element in four 64-bit words instead of three (`RBC_181_ELT_SIZE`). The parser still copies the same bytes and sets the same coefficient bits, so it ignores the same padding bits. The optimized build was checked by source only and was not run.

### Reproducing

```sh
python3 kem-10/reproduce_padding_alias.py
```

## kem-10-4: Secret-key expansion depends on the external DRBG

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CMultiURAG-128, -256 and -512 reference implementations
Discovery: Trivial
Exploitation: A serialized secret key changes meaning if the external RBG implementation changes; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

C-Multi-UR-AG stores a seed and reconstructs secret supports and matrices by resetting a local `random_source` (`parsing.c:50–71`). Its seed operation directly calls the external `init_random_number` (`lib/random_source/random_source.c:27–32`). Correct decapsulation therefore makes the particular ICCS DRBG stream part of the serialized secret-key format.

The bundled implementation works consistently. The Low impact is key-format and implementation interoperability; deterministic expansion should use a scheme-defined XOF.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-10-4
```

## kem-10-5: Short ciphertexts and public keys reach the fixed-size parsers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CMultiURAG-128, -256 and -512 reference and optimized decapsulation and encapsulation
Discovery: Trivial
Exploitation: A caller-supplied short ciphertext or public-key buffer causes an out-of-bounds read; no disclosure or key recovery is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; encapsulation extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GDMB53GE3SVJ3V2R6O53GBWLWIXBAWYE/)
Follow-up source: [C-Multi-UR-AG team's 2026-10-07 UTC response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USDY6YVIGB3YM3F4T2KRLUU4KTMCHAZR/); [GitHub issue #215](https://github.com/ngcc-dev/ngcc-harness/issues/215)

All six `kem_dec` wrappers discard `ct_len_bytes` and pass `ct` to `cmultiurag_decaps`. Its parser reads both matrices and the salt at fixed offsets (`src/parsing.c:145–148`), so a genuinely short allocation is read beyond its end. The forum reports an AddressSanitizer over-read on reference CMultiURAG-128; our certificate checks the six source paths. No memory disclosure or cryptographic break is shown.

The C-Multi-UR-AG team acknowledges the reported implementation issues in its [response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USDY6YVIGB3YM3F4T2KRLUU4KTMCHAZR/).

Extended on 2026-12-12: all six `kem_enc` wrappers also discard `pk_len_bytes` (`KEM_CMultiURAG-128.c:40`). `cmultiurag_encaps` copies `CMULTIURAG_PUBLIC_KEY_BYTES` of the key into the G and H inputs (`src/kem.c:121`, `:132`) and parses it at fixed offsets (`src/parsing.c:100–107`). A public key one byte short, in a heap buffer of exactly the declared length, gives an AddressSanitizer heap-buffer-overflow read of the full key length at `src/kem.c:121` in all six trees, and `kem_enc` returns 0. Full-length keys encapsulate and decapsulate cleanly to equal keys.

### Proposed fixes

The team plans to strengthen input-length validation and the decoder's handling of malformed inputs in a future reference-implementation update. This records its proposal without evaluating it.

### Reproducing

```sh
python3 kem-10/reproduce_implementation_findings.py --report-id kem-10-5
sh kem-10/reproduce_short_public_key.sh
```

The certificate checks source, not the forum's sanitizer run. The shell script builds the six trees with recoverable AddressSanitizer and requires the public-key over-read and clean full-length round trips; it takes about 30 seconds.

## kem-10-6: Reference 79-bit field multiplication touches a fourth limb

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference CMultiURAG-128
Discovery: Trivial
Exploitation: An out-of-bounds read-modify-write occurs on honest field multiplication; no attacker-controlled nonzero overwrite is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GDMB53GE3SVJ3V2R6O53GBWLWIXBAWYE/)
Follow-up source: [C-Multi-UR-AG team's 2026-10-07 UTC response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USDY6YVIGB3YM3F4T2KRLUU4KTMCHAZR/)

The reference 79-bit field declares `rbc_elt_ur` with three limbs (`src/rbc-79/rbc_79.h:18,33`). In `rbc_elt_ur_mul`, the inner loop includes `j = RBC_79_ELT_SIZE = 2`; for outer-loop `i ≥ 64`, `offset = 1`, so `o[j+offset]` accesses limb 3 (`rbc_elt.c:428–435`). The forum reports an AddressSanitizer failure during honest key generation. For reduced operands the value XORed at that location is zero, so the evidence shows undefined behavior and sanitizer failure, not useful memory corruption. The 256/512 reference fields and optimized multiplication use different bounds or code.

### Proposed fixes

The [team response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/USDY6YVIGB3YM3F4T2KRLUU4KTMCHAZR/) proposes correcting the relevant loop bounds in a future reference-implementation update. This records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-10/reproduce_implementation_findings.py --report-id kem-10-6
```

The certificate checks the offending loop and dimensions; it does not rerun the sanitizer test.

## kem-10-7: Failed hash or seeding allocations give zero coins and public-derived keys

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All three C-Multi-UR-AG parameter sets, reference and optimized implementations
Discovery: Moderate
Exploitation: If one helper allocation fails, encapsulation returns success under coins an attacker can compute, or key generation returns a key whose secret is computable from public data; the shared secret follows from the public key and ciphertext; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; zero-state consequences and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Y56LKT4PPKGQGN4BJFD5BIGXKDPLLDWW/)

Encapsulation zero-initialises `theta` and derives it with `pseudohash` without checking the status (`src/kem.c:94,123`). The coin expander is then seeded through `random_source_seed_with_len`, which drops the status of `init_random_number` (`lib/random_source/random_source.c:30`, called at `src/cmultiurag.c:152`). Key generation seeds its secret-key expander through the same function (`src/cmultiurag.c:64`). The contest helpers return an error without writing their output when an internal allocation fails. `theta` then stays zero, or the expander runs from its all-zero initial state, and `kem_enc` or `kem_keygen` returns 0.

In all six trees the witness fails one of these allocations. With the theta hash or the coin seeding failing, an attacker who holds only the public key and the ciphertext runs the public encryptor with the zero-state coins, confirms the result against the ciphertext, decodes the message and computes the returned shared secret. With the secret-key seeding failing, the attacker reproduces the zero-state secret, checks it against the public key and decrypts honest encapsulations. Unfaulted controls fail every check.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-10/reproduce_zero_coins.sh
```

The witness wraps `malloc` to fail exactly the targeted allocation and runs each case with an unfaulted control.

## kem-10-8: `rbc_mat_set_random_from_support` branches and indexes matrix cells on secret seeds across keygen, decapsulation, and encryption

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All six submitted C-Multi-UR-AG trees ({Reference,Optimized}_Implementation/CMultiURAG-{128,256,512}), across kem_keygen, kem_enc, and kem_dec (secret-key expansion and FO re-encryption)
Discovery: Trivial
Exploitation: Valgrind Memcheck flags secret-dependent branches and secret-indexed o[r][c] memory accesses in isolated secret-key expansion (6,156 Reference / 6,140 Optimized errors) and encryption (11,639 / 11,612 errors, vs 0 untainted); across 1,000 seeds, rbc_elt_add calls inside rbc_mat_set_random_from_support vary by 240–589 with 91–137/1,000 placement collisions (0/1,000 extra DRBG refills), giving +3,879 Callgrind Ir and +770 cycles (91.6% paired win rate) in Reference -O2 (+66 cycles in Optimized -O3 -flto) on CMultiURAG-128; no key recovery is demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted in the 2026-11-15 constant-time review; full call-graph, secret-indexed access, Callgrind and timing verification); independently reported with Valgrind and disassembly confirmation by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #359](https://github.com/ngcc-dev/ngcc-harness/issues/359)

This channel was first noted at the source-audit level in `kem-10/constant_time.md` on 2026-11-15, is distinct from the decoder pivot-indexing finding (`kem-10-2`), and is promoted here with dynamic verification across all six submitted trees. `rbc_mat.c`, `cmultiurag.c`, `parsing.c`, and `kem.c` are byte-identical (`cmp`) between `Reference_Implementation` and `Optimized_Implementation` at all three parameter sets (`rbc-79`, `rbc-127`, `rbc-181`), with identical line numbers.

With `copy_flag = 1`, `rbc_mat_set_random_from_support` (`src/rbc-{79,127,181}/rbc_mat.c:130–209`) samples random matrix positions and linear-combination bits from a secret-seeded SM3-DRBG using secret-dependent branches and secret-indexed memory accesses:
- Rejection branch `if (position >= cutoff) continue;` (`:154`) and conditional buffer refill `if (j + 1 >= random1_size)` (`:151–153`).
- Secret-indexed load and collision branch `if (rbc_elt_is_zero(o[r][c]))` (`:158`) followed by secret-indexed store `rbc_elt_set(o[r][c], support[i])` (`:159`), indexing across `385`, `675`, and `1,273` matrix cells for `(X, Y)` at the 128-, 256-, and 512-bit levels.
- Occupancy check `if (rbc_elt_is_zero(o[r][c]))` (`:172`) and secret-bit branch `if (random2[k] & 0x1) rbc_elt_add(...)` (`:174`), spanning `6,032`, `13,300`, and `30,264` bits for `(X, Y)` and `11,421`, `18,139`, and `44,576` bits for `(E, R1, R2)` across the three parameter sets.

Secret seeds reach `rbc_mat_set_random_from_support` in every KEM operation, including five calls per `kem_dec`: `kem_keygen` → `cmultiurag_pke_keygen` (`src/cmultiurag.c:70–71`); `kem_dec` → `cmultiurag_pke_decrypt` (`:244`) → `cmultiurag_secret_key_from_string` (`src/parsing.c:60–61`); and `kem_enc` plus `kem_dec` FO re-encryption (`src/kem.c:126,219`) → `cmultiurag_pke_encrypt` (`src/cmultiurag.c:160–162`). This contradicts the constant-time claim in `kem-10-spec.md` §5 (physical p. 15).

Measured dynamically with GCC 15.2.0 and Valgrind 3.26.0 (full-audit measurements across all three levels, Reference `-O2` and Optimized `-O3` / `-O3 -flto`):
- **Disassembly** (Makefile flags without `-flto`): `rbc_mat_set_random_from_support` retains `47` conditional branches in Reference `-O2` and `39` in Optimized `-O3` at all three parameter sets.
- **Valgrind Memcheck** (`CMultiURAG-128`, Reference and Optimized): `0` errors on untainted controls; `6,156` (Ref) / `6,140` (Opt) errors in isolated `cmultiurag_secret_key_from_string` with `sk_seed` tainted (reporting both `Conditional jump or move` at `rbc_mat.c:154,158,172,174` and `Use of uninitialised value of size 8` on secret-indexed `o[r][c]` at `:158–159`); `11,639` / `11,612` errors in isolated `cmultiurag_pke_encrypt` with `theta` tainted; and `68,647` / `68,242` errors in full `kem_dec`.
- **Work variation over 1,000 `sk_seed`s** (16-bit little-endian index `id = 0..999`, zero-padded, `--wrap` counters): `rbc_elt_add` calls inside `rbc_mat_set_random_from_support` span `[2,903 (id=349), 3,143 (id=294)]` (`Δ = 240`; `2,959..3,199` including support generation) with `137/1,000` placement collisions at `CMultiURAG-128`; `[6,450 (id=458), 6,872 (id=264)]` (`Δ = 422`, `122/1,000` collisions) at `CMultiURAG-256`; and `[14,862 (id=934), 15,451 (id=264)]` (`Δ = 589`, `91/1,000` collisions) at `CMultiURAG-512`, with `0/1,000` extra DRBG refills at all three levels.
- **Callgrind `Ir`** (`CMultiURAG-128` `cmultiurag_secret_key_from_string`, `id=349` vs `id=294`, repeat control `0`): `+3,879 Ir` (`396,679 → 400,558`, all `+3,879` inside `rbc_mat_set_random_from_support`) in Reference `-O2`, and `+3,878 Ir` (`360,953 → 364,831`) in Optimized `-O3`.
- **Local RDTSC timing** (`cmultiurag_secret_key_from_string`, 2,000 interleaved pairs): `CMultiURAG-128` Reference `-O2` `+770` cycles (`+0.90%`, `91.6%` paired win rate vs A/A `0` cycles, `48.5%` in the witness run; `+770` cycles / `92.2%` in the audit sweep); Optimized `-O3 -flto` `+66` cycles (`+0.10%`, `60.7%` vs A/A `-44` cycles, `36.2%`); `CMultiURAG-512` Optimized `-O3 -flto` (`id=934` vs `id=264`) `+418` cycles (`+0.17%`, `60.3%` vs A/A `+22` cycles, `50.1%`). No key recovery is demonstrated.

Fix: Replace the variable-iteration rejection/collision placement loop and secret-indexed `o[r][c]` loads/stores with constant-time oblivious placement (for example, a fixed-draw Fisher–Yates shuffle or oblivious sort over all cells) and replace the `if (random2[k] & 0x1)` branch with masked `rbc_elt_add`. Because changing the sampling map alters `(X, Y)` and `(E, R1, R2)` for a given seed, KATs must be regenerated.

### Reproducing

```sh
sh kem-10/reproduce_rbc_mat_support_timing.sh
```

The default witness checks the cited source lines and Reference/Optimized byte-identity across all six trees, counts conditional branches in `CMultiURAG-128` `rbc_mat_set_random_from_support` disassembly, verifies the exact 1,000-seed `--wrap` work variation (`[2,903, 3,143]`, `Δ = 240`, `137/1,000` collisions, `0/1,000` extra refills), prints paired cycle timing for `id=349` vs `id=294` with an A/A control, and—when `valgrind` and `<valgrind/memcheck.h>` are installed—verifies `0` untainted errors versus `6,156` tainted Memcheck errors hitting `rbc_mat.c:154,158,159,172,174`. It takes about 8 seconds. The 256/512 sweeps, `cmultiurag_pke_encrypt` / full `kem_dec` Valgrind runs, Callgrind `Ir`, and Optimized `-O3 -flto` timings above are from the separate full audit run.

## kem-10-9: `cmultiurag_pke_encrypt()` samples `(E, R1, R2)` instead of Algorithm 4's tuple order `(R1, E, R2)`

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six submitted C-Multi-UR-AG trees ({Reference,Optimized}_Implementation/CMultiURAG-{128,256,512}); sibling BRA is filed as kem-06-11
Discovery: Trivial
Exploitation: Pure deterministic FO interoperability defect with no standalone security break (note that the specification leaves the byte-level RBC sampler abstract, specifying only the Algorithm 4 tuple order on the shared seedexpander); encrypting with Algorithm 4's (R1, E, R2) order produces ciphertexts that PKE-decrypt cleanly to m (30/30 across all six Reference and Optimized builds) yet are rejected 100% of the time (0/30 shared-secret match, outputting K_bar) by unmodified cmultiurag_decaps FO re-encryption (vs 30/30 match for the code's (E, R1, R2) order)
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (sibling discovery and 6-tree verification across Reference and Optimized builds); analogous pattern originally reported on sibling BRA by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #381](https://github.com/ngcc-dev/ngcc-harness/issues/381)

In `kem-10-spec.pdf` (physical and printed page numbers match), §3.3 (p. 11) defines `S^{(2n+N_1)×N_2}_{w_2}` as vertically stacked blocks `[X_1; X_2; X_3]` with dimensions `n × N_2`, `N_1 × N_2`, and `n × N_2`, and Algorithm 4 (`C-Multi-UR-AG.PKE.Enc(pk, m; θ)`, p. 12, line 2) specifies `Sample [R_1; E; R_2] ←_θ S^{(2n+N_1)×N_2}_{w_2}`. Section 3.1 (p. 7) specifies the 64-byte-seeded `seedexpander` used to derive encryption randomness deterministically, and Algorithms 8–9 (`KEM.Encaps` and `KEM.Decaps`, p. 13) apply deterministic salted Fujisaki–Okamoto (FO) re-encryption with `θ = G(pk, m, salt)`, returning the implicit-rejection key `K_bar = H(pk, σ, ct, salt)` on any ciphertext mismatch.

As a specification caveat, `kem-10-spec.pdf` leaves the byte-level RBC sampling algorithms (`rbc_vspace_set_random_full_rank` and `rbc_mat_set_random_from_support`) abstract inside the PDF (cf. `kem-10-4`, which already notes the external SM3-DRBG dependency), specifying only the `[R_1; E; R_2]` order on the shared `seedexpander`; here, however, the code contradicts both Algorithm 4 and its own inline source comment.

Across all six submitted C-Multi-UR-AG trees (`{Reference,Optimized}_Implementation/CMultiURAG-{128,256,512}`), `src/cmultiurag.c` and `src/kem.c` are byte-identical (`cmp`). Inside `cmultiurag_pke_encrypt()` (`src/cmultiurag.c:157–162`), line 157 even carries the comment `Generate [R1; E; R2] from S_{w2}`, yet after drawing the shared rank-`w_2` subspace `support_2` (`:159`), lines `:160–162` call `rbc_mat_set_random_from_support()` sequentially on the single stateful `seedexpander` in order **`(E, R1, R2)`** (`E` of size `N_1 × N_2` at `:160`, `R1` of size `n × N_2` at `:161`, `R2` of size `n × N_2` at `:162`; across all three parameter sets `N_1 ∈ {11, 15, 19}` differs from `n ∈ {35, 45, 67}`). Because both `cmultiurag_encaps` (`src/kem.c:126`) and `cmultiurag_decaps` FO re-encryption (`src/kem.c:219`) invoke `cmultiurag_pke_encrypt()`, the shipped builds are internally self-consistent, but any independent implementation following Algorithm 4's `[R_1; E; R_2]` order on the same RBC sampler derives different `(R1, E, R2)` streams and fails FO verification against the submitted library. Sibling BRA exhibits the analogous mismatch in `kem-06-11`.

Verified dynamically across all six Reference (`-O2`) and Optimized (`-O3` with the shipped AVX2/PCLMUL/SSE4.2/AES flags) builds, with 5 deterministic trials per build (30 trials total):
- **Baseline & `(E, R1, R2)` control**: unmodified `cmultiurag_keygen` / `cmultiurag_encaps` / `cmultiurag_decaps` match `30/30`; an external encryptor using the code's `(E, R1, R2)` order produces `30/30` ciphertexts byte-identical to unmodified `cmultiurag_pke_encrypt()`, recovers exact `m` via `cmultiurag_pke_decrypt()` in `30/30`, and matches the encapsulated shared secret `K` in unmodified `cmultiurag_decaps()` in `30/30` trials, with identical trial digests between Reference and Optimized at every parameter set (`Ref == Opt`).
- **Algorithm 4 `[R1; E; R2]` (`(R1, E, R2)`) order**: produces ciphertexts differing from unmodified `cmultiurag_pke_encrypt()` in both `U` and `V` in `30/30` trials, PKE-decrypts cleanly via unmodified `cmultiurag_pke_decrypt()` to the exact plaintext `m` in `30/30` trials, yet yields **`0/30` (`0%`) shared-secret match** in unmodified `cmultiurag_decaps()`, which outputs the exact implicit-rejection key `K_bar` in `30/30` trials.

This is a pure deterministic FO interoperability defect with no standalone cryptographic or security break.

Fix: Reorder `src/cmultiurag.c:160–162` to sample `(R1, E, R2)` matching Algorithm 4 and the line-157 comment (and document the exact byte-level sampler in the specification and regenerate KATs), or update Algorithm 4 (and the line-157 comment) to `[E; R_1; R_2]` to match the submitted code and KATs.

### Reproducing

```sh
sh kem-10/reproduce_cmultiurag_encrypt_order.sh
NGCC_LONG=1 sh kem-10/reproduce_cmultiurag_encrypt_order.sh
```

The witness checks `src/cmultiurag.c` (`:157–162`) and `src/kem.c` byte-identity across all six trees, then builds and runs 5 deterministic trials per tree verifying baseline round-trips, `(E, R1, R2)` control byte-identity and `cmultiurag_decaps` acceptance, Algorithm 4 `(R1, E, R2)` ciphertext divergence in both `U` and `V`, clean `cmultiurag_pke_decrypt` recovery, `0%` `cmultiurag_decaps` shared-secret match with `100%` exact `K_bar` implicit rejection, and `Ref == Opt` digest equality. By default it runs five trees (`CMultiURAG-128` Ref/Opt, `CMultiURAG-256` Ref/Opt, and `CMultiURAG-512` Opt; 25 trials, about 10 seconds); `NGCC_LONG=1` adds `CMultiURAG-512` Reference for all six trees (30 trials, about 31 seconds).
