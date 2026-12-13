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
