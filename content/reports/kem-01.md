<!-- synchronized report: kem-01/report.md -->
Candidate: Aigis-Enc+
Family: Lattice (Module-LWE)
Archive: [Aigis-Enc+.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Aigis-Enc%2B.zip) (SHA-256: `1c053133175cd189fd9f0e058bde684168f55a6fc3871de2a755404a08990186`)

## kem-01-1: Ineffective implicit rejection breaks IND-CCA security

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All three parameter sets in the reference, AVX2, NEON and AArch64 trees (the AVX2 trees were run; NEON and AArch64 by source)
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §7](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

Changing a ciphertext bit frequently leaves the decapsulated shared secret unchanged. An exhaustive sweep of Aigis-enc1 found that 5,632 of 7,168 single-bit ciphertext changes return the original shared secret. The same defect was reproduced in the other two parameter sets.

`mkem_dec` writes the candidate valid secret to the output before checking the re-encrypted ciphertext. On failure, the intended constant-time replacement writes into the wrong buffer, leaving the already-returned candidate secret untouched. Rejection is therefore ineffective.

An attacker given a challenge ciphertext and candidate challenge key can modify the ciphertext, decapsulate it through the allowed CCA oracle, and compare the result with the candidate key. Retention identifies the real encapsulated key and provides a direct IND-CCA distinguisher. This violates the claimed IND-CCA security at every submitted level.

Extended on 2026-10-17: the optimized and additional implementations contain the same `mkem_dec` sequence. In `Optimized_Implementation/avx2/Aigis-Enc+-{I,II,III}/kem.c`, line 71 copies the candidate key to `ss`, and line 80 applies `cmov(buf, buf2, SEED_BYTES, fail)` to the local `buf`. The NEON and AArch64 trees under `Additional_Implementation/` have the same lines 71 and 80. Unmodified AVX2 builds returned the challenge key for 5,632 of 7,168, 11,108 of 13,312 and 24,439 of 28,672 single-bit ciphertext changes at the three levels. The exact counts depend on the key pair. Honest decapsulation matched, and a second encapsulation gave a different key. The NEON and AArch64 trees were checked by source only and were not run.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C kem-01
tools/ngcc_attack kem-ct-flip kem-01/lib/libAigis-enc1.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

To check the AVX2 trees, run:

```sh
sh kem-01/reproduce_avx2_retention.sh
```

The script copies the three AVX2 trees into a temporary directory and rebuilds
them from source, including the Keccak object that ships prebuilt. For each
level it sweeps every single-bit ciphertext change, with an honest-decapsulation
control and a second-encapsulation control, in about 30 seconds. It exits 77
when gcc or AVX2/BMI2 support is missing.

## kem-01-2: Rejection reads a secret before the secret-key object

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all three parameter sets
Discovery: Trivial
Exploitation: Every rejected ciphertext triggers an out-of-bounds read; no disclosure or control-flow impact demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The rejection path reads its fallback secret from `sk - SEED_BYTES`, before the start of the caller's secret-key object. Key generation stores that value at `sk + SK_BYTES - SEED_BYTES`. All three submitted `kem.c` files contain the same pointer error.

This is undefined behavior on every rejected ciphertext. Another assignment error in the submitted decapsulation path prevents the resulting fallback value from replacing the candidate shared secret. Correcting only that assignment would expose this second defect: rejection would derive its output from unrelated memory rather than the secret value stored in the key. The archived behavior is an out-of-bounds read, with no memory disclosure or control-flow impact demonstrated, hence Low.

The implementation must read the final `SEED_BYTES` of the secret-key object and must validate this repair independently of the separate fallback-selection error.

### Reproducing

The defect is directly visible in each reference implementation's `kem.c`: `mkem_dec` passes `sk - SEED_BYTES` to `hash_g`, while `mkem_keygen` stores the rejection secret at `sk + SK_BYTES - SEED_BYTES`.

## kem-01-3: The external DRBG is used as a KDF

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+-I, -II and -III ICCS reference implementations
Discovery: Trivial
Exploitation: Replacing the external RBG changes deterministic matrix expansion and breaks interoperability; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

Under `USE_NICCS_API`, `kdf_init` resets an ICCS `DRNG_ctx` from its input and `kdf_squeezeblocks` reads the resulting stream (`hashkdf.c:91–98`). Matrix generation calls this interface from public seeds (`gen_a.c:50–63`). Thus a nominally external RBG supplies a deterministic KDF whose exact byte stream is part of the algorithm. A different secure RBG need not reproduce it.

The shipped `drng.c` makes the three implementations work and this is not a cryptanalytic break. The defect is the unstated seed-to-stream dependency; it should be a scheme-defined XOF/KDF.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-01-3
```

## kem-01-4: Deterministic encapsulation overflows its key buffer and derives the wrong secret

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: `mdkem_enc` in reference and aarch64 implementations at all three levels; avx2 and neon allocate the correct `2*SEED_BYTES`
Discovery: Trivial
Exploitation: Deterministic encapsulation and decapsulation derive different shared secrets; a fixed-length stack write occurs; no attacker-controlled corruption shown
Credit: Kr0emer and Chen Peng (陈鹏); corrected overflow localization by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-19
Original source: [NGCC harness issue 24](https://github.com/ngcc-dev/ngcc-harness/issues/24)

Validated and corrected on 2026-10-20. In the reference and aarch64 trees, `mdkem_enc` allocates `kr[SEED_BYTES]`, then calls `Hash2(kr, buf, 2*SEED_BYTES)` (`kem.c:40–52`). For Aigis-Enc+-I, `Hash2` is `hash256` and writes 32 bytes into the 16-byte `kr`; the subsequent encryption also reads `kr + SEED_BYTES`. The analogous output is twice the allocated size in -II and -III. The avx2 and neon trees instead allocate `kr[2*SEED_BYTES]`. The original issue attributed the write to the earlier `Hash(buf + SEED_BYTES, pk, PK_BYTES)` call, but that call writes only `SEED_BYTES` output bytes; its third argument is the input length.

In our Aigis-Enc+-I replay, AddressSanitizer reports a stack-buffer overflow, and the uninstrumented deterministic path yields a different shared secret from decapsulation. The ordinary randomized encapsulation round trip agrees. The helper is declared in `api.h` but is not part of the NGCC uniform KEM ABI or called by the submitted KAT path. The hash write has a fixed length, not an attacker-controlled size. This limited API defect warrants Low; no memory disclosure, control-flow impact, or IND-CCA break is demonstrated.

### Reproducing

```sh
python3 kem-01/reproduce_mdkem_overflow.py
```

The wrapper builds the frozen level-I reference source with `-DUSE_SHA3`, the submitted speed-test configuration, in a temporary directory. It requires an ASan write failure and checks deterministic mismatch with a normal-path agreement control. The KAT build uses `-DUSE_NICCS_API`; the undersized allocation is independent of that hash backend. The other levels and the aarch64/avx2/neon allocations were source-inspected, not run.

## kem-01-5: Failed hash or KDF allocations leave the previous session key or a stale-stack secret key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+ I, II and III, reference and AVX2 (NEON and AArch64 identical by source); the encapsulation path affects II and III only; key generation run on the reference trees
Discovery: Moderate
Exploitation: If one hash allocation fails, encapsulation returns success with the previous call's shared secret, which an earlier recipient already holds; if a noise-KDF allocation fails, key generation returns a working key pair whose secret is decoded from stale stack; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; stale-key consequence and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to key generation by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/L4BNXVJ4NEK5YNUHLRIRWTJEMUQJ5BPX/)
Follow-up source: [GitHub issue #211](https://github.com/ngcc-dev/ngcc-harness/issues/211)

`mkem_enc` keeps the shared secret and the encryption coins in an uninitialised stack array `kr` and fills it with `Hash2(kr, buf, 2*SEED_BYTES)` (`kem.c:25,32,35`). At levels II and III `Hash2` reaches the contest's `pseudohash` through a `void` wrapper. When the helper's internal allocation fails it returns an error without writing `kr`, and `mkem_enc` encrypts under, and returns as the shared secret, whatever the stack held. At level I `Hash2` is SM3 directly and does not allocate.

In the witness one process encapsulates to Mallory and then to Bob with that allocation failing. The stale `kr` is the previous call's, so the key returned for Bob equals the key Mallory decapsulated, at II and III in the reference and AVX2 builds. Without the fault, and when the stack is overwritten between the two calls, Mallory's key does not match. The reused value depends on the call sequence and on the compiler's stack layout.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Extended on 2026-12-12: key generation drops the same kind of status. `kdf128`, `kdf256` and `kdf512` are `void` wrappers around the contest `pseudoXOF` at every level (`hashkdf.c:7–44`). `poly_ss_getnoise` and `poly_ee_getnoise` sample s and e from their uninitialised stack buffers whatever that call returned (`poly.c:38–62`), and `mkem_keygen` returns 0 (`kem.c:11–20`). With the first helper allocation of the s seed failing, 20 of 20 fresh processes per level returned a working key pair with a different s for each DRBG seed. The coefficients that were the same in every run, and so known to anyone running that binary, numbered 50 of 512, 265 of 1024 and 793 of 2048 (gcc -O2); with the harness or Makefile flags they numbered 41–49, 282–285 and 518–757. With them known, the lattice estimator's primal uSVP cost (MATZOV, error plus public-key rounding) at Aigis-Enc+-II falls from 2^297.1 to 2^219.0 for the gcc -O2 counts and to 2^213.1–2^214.0 for the harness or Makefile counts, and at -III is 2^356.3 and 2^367.0–2^438.2, below their 256- and 512-bit levels; at -I it stays at 2^142.5 to 2^145.0. The counts depend on the compiler and the caller, no recovery was run, and the faulted key cannot be computed from public data.

Reclassified from High to Low on 2026-11-23. Only the recipient of the previous encapsulation holds the reused key, so the result does not work for an outside attacker, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-01/reproduce_stale_encaps_key.sh
sh kem-01/reproduce_keygen_noise_kdf.sh
```

The witness builds each affected tree with `malloc` wrapped so that the hash's allocation fails once, and requires Mallory to predict the Alice–Bob key in that run only.

The second script fails the s-seed allocation in 20 fresh processes per reference level (`NGCC_LONG=1`: 40) and counts the coefficients that never change, with an unfaulted control; about 10 seconds.

## kem-01-6: Encapsulation and decapsulation ignore the declared public-key and ciphertext lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+ I, II and III: reference decapsulation; reference and AVX2 encapsulation (run), NEON and aarch64 encapsulation (same wrapper, by source)
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short ciphertext or public key; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; encapsulation extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/L4BNXVJ4NEK5YNUHLRIRWTJEMUQJ5BPX/)
Follow-up source: [GitHub issue #212](https://github.com/ngcc-dev/ngcc-harness/issues/212)

`kem_dec` leaves `ct_len_bytes` unused (`kat_test/KEM_AlgorithmInstance.c:61–68`), and `mkem_dec` parses the ciphertext at its compile-time length (`kem.c:55`). A ciphertext one byte short, in a heap buffer of exactly the declared length, produces an AddressSanitizer heap-buffer-overflow read in `poly_decompress` at all three reference levels; the full-length control is clean. Callers that always pass the advertised ciphertext size are unaffected.

Extended on 2026-12-12: encapsulation ignores `pk_len_bytes` the same way. `kem_enc` passes `pk` alone to `mkem_enc` (`kat_test/KEM_AlgorithmInstance.c:51–59`, the same in all twelve wrappers). That function hashes `PK_BYTES` of it (`kem.c:30`) and unpacks the full key (`owcpa.c:54`, `pack.c:12–17`). A public key one byte short, in a heap buffer of exactly the declared length, is read past its end from `kem_enc` at all three levels of the reference and AVX2 trees, first in the public-key hash; full-length controls are clean. Without a sanitizer `kem_enc` returns 0. The missing last byte belongs to the matrix seed, so the owner derives a different key unless the byte past the buffer happens to match.

### Reproducing

```sh
sh kem-01/reproduce_short_ct.sh
```

The same script also checks `kem-01-7` and the one-byte-short public key, in the reference and AVX2 trees. It places the secret key inside its heap block so that the separately recorded pre-key read does not fire first.

## kem-01-7: AVX2 decapsulation reads past a correctly sized ciphertext

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Enc+ I, II and III AVX2 implementation
Discovery: Moderate
Exploitation: Every decapsulation reads 8–10 bytes beyond the ciphertext buffer; a fault is possible when the ciphertext ends at a page boundary; no disclosure shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16

The last compressed polynomial ends the ciphertext. The AVX2 `poly_decompress` decodes it with 16-byte loads: `_mm_loadu_si128(&a[i*8])` at levels I and III (`poly.c:348`) and `*(__m128i *)&a[i*6]` at level II (`poly.c:334`). The final iteration reads 8 bytes past the end at I and III and 10 bytes at II. The extra bytes do not change the output.

Under AddressSanitizer, decapsulating an honest ciphertext held in a heap buffer of exactly the ciphertext size reports a heap-buffer-overflow in `poly_decompress` called from `kem_dec` at all three levels. The same ciphertext with 16 bytes of padding is clean, and so are encapsulation and key generation, which decode the public key with a different routine. This affects ordinary callers that pass correctly sized buffers.

Fix: decode the last block from a padded local copy, or use loads no wider than the remaining input.

### Reproducing

```sh
sh kem-01/reproduce_short_ct.sh
```

The AVX2 part is skipped with a message on a CPU without AVX2.
