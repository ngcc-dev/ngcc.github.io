<!-- synchronized report: kem-13/report.md -->
Candidate: DKEM (Ding Key Encapsulation)
Family: Lattice (Module-LWE)
Archive: [DKEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/DKEM.zip) (SHA-256: `862f40ba424253bae7fadbc9c2f54a568b77e0f97fba4728c5fd1e4e826dddc7`)

## kem-13-1: DKEM's rejection key does not bind the full ciphertext

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All DKEM parameter sets and submitted implementation families
Discovery: Trivial
Exploitation: Rejected ciphertexts sharing `c2` share a key; no IND-CCA or shared-secret recovery attack shown
Credit: Jieyu Zheng (GitHub @zhengjieyu)
Date: 2026-09-25
Original source: [ngcc-harness issue #16](https://github.com/ngcc-dev/ngcc-harness/issues/16)

Specification Algorithm 16 derives the rejection key as `KDF(rej || c2)`, omitting the `c1` component of `ct = c1 || c2`. The twelve submitted `dkecca.c` copies do the same (`dkecca.c:109–111`). Thus distinct rejected ciphertexts with the same `c2` return the same key, violating full-ciphertext key binding. With access to decapsulation outputs, comparing a ciphertext's key to that of a changed-`c1` ciphertext also distinguishes acceptance from rejection, contrary to the specification's §5.3 claim that implicit rejection provides no validity signal. This does **not** establish an IND-CCA break or a way to recover an honest party's secret key or session key; the submitted IND-CCA proof explicitly models this `c2`-only rejection derivation.

### Reproducing

```sh
make -C api harness
make -C kem-13
python3 kem-13/reproduce_rejection_binding.py \
  kem-13/lib/libDKEM-128.so kem-13/lib/libDKEM-256.so \
  kem-13/lib/libDKEM-512.so
```

For each parameter set, the witness checks an honest encapsulation, two distinct rejected `c1` values with the same `c2` and identical decapsulation keys, and a changed-`c2` control with a different key. It exercises the archived reference implementation; the identical rejection derivation in optimized and additional sources was checked statically.

## kem-13-2: Malicious public key defeats DKEM's contributory key derivation

Severity: Medium
Status: Confirmed
Layer: Design
Affected: DKEM-128, DKEM-256, and DKEM-512
Discovery: Trivial
Exploitation: Fresh encapsulations to a malicious public key produce a repeated, predictable key; protocol impact depends on how the key is used
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

The specification's §3 says DKEM is “contributory by construction” because both parties affect the reconciled secret. This claim fails for an attacker-supplied public key whose polynomial vector is zero. In Algorithm 11, the sender's product with that vector vanishes; the remaining doubled, small error produces a zero reconciliation signal and an all-zero raw shared secret. Algorithm 14 and `dkecca.c` then derive the final key from that raw secret alone, so fresh sender coins and distinct ciphertexts all yield the same `KDF` output. The ciphertext's `c2` also exposes the coins because it XORs them with the zero raw secret. This holds for each submitted parameter set and does not depend on weaknesses of the placeholder hash functions.

The witness gives 64 distinct ciphertexts but one shared key across 64 encapsulations for each parameter set, versus 64 distinct keys with an honestly generated public key. For DKEM-128 and DKEM-256 the repeated key is exactly `sm3hash(256, 0^32)`. This is a malicious-public-key contributiveness and key-binding failure; it does not establish an IND-CCA break for honestly generated keys or show that a recipient accepts these ciphertexts under an honestly generated secret key. Including fresh sender input in the final key derivation would prevent this particular repeated-key outcome; any broader public-key or ciphertext binding claim needs its own analysis.

### Reproducing

```sh
make -C api harness
make -C kem-13
python3 kem-13/reproduce_malicious_key.py \
  kem-13/lib/libDKEM-128.so kem-13/lib/libDKEM-256.so \
  kem-13/lib/libDKEM-512.so
```

For each parameter set, the witness encapsulates 64 times to an honestly generated public key (control: 64 distinct keys) and 64 times to the same key with its polynomial vector zeroed and `rho` kept. It checks distinct ciphertexts and distinct `c2` values but a single key, and for 32-byte keys that the key equals `sm3hash(256, 0^32)`. The source-level trace, identical in all three `Reference_Implementation/DKEM-*` instances, is Algorithm 11's zero public vector, `dkecpa.c:174–186` (the sender's reconciled secret), `dke_utils.c:97–105,172–176` (signal and raw-secret extraction), and `dkecca.c:65–76` (the final key and `c2`).

## kem-13-3: A 16-bit NTT butterfly silently breaks honest DKEM-512 sessions

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: DKEM-512 scalar reference, NEON, Cortex-M4, and auto-detected natural-order AVX2 intrinsic paths; the official packed-assembly AVX2 build is unaffected
Discovery: Moderate
Exploitation: Honest encapsulation and decapsulation disagree about once per 2^11 trials; no key recovery demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-28
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GD3QWKLXKTRIRKCMKCOHTFRLBQN3REES/)
Follow-up source: [DKEM/DKEX/ADKEX team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NRJXWUW3IRBVMQZEGW3DNPUVK6PW7YLG/), [Sun Shuzhou's recheck](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XCBIRRBK5PRUUSJ6OWVVCFC5B43UHLXS/), and [the team's wider-backend update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/R6FDY3X75YFNUEMAUMEXLMTC5CCWPCY7/)

Table 1 and §3.4 claim a DKEM-512 reconciliation-failure probability of at
most about `2^-167`. The scalar forward NTT instead stores both butterfly sums
in `int16_t` (`DKEM-512/ntt.c:78–88`). With `q = 7681`, legitimate lazy
intermediates can exceed the signed 16-bit range and wrap on the submitted
platform. The corrupted decapsulation transform then fails re-encapsulation
and selects the implicit-rejection key, but the API still returns success. Sun
reports an observed honest mismatch rate near `2^-11`; this also invalidates
the shipped implementation's §5.2.5 failure-boosting estimate. The `q = 3329`
DKEM-128 and -256 sets have substantially more headroom and are controls.

### Follow-up Analysis

The team confirms 12 mismatches in 20,000 and 21 in 40,000 scalar DKEM-512 sessions, as well as the same defect in the submitted NEON and Cortex-M4 backends. Its official packed-assembly AVX2 build reduces between layers and is unaffected. Sun's follow-up confirms the repair on those paths but reports 21 failures in 24,000 sessions through the natural-order AVX2 intrinsic chain selected by default when the sources are built without `DKE_NTT512_PACKED`; this is not the official optimized build. Instrumentation made every observed overflow/failure depend only on the public ciphertext, which supports limiting this finding to correctness rather than secret-key leakage.

The team's later review confirms the same missing reductions in the non-default `DKE_NTT512_RB` and `DKE_NTT512_ASM` forward transforms. It reports fixed-scalar equivalence over 700,000 transforms per configuration and no failures in its post-fix session tests; the official packed path remains unchanged.

### Proposed fixes

The team's [fix commit](https://github.com/dkemdkex/dkem-dkex/commit/8e3417a) proposes Barrett-reducing all coefficients after the length-64 and length-8 forward-NTT layers in the reference and NEON code, and reducing between the two four-layer Cortex-M4 passes. This section records the proposal without evaluating it.

For the three natural-order AVX2 configurations, the team proposes the corresponding changes in [commit `5900418`](https://github.com/dkemdkex/dkem-dkex/commit/5900418). This section records that proposal without evaluating it.

### Reproducing

```sh
make -C api harness
make -C kem-13
python3 kem-13/reproduce_ntt_overflow.py \
  kem-13/lib/libDKEM-128.so kem-13/lib/libDKEM-256.so \
  kem-13/lib/libDKEM-512.so
```

With a fixed DRNG seed, the witness finds a silent DKEM-512 mismatch within
2,000 honest sessions while 3,000 sessions in each lower set agree. It checks
that `kem_dec` returns `0` on the mismatching session. This is a deterministic
failure witness, not an independent statistical estimate of the `2^-11` rate
or a failure-oracle key-recovery attack.

## kem-13-4: DKEM ignores input lengths before fixed-size reads

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEM-128, -256, and -512 API implementations; runtime witness on the reference DKEM-128 decapsulator
Discovery: Trivial
Exploitation: Malformed-input out-of-bounds read and process termination; no disclosure demonstrated
Credit: DKEM / DKEX / ADKEX team
Date: 2026-10-01
Original source: [Team's PKC Forum follow-up](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HDVKBBLQ27XTZDNG5KU6BECX3Y4TT754/)

`kem_enc` discards `pk_len_bytes`, and `kem_dec` discards both `sk_len_bytes` and `ct_len_bytes`, before the implementation parses fixed-size objects (`KEM_AlgorithmInstance.c:39–55`). A caller-supplied truncated key or ciphertext is therefore read beyond its allocation. The team confirms the same pattern in every DKEM implementation and reports reproducing it with AddressSanitizer.

The local witness passes a one-byte-short honest ciphertext to the reference DKEM-128 decapsulator and requires an AddressSanitizer heap out-of-bounds read. It demonstrates no returned memory disclosure, write, or control-flow effect, so the finding is Low.

### Proposed fixes

The team's [fix commit](https://github.com/dkemdkex/dkem-dkex/commit/c6c2faa) proposes validating every input length before reading input or drawing randomness and returning `-2` for a mismatch. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kem-13 reproduce-truncated
```

## kem-13-5: DKEM returns an unwritten key buffer when its KDF fails and a stale-stack key pair when its seed expansion fails

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEM-128, -256 and -512 key generation and DKEM-512 encapsulation and decapsulation, reference implementation (optimized, AArch64 and Cortex-M4 trees identical by source)
Discovery: Moderate
Exploitation: If the KDF's allocation fails, encapsulation returns success without writing the shared secret, and decapsulation of an invalid ciphertext returns the caller's buffer instead of the rejection key; the value returned is whatever the caller's buffer held; if the seed-expansion allocation in key generation fails, `kem_keygen` returns 0 with the DRNG coins published as the matrix seed and the secret sampled from an unwritten noise seed
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; DKEM-512 consequence and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to key generation by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LZTZZMTHFMSIZEDJ63DMV2PP2F7AK4OK/)
Follow-up source: [GitHub issue #217](https://github.com/ngcc-dev/ngcc-harness/issues/217)

At DKEM-512 the 64-byte key-derivation function `dke_kem_kdf` calls the contest's `pseudohash` through a `void` path (`dkecca.c:31–38`). When the helper's internal allocation fails, it returns without writing the output. Encapsulation then returns 0 with the shared-secret buffer untouched. Decapsulation writes the rejection key with the same KDF (`dkecca.c:111`) and then substitutes the real key only for a valid ciphertext. If that KDF fails on an invalid ciphertext, the caller receives its own unwritten buffer in place of the pseudorandom rejection key. DKEM-128 and DKEM-256 use a 256-bit SM3 call that does not allocate.

With a zero-filled caller buffer, the witness observed an all-zero shared secret from encapsulation and from decapsulation of an invalid ciphertext, both with return code 0; unfaulted controls returned nonzero keys. The returned value is not produced by the candidate: it is the caller's prior buffer contents, which are predictable only when the caller clears or reuses that buffer.

Extended on 2026-12-12: key generation expands the coins in place with `dke_hash_g`, a `void` wrapper around the contest `pseudoXOF` (`dkecpa.c:35–36`, `dke_hash.c:45–50`), at all three levels. When the helper's first allocation fails, rho in the public key is the raw DRNG coins and the noise seed σ is never written, so s and e come from stale stack. In 12 of 12 fresh processes per set `kem_keygen` returned 0 with the coins as rho, a working key pair and a secret other than the specified one. Between processes 31, 31 and 53 of the 32, 32 and 64 σ bytes varied (`build.sh` flags), so the DKEM-512 secret comes from at most 2^424 seeds (2^296 with the harness flags). At -128 and -256, σ held part of the secret `z`. No public value was found in σ and no search was run.

Reclassified from Medium to Low on 2026-11-23. The returned value is the caller's own buffer, which an attacker can predict only if the caller cleared or reused it.

### Reproducing

```sh
sh kem-13/reproduce_unwritten_kdf.sh
sh kem-13/reproduce_keygen_hash_g.sh
```

The witness builds reference DKEM-512 with `malloc` wrapped to fail the KDF's allocation once and checks the encapsulation and invalid-ciphertext decapsulation paths against unfaulted controls.

The second script fails the seed-expansion allocation of key generation in 12 fresh processes per set and requires rc 0, the coins in the public key and a working key pair with another secret, with unfaulted controls; about 3 seconds.

## kem-13-6: AVX2 matrix sampling reads past its stack buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEM-128 and DKEM-256 optimized (AVX2) implementation; DKEM-512 and the reference implementation are not affected
Discovery: Trivial
Exploitation: About 2.5% of 128-level and 10% of 256-level matrix expansions read 4 bytes past a 504-byte stack buffer; the bytes do not affect the output; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #49](https://github.com/ngcc-dev/ngcc-harness/issues/49)

`DKE_gen_matrix` squeezes 504 bytes into a stack buffer (`random_sampling.c:1411`) and passes them to the AVX2 `rej_uniform` (`avx2/rejsample_avx2.c:166`). Its eight-candidate loop tests `pos + 12 <= buflen` but loads 16 bytes (`:241–242`). When at most 248 of the first 328 candidates are accepted, the loop runs at `pos = 492` and reads `buf[492..507]`. Only the first 12 loaded bytes reach the shuffle. This happens for 0.64% of polynomials, 2.5% of 2×2 matrices and 9.8% of 4×4 matrices. `kem_keygen`, `kem_enc` and the re-encryption in `kem_dec` each expand a matrix.

Built with the `build.sh` flags under GCC AddressSanitizer, DKEM-128 and DKEM-256 report this 4-byte stack overflow within 400 key generations. A copy with 16 spare bytes in `buf` is clean and produces the same public keys.

The tests `ctr <= len - 32` and `ctr <= len - 8` are unsigned. When a polynomial needs a second squeeze (0.83% of polynomials), the remaining `len` is below 32, the tests wrap, and up to 112 further values are stored past `len`. The AVX2 `poly` union is aligned to 256 bytes and occupies 768 bytes (`poly.h:14–17`), so these stores stay inside it and are not read. AddressSanitizer reported no write in 3,000 DKEM-128 round trips.

Fix: Test `pos + 16 <= buflen` in the eight-candidate loop, and `ctr + 32 <= len` and `ctr + 8 <= len` in both loops.

### Reproducing

```sh
sh kem-13/reproduce_avx2_rej_uniform.sh
```

For the 128- and 256-bit sets the script checks the cited lines and builds the DKE core of the optimized tree with AddressSanitizer. It runs 400 key generations and requires the 16-byte read past `buf`. A copy with a 16-byte larger `buf` must be clean and give the same public keys. It takes about 35 seconds.
