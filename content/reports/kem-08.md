<!-- synchronized report: kem-08/report.md -->
Candidate: BW-KEM
Family: Lattice-based KEM
Archive: [BW-KEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/BW-KEM.zip) (SHA-256: `a1f8a079df7d55576209f45fcf00afd700fc60c0b18d758d572585ccea594ae3`)

## kem-08-1: C128 decapsulation branches on decrypted coefficients

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BW_KEM_C128 reference implementation
Discovery: Trivial
Exploitation: Secret-dependent branch trace before ciphertext validation; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23
Follow-up source: [BW-KEM team's confirmation and fix](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SRZRQZCBXGYWB4IFIMUWO6EFETFPRRYP/)

Decapsulation computes `mp = v - sᵀu` from the recipient secret and chosen ciphertext (`indcpa.c:321-331`), then branches on the sign of each centered coefficient while converting it to a message (`poly.c:174-193`). GCC `-O2` retains a conditional `jns`; the FO comparison occurs later (`kem.c:155-170`). The same submitted routine is also embedded in the related AFS-KEX C128 implementation. This establishes secret-dependent control flow, not a measured remote oracle or a transferable KyberSlash key-recovery attack; see `constant_time.md`.

The BW-KEM team confirmed the branch and reports that its AVX2 path was already branch-free.

### Proposed fixes

The [BW-KEM team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SRZRQZCBXGYWB4IFIMUWO6EFETFPRRYP/) proposes mask-based arithmetic in the reference, ARM, performance-optimized, and resource-optimized C128 implementations. This section records the proposal without evaluating it.

### Reproducing

```sh
ref=kem-08/Implementations/Reference_Implementation/BW_KEM_C128
cc -O2 -std=c99 -DBWKEM128_INTERNAL_COMPAT -DBWKEM128_USE_ICCS_AUXFUNC \
  -I"$ref" -Iapi -S "$ref/poly.c" -o - |
  sed -n '/bwkem128_poly_tomsg:/,/\.size[[:space:]]*bwkem128_poly_tomsg/p' |
  grep -E '\bjns\b'
```

The source trace and compiled branch are reproducible; no timing-based extraction is claimed.

## kem-08-2: AVX2 Barnes–Wall decoders branch on decrypted values

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Resource-optimized AVX2 BW_KEM_C256 and C512; performance- and resource-optimized AVX2 BW_KEM_C128. The performance-optimized C256 and C512 trees extract bits with `pext`
Discovery: Moderate
Exploitation: Local branch trace of the decoded message bits, or of one parity per decoded block, before ciphertext validation; no extraction demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
The resource-optimized C256 and C512 decoders turn the decoded lattice point into message bits with `extract_masked_bits_u64`, which loops over a constant mask and executes `if ((value & lowest_mask_bit) != 0)` for each bit (`BWcoding.c:9–25`, called at `:80`). `value` is the decoded form of `v − sᵀu`, so the branch outcomes are the message bits recovered with the private key. Decapsulation reaches this before the re-encryption check. The submitted flags are `-Os -march=x86-64 -mavx2`.

Both AVX2 C128 trees decide between two candidate decodings with `if(xor_sum)`, the parity of four hard decisions on the same secret-dependent value (`BWcoding.c:75`).

A branch-trace observer of one decapsulation therefore reads the decoded message, from which the shared secret follows, or one parity bit per block for C128. No timing oracle or extraction was built. The performance-optimized C256 and C512 trees use `_pext_u64` at the same point and have no such branch.

Constant-time fix (easy, hence Low): build the result with shifts of the masked bit, or select with a mask.

### Reproducing

```sh
d=kem-08/Implementations/Optimized_Implementation
sed -n '9,25p' "$d/resource-optimized/BW_KEM_C256_AVX2/BWcoding.c"
grep -n 'if(xor_sum)' "$d"/*/BW_KEM_C128_AVX2/BWcoding.c
grep -n '_pext_u64' "$d/performance-optimized/BW_KEM_C256_AVX2/BWcoding.c"
```

This is a source witness; the last command shows the branch-free control.

## kem-08-3: The API wrapper returns a decapsulation-failure code

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BW_KEM_C128, C256 and C512; the `KEM_AlgorithmInstance.c` wrapper in the reference, AVX2 and ARM implementations
Discovery: Trivial
Exploitation: Ciphertext-validity oracle through the public return value; no standalone IND-CCA break demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

BW-KEM is specified with an implicit-rejection Fujisaki–Okamoto transform: decapsulation of an invalid ciphertext returns a pseudorandom key and no failure symbol (§4.2). The inner `crypto_kem_dec` does this with a constant-time select. The contest wrapper then undoes it: after `cmov(ss, kr, KYBER_SSBYTES, (uint8_t)!fail)` it executes `if (fail != 0) return KEM_API_DECAP_FAILURE;` (`KEM_AlgorithmInstance.c:119–123` in reference C128; the same statement is in every wrapper).

A modified ciphertext of the correct size therefore reports its invalidity through the return value and through a branch on the comparison result. Explicit-rejection transforms can be secure, so this alone is not an IND-CCA break; the finding is that the submitted API contradicts the specified implicit-rejection contract.

### Reproducing

```sh
grep -rn --include=KEM_AlgorithmInstance.c -B3 'return KEM_API_DECAP_FAILURE' \
  kem-08/Implementations/Reference_Implementation/BW_KEM_C128
```

This is a source witness. The listing shows the select followed by the failure return in `kem_dec`.

## kem-08-4: BW-KEM-c128 draws the encryption error e1 from B6, while Fig. 2 and the stated failure rate use B5

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BW-KEM-c128 in all six C128 trees (reference, performance- and resource-optimized AVX2, ARM reference, m4fspeed, m4fstack); C256 and C512 are not affected
Discovery: Moderate
Exploitation: None; c128 ciphertexts differ from those of Fig. 2, and by the method that reproduces Table 2 the submitted code fails at 2^-127.5 rather than 2^-138.3, so about 2^-47.5 failures are expected in 2^80 decapsulations
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #88](https://github.com/ngcc-dev/ngcc-harness/issues/88)

BW-PKE.Enc draws both encryption errors from one distribution, `(e1, e2) ∼ β^l_η2 × β_η2` (Fig. 2, line 3, physical p. 15). Corollary 1 (physical p. 23) and the variance `σ² = lNσ1²(σ1² + σ2² + σεu²)` of §5.2 (physical p. 26) also take `e1` from `B_η2`. For c128, Table 2 (physical p. 28) gives `(ηs, ηe, ηct) = (6, 6, 5)` and `δ = 2^-138.14`. The C128 `params.h` sets `KYBER_ETA1` to 6 and `KYBER_ETA2` to 5 (`params.h:53–55, 88–89`). `indcpa_enc` draws `e1` with `poly_getnoise_eta1`, from `B6`, and `e2` from `B5` (`indcpa.c:278–279`, reference C128). The other five C128 trees make the same call. The C256 and C512 trees draw `e1` with `poly_getnoise_eta2`, and there the two parameters are equal.

We rebuilt 6,000 reference c128 ciphertexts under three keys from the library's own primitives. Drawing `e1` with the `η1` sampler reproduced every `u`, and drawing it with Fig. 2's `η2` sampler reproduced none. `v` matched under both, and every ciphertext decrypted correctly.

Under the specification's model, a Chernoff bound reproduces Table 2 for c128, c256, c384 and c512 within 0.4 bits. With `e1 ∼ B6` it gives 2^-127.49 for c128, against 2^-138.27 with `B5`; the exact tail of the same model is 2^-134.03, against 2^-144.87. The specification sets no numeric failure target, and failures remain out of reach within 2^80 decapsulations.

Fix: Draw `e1` with `poly_getnoise_eta2` in every C128 tree and regenerate the KATs, or specify `e1 ∼ B_ηe` in Fig. 2 and Corollary 1 and restate δ.

### Reproducing

```sh
sh kem-08/reproduce_e1_distribution.sh
```

The script checks the cited calls in all six C128 trees and the C256 and C512 controls. It then builds the reference C128 tree with a driver that rebuilds each ciphertext's `u` under both hypotheses; the code's choice must match every `u`, and Fig. 2's none. Finally it evaluates the failure model, with c256, c384 and c512 as Table 2 controls. It takes about 20 seconds and needs NumPy.

## kem-08-5: A failed hash allocation gives a fixed C256/C512 key pair or an all-zero encapsulated key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: BW-KEM C256 and C512 in all six trees (reference, performance- and resource-optimized AVX2, ARM reference, m4fspeed, m4fstack; run on the reference, the other five by source); C128 is not affected
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest pseudohash fails, key generation returns 0 with one fixed key pair per level whose decapsulation key anyone can compute, or encapsulation returns 0 with an all-zero shared secret; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #105](https://github.com/ngcc-dev/ngcc-harness/issues/105)

At C256 and C512 `kyber_iccs_hash_g` calls the contest `pseudohash(512, …)` or `pseudohash(1024, …)` and, if it fails, zeroes its output and returns `void` (`symmetric-iccs.c:31–35`, reference). The helper first allocates a copy of its input (`auxfunc.c:229`, `:358`) and returns `MEMORY_ALLOCATION_FAILED` without output if that fails. Key generation derives `(ρ, σ) := G(d ‖ k)` with this hash (`indcpa.c:218` at C256, `:225` at C512), and `crypto_kem_keypair_derand` returns 0 regardless (`kem.c:37`), so the check in `kem_keygen` (`KEM_AlgorithmInstance.c:77`) never fires. Encapsulation derives `(K, r)` with the same hash (`kem.c:93`, `:98` at C512) and copies `K` to the shared secret.

Failing that 35-byte (C256) or 67-byte (C512) allocation once in `kem_keygen` gave identical public keys for two DRBG seeds, with `ρ = 0`. A third party's own faulted key generation, from an unrelated seed, gave the same decapsulation key and recovered an honest, unfaulted sender's key to the victim, while the owner decapsulated normally. Failing the first allocation of `kem_enc` returned 0 with an all-zero shared secret, and the recipient rejected the ciphertext. Unfaulted controls gave distinct keys and no third-party decapsulation. At C128 `hash_g` is SM3, which does not allocate.

The allocations have fixed sizes and are inside the contest helper, which a replacement need not have; the attacker does not choose when they fail. The candidate's defect is discarding the helper's status: `prf`, `xof_squeezeblocks` and `rkprf` zero their output in the same way (`symmetric-iccs.c:64–66, 85–86, 98–99`).

Fix: Return the helper's status from `hash_g`, `prf`, `xof_squeezeblocks` and `rkprf` through the KEM core, and return an error from `kem_keygen` and `kem_enc`.

### Reproducing

```sh
sh kem-08/reproduce_hash_alloc_failure.sh
```

The witness checks the cited lines, and the same zeroing `hash_g` in the other five trees, builds the reference C128, C256 and C512 with `malloc` wrapped, fails the first allocation of `kem_keygen` and of `kem_enc`, and compares with unfaulted runs; C128 is the negative control. It takes about 2 seconds.
