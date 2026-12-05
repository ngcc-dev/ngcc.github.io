<!-- synchronized report: kem-20/report.md -->
Candidate: MAMBA-Frost
Family: Lattice-based (learning with quantization)
Archive: [MAMBA-Frost.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MAMBA-Frost.zip) (SHA-256: `ae363dbefd69d64e99987b64105d60bfa376d97c8b58b055665761559c44c78b`)

## kem-20-1: Fail-open key generation creates publicly decapsulatable keys

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All ten reference MAMBA-Frost and MAMBA-Frost-CC instances; optimized implementation excluded
Discovery: Moderate
Exploitation: An allocation failure during key generation returns success and makes every subsequently encapsulated shared secret recoverable from the public key; remote triggering is not demonstrated
Credit: Yamin Liu, with AI assistance
Date: 2026-10-04
Original source: [Liu's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XYDLYDGUCEQ6QPUCAL3T3RWJBIIGPDU4/)

Reference key generation calls `frost_mul_add_as_plus_e` to compute the public matrix product (`Frost/src/kem.c:262`). That function returns zero when its `N×N` `calloc` fails (`frost_macrify_reference.c:64–70`), but the caller ignores the result. Its zero-initialized `B_raw` is then packed into a public key corresponding to secret matrix `S = 0`, while the stored secret key still contains the sampled nonzero `S`, and key generation returns success.

Anyone with the faulty public key can build the accepting-path secret-key layout `[S=0 | pk | H(pk) | z]`; `z` is irrelevant when ciphertext verification succeeds. The all-zero packed matrix makes faulty public keys recognizable from their public bytes, so an observer can scan for them. Forced-allocation tests recover the sender's shared secret from ordinary ciphertexts in all ten reference instances, while decapsulation with the returned holder key fails. On this host, an ordinary `RLIMIT_AS` of 22–32 MiB reaches the same MAMBA-Frost-512 state without interposition or candidate-code changes. No remote method of forcing the allocation failure is claimed. The optimized implementation does not allocate this matrix and is excluded.

### Proposed fixes

The original post proposes checking the matrix-product return values and propagating pseudo-XOF failures, zeroizing partial outputs, and returning an API error on failure. This records the proposal without assessing it.

### Reproducing

```sh
make -C kem-20
python3 kem-20/reproduce_fail_open.py
python3 kem-20/reproduce_rlimit.py
```

The first witness interposes only the identified matrix allocation. For every reference instance it confirms that key generation reports success, the zero-secret layout recovers the encapsulated key, and the returned holder secret does not. It copies the stored `H(pk)` field from the holder key while using the remaining secret-key bytes only as a negative control; `H(pk)` is publicly computable from `pk`. The second witness uses util-linux `prlimit` and scans for the host-dependent address-space window in which the same fail-open state occurs without interposition.

## kem-20-2: Decapsulation branches on the sign bit of every secret coefficient

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All ten MAMBA-Frost and Frost-CC parameter sets; reference, optimized and native implementations
Discovery: Trivial
Exploitation: Local branch trace of the secret matrix's sign pattern on every decapsulation; with the complete pattern the estimated key-recovery cost falls below every level (MATZOV 2^120.4 at Frost-128), but no trace was measured and no key recovered
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; lattice-cost estimate by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-11-15
Follow-up source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 21

Decapsulation unpacks the secret matrix `S` and sign-extends each coefficient with a branch: `if ((S[i] & (1u << (PARAMS_SECRET_COEFF_BITS - 1u))) != 0u)` (`Frost/src/kem.c:492–496`). The loop runs over all coefficients on every call. `kem.c` is the same in every tree apart from banner and assertion macros. The specification requires implementations to "avoid secret-dependent branches and secret-dependent memory accesses" (§8.3, p. 20).

GCC 15.2 keeps the branch at `-O1`, `-O2`, `-O3` and `-Os`, and the harness-built libraries contain it (`test $0x4,%dl; je` in Frost-128, `test $0x2,%dl; je` in Frost-512). A branch-trace observer learns the sign bit of every coefficient. For the sets with coefficients in {−1, 0, 1} that is the exact set of −1 positions; for Frost-128 it is the set of negative coefficients. The pattern is fixed per key, so the observer is local.

With the whole pattern, the public-key instance loses much of its secret. At Frost-256 and Frost-512 (η_s = 1) the −1 entries become known. The remaining 966 and 1,950 coordinates of each column are binary, with about n/4 ones. At Frost-128 (η_s = 2) each entry is confined to {−2, −1} or {0, 1, 2}, and is modelled by the geometric mean of its conditional standard deviations. Table 3 (physical p. 10) uses the lattice-estimator's MATZOV model as its main model. In that model (commit `53da598`), the dual-hybrid estimate for the public key falls from 2^131.8 to 2^120.4 at Frost-128, from 2^257.1 to 2^179.4 at Frost-256, and from 2^513.2 to 2^350.8 at Frost-512. In ADPS16 core-SVP the figures are 2^96.1, 2^156.5 and 2^332.5. These costs assume a complete, error-free pattern from a channel that was not measured, and none is a practical recovery.

Fix: sign-extend arithmetically, for example by XOR and subtraction of the sign-bit mask. The entry is Low because no channel was measured and this local change removes the branch.

### Reproducing

```sh
make -C kem-20
objdump -d --no-show-raw-insn kem-20/lib/libMAMBA-Frost-128.so |
  awk '/<crypto_kem_dec[^>]*>:/{p=1} p' | grep -A1 'test   $0x4,%dl'
```

The output shows the test of the coefficient's sign bit followed by a conditional jump inside `crypto_kem_dec_Frost128`. This is a compiled-branch witness; no timing was measured.

The lattice estimate needs the lattice-estimator at commit `53da5982597709ba0fdf94ea37a84d822310fd84` and a Python interpreter that provides `sage.all`:

```sh
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  mamba run -n sage python kem-20/reproduce_sign_leak_estimate.py
```

It checks the branch in the source, reproduces the Table 3 public-key figure within half a bit as a control, and prints the estimate with the signs known. Frost-128 takes about a minute; `NGCC_LONG=1` adds Frost-256 and Frost-512.

## kem-20-3: A failed XOF makes the encapsulated key computable from the ciphertext

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All ten MAMBA-Frost and MAMBA-Frost-CC instances, reference and optimized implementations; the native SHAKE implementation is not affected
Discovery: Moderate
Exploitation: If one XOF allocation fails, encapsulation or decapsulation returns success with a shared secret computed from the ciphertext alone, or with an all-zero shared secret; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; recovery witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/M65AQWRSK3S2AKWWKTNCLROB5XTWQG5U/)

`api_pseudo_xof` zeroes its output when the contest's `pseudoXOF` fails, but it returns `void` (`common/sha3/fips202.c:24–37`), so `shake` callers cannot see the failure. Three such calls in `Frost/src/kem.c` matter:

- `shake(G2out, ...)` at `:354` derives the noise seed `seedSE` and the key `k`. If it fails both are zero, the noise is expanded from a fixed seed, and the shared secret is `shake(ct ‖ 0)`.
- The final `shake(ss, ...)` in encapsulation at `:413` returns an all-zero shared secret.
- The final `shake(ss, ...)` in decapsulation at `:573` does the same for an honest ciphertext.

In every case the function returns 0. In all 20 trees, failing each of these allocations once gave a shared secret that the attacker recomputed from the ciphertext alone, while the honest party's key disagreed. Unfaulted controls round-trip.

These paths are separate from the key-generation `calloc` in this report and also affect the optimized trees. The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-20/reproduce_xof_zero_secret.sh
```

The witness wraps `malloc` to fail exactly the targeted allocation by its size and order and compares the returned key with the attacker's value.

## kem-20-4: S, R, U and V are filled and serialised column by column against the specified row-major order

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All ten MAMBA-Frost instances (Frost-128 to Frost-512, Frost-CC-128 to Frost-CC-512); reference and optimized implementations
Discovery: Moderate
Exploitation: An implementation that follows the specified matrix order derives a different public key from the same seed, and the submitted decapsulation implicitly rejects its ciphertexts; no security consequence
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #83](https://github.com/ngcc-dev/ngcc-harness/issues/83)

The specification defines `S ∈ Z^(n×ℓr)`, `R ∈ Z^(m×ℓs)`, `U ∈ Z^(n×ℓs)` and `V ∈ Z^(ℓr×ℓs)` (§2.1, physical p. 7). Section 9 serialises matrices "in row-major order unless stated otherwise" (physical p. 22), §9.6 fills the CBD draws into `S` and `R` "in increasing row-major order" (physical p. 24); nothing states otherwise. Section 9.9 requires sampling and packing to match the reference output (physical p. 26).

The code stores all four transposed. Draw `t` of `XOF(0x5F ‖ seedSE)` becomes `S[t mod n][t div n]`: `kem.c:248–256` fills the array in draw order and the product `A·S` reads it as `s[k*PARAMS_N + j]` (`frost_macrify_reference.c:118`). `R` is filled the same way (`kem.c:358–366`). `U = AᵀR` and `V = B̂ᵀR + Encode(M)` are stored at `out[k*PARAMS_N + i]` and `out[k*PARAMS_NBAR_R + i]` (`frost_macrify_reference.c:194–196, 262–264, 302–307`) and packed in that order (`kem.c:385, 406`). Only `B` is row-major.

A public key rebuilt from the key-generation draws with an independent `A·S` equals the library's key when `S` is filled column-major and never when it is filled row-major. Ciphertexts rebuilt from the same coins in the specified order, or with only one of `R`, `U`, `V` in that order, decapsulate to a different key in every trial; the code-order rebuild equals the library ciphertext. From the same seed the packed `S` in the secret key is the same byte string under both readings. The CBD draws and dithers are independent and identically distributed, so the order changes no distribution.

Fix: state in §9 and §9.6 that the draws fill `Sᵀ` and `Rᵀ` row by row and that `U`, `V` and `S` are serialised as `Uᵀ`, `Vᵀ` and `Sᵀ`.

### Reproducing

```sh
sh kem-20/reproduce_matrix_order.sh
```

The witness includes the unmodified core of each reference tree, rebuilds the public key and ciphertext in both orders with its own expansion of `A`, and decapsulates them with `crypto_kem_dec`; the code-order rebuilds are the controls. About a minute; `NGCC_LONG=1` adds the optimized trees.
