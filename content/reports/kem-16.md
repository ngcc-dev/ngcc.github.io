<!-- synchronized report: kem-16/report.md -->
Candidate: HARE
Family: Code-based (quasi-cyclic)
Archive: [HARE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/HARE.zip) (SHA-256: `718bb70eee268550fcef2a82e8eb9879c51ecfdbaefd6bfe2157e7639ffc8557`)

## kem-16-1: Headline DFR values lack a reproducible HARE calculation

Severity: Medium
Status: Proof gap
Layer: Design
Affected: HARE-128 and HARE-256 specification (HARE-2 and HARE-5)
Discovery: Moderate
Exploitation: Proof gap; no excessive failure rate or practical attack demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, Institute of Information Engineering, Chinese Academy of Sciences, with Anthropic Claude Opus 5.5 assistance
Date: 2026-09-29
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/I3GOGQ7HXLFUKK5E3I562VHM3VAGNSJ6/)
Follow-up source: [HARE team's 2026-10-11 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UKYU4SCJIR64WIH4OLJ25WJDP3IE7MPO/)

HARE's Table 2 claims decryption-failure probabilities below `2^-130` and `2^-258` for its submitted 128- and 256-bit sets. These two claims use the refined dependent-coordinate Model 2 in §6. The cited [Bitzer et al. artifact](https://gitlab.com/HQCCiphertextCompression/hqc-with-ciphertext-compression) implements Model 2 for HQC, but the archived HARE package provides no adaptation that produces HARE's convolution distribution and combined error/erasure failure count.

An independent implementation of the simpler Model 1 from §§5.1–5.3 gives `2^-121.4485` and `2^-239.2123`. These are short of Table 2's advertised bounds by about 8.6 and 18.8 bits, and short of the 128- and 256-bit security levels by about 6.6 and 16.8 bits. As a control, the same calculation reproduces Table 2's Model-1 figures for HARE-384 and HARE-512: `2^-384.9304` and `2^-519.4516`.

The code package's `PARAMETER_MANIFEST.tsv` also labels HARE-256's `<2^-258` value as “Model-1,” contradicting both the PDF's Model-2 label and the direct Model-1 recomputation. This appears to be a metadata error rather than evidence for either bound.

This does not show that HARE's true failure probability exceeds its target: Model 1 is a conservative upper bound, and Model 2 may be correct. It shows that the headline sets depend on a tighter candidate-specific numerical calculation for which no checkable artifact was submitted. Publishing that implementation and its inputs, or selecting parameters that meet the target under the conservative calculation, would close the gap.

### Reproducing

Run the standard-library implementation of specification §§5.1–5.3:

```sh
python3 kem-16/reproduce_model1_dfr.py
```

It recomputes all four values above and checks the two specification-published Model-1 controls before printing `CONFIRMED`.

### Proposed fixes

The team has published a [revised Model-2 evaluator](https://pqc-hare.info/downloads/hare-dfr-python-2026-10-09.zip). Its README lists HARE-1, -3 and -5; it does not list the affected HARE-2. The revised calculation is recorded without evaluating it, and the frozen submission remains the target.

## kem-16-2: Same-key multi-instance decoding misses three HARE targets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: HARE-256, HARE-384 and HARE-512 (HARE-5, HARE-7 and HARE-9)
Discovery: Moderate
Exploitation: About 2^255.44 work after 2^72 ciphertexts, 2^383.18 after 2^64, or 2^511.70 after 2^75
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-03
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5M6UUTE7ZUSDW7XRVMLAMZGNU55A4IYT/)
Follow-up source: [HARE team's 2026-10-11 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UKYU4SCJIR64WIH4OLJ25WJDP3IE7MPO/)

Additional reference: [May and Sá Diogo, ePrint 2026/517](https://eprint.iacr.org/2026/517)

Each HARE ciphertext exposes the uncompressed syndrome `u = r1 + h*r2`, where `h` is fixed by the public key and both errors have weight `wr` (Algorithm 4, physical p. 10; `_shared/hare_core/ref/hqc.c`). From `Q` ciphertexts and their public cyclic shifts, an attacker obtains `nQ` targets for one same-code Decoding-One-Out-of-Many search. Recovering one error pair decodes that ciphertext's message and derives its session key.

The pinned heuristic estimator gives the following first below-target points: HARE-256 at `Q=2^72`, time `2^255.440` and memory `2^103.356`; HARE-384 at `Q=2^64`, time `2^383.175` and memory `2^97.358`; HARE-512 at `Q=2^75`, time `2^511.699` and memory `2^109.820`. HARE-128 remains above its target at the `2^80` evaluation ceiling.

Further extension to Xiong and Wang's analysis: using the conservative ordinary code dimension `n`, rather than `n-2`, preserves all three crossings. Checking every observation exponent also moves HARE-512's first crossing from the reported grid point `2^76` to `2^75`; the preceding costs are `2^256.300`, `2^384.046` and `2^512.163`.

These passive attacks need no decapsulation oracle and stay within the `2^80` evaluation ceiling, but their first-crossing margins are only 0.56, 0.82 and 0.30 bits and the estimates require `2^97`–`2^110` bits of memory. The crossings use one pinned heuristic DS-DOOM estimator; alternate operation-count or memory-cost conventions could close these sub-bit margins. We reproduced the estimator calculations and the public ciphertext-to-session-key mapping; we did not execute the full decoding searches.

The team notes that this multi-ciphertext setting differs from the IND-CCA2 analysis in its submission and will examine its practical implications. The classification here concerns the stated NGCC evaluation budget, not an IND-CCA2 proof claim; no revised analysis has been evaluated.

### Reproducing

```sh
python3 kem-16/reproduce_multi_instance.py
make -C kem-16 reproduce-multi-instance
```

The first command requires NumPy and SciPy, hash-pins the estimator and checks each target crossing; set `NGCC_ESTIMATOR_PYTHON` to a suitable Python executable if they are not available to `python3`. The native witness links the submitted code and validates syndrome formation, rotations, decoded-message recovery, session-key recovery and a wrong-output control on all four shipped sets.

## kem-16-3: A failed allocation in HARE's symmetric wrappers returns success with a publicly computable key pair or an all-zero key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: HARE-128, HARE-256, HARE-384 and HARE-512, reference and optimized x86 implementations; the ARM SVE trees compile the same `_shared/hare_core/common` files (by source)
Discovery: Moderate
Exploitation: If one fixed-size allocation fails in key generation, `kem_keygen` returns 0 with a working key pair whose decapsulation key anyone can compute, so every session sent to it is readable; in encapsulation, `kem_enc` returns 0 with `K = 0`; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #95](https://github.com/ngcc-dev/ngcc-harness/issues/95)

HARE's wrappers in `_shared/hare_core/common/symmetric_api_pkc.c` return `void`. `xof_get_bytes`, `hash_i` and `hash_g` allocate framing buffers (`:118–119`, `:179`, `:207`) and write zeros to their output when an allocation fails or the contest `pseudoXOF` reports an error (`:120–138`, `:180–193`, `:208–221`). `crypto_kem_keypair` and `crypto_kem_enc` return 0 unconditionally (`common/kem.c:83`, `:151`). Algorithms 6 and 3 (physical pp. 10, 9) derive `seed_PKE` and the PKE seeds from a fresh `seed_KEM`; one failed allocation gives instead:

- `xof_get_bytes(seed_PKE)` (`kem.c:55`): `seed_PKE = 0`, so the key pair is HARE-PKE.KeyGen(0);
- `hash_i` in `hqc_pke_keygen` (`ref/hqc.c:44`): both PKE seeds are zero, and the stored `dk_PKE` is `0^SEED_BYTES`;
- `hash_g` in encapsulation (`kem.c:122`): `K = 0` and `θ = 0`.

Failing HARE's own framing allocation in the first two cases made two key generations from different DRBG seeds return the same public key, at all four levels in both trees. A key built from public data only (`pk` with KeyGen(0)'s `dk_PKE`, or with `dk_PKE = 0`) decapsulated an honest sender's key, and the owner's round trip still worked. Failing the helper's first `pseudoXOF` buffer instead gave the same key pair. The `hash_g` fault returned 0 with an all-zero key, which the receiver rejects. Unfaulted controls showed none of this.

The failing allocations are HARE's own and fixed in size (`SEED_BYTES + 1` and `3·SEED_BYTES + 1` bytes), so the attacker does not choose when they fail. The key-generation result, however, exposes a long-term key for good: it is one constant per level, recognisable from its public key. Hence High; the encapsulation path alone would be Medium.

Fix: Return a status from the wrappers through `hqc_pke_keygen`, `crypto_kem_keypair` and `crypto_kem_enc`, and clear the outputs on failure.

### Reproducing

```sh
sh kem-16/reproduce_keygen_alloc_failure.sh
```

The witness checks the cited lines, builds the reference sets with the CMake reference flags and the optimized sets with its x86 flags, and fails one allocation inside a chosen wrapper call. Each faulted key generation must let the public-data key decapsulate, and no unfaulted control may. It takes about 30 seconds.

## kem-16-4: The API wrapper returns a decapsulation-failure code on implicit rejection

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: HARE-128, -256, -384 and -512; the `kem_dec` wrapper of all twelve reference, optimized and additional (ARM SVE) trees
Discovery: Trivial
Exploitation: Ciphertext-validity oracle through the public return value; no standalone IND-CCA break demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XMXJFNDJKZ2TPGOYGAL3BMXVQFF6JOBE/)

HARE-KEM uses the HHK transform with implicit rejection (§3.5, physical p. 9). HARE-KEM.Decaps computes K̄ ← J(H(ek_KEM) ∥ σ ∥ c_KEM), replaces K′ by K̄ when decoding fails or the re-encryption differs, and returns K′ with no failure output (Algorithm 8 lines 10–14, physical p. 11). The shared core does this with a constant-time select (`_shared/hare_core/common/kem.c:207–213`) and then returns `compare_fail ? -1 : 0` (`:251`). The API_PKC `kem_dec` of every tree returns that value (`KEM_AlgorithmInstance.c:98`), as its comment states (`:82–84`). The core's `crypto_kem_dec` (`kem.c:265–268`), which always returns 0, is not used by the API.

A modified ciphertext of the correct size therefore reports its invalidity through the return value. At all four reference sets, a one-bit change to an honest ciphertext made `kem_dec` return −1 after writing a deterministic key that differs from the encapsulated one and equals the output of `crypto_kem_dec`; two honest ciphertexts returned 0 with their encapsulated keys.

The ICCS template asks `kem_dec` to return −1 when decapsulation is unsuccessful, and the HARE comments give that as the reason (`kem.c:261–263`). Explicit-rejection transforms can be secure, so the status alone is not an IND-CCA break; the finding is that the submitted API exposes the branch that the specified transform keeps implicit.

Fix: Return 0 after every decapsulation of a correctly sized ciphertext and reserve negative codes for API errors.

### Reproducing

```sh
sh kem-16/reproduce_rejection_status.sh
```

The script checks the return statement in the shared core and the call in all twelve wrappers, builds the four reference sets with the CMake reference flags, and decapsulates an honest ciphertext, a second honest ciphertext and the first with one bit flipped. It takes about 7 seconds.
