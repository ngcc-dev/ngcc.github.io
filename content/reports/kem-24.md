<!-- synchronized report: kem-24/report.md -->
Candidate: MORNING-Scabbard
Family: Lattice (Module-LWR)
Archive: [MORNING-Scabbard.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MORNING-Scabbard.zip) (SHA-256: `fdb6749116bddbb8a86074b9ab6f5f55d37540b92e3964906dede0b09c7faf4b`)

## kem-24-1: Encryption omits the specified rounding constant

Severity: High
Status: Probable
Layer: Implementation
Affected: Scabbard-128 and Scabbard-256; reference, optimized (AVX2) and Cortex-M4 encryption, and the Cortex-M4 re-encryption compare; failure rate quantified at Scabbard-128; Scabbard-512 applies the constant everywhere
Discovery: Trivial
Exploitation: Exact specification/source mismatch confirmed; measured noise supports an independent-atom single-coefficient model whose Scabbard-128 DFR lower bound is 2^-62.0 against the claimed 2^-99, putting expected failures inside the 2^64-query budget of §3.2.6; no natural failure observed and no failure-based or key-recovery attack attempted
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; Scabbard-128 failure-rate quantification by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-21
Follow-up source: [GitHub issue #312](https://github.com/ngcc-dev/ngcc-harness/issues/312)

Algorithm 10 forms encryption component `u` by adding the constant `h` before the `q`-to-`p` right shift, implementing nearest rounding. The scabbard128 and scabbard256 reference implementations omit `+h` and truncate instead. The scabbard512 source contains the specified addition and provides a direct comparison.

Re-encryption repeats the same altered operation, so functional KATs and the Fujisaki-Okamoto equality check remain internally consistent. Nevertheless, the ciphertext distribution and decryption-noise law differ from those used by the specification's correctness, decryption-failure, and IND-CPA analyses.

This is a confirmed implementation/specification mismatch in two of three parameter sets. No concrete distinguisher or key-recovery attack has yet been derived from the changed distribution, so the report does not claim a complete confidentiality break.

Extended on 2026-12-20: the omission also stands in the optimized and Cortex-M4 trees of both sets. The AVX2 `indcpa_enc` shifts with no `v_h1` add (`Optimized_Implementation/scabbard128/indcpa.c:99,104,109,114`; `scabbard256` `:124`–`:159`), while the same file's `indcpa_keypair` adds it (`:43,49,55,61`), and the Cortex-M4 `indcpa_enc` and `indcpa_enc_cmp` pass `h = 0` to `matrix_vector_mul_tobytes` (`Cortex_M4/scabbard/scabbard128/indcpa.c:39`, `:67`–`:72`), where `indcpa_keypair` passes `h1` (`:23`). Scabbard-512 applies the constant in all three trees.

Quantified at Scabbard-128, the deviation costs the published correctness claim under the standard independent-atom noise model. Encryption's rounding error becomes ρ = (A s′) mod 2^4, uniform on {0, …, 15} instead of centred on ±8, so modelling the per-coefficient decryption noise −⟨ρ, s⟩ − ⟨e1, s′⟩ + σ (`indcpa.c:96–102`) as 576 independent product atoms of each kind (with s and s′ from CBD(2), `cbd.c:29–35`) raises its standard deviation from 215.85 to 280.80 about a model mean of +248. Scanned at step 1 over the full q × q grid, the submitted Minal B2 decoder returns no symbol once either coordinate's noise leaves [−2564, 2563], with no interior holes, and one such coefficient fails the message whatever the other 63 carry. In exact integer arithmetic for that single-coefficient model, leaving [−2564, 2563] has probability 2^-62.0, which bounds the model's full-ciphertext failure rate from below without assuming independence across the 64 ciphertext coordinates, against the 2^-99 of Table 7 (physical p. 19). With Algorithm 10 line 5's `+h` restored the same model gives 2^-132.5, and with the ciphertext compression also rounded to nearest 2^-161.3; truncation with `v` rounded to nearest still gives 2^-74.3, so the omitted constant accounts for the breach on its own.

Section 3.2.6 (physical p. 24) allows an adversary "at most 2^64 queries to the decapsulation oracle" and concludes "2^64 × 2^-99 = 2^-35 for Scabbard-128"; at the modelled 2^-62.0 rate the same arithmetic gives about 3.9 expected failing valid ciphertexts inside that budget, and Theorem 5's additive q_RO · δ term (p. 21) is vacuous well before 2^80 random-oracle queries. In the real implementation the 576 product terms share `A`, `s` and `s′` rather than being independent, and no natural failure was observed; the 2^-62.0 tail probability itself therefore remains a model extrapolation, hence Probable (matching `kem-24-3`). Over 480,000 honest encapsulations per variant the measured noise has mean 255.6 and standard deviation 279.5 as shipped, against 253.8 and 215.9 with the constant restored, matching the model's spread ratio to 0.5% and running heavier than modelled in the far tail. The measured means sit +7.6 and +5.8 above the model's +248.0; this shift is largely explained by `σ`'s coset, as the model fixes `σ` on `0 mod 16` whereas the code's `σ = (v_q − m) mod 512` lies on `−m mod 16` (contributing about +6 on average over messages, up to +15), shifting the noise toward the positive failure boundary +2563. For the model bound to fall below 2^-99 the exhaustively verified decoder boundary would have to lie near 3190 rather than 2563, or the noise mean about 620 lower. No failure-boosting, key-recovery or oracle-exploitation work was attempted.

Fix: Add the specified rounding constant before the q-to-p shift of `u` in encryption for Scabbard-128 and Scabbard-256, in the reference `indcpa_enc`, the AVX2 `indcpa_enc` and the Cortex-M4 `indcpa_enc` and `indcpa_enc_cmp`, then regenerate the KATs; Scabbard-512 is already consistent.

### Reproducing

This is a source review, not a runnable attack. Fetch the official archive and
compare the encryption-component `u` rounding in the three reference variants:

```sh
IDS=kem-24 ./download.sh
./extract.sh kem-24
for level in 128 256 512; do
  sed -n '60,72p' "kem-24/Implementations/Reference_Implementation/scabbard${level}/indcpa.c"
done
```

The `u` shift is at lines 69, 67, and 69 respectively; only scabbard512 adds
`h1` first. Compare Algorithm 10 in `kem-24/kem-24-spec.pdf`.

```sh
sh kem-24/reproduce_dfr_h1.sh
NGCC_LONG=1 sh kem-24/reproduce_dfr_h1.sh
```

The second witness checks the cited lines in all nine implementation trees and the three specification pages, characterises the submitted Minal B2 decoder exhaustively at step 1 in all 16 symbols, evaluates the one-coefficient noise law under the independent-atom model in exact integer arithmetic for the shipped code, for Algorithm 10 line 5 and for each compression in isolation, with the Scabbard-256 and Scabbard-512 figures as controls, and measures 5.8 million noise coefficients per variant as shipped and with the constant restored. It requires the computed bound to miss 2^-99 and the measured moments to match the model; about 45 seconds on two jobs. NGCC_LONG=1 measures about six times as many encapsulations.

## kem-24-2: Unvalidated ciphertext and public-key lengths overrun buffers or bypass the comparison

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: scabbard128, scabbard256 and scabbard512: reference and optimized decapsulation; reference and optimized encapsulation (run) and Cortex-M4 encapsulation (same `kem_enc`, by source)
Discovery: Trivial
Exploitation: An oversized supplied length reads past a fixed stack buffer; a zero length skips re-encryption comparison, with predictable secrets confirmed and a plaintext-checking oracle; the reporters' key recovery is not independently reproduced. Both require a caller-supplied length that contradicts the ciphertext buffer; in encapsulation a public key shorter than its fixed size is read out of bounds and the call returns 0
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; encapsulation extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3VTQVWNN5WYL2NLZ34HKBH5IGKMPULVA/)
Follow-up source: [Cao et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/B2RYPKXMBW55CE4HBVGTBUI4IQMO2PC7/); [GitHub issue #225](https://github.com/ngcc-dev/ngcc-harness/issues/225)

Each `kem_dec` allocates `cmp[SCABBARD_CIPHERTEXTBYTES]` but passes the unvalidated `ct_len_bytes` to `verify(ct, cmp, ct_len_bytes)` (`KEM_scabbard128.c:111–124`; scabbard256 declares `cmp` at line 112). `verify.c:14–15` reads both arrays for that many bytes. With an actual ciphertext buffer longer than the fixed ciphertext size, this reads beyond `cmp`. Conversely, passing a full ciphertext buffer with `ct_len_bytes=0` compares no bytes, so a changed ciphertext bypasses the re-encryption rejection check. Both cases require a caller-supplied length inconsistent with the actual ciphertext; the latter is not a separate in-model attack. The forum post reports an AddressSanitizer reproduction on reference scabbard512; the source certificate checks the same path in all six reference and optimized trees.

A 2026-11-12 follow-up by Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang works out the zero-length case. Decapsulation then returns `KDF(K(m)‖H(ε))` for the decrypted message `m`. For an all-zero buffer, `m` is a fixed public message, so the returned secret is computable from the public key; we confirmed this at all three levels. Equal returned secrets also mean equal decrypted messages. The post uses this plaintext-checking oracle with single-coefficient `u` values to recover the long-term secret in 3,168, 4,608 and 9,216 queries for the three levels; we did not run that recovery. Every step still needs a caller that passes a full attacker-chosen buffer with declared length zero, so the classification is unchanged.

Extended on 2026-12-12: `kem_enc` never checks `pk_len_bytes`. It hashes the public key over the declared length (`KEM_scabbard128.c:84`; `:85` in scabbard256), and `indcpa_enc` then unpacks the fixed-size key (`:90`, `packing.c:29–30`). A public key one byte short, in a heap buffer of exactly the declared length, is read past its end in `unpack_pk` at all three levels of the reference and optimized trees, and `kem_enc` returns 0. Full-length controls are clean and round-trip. A longer declared length changes only the encapsulator's H(pk), so both calls return 0 with different keys; that caller error has no security effect.

### Reproducing

```sh
python3 kem-24/reproduce_implementation_findings.py --report-id kem-24-2
sh kem-24/reproduce_zero_length_ss.sh
sh kem-24/reproduce_short_public_key.sh
```

The first command is a source certificate; the sanitizer result is the forum's observation. The second builds each reference level and requires `kem_dec` with `ct_len_bytes=0` on an all-zero buffer to return the secret predicted from the public key for eight fresh keys, while the full-length control is rejected. The key recovery is not reproduced. The third builds the six reference and optimized trees with AddressSanitizer and requires the one-byte-short over-read and clean round trips; about 10 seconds.

## kem-24-3: The failure analysis omits the floored `v` residual

Severity: High
Status: Probable
Layer: Design
Affected: Scabbard-256 quantified; Scabbard-128 has a similar offset but was not modelled; Scabbard-512's residual is small
Discovery: Moderate
Exploitation: Measured noise supports a scalar model whose Scabbard-256 DFR lower bound is about 2^-66 as specified and 2^-43 as implemented, against the claimed 2^-125; no failure-based attack attempted
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-11-14
Original source: [Cao et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/B2RYPKXMBW55CE4HBVGTBUI4IQMO2PC7/)

Algorithm 10, line 8 (p. 11), compresses `v` by a right shift without a rounding constant, as all three reference trees do (`indcpa.c:77`, `:77`, `:79`). Decryption therefore sees a nonnegative residual, which for Scabbard-256 is uniform on `{0, 4, …, 508}`. The §1.5 noise term (p. 14) has no ciphertext-compression error, and the submitted DFR program models compression by nearest rounding (`joint_distribution_2d.c:114`). Table 7 (p. 19) claims δ = 2^-125 for Scabbard-256.

The forum post models one coefficient as 1,152 independent rounding-error/CBD(2) products plus that residual, and gives a surrogate full-ciphertext estimate 128p of 2^-58.2 with the specified `+h` on `u` and 2^-35.4 with the shipped truncation of kem-24-1. We reproduced that model exactly. Over the whole noise grid, the submitted Minal decoder (β = 0) rejects every symbol once either coordinate's noise leaves ±1024. Any one such coefficient therefore fails decryption, so its model probability bounds the DFR from below without any independence assumption: about 2^-66.1 as specified and 2^-42.9 as implemented.

We measured 2×10^8 noise coefficients per variant from 1.6 million honest encryptions under 6,400 keys. The mean offset was +255 in both variants (model +254), and the standard deviations agreed to 0.1%. Tails with thousands of events agreed within 3%, and the shipped tail at or above 800 (453 events) was 15% lighter than modelled. The specified variant's two events at or above 800 are merely consistent with the model's 1.1×10^-8. The failure probabilities themselves remain model extrapolations, hence Probable.

Even the lower bound misses the claimed δ by about 59 bits as specified. It makes Theorem 5's q_RO·δ term (p. 21) vacuous well before 2^80 random-oracle queries. Under §3.2.6's own failure-search model (p. 24), one failing valid ciphertext is also expected within about 2^66.1 decapsulation trials as specified and 2^42.9 as implemented, hence High. No failure-boosting or key-recovery attack was attempted. Scabbard-128's offset is about +250 against a two-dimensional decoder that was not modelled; Scabbard-512's residual is below 32.

### Reproducing

```sh
python3 kem-24/reproduce_dfr_vfloor.py
NGCC_LONG=1 python3 kem-24/reproduce_dfr_vfloor.py
```

The script checks the specification, source and DFR program, builds archived Scabbard-256 as shipped and with `+h` on `u`, and measures the noise of 160,000 encryptions per variant (1.6 million when long). It characterizes the submitted Minal decoder over the full noise grid. It requires the measured mean and spread to match the exact model, and tails within −20%/+25% wherever at least 400 events are expected. It then prints the model's lower bound and 128p. It does not measure a failure.

## kem-24-4: Scabbard-128 truncates three of every four public-matrix coefficients

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Scabbard-128 reference, optimized and Cortex-M4 implementations; Scabbard-256 and Scabbard-512 unpack correctly
Discovery: Moderate
Exploitation: Exact specification/source mismatch; the reporters' 4.7-bit Core-SVP reduction is not reproduced, and no attack is demonstrated
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-11-14
Original source: [Cao et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/B2RYPKXMBW55CE4HBVGTBUI4IQMO2PC7/)

`SampleMatrixUD` (p. 8) fills `A` through `BytesToPoly` (Algorithm 2, p. 7), giving uniform 14-bit coefficients for q = 2^14. Scabbard-128's `poly_modq_frombytes` masks each shifted byte with `0xff` (`poly.c:17–19`), so three of every four coefficients lose their upper six bits and lie in 0..255. The function is identical in the optimized and Cortex-M4 trees, and `gen_a` uses it for every matrix entry (`polyvec.c:27`). Re-encryption and the KATs use the same code, so functional tests pass. A conforming implementation would not interoperate, and the security estimates assume a uniform matrix.

The forum post exploits the four-position periodicity: it selects 432 equations and treats the 144 secret coefficients met only by small entries as correlated noise. Its Core-SVP estimate falls from 2^127.6 for the ordinary primal attack to 2^122.9, below the claimed 2^128 (Table 7). That estimate, its noise-whitening heuristic and the final recovery step are not validated. A confirmed matrix-distribution defect with an unresolved attack consequence is Medium.

### Reproducing

```sh
sh kem-24/reproduce_matrix_truncation.sh
```

The witness checks the three Scabbard-128 unpackers, then builds archived `gen_a` at each level and compares eight matrices with Algorithm 2 applied to the same XOF output. At Scabbard-128, 30,609 of 41,472 coefficients differ, and positions 1–3 never exceed 255. Scabbard-256 and Scabbard-512 match exactly.

## kem-24-5: If every secret-sampling allocation after the first fails, key generation returns a secret that anyone recovers from the public key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Scabbard-128, Scabbard-256 and Scabbard-512, reference and optimized implementations (Cortex-M4 `gen_s_packed` identical by source); recovery run at Scabbard-128 and -256, estimated at -512
Discovery: Moderate
Exploitation: If the helper's allocations fail for every secret polynomial after the first (ℓ − 1 failures in one key generation), `kem_keygen` returns 0 with a working key pair whose ℓ secret polynomials are equal; anyone recovers that secret from the public key by lattice reduction, in seconds to minutes at Scabbard-128 and -256 (about 2^65 estimated at -512), and decapsulates every later encapsulation to it; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; lattice recovery from the public key by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #111](https://github.com/ngcc-dev/ngcc-harness/issues/111)

Algorithm 3 (physical p. 8) gives each of the ℓ secret polynomials its own PRF output. `gen_s` instead decodes all of them from one stack buffer (`polyvec.c:41, 48`) and ignores the status of the contest `pseudoXOF` (`:46`). That helper returns before writing its output when its message or output allocation fails (`auxfunc.c:486, 493`), so `cbd` reads the previous polynomial's bytes and `s_i = s_{i−1}`; for `i = 0` it reads stack residue. `indcpa_keypair` has no error path, and `kem_keygen` returns 0 (`KEM_scabbard256.c:56, 66`), although its header promises a negative code on failure (`KEM_scabbard256.h:49`).

If the calls from `s_1` onward fail, `s = (s_0, …, s_0)` and the public key is `b_j = ⌊(Σ_i A_ij)·s_0 + h⌉`: ℓn rounding samples in only n = 64, 128 or 256 unknowns. At the Makefile flags, all six x86 builds returned rc 0 with equal polynomials and a key pair that decapsulated 8 of 8 honest encapsulations. An attacker holding only `pk` built this instance with the tree's own `gen_a` and `matrix_vector_mul`. BKZ recovered `s_0` at block size 10 in 1.8 s at Scabbard-128 (dimension 165) and at block size 40 in about 190 s at Scabbard-256 (dimension 289). The recovered key decapsulated 8 of 8 honest encapsulations, and the same reduction found nothing for an unfaulted key. Modelled as LWE with n unknowns, ℓn samples and a rounding error uniform modulo q/p, the lattice estimator gives 2^38.6, 2^40.6 and 2^65.1 for the three rank-one instances; the Scabbard-512 recovery was not run.

Every failing allocation is a fixed-size buffer inside the contest helper, which a caller cannot size, and no remote trigger is shown, so the entry is Medium although the exposed key is long-term. After a single failure the secret keeps rank ℓ−1, and no recovery is claimed. The same unchecked calls let a failed final KDF in `kem_dec` return the caller's unwritten `ss` with rc 0 (`KEM_scabbard256.c:129`).

Fix: Return the `pseudoXOF` status from `gen_a` and `gen_s` through `indcpa_keypair`, and have the KEM functions clear their outputs and return an error on failure.

### Reproducing

```sh
sh kem-24/reproduce_rank1_keygen.sh
NGCC_LONG=1 sh kem-24/reproduce_rank1_keygen.sh
LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kem-24/reproduce_rank1_estimate.py
```

The witness builds the six x86 trees with `malloc` wrapped and fails one or all `gen_s` allocations; an unfaulted control must keep ℓ distinct polynomials. With fpylll it recovers `s_0` from `pk` at Scabbard-128 (about 40 s in total) and, with `NGCC_LONG=1`, at Scabbard-256 (about 5 minutes), requiring 8 of 8 decapsulations; for an unfaulted key the solver must find nothing. The estimator script reads n, ℓ, q, p and η from `params.h` and needs lattice-estimator commit 53da598; it takes about 30 seconds.

## kem-24-6: The message coding reverses the bits of every nibble, so a peer that follows Algorithm 7 and BytesToBits does not interoperate

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Scabbard-128, -256 and -512; `poly_frommsg` and `poly_tomsg` of the reference, optimized and Cortex-M4 implementations (same lines); run on the reference trees
Discovery: Trivial
Exploitation: None; an implementation that follows Algorithms 7 and 8 with eq. (1.5) does not reproduce the KATs and agrees with the submitted code on no shared secret; the message distribution is unchanged
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #223](https://github.com/ngcc-dev/ngcc-harness/issues/223)

Scabbard.PKE.Encrypt passes the κ-byte message to EncodeMessage (Algorithm 10 line 7, physical p. 11). EncodeMessage maps the message bits `(m[4i], m[4i+1], m[4i+2], m[4i+3])` through MinalB2.Encode to coefficients `i` and `i + n/2` (Algorithm 7, physical p. 9), with `m0, m1` on the `⌊q/2⌉` columns of `G2` and `m2, m3` on `G1` (Algorithm 5 and eq. (1.7), same page). The only byte-to-bit conversion the specification defines is BytesToBits, least significant bit first (eq. (1.5), physical p. 7), which Algorithms 2–4 also call. The submitted `poly_frommsg` instead takes `m[4i+k]` from bit `j + 3 − k` of the byte, `j ∈ {0, 4}` (`poly.c:142–145`, scabbard128; the same in every tree), and `poly_tomsg` stores the decoded nibble the same way (`poly.c:124`, `minal.c:161–163`). The code is self-consistent, reverses every nibble relative to eq. (1.5), and matches no most-significant-bit-first reading either, which would put `m[0]` at bit 7.

We wrote EncodeMessage and DecodeMessage from Algorithms 5–8 and linked them in place of the two functions. Set to the code's bit order and constants, they agreed with the submitted build in 2,000 of 2,000 round trips in each direction at every level. With eq. (1.5)'s order and nothing else changed, the submitted decapsulation agreed with 0 of 2,000 such encapsulations, and the reverse was also 0 of 2,000, at all three levels, while each build agreed with itself. `kem_dec` reports success in every case through implicit rejection. The message is uniform, so no security consequence follows.

Fix: Take `m[4i+k]` from bit `j + k` and store the decoded `m_k` at bit `j + k` in all three trees, then regenerate the KATs; or state the nibble-reversed order in Algorithm 7.

### Reproducing

```sh
sh kem-24/reproduce_message_coding.sh
NGCC_LONG=1 sh kem-24/reproduce_message_coding.sh
```

The script checks the cited lines in all nine trees and builds the three reference levels four ways: as submitted, with the specification-written coding set to the code's order and constants (control), with eq. (1.5)'s order, and with eq. (1.7)'s constants. It cross-decapsulates 200 encapsulations per pairing (2,000 with `NGCC_LONG=1`). The default takes about 30 seconds.

## kem-24-7: The Minal B2 code uses (q−1)/2 and (q−1)/4 instead of q/2 and q/4, so a Scabbard-512 peer that follows eq. (1.7) agrees on about 2% of shared secrets

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Scabbard-512; reference, optimized and Cortex-M4 implementations (identical `minal.c`); Scabbard-128 and -256 use the same constants, but no ciphertext changes there
Discovery: Moderate
Exploitation: None; a Scabbard-512 implementation that follows eq. (1.7) agrees with the submitted code on about 2% of encapsulations; no failure-rate change shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #224](https://github.com/ngcc-dev/ngcc-harness/issues/224)

Eq. (1.7) builds `G2` from `⌊q/2⌉` and `G1` from `⌊q/4⌉` and `β` (physical p. 9); with q a power of two these are q/2 and q/4. `minal.c` sets `KEM_Q` to `SCABBARD_Q` (`minal.c:6`), but `SCABBARD_Q` is the mask q − 1 (`params.h:6`, 8191 at Scabbard-512). `B2_MINAL_HALF_Q` and `MINAL_Q` therefore become 4095 and `MINAL_ALPHA` 2047 (`:9–12`), and `minal_b2_code_encode` places each codeword one or two below the specified one (`:104–108`). Encryption subtracts the codeword before compressing `v` to ε_t + 2 bits (`indcpa.c:79`; Algorithm 10 line 8, physical p. 11), so the ciphertext changes whenever that subtraction crosses a compression boundary. With β = 550 and a 5-bit shift, this happens at Scabbard-512 for symbols with m0 = m2 = m3 = 1, or m1 = m2 = m3 = 1, one time in eight; over 128 coefficient pairs about 1.95% of ciphertexts stay identical. At Scabbard-128 and -256 the residues never reach the boundary.

We wrote the message coding from Algorithms 5–8, kept the code's bit order, and set the constants to q/2 and q/4. Against it, the submitted Scabbard-512 decapsulation agreed with 45 of 2,000 encapsulations (2.25%), and the reverse direction also gave 45 of 2,000; at Scabbard-128 and -256 both directions gave 2,000 of 2,000, and every build agreed with itself. The decoder's `& (SCABBARD_Q − 1)` mask (`:144–145`) clears a bit that `indcpa.c:102–104` always leaves zero. The reporter's exhaustive comparison of the two decoders found failure regions of equal size shifted by at most one unit, so no failure-rate consequence is claimed.

Fix: Define the constants from q (`KEM_Q` as `SCABBARD_Q + 1`), reduce with `& SCABBARD_Q`, and regenerate the Scabbard-512 KATs.

### Reproducing

```sh
sh kem-24/reproduce_message_coding.sh
NGCC_LONG=1 sh kem-24/reproduce_message_coding.sh
```

The script builds a copy whose message coding uses eq. (1.7)'s q/2 and q/4 with the code's bit order and cross-decapsulates it against the submitted build. It requires agreement below 10% at Scabbard-512, complete agreement at Scabbard-128 and -256, and complete self-agreement. The default takes about 30 seconds.
