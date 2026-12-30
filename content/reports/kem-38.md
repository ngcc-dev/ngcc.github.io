<!-- synchronized report: kem-38/report.md -->
Candidate: UVW Key Encapsulation Mechanism
Family: Code-based
Archive: [UVW-KEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/UVW-KEM.zip) (SHA-256: `f9a1b135ea16aca0c974861732e03cd3164f1288f33ff150ff66c98326b75bcb`)

Further analysis: [generic decoding and structural estimates](https://github.com/ngcc-dev/ngcc-harness/blob/main/kem-38/decoding_analysis.md) give context but establish no additional finding.

## kem-38-1: UVW-512 derives its encryption pair from only 256 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-512 reference and optimized implementations
Discovery: Trivial
Exploitation: Approximately 2^256 H1-seed trials
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

UVW-512 claims 512-bit classical security. The specification models `H1(m)` as a hash directly into the full encryption pair `(r,e)`, but the implementation first hashes `m` to a fixed 32-byte seed and then deterministically expands that seed into `(r,e)`.

An attacker can enumerate the at most `2^256` H1 seeds, expand each candidate `(r,e)`, and test the public equation `c1 = rG + e` against the challenge. A match recovers `m = c2 XOR H3(r,e)` and therefore the session key. This caps the implemented UVW-512 confidentiality at 256 classical bits and 128 quantum bits under generic search, independently of its nominal code-decoding parameters. The 256-bit intermediate is not specified by the PDF, so this is an implementation rather than specification-level break.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id kem-38-1
```

The `kem-38-1` check verifies the 512-bit claim and `H1` type in the PDF and the 32-byte H1 seed in the submitted source.

## kem-38-2: UVW exposes a stable list-decoding failure oracle

Severity: High
Status: Confirmed
Layer: Design
Affected: UVW-KEM reference implementation, all parameter sets
Discovery: Trivial
Exploitation: Decryption-failure oracle; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The decapsulator returns `-2` when randomized PKE list decoding fails, but `-1` when decoding succeeds and a later hash or re-encryption check fails. These paths are also dramatically separated in time because the failing decoder exhausts its retry bound.

For one deterministic UVW-128 key and valid ciphertext, flipping ciphertext bit 0 returned `-2` after about 49.3 seconds; flipping bit 846 returned `-1` after about 0.81 seconds on the same host. Thus an attacker can distinguish a secret-dependent decoder failure through both API status and a roughly 60-fold timing gap. This supplies the oracle primitive used by reaction attacks, but this audit has not yet converted it into full secret-key recovery.

Constant-time fix (hard, hence High and Design): returning one status code is easy, but the timing gap comes from the randomized list decoder running to its retry bound on failure. The only known constant-time approach is to always do the failure path's work, about 49 s instead of 0.8 s per decapsulation in the measurement above. No competitive constant-time decoder is supplied or known, so the leakage is a property of the specified design rather than of this code.

### Reproducing

```sh
make -C kem-38 lib/libUVW-KEM-128.so
python3 security/kem_mutation_oracle.py \
  kem-38/lib/libUVW-KEM-128.so --bits 0,846
```

The seeds, mutations, return codes, and timings are deterministic. The slow `-2` witness takes about 50 seconds on the audit host.

## kem-38-3: Stateful timing reactions recover UVW-KEM-128 shared secrets

Severity: High
Status: Probable
Layer: Side-channel
Affected: UVW-KEM-128 reference implementation; higher sets not tested
Discovery: Non-trivial
Exploitation: About one million chosen-ciphertext decapsulation calls; 2.8 hours reported on 32 logical threads
Credit: Tianyuan Xie and Yamin Liu (openHiTLS team; with AI assistance)
Date: 2026-09-24
Original source: [NGCC PKC Forum post and attached reproducer](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/A6PUI23BHC7YNE5UQ3SMRO33GDBWCF2P/)
Follow-up source: [Black-box timing recovery and attached PoC](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XLK4PVBFDFWXQA4QXKNBPNQRKKITR5OW/)

UVW's secret monomial transform hides column pairs and their ratios. A chosen ciphertext whose error has a nonzero equal-scaled value in a hidden pair changes the list decoder's behavior. Conditioning public error samples on that reaction identifies pair/ratio triples; a public `Δ` projection then cancels the duplicated component, exposes a generalized Reed–Solomon image, and permits decoding a fresh ciphertext and deriving its exact 512-bit shared secret.

The follow-up removes the earlier observation-channel gap. `uvw_rs_list_decode` can return a positive candidate count without producing a valid `r2`, and `uvw_pke_dec` treats every positive count as success and continues with that state. A chosen primer ciphertext makes the leftover state repeatable; the following malformed target then takes either a fast path or an expensive recovery loop. The reporters measured about 0.12–0.17 seconds versus 14.5–15.2 seconds and used only the return code and wall-clock duration of unmodified `kem_dec`.

The PoC scans about 410,000 logical targets. Each sample consists of one primer and one target decapsulation, and confirmations bring the total to about one million calls. Its attack decisions consume only the public key, ciphertexts, and black-box timings; the locally generated secret key and honest shared secret are used to instantiate the decapsulation oracle and check the final answer. The reported 32-thread run ends with `success=1 shared_secret_match=1` after about 2.8 hours. Source inspection confirms this separation, and a clean independent replay reproduced the calibration but did not complete the full scan; the finding therefore remains Probable rather than Confirmed. Higher parameter sets and remote-network timing are untested. The attack is independent of weaknesses in the contest hash/XOF placeholders.

This complete shared-secret recovery shows that UVW-KEM-128 needs timing countermeasures. The submission does not claim that the list decoder or full decapsulation is constant-time, however, so the side-channel finding is High rather than Critical under the classification policy.

### Reproducing

Download the follow-up [forum attachment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XLK4PVBFDFWXQA4QXKNBPNQRKKITR5OW/attachment/4/poc.zip) (SHA-256 `0a7655e2b7f569d8f178db4bcfc59aa71b494331f5462aa54eb8607b1055c109`), unpack it, and follow its `README.md`. Use the source at ngcc-harness commit `fe1a9fe61348178218fce5e1a1f0c553b6e37f58`, or the byte-identical archived UVW-KEM-128 source. The principal commands are:

```sh
T=$(mktemp -d)
curl -fL -o "$T/poc.zip" \
  'https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XLK4PVBFDFWXQA4QXKNBPNQRKKITR5OW/attachment/4/poc.zip'
printf '%s  %s\n' '0a7655e2b7f569d8f178db4bcfc59aa71b494331f5462aa54eb8607b1055c109' "$T/poc.zip" | sha256sum -c -
unzip -q "$T/poc.zip" -d "$T"
git clone https://github.com/ngcc-dev/ngcc-harness.git "$T/ngcc-harness"
git -C "$T/ngcc-harness" checkout fe1a9fe61348178218fce5e1a1f0c553b6e37f58
cd "$T/poc"
UVW_REF="$T/ngcc-harness/kem-38/Implementations/Reference_Implementation/UVW-KEM-128" \
  ./build_clean_blackbox_2026_09_28.sh
mkdir -p result
BB_NPROC=12 BB_PROBE_SHARDS=8 BB_SCAN_SHARDS=1000 \
  BB_STATE="$PWD/bb_state" \
  python3 run_blackbox_break_2026_09_28.py 2>&1 | tee result/blackbox-run.log
```

This is an hours-long CPU experiment. A successful run ends with `success=1 shared_secret_match=1`.

## kem-38-4: Unused c1 bits make ciphertexts malleable without changing the key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-128 and UVW-KEM-512 reference implementations; UVW-KEM-256 has no unused bits
Discovery: Trivial
Exploitation: One decapsulation query on a byte-distinct copy of the challenge ciphertext
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

The packed `c1` field ends with 4 unused bits, which `decompress_gf_array` ignores. Decapsulation compares the decoded `c1`, `c2` and `d` (`KEM_AlgorithmInstance.c:436,475–476` in UVW-KEM-128; `:433,480` in UVW-KEM-512), and the key is `H4(m', c1, c2)` over the decoded values (`:483` in 128; `:488` in 512). Setting any unused bit yields a different ciphertext with the same key. The submission claims IND-CCA security, which is trivially violated.

The specification's Algorithm 9 (§1.2.2) checks equality of the received `(c1, c2, d)` with the re-encryption before returning the key. It defines these as algebraic objects and gives no byte-padding rule. The alias enters through the submitted `decompress_gf_array` parser, which drops the unused bits before equality and key derivation.

### Reproducing

```sh
python3 kem-38/reproduce_padding_alias.py          # add 512 for UVW-KEM-512 (minutes)
```

## kem-38-5: The implementation's final decryption failures expose UVW's hidden pairs

Severity: High
Status: Lead
Layer: Implementation
Affected: UVW-KEM-128 reference implementation; the same 1,000-attempt cap is present in the higher sets
Discovery: Moderate
Exploitation: About 2^53 honest encapsulation/decapsulation trials for the UVW-128 pair-recovery stage
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N2M32DODRHH53N6CQRXVSY3J77PZEWEK/)

The submitted decoder caps its information-set search at 1,000 attempts (`KEM_AlgorithmInstance.c:1256,1262,1354–1355` in UVW-128). Exact enumeration gives final-failure rates `2^-43.317`, `2^-42.144`, and `2^-41.729` for the 128-, 256-, and 512-bit implementations. An encapsulator knows the honest shared secret and can therefore recognize implicit rejection without a timing measurement. The specification's Algorithm 5 instead returns to Step 9 and chooses another information set without giving an attempt limit, so these final-failure rates are properties of the submitted implementation, not of the written algorithm.

Conditioning ciphertext errors on final UVW-128 failures exposes repeated coordinate pairs and their field ratios. A simulation using only 1,000 final failures recovered all 430 hidden pair/ratio triples; obtaining those failures costs about `2^(43.3+10) = 2^53.3` honest encapsulation/decapsulation trials. Tianyuan Xie and Yamin Liu demonstrated the public projection and generalized Reed–Solomon decoding stages needed for shared-secret recovery in their [openHiTLS UVW report and PoC](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/A6PUI23BHC7YNE5UQ3SMRO33GDBWCF2P/), but the timing-free artifact did not combine and rerun the complete recovery. The candidate-specific path is well below the 128-bit claim, but this remaining integration and scale gap makes the finding High and a Lead rather than a demonstrated primary break.

### Proposed fixes

The original post proposes stating the overall rather than per-attempt decryption-failure rate and including it in the Fujisaki–Okamoto bound. It says that making the rate negligible requires changing the decoder or parameters, rather than adding more retries.

### Reproducing

```sh
python3 kem-38/reproduce_dfr_reaction.py
```

The dependency-free witness recomputes all three exact rates and performs the failure-only 430-pair recovery. It does not execute the roughly `2^53` honest queries or the later key-recovery stages.

## kem-38-6: UVW-256 and -512 leak retry matrices

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-256 and UVW-KEM-512 reference implementations
Discovery: Trivial
Exploitation: Up to about 0.73 GB or 2.91 GB leaked by one 1,000-attempt decapsulation
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N2M32DODRHH53N6CQRXVSY3J77PZEWEK/)

Every information-set retry allocates `GU_I1` and `GU_I1_inv`, each a `k1 * k1` matrix of 16-bit field elements, but neither the retry nor success path frees them (`KEM_AlgorithmInstance.c:1312–1336` for UVW-256 and `:1313–1336` for UVW-512). At 1,000 attempts this leaks about 0.73 GB for `k1=427` and 2.91 GB for `k1=853`. In UVW-256, the allocation-failure branch also calls `free(I1)` at line 1315 even though `I1` is a stack array, causing undefined behavior once allocation fails. UVW-128 places the matrices on the stack and does not have the retry leak. No memory disclosure or controlled write is demonstrated.

### Reproducing

```sh
python3 kem-38/reproduce_dfr_reaction.py
```

The witness checks both allocation paths and derives their byte counts from the archived parameters.

## kem-38-7: UVW-KEM resets the external DRBG for key expansion and re-encryption

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-128, -256 and -512 reference implementations
Discovery: Trivial
Exploitation: Serialized secret keys and FO re-encryption depend on the particular external RBG stream; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

Encapsulation derives `H1(m)` and resets an external DRBG to sample `(r,e)`; decapsulation repeats the reset from `H1(m')` before re-encryption (`KEM_AlgorithmInstance.c:312–330,411–426`). Secret-key parsing likewise reconstructs `GU`, `GW` and `D` by resetting local DRBG contexts from stored seeds (`:1485–1616`). Correctness and serialized-key interpretation therefore depend on one particular ICCS DRBG stream.

The archive is internally consistent and this finding adds no key recovery. The deterministic operations should use a specified XOF/PRG.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-38-7
```

## kem-38-8: Cubic-jet syzygies recover UVW's secret structure from the public key

Severity: Critical
Status: Confirmed
Layer: Design
Affected: UVW-KEM-128, with key recovery and decapsulation demonstrated; UVW-KEM-256, where the distinguishing step is confirmed on a submitted key but recovery was not run; UVW-KEM-512 has the same structure, but neither step was run
Discovery: Non-trivial
Exploitation: From a UVW-KEM-128 public key alone, the twin pairing, scalings and Reed–Solomon description are recovered in under a minute on 28 cores, after which every ciphertext decapsulates in about 0.4 seconds; the method is polynomial in `n`
Credit: Liping Wang (wanglp, NGCC PKC Forum sender) for the cubic-jet distinguishing route; syzygy key recovery and full-size decapsulation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-26
Original source: [Liping Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/D2DTPPLQWKGE3QZQCTDEMXYPKPGHXH4A/)

UVW's IND-CPA theorem (Theorem 3, physical p. 19) assumes that the Generalized (U+V, U+W) Code Distinguishing problem is hard (physical p. 16). The specification argues that distinguishing amounts to finding codewords of the form `(u,u)D`, and that this takes exponential time when `k1 = k2` (physical pp. 22–25). The forum post instead applies the order-2, degree-3 multiplicity method of [Ghoshal, Ishai, Jain and Sun](https://eprint.iacr.org/2026/1630) and [Weis](https://eprint.iacr.org/2026/1984) to shortened public codes of dimension `Θ(√n)`, and claims polynomial-time key recovery at all three levels without describing the extraction.

The distinguishing step works as described. Shorten the public code at `n/2 − k_l` random positions and view its `n'` columns as points in `F_q^{k_l}`. Then count the cubic forms whose gradient vanishes at every point, which by Euler's identity also vanish there to order two. For random points, this is the generic `max(0, C(k_l+2,3) − n'·k_l)`. On public keys from the frozen reference key generation, the count exceeds that by `k2 − k_l + 2`:

- UVW-KEM-128 at `k_l = 53`: 800 against 636.
- UVW-KEM-256 (`q = 857`, `n = 1708`) at `k_l = 74`: 1,983 against 1,628.

Random codes of the same shape give exactly the generic count. So does the twin structure with a random block in place of the Reed–Solomon generator, so the excess comes from the hidden Reed–Solomon component.

The excess also yields the secret structure. When the jet system has no more rows than cubic monomials, its row dependencies form a space of dimension `k2 − k_l + 2`. Split each dependency into one `k_l`-sized block per surviving column. A column whose twin also survives the shortening has rank-1 blocks, the twins carry the same coefficient vector, and the block direction lies on the line through the two columns. Its coordinates give the ratio of the twins' secret scalings. A column whose twin was shortened has rank-2 blocks. Three adaptive rounds pair all 430 twin classes of a UVW-KEM-128 key. Each round, at `k_l = 53`, finds a 164-dimensional dependency space of a 25,599 × 26,235 system in about 16 seconds.

Subtracting each scaled twin pair gives a `[430, 215]` code whose square has dimension 429, so it is a generalized Reed–Solomon code. Sidelnikov–Shestakov then recovers its support and multipliers up to the eight Möbius maps that fix the public complement `{0, 431, 432, ∞}` of `α = (1, …, 430)`. Each of the eight is a valid description of the code.

For a ciphertext, the attacker forms the same pairwise differences of `c1` and list-decodes them with the submitted Guruswami–Sudan decoder. The `w = 116` errors leave about 640 error-free coordinates, which determine `r` from `(I_k | T)`. That gives `e`, then `m = c2 ⊕ H3(r, e)`, the `d = H2(m)` check, the full `H1(m)` re-derivation and `K = H4(m, c1, c2)`.

The attack recovers an equivalent decapsulation description: the pairing, scalings and one of the eight Reed–Solomon descriptions. This is not necessarily the victim's byte-for-byte secret key, but it decapsulates the victim's ciphertexts. The following results come from separate local runs and were scored against the secret key, monomial map and sender secrets. None of these enters the attack.

- **Structure recovery:** on five fresh frozen UVW-KEM-128 key pairs, all 430 pairs and all 430 scaling ratios were correct. On the four keys where it was scored, one of the eight Reed–Solomon descriptions matched the secret support exactly, with proportional multipliers.
- **Decapsulation:** across four key pairs, the recovered key decapsulated 18 of 18 fresh ciphertexts to the sender's shared secret. Each passed the `d` check and the re-derivation.
- **Controls:**
  - A ciphertext under a different key pair fails to decode.
  - A flipped `c1` bit fails to decode.
  - A flipped `c2` bit fails the checks.
  - A random code yields no dependencies.

This breaks UVW-KEM-128 confidentiality from the public key alone, and refutes the code-distinguishing assumption at both measured levels. The jet system has `Θ(n^{1.5})` rows and columns, so dense elimination costs `O(n^{4.5})` per round. The post's figures for full key recovery, `2^53.68`, `2^57.75` and `2^61.56` bit operations, were not checked. UVW-KEM-256 key recovery and both UVW-KEM-512 steps were not run. They would need 68,672- and about 186,000-row systems respectively.

Later publication: [Yongge Wang, *Hidden Curves and Short Duals: Cubic Jets, Dual Leaks, and the Limits of Masked-Code Encryption*](https://eprint.iacr.org/2026/2710) develops the cubic-jet analysis and predicts a deficiency at every UVW parameter set. Its separate RLCE results concern constructions outside the NGCC submission. This pointer does not extend the full-size UVW recovery demonstrated here beyond UVW-KEM-128.

### Reproducing

```sh
sh kem-38/reproduce_jet_distinguisher.sh                 # scaled models and controls
NGCC_LONG=1 sh kem-38/reproduce_jet_distinguisher.sh     # adds a full-size UVW-KEM-128 count
sh kem-38/reproduce_key_recovery.sh                      # full UVW-KEM-128 key recovery
```

The distinguisher certificate counts jets for model keys at `n` = 140 and 200, with twin-shape and random controls that must match the generic count. Its long mode generates a fresh frozen UVW-KEM-128 public key and repeats the count at `n = 860`, `k_l = 53`, with a random control.

The key-recovery witness is a smaller check than the local runs above. It builds the frozen UVW-KEM-128 reference key generation and encapsulation (`uvw_sender.c`) and produces one key pair with three ciphertexts. It then recovers the structure from the public key alone (`uvw_key_recovery.c`) and decapsulates the ciphertexts with the submitted list decoder (`uvw_attack_decaps.c`). All three sender shared secrets must be reproduced. Three controls must fail: a ciphertext from a second key pair, a flipped `c2` bit, and a flipped `c1` bit. Recovery reads the secret monomial map only after the structure file is written, to score the pairing. The witness needs OpenMP and about 1.4 GB, and took about one minute on 28 cores. The UVW-KEM-256 count is not part of either script.

## kem-38-9: A failed coin-seeding allocation makes the encapsulated key computable from the ciphertext

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-128, -256 and -512, reference and optimized implementations
Discovery: Moderate
Exploitation: If one helper allocation fails, encapsulation returns success under fixed coins; anyone recovers the message and the encapsulated key from the ciphertext alone; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #97](https://github.com/ngcc-dev/ngcc-harness/issues/97)

Algorithm 8 derives the coins as `(r, e) = H1(m)`, masks `c2 = m ⊕ H3(r, e)` and sets `K = H4(m, c1, c2)` (physical p. 15). `kem_enc` hashes `m` to a 32-byte seed and expands it through a local DRBG with `init_random_number(&drng_h1, seed_h1, 32)`, discarding the status (`KEM_AlgorithmInstance.c:322` in UVW-KEM-128, `:318` in -256, `:319` in -512), although it checks every `kem_hash` call. `SM3_DRNG_Instantiate` clears the context and then allocates a 55-byte seed buffer; if that fails it returns an error with the context still all zero (`drng.c:243–248`). The coins then come from the all-zero state, which is the same for every message and key, and `kem_enc` returns 0.

In all six trees the witness fails that allocation once per encapsulation. An attacker holding only the ciphertext expands `(r0, e0)` from an all-zero state, computes `m = c2 ⊕ H3(r0, e0)` and `K = H4(m, c1, c2)`, and matched the returned key in every faulted call and in no unfaulted control. The receiver's re-encryption check rejects the ciphertext (`:475–479`), so the exposure is the encapsulator's copy of the key and anything it protects. Key generation drops the same status (`:1494,1552,1609` in UVW-KEM-128); at UVW-KEM-128 such a failure returned a key pair whose honest decapsulations fail with `-2`. In decapsulation (`:421`) a failure ends in rejection.

The failing allocation is a fixed-size buffer inside the contest's `drng.c`, KEM inputs have fixed sizes, and no way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Fix: check every `init_random_number` status and fail closed, or expand the coins with a specified XOF that does not allocate.

### Reproducing

```sh
sh kem-38/reproduce_enc_alloc_failure.sh
```

The witness wraps `malloc` to fail the first 55-byte allocation of `kem_enc`, the `drng_h1` seed buffer, in two faulted and two unfaulted encapsulations per tree. It checks the receiver's decapsulation at UVW-KEM-128 and -256, and at -512 only with `NGCC_LONG=1`. It takes about 85 seconds; the long mode adds about three minutes per tree.

## kem-38-10: Encapsulation ignores the declared public-key length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-128, -256 and -512, reference and optimized implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public key; no disclosure shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #103](https://github.com/ngcc-dev/ngcc-harness/issues/103)

`kem_enc` names `pk_len_bytes` only in its signature (`KEM_AlgorithmInstance.c:305–306` in UVW-KEM-128) and passes `pk` to `uvw_pke_enc_deterministic` (`:333`), which decompresses a full-size public key through `uvw_unpack_pk` (`:1636,1473`). Decapsulation checks its secret-key and ciphertext lengths (`:374–376`); encapsulation does not. A public key one byte short, in a heap buffer of exactly the declared length, produces an AddressSanitizer heap-buffer-overflow read in `decompress_gf_array` (`:1944`) in all six trees; full-length controls are clean. Callers that always pass the advertised public-key size are unaffected.

Fix: return an error unless `pk_len_bytes == kem_get_pk_len_bytes()`.

### Reproducing

```sh
sh kem-38/reproduce_short_pk.sh
```

The witness builds the six trees with AddressSanitizer and requires a clean full-length call and the over-read for the one-byte-short key. It takes about 20 seconds.

## kem-38-11: Overlapping first decapsulations race on the lazily built COMB_TABLE and crash

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-128, -256 and -512, reference and optimized implementations (same `init_comb_table`; source); run for reference UVW-KEM-128
Discovery: Moderate
Exploitation: When two threads make a process's first `kem_dec` calls at the same time, the process can die with SIGSEGV (2 of 400 two-thread processes); no wrong key was returned
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; crash consequence by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3DOLTCON6AYPDQLT7BEHU6JC4GFGLEGI/)

Every decapsulation calls `init_comb_table` from `uvw_rs_list_decode` (`src/list_decoding.c:277` in UVW-KEM-128). It tests the file-scope `comb_initialized` without synchronisation, stores a fresh, uninitialised pointer array in the file-scope `COMB_TABLE`, and only then allocates and fills the 1,300 rows; the flag is set last (`:32–34`, `:68–81`). A second thread that enters meanwhile replaces `COMB_TABLE`. GCC 15.2 reloads `COMB_TABLE` and the row pointer before each element store, so the first thread then writes through an uninitialised pointer, and a thread that finishes first sets the flag and reads rows the other has not allocated. The allocations are not checked (`:71`, `:73`, `:85`).

We built reference UVW-KEM-128 with the CMake flags (`-O3 -flto -funroll-all-loops`) and the ICCS `get_random_number` serialised; in each fresh process two threads called `kem_dec` at once. 2 of 400 processes died with SIGSEGV; 200 single-thread processes never failed. The initialisation takes about 83 µs, and the threads reached it a median 3.4 ms apart on our loaded machine. Slowing only the 10-byte row allocations by 5 µs each, with the code unchanged, crashed 22 and 26 of 30 two-thread processes; one thread, or two threads after an earlier decapsulation, never failed. No wrong key was returned.

The ICCS API does not promise thread safety, and the single-threaded game is unaffected; the crash can only happen while the table is first built.

Fix: build the table once, under `pthread_once` or as a constant table, and check the allocations.

### Reproducing

```sh
sh kem-38/reproduce_comb_table_race.sh
NGCC_LONG=1 sh kem-38/reproduce_comb_table_race.sh
```

The script checks the initialisation in all six trees, builds reference UVW-KEM-128 with the CMake flags, and runs 30 two-thread fresh processes with the row allocations slowed, with single-thread and initialised controls, in about a minute. `NGCC_LONG=1` adds 400 unmodified two-thread processes and 100 single-thread ones, about ten minutes.

## kem-38-12: UVW-KEM decapsulation leaks unzeroed expanded secret keys and ciphertext buffers on rejected ciphertexts

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-128, -256 and -512, reference and optimized implementations (`src/` and `include/` are byte-identical between Reference and Optimized at each level; `CMakeLists.txt` differs only by `-march=native` in Optimized)
Discovery: Trivial
Exploitation: Each unauthenticated ciphertext rejected early at RS list decoding or the `num_I < k1` check (e.g., `RAND_CT`, `rc = -2`) leaks 0.89 / 3.49 / 13.90 MiB (929,724 / 3,656,892 / 14,572,780 B) of heap memory containing the full unzeroed expanded `private_key_t` (`temp_sk`) plus `kem_ciphertext_t` (`kct`) with zero retries; by contrast, a post-decode `c2`/`d` check failure (`BAD_C2`, `rc = -1`) frees `temp_sk` and leaks only `kct` (1,784 / 3,480 / 6,952 B; `sk_net = 0, kct_net = 1`, alongside the separate `kem-38-6` retry-matrix leak at -256/-512); heap denial of service and secret-key retention on the heap, with no memory disclosure or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #477](https://github.com/ngcc-dev/ngcc-harness/issues/477)

Across all six submitted trees (`{Reference,Optimized}_Implementation/UVW-KEM-{128,256,512}/src/KEM_AlgorithmInstance.c`), decapsulation leaks heap allocations on rejected ciphertexts outside the information-set retry loop:

- **Unzeroed `temp_sk` leak and unchecked `malloc`.** `uvw_pke_dec` allocates `temp_sk = (private_key_t *)malloc(sizeof(private_key_t))` without checking for `NULL` (`:1137` in 128, `:1135` in 256, `:1144` in 512), expands `A`, `G_U`, `G_W`, `G_RS`, `D_perm`, and `D_coeffs`, and returns without freeing or wiping `temp_sk` when `uvw_rs_list_decode` returns `<= 0` (`:1220–1221` / `:1217–1218` / `:1228–1230`) or when `num_I < k1` (`:1243–1244` / `:1270–1271` / `:1271–1272`). Even the normal `free(temp_sk)` path (`:1352` / `:1386` / `:1386`) frees without clearing secret material.
- **`kct` leak on early returns.** `kem_dec` allocates `kct = (kem_ciphertext_t *)malloc(sizeof(kem_ciphertext_t))` (`:381` / `:377` / `:378`) and omits `free(kct)` on 10 of 10 early returns in UVW-KEM-128 and -256 and 10 of 11 in UVW-KEM-512 (only the `!temp_pk_struct` check at `:453` frees `kct`).

Built with GCC 15.2.0 (`-O3 -funroll-all-loops`) and link-time `malloc`/`free` wrapping after untainted `COMB_TABLE` warmup:

- **UVW-KEM-128:** honest decapsulation leaked `0` B; a single flipped `c2` byte (`ret = -1`) leaked `1,784` B (`kct_net = 1`, `sk_net = 0`); two random ciphertexts (`ret = -2`, `gu_allocs = 0`) leaked `929,724` B/call (`0.89` MiB = `927,940` B `temp_sk` + `1,784` B `kct`), with `temp_sk` ~70% non-zero, matching `FIXED_G_RS`, and byte-for-byte identical across repeat calls.
- **UVW-KEM-256:** honest decapsulation leaked `729,316` B (strictly `2 × 364,658` B `GU_I1`/`GU_I1_inv` from `kem-38-6`, with `sk_net = 0`, `kct_net = 0`); tampered `c2` (`ret = -1`) leaked `732,796` B (`3,480` B `kct` + `729,316` B retry matrices); two random ciphertexts (`ret = -2`, `gu_allocs = 0`) leaked `3,656,892` B/call (`3.49` MiB = `3,653,412` B `temp_sk` + `3,480` B `kct`), ~85% non-zero and repeat-identical.
- **UVW-KEM-512:** two random ciphertexts (`ret = -2`, `gu_allocs = 0`) leaked `14,572,780` B/call (`13.90` MiB = `14,565,828` B `temp_sk` + `6,952` B `kct`), ~92% non-zero.
- **Patched UVW-KEM-128 control:** adding a `NULL` check on `temp_sk`, zeroing and freeing `temp_sk` on all exits of `uvw_pke_dec`, and freeing `kct` on all early exits of `kem_dec` yielded `0` B leaked across honest, tampered-`c2`, and random ciphertexts.

This finding is distinct from `kem-38-6`, which covers only `GU_I1`/`GU_I1_inv` inside the 1,000-attempt retry loop and `free(I1)` UB in UVW-KEM-256 and -512 (and explicitly notes UVW-KEM-128 lacks that retry leak): here all six trees including UVW-KEM-128 leak on arbitrary rejected ciphertexts with zero retries, and fixing `kem-38-6` leaves these leaks untouched. Note also that in the frozen archive `src/` and `include/` are byte-identical between Reference and Optimized at all three levels, while `CMakeLists.txt` differs (`-march=native` in Optimized), so the full implementation directories are not byte-identical. No memory disclosure or key recovery is demonstrated, hence Low.

Fix: Check `temp_sk != NULL` after `malloc` in `uvw_pke_dec`, securely wipe and `free(temp_sk)` on every exit path (including RS-decoding and `num_I < k1` early returns as well as normal completion), and `free(kct)` on every early exit of `kem_dec` (for example via a shared cleanup `goto`).

### Reproducing

```sh
sh kem-38/reproduce_dec_reject_sk_leak.sh
NGCC_LONG=1 sh kem-38/reproduce_dec_reject_sk_leak.sh
```

The standalone script verifies source equivalence and `CMakeLists.txt` differences across all six trees, builds unmodified UVW-KEM-128 and -256 with `malloc`/`free` wrapped, confirms net leaked bytes and unzeroed repeat-identical `temp_sk` contents on honest, tampered-`c2`, and random ciphertexts, and verifies `0` B leaked on a patched UVW-KEM-128 control. `NGCC_LONG=1` adds the live UVW-KEM-512 run (`14,572,780` B/call).

## kem-38-13: Field inversion indexes gf_inv_table and gf_vec_mat_mul skips zero entries on secret values during decapsulation

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: UVW-KEM-128, -256 and -512, reference and optimized implementations (`src/` and `include/`, including `src/gf_math.c`, are byte-identical between Reference and Optimized at each level — not across all six trees: UVW-KEM-128 and -256 share `uint32_t` accumulators in `gf_vec_mat_mul` while UVW-KEM-512 uses `uint64_t` at `gf_math.c:121–131`, giving 2 unique `gf_math.c` hashes across the six trees; `CMakeLists.txt` differs only by `-march=native` in Optimized)
Discovery: Trivial
Exploitation: Secret-indexed lookup into an 866 / 1,714 / 3,418 B (`>= 14 / 27 / 54` 64-byte cache lines; lower bounds, as an unaligned table can span one extra line) `.rodata` inversion table on every decapsulation, and secret-dependent zero-scalar skip branch in `gf_vec_mat_mul` on decapsulations that pass the initial RS decode (`KEM_AlgorithmInstance.c:1220–1227` returns early on RS failure before the first matrix multiplication; the full witness exercises an honest `rc = 0` path); no cache timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #509](https://github.com/ngcc-dev/ngcc-harness/issues/509)

Across all six submitted trees (`{Reference,Optimized}_Implementation/UVW-KEM-{128,256,512}/src/gf_math.c`, where `gf_math.c` is byte-identical between Reference and Optimized at each level — with UVW-KEM-128 and -256 sharing `uint32_t` accumulators and UVW-KEM-512 using `uint64_t` at `gf_math.c:121–131`, 2 unique hashes across 6 trees — while `CMakeLists.txt` adds `-march=native` in Optimized), two finite-field primitives expose secret-dependent memory addresses and control flow during decapsulation:

- **Table-lookup inversion (`gf_math.c:101`).** `gf_inv` returns `gf_inv_table[a]`, indexing a `.rodata` table of `866` B (`0x362`, `>= 14` 64-byte cache lines; an unaligned table can span one extra line) for UVW-KEM-128 (`q = 433`), `1,714` B (`0x6b2`, `>= 27` lines) for UVW-KEM-256 (`q = 857`), and `3,418` B (`0xd5a`, `>= 54` lines) for UVW-KEM-512 (`q = 1709`).
- **Zero-scalar skip (`gf_math.c:126`).** `gf_vec_mat_mul` branches on `if (scalar == 0) continue;` for every entry of the input vector on decapsulations that pass the initial RS decode (`KEM_AlgorithmInstance.c:1220–1227` in UVW-KEM-128 returns early on RS failure before the first `gf_vec_mat_mul` call, and similarly at `:1217–1243` in -256 and `:1228–1256` in -512).

In separate full-matrix audit runs, disassembly confirmed `movzwl` indexed table loads in `gf_inv` and conditional zero-skip branches in `gf_vec_mat_mul` across harness GCC `-O2`, shipped Reference GCC `-O3 -flto -funroll-all-loops`, shipped Optimized GCC `-O3 -funroll-all-loops -march=native`, and Clang 21.1.8 `-O3`. In contrast, `% UVW_Q` in `gf_math.c` emitted `0` hardware divides under GCC `-O2`/`-O3` and Clang `-O2`/`-O3`/`-Os`, emitting hardware divides (`5`) only under non-shipped GCC `-Os`.

Under Valgrind Memcheck in those separate full-matrix audit runs (with `0` errors in all tested untainted controls):

- Isolated `gf_inv` and `gf_vec_mat_mul` reported `1` and `64` secret-dependent errors respectively at all three levels across GCC `-O2`, shipped GCC `-O3 -flto -funroll-all-loops`, and Clang `-O3`.
- Full UVW-KEM-128 `kem_dec` on an honest ciphertext (`rc = 0`, `match = 1`, tainting only the 35-byte pure-secret `sk` after untainted `COMB_TABLE` warmup) reported `709,091` errors (`58` contexts) under GCC `-O2`, `708,985` (`123` contexts) under shipped GCC `-O3 -flto -funroll-all-loops`, and `708,983` (`39` contexts) under Clang `-O3`. Stack traces confirmed all three active `kem_dec` call sites into `gf_inv` (`gf_math.c:101`) — `uvw_pke_dec` (`KEM_AlgorithmInstance.c:1201`, secret `D_coeffs`), `gf_mat_inverse` (`:1070` via `:1295`, secret `GU_I1`), and `systematic_gaussian_elimination` (`:1423` via `derive_pk_from_seeds:1791`, called from `kem_dec:406`) — together with `8` active contexts at `gf_vec_mat_mul` (`gf_math.c:126`).

The specification (`kem-38-spec.pdf` §4.1, physical p. 30) explicitly states that inverses use precomputed lookup tables and claims branchless execution only for addition and subtraction, without claiming full constant-time decapsulation. This finding is distinct from `kem-38-2` (RS list-decoder retry-bound `-2`/`-1` oracle) and `kem-38-3` (stateful list-decoder timing reaction), and closes the lower-level arithmetic audit item left open in `kem-38/constant_time.md`. No wall-clock timing measurement or key recovery is demonstrated, and the repair to `gf_math.c` is local, hence Low.

Fix: Replace `gf_inv_table[a]` (`gf_math.c:101`) with a fixed-schedule Fermat addition chain (adapting the commented draft at `gf_math.c:69–98` to all three moduli with constant-time Barrett or Montgomery reduction) and remove `if (scalar == 0) continue;` at `gf_math.c:126`. Full `kem_dec` constant-time hardening would additionally require removing secret-indexed `D_perm` accesses and variable-pivot Gaussian elimination (`KEM_AlgorithmInstance.c:1039–1052,1200–1202,1397–1413`) alongside the design-level RS list decoder tracked in `kem-38-2`.

### Reproducing

```sh
sh kem-38/reproduce_gf_inv_table_leak.sh
```

Rather than re-running the entire multi-compiler audit matrix above, the faster standalone witness script checks all six trees (`src/`/`include/` Ref/Opt identity at each level, the 2 unique `gf_math.c` hashes across 6 trees, and the cited lines), confirms `nm -S` sizes of `gf_inv_table` (`866 / 1,714 / 3,418` B; `>= 14 / 27 / 54` cache lines) and `objdump` output under GCC `-O3 -funroll-all-loops` (`movzwl` lookup, zero-skip branch, and `0` `% UVW_Q` hardware divides vs divides at non-shipped GCC `-Os`) across all three levels, and runs Valgrind Memcheck on GCC `-O2` isolated `gf_inv`/`gf_vec_mat_mul` (all three levels), optional Clang `-O3` isolated UVW-KEM-128, and GCC `-O2` full UVW-KEM-128 honest (`rc = 0`) `kem_dec` (verifying all three `gf_inv` call sites and `gf_vec_mat_mul`) against `0`-error untainted controls.

## kem-38-14: Missing `row_max_x` clamp in UVW-KEM-256 RS list decoding writes out of bounds and crashes in the tested Reference shipped-flag build

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-KEM-256 Reference and Optimized source (`src/list_decoding.c:356–369`, byte-identical between the two trees); runtime confirmation is limited to Reference UVW-KEM-256 with GCC shipped `-O3 -flto -funroll-all-loops` flags and `-O2 -fsanitize=bounds`, plus the documented Reference sibling/patched controls. Optimized runtime behavior and exact compiler-specific crash trajectories were not established by the registered witness. UVW-KEM-128 and UVW-KEM-512 include the clamp in source
Discovery: Trivial
Exploitation: A public 2,199-byte all-zero ciphertext triggers out-of-bounds access and `SIGSEGV` in the tested Reference UVW-KEM-256 shipped-flag decapsulator. The demonstrated impact is ciphertext-triggered denial of service; no secret recovery or impact beyond process termination is established
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #530](https://github.com/ngcc-dev/ngcc-harness/issues/530)

In UVW-KEM-256, `POLY_X_SIZE = 3300` and `POLY_Y_SIZE = RS_L + 1 = 7` (`src/list_decoding.c:8–26`). The relevant type is `inter_poly_t`, with `coeffs[7][3300]` and `row_max_x[7]`, inside `uvw_rs_list_decode`. At `:356–369`, UVW-KEM-256 omits the `POLY_X_SIZE - 1` upper clamp and trailing-zero degree shrink present in UVW-KEM-128 (`:395–413`) and UVW-KEM-512 (`:397–415`). The clear loop is at `:356–357`; the second loop reads `G_min_copy` at `:360` and updates at `:366`.

The decoder is not reached before secret-key use. `uvw_pke_dec` first expands the private key (Reference `KEM_AlgorithmInstance.c:1129–1143`), constructs the secret-dependent matrix (`:1172–1183`), and unmasks `c1` using `D_perm`/`D_coeffs` (`:1195–1200`). It then forms `y_diff = c11 - c12` (`:1208–1210`) and calls `uvw_rs_list_decode` (`:1217`). For a valid key, an all-zero `c1` still produces zero `y_diff` after unmasking, but the report's former `y_received`/before-secret-use explanation was incorrect.

The registered witness confirms the source defect and the following limited runtime scope:

- Reference UVW-KEM-256 with `-O2 -fsanitize=bounds` reports `index 3300 out of bounds` at `list_decoding.c:357`.
- The same Reference tree with the shipped GCC `-O3 -flto -funroll-all-loops` flags crashes with `SIGSEGV` on `0x00^2199`; Reference flags are at `UVW-KEM-256/CMakeLists.txt:10`, while Optimized flags, including `-march=native`, are at `Optimized_Implementation/UVW-KEM-256/CMakeLists.txt:8`.
- The patched UVW-KEM-256 control returns `rc = -1`, and the unmodified Reference UVW-KEM-128 control returns `rc = -1` on the correct 1,032-byte all-zero ciphertext. `NGCC_LONG=1` adds the Reference UVW-KEM-512 control on the correct 4,820-byte input. The API lengths are 1,032, 2,199, and 4,820 bytes for 128/256/512, not the previously printed 1,107 and 4,391.

The 26,400-byte `COMB_TABLE` pointer allocation and 8-byte out-of-bounds read are x86-64-specific. Exact `row_max_x` trajectories, guard elision, a particular aliasing write, deterministic Optimized behavior, and an AddressSanitizer mechanism are not asserted without separate evidence; the registered sanitizer check is a bounds sanitizer, not that ASan mechanism proof. Plain `-O2` behavior is compiler-dependent and is not generalized here.

`Low / Confirmed / Implementation` is limited to the shared source defect and tested Reference denial of service. No High consequence beyond termination has been demonstrated.

Fix: Clamp `new_max` to `POLY_X_SIZE - 1` and shrink trailing zero coefficients at the end of the shift branch in both UVW-KEM-256 source trees, matching the sibling implementations, then rerun Reference and Optimized controls.

### Reproducing

```sh
sh kem-38/reproduce_rs_row_max_oob_crash.sh
NGCC_LONG=1 sh kem-38/reproduce_rs_row_max_oob_crash.sh
```

The witness checks Reference/Optimized source identity and the missing clamp, builds Reference UVW-KEM-256 at the shipped flags and with `-O2 -fsanitize=bounds`, and checks patched and Reference sibling controls using the correct API lengths. `NGCC_LONG=1` adds the Reference UVW-KEM-512 control. It does not execute Optimized targets, instrument exact row-max trajectories, or prove the previously claimed ASan/compiler mechanism.
