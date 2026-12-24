<!-- synchronized report: kem-37/report.md -->
Candidate: TriQ-KEM
Family: Code-based
Archive: [TriQ-KEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/TriQ-KEM.zip) (SHA-256: `1e4b96e7a849c95b4a6511c5739be9e0b4adf19b00195c2c0ce14f66be316876`)

## kem-37-1: Decapsulation re-expands its private support with variable work

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: TriQ-KEM reference and optimized (AVX2) implementations, 128/256/384/512
Discovery: Trivial
Exploitation: Secret-seed-dependent execution trace; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; optimized-tree verification by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-23
Follow-up source: [GitHub issue #382](https://github.com/ngcc-dev/ngcc-harness/issues/382)

`crypto_kem_dec` decrypts with a persistent PKE seed. The decryption path calls `triq_dk_pke_from_string` on every decapsulation, which regenerates the private support using `vect_sample_fixed_weight1`. Its sampler rejects out-of-range or duplicate positions and fetches more XOF bytes when extra draws exhaust a block (`src/ref/vector.c:61-91`). Thus the same public ciphertext can take seed-dependent work. The FO validity selection remains masked, but does not hide this earlier trace. No key-recovery attack is claimed; see `constant_time.md`.

Extended on 2026-12-24: All four `Optimized_Implementation/TriQ-KEM-{128,256,384,512}` trees (`SEED_BYTES = 16/32/48/64`) share the same secret-dependent re-expansion path during decapsulation: `src/common/kem.c:192` (with the masked FO selection running later at `:205–211`) → `src/opt/triq_pke.c:218` → `src/opt/parsing.c:19–22` → `src/opt/vector.c:188–192` → `vect_generate_random_support1` (`src/opt/vector.c:70–101`, branching on secret-derived draws at `:78`, `:80–83`, `:87`, `:89`, `:91`, and `:93–99`). Under Valgrind memcheck at the §VI-B flags (`-std=c99 -O3 -mavx -mavx2 -mbmi -mpclmul`), marking only the PKE seed `dk_pke` in `dk` undefined during `kem_dec` produced 1,192 / 2,587 / 4,148 / 5,807 errors across TriQ-KEM-128/256/384/512 with GCC 15.2 and 1,232 / 2,732 / 4,388 / 6,169 errors with Clang 21.1.8, hitting `vect_generate_random_support1` (`vector.c:78/89/94/95`), while unmarked runs and runs marking only `sigma` reported 0 errors (`ss_equal=1` in every case).

Constant-time fix (moderate, hence Medium): store the expanded support in the private key instead of re-deriving it on every decapsulation, which changes the key format and storage, or sample it with a fixed number of draws and constant-time duplicate handling. Both are well-known techniques with moderate cost.

### Reproducing

```sh
ct_dir=$(mktemp -d)
ref=kem-37/Implementations/Reference_Implementation/TriQ-KEM-128
cc -std=c99 -O3 -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -I "$ref/src/common" -I "$ref/src/common/triq-128" \
  -I "$ref/src/ref" -I "$ref/src/ref/triq-128" -I "$ref" \
  -o "$ct_dir/repro" kem-37/reproduce_ct_sampler.c \
  "$ref/src/common/symmetric.c" "$ref/auxfunc.c"
"$ct_dir/repro"
```

The witness observes one XOF fetch for seed byte 0 and multiple fetches for seed byte 11 on this build. The full source path is `src/common/kem.c:192` → `src/ref/triq_pke.c:176` → `src/ref/parsing.c:19-22` → `src/ref/vector.c:61-91`.

For the optimized trees:

```sh
sh kem-37/reproduce_opt_support_sampler.sh
NGCC_LONG=1 sh kem-37/reproduce_opt_support_sampler.sh
```

The script checks the source lines and `SEED_BYTES` in all four optimized trees, compiles TriQ-KEM-128 (`NGCC_LONG=1` adds -256, -384 and -512) at the submitted `-O3` AVX2 flags with GCC (and x86-64 Clang if present), and runs Valgrind memcheck on unmarked, `dk_pke`-marked and `sigma`-marked decapsulations, requiring `ss_equal=1`, 0 errors on both controls, and `vector.c:78/89/94/95` hits when `dk_pke` is marked.

## kem-37-2: FO re-encryption leaks the decrypted message through sampler timing

Severity: Medium
Status: Lead
Layer: Side-channel
Affected: TriQ-KEM reference and optimized implementations, 128/256/384/512; timing measured on TriQ-KEM-128
Discovery: Moderate
Exploitation: Chosen-ciphertext timing classifier; full key recovery not demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 and Anthropic Claude Opus 5.5 assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FJSWIK5YXD6SNYN22H6GT3XE6A5RRKN4/)

Decapsulation decrypts `m_prime`, derives `theta_prime` from it, and re-encrypts before comparing the ciphertext (`src/common/kem.c:192–207`). Re-encryption calls the bounded-density sampler twice (`src/ref/triq_pke.c:113–115`). That sampler exits as soon as a candidate passes its density test, so its iteration count depends on `theta_prime` and hence on the secret-dependent decrypted message (`src/ref/vector.c:244–255`); the optimized trees contain the same early exit. The masked final validity selection does not hide this earlier work. This operational dataflow contradicts the specification's statement that the bounded-density condition is public and independent of secret data (§III-B, p. 9).

The reporters measured a 7.9% probability that a full re-encryption needs at least one extra draw across its two sampler calls, corresponding to about 4.1% per call under the same model. The two timing classes differed by 37,227 cycles: one averaged 10,220,477 cycles and the one-extra-rejection class 10,257,704 cycles (`z` about 4.4); a quieter-host run reached `z=5.6`. A separate microbenchmark measured one extra sampler iteration at roughly 15,674 cycles, so the two figures measure different scopes. This is the re-encryption leakage mechanism used by the published [Don't Reject This attack](https://eprint.iacr.org/2021/1485) on related code-based KEMs. A TriQ-specific classifier is demonstrated, but a complete secret-key recovery is still in progress.

Constant-time fix (moderate, hence Medium): run a fixed, message-independent number of sampler candidates and use masks to select the first acceptable one. The original analysis estimates about 78% extra sampler work for a two-candidate schedule; that performance estimate and its residual failure probability have not been independently validated.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FJSWIK5YXD6SNYN22H6GT3XE6A5RRKN4/) proposes running exactly `N_max` sampler iterations with masked selection, or using another fixed message-independent schedule. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-37/reproduce_reencrypt_sampler.py
```

The compact witness checks the decrypted-message-to-sampler dataflow and early exit in all four archived trees. It deliberately does not claim to reproduce a stable timing classifier or key recovery on every host.

## kem-37-3: Same-key multi-instance decoding puts all TriQ-KEM sets below target

Severity: Critical
Status: Confirmed
Layer: Design
Affected: TriQ-KEM-128, -256, -384 and -512 under one reused encapsulation key
Discovery: Non-trivial
Exploitation: Conditional `2^127.522`, `2^255.557`, `2^383.352` and `2^511.537` bit-operation estimates; full-size decoding not executed
Credit: Yongge Wang, with AI assistance
Date: 2026-11-01
Original source: [Wang's PKC Forum publication post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EGVF5KFURYZWTINU2KQILECGE6HIPI5V/)

The first ciphertext component is `u = r1+h*r2` (specification §III-C), with each vector's fixed weight 67, 132, 196 or 260. Ignoring the public bounded-density restriction gives a conservative `[2n,n]` syndrome-decoding instance of weight `2wr`; each ciphertext has `n` cyclic rotations. The observations must be independently generated ciphertexts from other parties under the same public key, with ephemeral errors unknown to the attacker; attacker-generated encapsulations do not supply unknown decoding targets. A decoder returning the actual `(r1,r2)` exposes `r2`. Subtracting `s*r2` from the second component leaves a publicly decodable codeword plus the designed weight-`we` error; the recovered message and public `(ek,salt)` then determine the shared key. The bounded-density condition makes the true error space smaller, but the estimator does not claim to exploit it.

| Set | Honest ciphertexts | DS-DOOM time | Memory, bits | Target |
|---|---:|---:|---:|---:|
| TriQ-KEM-128 | `2^73` | `2^127.522` | `2^100.993` | 128 |
| TriQ-KEM-256 | `2^77` | `2^255.557` | `2^108.243` | 256 |
| TriQ-KEM-384 | `2^77` | `2^383.352` | `2^110.152` | 384 |
| TriQ-KEM-512 | `2^78` | `2^511.537` | `2^112.533` | 512 |

These are the first below-target points under May and Sá Diogo's pinned heuristic DS-DOOM estimator; each preceding exponent is above target. The margins are below one bit, and a different operation-cost convention could change the verdict. The estimator counts cyclic rotations of each ciphertext as related targets. The published API imposes no per-key session cap. The pinned estimator, preceding above-target controls, and public ciphertext-to-key equations establish the stated model crossings, hence Critical / Confirmed. No full-size decoder run or end-to-end key recovery was performed.

### Reproducing

```sh
NGCC_ESTIMATOR_PYTHON=/path/to/python-with-numpy-scipy python3 security/reproduce_code_multi_instance.py kem-37
```

The witness checks all four first crossings and preceding above-target controls against the hash-pinned official estimator.

## kem-37-4: A wrong Barrett constant drops positions from the TriQ-KEM-256 and -384 secret vectors

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEM-256 and TriQ-KEM-384, reference and optimized; TriQ-KEM-128 and -512 are not affected
Discovery: Moderate
Exploitation: Most keys have x or y below the specified weight and two positions never occur; the estimated (x, y) key-recovery cost of a median key falls by about 4.8 bits at 256 and 2.3 bits at 384, far above target; no attack
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #91](https://github.com/ngcc-dev/ngcc-harness/issues/91)

Key generation samples x and y uniformly from R_w, the polynomials of weight w (physical pp. 5, 8), with w = 132 and 196 at TriQ-KEM-256 and -384 (Table 2, p. 11). `vect_generate_random_support1` reduces each accepted 24-bit draw with `barrett_reduce`, documented as using `PARAM_N_MU = floor(2^32/n)` (`src/ref/vector.c:29–42, 82`). The 256 and 384 trees set 85284 and 43984 (`triq-256/parameters.h:54`, `triq-384/parameters.h:56`) instead of 85280 and 43982. For the top residues of each block the quotient is one too large and the result wraps to near 2^32. It is stored without a range check, `vect_write_support_to_vector` sets no bit for it (`:135–156`), and the vector loses that position. The optimized trees share the constants and code (`src/opt/vector.c:43, 91`).

Through the real sampler, 124,246 of 16,770,879 accepted draws (0.741%) at 256 and 38,124 of 16,698,321 (0.228%) at 384 leave [0, n). The top 744 and 444 positions are under-sampled, and n−2 and n−1 never occur. Over 4,000 keys per set, with x recovered as s + h·y, wt(x) < w in 63.8% and 35.0% of keys and wt(y) < w in 62.7% and 36.1%. The joint deficit averaged 1.96 and 0.88 positions, at most 9 and 6. Reference and optimized trees gave identical keys. Decapsulation re-derives y with the same sampler (`parsing.c:22`), so the scheme still works.

In a first-order model each missing position lowers the (x, y) decoding cost by about one bit, and placing the under-sampled positions in the information set gains a further 2.8 bits at 256 and 1.3 at 384. A median key loses about 4.8 and 2.3 bits, the worst of 4,000 about 11.8 and 7.3. From the specification's 277.08 and 404.62 bits for this instance (Table 11, p. 22), a median key keeps about 272 and 402 bits, above target, hence Low.

Fix: Define `PARAM_N_MU` as `((1ULL << 32) / PARAM_N)` and regenerate the 256 and 384 KATs.

### Reproducing

```sh
sh kem-37/reproduce_secret_weight.sh
```

The script passes every accepted draw through the real sampler, with TriQ-KEM-128, -512 and corrected copies as controls. It measures 300 keys per tree (4,000 with `NGCC_LONG=1`), requires identical reference and optimized keys, and prints the model. It takes about 45 seconds.

## kem-37-5: The optimized TriQ-KEM-128 Reed–Muller decoder can return the farther codeword inside its decoding radius

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEM-128 optimized implementation; the reference implementation and the other optimized sets are not affected
Discovery: Moderate
Exploitation: None shown; constructed blocks inside the unique decoding radius misdecode, but honest decryption noise gave no difference from the reference, and the natural failure rate in the specification's model stays 2^-121.90
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #92](https://github.com/ngcc-dev/ngcc-harness/issues/92)

The inner code is a threefold repeated RM(1,7), [384, 8, 192] (Table 3, physical p. 11), decoded by the fast Hadamard transform (p. 7), and the failure analysis assumes a maximum-likelihood decoder (§V-B.4, p. 17). The optimized `find_peaks` finds the largest Hadamard value by a binary search that starts from `width = 1 << (5 + MULTIPLICITY / 2)` (`src/opt/reed_muller.c:168`), which is 64 for M = 3. It can rank values only up to 64, although they reach 192, and it then takes the lowest index whose value exceeds 64. A block at distance t, 65 ≤ t ≤ 95, from the sent codeword and 192 − t from another has values 192 − t and t, both above 64, and decodes to the other codeword when that has the lower index. The reference decoder returns the nearer one. At M = 6, 7 and 9 the search reaches the needed 32M.

With the Makefile flags, under GCC 15.2 and Clang 21.1, a block at distances 95 and 97 decoded to the farther codeword, and 9,873 of 19,846 random blocks of this form misdecoded; the reference decoded all of them. Under the specification's honest noise (p = 0.33746, Lemma V.3), 10.08 million blocks gave 3,670 failures in each decoder and no disagreement. A union bound puts the extra failures below 2^-34.7 per block, against the specification's 2^-11.25 bound, and leaves the natural DFR of 2^-121.90 (Table 6, p. 13) unchanged. The rejection key does not depend on the decoded message (`src/common/kem.c:204–210`), so crafted ciphertexts are rejected alike. No security consequence is shown, hence Low.

Fix: Start the search from the smallest power of two not below 64·MULTIPLICITY.

### Reproducing

```sh
sh kem-37/reproduce_rm_peak_width.sh
```

The script builds the optimized decoder with the Makefile flags (and Clang when present) and links the reference decoder under renamed symbols. It decodes the fixed block and 20,000 random inside-radius blocks, with TriQ-KEM-256 and a noiseless round trip as controls, then 840,000 noisy blocks (10 million with `NGCC_LONG=1`) and the DFR model. It takes about 13 seconds.

## kem-37-6: Concurrent calls share the static PRNG context and PKE workspaces, giving two callers one key pair or another recipient the session key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEM-128, -256, -384 and -512: the PRNG context in all eight trees, the PKE workspaces in the four optimized trees (source); run for TriQ-KEM-128
Discovery: Moderate
Exploitation: With eight threads, about 0.6% of `kem_keygen` callers received a key pair that another caller also holds, and another recipient computed about 0.3% of `kem_enc` session keys; the optimized trees made 6–16% of two-thread encapsulations under the other recipient's key
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; shared PRNG context in all trees by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #147](https://github.com/ngcc-dev/ngcc-harness/issues/147)

`kem_keygen` and `kem_enc` reseed the file-scope `prng_ctx` from the DRBG on every call and draw `seed_kem`, or `m` and the salt, from it (`src/common/symmetric.c:12`; `KEM_AlgorithmInstance.c:21–33`, `:59`, `:78`; `src/common/kem.c:52`, `:117–118`). `aux_xof_stream` updates the context without a lock (`symmetric.c:26–66`). The optimized PKE also keeps keys, samples and products in `static` arrays (`src/opt/triq_pke.c:37–41`, `:110–117`, `:200–203`; `src/opt/triq-128/gf2x.c:25`, `:62` at the other levels).

We built TriQ-KEM-128 with the Makefile flags, serialised the ICCS `get_random_number`, and released the threads together for each call:
- reference, eight threads: 68 caller pairs in 24,000 `kem_keygen` calls received one key pair (GCC 15.2; 67 with Clang 21.1); two threads gave none in 12,000;
- reference, eight threads, Clang: in 43 of 13,200 `kem_enc` calls another recipient found the same `m` in its own ciphertext and computed the sender's key G(H(pk), m, salt), while the addressee decapsulated normally. Some processes crashed in `prng_get_bytes`, as did 4 of 10 fortified GCC builds;
- optimized, two threads: the other recipient's secret key opened 6–16% of encapsulations to the sender's key, and the addressee got a wrong key for 67–99%; in one run 65 of 2,000 concurrent key pairs decrypted under the other caller's key.

Serial calls gave none of these. The API does not promise thread safety and the single-threaded game is unaffected, but a key pair or session key that another party holds is exposed.

Fix: keep the PRNG context and the PKE workspaces in per-call storage.

### Reproducing

```sh
sh kem-37/reproduce_concurrent_state.sh
NGCC_LONG=1 sh kem-37/reproduce_concurrent_state.sh
```

The script checks the declarations in all eight trees, builds both TriQ-KEM-128 trees with the Makefile flags and the DRBG serialised, and counts shared key pairs, other-recipient keys (Clang 21) and cross-recipient encapsulations against serial controls. Counts vary with scheduling; it takes about 40 seconds, `NGCC_LONG=1` about 80.

## kem-37-7: With exact ties counted as failures, the Table 8 chain no longer certifies a CDFR below 2^-32 for TriQ-KEM-128

Severity: Medium
Status: Proof gap
Layer: Design
Affected: TriQ-KEM-128 specification (Sections V-A and V-B, Theorem V.4, Table 8) with the submitted decoders; TriQ-KEM-256, -384 and -512 keep their targets
Discovery: Moderate
Exploitation: Counting every exact tie as a failure raises the (13, 7) attack-DFR bound by 4.81 bits, so the specification's chain bounds the CDFR only by 2^-31.20 in our reproduction (2^-29.51 if the shift is applied to Table 8's 2^-34.32, an extrapolation) against ε = 2^-32; the worst message found is estimated at +1.27 bits (about 2^-33.05 on Table 8); no failure-based attack is shown
Credit: Daniel Kirtchakov, with Anthropic Claude assistance (the tie rule of the inner decoder, for NIST HQC); TriQ-KEM analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16
Original source: [Kirtchakov's pqc-forum post](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/mLL_N8fnOZQ/m/FnrT9l2LEgAJ)

The IND-CCA2 statement rests on the post-rejection cumulative failure probability (physical p. 13), which must satisfy CDFR < ε with ε = 2^-32 for TriQ-KEM-128 (pp. 11, 15). Table 8 gives 2^-34.32 from a per-ciphertext failure rate of 2^-114.32 at (l1, l0) = (13, 7) and 2^80 queries (p. 19). Its inner-block bound, Theorem V.4 (p. 17), gives an error equally near the sent codeword and another codeword a failure weight of 1/2: the proof selects "randomly" among the nearest codewords (p. 30), and p. 18 says the Reed–Muller failure "depends only on the error weight".

The specification names FHT decoding without a tie rule (p. 7). The submitted decoders keep the lowest index among equal peaks (`src/ref/reed_muller.c:156–161` in all four sets; `src/opt/reed_muller.c:186,220`), so a tied block whose byte has low seven bits a fails against a of its 127 possible partners. The density-interval adversary chooses the message: the Reed–Solomon encoder is systematic (`reed_solomon.c:110`) and the coins are G(H(ek), m, salt) with a free salt (`src/common/kem.c:122`).

Table 8 is not reproduced exactly from Section V-B.3: reading the non-dense noise with x·r2′ of weight wr − l0 and the rounded Poisson occupancy profile (8, 14, 11, 6, 2, 1), the chain gives 2^-116.01, not 2^-114.32, while Table 6's natural failure rate is reproduced exactly. The tie effect is therefore computed inside this reproduction and applied as a shift. Counting every tie as a failure, by a union bound over the 254 codewords of weight 192 that holds for every message, raises the (13, 7) attack-DFR bound by 4.81 bits. The chain then bounds the CDFR only by 2^-31.20 in the reproduction, above 2^-32, so it no longer certifies the criterion; applying the same shift to Table 8 gives 2^-29.51, an extrapolation, since Table 8 itself is not reproduced.

The worst message found sets the low seven bits to 127 in 17 of the 42 symbols; a Monte Carlo of the decoder puts it at +1.27 bits (about 2^-33.05 on Table 8). No message is shown to cross 2^-32; what fails is the certificate. Honest encapsulation draws m uniformly, and for it Table 6's natural failure rate stands. Over every pair of the post-rejection domain (l0 ≤ γ, l0 ≤ l1 < 2·l0, p. 19), with q = 2^80 for each, Table 8's pairs stay the maximisers with every tie counted, and the tie-safe bounds for TriQ-KEM-256, -384 and -512 are 2^-81.83, 2^-118.21 and 2^-139.35, below 2^-64, 2^-96 and 2^-128.

Fix: Bound the attack failure rate for every message, by a per-message analysis of the lowest-index rule or by passing exact ties to the Reed–Solomon decoder as erasures, and republish Table 8.

### Reproducing

```sh
sh kem-37/reproduce_tie_dfr.sh
NGCC_LONG=1 sh kem-37/reproduce_tie_dfr.sh
```

The witness checks the cited decoder, encoder and KEM lines and the specification text. It builds the submitted reference `reed_muller.c` and `reed_solomon.c` of TriQ-KEM-128 with a driver, decodes 127 exactly tied error words for every byte (16,256 of 32,512 ties are lost, by the index rule alone), and encodes the worst message through the submitted encoder. It then reproduces Table 6 as a control and evaluates the Table 8 chain with and without the tie step for all four sets in directed-rounding arithmetic, at Table 8's pairs and over every pair of the post-rejection domain; about 45 seconds on two jobs. NGCC_LONG=1 adds the Monte Carlo estimate, checked sample by sample against the submitted decoder (about 80 seconds on two jobs).

## kem-37-8: A failed allocation in key generation or encapsulation returns success with a key anyone can compute

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEM-128, -256, -384 and -512, reference and optimized; the `hash_i` and `hash_g` paths at TriQ-KEM-256, -384 and -512 only, and the `hash_j` path at TriQ-KEM-384 and -512
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest `pseudoXOF` or `pseudohash` fails, `kem_keygen` returns 0 with a fixed key pair whose decapsulation key anyone can compute, or `kem_enc` returns 0 with a key computable from the public key and ciphertext; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; encapsulation and rejection-key paths by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #308](https://github.com/ngcc-dev/ngcc-harness/issues/308)

The symmetric adapters return `void`: `aux_xof_stream` writes zeros when the contest `pseudoXOF` fails (`src/common/symmetric.c:50–52`), `hash_i` drops its status (`:104–105`), and `hash_g` and `hash_j` write zeros (`:143–144`, `:167–169`). `crypto_kem_keypair` and `crypto_kem_enc` return 0 unconditionally (`src/common/kem.c:84,151`), so the wrapper checks (`KEM_AlgorithmInstance.c:62,81`) never fire. A failure under `prng_get_bytes(seed_kem)` (`kem.c:52`) gives `KeyGen(seed_kem = 0)`. Above TriQ-KEM-128, `hash_i` uses `pseudoXOF`, and a failure there leaves `keypair_seed = {0}` (`src/ref/triq_pke.c:31,43`; `src/opt/triq_pke.c:31,53`), so `dk_pke = 0`. In encapsulation, a failure under `prng_get_bytes(m)` (`kem.c:117`) gives m = 0, and one in `hash_g` (`:122`) the all-zero key.

With the Makefile flags (GCC 15.2), failing the first or second allocation inside `crypto_kem_keypair` or `hash_i` made two key generations from different DRBG seeds return 0 with one public key, in all eight trees. It equalled the key pair for `seed_kem = 0` or `keypair_seed = 0` computed from public inputs, and a secret key built from public data (`pk ‖ 0` in the second case) decapsulated an honest encapsulation, while the owner's decapsulation still agreed. A failure in `crypto_kem_enc` returned 0 with G(H(pk), 0, salt), which the recipient also derived; one in `hash_g` returned the all-zero key. At TriQ-KEM-384 and -512, one in `hash_j` while decapsulating an invalid ciphertext returned the all-zero rejection key.

Every failing allocation is inside the contest helper; the candidate code calls no `malloc`. A replacement helper need not allocate, so the attack exists only in the contest build, hence Medium, although the key pair is long-term.

Fix: Return a status from `aux_xof_stream`, `hash_i`, `hash_g` and `hash_j` up to `crypto_kem_keypair`, `crypto_kem_enc` and `crypto_kem_dec`, and clear the outputs on failure; a zero `hash_i` output is not a safe default.

### Reproducing

```sh
sh kem-37/reproduce_alloc_failure.sh
```

For each of the eight trees, built outside the tree with the Makefile flags, the script fails the first or second allocation inside `crypto_kem_keypair`, `hash_i`, `crypto_kem_enc`, `hash_g` or `hash_j`, selected by caller, and compares the results with keys computed from public data; unfaulted runs are the controls. About 25 seconds.

## kem-37-9: GCC compiles the optimized Reed-Muller find_peaks mask into branches on bits 4 to 6 of every decoded symbol

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: TriQ-KEM-128, -256, -384 and -512 optimized implementations built with GCC at the submitted -O3 AVX2 flags; reference builds, Clang builds and GCC -O2 builds are unaffected
Discovery: Moderate
Exploitation: Secret-dependent conditional jumps and instruction-count variation on bits 4–6 of every decoded Reed-Muller symbol during decapsulation (13/11/8 fewer instructions per block for values 2/3/4 at TriQ-KEM-128, and 10/7/5 at 256/384/512); no wall-clock timing channel or key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-24
Original source: [GitHub issue #383](https://github.com/ngcc-dev/ngcc-harness/issues/383)

During decapsulation, `crypto_kem_dec` calls `triq_pke_decrypt` (`src/common/kem.c:192`), which calls `code_decode` (`src/opt/triq_pke.c:241`) and `reed_muller_decode` (`src/common/code.c:52`). In all four optimized trees, `find_peaks` attempts a branchless update of bits 4–6 of each decoded symbol (`src/opt/reed_muller.c:186–190`): for `i` from 7 down to 0, it computes `message_mask = (-(int16_t)(_mm256_testz_si256(bitmap, bitmap) == 0)) >> 15` and updates `message ^= message_mask & (message ^ (unsigned)i << 4)`.

At the submitted Makefile flags (`-std=c99 -O3 -mavx -mavx2 -mbmi -mpclmul`), GCC 15.2 unrolls the loop, turns the mask expression back into control flow, and emits `vptest` / `sete` followed by `test` + `je` (TriQ-KEM-128) or `test` + `jne` (TriQ-KEM-256/384/512) conditional jumps on the peak group index for rows 2, 3 and 4. Under Valgrind memcheck over all 256 codeword byte values, `reed_muller_decode` triggers 20,160 / 43,008 / 72,576 / 91,392 errors from 3 contexts at `find_peaks` (`src/opt/reed_muller.c:189`) across TriQ-KEM-128/256/384/512, and full `kem_dec` hits the same `find_peaks` sites. Under Valgrind Callgrind, every decoded block whose bits 4–6 equal 2, 3 or 4 executes 13, 11 or 8 fewer instructions at TriQ-KEM-128 (10, 7 or 5 fewer at TriQ-KEM-256/384/512) than blocks with values 0, 1, 5, 6 or 7. Reference builds, Clang 21.1.8 `-O3` builds and GCC `-O2` builds produce 0 memcheck errors and constant instruction counts.

This is a local secret-dependent microarchitectural branch and instruction-count leak inside the PKE decoder on every decapsulation, without a demonstrated wall-clock timing distinguisher or key recovery, hence Low.

Fix: Insert a compiler value barrier (`__asm__("" : "+r"(message_mask));`) immediately after computing `message_mask` at `src/opt/reed_muller.c:188`, or compute the mask without a boolean comparison that GCC folds back into branches; verifying the one-line value barrier with GCC 15.2 `-O3` removes all three jumps, drops Valgrind memcheck errors to 0, and gives constant Callgrind instruction counts across all eight symbol groups.

### Reproducing

```sh
sh kem-37/reproduce_rm_find_peaks_branch.sh
NGCC_LONG=1 sh kem-37/reproduce_rm_find_peaks_branch.sh
```

The script checks the cited lines in all four optimized trees, verifies the GCC `-O3` disassembly (`vptest`/`sete`/`test`/`je` or `jne`), Valgrind memcheck errors at `find_peaks` (`reed_muller.c:189`) both standalone and inside full `kem_dec`, and Callgrind `Ir` deltas per block on TriQ-KEM-128 (`NGCC_LONG=1` adds -256, -384 and -512), against reference, GCC `-O2`, value-barrier-patched and x86-64 Clang controls.
