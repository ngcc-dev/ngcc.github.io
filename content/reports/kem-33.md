<!-- synchronized report: kem-33/report.md -->
Candidate: QUBE
Family: Code-based
Archive: [QUBE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/QUBE.zip) (SHA-256: `f5eedd8a4bf786cd5a56a21f2c7ad5cf3307939a1bf0aeca5041920067880396`)

Reference-KAT note: `make -C kem-33 test` reports four mismatches and one
missing KAT because the submitted top-level vectors do not match the submitted
reference tree; this is independent of the timing findings below. The harness
documents the submitted reference/in-tree-vector comparison in `kem-33/README.md`.

## kem-33-1: Decapsulation re-expands the private seed with a variable-length sampler

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: QUBE reference KEM decapsulation, demonstrated on QUBE-256; optimized QUBE-128, -256, -384 and -512 (`qube-1/3/4/5`)
Discovery: Trivial
Exploitation: Secret-seed-dependent execution trace; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; optimized trees reported by Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-09-23
Follow-up source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/K5A6JF2WDKVJW7LRQHGJNEI7EVHFVYX6/)

`crypto_kem_dec` calls `qube_pke_decrypt`, which regenerates the private support from the persistent PKE seed on every decapsulation. `vect_sample_fixed_weight` draws until it has enough distinct positions and branches on rejected or duplicate positions (`src/ref/vector.c:89-108`). Its work therefore depends on the secret seed even for a fixed public ciphertext. The final FO comparison does not remove this timing dependence. No key-recovery attack from the trace is claimed; see `constant_time.md`.

Follow-up analysis: FO re-encryption also samples from coins derived from recovered `m_prime` (`src/common/kem.c:155-160`, `src/ref/qube.c:124-136`). This resembles the setting of [Guo et al.](https://eprint.iacr.org/2021/1485.pdf), but their HQC/BIKE recovery attack has not been established for QUBE.

The optimized decapsulation re-expands the support the same way: `qube_pke_decrypt` calls `qube_dk_pke_from_string` (`src/x86/qube-3/qube.c:233`, `src/x86/parsing.c:19–22`), whose sampler draws 24-bit values from SHAKE256 seeded with the stored seed, rejects values above a threshold and repeats on duplicate positions (`src/x86/vector.c:71–102`). Its XOF requests depend on the seed: over 256 fixed seeds per set, one request sufficed for 202, 137, 77 and 53 seeds at QUBE-128, -256, -384 and -512, and the rest needed two.

Constant-time fix (moderate, hence Medium): store the expanded support in the private key instead of re-deriving it on every decapsulation, which changes the key format and storage, or sample it with a fixed number of draws and constant-time duplicate handling. Both are well-known techniques with moderate cost.

### Reproducing

The witness instruments only the submitted sampler's draw call, without changing its decisions. From the repository root:

```sh
ct_dir=$(mktemp -d)
ref=kem-33/Implementations/Reference_Implementation/qube-256
cc -std=c99 -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -I "$ref/src/common" -I "$ref/src/common/qube-256" \
  -I "$ref/src/ref" -I "$ref/src/ref/qube-256" \
  -I "$ref/lib/api_pkc" -I "$ref" \
  -o "$ct_dir/repro" kem-33/reproduce_ct_sampler.c \
  "$ref/src/common/symmetric.c" "$ref/src/common/crypto_memset.c" \
  "$ref/lib/api_pkc/auxfunc.c"
"$ct_dir/repro"
```

It confirms different draw counts for two private seeds (254 versus 231 on this build). The source call chain is `src/common/kem.c:155` → `src/ref/qube.c:182-195` → `src/ref/vector.c:89-108`.

For the optimized trees:

```sh
sh kem-33/reproduce_opt_ct_sampler.sh
```

It builds `qube-1/3/4/5` with the CMake flags (without `-flto`, so that the XOF call can be counted) and requires seed-dependent XOF request counts over 256 private seeds per set. It takes about a minute.

## kem-33-2: Decryption multiplication traverses secret support positions

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: QUBE reference decapsulation; demonstrated in QUBE-256 source
Discovery: Moderate
Exploitation: Local branch/address trace tied to private support; full shared-secret recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

QUBE re-expands the private seed into `y_support`, then multiplies the public ciphertext polynomial by that support during every decapsulation (`src/ref/qube.c:182-192`). `ring_mul_by_support` passes each private position as a shift (`src/ref/gf2x.c:59-63`); the shift controls branches and output addresses in `xor_shifted`/`xor_linear_word` (`:14-25,44-57`). A fine-grained local trace can therefore depend on private support positions, beyond the public ciphertext. Recovering the entire support would enable PKE decryption and, for a valid ciphertext, shared-secret derivation, but no physical trace or full recovery is demonstrated; see `constant_time.md`.

Constant-time fix (moderate, hence Medium): multiply by the private support with a dense constant-time polynomial multiplication, or rotate by each position with a constant-time barrel shifter. Both are well-known techniques, but they replace the sparse fast path at moderate cost.

### Reproducing

Inspect `src/common/kem.c:155`, `src/ref/qube.c:182-192`, and `src/ref/gf2x.c:14-25,44-63` under `Implementations/Reference_Implementation/qube-256/`. This source-level witness identifies the secret-to-address path, not a measured cache attack.

## kem-33-3: The optimized API generates predictable keys and encapsulations

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-128, QUBE-256, QUBE-384 and QUBE-512; reference implementation unaffected
Discovery: Trivial
Exploitation: A fresh-process key-generation call reproduces the complete decapsulation key; encapsulation under an honest public key reproduces the ciphertext and shared secret
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-03
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/RFAWJMFS3YHSQG4HMPKOCVYLX7BZK3YX/)

The optimized API draws all key-generation and encapsulation randomness from a file-scope SHAKE context (`src/common/symmetric.c:15,27–45`; `src/common/kem.c:43–58,125–157`). That context is zero-initialized, and `prng_init` is called only by the benchmark and standalone test, never by the API wrapper. Seeding the separate ICCS DRNG therefore has no effect: every fresh process starts from the same key, message and salt stream.

We reproduced complete public/secret-key recovery and sender-side ciphertext/session-key prediction on all four optimized sets. A corrected-PRNG control and the reference implementation both vary across seeds.

### Reproducing

The quick certificate checks the call graph and exercises the raw stream:

```sh
python3 kem-33/reproduce_unseeded_optimized.py
```

The full replay downloads a hash-pinned artifact, builds against the local submitted trees, and asserts both recovery paths and controls:

```sh
JOBS=8 kem-33/reproduce_unseeded_optimized.sh
```

## kem-33-4: The optimized FO check compares word counts as byte counts

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-128, QUBE-256, QUBE-384 and QUBE-512 (`qube-1/3/4/5`); reference implementation unaffected
Discovery: Trivial
Exploitation: One decapsulation query on a ciphertext with a bit flipped in the unchecked tail of `u` or `v` returns the challenge shared key on all four optimized sets; no private-key recovery was attempted
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Decapsulation (spec Fig. 6, p. 10) re-encrypts the decrypted message and returns `k′` only if the re-encryption equals the received ciphertext, `c′ = c`; otherwise it returns the rejection key `k∗`. The optimized `crypto_kem_dec` performs this check with `vect_compare(c_kem_t.c_pke.u, c_kem_prime_t.c_pke.u, VEC_N_256_SIZE_64)` and the same for `v` with `VEC_N1N2_256_SIZE_64` (`Implementations/Optimized_Implementation/src/common/kem.c:257–258`). `vect_compare` treats its size argument as a byte count (`src/x86/vector.c:283–290`), but the two macros are counts of 64-bit words for the 256-bit-aligned buffers (`src/x86/qube-*/parameters.h:48–49`). Only the salt comparison (`kem.c:259`) covers its whole field.

The comparison therefore covers only a short prefix of each component: `u` 256 of 1,639 bytes and `v` 204 of 1,632 bytes at QUBE-128; 768/5,207 and 660/5,280 at QUBE-256; 1,536/10,345 and 1,344/10,752 at QUBE-384; and 2,304/16,982 and 2,272/18,176 at QUBE-512. The returned key `k′` is derived from `m′`, `H(pk)` and the salt only (`kem.c:236–241`), and the concatenated Reed–Muller/Reed–Solomon decoder absorbs the error introduced by a change in the unchecked tail, so decryption still returns the encapsulated message. A modified ciphertext is then accepted and yields the honest shared key.

This gives a one-query IND-CCA2 distinguisher: given a challenge `(c∗, K)`, the adversary flips one bit in the unchecked tail of `u` or `v` of `c∗` and asks for its decapsulation, which is a legal query because the ciphertext differs from `c∗`, and compares the answer with `K`. The same acceptance also makes ciphertexts malleable. Because the decapsulation output now shows whether a tail modification changed the decrypted message, it may also serve as a reaction oracle on the private support; that was not attempted.

All four built optimized parameter sets are affected. The unbuilt `qube-6/7/8` directories share `kem.c` and define the macros the same way. The reference implementation compares the full ciphertext and rejects the same modifications.

### Reproducing

```sh
sh kem-33/reproduce_opt_partial_compare.sh
```

The script checks the source lines and prints each set's compared prefix sizes. It then builds the submitted optimized tree in a temporary directory and, for each of the four sets, confirms over 10 fresh key pairs (50 with `NGCC_LONG=1`) that a single bit flipped in the `u` tail and in the `v` tail keeps the honest key. Its controls are flips in the compared prefixes and the salt, and the same tail flips against the prebuilt reference libraries; all of these change the key. Because the optimized API never seeds its SHAKE PRNG, the harness seeds it through `prng_init` with fresh randomness, as the submitted `tests/qube-test.c` does. The run takes about 40 seconds, most of it compilation, and is skipped (exit 77) without gcc or AVX2.

## kem-33-5: Same-key multi-instance decoding puts four QUBE sets below target

Severity: Critical
Status: Confirmed
Layer: Design
Affected: QUBE-128, -256 and -384 against NGCC targets, and specified QUBE-192 against its own 192-bit claim, under one reused encapsulation key; QUBE-512 does not cross in the checked model through `2^80` sessions
Discovery: Non-trivial
Exploitation: Conditional `2^127.846`, `2^191.437`, `2^255.933` and `2^383.527` bit-operation estimates; full-size decoding not executed
Credit: Yongge Wang, with AI assistance
Date: 2026-11-01
Original source: [Wang's PKC Forum publication post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EGVF5KFURYZWTINU2KQILECGE6HIPI5V/)

The first QUBE ciphertext component is `u = h1*f1 + h2*f2 + g` (specification Fig. 2). Its three sparse vectors form a public `[3r,2r]` syndrome-decoding instance of weight `2wf+wg`. Each observed ciphertext gives `r` cyclic rotations of a target under the same key. The observations must be independently generated ciphertexts from other parties, with ephemeral errors unknown to the attacker; attacker-generated encapsulations do not supply unknown decoding targets. Recovering the correct `(f1,f2,g)` exposes `f1,f2`; subtracting `s1*f1+s2*f2` from the second component leaves the encoded message plus the designed residual error, which the public concatenated decoder can correct. The KEM's key derivation is then public. This design-level route applies to the specified reference construction.

| Set | Honest ciphertexts under one key | DS-DOOM time | Memory, bits | Target |
|---|---:|---:|---:|---:|
| QUBE-128 | `2^71` | `2^127.846` | `2^98.366` | 128 |
| QUBE-192 | `2^72` | `2^191.437` | `2^101.265` | 192 |
| QUBE-256 | `2^74` | `2^255.933` | `2^104.695` | 256 |
| QUBE-384 | `2^80` | `2^383.527` | `2^112.675` | 384 |

These are first below-target points from May and Sá Diogo's pinned heuristic DS-DOOM estimator; each preceding session exponent remains above target. QUBE-192 is a specified and implemented set with its own 192-bit claim, although 192 bits is not a separate NGCC security level; the 128-, 256- and 384-bit rows determine this entry's Critical severity. QUBE-512 is a control at `2^512.465` after `2^80` sessions. The small margins, especially QUBE-256's 0.067 bits, could close under another cost convention. The estimator counts cyclic rotations of each ciphertext as related targets, and its unstructured-weight pricing does not charge for the candidate's per-block weight constraints. The same-key model is supported by the submitted API, which sets no per-key encapsulation limit. The pinned estimator, above-target controls, and public ciphertext-to-key equations establish the model crossings, hence Critical / Confirmed. No full-size decoding or message recovery was run.

### Reproducing

```sh
NGCC_ESTIMATOR_PYTHON=/path/to/python-with-numpy-scipy python3 security/reproduce_code_multi_instance.py kem-33
```

The witness verifies the four crossings, their previous above-target points, and the QUBE-512 control against the hash-pinned official estimator.

## kem-33-6: Optimized QUBE-384 and -512 expand keys and encryption randomness from 256-bit seeds

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-384 (`qube-4`, `qube-7`) and QUBE-512 (`qube-5`, `qube-8`); the reference implementation uses λ/8-byte seeds
Discovery: Trivial
Exploitation: About 2^256 key-generation trials recover a decapsulation key from its public key, and about 2^256 encryptions recover a shared secret from a ciphertext; not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

The specification gives the key-generation randomness `ρ`, both derived seeds `ρ0` and `ρ1`, and the encryption randomness `ρc` λ/8 bytes each (Figs. 1 and 2, pp. 8–9). The reference tree follows it (`SEED_BYTES = PARAM_SECURITY_BYTES`). Every optimized parameter file instead fixes `SEED_BYTES` at 32, including the 384- and 512-bit sets (`src/x86/qube-4/parameters.h:63`, likewise `qube-5`, `-7`, `-8`).

Key generation therefore draws a 32-byte `seed_pke` (`src/common/kem.c:49,56`), hashes it to two 32-byte seeds and stores the 32-byte `seed_dk` as the whole PKE decryption key (`src/x86/qube-5/qube.c:34–36,57,117`). The secret `y` and the vectors `x1`, `x2` are expanded from that seed, and the public key contains the matching `seed_ek` and both syndromes. An attacker can enumerate `seed_pke`, regenerate the public key and compare. Encapsulation likewise truncates the encryption randomness `θ` to 32 bytes (`kem.c:152`, `qube.c:165`), and the ciphertext part `u` is a function of `θ` and the public key. Enumerating `θ` against `u` yields `f1`, `f2`, `e` and `g`, hence the message and the shared secret. Both searches cost about 2^256, below the 384- and 512-bit targets.

This is independent of the unseeded generator of kem-33-3: it holds for any source of the 32 bytes.

### Reproducing

```sh
sh kem-33/reproduce_optimized_seed_width.sh
```

The source certificate checks the specification's λ/8-byte seeds, the reference definition, the fixed 32-byte `SEED_BYTES` in the four optimized high-level parameter files, and the lines that store `seed_dk` as the decryption key and initialise the encryption XOF from `SEED_BYTES` of `θ`. The 2^256 searches are not run.

## kem-33-7: Optimized QUBE-256, -384 and -512 decoding overruns stack arrays and fails honest decapsulations

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-256, QUBE-384 and QUBE-512 (`qube-3/4/5`; the unbuilt `qube-6/7/8` share the decoder); optimized QUBE-128 and the reference implementation unaffected
Discovery: Trivial
Exploitation: About one honest decapsulation in 11,500, 10,400 and 2,600 fails at QUBE-256, -384 and -512; stack accesses past the decoder's arrays on every decapsulation; no failure-based key recovery attempted
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance (`sigma` overrun); syndrome overrun, failure measurements and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-30
Original source: [Cao et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7ZGS4AEPO4XLVU6LEDVDWPWXVBCP6M4W/)

The optimized Reed–Solomon decoder keeps the error-locator polynomial in `uint16_t sigma[1 << PARAM_FFT]` (`src/x86/qube-5/reed_solomon.c:1703`), and every optimized parameter file sets `PARAM_FFT` to 4 (`parameters.h:58`). The Berlekamp–Massey routine `compute_elp` copies 2δ bytes of `sigma` and reads and updates its coefficients up to δ (`:1509–1546`), where the correction capacity δ is 17, 24 and 39 at QUBE-256, -384 and -512. Coefficients past index 15 are therefore other stack data. The root finder reads only 16 coefficients (`src/common/fft.c:296`), so more than 15 errors are never located. At QUBE-384, `compute_syndromes` also writes four 256-bit syndrome vectors into the three-vector `syndromes256` (`src/x86/qube-4/reed_solomon.c:1200,1435`).

AddressSanitizer stops on an error-free codeword in all three sets. With the candidate's `-O3` flags, a single symbol error goes uncorrected at 34 of 66, 58 of 96 and 76 of 142 positions, and δ errors are never corrected. Honest round trips under one key failed 104 times in 1,200,000 at QUBE-256, 46 in 480,000 at QUBE-384 and 92 in 240,000 at QUBE-512, rates near 2^-13.5, 2^-13.3 and 2^-11.3. The specification's Fujisaki–Okamoto argument assumes a failure rate below 2^-λ (§2.3, physical p. 14). A failed decapsulation returns success with the rejection key, so the parties silently disagree. Copies with a 64-entry `sigma`, `PARAM_FFT` 6 and one spare syndrome vector corrected δ errors at every position and had no failure in the same round trips.

Failures depend on the secret key and occur at a rate an observer of honest sessions reaches, but no failure-based key recovery was attempted. The writes past the arrays carry ciphertext-dependent values; their effect on control flow was not examined.

### Reproducing

```sh
sh kem-33/reproduce_opt_rs_decoder.sh
NGCC_LONG=1 sh kem-33/reproduce_opt_rs_decoder.sh
```

The script checks the source lines and builds the submitted optimized tree, and a copy with the three fixes, in a temporary directory. For each set it maps the single-error positions, decodes δ random errors and runs an AddressSanitizer build; QUBE-128 and the fixed copies are the controls. It then runs 20,000 honest QUBE-512 round trips in about two minutes. `NGCC_LONG=1` runs the three full counts above, which take about 7 minutes on 12 cores.

## kem-33-8: A failed hash leaves optimized QUBE-384 and -512 encapsulation with zero coins and decapsulation with a zero rejection key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-384 and QUBE-512 (`qube-4`, `qube-5`; the unbuilt `qube-7`, `qube-8` share the code); optimized QUBE-128 and -256 return a mismatched key instead; reference implementation unaffected
Discovery: Moderate
Exploitation: If one hash allocation fails, encapsulation returns success with zero encryption coins and a shared secret computable from the public key and ciphertext; no remote way to force the failure is shown; one failed allocation while decapsulating an invalid ciphertext returns success with the all-zero key
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance; witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; decapsulation case reported in their 2026-12-08 post
Date: 2026-11-30
Original source: [Cao et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7ZGS4AEPO4XLVU6LEDVDWPWXVBCP6M4W/)
Follow-up source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/K5A6JF2WDKVJW7LRQHGJNEI7EVHFVYX6/)

The optimized `crypto_kem_enc` zero-initialises the 96-byte `K_theta` (`src/common/kem.c:131`) and fills its first 64 bytes with the SHA3-512 `hash_g` (`:141`). It then overwrites the buffer with the contest's `pseudohash` and ignores its status (`:151`). The encryption coins `theta` are bytes 64–95 (`:152`), the shared secret is the first 64 bytes (`:157`), and the function returns 0 (`:182`). At QUBE-384 and -512, `pseudohash` takes its 768-bit branch, which returns without writing its output when its first `malloc` fails (`lib/api_pkc/auxfunc.c:286–290`).

`theta` is then zero. The ciphertext's `u` equals that of the zero message encrypted with zero coins. XORing the two `v` components leaves the codeword of `m`, which the public decoder inverts. The returned key is `hash_g(hash_h(pk), m, salt)`. In both sets, failing that allocation once made encapsulation return 0 with exactly this key, computed from `pk` and `ct` alone, while the receiver's decapsulation disagreed. At QUBE-128 and -256 the keys are 32 bytes and `hash_g` fills all of `K_theta`, so the same failure leaves a secret but mismatched key. The reference implementation checks the hash status.

Decapsulation has the same defect. The rejection key `K_bar` is zero-initialised (`kem.c:208`) and, when the shared secret is 64 bytes, filled by `pseudohash(512, …)` without a status check (`:255`); `pseudohash_512` returns before writing when an allocation fails (`auxfunc.c:229–233,246–250`). At QUBE-384 and -512, failing that allocation once while decapsulating an invalid ciphertext made `crypto_kem_dec` return 0 with the all-zero 64-byte key, while the same ciphertext without the fault gave a non-zero rejection key and a faulted honest decapsulation still agreed with the sender. QUBE-128 and -256 derive the rejection key with `sm3hash(256, …)`, which does not allocate.

The failing allocation is a fixed-size buffer inside the contest's provisional helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

### Reproducing

```sh
sh kem-33/reproduce_opt_zero_theta.sh
sh kem-33/reproduce_opt_zero_kbar.sh
```

The script checks the source lines and builds the submitted optimized tree with `malloc` wrapped to fail exactly the first allocation of the size `pseudohash` requests. For each set it runs an unfaulted control and a faulted encapsulation, and recomputes the key from `pk` and `ct` as above. It takes about a minute.

The second script fails exactly one allocation of the size the rejection-key `pseudohash` requests while decapsulating an invalid ciphertext, with an unfaulted control, a faulted honest decapsulation and QUBE-256 as the control set. It takes about 30 seconds.

## kem-33-9: Concurrent calls share the optimized PRNG context and PKE workspaces, leaving encapsulations that any eavesdropper decodes

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-128, -256, -384 and -512 (`qube-1/3/4/5`; the unbuilt `qube-6/7/8` share the code); reference implementation unaffected
Discovery: Moderate
Exploitation: With eight concurrent `kem_enc` calls, any eavesdropper decoded the sender's key from the ciphertext alone for 47–64% of encapsulations at QUBE-128 and 10–29% at the other sets, while the addressee got a wrong key
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, following the pattern reported in GitHub issue #147 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07

`qube_pke_encrypt` keeps the parsed public key, the randomness and the products in `static` arrays (`src/x86/qube-1/qube.c:140–144`, `:160–162`), clears them on entry and exit (`:153–157`, `:193–201`), and computes `u` and `v` from them (`:176–190`); the key hashes `m`, `pk` and the salt (`src/common/kem.c:144–157`). Key generation and decryption use static arrays too (`qube.c:40–44`, `:218`, `:229–230`), and all randomness comes from the global `shake256_prng_ctx`, squeezed without a lock (`src/common/symmetric.c:15`, `:44–46`). The other sets match.

We built the four sets with the CMake flags (GCC 15.2, plus `-D_GNU_SOURCE` for `randombytes.c`) and seeded the PRNG once through `prng_init`, the documented precondition (`kem.c:36–41`); the API never calls the DRBG. With threads released together:
- eight threads, QUBE-128: decoding `v` alone gave the sender's key for 4,070 of 6,400 encapsulations, and the addressee's key was wrong for 6,399; in one run 156 of 260 such ciphertexts had `u = 0`. The other sets gave 94–231 of 800 per run;
- two threads, QUBE-128: 14–148 of 2,000;
- key generation: with two threads, 91–99% of key pairs failed their owner; with eight, 8 of 12 processes crashed in the SHAKE squeeze.

Serial calls gave none of these. The API does not promise thread safety and the single-threaded game is unaffected. With the addressee's key wrong, key confirmation aborts the exchange, but whatever the sender protects with the key is readable without any secret. The workspace race does not involve the PRNG.

Fix: keep the PRNG context and the PKE workspaces in per-call storage.

### Reproducing

```sh
sh kem-33/reproduce_concurrent_state.sh
NGCC_LONG=1 sh kem-33/reproduce_concurrent_state.sh
```

The script checks the declarations, builds the four optimized sets with the CMake flags, and counts publicly decodable encapsulations, wrong keys and shared key pairs against serial controls. Counts vary with scheduling; it takes about 50 seconds, `NGCC_LONG=1` about 110.

## kem-33-10: Optimized QUBE-256, -384 and -512 send the end of the encapsulated message unmasked

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-256, QUBE-384 and QUBE-512 (`qube-3/4/5`, built by the submitted CMake file); optimized QUBE-128, the unbuilt `qube-6/7/8` and the reference implementation unaffected
Discovery: Trivial
Exploitation: Any eavesdropper reads the last 8, 32 and 80 bits of the encapsulated message from each ciphertext, leaving 248, 352 and 432 unknown bits behind the session key; no search was run
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-12-09
Original source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/K5A6JF2WDKVJW7LRQHGJNEI7EVHFVYX6/)

Encryption computes v = trunc(S·F⊤ + e, L) + C.Encode(m) (Fig. 2, physical p. 8). Every specified set has L = n1·n2 < r (Tables 1 and 2, physical pp. 10–11), so all of v is masked. The optimized qube-3/4/5 keep r but use longer codes: `PARAM_N1N2` is 42,240, 86,016 and 145,408 against `PARAM_N` 41,651, 82,757 and 135,851 (`src/x86/qube-{3,4,5}/parameters.h:14–17`). The mask is reduced modulo X^r − 1 (`qube-3/gf2x.c:42–71`) and `vect_truncate` does nothing when L > r (`src/x86/vector.c:299–315`), so the last 589, 3,259 and 9,557 bits of v are the codeword itself (`qube-3/qube.c:182–190`). The systematic Reed–Solomon encoder puts the message bytes in the last symbols (`reed_solomon.c:416`), and whole 128-bit copies of the last 1, 4 and 10 duplicated RM(1,7) blocks lie above bit r.

Through the unmodified `kem_keygen` and `kem_enc`, decoding those blocks from the ciphertext returned the last 1, 4 and 10 bytes of m in 1,000 of 1,000 encapsulations per set; the next, masked symbol matched 1 to 6 times, about the chance rate. The shared secret is a prefix of pseudohash(m ‖ SM3(pk) ‖ salt) (`src/common/kem.c:144–157`), so m is its only secret input, and a candidate m is tested by re-encrypting it and comparing the result with the ciphertext. The remaining 2^248, 2^352 and 2^432 candidates are below the 256-, 384- and 512-bit targets. The PKE, which §5 offers for IND-CPA use (physical p. 25), is distinguished with advantage 1 from one ciphertext.

Fix: use the Table 2 codes in qube-3/4/5 and check `PARAM_N1N2 <= PARAM_N` at compile time.

### Reproducing

```sh
sh kem-33/reproduce_opt_tail_leak.sh
NGCC_LONG=1 sh kem-33/reproduce_opt_tail_leak.sh
```

The script checks the source lines, builds qube-1/3/4/5 with the CMake flags and seeds the optimized PRNG through `prng_init`, which the API never calls. For 100 encapsulations per set (1,000 with `NGCC_LONG=1`) it reads the tail from the ciphertext alone, compares it with the true message, and confirms the key derivation and the re-encryption test. QUBE-128 and the first masked symbol are the controls. It takes about 45 seconds, or a minute with `NGCC_LONG=1`.

## kem-33-11: With exact ties counted as failures, Propositions 4 and 5 no longer certify a failure rate below 2^-λ for QUBE-256, -384 and -512

Severity: Medium
Status: Proof gap
Layer: Design
Affected: QUBE-256, -384 and -512 specification (Section 2.3, Proposition 4, Table 7) and reference decoder; the optimized `qube-3/4/5` trees use other code parameters and were not evaluated; QUBE-128 and -192 keep their targets
Discovery: Moderate
Exploitation: Counting every exact tie as a failure, Propositions 4 and 5 give 2^-251.79, 2^-379.78 and 2^-507.75 against 2^-256, 2^-384 and 2^-512; the worst messages found are estimated at 2^-264.8, 2^-391.0 and 2^-517.5; no failure-based attack is shown
Credit: Daniel Kirtchakov, with Anthropic Claude assistance (the tie rule of the inner decoder, for NIST HQC); QUBE analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16
Original source: [Kirtchakov's pqc-forum post](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/mLL_N8fnOZQ/m/FnrT9l2LEgAJ)

Section 2.3 requires a PKE failure rate below 2^-λ for the Fujisaki–Okamoto transform (physical p. 14). It derives Table 7 from Propositions 2–5 (pp. 15–16), and Theorems 2 and 3 use that rate as δ (p. 19). Proposition 4 bounds the inner [n2, 8, n2/2] Reed–Muller decoder on a binary symmetric channel and counts an error equally near the sent codeword and one other codeword with weight 1/2, as if the decoder chose between them at random.

The reference decoder instead keeps the lowest Hadamard index among equal peaks (`src/ref/reed_muller.c:156–161`, all five sets). A tied block whose byte has low seven bits a therefore decodes wrongly against a of its 127 possible partners: never for byte 0x00, always for 0x7f. The 1/2 is only the average over a uniform byte, while δ takes the worst message. The Reed–Solomon encoder is systematic (`reed_solomon.c:100`) and the coins are G(m, salt, H(pk)) (`src/common/kem.c:42`), so a chosen-ciphertext adversary can fix the message bytes and vary the salt.

Counting every tie as a failure, by a union bound over the 254 codewords of weight n2/2 that holds for every message, the same chain gives 2^-251.79, 2^-379.78 and 2^-507.75 for QUBE-256, -384 and -512, about 4.2 bits above 2^-λ. The worst messages found set the low seven bits to 127 in 34, 57 and 72 of the 108, 128 and 150 symbols; a Monte Carlo of the decoder puts them at about 2^-264.8, 2^-391.0 and 2^-517.5. No message is shown to cross 2^-λ; what fails is the certificate. Honest encapsulation draws m uniformly, and for it Table 7 stands. QUBE-128 and -192 stay below their targets even with every tie counted (2^-133.20 and 2^-192.09).

Fix: Bound the failure rate for every message, by a per-message analysis of the lowest-index rule or by passing exact ties to the Reed–Solomon decoder as erasures, and republish Table 7.

### Reproducing

```sh
sh kem-33/reproduce_tie_dfr.sh
NGCC_LONG=1 sh kem-33/reproduce_tie_dfr.sh
```

The witness checks the cited decoder, encoder and KEM lines and the specification text. It builds the submitted reference `reed_muller.c` and `reed_solomon.c` of QUBE-256, -384 and -512 with a driver, decodes 127 exactly tied error words for every byte (16,256 of 32,512 ties are lost, by the index rule alone), and encodes the worst messages through the submitted encoder. It then recomputes Table 7 and the count-every-tie bound in directed-rounding arithmetic, with QUBE-128 and -192 as controls; about 15 seconds on one job. NGCC_LONG=1 adds the Monte Carlo estimates, checked sample by sample against the submitted decoder (about 7 minutes on two jobs).

## kem-33-12: The optimized KEM API ignores declared input lengths, and the supplier of a short public key learns the byte after it

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-128, -256, -384 and -512 (`qube-1/3/4/5`; the unbuilt `qube-6/7/8` share the wrapper); reference implementation unaffected
Discovery: Trivial
Exploitation: A caller-supplied public key or ciphertext shorter than its fixed size is read out of bounds and the call returns 0; the key owner who supplied a short public key recovers the byte after the encapsulator's buffer from the ciphertext with 256 offline re-encryptions
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; byte recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #309](https://github.com/ngcc-dev/ngcc-harness/issues/309)

The optimized `kem_enc` and `kem_dec` name `pk_len_bytes`, `sk_len_bytes` and `ct_len_bytes` only in their signatures and return 0 (`Optimized_Implementation/src/common/kem_qube.c:53–72`, one file for all sets). The reference wrappers return −2 unless each length matches (`Reference_Implementation/qube-128/src/common/kem_qube.c:57–61,83–86`). Encapsulation hashes the full public key (`src/common/kem.c:140,144`) and decapsulation parses the full ciphertext (`:220`, `src/x86/parsing.c:65–67`).

Under AddressSanitizer, with the CMake flags without `-flto` (GCC 15.2), a public key or ciphertext one byte short, in a heap buffer of exactly the declared length, was read past its end at all four built sets, and both calls returned 0. A secret key one byte short was not read past its end, since decapsulation does not use its last field. The reference QUBE-128 wrapper returned −2 for all three.

The over-read byte enters SM3(pk), hence the coins θ and the key (`kem.c:144–155`). The key owner decrypts the ciphertext with its secret key and re-encrypts under the public key completed with each of the 256 byte values; this identified the byte after the encapsulator's buffer uniquely in 16 of 16 sessions per set. At QUBE-128, a ciphertext one byte short gave the sender's key in 16 of 16 sessions when the byte after it equalled the sender's last salt byte and in none otherwise, so its sender learns only that equality. Each session reveals one byte of whatever follows the caller's buffer, and only when the caller passes the attacker's length.

Fix: Port the reference wrapper's `NULL` and length checks to the optimized `kem_qube.c` and return the inner status.

### Reproducing

```sh
sh kem-33/reproduce_opt_short_inputs.sh
```

The script checks the six wrappers by source and builds optimized `qube-1/3/4/5` and reference QUBE-128 outside the tree with AddressSanitizer. It requires a clean full-length round trip, the two over-reads with return 0 and the unique byte recovery in 16 sessions per optimized set, and −2 from the reference. About 55 seconds on two jobs.

## kem-33-13: GCC compiles the optimized Reed-Muller find_peaks mask into branches on bits 4 to 6 of every decoded symbol

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: QUBE-128, -256, -384 and -512 optimized x86 implementations (qube-1, qube-3, qube-4 and qube-5, plus unbuilt qube-6, qube-7 and qube-8) built with GCC at the submitted CMake flags; reference builds, Clang builds and GCC -O2 builds are unaffected
Discovery: Moderate
Exploitation: Secret-dependent conditional jumps and instruction-count variation on bits 4–6 of every decoded Reed-Muller symbol during decapsulation (13/11/8 fewer instructions per block for values 2/3/4 across all seven optimized parameter trees); no wall-clock timing channel or key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-24
Original source: [GitHub issue #383](https://github.com/ngcc-dev/ngcc-harness/issues/383)

During decapsulation, `crypto_kem_dec` calls `qube_pke_decrypt` (`src/common/kem.c:223`), which calls `code_decode` (`src/x86/qube-*/qube.c:265`) and `reed_muller_decode` (`src/common/code.c:52`). All seven optimized x86 parameter trees (`qube-1`, `qube-3`, `qube-4`, `qube-5` built by `CMakeLists.txt`, plus unbuilt `qube-6`, `qube-7` and `qube-8`) share the same HQC-derived `find_peaks` loop (`src/x86/qube-*/reed_muller.c:225–229`): for `i` from 7 down to 0, it computes `message_mask = (-(int16_t)(_mm256_testz_si256(bitmap, bitmap) == 0)) >> 15` and updates `message ^= message_mask & (message ^ (unsigned)i << 4)`.

At the submitted `CMakeLists.txt` flags (`-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer -std=c99 -mavx -mavx2 -mbmi -mpclmul`), GCC 15.2 unrolls the loop and converts the masked update back into `vptest` / `sete` followed by three `test` + `je`/`jne` conditional jumps on bits 4–6 of every decoded symbol. Under Valgrind memcheck across all 256 byte values, `reed_muller_decode` triggers 16,320 / 31,680 / 46,080 / 68,160 errors from 3 contexts at `find_peaks` (`reed_muller.c:228`) across `qube-1/3/4/5` (and 31,680 / 46,080 / 68,160 for `qube-6/7/8`; 22,848 / 44,352 / 64,512 / 95,424 under `-flto` when GCC flips the branch polarity), and full `crypto_kem_dec` hits the same `find_peaks` sites in `qube-1/3/4/5`. Under Valgrind Callgrind, every decoded block whose bits 4–6 equal 2, 3 or 4 executes 13, 11 or 8 fewer instructions across all seven trees than blocks with values 0, 1, 5, 6 or 7. Reference `qube-128`, Clang 21.1.8 `-O3` and GCC `-O2` builds report 0 memcheck errors and constant instruction counts.

No wall-clock timing channel or key recovery is demonstrated, hence Low.

Fix: Insert a compiler value barrier (`__asm__("" : "+r"(message_mask));`) after `message_mask` at `src/x86/qube-*/reed_muller.c:227`; verified under GCC 15.2 `-O3`, this removes the jumps, drops Valgrind memcheck errors to 0, and gives constant Callgrind instruction counts across all eight symbol groups.

### Reproducing

```sh
sh kem-33/reproduce_rm_find_peaks_branch.sh
NGCC_LONG=1 sh kem-33/reproduce_rm_find_peaks_branch.sh
```

The script checks the cited lines in all seven optimized trees, verifies the GCC `-O3` disassembly, Valgrind memcheck errors at `find_peaks` (`reed_muller.c:228`) standalone (with and without `-flto`) and inside full `crypto_kem_dec`, and Callgrind `Ir` deltas (`-13/-11/-8`) on `qube-1` (`NGCC_LONG=1` adds `qube-3/4/5/6/7/8` and full `crypto_kem_dec` for `qube-3/4/5`), against reference `qube-128`, GCC `-O2`, value-barrier-patched and x86-64 Clang controls.

## kem-33-14: Optimized KEM truncates H(pk) to untagged SM3-256, omits FO domain tags, and overwrites dead SHA3 calls

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Optimized QUBE-128, -256, -384 and -512 (`qube-1/3/4/5`, plus unbuilt `qube-6/7/8`, all sharing `src/common/kem.c`); the 256-bit `H(pk)` truncation affects QUBE-384 and -512 (`qube-4/5/7/8`); all five reference trees (`qube-128/192/256/384/512`) are unaffected
Discovery: Trivial
Exploitation: At QUBE-384 and -512, `H(pk)` is permanently capped at 128-bit collision and 256-bit second-preimage resistance (breaking key-binding MAL-BIND-K-PK at 2^128 offline SM3 evaluations even under an ideal `pseudohash`); across all seven optimized trees, missing §1.5 domain tags (`0x02`/`0x03`/`0x04`) and reordered `G`/`J` inputs break specification conformance and reference interoperability; no single-key honest-key IND-CCA2 break is shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #395](https://github.com/ngcc-dev/ngcc-harness/issues/395)

The specification requires all hash primitives to be domain-separated by a distinct trailing tag (§1.5, physical p. 8), defines `(k, ρ_c) = G(m ‖ σ ‖ H(pk))` and `k* = J(ρ_k ‖ c ‖ H(pk))` (Figs. 5–6, pp. 9–10), and assigns `SM3-512` (48- and 64-byte truncated outputs) to `H` and `J` at QUBE-384 and QUBE-512 (Table 3, p. 11). All five reference trees follow this in `src/common/symmetric.c` (`QUBE_DOMAIN_{H,G,J} = 0x02, 0x03, 0x04`, `append_domain`, and `pseudohash(512)` whenever the output length exceeds 32 bytes).

The optimized `src/common/kem.c` (shared by all seven optimized trees `qube-1/3/4/5/6/7/8`) deviates in three ways:
- **Truncated `H(pk)`:** Both `crypto_kem_enc` (`:144`) and `crypto_kem_dec` (`:233`) unconditionally call `sm3hash(256, ek, 8*kem_get_pk_len_bytes(), hash_ek_kem)` and copy only 32 bytes of `hash_ek_kem` into `G` (`:148, 238`) and `J` (`:250`), never calling `pseudohash(512)` for `H(pk)`. Even if the contest's provisional `pseudohash` is replaced by an ideal hash, `H(pk)` at QUBE-384 (`qube-4/7`) and QUBE-512 (`qube-5/8`) stays permanently capped at 256 bits (128-bit collision resistance, 256-bit second-preimage resistance). Because QUBE derives `K` solely from `(m, H(pk), salt)` without hashing the ciphertext `c`, two attacker-chosen keys colliding under `SM3-256` yield identical `(K, θ)` for the same `(m, salt)` at `2^128` offline SM3 work (breaking MAL-BIND-K-PK), though single-key honest-key IND-CCA2 is unaffected because `qube_pke_encrypt` uses `pk` directly.
- **Missing domain tags and reordered `G`/`J` inputs:** Across all seven optimized trees, `H`, `G`, and `J` omit the trailing `0x02`/`0x03`/`0x04` bytes, `G` hashes `m ‖ H32(pk) ‖ salt` instead of `m ‖ salt ‖ H(pk) ‖ 0x03` (`:146–151, 236–240`), and `J` hashes `sigma ‖ H32(pk) ‖ u ‖ v ‖ salt` instead of `rho_k ‖ c ‖ H(pk) ‖ 0x04` (`:248–255`). Because `H`, `G`, and `J` have strictly disjoint input byte lengths (`3,310–33,996` B vs `64–112` B vs `3,335–35,270` B) and `pseudohash` appends internal domain bytes, no direct cross-domain collision occurs between them, but specification conformance and reference interoperability are broken.
- **Dead SHA3 calls overwritten in-place:** `crypto_kem_enc` (`:140–141`) invokes legacy HQC SHA3 wrappers `hash_h` (SHA3-256) and `hash_g` (SHA3-512) and immediately overwrites both output buffers in-place with untagged `sm3hash(256)` and `pseudohash(...)` (`:144–151`), whereas `crypto_kem_dec` comments those calls out (`:226–230`).

Live link-time wrapping (`--wrap=sm3hash,pseudohash,hash_h,hash_g`) across unmodified `qube-1/3/4/5` confirmed all three behaviors on every healthy encapsulation and decapsulation (100% in-place overwrite of `hash_h` and `hash_g` in `enc`, untagged `sm3hash(256)` on exact `pk`, reordered `G` and `J` with 32-byte `H(pk)`), while reference controls `qube-128/256/384/512` emitted tagged `0x02`/`0x03`/`0x04` inputs, Figs. 5–6 ordering, and `pseudohash(512)` for `H(pk)` at QUBE-384 and -512. This entry is distinct from `kem-33-6` (`SEED_BYTES = 32` and `qube-5`'s 768-bit `G` output), `kem-33-8` (ignored `pseudohash` OOM leaving stale `hash_g` / zero `K_bar`), and `kem-33-15` (`SALT_BYTES = 16`).

Fix: Remove the dead `hash_h`/`hash_g` calls in `Optimized_Implementation/src/common/kem.c`, compute `H(pk)` with Table 3's `SM3-512` (`48`/`64` B) at QUBE-384 and -512, append the §1.5 trailing tags `0x02`/`0x03`/`0x04`, and order `G` and `J` inputs as in Figs. 5–6 (matching `Reference_Implementation/qube-*/src/common/symmetric.c`).

### Reproducing

```sh
sh kem-33/reproduce_opt_fo_hash_truncation.sh
```

The script checks the cited lines across all seven optimized trees and five reference trees, then builds unmodified optimized `qube-1/3/4/5` and reference controls `qube-128/256/384/512` in a temporary directory with `sm3hash`, `pseudohash`, `hash_h`, and `hash_g` wrapped, verifying the untagged 256-bit `H(pk)`, missing `0x02`/`0x03`/`0x04` tags, reordered `G`/`J` inputs, and in-place overwritten SHA3 outputs against the conforming reference controls. It takes about 10 seconds and skips (exit 77) without gcc or x86-64 AVX2/BMI1/PCLMULQDQ.

## kem-33-15: Optimized x86 headers hardcode SALT_BYTES to 16 across all higher security levels

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Optimized x86 QUBE-256, -384 and -512 (`qube-3/4/5`, built by `CMakeLists.txt`, plus unbuilt `qube-6/7/8`); optimized QUBE-128 (`qube-1`) matches `λ/8 = 16`, and all five reference trees (`qube-128/192/256/384/512`) are unaffected
Discovery: Trivial
Exploitation: Ciphertexts and `G`/`J` salt inputs are truncated by 16, 32 and 48 bytes relative to the specification (§1.6, Fig. 6, Table 5) and reference implementation, breaking wire-format interoperability and reducing the salt birthday collision threshold to 2^64; single-challenge IND-CCA2 is unaffected and maximum salt multiplicity stays <= 2 with overwhelming probability even at 2^80 ciphertexts
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `kem-33/pseudocode.md` / `fixing_cost.md`; independently reported with runtime verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #394](https://github.com/ngcc-dev/ngcc-harness/issues/394)

The specification defines ciphertext length as `⌈r/8⌉ + (L + λ)/8` bytes (§1.6, physical pp. 8–9), parses `σ ∈ B^{λ/8}` in `QUBE.KEM.Decaps` (Fig. 6, p. 10), and lists Table 5 sizes `3,287 / 6,362 / 10,423 / 20,633 / 33,846` bytes (`λ/8 = 16, 24, 32, 48, 64` bytes, p. 12). All five reference trees implement `#define SALT_BYTES PARAM_SECURITY_BYTES` (`Reference_Implementation/qube-*/src/ref/parameters.h:39`).

Every optimized x86 parameter header instead hardcodes `#define SALT_BYTES 16` (`Optimized_Implementation/src/x86/qube-{1,3,4,5,6,7,8}/parameters.h:64`), even though `PARAM_SECURITY_BYTES` at line 26 is `32`, `48`, and `64` for `qube-3/6`, `qube-4/7`, and `qube-5/8`. This fixed 16-byte salt propagates directly into `ciphertext_kem_t.salt` (`src/x86/data_structures.h:33`), `CRYPTO_CIPHERTEXTBYTES` (`api.h:15`) and `kem_get_ct_len_bytes()` (`src/common/kem_qube.c:38–41`), ciphertext serialization (`src/x86/parsing.c:54, 67`), and `G`/`J` hashing (`src/common/kem.c:138–151, 236–259`). Probes linked against all 12 unmodified trees confirmed `salt = struct_salt = ct_tail = 16` (`-16 / -32 / -48` bytes relative to `PARAM_SECURITY_BYTES` across `qube-3/4/5/6/7/8`, versus `0` across all five reference sets and `qube-1`), and live `kem_enc`/`kem_dec` runs on `qube-1/3/4/5` confirmed `G` absorbs exactly 16 salt bytes (`64 / 80 / 96 / 112` bytes total).

A 128-bit salt leaves single-challenge IND-CCA2 intact. Under one public key with `T` honest ciphertexts, birthday salt collisions begin around `T ≈ 2^64` (expected colliding pairs `≈ 2^31` at `T = 2^80`), narrowing the §3.3 (p. 23) multi-ciphertext hardening margin; however, because each encapsulated message `m ∈ {0,1}^λ` is independent, a salt collision does not expose `m` or `K`, and at `T = 2^80` the maximum number of ciphertexts sharing any 128-bit salt satisfies `Pr[max >= 3] <= 2^128 · C(2^80, 3) / 2^384 ≈ 2^-18.6`, bounding salt multiplicity to `<= 2` (at most a 1-bit passive speedup). The concrete consequence is wire-format incompatibility and narrowed hardening margin, hence Low. Distinct from `kem-33-6` (`SEED_BYTES = 32`), `kem-33-10` (`PARAM_N1N2 > PARAM_N`), and `kem-33-14`.

Fix: Define `#define SALT_BYTES PARAM_SECURITY_BYTES` in `Optimized_Implementation/src/x86/qube-{1,3,4,5,6,7,8}/parameters.h:64`.

### Reproducing

```sh
sh kem-33/reproduce_opt_salt_truncation.sh
```

The script checks the cited headers and serialization lines across all seven optimized trees and five reference trees, links a probe against unmodified `kem_qube.c` and headers across all 12 trees confirming `SALT_BYTES`, `sizeof(ciphertext_kem_t.salt)`, and `kem_get_ct_len_bytes()` tail lengths (`-16/-32/-48` B on `qube-3/4/5/6/7/8` vs `0` on all five reference sets), and on x86-64 AVX2 hosts runs `qube-1/3/4/5` through `kem_enc`/`kem_dec` to confirm `G` absorbs 16 salt bytes. It takes about 10 seconds.

## kem-33-16: With Clang, Reed-Solomon decoding branches on error-locator degree and error positions in compute_z_poly and compute_error_values

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: QUBE-128, -192, -256, -384 and -512 reference implementations and all seven optimized x86 trees (`qube-1/3/4/5` built by CMake plus unbuilt `qube-6/7/8`) built with Clang (`-O2`, `-O3`, Reference CMake Release `-O3`, and Optimized `-O3 -flto`); GCC builds are branchless at these sites
Discovery: Moderate
Exploitation: Secret-dependent conditional jumps and instruction-count variation on the Reed–Solomon error-locator degree and error positions during decapsulation; no wall-clock timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #503](https://github.com/ngcc-dev/ngcc-harness/issues/503)

All five reference trees (`qube-128/192/256/384/512`, byte-identical `src/ref/reed_solomon.c:233–244, 276–282, 308–314`) and all seven optimized x86 trees (`qube-1/3/4/5` built by `CMakeLists.txt` plus unbuilt `qube-6/7/8`, `src/x86/qube-*/reed_solomon.c`) use unguarded arithmetic bitmasks in `compute_z_poly` (`mask = -((uint16_t)(i - degree - 1) >> 15);`) and `compute_error_values` (`mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);`, `mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));`).

Under Clang 21.1.8 (`-O2`, `-O3`, Reference `CMakeLists.txt` Release `-O3`, and Optimized `-O3 -flto` with `-fuse-ld=lld`; Optimized `CMakeLists.txt` supports non-GCC compilers and needs `-D_GNU_SOURCE` for `randombytes.c` as in `kem-33-9` plus `-Wno-incompatible-pointer-types`), LLVM compiles these masks into conditional jumps (`dec %ax; js` and `cmpb $0x0; jne`). In separate full-matrix standalone Valgrind Memcheck (tainted codeword, `0` errors on tested untainted controls on `kem-33-7`-free trees) and Callgrind `Ir` (`nerr = 0, 1, 3`) audit runs:

- **Optimized `qube-1`:** Clang `-O2` gives `1` error (`d1 = +1`, `d3 = +1`); Clang `-O3` (and `-O3 -flto`) gives `68` errors (`d1 = +38`, `d3 = +114`). Optimized `qube-3` Clang `-O3` gives `133` errors (`d1 = +40`), and disassembly of `qube-4` and `qube-5` confirms the same `dec %ax; js` and `cmpb $0x0; jne` branches (`qube-6/7/8` share identical source).
- **Reference `qube-128..512`:** Clang `-O2` gives `1 / 265 / 650 / 1,280 / 1,503` errors (`d1 = +1/+31/+52/+62/+54`, `d3 = +1/+91/+156/+186/+162`); Clang `-O3` gives `72 / 133 / 218 / 258 / 303` errors (`d1 = +37/+70/+108/+93/+184`, `d3 = +112/+208/+322/+277/+552`).
- **End-to-end `crypto_kem_dec` (Reference `qube-128`, Clang `-O3`):** through `crypto_kem_dec -> qube_pke_decrypt -> code_decode -> reed_solomon_decode`, Valgrind flags `compute_z_poly` (`reed_solomon.c:235`) and `compute_error_values` under secret-`sk` taint (`0` errors in untainted control), and Callgrind `Ir` inside `reed_solomon_decode` rises `261,717 -> 261,768 (+51) -> 261,871 (+154)` when flipping `1` or `3` 48-byte Reed–Muller blocks of `v`.

In the same separate audit matrix, GCC 15.2.0 (`-O2`/`-O3`) gives `d1 = d3 = 0` across tested trees (`0` Valgrind errors on tested trees except `6` constant-trip-count loop-bound taint hits on Reference `qube-256 -O2`). Note that `ngcc1` extracts `reed_solomon.c` with LF line endings (converting to CRLF matches `#503`'s quoted SHA-256 digests), and `kem-33-spec.md` §4.2 disclaims side-channel countermeasures in the reference code. This finding is distinct from `kem-33-1`, `kem-33-2`, `kem-33-7`, and `kem-33-13` (GCC `-O3` optimized Reed–Muller `find_peaks`). No wall-clock timing measurement or key recovery is demonstrated, and the fix is local, hence Low.

Fix: Insert three compiler value barriers (`__asm__ volatile("" : "+r"(mask));`, `"+r"(mask1)`, `"+r"(mask2)`) immediately after the mask assignments in `compute_z_poly` and `compute_error_values` across all twelve `reed_solomon.c` files; verified in separate audit runs on Optimized `qube-1` under both Clang `-O2` and `-O3` (and at Clang `-O3` in the witness script), this yields `0` Valgrind errors and `d1 = d3 = 0` Callgrind `Ir` delta.

### Reproducing

```sh
sh kem-33/reproduce_clang_rs_decode_branches.sh
```

The standalone script executes a faster representative subset than the separate full-matrix / Callgrind audit runs above: it verifies source across all 12 trees (5 Reference + 7 Optimized), checks Clang `-O3` disassembly (`js` and `cmpb $0x0`/`jne`) on Reference `qube-128`, runs standalone Valgrind Memcheck and Callgrind `Ir` deltas (`nerr = 0, 1, 3`) on Reference `qube-128` (Clang `-O2`/`-O3`, reporting `d1 = +51, d3 = +154` on the witness's `-O3 -g` build, vs untainted and GCC `-O3` controls), runs end-to-end Reference `qube-128` `crypto_kem_dec` at Clang `-O3` (Valgrind + Callgrind `Ir` delta `+51/+154` on `1`/`3` flipped 48-byte RM blocks), and on x86-64 hosts with AVX2 and PCLMULQDQ additionally checks Optimized `qube-1` (`-O2`/`-O3`) and `qube-3/4/5` (`-O3`) disassembly and runs standalone Valgrind/Callgrind on Optimized `qube-1` (Clang `-O2`/`-O3` without `-flto`, vs untainted, GCC `-O3`, and Clang `-O3` three-line value-barrier controls). Reference `qube-192/256/384/512`, Optimized `qube-3` runtime, `-O3 -flto`, GCC `-O2`, and Clang `-O2` value-barrier runs were established in the separate full-matrix audit runs above.

## kem-33-17: Clang lowers Reference vect_select into cmove pointer selection and single-buffer loads during FO implicit rejection

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All five Reference implementations (`qube-128`, `qube-192`, `qube-256`, `qube-384`, `qube-512`, sharing byte-identical `src/ref/vector.c` and `src/common/kem.c`) when compiled with Clang (`-O2` and `-O3`); all seven Optimized AVX2 trees (`qube-1/3/4/5/6/7/8`) and GCC 15.2 builds are unaffected
Discovery: Moderate
Exploitation: Stack-address / cache-line side-channel leakage of the 1-bit Fujisaki–Okamoto ciphertext validity predicate (`mismatch`) during Reference `crypto_kem_dec` via `cmove` source-pointer selection followed by loads from only the chosen shared-secret buffer (`ss_prime` or `ss_fallback`); no timing/cache exploit or key recovery demonstrated, and `kem-33-spec.pdf` §4.2 (p. 25) disclaims side-channel countermeasures in the reference code
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #589](https://github.com/ngcc-dev/ngcc-harness/issues/589)

All five Reference trees (`Reference_Implementation/qube-{128,192,256,384,512}`) share byte-identical `src/ref/vector.c` (LF SHA-256 `ea2cf9bb4066e034...`) and `src/common/kem.c` (`f61fb2b5c55d2418...`). At the end of `crypto_kem_dec` (`src/common/kem.c:174–175`), after comparing the received ciphertext against FO re-encryption via `mismatch = vect_compare(ct, ct_prime, CIPHERTEXT_BYTES);`, the reference code selects between `ss_prime` and the implicit-rejection key `ss_fallback` via `vect_select(ss, ss_prime, ss_fallback, SHARED_SECRET_BYTES, mismatch);` (`src/ref/vector.c:126–131`), written with a bytewise mask `mask = (uint8_t)(0U - (uint8_t)(select_b != 0)); out[i] = (a[i] & ~mask) | (b[i] & mask);`.

Under host x86-64 Clang 21.1.8 at both `-O2` and `-O3`, `objdump -d` across all `5 / 5` Reference trees shows that LLVM folds the loop-invariant all-zeros/all-ones mask into `test` + `cmove` pointer selection between `a` (`ss_prime`) and `b` (`ss_fallback`), followed by single-source SIMD/scalar loads (`movups (%r11),%xmm0` and `mov (%r10,%r9,1),%r10`) that touch only the selected buffer in memory. By contrast:

- **All `7 / 7` Optimized x86 trees (`qube-1/3/4/5` built by CMake plus `qube-6/7/8`) are unaffected:** `Optimized_Implementation/src/common/kem.c:260–263` omits `vect_select` and performs inline selection `K_prime[i] = (K_prime[i] & result) ^ (K_bar[i] & ~result);`, which both GCC and Clang (`-O3 -mavx2`) lower to branchless dual-load AVX2 `vpand`/`vpxor` blends.
- **GCC 15.2 (`-O2` and `-O3`) and 1-line barrier controls:** GCC emits unconditional dual-buffer loads across all `5 / 5` Reference trees (`0` `vect_select` Valgrind contexts). Under end-to-end `crypto_kem_dec` Valgrind Memcheck (tainting `sk_pke` and `rho_k`, `0` untainted errors), Clang `-O2` and `-O3` report `Use of uninitialised value` inside `vect_select` (`src/ref/vector.c:129`) on both valid and tampered ciphertexts (`1`–`3` contexts across `qube-128..512` in the full audit run; `1` and `2` on `qube-128` and `qube-256` in the registered witness), dropping to `0` when `mask` is guarded by `__asm__ volatile("" : "+r"(mask));`.

Note that `kem-33-spec.pdf` §4.2 (p. 25) explicitly disclaims side-channel countermeasures in the reference implementation. Consistent with sibling findings `kem-03-8`, `kem-12-10`, and `kem-41-9`, severity is Low.

Fix: Materialize `mask` in `Reference_Implementation/qube-*/src/ref/vector.c:127` through an explicit compiler value barrier (`__asm__ volatile("" : "+r"(mask));`) before the selection loop.

### Reproducing

```sh
sh kem-33/reproduce_clang_ref_vect_select_cmov.sh
```

The standalone witness verifies byte-identity across all 5 Reference trees and absence of `vect_select` across all 7 Optimized trees, inspects `objdump -d` across all 5 Reference trees under Clang `-O2`/`-O3` vs GCC `-O2`/`-O3` (plus Optimized `qube-1/3/4/5` AVX2 dual-load blends when AVX2 is available), and runs end-to-end `crypto_kem_dec` Valgrind Memcheck on Reference `qube-128` and `qube-256` (valid and tampered ciphertexts) against untainted, GCC `-O2`, and 1-line barrier-patched controls.

## kem-33-18: Section 3.1 claims Theorem 3 is a tight QROM reduction while quoting JZM19's square-root-loss bound for an unsalted single-oracle KEM

Severity: High
Status: Proof gap
Layer: Design
Affected: QUBE specification (`kem-33-spec.pdf` §3.1 Theorem 3, pp. 19–20) across all five parameter sets (`QUBE-128`, `QUBE-192`, `QUBE-256`, `QUBE-384`, `QUBE-512`)
Discovery: Trivial
Exploitation: Proof gap / false tightness claim in the specification's QROM reduction statement; Theorem 3's printed `2 sqrt((q_F + 1) Adv + 2(q_F + 1)^2 / |M|) + 4 q_F sqrt(delta)` message-search term crosses `1` at `q_F = 2^62.50 < 2^64` and its published-DFR term crosses at `2^66.75 < 2^80` on `QUBE-128`, with analogous below-target message-term crossings on the other mapped NGCC tiers, and the theorem models unsalted single-oracle `KEM-I` rather than QUBE's salted `(G, H, J, sigma)` KEM; no cryptanalytic attack follows
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #640](https://github.com/ngcc-dev/ngcc-harness/issues/640)

In `kem-33-spec.pdf` §3.1 (pp. 19–20), immediately before Theorem 3, the specification explicitly asserts: *"In addition, under the quantum random oracle model (QROM), [14] shows that the FO transform we employ enjoys the following tight reduction-based result."* Reference `[14]` (p. 27) is Jiang–Zhang–Ma, *"Tighter security proofs for generic key encapsulation mechanism in the quantum random oracle model"* (`IACR ePrint 2019/134`, `JZM19`), whose comparative title word *"Tighter"* (relative to earlier cubic/quartic QROM bounds) QUBE misstates as *"tight"*. Theorem 3 itself contradicts both the tightness claim and QUBE's specified transform:

1. **Non-tight square-root QROM losses across all five sets:** Theorem 3 bounds IND-CCA advantage by `2 sqrt((q_F + 1) Adv_PKE^IND-CPA(B) + 2(q_F + 1)^2 / |M|) + 4 q_F sqrt(delta) + q_D / 2^lambda` (`|M| = 2^lambda`). The message-search term `2 sqrt(2(q_F + 1)^2 / 2^lambda)` alone reaches `1` at `q_F = 2^62.500 < 2^64` (`QUBE-128`), `2^94.500` (`QUBE-192`, which has no separate NGCC quantum-target mapping), `2^126.500 < 2^128` (`QUBE-256`), `2^190.500 < 2^192` (`QUBE-384`), and `2^254.500 < 2^256` (`QUBE-512`). At Table 7's published DFRs (`2^-137.5 .. 2^-520.6`, p. 16), `4 q_F sqrt(delta)` also crosses `1` on `QUBE-128` at `q_F = 2^66.750 < 2^80` (`9,742.0` at `q_F = 2^80`). These are direct calculations on the **printed KEM-I theorem**, not measured attacks on the different salted QUBE construction. No `q_F = 1` bit-security cap is inferred from Table 6: that table records QCSD attack-cost estimates, not a formal `Adv_PKE = 2^-OverallQuant.` advantage model.
2. **Unsalted single-oracle `KEM-I` vs salted multi-oracle `QUBE.KEM` mismatch:** Theorem 3 states the bound for unsalted single-oracle `KEM-I = FO^{\not\perp}_m[PKE, F]`, whereas Figures 5–6 (pp. 9–10) and all five Reference implementations (`src/common/{kem.c,symmetric.c}`) define a salted multi-oracle transform using salt `sigma` (`SALT_BYTES = PARAM_SECURITY_BYTES`) and three domain-separated hashes `(H, G, J)` (`0x02`, `0x03`, `0x04`).

Under `REPORT_CLASSIFICATION.md` and `NOTE_PROOF_BOUND_ONLY.md`, generic `JZM19` O2H square-root losses on properly sized `|M| = 2^lambda` and `delta <= 2^-137.5` are not filed when a candidate makes no stronger claim. Here, QUBE expressly relies on the printed theorem while calling it *"tight"* and applying an unsalted single-oracle KEM-I bound to a salted multi-oracle KEM. The candidate-specific printed message/DFR terms cross below the applicable query budgets, so the entry is `High / Proof gap / Design` under `REPORT_CLASSIFICATION.md:103–114`, not Low; no attack is inferred from the loose bound itself. This is distinct from `kem-33-14`'s Optimized C `H(pk)` truncation.

Fix: Retract the *"tight reduction-based result"* claim in §3.1, explicitly account for the QROM O2H square-root loss when relating Table 6 to QROM IND-CCA security, and restate Theorem 3 (and classical Theorem 2) for QUBE's actual salted multi-oracle `(G, H, J, sigma)` construction.

### Reproducing

```sh
python3 kem-33/reproduce_thm3_kem_i_qrom_tightness_claim.py
```

The dependency-free script verifies `PARAM_SECURITY`, `SALT_BYTES`, and multi-oracle `(H, G, J)` domain separation across all five Reference trees, checks §3.1's *"tight reduction-based result"* prose and Tables 6–7 in `kem-33-spec.md`/`kem-33-spec.pdf` when present, and verifies the printed theorem's message-term and DFR-term crossover exponents. It does not infer an advantage/bit-security cap from Table 6's attack-cost estimates.
