<!-- synchronized report: kem-40/report.md -->
Candidate: YuanYang.KEM
Family: Lattice (NTRU)
Archive: [YuanYang.KEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/YuanYang.KEM.zip) (SHA-256: `fe1bf3d78272bb79048e7d456819160324c6140206798cb77a22c2babcfdcf4a`)

## kem-40-1: Encryption discards the specified error polynomial

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all three parameter sets
Discovery: Trivial
Exploitation: Security-proof gap; no complete attack demonstrated
Credit: Yijian Liu (archive sender `Yijian_Liu`)
Date: 2026-09-22
Original source: [NGCC PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FXRFQBH243BPG4XMEBKRPWCAQVGINRWF/)

Algorithm 3 specifies `c_bar = h*s + e + m*p^-1 mod q`, and the IND-CPA proof invokes decisional Ring-LWE for `(h, h*s+e)`. Every submitted `yy_encrypt` samples both `s` and `e`, but computes the ciphertext from `h*s` and the encoded message without ever reading `e` again.

This confirms Yijian Liu's [mailing-list report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FXRFQBH243BPG4XMEBKRPWCAQVGINRWF/). The shipped ciphertext distribution is not the distribution analyzed by the proof or the failure calculation. Omitting `e` is not by itself a demonstrated message-recovery attack—classical NTRU encryption can use a single ephemeral short polynomial—but the submitted implementation cannot claim the stated Ring-LWE reduction without a new analysis.

### Reproducing

```sh
python3 kem-40/reproduce_unused_error.py
```

The static witness checks all three independent implementation copies and fails unless `e` is sampled and then absent from the remainder of `yy_encrypt`.

## kem-40-2: Decapsulation addresses a private array with a secret-derived index

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference decapsulation, all three parameter sets
Discovery: Trivial
Exploitation: Local cache/address-trace leak of an internal decryption value; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

During decapsulation, `yy_decrypt_ciphertext` computes `hamming` and `overflow` from the ciphertext multiplied by the private key (`kem.c:181-220`). It then reads the private inverse polynomial at `sk->finvint[(i-overflow+h)%h]` for each `i` (`kem.c:224`). The address pattern rotates with the secret-derived `overflow`, creating a cache/address side channel even though the surrounding loops have fixed bounds. No full secret-key or shared-secret recovery is claimed; see `constant_time.md`.

Constant-time fix (easy, hence Low): read `finvint` at fixed addresses and apply the rotation by `overflow` with a constant-time barrel shifter (log2 h masked conditional rotations). This multiplies the cost of that one h-coefficient loop by about log2 h, which is small next to the polynomial multiplication in decryption.

### Reproducing

The same source path occurs in `yuanyang-512`, `yuanyang-1024`, and `yuanyang-2048` reference `kem.c` files. Inspect lines 181–224 and the call from `yy_decapsulate_API` at line 249. This is a source/dataflow witness; a measured cache attack remains open.

## kem-40-3: YuanYang resets the external DRBG for deterministic encryption

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: yuanyang-512, -1024 and -2048 reference implementations
Discovery: Trivial
Exploitation: Encapsulation and FO re-encryption agree only for the particular external RBG stream; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

`yy_encrypt` resets a local external `DRNG_ctx` from its deterministic encryption seed, then draws the blinding message and error polynomials (`kem.c:105–122`). Both encapsulation and decapsulation call `yy_encode_message`, which invokes this path (`:138–143,165,260`). Replacing the RBG changes the re-encryption result and makes honest ciphertexts fail validation.

The three frozen implementations work with their bundled `drng.c`. The Low defect is using a replaceable RBG interface as the scheme's deterministic encryption PRG.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-40-3
```

## kem-40-4: Dead even-rounding corrections invalidate the submitted failure estimates

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: YuanYang.KEM-1024 and -2048, reference and optimized implementations; -512 is the odd-parameter control
Discovery: Moderate
Exploitation: Model lower bounds of about 2^-193.47 and 2^-315.78 miss the 256- and 512-bit targets by 62.5 and 196.2 bits; no failure oracle or key recovery demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-04
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PE673XVURNT46OQUVSIFJNEXWJFSJLLX/)

The specification says that Decrypt's line 3 removes the low-part message bias and the even-`k` compression bias before the centered lift (Algorithm 4, physical p. 10), and §5.5 (physical pp. 17–18) models centered compression noise. In all submitted 1024/2048 implementations, however, `yy_kem_expand_private_key` writes the extra even-parameter term behind an impossible comparison, so the expanded table is only `floor(f·sum_{i<d/4} X^i/2)` (`kem.c:279–297`). Encryption also uses the even-scale offset `sc/2+1` rather than nearest rounding (`kem.c:127`).

Under the specification's Gaussian model, the post's exact-convolution calculation gives adjacent-pair lower bounds near `2^-193.47` and `2^-315.78`, respectively. These miss the 256-/512-bit targets by 62.5 and 196.2 bits, and exceed the submitted `2^-270.2` and `2^-531.5` estimates by 76.7 and 215.7 bits. The post also reports direct code replay of the bias and large simulations of the rare-key distribution. The specification is self-consistent; the confirmed defect is that the implementation's operator-precedence error and rounding offset do not implement it. No concrete decapsulation failure, oracle, or key recovery was executed, so the consequence remains Medium rather than a demonstrated CCA attack.

### Reproducing

```sh
python3 kem-40/reproduce_bias_correction.py
```

The local certificate verifies both defective expressions in all six reference and optimized source trees and checks that only the even-parameter 1024/2048 sets are affected. The numerical failure bounds are those reported from the specification's model and are not independently recomputed by this short certificate.

## kem-40-5: Truncated encryption seed permits a 2^440 challenge-key distinguisher at the 512-bit level

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: YuanYang.KEM-2048 reference and optimized implementations; the 512/1024 sets are controls
Discovery: Moderate
Exploitation: Offline IND-CCA real-or-random challenge-key distinction in at most 2^440 encryption-seed-prefix trials; no exhaustive run performed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06
Follow-up source: [Xifeng Jin's 2026-11-10 independent report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/YJESV7JPJ3K2NB2UWX6T3BOSBSLJIZ4Z/)

The specification gives Encrypt a 512-bit seed and message (Algorithm 3, physical p. 10) and targets 512-bit classical security (§3 and Table 3). In the submitted `yuanyang-2048`, encapsulation derives its encryption seed from the message and public-key hash (`kem.c:157–165`), but `yy_encrypt` supplies only its first 55 bytes to the local SM3-DRNG (`kem.c:105–119`, `drng.h:15`). The DRBG itself accepts a longer seed (`drng.c:244–252`); the truncation is at this caller. Thus the first 512 DRBG output bits, the blinding message `B`, depend on at most 440 bits. The ciphertext ends with `u = msg XOR H(B || 44)` (`kem.c:129–145`), and the shared key is `H(msg || ct || 43)` (`kem.c:166–170`). The relevant optimized files are byte-identical.

Given one IND-CCA challenge `(ct, K*)`, enumerate the 2^440 possible 55-byte encryption-seed prefixes. For each, initialize the local DRBG, generate its first 512 output bits `B`, recover a candidate `msg = u XOR H(B || 44)`, and compare `H(msg || ct || 43)` with `K*`. The real key always matches; for a uniform random 512-bit challenge key, the union-bound false-match probability is at most 2^-72. This is a single-ciphertext attack on the submitted implementation, not a multi-target loss, and it still works with ideal replacement hashes of the same output lengths. The 440-bit work bound is theoretical and below the required 512-bit level even after ordinary per-trial hash costs; no feasible key recovery is claimed.

### Reproducing

```sh
python3 kem-40/reproduce_truncated_encryption_seed.py
```

The source certificate verifies the seed cap, 55-byte DRBG state, first-output dependency, ciphertext tail and final key derivation. It checks the 512/1024 sets as unaffected controls; it does not enumerate 2^440 states.

## kem-40-6: Failed hash allocations make the encryption coins public or return the rejection secret

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: yuanyang-512, -1024 and -2048, reference and optimized implementations
Discovery: Moderate
Exploitation: If one hash allocation fails, encapsulation returns success under coins derived from the public key, and the attacker recovers the message and the shared secret from the public key and ciphertext; in decapsulation a failed final hash returns the rejection secret K′ as the key of an invalid ciphertext, to the key owner only; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; recovery witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to decapsulation by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/R2OTAXCPHOWKSG4O4FCJGYFFQXXSEP5S/)
Follow-up source: [GitHub issue #228](https://github.com/ngcc-dev/ngcc-harness/issues/228)

`yy_encapsulate_API` builds `tmphash = msg ‖ Hash(pk) ‖ 42` and overwrites it in place with `pseudohash(1024, tmphash, ..., tmphash)` to obtain `K ‖ seed` (`kem.c:160–163`). It discards the helper's status. When the helper's internal allocation fails it returns without writing, so `tmphash` keeps `msg ‖ Hash(pk)`. The coins passed to encryption at `tmphash + YY_SEC/8` (`:165`) are then `Hash(pk)` followed by a constant, and the final key is derived from `msg` instead of `K`. The function returns 0.

In all six trees the witness fails that allocation once. An attacker holding only the public key and the ciphertext derives the coins from the public key, strips the encryption mask to recover `msg`, re-encrypts to reproduce the ciphertext byte for byte, and computes the returned shared secret. The receiver's decapsulation disagrees. Unfaulted controls fail the attacker's check.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Extended on 2026-12-12: decapsulation drops the status of its final in-place hash, `pseudohash(512, tmphash, …, tmphash)` (`kem.c:272`). When that hash's first allocation fails, `tmphash` still holds the constant-time selection of `:265–269`. `kem_dec` then returns 0 with K′, the per-key rejection secret stored in `sk` (`kem-keygen.c:177–178`), as the key of every invalid ciphertext, and with the unhashed pre-key for a valid one, which disagrees with the sender. In all six trees the witness observed both. After one faulted call the rejection key of any other ciphertext equalled H(returned ‖ c ‖ 43). K′ reaches only the key owner. A sender learns it only if the owner reveals a rejected session key, and even then it only makes rejection keys predictable; it gives no session key or decryption key, so this path alone would be Low.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-40/reproduce_public_coins.sh
sh kem-40/reproduce_decaps_final_hash.sh
```

The witness wraps `malloc` to fail the fourth allocation of the encapsulation and runs the attacker with the scheme's own encoder.

The second script fails the final hash of one decapsulation in every reference and optimized instance and compares with unfaulted honest and invalid decapsulations; about 8 seconds.

## kem-40-7: Encapsulation ignores the declared public-key length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: yuanyang-512, -1024 and -2048, reference and optimized implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public key; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/R2OTAXCPHOWKSG4O4FCJGYFFQXXSEP5S/)

`yy_encapsulate_API` decodes the public key at its fixed length (`kem.c:156`) without checking `pk_len_bytes`, although decapsulation checks its inputs. A public key one byte short, in a heap buffer of exactly the declared length, produces an AddressSanitizer heap-buffer-overflow read in `yuanyang_decode_uniform` (`codec.c:80`) in all six trees; the full-length control is clean. Callers that always pass the advertised public-key size are unaffected.

### Reproducing

```sh
sh kem-40/reproduce_short_pk.sh
```

## kem-40-8: The overflow locator accepts false matches, which puts the estimated failure rate above 2^-λ

Severity: Medium
Status: Confirmed
Layer: Design
Affected: YuanYang.KEM-512, -1024 and -2048 as specified (Algorithm 6); all six submitted `kem.c` files use the same test
Discovery: Moderate
Exploitation: Estimated failure rates of about 2^-112.8, 2^-237.1 and 2^-472.9 in the specification's noise model, taking the overflow and the false shift as independent; above its own 2^-λ criterion at every level; about 2^-32.8 failures expected in 2^80 decapsulations at the 128-bit level; no failure-based attack shown
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 8

When one coefficient of the decryption value overflows, ErrCorrection must find its position j modulo d/2. Algorithm 6 (physical p. 11) keeps every shift i with ⟨u, f̄X^i⟩ = Hamming(u), where f̄ = f^-1 mod (p, 2) and u is the high half of f̄X^j. It adds every such shift to the correction. The equality holds whenever the support of u lies inside that of f̄X^i, so this is a containment test, whereas Algorithm 5 tests equality of the high halves. The submitted code applies the same test and ORs the passing indices (`kem.c:216–220`). Section 5.5 (physical pp. 17–18) counts only double overflows.

A coefficient of f is odd with probability exactly 1/2 under the CDT tables, so f̄ is uniform over odd-weight vectors. Summed over shifts, a wrong shift passes with probability 2^-49.0, 2^-102.2 and 2^-208.4; the chain formula behind these values was checked exhaustively at 16 bits. Under the exact law of the tables, one coefficient overflows with probability 2^-72.7, 2^-144.9 and 2^-275.5. Taking the two events as independent, the failure rate is about 2^-112.8, 2^-237.1 and 2^-472.9. That is 17.7 to 58.6 bits above Table 1 (physical p. 8), and above the 2^-λ that the design rationale promises (physical pp. 6–7). The events are not exactly independent, since the shift test depends on the parities of f and the overflow on its magnitudes, so these rates are estimates; the joint probability was not computed. About 2^-41 of 512-bit keys have a false shift. Such a key fails on about 2^-71.7 of honest ciphertexts, but it cannot be recognised.

Fix: also require the high half of f̄X^i to have weight Hamming(u), which turns the test into an equality; these weights are a sliding-window count precomputed from the key.

### Reproducing

```sh
sh kem-40/reproduce_overflow_locator_code.sh
python3 kem-40/reproduce_overflow_locator.py
```

The first script builds the submitted YuanYang.KEM-512 decryption. It constructs a valid key whose f̄ has a false shift for an overflow at position 5, then decrypts a crafted single-overflow ciphertext at each of the 256 positions. At every position, the index the code applies equals the OR of the shifts that pass the containment test. Position 5 is corrected at 133, 250 positions are corrected correctly (control), and Algorithm 5's equality test accepts only 5. The second, PQC-X's script, recomputes the probabilities from the sources. Each runs in a few seconds.

## kem-40-9: At the submitted flags, GCC compiles the sign selection of the encryption noise into a branch in yuanyang-512

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: yuanyang-512 reference and optimized implementations built with GCC 15.2 and the Makefile's `-Ofast -fopenmp` (also `-O3`); yuanyang-1024 and -2048, GCC `-O2` and Clang 21 `-Ofast` builds compile to conditional moves
Discovery: Moderate
Exploitation: Local branch trace of 512 coin-derived sign bits per encryption, in encapsulation and in the re-encryption of an attacker-chosen ciphertext; no timing measured and nothing recovered
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #219](https://github.com/ngcc-dev/ngcc-harness/issues/219)

`ring_samp` draws each coefficient of the encryption noise `s` from one PRNG byte and selects its sign with `s[u]=sign? value : -value;` (`kem.c:80–87`); the loop for `e` multiplies by `1-2*(random&1)` instead. The PRNG is seeded with the encryption coins (`kem.c:105–120`). Decapsulation re-encrypts with coins `H(m′ ‖ H(pk))` of the decrypted message (`kem.c:250–260`), so for a tampered ciphertext they derive from the private decryption result. The six `kem.c` files are identical.

GCC 15.2 with the Makefile's `-std=c99 -Wpedantic -Wall -Wextra -Ofast -fopenmp` compiles line 86 of yuanyang-512 to `and $0x1,%edi; je`, one conditional branch per coefficient (512 per encryption), inlined into `yy_encode_message`; `-O3` gives the same. With the secret key marked undefined, Valgrind memcheck reports the branch (`ring_samp (kem.c:86)`) inside `kem_dec` for an honest and a tampered ciphertext in the reference and optimized yuanyang-512 builds. The `-O2` build, the run with nothing marked secret, and yuanyang-1024 and -2048 at the Makefile flags report nothing there. A branch tracer learns the sign bit of every coefficient draw, which fingerprints the coins and hence the decrypted message of a chosen ciphertext. No timing channel was measured and no recovery was attempted.

Fix: Write the selection like the `e` loop, `s[u]=value*(2*sign-1);`, or with a mask.

### Reproducing

```sh
sh kem-40/reproduce_sign_branch.sh
NGCC_LONG=1 sh kem-40/reproduce_sign_branch.sh
```

The script checks the cited line in all six trees and the Makefile flags, builds yuanyang-512 at the Makefile flags and at `-O2`, and requires the memcheck report only in the former and only with the key marked secret. It takes about 9 seconds; `NGCC_LONG=1` adds the optimized yuanyang-512 and requires clean yuanyang-1024 and -2048 builds (about 18 seconds).

## kem-40-10: A failed DRBG instantiation in encryption makes the encapsulated key computable from the ciphertext

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: yuanyang-512, -1024 and -2048, reference and optimized implementations
Discovery: Moderate
Exploitation: If the encryption DRBG's fixed-size seed allocation fails, encapsulation returns success under coins from the all-zero DRBG state; anyone recovers the message from the ciphertext alone and the shared secret from the public key and ciphertext; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #199](https://github.com/ngcc-dev/ngcc-harness/issues/199)

Algorithm 3 derives msg′, s and e from the seed ρ and appends F(msg′) ⊕ msg (physical p. 10). `yy_encrypt` instantiates a local SM3 DRBG from the seed with `init_random_number(&drng, seed, ...)` and discards its status (`kem.c:111`); the check that follows reads only the sampler wrapper's status (`:114–115`). `SM3_DRNG_Instantiate` clears the context and then allocates its 55-byte seed buffer; if that fails it returns an error with the context still all zero (`drng.c:243–248`). The blinding message, s and e then come from the all-zero state, which is the same for every message, key and caller. `yy_encode_message` ignores the result (`:142`) and `yy_encapsulate_API` returns 0 (`:171`).

In all six trees the witness failed that allocation in two of four encapsulations under each of two keys. The mask on the ciphertext tail is one constant per parameter set, so msg is the tail XOR the mask. Re-encryption under the zero state reproduced each faulted ciphertext byte for byte, and K = H(msg ‖ H(pk) ‖ 42) and H(K ‖ ct ‖ 43) matched the returned key in every faulted call and in no unfaulted control. The receiver's re-encryption check fails, so the exposure is the encapsulator's copy of the key; in decapsulation the same failure ends in implicit rejection.

The failing allocation is a fixed-size buffer inside the contest's `drng.c`, KEM inputs have fixed sizes, and memory pressure or a resource limit is needed. The candidate's defect is discarding the DRBG status and returning success.

Fix: Check the `init_random_number` status in `yy_encrypt`, return it through `yy_encode_message` and fail closed in `yy_encapsulate_API`, or expand the coins with a specified XOF that does not allocate.

### Reproducing

```sh
sh kem-40/reproduce_encrypt_drng_init.sh
```

The witness wraps `malloc` and `init_random_number` so that only the encryption DRBG's seed allocation fails, with unfaulted controls under the same keys; about 10 seconds.

## kem-40-11: Unreduced input in public_key_from_pair triggers SIGFPE in mod_inv during key generation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: yuanyang-512, -1024 and -2048, reference and optimized implementations (all 6 trees share byte-identical `kem-keygen.c` and `poly_inv_ntt.c`)
Discovery: Moderate
Exploitation: Key-generation-only denial of service (`SIGFPE` divide-by-zero crash) with zero attacker control over `f`; floating-point circular-FFT dynamic programming numerically estimates honest `kem_keygen` guaranteed leading-coefficient `SIGFPE` rates of `2^-45.84` (512), `2^-47.72` (1024), and `2^-73.77` (2048), all above `2^-80`
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (honest `kem_keygen` numerical FFT DP estimates computed during audit verification)
Date: 2026-12-26
Original source: [GitHub issue #419](https://github.com/ngcc-dev/ngcc-harness/issues/419)

Across all six `kem-40` reference and optimized trees, `public_key_from_pair` (`kem-keygen.c:36–53`, called from `yy_kem_keygen` at `:167`) loads the sampled secret polynomial via `tmp[i] = (int16_t) f[i]+YUANYANG_Q;` (`:42`) without reducing modulo `q`, and passes `tmp` directly to `poly_inv_xn1_q(f_inv, tmp, YUANYANG_D)` (`:44`). For every nonnegative `f[i] >= 0`, `tmp[i]` lies in `[q, q + 5]`, violating the `[0, q - 1]` precondition of `partial_ntt_inplace` (`poly_inv_ntt.c:322–357`) and its single-subtraction `mod_add`/`mod_sub` helpers (`:56–72`). Whenever an evaluation entry remains equal to `q` in a position read as a leading coefficient, `poly_deg` (`:141–147`, testing `a[n - 1] == 0`) treats `q` as nonzero and `poly_divrem` (`:150–177`) calls `mod_inv(q)` (`:167`), which computes `a %= m` (`0`) followed by `q = m / a` (`:114–119`), raising `SIGFPE`.

Built with the submitted Makefile flags (`-std=c99 -Ofast -fopenmp`), all six reference and optimized trees terminated with `SIGFPE` (exit 136) on the in-support odd-parity input `f = 1` (`eval >= q`: 8/16/8; `eval == q`: 7/15/7 at 512/1024/2048), and `yuanyang-512` likewise terminated with `SIGFPE` on a realistic odd-parity single-entry `eval == q` witness (`eval_ge_q = 1`, `eval_eq_q = 1`), while properly reduced `[0, q - 1]` controls succeeded (`rc = 0`) and satisfied `f * f_inv == 1 mod (x^d + 1, q)`. Because each butterfly layer in `partial_ntt_inplace` combines disjoint subsets of independent `ring_sampler` draws and the symmetric CDT PMF satisfies `P(f_i odd) = 1/2` identically (leaving single-lane marginals unchanged when conditioned on odd parity), a floating-point circular-FFT dynamic program — cross-checked with exact sparse convolution on layers L0–L1 (matching to 6 significant figures) and against 20,000 live C `ring_sampler` draws at layers L0–L2 of `yuanyang-512` (DP `37.0312 / 1.0171 / 0.002003` vs live C draws `36.9827 / 1.0176 / 0.002150`) — numerically estimates per-`f`-draw rates in honest `kem_keygen`: `E[#(eval >= q)] = 1.9377e-13 (2^-42.23)`, `E[#(eval == q)] = 1.2715e-13 (2^-42.84)`, and guaranteed leading-coefficient `SIGFPE` rate `2^-45.84` (`1.5893e-14`) for `yuanyang-512`; `2^-43.17`, `2^-43.72`, and `2^-47.72` (`4.3198e-15`) for `yuanyang-1024`; and `2^-70.38`, `2^-70.77`, and `2^-73.77` (`6.1963e-23`) for `yuanyang-2048`. (These figures are IEEE-754 `float64` numerical estimates rather than a symbolic or arbitrary-precision proof.) All three estimated rates exceed `2^-80`, though `f` is drawn purely from the DRBG with zero attacker control and the sole consequence is key-generation process termination, hence Low.

Fix: Reduce `tmp[i]` into `[0, YUANYANG_Q - 1]` in `public_key_from_pair` (`tmp[i] = (uint16_t)(f[i] < 0 ? (int)f[i] + YUANYANG_Q : (int)f[i])`), and guard `a == 0` in `mod_inv` (`poly_inv_ntt.c:114`).

### Reproducing

```sh
sh kem-40/reproduce_keygen_mod_inv_sigfpe.sh
```

The standalone script audits all 6 trees, confirms `SIGFPE` (exit 136) vs reduced `rc = 0` controls at shipped `-std=c99 -Ofast -fopenmp` on `f = 1` across all 6 trees and on a realistic odd-parity single-entry `eval == q` witness at `yuanyang-512`, validates layers L0–L2 against 20,000 live C `ring_sampler` draws, and runs the floating-point FFT dynamic program numerically estimating all three honest `kem_keygen` rates.

## kem-40-12: With Clang, encryption branches on every blinding-message bit at kem.c:125

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: yuanyang-512, -1024 and -2048, reference and optimized implementations built with Clang (`-O2`, `-O3`, `-Ofast`, `-Os`, and Makefile flags with `-fopenmp=libgomp`); GCC builds (`CC ?= gcc` default) emit branchless conditional moves at this site
Discovery: Moderate
Exploitation: Local branch trace on every bit of the secret blinding message (256 / 512 / 1,024 branch hits per encryption, in both encapsulation and honest or tampered decapsulation); no wall-clock timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #502](https://github.com/ngcc-dev/ngcc-harness/issues/502)

All six reference and optimized trees (`yuanyang-512`, `-1024`, `-2048`) share byte-identical `kem.c` and `Makefile` (`CC ?= gcc`, `CFLAGS ?= -std=c99 -Wpedantic -Wall -Wextra -Ofast -fopenmp`). Inside `yy_encrypt` (`kem.c:125`, inlined into `yy_encode_message:142` and reached from both `yy_encapsulate_API:165` and `yy_decapsulate_API:260`), the encoding loop evaluates `int t=i&(half/2) ? 0 : ((blindmessage[(i%half)/64]>>(i%64))&1)*(q/2+1)*(1-(i>=half)*2);`. Each of the `YY_SEC = 128 / 256 / 512` secret `blindmessage` bits is tested twice (`i < half` and `i >= half`), and recovering `blindmessage` would directly expose `msg = u XOR H(blindmessage || 44)` and the session key.

In separate 48-build audit-matrix runs across all six Reference and Optimized trees (`yuanyang-512`, `-1024`, `-2048`), two compilers (`Clang 21.1.8` and `GCC 15.2.0`), and four optimization flags (`-O2`, `-O3`, `-Ofast`, `-Os`), plus Clang with the shipped Makefile flags and `-fopenmp=libgomp` (plain `-fopenmp` fails to link only on hosts lacking LLVM `libomp`), Clang compiles `kem.c:125` to `bt %rax,%rcx; mov $0x541,%edx; jb ...; xor %edx,%edx; jmp ...` in every tested build. Under Valgrind 3.26.0 Memcheck (with `0` errors in all tested untainted controls), tainting the secret `sk` prefix (leaving the embedded `pk` defined) produces exact `256 / 512 / 1,024` branch hits at `kem.c:125` across all six trees for `yuanyang-512 / 1024 / 2048` in honest `yy_decapsulate_API`, plus `256` hits in `yy_encapsulate_API` and tampered-ciphertext `yy_decapsulate_API` (verified on Reference `yuanyang-512` `-O2`). In honest `yy_decapsulate_API` (Reference `-O2` under Clang), the total Valgrind error counts `417 / 833 / 1,666` for `yuanyang-512 / 1024 / 2048` decompose into `256 / 512 / 1,024` hits at `kem.c:125` (this finding), `128 / 256 / 512` hits at `yy_decrypt_ciphertext` (`kem.c:224`, the existing secret-indexed `finvint` finding `kem-40-2`), and `33 / 65 / 130` residual errors in `inc_Big_Number` (`drng.c:182`, inside the provisional contest `drng.c` reached when `yy_encrypt` seeds its local DRNG from secret-derived coins, cf. `kem-40-3`).

In the same 48-build audit matrix, GCC 15.2.0 compiles `kem.c:125` to branchless `cmova` (`0` hits at `kem.c:125` across all six trees and `-O2/-O3/-Ofast/-Os`; e.g., `161` total errors on Reference `yuanyang-512` `-O2`, consisting solely of `128` from `kem-40-2` plus `33` from provisional contest `drng.c:182`). This finding is distinct from `kem-40-2` (secret-indexed `finvint` at `kem.c:224`) and `kem-40-9` (GCC `-Ofast`/`-O3` sign branch at `kem.c:86` in `yuanyang-512` only). No wall-clock timing channel or key recovery is demonstrated, and the fix is local, hence Low.

Fix: Isolate the extracted `blindmessage` bit behind a compiler value barrier (`unsigned _m = (unsigned)((blindmessage[(i % half) / 64] >> (i % 64)) & 1); __asm__ volatile("" : "+r"(_m));`) before multiplying by `(q / 2 + 1) * (1 - (i >= half) * 2)`. Verified on Reference `yuanyang-512` under Clang `-O2`, `kem.c:125` drops cleanly from `256` to `0` (`417 -> 161` total Valgrind errors, matching GCC `-O2`, where the `161` residual errors are `128` from existing `kem-40-2` at `kem.c:224` plus `33` from provisional contest `drng.c:182`, with `match = 1`).

### Reproducing

```sh
sh kem-40/reproduce_clang_blindmessage_branch.sh
```

Unlike the separate 48-build audit matrix above, the faster registered standalone witness script runs a representative subset: it verifies byte-identical `kem.c` and `CC ?= gcc` across all six Reference and Optimized trees, checks Reference `yuanyang-512` `kem.c:125` disassembly under Clang (`-O2/-O3/-Ofast/-Os`, plus `-Ofast -fopenmp=libgomp` when supported) vs GCC `-O2`, and runs Valgrind Memcheck at Clang `-O2` across Reference `yuanyang-512/-1024/-2048` (`256 / 512 / 1,024` hits at `kem.c:125` out of `417 / 833 / 1,666` total errors in `dec_honest`, with `128 / 256 / 512` from `kem-40-2` and `33 / 65 / 130` from provisional contest `drng.c:182`, plus `256` hits in `kem_enc` and `dec_tampered` on `yuanyang-512`) against untainted (`0` errors), GCC `-O2` (`0` at `kem.c:125`, `161` total), and value-barrier-patched Clang `-O2` (`0` at `kem.c:125`, `161` total) controls on Reference `yuanyang-512`.

## kem-40-13: Key generation executes hardware idiv and variable-trip Euclidean branches on accepted secret polynomials in poly_inv_xn1_q and mod_inv

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: yuanyang-512, -1024 and -2048; all six Reference_Implementation and Optimized_Implementation trees (byte-identical `kem-keygen.c` and `poly_inv_ntt.c`)
Discovery: Trivial
Exploitation: One-shot local divider-latency and branch trace on accepted secret key polynomial `f`'s partial-NTT slot residues during `kem_keygen` (2 `idiv` at GCC `-O2`, 12 `idiv` at shipped GCC `-Ofast -fopenmp`, 8 `idiv` under Clang `-O2`/`-Ofast`; 5,192 GCC `-Ofast -fopenmp` and 12,349 Clang `-O2` Valgrind Memcheck errors on accepted `f` in `yuanyang-512`); no timing measurement or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; initial constant-time review note by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #618](https://github.com/ngcc-dev/ngcc-harness/issues/618)

Across all six Reference and Optimized trees (`yuanyang-{512,1024,2048}`), `kem-keygen.c` and `poly_inv_ntt.c` are byte-identical. During `kem_keygen`, `public_key_from_pair` (`kem-keygen.c:44`) calls `poly_inv_xn1_q(f_inv, tmp, YUANYANG_D)` on the **accepted** secret key polynomial `f` to compute `h = g * f^-1 mod (X^d + 1, q)`. After partial NTT decomposition into `M = 64, 64, 256` blocks of degree `s = ONLYS = 8, 16, 8`, `pointwise_inv_full` (`poly_inv_ntt.c:501–517`) inverts each block modulo `x^s - root_j` via variable-degree polynomial extended GCD (`poly_inv_mod_xs_root:249–302` → `poly_divrem:150–177` → `poly_deg:142–148`, plus zero-coefficient skips in `poly_mul_mod_xs_root:202,205`) and scalar extended-Euclidean `mod_inv` (`poly_inv_ntt.c:110–139`), whose `for (;;)` loop executes `q = m / a;` (`:120`), `q = a / m;` (`:126`), and early breaks on `m == 0` / `a == 0`.

Disassembly (`objdump -d`) of `poly_inv_ntt.o` across all three parameter sets (`yuanyang-512`, `-1024`, `-2048`) confirms variable-latency signed hardware division in every build: `2` `idiv` instructions at harness `gcc -O2`, `12` `idiv` instructions at the candidate `Makefile` flags `gcc -std=c99 -Ofast -fopenmp` (where `mod_inv` is inlined into `poly_divrem`, `poly_inv_mod_xs_root`, and `partial_intt_inplace`), and `8` `idiv` instructions under Clang 21.1.8 (`-O2` and `-Ofast`). Valgrind 3.26.0 Memcheck on `yuanyang-512` reports `466` errors (`2` contexts) in isolated `mod_inv` and `5,192` (`9` contexts, `gcc -Ofast -fopenmp`) / `12,349` (`10` contexts, `clang -O2`) errors when tainting an **accepted** invertible secret `f` during live `kem_keygen`, versus `0` on untainted controls.

Because `YUANYANG_Q` is prime at all three levels (`2689`, `4481`, and `7681`), replacing `mod_inv` with fixed-exponent Fermat inversion `a^(YUANYANG_Q - 2) mod YUANYANG_Q` using branchless Barrett reduction eliminates `idiv` instructions and `mod_inv` Valgrind errors (`0` `idiv`, `0` errors) in the tested isolated `mod_inv`/`poly_inv_ntt.o` control, with matching deterministic unit outputs. Replacing the degree-`8`/`16` block GCD with fixed-iteration constant-time `divsteps` remains a recommendation only: no `divsteps` implementation, full-keygen constant-time control, or KAT-preservation test was performed. Combined with one-shot `kem_keygen` exposure, severity is Low (matching `kem-12-3`).

Fix: Replace extended-Euclidean `mod_inv` (`poly_inv_ntt.c:110–139`) with fixed-exponent Fermat inversion `a^(YUANYANG_Q - 2) mod YUANYANG_Q` using branchless Barrett reduction (and fix `kem-40-11`'s unreduced `[q, q + 5]` input), and replace variable-degree `poly_inv_mod_xs_root` (`:249–302`) with fixed-iteration constant-time polynomial `divsteps` over degree `s = ONLYS` (`8` or `16`).

### Reproducing

```sh
sh kem-40/reproduce_keygen_mod_inv_idiv_branch.sh
```

The standalone witness checks byte-identity of `poly_inv_ntt.c` and `kem-keygen.c` and prime `YUANYANG_Q` across all six Reference and Optimized trees, verifies `idiv` instruction counts across `yuanyang-512/-1024/-2048` under GCC (`-O2`, `-Ofast -fopenmp`) and Clang (`-O2`, `-Ofast`) against a Fermat `mod_inv` control (`0` `idiv`), and runs Valgrind Memcheck on isolated `mod_inv` and accepted secret `f` in live `yuanyang-512` `kem_keygen` (~3.9 seconds).
