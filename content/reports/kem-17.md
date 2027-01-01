<!-- synchronized report: kem-17/report.md -->
Candidate: HEP-QC
Family: Code-based (quasi-cyclic)
Archive: [HEP-QC.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/HEP-QC.zip) (SHA-256: `3780991127f49b6397b4182d32b35ab7a6359bf825a707e90df0f809beeb3790`)

## kem-17-1: Publicly reproducible secret keys

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all four parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Key generation draws from a file-scope SHAKE-256 PRNG context that is never initialized by the KEM wrapper. The API-provided seeded DRNG is declared but never consumed. Each fresh process therefore begins from the same zero-initialized state and generates the same key pair.

Fresh-process tests with different API seeds produced identical public and secret keys for `hep-qc-1`, `hep-qc-3`, `hep-qc-5`, and `hep-qc-7`.

An attacker recovers a victim's secret key by starting a fresh process and invoking the submitted key-generation API once. No code-based cryptanalysis is required. The resulting secret key decapsulates the victim's ciphertexts, completely breaking the claimed KEM confidentiality.

The wrapper must initialize its PRNG from the supplied DRNG for every independent key-generation operation and must not rely on zero-initialized global state.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C kem-17
tools/ngcc_attack keygen-fresh kem-17/lib/libhep-qc-1.so 0x01   # repeat with a different seed
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## kem-17-2: HEP-QC-7 has at most 256 bits of key-generation support

Severity: Critical
Status: Confirmed
Layer: Design
Affected: HEP-QC-7 specification
Discovery: Trivial
Exploitation: Approximately 2^256 key-generation trials
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

This is independent of the implementation defect above. The HEP-QC-7 specification claims 512-bit classical security, but fixes `seedKEM`, every derived seed, and the shared key `K` at 32 bytes. `KEM.KeyGen` samples one 256-bit `seedKEM` and deterministically derives `seedPKE` and the complete PKE key pair from it.

There are consequently at most `2^256` HEP-QC-7 public keys. A generic attacker can enumerate `seedKEM`, regenerate the encapsulation key, and compare it with the target public key. A match supplies the corresponding decapsulation key. The 32-byte KEM output also has at most 256 bits of delivered-key capacity.

This is a specification-level parameter-selection break of the advertised 512-bit classical level. It is not made less valid by the submitted wrapper's much cheaper predictable-key failure; repairing the wrapper still leaves this `2^256` design ceiling.

### Reproducing

Specification evidence is on physical PDF pages 12–14. Run:

```sh
python3 security/design_parameter_audit.py --report-id kem-17-2
```

## kem-17-3: First encapsulation in each process is publicly reproducible

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all four parameter sets
Discovery: Trivial
Exploitation: Trivial for the first encapsulation in a fresh process; later-session recovery from two consecutive public ciphertexts has an analytic upper bound of 2^80 trials
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; consecutive-session extension by Hao Yan, Yuhang Cao, Yao Tong, and Qiaosheng Zhang (Shanghai AI Lab; AI-assisted discovery, human verified)
Date: 2026-09-21
Follow-up source: [Hao Yan and coauthors' PKC Forum analysis, 2026-10-26](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QLLKHWKUIIXT5GC7AHYME4AKYQKINI44/)

`kem_enc` draws both its message `m` and salt consecutively from a file-scope SHAKE-256 PRNG context. The wrapper never initializes that context from the API-provided DRNG, so it begins in the same zero-initialized state in every fresh process.

For a fixed public key, the first encapsulation in each fresh process consequently repeats both the ciphertext and shared secret. An attacker can run the public encapsulation algorithm in a fresh process with the recipient's public key and recover the exact first session key produced by another fresh process. Fixing key generation alone does not repair this independent KEM confidentiality failure.

The follow-up identifies a second failure in the same encapsulation generator. Its context is a 208-byte array, but each update writes only the first 26 bytes (`common/symmetric.h:41–44`, `common/symmetric.c:111–116`). The output and next-state calls use the same input to the prefix-consistent `pseudoXOF`. Thus the 16-byte salt in each ciphertext is the first 16 bytes of the next state, leaving only 10 unknown bytes. Given two consecutive ciphertexts from one stream, with no intervening generator calls, an observer can enumerate at most `2^80` states consistent with the first salt, check them against the second salt, and derive the second encapsulation's message and shared secret. This route also applies if the generator is initialized with an unknown seed. The full search was not run; its bound follows from the submitted source and the native check below. Reclassified scope on 2026-10-26; severity and status are unchanged.

Every encapsulation operation must obtain fresh entropy from the API DRNG or initialize a per-operation generator from it. Message and salt generation must not use predictable global state.

### Reproducing

In all four parameter sets, `kem_enc` calls `prng_get_bytes(m, ...)` and then `prng_get_bytes(salt, ...)`; the wrapper declares the initialized API DRNG but never uses it. The permanent witness compares fresh processes with different API seeds:

```sh
tools/reproduce.sh kem-17
```

It reports identical first public-key, ciphertext, and shared-secret digests for HEP-QC. The Aigis-Enc+ control differs across the two seeds.

The native generator check runs the unmodified reference encapsulation:

```sh
sh kem-17/reproduce_prng_state_leak.sh        # optional argument: search bits (default 16)
```

For each parameter set, it checks that the context stays zero beyond 26 bytes and that the first ciphertext's salt equals the next state's prefix. It then searches the low 16 of the 80 unknown state bits, taking the other 64 from the true state as a scaling hint. The recovered state must regenerate the second ciphertext and shared secret, and the holder's decapsulation must agree. A flipped first salt yields no candidate. The `CTX_LEN = 26`, `SALT_BYTES = 16` state-update code is shared by all four reference sets, and the full `2^80` search is not run.

## kem-17-4: Public column multiplicities break the EPC-P assumption

Severity: High
Status: Confirmed
Layer: Design
Affected: All four HEP-QC parameter sets
Discovery: Moderate
Exploitation: Linear-time distinguishing; claimed structure recovery takes seconds to minutes
Credit: Tianyuan Xie
Date: 2026-09-22
Original source: [NGCC PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XQ3A3A3IGNRQDLEQ6BD73ENALBGSDEO6/)

HEP-QC repeats every column of its inner Reed–Muller generator `MULT = n2/128` times before applying row mixing and a column permutation. Those operations preserve equality. The public matrix `G'` therefore has exactly `n1*128` column classes of multiplicity `MULT` and 64 singleton columns, whereas a uniform matrix has no repeated columns except with negligible probability. This gives a public, linear-time distinguisher with advantage essentially one and directly falsifies the EPC-P assumption used by the specification's first security bound.

Tianyuan Xie's [mailing-list analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XQ3A3A3IGNRQDLEQ6BD73ENALBGSDEO6/) additionally reports recovery of the affine blocks and exact secret transformation `T` on 35/35 official keys. The remaining frame-label searches are estimated at `2^84.1`, `2^131.0`, and `2^198.7` for HEP-QC-1, -3, and -5, below their 128-, 192-, and 256-bit claims. The public attachment reproduces the distinguisher, but not the full transformation recovery, so those residual key-recovery costs are less independently reproducible than the confirmed EPC-P break.

Xie also identifies an independent gap in Theorem 6.3.1's EPC-P-only IND-CPA bound: replacing `G'` by a uniform matrix in Game 2 does not make the challenge ciphertext independent of the selected message. For fixed public `s`, the noise `s*r2 + e` has at most `binomial(n,omega_r)*binomial(n,omega_e)` possible values before truncation. Its translates by two messages' codewords are therefore almost surely disjoint for a uniform `G'` (their expected overlap is bounded by the square of that support size divided by `2^(n1*n2)`). Thus the claimed *statistical* independence is false. This finite-support argument does not give an efficient ciphertext distinguisher; a computational assumption about the noise distribution is still needed. It is a proof gap, not a separate demonstrated KEM break.

### Reproducing

```sh
make -C kem-17 lib/libhep-qc-1.so
python3 kem-17/reproduce_epcp_fingerprint.py
```

On a freshly generated official HEP-QC-1 key, this prints `3^5888 + 1^64`; its uniform-matrix control prints `1^17728`.

## kem-17-5: Secret permutation and mixing matrix drive memory and control flow

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference and x86_64 implementations, all parameter sets
Discovery: Moderate
Exploitation: Local cache/control-flow observation; no full key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; runtime msg_matrix_mul verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-09-23
Follow-up source: [GitHub issue #610](https://github.com/ngcc-dev/ngcc-harness/issues/610)

HEP-QC decapsulation regenerates private `y`, mixing matrix `t`, and column permutation `p` from the secret seed (`ref/PKE_HEP_QC.c:185-220`). The permutation indexes output memory by `P[old_col]` (`common/vector.c:498-503,477-485`). The code then inverts private `t` using a value-dependent pivot search and conditional row operations (`common/vector.c:369-408`). These addresses and branches disclose information about secret key material to a sufficiently close observer. No remote channel, complete key recovery, or shared-secret extraction is demonstrated.

The same decapsulation key expansion also runs secret-seed rejection sampling, retry-until-invertible matrix generation, and a Fisher–Yates `x % bound` with hardware division in the reviewed GCC `-O2` build (`common/parsing.c:23-31`, `common/vector.c:64-76,343-357,416-423`). These are additional paths within this finding, not separate demonstrated key-recovery attacks.

Follow-up runtime verification (2027-01-01, GH #610; cross-referenced in `kem-17-13`): At the end of `hep_qc_pke_decrypt` (`{ref,x86_64}/PKE_HEP_QC.c:220`, byte-identical across all `8 / 8` `ref` and `x86_64` `hep-qc-{1,3,5,7}` trees), `msg_matrix_mul(m, mt, t_inverse)` (`common/code.c:201–215`) multiplies the decoded intermediate vector `mt` by the secret inverse mixing matrix `t_inverse` using two nested secret-dependent branches: `if (vect_get_bit(m, row))` (`:207`) and `if (t_inverse[row][col] & 1u)` (`:209`). Disassembly confirms both nested branches under GCC 15.2 and Clang 21.1.8 (`-O2` and `-O3`). Isolated Valgrind Memcheck (tainting `mt` and `t_inverse`, vs `0` untainted errors) reports `8,320`, `18,624`, `33,024`, and `131,584` errors (`2` contexts: `code.c:207,209`) across `hep-qc-1`, `-3`, `-5`, and `-7` (`~54x`–`216x` isolated `rdtsc` cycle ratio between `HW(mt) = 0` and `HW(mt) = MSG_BIT`), and end-to-end `hep-qc-1` `hep_qc_pke_decrypt` under Callgrind (`--toggle-collect=msg_matrix_mul`) executes `2,195` vs `66,599 Ir` (`+64,404 Ir`) between `HW = 0` and `HW = 128` valid ciphertexts, whereas a 10-line branchless masked replacement drops Valgrind errors to `0`, flattens isolated cycles to `1.00x`, and gives constant `231,954 Ir` (`delta = 0`).

Constant-time fix (moderate, hence Medium): apply the secret permutation obliviously with a Beneš network, as Classic McEliece does, invert the mixing matrix with masked-pivot constant-time elimination, make `msg_matrix_mul` (`common/code.c:201–215`) branchless with row/entry bitmasks, and replace the rejection sampling, the retry-until-invertible loop and the division-based Fisher–Yates shuffle with fixed-work constant-time equivalents. These are well-known techniques with moderate cost, although several components change.

### Reproducing

The source-level witness for the permutation, matrix-inversion, and seed-expansion paths is `ref/KEM_HEP_QC.c:165-212` → `ref/PKE_HEP_QC.c:185-220` → `common/vector.c:369-408,477-503` under `Implementations/Implementations/`; the x86_64 PKE source calls the same shared routines. See `constant_time.md` for the secret/public mapping.

For the `msg_matrix_mul` (`common/code.c:201–215`) runtime witness across all four parameter sets:

```sh
sh kem-17/reproduce_msg_matrix_mul_branch.sh
```

The standalone script verifies byte-identity across all `8 / 8` `ref` and `x86_64` trees, confirms nested conditional branches under GCC and host x86-64 Clang (`-O2`/`-O3`), checks exact Valgrind Memcheck counts (`8,320 / 18,624 / 33,024 / 131,584` -> `0` patched) across `hep-qc-{1,3,5,7}` and isolated `hep-qc-1` `rdtsc` ratios, and verifies the live `hep_qc_pke_decrypt` Callgrind `Ir` delta inside `msg_matrix_mul` (`+64,404` -> `0` patched).

## kem-17-6: Every seed expansion passes through a 208-bit XOF state

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: HEP-QC-5 (256-bit) and HEP-QC-7 (512-bit); reference and x86_64 implementations. HEP-QC-1 and -3 have the same state but no shortfall
Discovery: Moderate
Exploitation: About 2^208 key-expansion trials recover a decapsulation key from its public key, and about 2^208 encryption trials recover a shared secret from a ciphertext; not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

The scheme's XOF context is declared as 26 64-bit words, 208 bytes (`common/symmetric.h:42–44`). `xof_init` fills it with `pseudoXOF(CTX_LEN * 8, seed, …)` and `xof_proc` refreshes it the same way (`common/symmetric.c:43,115`). `CTX_LEN` is 26 and the first argument of `pseudoXOF` is a bit length, so both calls write 208 bits. The other 182 context bytes stay zero. Every stream the XOF produces is therefore a function of a 208-bit state, whatever the seed length.

Key generation expands the whole PKE decryption key from this XOF: the vectors `y` and `x`, the mixing matrix and the permutation all come from `xof_init(&dk_xof_ctx, dk_pke, SEED_BYTES)` (`common/parsing.c:26–30`). An attacker can enumerate the 2^208 states, expand each candidate key and compare the resulting public syndrome with the public key. Encryption draws its sparse vectors from the same XOF under `θ`, so a ciphertext likewise has at most 2^208 possible randomness streams, each checkable against `u`. Both searches are below the 256-bit target of HEP-QC-5 and the 512-bit target of HEP-QC-7.

The defect is in the submission's own wrapper and holds for an ideal `pseudoXOF` with the same arguments. It is separate from the 256-bit seed of kem-17-2, which concerns only HEP-QC-7, and from the generator instance of kem-17-3.

### Reproducing

```sh
sh kem-17/reproduce_xof_state_width.sh
```

The witness checks the two 208-bit calls, `CTX_LEN` in all eight parameter files and the key-expansion call. For each reference parameter set it then initialises the archived XOF, requires the context to be zero beyond byte 26, and requires three 4,096-byte squeezes to be reproduced from those 26 bytes alone. The 2^208 searches are not run.

## kem-17-7: The 3-DQCSD-P assumption leaves the second syndrome's fixed parity unrestricted

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All four HEP-QC parameter sets; the second IND-CPA bound of Theorem 6.3.1
Discovery: Trivial
Exploitation: One parity computation distinguishes the assumed distribution with advantage 1/2; no message or key recovery demonstrated
Credit: Xifeng Jin (CertiK), with AI assistance
Date: 2026-11-15
Original source: [Jin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/V4VYISIADVABD2AD5J274FIEKTTQE6RC/)

Definition 2.3.14 (physical p. 9) samples a matrix with circulant blocks `h1` and `h2` of parities `b1` and `b2` and three vectors of weight ω, and outputs the syndromes `y1 = x1 + h1·x3` and `y2 = x2 + h2·x3`. Definition 2.3.15 asks to distinguish these from the uniform distribution over `F^n_{2,b3} × F^n_2`. The first syndrome is restricted to its parity `b3 = ω + b1·ω`. The second is not restricted at all.

In `F_2[x]/(x^n − 1)` parity is evaluation at `x = 1` and is multiplicative, so every real sample has `parity(y2) = ω + b2·ω (mod 2)`. A uniform `y2` has that parity with probability one half. Checking one bit therefore solves the problem with advantage 1/2. In the reduction that uses the assumption (physical p. 26) the second syndrome is `e + s·r2`, with parity `ω_e + b2·ω_r`, again fixed and public: `1 + b2` for HEP-QC-1, -5 and -7 and 0 for HEP-QC-3.

The assumption is false as defined, so the bound `Adv_2-DQCSD-P + Adv_3-DQCSD-P` of Theorem 6.3.1 (physical p. 23) says nothing. The specification's remark that zero-padding this component costs no security (physical p. 30) does not address parity. This invalidates the stated proof route. It does not by itself distinguish encrypted messages or recover a key: a ciphertext adds a codeword to this component, and the submitted code transmits only its first `n1·n2` bits. Hence Medium.

### Reproducing

```sh
python3 kem-17/reproduce_second_syndrome_parity.py
```

The witness checks the wording of Definition 2.3.15 and the four parameter files, then samples the real second syndrome in `F_2[x]/(x^n − 1)` 24 times for each parity of `s` and each parameter set. It requires the predicted constant parity in every sample, and both parities in a uniform control.

## kem-17-8: Every encapsulation and decapsulation leaks the mask matrix, and decapsulation reads past a short ciphertext

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: HEP-QC-1, -3, -5 and -7; reference and x86-64 implementations (identical by source; the witness runs the reference)
Discovery: Trivial
Exploitation: Unbounded memory growth of 0.28 to 12.6 MB per call in a long-running process, and an out-of-bounds read of a caller-supplied short ciphertext; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MHS6ZVBLYEEPUJGGCDSDZ42MPVTCCMMM/)

`hep_qc_pke_encrypt` allocates `G_mask` with `calloc` (`PKE_HEP_QC.c:120`) and never frees it. Encapsulation encrypts once and decapsulation re-encrypts, so every `kem_enc` and every `kem_dec`, honest or tampered, leaks one block of 283,648, 861,696, 1,845,248 or 12,619,776 bytes at the four sets; key generation leaks nothing. `kem_dec` also discards `ct_len_bytes`: an honest HEP-QC-1 ciphertext in a heap buffer one byte short, declared at that length, is read past its end in `hep_qc_c_kem_from_string` (`parsing.c:79`) under AddressSanitizer, while the full-length buffer is clean.

### Reproducing

```sh
sh kem-17/reproduce_leak_short_ct.sh
```

## kem-17-9: Failed helper allocations give a fixed key pair or a session key computable from the ciphertext

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: HEP-QC-1, -3, -5 and -7 reference implementation; the x86_64 tree uses the same `common/symmetric.c` and byte-identical `KEM_HEP_QC.c` and `PKE_HEP_QC.c` (by source)
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest `pseudoXOF` or `pseudohash` fails, `kem_keygen` returns 0 with a fixed key pair whose decapsulation key anyone can compute, or `kem_enc` returns 0 with a key computable from the public key and ciphertext, or zero; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #98](https://github.com/ngcc-dev/ngcc-harness/issues/98)

`xof_init`, `xof_proc` and `hash_g` in `common/symmetric.c` return `void` and discard the status of the contest `pseudoXOF` and `pseudohash` (`:43`, `:114–115`, `:69`); `hep_qc_pke_keygen` does the same for its seed hash (`ref/PKE_HEP_QC.c:44`). When the helper's first allocation fails (`auxfunc.c:486`, `:229`), it returns an error without writing its output, the callers' buffers keep their zero initialisers (`ref/KEM_HEP_QC.c:63`, `:66`, `:118–119`; `ref/PKE_HEP_QC.c:30`), and `kem_keygen` and `kem_enc` return 0 (`KEM_HEP_QC.c:107`, `:162`). Algorithms 4 and 5 (physical pp. 16–17) sample `seed_KEM`, `m` and `salt` uniformly; one failed allocation gives instead:

- in key generation, `seed_KEM = 0`, a zero `ctx_KEM`, or zero PKE seeds: each a fixed key pair;
- in encapsulation, `m = 0`, so `K = G(H(pk) ‖ 0 ‖ salt)` with the salt read from the ciphertext, and the receiver derives the same key; or a failed `G`, giving `K = 0`.

At all four levels, two successive faulted key generations returned the same public key while unfaulted ones differed, and a key computed from public inputs alone decapsulated an honest sender's key. The `m = 0` fault gave a key that an eavesdropper recomputed from `pk` and the ciphertext; the `G` fault gave `K = 0` with return code 0. At HEP-QC-1, a failed PRNG state update after `m` also made the salt equal `m`, so `K` was again public. Unfaulted controls showed none of this.

Every failing allocation is a fixed-size buffer (34–212 bytes) inside the contest helper, so the entry is Medium although the key-generation paths expose a long-term key.

Fix: Return the helper status from the wrappers and `hep_qc_pke_keygen`, check it in `kem_keygen`, `kem_enc` and `kem_dec`, and clear the outputs on failure.

### Reproducing

```sh
sh kem-17/reproduce_helper_status_dropped.sh
```

The witness checks the cited lines, builds the four reference sets with the Makefile's flags, and fails the first allocation inside one chosen helper call. It does not seed the global PRNG; successive key generations must differ without the fault. It takes about 110 seconds, mostly HEP-QC-7 key generation.

## kem-17-10: Propositions 6.2.4 and 6.2.5 do not certify the failure rates claimed for HEP-QC-1, -3 and -5

Severity: Medium
Status: Proof gap
Layer: Design
Affected: HEP-QC-1, -3 and -5 specification (Section 6.2, Table 4.1); HEP-QC-7 meets its claim
Discovery: Moderate
Exploitation: The specification's bound evaluates to 2^-122.3 to 2^-126.0, 2^-185.9 to 2^-188.5 and 2^-243.8 to 2^-245.2 against 2^-128, 2^-192 and 2^-256; a Monte Carlo of the same model puts the worst message found below the claims or within 0.2 bits of them; no failure-based attack is shown
Credit: Daniel Kirtchakov, with Anthropic Claude assistance (the tie rule of the inner decoder, for NIST HQC); evaluation of the HEP-QC bound by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-16
Original source: [Kirtchakov's pqc-forum post](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/mLL_N8fnOZQ/m/FnrT9l2LEgAJ)

Section 6.2 (physical pp. 20–22) treats the decoder input as a binary symmetric channel with crossover p. Proposition 6.2.4 bounds the failure of one duplicated Reed–Muller block by 255·Σ_{j ≥ d_i/2} C(d_i, j) p^j (1 − p)^(d_i − j), counting exact ties as failures, and Proposition 6.2.5 takes the Reed–Solomon tail beyond δ wrong blocks. Table 4.1 (p. 18) claims a failure rate below 2^-λ, and Eqs. (6.4)–(6.6) (p. 27) use this probability as the δ of Theorem 6.3.4 (p. 28), on the grounds that the failure condition "does not depend on the message m".

Evaluated in directed-rounding arithmetic at the submitted parameters, with p = p* (Eq. 6.1) or with the mean density p*·n/n′ of Proposition 6.2.3 (the specification does not say which), the bound is 2^-122.3 or 2^-126.0 for HEP-QC-1, 2^-185.9 or 2^-188.5 for HEP-QC-3, and 2^-243.8 or 2^-245.2 for HEP-QC-5: 2.0 to 12.2 bits above the claims. HEP-QC-7 gives 2^-526.9.

Halving the tie term would bring HEP-QC-1 and -3 below their claims, but it holds only on average over the message. The decoder resolves an exact tie to the codeword with the smaller low seven bits (p. 13; `common/reed_muller.c:156–157`, shared by both trees), so one error pattern of weight 96 is decoded wrongly when the block carries byte 0x7f and correctly when it carries 0x00, and Definition 6.3.2 takes the maximum over messages. A Monte Carlo of the same channel model puts the worst message found at about 2^-131.8, 2^-191.8 and 2^-259.8, so the claims hold or are missed by a fraction of a bit; what fails is the certificate. The Reed–Solomon decoder may still recover some of the counted outcomes.

Fix: Evaluate the block failure exactly or with a tighter bound that holds for every message, state which p is meant, and publish the values behind Table 4.1.

### Reproducing

```sh
python3 -B kem-17/reproduce_dfr_union_bound.py
NGCC_LONG=1 python3 -B kem-17/reproduce_dfr_union_bound.py
```

The witness checks the parameter files of both trees and the cited specification text, evaluates Propositions 6.2.1–6.2.5 in directed-rounding decimal arithmetic under both readings of p, and requires the bound to exceed the claim for HEP-QC-1, -3 and -5, with HEP-QC-7 as the control. It then builds the submitted `reed_muller.c` in a temporary directory, decodes one exactly tied error pattern for bytes 0x7f and 0x00, checks the decoder against nearest-codeword decoding with the lowest-index rule, and runs a small Monte Carlo of one HEP-QC-1 block; about 3 seconds. NGCC_LONG=1 runs the Monte Carlo for all four sets (a few minutes).

## kem-17-11: HEP-QC-7 sets `UTILS_REJECTION_THRESHOLD` above `2^24`, disabling key-generation rejection sampling

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: HEP-QC-7 reference and x86_64 implementations (identical `parameters.h` and `PKE_HEP_QC.c`); HEP-QC-1, -3 and -5 use the correct floor threshold
Discovery: Trivial
Exploitation: None demonstrated; key generation accepts every 24-bit draw and biases the first 21,761 of 197,123 coordinates of secret vectors `x` and `y` by 86/85 (+1.18%), placing HEP-QC-7 outside the uniform-secret premise of Theorem 6.3.1 and Section 6.3.3 and diverging from a conforming sampler on about 49% of seeds
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #327](https://github.com/ngcc-dev/ngcc-harness/issues/327)

Section 3.2.1 (physical p. 10) and Algorithm 1 (p. 15) sample the secret weight-ω vectors `y` and `x` uniformly via rejection sampling (`SampleFixedWeightVect_$`), while Section 6.3.3 (pp. 28–29) applies its non-uniformity correction only to encryption's 32-bit sampler (`SampleFixedWeightVect`, factor `1.0207`, `0.030` bits) and keeps `(x, y)` uniform. The shared `vect_generate_random_support1` (`common/vector.c:54–89`, called by `PKE_HEP_QC.c:48–49` and `common/parsing.c:28–29`) documents the threshold `floor(2^24 / PARAM_N) * PARAM_N` and rejects 24-bit XOF candidates `candidate >= UTILS_REJECTION_THRESHOLD`.

HEP-QC-1, -3 and -5 set that floor correctly (`16,767,881`, `16,742,417` and `16,772,367`), rejecting 9,335, 34,799 and 4,849 values respectively. HEP-QC-7 (`n = 197,123`, `ω = 261`) instead sets `UTILS_REJECTION_THRESHOLD` to `16952578` = `86 · n` = `ceil(2^24 / n) · n` (`ref/hep-qc-7/parameters.h:67`, identical in `x86_64/hep-qc-7/parameters.h:67`). Because `16,952,578 > 2^24 = 16,777,216`, no 24-bit candidate is ever rejected. All 21,761 values in `[16755455, 16777215]` pass into `barrett_reduce` (exact over `[0, 2^24 - 1]`) and fold onto `[0, 21760]` (11.04% of the support), giving those coordinates 86 preimages versus 85 for `[21761, 197122]` (+1.18%).

Under the exact without-replacement law for `ω = 261`, one secret vector has total variation distance 0.0236 from uniform and Shannon entropy loss 0.0025 bits (out of 2,866.3 bits); for the pair `(x, y)`, TVD is 0.0334, Shannon entropy loss is 0.0051 bits, `R_2 = 1.0071`, `log2 R_256 = 2.35` bits (costing 4.34 bits on a 512-bit bound), and the worst-case density ratio is `R_inf = 228.5` (7.84 bits under Section 6.3.3's Lemma 6.3.6). In unmodified `common/vector.c`, feeding `{16755455, 16777215, 42, 43}` returned `{0, 21760}` in two draws for HEP-QC-7, while HEP-QC-1, -3 and -5 rejected both and returned `{42, 43}` in four draws. Over 40,000 weight-261 vectors (10.44 million coordinates) drawn through unmodified `vect_generate_random_support1`, 11.1553% fell in `[0, 21760]` (predicted 11.1546%, uniform 11.0393%, `z = +11.96`). Using the submitted XOF across 200 seeds, 98 (49.0%, analytic 49.21%) generated different `(y, x)` pairs from a build with the floor threshold `16755455`.

No concrete key-recovery attack using this bias is shown, and `kem-17-2` and `kem-17-6` impose much lower ceilings on HEP-QC-7 independently. The shipped key generation nevertheless breaks the uniform-secret hypothesis of Theorem 6.3.1 and Section 6.3.3, hence Medium.

Fix: Set `UTILS_REJECTION_THRESHOLD` in `{ref,x86_64}/hep-qc-7/parameters.h` to `16755455` (`floor(2^24 / 197123) * 197123`) and regenerate the HEP-QC-7 KATs.

### Reproducing

```sh
sh kem-17/reproduce_rejection_threshold.sh
```

The witness checks all eight `parameters.h` files and `PKE_HEP_QC.c` in source, runs the boundary test and exhaustive 24-bit audit on unmodified `common/vector.c` across all four sets (with HEP-QC-1, -3 and -5 as controls), draws 40,000 weight-261 HEP-QC-7 vectors empirically, compares 200 real-XOF key generations against the floor threshold, and computes the exact without-replacement divergences. It takes about 6 seconds.

## kem-17-12: Unsynchronized cold-start initialization in code_generator_matrix() corrupts public keys across threads

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: HEP-QC-1, -3, -5 and -7; reference and x86_64 implementations (shared `common/code.c` and byte-identical `PKE_HEP_QC.c` and `KEM_HEP_QC.c`); purely single-threaded and already-warmed processes are unaffected
Discovery: Trivial
Exploitation: Concurrent cold-start key generation silently returns `rc = 0` with a corrupted `G_mask` whose honest encrypt/decrypt or encapsulate/decapsulate round-trip fails (96/480 PKE and 116/480 KEM failures in `ref`, 98/480 PKE and 104/480 KEM failures in `x86_64` at shipped `-O3` without sanitizers, vs 0/480 in warm and single-thread controls); `s = x + y·h` is unaffected and no secret key, plaintext or shared secret is exposed
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #399](https://github.com/ngcc-dev/ngcc-harness/issues/399)

`code_generator_matrix()` in `common/code.c:64–84` (shared across all four parameter sets and both `ref` and `x86_64` trees) lazily initializes the file-scope concatenated-code generator matrix `static uint64_t G[MSG_BIT][VEC_N_SIZE_64];` (`:64`) behind an unsynchronized `static uint8_t status = 0;` (`:65`). On first entry, it checks `if(status == 1) return;` (`:67–68`), zeroes the entire matrix with `memset(G, 0, sizeof(G));` (`:70`), and prematurely sets `status = 1;` at `:71` before the `for` loop (`:73–83`) populates the `MSG_BIT` rows via `code_encode(G[row], msg_words)` (`:81`). `hep_qc_pke_keygen()` (`ref/PKE_HEP_QC.c:59–63`, byte-identical to `x86_64/PKE_HEP_QC.c`) calls `code_generator_matrix()` (`:61`), `code_generator_matrix_randomized_permuted()` (`:62`, which copies `G[i][j]` unsynchronized at `common/code.c:183–190`) and `matrix_mul_binary_u8_u64(G_mask, t, intermediate_matrix)` (`:63`). `kem_keygen()` (`ref/KEM_HEP_QC.c:79,107`, byte-identical to `x86_64/KEM_HEP_QC.c`) calls `hep_qc_pke_keygen()` and returns `0`.

When multiple threads enter key generation concurrently on a cold process, racing threads observe `status == 1` while `G` is still all-zero or partially populated, bake the incomplete rows into `G_mask`, and silently return `rc = 0` with a corrupted public key whose honest round-trips fail (causing honest `kem_dec` to fall back to implicit rejection `ss_bar`). In `hep_qc_pke_keygen()` (`PKE_HEP_QC.c:47–70`), `s = x + y·h` is computed independently of `G` and stays completely intact (`0` `s` mismatches across every corrupted key observed). Because encryption computes `u = r1 + r2·h` and `v = m·G_mask + s·r2 + e` (`PKE_HEP_QC.c:132–140`) with full-strength `s·r2 + e` noise, zeroing or corrupting `G_mask` breaks message decodability rather than exposing `x`, `y`, `m` or `ss1`; an all-zero `G` leaves only the 64 random tail columns in `G_mask`, revealing strictly less structure about `(t, p)` than a healthy public key (compare `kem-17-4`). Concurrent `kem_keygen` also shares the unsynchronized global `shake256_prng_ctx` (`common/symmetric.c:16`), producing duplicate `dk_pke` across threads even after warm-up; that unseeded global PRNG is already covered at Critical by `kem-17-1` and `kem-17-3`, whereas `code_generator_matrix()` is independent and reproduces directly through `hep_qc_pke_keygen()` with distinct per-thread seeds.

On unmodified `hep-qc-1` built at shipped flags (`-std=c99 -O3 -pthread`, without sanitizers and with `-Wl,--wrap=get_random_number` mutex serialization, using a fresh `fork()`ed cold process per trial):

- `ref/hep-qc-1`: `pke_cold_race` (`60 × 8` threads) hit `54/60` trials with **96/480 (20.0%)** PKE round-trip failures (`96` `pk` mismatches, `0` `s` mismatches, `95` keys with all-zero code columns, `1` key with all `17,664` code columns zero, `0` crashes), and `kem_cold_race` (`60 × 8`) hit `50/60` trials with **116/480 (24.2%)** KEM round-trip failures (`116` keys with zero columns, max `6,480`, `0` crashes).
- `x86_64/hep-qc-1`: `pke_cold_race` (`60 × 8`) hit `55/60` trials with **98/480 (20.4%)** PKE round-trip failures (`99` `pk` mismatches, `0` `s` mismatches, `98` keys with zero columns, max `11,712`, `0` crashes), and `kem_cold_race` (`60 × 8`) hit `49/60` trials with **104/480 (21.7%)** KEM round-trip failures (`104` keys with zero columns, `1` with all `17,664` code columns zero, `0` crashes).
- All single-thread controls (`20 × 1` PKE and KEM) and pre-warmed controls (`60 × 8` PKE and KEM) in both `ref` and `x86_64` had `0` crashes, `0` round-trip failures, `0` `pk`/`s` mismatches and `0` zero columns.
- Secondary ThreadSanitizer check (`-O1 -g -fsanitize=thread -pthread`, 4 threads on `code_generator_matrix()` + `code_generator_matrix_randomized_permuted()`): warm control passed (`rc = 0`, `0` warnings), while cold start exited `rc = 66` with `10` data-race warnings (`common/code.c:71`, `memset`, `common/reed_muller.c:70,73,75,77`).

Only the cold-start window is affected; purely single-threaded and pre-warmed processes are unaffected, and the ICCS API makes no thread-safety promise. Because no crash, forgery or secret disclosure occurs, this is rated Low.

Fix: Populate `G` once via `pthread_once` / C11 `call_once` (setting the completion flag only after all `MSG_BIT` rows are encoded) or precompute `G` as a `static const` table.

### Reproducing

```sh
sh kem-17/reproduce_codegen_init_race.sh
```

The script verifies `common/code.c:64–84,183–190` and byte-identical `ref`/`x86_64` `PKE_HEP_QC.c` and `KEM_HEP_QC.c`, then compiles unmodified `ref` and `x86_64` `hep-qc-1` at shipped `-O3` without sanitizers (with mutex-serialized `get_random_number`). For both trees it runs single-thread, pre-warmed and cold-start concurrent PKE and KEM keygen trials, confirming `rc = 0` corrupted `G_mask` round-trip failures with intact `s` (`s_mm = 0`) on cold start and zero failures in all controls.

## kem-17-13: code_encode_matrix branches, runs tzcnt, and indexes G_mask on secret message bits with a measurable timing channel

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: HEP-QC-1, -3, -5 and -7; reference and x86_64 implementations (shared `common/code.c` and byte-identical `PKE_HEP_QC.c` and `KEM_HEP_QC.c`)
Discovery: Trivial
Exploitation: Repeatable local timing channel scaling with secret message Hamming weight in both isolated `code_encode_matrix` (`189.5x`–`411.8x` at `-O3`/`-O2` on `hep-qc-1` in the audit run) and full unmodified `hep_qc_pke_encrypt` (`+35,178` cycles / `92.7%` wins at `-O2`; `+20,086` cycles / `78.7%` wins at shipped `-O3`); no end-to-end message or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #483](https://github.com/ngcc-dev/ngcc-harness/issues/483)

`code_encode_matrix()` in `common/code.c:93–111` (shared across all four parameter sets and both `ref` and `x86_64` trees) computes `m·G_mask` by looping over each byte `x = msg_bytes[byte]` of the secret message, skipping zero bytes and iterating only over set bits via `while (x)` (`:101`) and `__builtin_ctz((unsigned)x)` (`:102`). For each set bit it computes `row = byte * 8 + bit` (`:103`), XORs `em[w] ^= G_mask[row][w]` across `VEC_N_SIZE_64` words (`:105–107`), and clears the lowest set bit via `x &= (uint8_t)(x - 1)` (`:109`). `hep_qc_pke_encrypt()` (`ref/PKE_HEP_QC.c:138`, byte-identical to `x86_64/PKE_HEP_QC.c`) calls `code_encode_matrix()` on every encapsulation (`KEM_HEP_QC.c:132`, with secret `m`) and on every decapsulation FO re-encryption (`KEM_HEP_QC.c:202`, with decrypted `m_prime` prior to ciphertext comparison at `:207–209`). Across `hep-qc-1`, `-3`, `-5` and `-7` (`MSG_BIT = 128, 192, 256, 512`), each accessed `G_mask[row]` spans `2,216`, `4,488`, `7,208` or `24,648` bytes (`2.16–24.07 KiB`). Although `vect_sample_fixed_weight2` in `common/vector.c` was written to execute without secret-dependent branches, `code_encode_matrix()` breaks constant-time execution in both encryption and FO re-encryption.

Disassembly on `hep-qc-1` under `GCC 15.2 -O2/-O3` (`ref`), `x86_64 GCC 15.2 -O3`, and (in a separate audit pass) `Clang 21.1.8 -O2/-O3` (`ref`) confirms secret-dependent conditional branches (`je`/`jne`), `tzcnt`, row-stride multiplication (`imul $0x8a8` for `hep-qc-1`), and secret-row-indexed `G_mask[row][w]` XOR loops. Under Valgrind 3.26.0 Memcheck on `hep-qc-1` (`ref`, `GCC -O2 -g`, tainting only `m` at Hamming weight 64), the untainted control reports `0` errors while the tainted call reports `17,808` errors (`4` contexts: `common/code.c:101,105,106`), dropping to `0` errors when `code_encode_matrix()` is replaced by a 10-line branchless masked full-row scan (with bit-for-bit identical output).

Timing measurements on `hep-qc-1` (`ref`) in the separate full audit run confirm a repeatable local channel:

- Standalone `code_encode_matrix()` (`20,000` iterations in the audit run): `HW = 0` vs `HW = 64` vs `HW = 128` took `0.036` vs `6.613` (`182.5x`) vs `14.918 us` (`411.8x`) at `GCC -O2`, and `0.040` vs `3.340` (`83.3x`) vs `7.598 us` (`189.5x`) at shipped CMake `GCC -O3`; the branchless masked scan flattened `-O3` to `12.845 / 12.853 / 12.920 us` (`1.0x`).
- Full unmodified `hep_qc_pke_encrypt()` (fixed `pk` and `theta`, `HW = 0` vs `HW = 128`, `150` interleaved pairs in the audit run): `+35,178` cycles (`+0.54%`, `139/150 = 92.7%` wins) at `GCC -O2` and `+20,086` cycles (`+0.32%`, `118/150 = 78.7%` wins) at shipped CMake `GCC -O3`; patching only `code_encode_matrix()` eliminated the measured delta (`-748` cycles, `-0.01%`, `73/150 = 48.7%` wins).

This finding is distinct from `kem-17-5` (source-only private-key re-expansion, permutation, and mixing-matrix inversion in `common/vector.c` and `common/parsing.c`). Although remediation is local, the repeatable local timing channel inside full unmodified `hep_qc_pke_encrypt` places this finding at Medium (upgraded from the reporter's conservative Low). Incidental audit note: in the separate audit run, `msg_matrix_mul()` (`common/code.c:201–215`, called in `hep_qc_pke_decrypt()` at `PKE_HEP_QC.c:220`) also branched on decrypted intermediate bits `mt` and `t_inverse` entries and contributed separately to full `kem_dec` timing variation even after `code_encode_matrix()` was patched (now verified by a dedicated runtime witness in `kem-17-5`, `kem-17/reproduce_msg_matrix_mul_branch.sh`).

Fix: Replace the sparse `while (x)` / `__builtin_ctz` loop in `code_encode_matrix()` (`common/code.c:93–111`) with a constant-time scan over all `MSG_BIT` rows using a branchless mask `mask = -(uint64_t)((msg_bytes[row >> 3] >> (row & 7u)) & 1u)` (guarded against compiler loop unswitching) and `em[w] ^= G_mask[row][w] & mask`. Separately make `msg_matrix_mul()` (`common/code.c:201–215`) branchless.

### Reproducing

```sh
sh kem-17/reproduce_encode_matrix_timing.sh
```

The standalone witness executes four checks: (A) source and parameter verification across all four parameter sets (`hep-qc-1/-3/-5/-7`) and byte-identical `ref`/`x86_64` trees (`common/code.c:93–111,201`, `PKE_HEP_QC.c:138,220`, `KEM_HEP_QC.c:132,202,207–209`, and `G_mask` row sizes `2,216–24,648` B / `2.16–24.07 KiB`); (B) `objdump` disassembly on representative `hep-qc-1` under `$CC` (default `gcc`) for `ref -O2`, `ref -O3`, `x86_64 -O3`, and the 10-line branchless masked `ref -O3` patch; (C) Valgrind Memcheck taint analysis on representative `hep-qc-1` (`ref`, `$CC -O2 -g`, `HW = 64`: `0` untainted vs `17,808` tainted at `code.c:101,105/106` vs `0` patched, with identical 4-pattern output); and (D) faster live timing on representative `hep-qc-1` (`ref -O2`, `ref -O3`, and patched `ref -O3`) using `8,000` standalone `code_encode_matrix()` iterations (`HW = 0, 64, 128`) and `150` interleaved full `hep_qc_pke_encrypt()` pairs (`HW = 0` vs `HW = 128`, with round-trip and ciphertext-hash controls; exact timings vary across runs and hosts, so the script checks directional/ratio thresholds). The `Clang 21.1.8 -O2/-O3` disassembly, the `20,000`-iteration standalone audit timing run cited above, and the `msg_matrix_mul()` `kem_dec` timing observation were established in separate audit runs and are not executed by this standalone witness (see `kem-17-5` and `kem-17/reproduce_msg_matrix_mul_branch.sh` for the standalone `msg_matrix_mul()` runtime witness).

## kem-17-14: Clang lowers masked Reed-Solomon compute_z_poly and compute_error_values into secret-dependent branches

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All eight submitted HEP-QC trees (`{ref,x86_64}/hep-qc-{1,3,5,7}`, byte-identical between `ref` and `x86_64` and sharing `common/reed_solomon.c`) when compiled with Clang (`-O2` and shipped CMake `-O3`); GCC 15.2 emits branchless code at these sites
Discovery: Moderate
Exploitation: Secret-dependent conditional jumps and dynamic instruction-count variation on the Reed–Solomon error-locator degree and error positions during `kem_dec`, contradicting `common/reed_solomon.c:3`'s constant-time claim; no wall-clock timing attack or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #616](https://github.com/ngcc-dev/ngcc-harness/issues/616)

All eight submitted HEP-QC trees (`Implementations/Implementations/{ref,x86_64}/hep-qc-{1,3,5,7}`, where `ref/` and `x86_64/` are byte-identical) compile shared `common/reed_solomon.c` (`-O3` in shipped `CMakeLists.txt`, `-O2` in the harness `Makefile`), invoked on every decapsulation via `kem_dec` (`KEM_HEP_QC.c:194`) -> `hep_qc_pke_decrypt` (`PKE_HEP_QC.c:216`) -> `code_decode` (`common/code.c:46`) -> `reed_solomon_decode` (`common/reed_solomon.c:353`). Although `common/reed_solomon.c:3` declares `@brief Constant time implementation of Reed-Solomon codes` and the authors explicitly inserted `volatile uint16_t mask12__ = mask1 & mask2;` inside `compute_elp` (`:188`) to prevent compiler de-masking, they left the arithmetic masks in `compute_z_poly` (`mask = -((uint16_t)(i - degree - 1) >> 15);` at `:239,246`) and `compute_error_values` (`mask1 = (uint16_t)(-((int32_t)error[i]) >> 31);`, `mask1 = (uint16_t)(((int16_t)i - delta_real_value) >> 15);`, and `mask2 = ~((uint16_t)(-((int32_t)j ^ delta_counter) >> 31));` at `:282,306,314`) unguarded.

Under host x86-64 Clang 21.1.8 at both `-O2` and `-O3`, LLVM lowers these masks into signed and zero-check conditional branches (`dec %ax; js` in `compute_z_poly` and `cmpb $0x0; jne`/`je` in `compute_error_values`) across all four parameter sets (`8 / 8` trees). In isolated `reed_solomon_decode` Valgrind Memcheck runs (tainting `cdw`, `0` untainted control errors across all builds):

- **Clang `-O2` / `-O3`:** reports `1` / `93` (`hep-qc-1`), `114` / `114` (`hep-qc-3`), `545` / `181` (`hep-qc-5`), and `3,962` / `442` (`hep-qc-7`) secret-dependent errors in `common/reed_solomon.c`; on `hep-qc-5` Clang `-O3`, Callgrind `Ir` inside `reed_solomon_decode` increases by `+370 Ir` between `0` and `3` symbol errors. (In full `sk`-only Memcheck of `kem_dec`, earlier secret-dependent bit branches in `vect_permute_columns` at `common/vector.c:502–503` strip explicit Valgrind V-bits before `code_decode` is reached, even though the codeword entering `reed_solomon_decode` depends directly on secret `(y, p)` and `m`.)
- **GCC 15.2.0 and value-barrier controls:** GCC `-O3` reports `0` Valgrind errors across all four levels, and GCC `-O2` reports `0` on `hep-qc-1/-3/-5` (on `hep-qc-7` GCC `-O2`, `6` Valgrind hits come from an algebraic-cancellation fixed 6-trip tail `(0x4e - degree) - (0x48 - degree) == 6` with `0` Callgrind `Ir` delta: `20,928,767` vs `20,928,767 Ir`). Guarding the mask assignments in `compute_z_poly` and `compute_error_values` with `__asm__ volatile("" : "+r"(mask))` reduces `hep-qc-5` Clang `-O2` and `-O3` Valgrind errors to `0` and Callgrind `Ir` delta to `0`.

Because remediation is a local compiler value-barrier fix and no timing channel or key recovery is demonstrated, severity is Low.

Fix: Add explicit compiler value barriers (`__asm__ volatile("" : "+r"(mask));` / `"+r"(mask1)` / `"+r"(mask2)`) immediately after the mask computations in `compute_z_poly` and `compute_error_values` in `common/reed_solomon.c`, matching the intent of `:188`.

### Reproducing

```sh
sh kem-17/reproduce_clang_rs_zpoly_errval_branch.sh
```

The standalone witness verifies byte-identity across all `8 / 8` `ref` and `x86_64` trees and the `:188` `volatile` vs unguarded `:239–315` masks in `common/reed_solomon.c`, checks Clang `-O3` `objdump -d` across `hep-qc-{1,3,5,7}`, runs isolated `reed_solomon_decode` Valgrind Memcheck across all four parameter sets under host x86-64 Clang `-O2`/`-O3` against untainted and GCC `-O3` controls, and verifies Callgrind `Ir` deltas (`hep-qc-5` Clang `-O3` `+370` -> `0` barrier-patched; `hep-qc-7` GCC `-O2` `0`).
