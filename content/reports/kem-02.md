<!-- synchronized report: kem-02/report.md -->
Candidate: Amoeba
Family: Lattice-based (Ring-LWE)
Archive: [Amoeba.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Amoeba.zip) (SHA-256: `719c438a30cccd72c9d83da4b5150fee0c55351f2c13e7a66fd61bf653ca5c24`)

## kem-02-1: The FO check compares only every fourth ciphertext byte

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All five Amoeba parameter sets, reference and optimized trees (the optimized trees by source)
Discovery: Trivial
Exploitation: Full Amoeba-576 key recovery independently reproduced in 128,161 decapsulation queries; reporter used approximately 30,000
Credit: Jinnuo Li
Date: 2026-09-22
Original source: [NGCC PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JB6IBZZUEVGTMM2SF6WK5PIYW7ESSPYT/)

Jinnuo Li reported the attack in the [NGCC PKC Forum](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JB6IBZZUEVGTMM2SF6WK5PIYW7ESSPYT/). Amoeba's Fujisaki--Okamoto decapsulation re-encrypts the decoded message, but `cmp()` advances its byte index by four. Amoeba-576 consequently checks only 262 of 1,047 ciphertext bytes; changes in the other 785 bytes cannot trigger implicit rejection. The same source defect appears in every submitted parameter set.

This exposes a plaintext-checking primitive of the type developed by Das in [ePrint 2026/1682](https://eprint.iacr.org/2026/1682): unchecked ciphertext coefficients can be swept across decoding thresholds to obtain linear information about the reused Ring-LWE secret. Li reports recovering all ten official Amoeba-576 KAT secret keys in about `3*10^4` decapsulation queries per key. Our independent witness uses a blind external-parity coordinate as a controlled first error, then binary-searches 320 other blind coordinates per chosen ciphertext. It recovers all 576 secret coefficients from 80 ciphertexts and 128,161 oracle calls, constructs a new decapsulation key without copying the original secret-key bytes, and recovers ten fresh honest encapsulations' shared secrets. Seeds 1, 2, and 3 reproduced. The measurement and regression are local and finish in about 17 seconds on this 28-vCPU host; they are less query-efficient than Li's method.

The attack assumes a reused KEM key and an observable valid-plaintext/derived-key signal. The local witness models that signal using the decapsulation output and an attacker-computable candidate key. An application that never exposes a usable downstream accept/reject signal is not shown vulnerable to remote key recovery by this witness.

Extended on 2026-10-17: the five optimized trees use the same comparison. `Implementations/Optimized_Implementation/Amoeba-{576,864,1152,1728,2304}/src/backend/ccakem.c` is byte-identical to the corresponding reference file. Line 19 advances the index by four, and line 75 applies `cmp` to `RLWE_CPA_CT_LEN` bytes. The optimized builds were checked by source only and were not run.

The fix is to compare the complete ciphertext in constant time. A full-byte comparison is also required by the scheme's stated FO construction and IND-CCA2 argument.

### Reproducing

```sh
make -C kem-02 exploit
```

The source-level witness verifies the vulnerable loop in all five trees, enumerates the 262 checked positions for Amoeba-576, and exercises checked and unchecked mutation controls.

For independent end-to-end recovery, use Sage's Python (with NumPy and SciPy):

```sh
make -C kem-02 exploit-key-recovery PYTHON=/path/to/sage/bin/python
```

The attack-only library is linked from the same submitted Amoeba-576 object files as the normal harness library, but additionally exports the public CPA encryption and hash helpers needed to make chosen valid ciphertexts. It does not patch the candidate's comparison or decoder. The original secret key is supplied only to the decapsulation oracle and to score the recovered coefficients; the reconstructed key and fresh shared-secret checks do not copy it. A checked-byte mutation is a negative control.

## kem-02-2: Secret-derived ECC decoding indexes a syndrome table

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference and optimized implementations, all five parameter sets
Discovery: Moderate
Exploitation: Local cache/control-flow observation; no separate extraction demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

The Amoeba decapsulator decrypts under the private key and ECC-decodes the resulting codeword. Its Hamming decoder branches on each codeword bit and on the syndrome, then loads `syndrome_map[s_h_key]` (`src/backend/hamming.c:131,157-183`). Both the branch decisions and the table address derive from secret-key decryption of the ciphertext. This is a local control-flow/cache side channel independent of the incomplete ciphertext comparison elsewhere in decapsulation. The code also returns an explicit decoder-failure bit (`ccakem.c:61-62`), but neither that bit nor this trace has been turned into a separate demonstrated key-recovery oracle. A candidate-specific chosen-ciphertext recovery argument is still needed.

Extended on 2026-11-15: the encoder has the same fault. `encode_ECC` tests `if (x[col] == 1)` for each of the message bits (`hamming.c:111`) and XORs a parity column only when the bit is set; GCC `-O3 -march=native` keeps the `cmpb`/`jne`. `CPAPKE_Encrypt` calls it on the encapsulation message `m` (`cpapke.c:423`, from `ccakem.c:46`) and, during decapsulation, on the decrypted message before the comparison (`ccakem.c:74`). A branch trace of one encapsulation therefore gives `m`, from which the shared secret follows. No timing measurement or extraction was made. The ten `hamming.c`, `cpapke.c` and `ccakem.c` copies in the reference and optimized trees are byte-identical, so both trees are affected.

Constant-time fix (easy, hence Low): compute the syndrome with fixed XORs and correct the codeword by comparing every position with the syndrome under a mask, instead of branching and indexing `syndrome_map`. For a Hamming code this is a small fixed cost per block.

### Reproducing

Follow `src/backend/ccakem.c:60-80` → `src/backend/cpapke.c:438-447` → `src/backend/hamming.c:131,157-183` under `Implementations/Reference_Implementation/Amoeba-576/`; the files are identical in the other sets and in the optimized trees. For the encoder, follow `ccakem.c:46,74` → `cpapke.c:423` → `hamming.c:111`. This is a source-level witness, not a measured timing benchmark. See `constant_time.md` for the secret/public classification.

## kem-02-3: The decryption-failure bound omits detected two-error rejections

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All five Amoeba parameter sets; Amoeba-576's modeled bound falls below its 128-bit target
Discovery: Moderate
Exploitation: Failure-bound/proof mismatch; no separate full-size key recovery demonstrated
Credit: Yijian Liu (with AI assistance)
Date: 2026-09-23
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/35SR56KWDUXV5KRSKBU6TXO3LW25CMOC/)

Section 2.3.2 says the shortened extended Hamming decoder corrects one error but **rejects** exactly two. Nevertheless its quoted decryption-failure bound uses only the probability of three or more errors. The submitted `CPAPKE_Decrypt` returns `-1` when `decode_ECC` detects two errors, and `CCAKEM_Decaps` propagates that rejection. Those events must count when bounding honest key-agreement failures and the PKE failure term used in §3.1.2's CCA reduction.

Under the submission's own Gaussian and independent-bit approximation, counting two-error events changes the Amoeba-576 tail from `2^-130.2722` to `2^-86.1221`; the calculation in the official archive's `Security/noise_estimation.ipynb` gives both numbers, while Table 4 quotes a roughly `2^-133.3` failure claim. The revised figure is **not** a measurement or certified bound for correlated implementation noise, and this accounting flaw is not a second demonstrated key-recovery attack.

### Reproducing

```sh
python3 kem-02/reproduce_dfr_tail.py
```

This is a static/model calculation, not a runtime failure measurement. The standalone script reproduces all five two- and three-error tails from `Security/noise_estimation.ipynb` in the official Amoeba archive; the notebook need not be present to run the script. Inspect `hamming.c:157-183`, `cpapke.c:438-447`, and `ccakem.c:60-63` in the Amoeba-576 reference tree for the actual rejection path.

## kem-02-4: A one-bit ciphertext change writes outside the Hamming correction buffer

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All five Amoeba reference parameter sets
Discovery: Moderate
Exploitation: One malformed ciphertext aborts decapsulation; no code execution demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

The Hamming `syndrome_map` (`hamming.c:8`) holds check-bit positions up to 1023, but the correction buffer `c_corr` has 523 bytes, and `hamming.c:177` flips `c_corr[q]` without a bound check. Flipping the top bit of one compressed `c2` coefficient makes decapsulation write past the buffer; stack protection then aborts the process in every parameter set.

The same incorrect syndrome mapping can be reached by an honest ciphertext with one noise error on a check coefficient at positions 516–521, so this is also a decapsulation reliability defect. The witness now tests a neighboring check bit whose mapped correction stays inside the buffer; it returns without aborting in all five sets.

### Reproducing

```sh
python3 kem-02/reproduce_ecc_stack_write.py
```

## kem-02-5: Withdrawn — unseeded caller repeats Amoeba keys

Severity: Info
Status: Withdrawn
Layer: Evaluation
Affected: Unseeded calls to all five Amoeba reference parameter sets
Discovery: Trivial
Exploitation: None under the caller-seeded NICCS API
Credit: Jiadong Han
Date: 2026-09-26
Original source: [Han's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MRNBLY5HODKCWN6VLWETBR3W4VE3CDZC/)

The official NICCS API makes the caller responsible for randomness: its KAT driver defines `drng_algorithm` (`api/API_PKC/Implementations/Reference_Implementation/AlgorithmInstance/KAT_KEM.c:42`) and seeds it before key generation (`:105`). The algorithm code normally declares this state `extern`. Amoeba instead defines the global in `cpapke.c:13`, so an unseeded caller still links and silently uses the zero-initialized state. Its unused `CPAPKE_Init()` helper (`:15-19`) suggests initialization but is not called by `kem_keygen`.

Fresh unseeded processes return identical Amoeba keys, while two explicitly seeded processes differ. The same unseeded-process test also repeats keys for Aigis-Enc+, Mithril, UVW, BAG-Loong and BRA. This is a consequence of omitting the caller's required seeding step, not an Amoeba-specific universal key pair. The finding is withdrawn; Amoeba's self-defined global is a robustness concern, not a demonstrated break of correctly seeded key generation.

### Reproducing

```sh
make -C kem-02 check-unseeded-keygen
```

The check launches two fresh child processes per parameter set and compares `SHA-256(pk || sk)`, then repeats with two explicit distinct seeds as a control. It demonstrates the effect of violating the API's seeding contract.

## kem-02-6: Pre-FO decoder failures give a full chosen-ciphertext key recovery

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All five Amoeba reference parameter sets share the oracle; full Amoeba-576 recovery demonstrated
Discovery: Moderate
Exploitation: 576/576 Amoeba-576 secret coefficients and a fresh session key recovered in about 24,200 chosen-ciphertext queries
Credit: Zhenyu Xiong and Mingsheng Wang
Date: 2026-09-27
Reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §8](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

`CCAKEM_Decaps` returns `-1` immediately when `CPAPKE_Decrypt` reports an ECC failure, before the Fujisaki--Okamoto re-encryption comparison and implicit rejection. An attacker can therefore force and observe a secret-dependent decoding-failure bit. A ciphertext with scalar `c1=delta`, one pinned pilot bit, and one swept probe bit reveals the threshold `q/4+delta*s_i`; matching the 32 possible compressed-`c2` responses recovers that secret coefficient.

Xiong and Wang's public artifact recovers 517 Amoeba-576 coefficients. Further extension to their analysis initially probes all 522 coefficient positions represented in `c2`, then uses `c1=delta*X^j` and multiplication in `Z_q[X]/(X^576-X^288+1)` to expose the 54 positions outside `c2` and resolve the four boundary positions 518--521. The local witness thereby recovers all 576 coefficients, serializes them as a new decapsulation key, and recovers the shared secret from a fresh honest encapsulation. The submitted secret key is read only to score the recovered vector; the fresh shared-secret test uses the reconstructed key. Runs use about 24,200 oracle calls and complete in under a minute on this host (about four CPU seconds, with wall time dominated by isolating crashing queries in child processes). A service that exposes the return value or the associated decoder crash provides the oracle directly.

Do not propagate any decoder result before the constant-time full-ciphertext FO check. Fold all decoding errors into the implicit-rejection mask, and separately bound the correction index to remove the out-of-bounds write.

### Reproducing

```sh
sh kem-02/reproduce_dfo_key_recovery.sh
```

The witness builds against the unmodified Amoeba-576 reference sources, contains crashing oracle calls in child processes, requires exact recovery of all 576 coefficients, and verifies a fresh shared secret with the reconstructed key.

## kem-02-7: Four-way ECC loops overrun a 523-byte plaintext buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All five reference and optimized Amoeba parameter sets; runtime sanitizer evidence covers reference Amoeba-576 and -1152
Discovery: Trivial
Exploitation: Honest encryption reads one byte past a stack buffer and honest decryption writes one byte past it; no useful corruption or disclosure is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/U4OYB4YVEA4BTBJKUYMCKIQBOZK7NTET/)

`RLWE_ECC_N` is 523, but `encode_MSB` and `decode_MSB` advance in groups of four while testing only `i < RLWE_ECC_N` (`src/backend/cpapke.c:165–183`). Their last iteration at `i = 520` reads `pt[523]` on encryption and writes `pt[523]` on decryption; `PTXT` has valid indices 0–522. The forum reports AddressSanitizer read and write failures on honest reference Amoeba-576/1152 operations. Our certificate checks the same loop and buffer dimensions across all ten trees. The write is a fixed, one-byte tail access; the available evidence does not establish attacker-directed state corruption or a cryptographic consequence. The tail must be handled without accessing index 523.

### Reproducing

```sh
python3 kem-02/reproduce_ecc_tail.py
```

This certificate checks the source bounds; the sanitizer runs are attributed to the forum post.

## kem-02-8: Amoeba's four-call SM3 expansion has only a 256-bit internal state

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Frozen SM3 instantiations of Amoeba-1728 and Amoeba-2304 (384- and 512-bit levels)
Discovery: Moderate
Exploitation: At most 2^256 SM3 chaining-state trials and key-derivation evaluations; no decapsulation queries
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

The specification's §1.4 (physical pp. 7–8) treats `G(ID(pk),m)` as a 1024-bit hash and requires a 512-bit encapsulation message at the higher levels. Its order `ID(pk) || m` avoids the shared first-message-block bottleneck. The submitted `CCAKEM_Encaps` instead implements `G` as four SM3-256 calls on `m || counter || ID(pk)` (`src/backend/ccakem.c:35–45`); each call reads the same first, full 64-byte block `m`. After that block, all four outputs depend on just one 256-bit SM3 chaining state. The remaining counter and public-key ID bytes, as well as SM3 padding, are known.

In the KEM real-or-random game, the attacker receives the challenge ciphertext and a candidate 512-bit shared key. For each of 2^256 possible first-block states, the attacker can finish the four SM3 computations, derive the pre-key, and evaluate the specified KDF on that ciphertext (`ccakem.c:48–51`). The real key is in this set; an independent random 512-bit key matches one of the candidates with probability at most 2^-256. This is a concrete, albeit infeasible, distinguisher below both claimed classical levels. It uses no decapsulation oracle.

The limitation is specific to the frozen SM3-based expansion, not to an ideal 1024-bit `G`. The specification calls its symmetric components replaceable plugins (physical p. 9); replacing them with an appropriate independent 1024-bit hash would require evaluating a different instantiation. The conclusion persists if the contest `pseudoXOF` used as the final KDF is idealized with its present dimensions.

### Reproducing

```sh
python3 kem-02/reproduce_sm3_cv_ceiling.py
```

The certificate verifies the first-block alignment, four SM3 calls, and final 512-bit key derivation in both high-level reference builds. The 2^256 enumeration is not run.

## kem-02-9: Failed allocations return an all-zero session key or a public key pair

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Amoeba-576, -864, -1152, -1728 and -2304, reference and optimized implementations (identical sources); the key-generation paths depend on the build and on the process state
Discovery: Moderate
Exploitation: If one fixed-size allocation in the session-key KDF fails, `kem_enc` and both branches of `kem_dec` return 0 with the all-zero key; when key generation is a process's first KEM call, a failed allocation can give a fixed secret key or a public key that anyone decrypts; no way to force a failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; key-generation paths by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #112](https://github.com/ngcc-dev/ngcc-harness/issues/112)

Section 1.4 (physical p. 8) defines `K := KDF(K̄, ct)` and the rejection key `K' := KDF(z, ct)`. `CCAKEM_Encaps` and `CCAKEM_Decaps` clear the 64-byte key (`src/backend/ccakem.c:33, 57`) and fill it with the contest's `pseudoXOF` (`:51, 82, 85`) without checking its status. The helper writes nothing when either of its fixed-size allocations fails (`auxfunc.c:486–497`), and `kem_enc` and `kem_dec` return 0 (`src/api/KEM_AlgorithmInstance.c:59, 70`). In all ten trees one such failure made `kem_enc`, `kem_dec` of an honest ciphertext and `kem_dec` of a modified ciphertext return 0 with 0^512; the honest recipient of the faulted encapsulation derived the real key.

Key generation drops the same status, and `PolyMul` and the Nussbaumer transforms skip their work when their own buffer is not allocated (`poly.c:9–11, 26–28, 43–45`). In a process whose first KEM call is `kem_keygen`, the stale stack these failures expose was untouched:
- A failed helper allocation for the `s`/`e` seed (`cpapke.c:196`) gave the same working secret key in every fresh process in GCC builds of Amoeba-576 and -2304 and in Clang reference builds, so anyone running the same build holds it.
- A failed `PolyMul` buffer (`poly.c:43`, Amoeba's own, 2KN bytes) left `b = e` in GCC builds of Amoeba-864, -1728 and -2304 (29 of 30 processes per tree); `s = 0` decapsulated the published key's encapsulations, while the owner's decapsulation failed.
After earlier KEM calls the stale data was secret, and neither occurred.

The KDF and seed allocations are fixed-size buffers in the contest helper, which caps those paths at Medium. The `PolyMul` buffer is Amoeba's own and the key it exposes is long-term, which would otherwise make that path High. It is rated Medium on the maintainer's ruling of 2026-12-06: the result depends on untouched stack in a process whose first KEM call is key generation, it appeared only in GCC builds of three sets, and the owner's own decapsulations fail from the first session.

Fix: Check every `pseudoXOF` status, return errors instead of skipping work in `poly.c`, and clear outputs on failure.

### Reproducing

```sh
sh kem-02/reproduce_alloc_failure.sh
```

The witness checks the cited lines and builds the ten trees with the CMake flags (GCC) and `malloc` wrapped. It confirms the KDF failure against unfaulted controls in every tree. In fresh processes it requires the seed-allocation failure to give the same working secret key twice at Amoeba-576 and -2304, and the `PolyMul` failure to give a key that s = 0 decapsulates at Amoeba-864, -1728 and -2304, with unfaulted key generation as the control. It takes about 25 seconds.
