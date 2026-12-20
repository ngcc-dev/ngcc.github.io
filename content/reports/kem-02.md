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

## kem-02-9: Failed allocations return an all-zero or public session key, or a public key pair

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Amoeba-576, -864, -1152, -1728 and -2304, reference and optimized implementations (identical sources); the key-generation paths depend on the build and on the process state, and the encapsulation `poly.c` path needs a process whose first KEM call is `kem_enc`
Discovery: Moderate
Exploitation: If one fixed-size allocation in the session-key KDF fails, `kem_enc` and both branches of `kem_dec` return 0 with the all-zero key; when key generation or encapsulation is a process's first KEM call, a failed allocation can give a fixed secret key, a public key that anyone decrypts, or a ciphertext whose session key anyone computes from pk and ct; no way to force a failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; key-generation paths by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to encapsulation by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #112](https://github.com/ngcc-dev/ngcc-harness/issues/112)
Follow-up source: [GitHub issue #197](https://github.com/ngcc-dev/ngcc-harness/issues/197)

Section 1.4 (physical p. 8) defines `K := KDF(K̄, ct)` and the rejection key `K' := KDF(z, ct)`. `CCAKEM_Encaps` and `CCAKEM_Decaps` clear the 64-byte key (`src/backend/ccakem.c:33, 57`) and fill it with the contest's `pseudoXOF` (`:51, 82, 85`) without checking its status. The helper writes nothing when either of its fixed-size allocations fails (`auxfunc.c:486–497`), and `kem_enc` and `kem_dec` return 0 (`src/api/KEM_AlgorithmInstance.c:59, 70`). In all ten trees one such failure made `kem_enc`, `kem_dec` of an honest ciphertext and `kem_dec` of a modified ciphertext return 0 with 0^512; the honest recipient of the faulted encapsulation derived the real key.

Key generation drops the same status, and `PolyMul` and the Nussbaumer transforms skip their work when their own buffer is not allocated (`poly.c:9–11, 26–28, 43–45`). In a process whose first KEM call is `kem_keygen`, the stale stack these failures expose was untouched:
- A failed helper allocation for the `s`/`e` seed (`cpapke.c:196`) gave one working secret key in 100 of 100 fresh processes in GCC builds of Amoeba-2304, and in 77 and 78 of 100 in the reference and optimized GCC builds of Amoeba-576, where each remaining process got another key (20 of 20 with address-space randomisation disabled); Clang reference builds also gave a fixed key. Anyone running the same build holds it.
- A failed `PolyMul` buffer (`poly.c:43`, Amoeba's own, 2KN bytes) left `b = e` in GCC builds of Amoeba-864, -1728 and -2304 (29 of 30 processes per tree); `s = 0` decapsulated the published key's encapsulations, while the owner's decapsulation failed.
After earlier KEM calls the stale data was secret, and neither occurred.

Extended on 2026-12-12: the same `poly.c` skips reach encapsulation. `CPAPKE_Enc_raw` transforms `pk->b` into the uninitialised stack polynomial `b` and multiplies it into the uninitialised `v` (`cpapke.c:221–225`). In a process whose first KEM call is `kem_enc`, a failed buffer in `ForwardNussbamuer(b, pk->b)` or `PolyMul(v, r, b)` left `v = 0`, so `c2` carried `e2 + encode(m)` with no `r·b` term (`:229–236`). Decrypting with s = 0 gave m, and the `CCAKEM_Encaps` schedule (`ccakem.c:35–51`) then gave the session key from pk and ct. In all ten trees this held in 10 of 10 fresh processes for each buffer; `kem_enc` returned 0 and the honest recipient derived another key. After one earlier `kem_enc` in the same process, and without a fault, it held in 0 of 10. The buffer is Amoeba's own and fixed in size, and the exposed key is a session key, so this path is Medium.

The KDF and seed allocations are fixed-size buffers in the contest helper, which caps those paths at Medium. The `PolyMul` buffer is Amoeba's own and the key it exposes is long-term, which would otherwise make that path High. It is rated Medium on the maintainer's ruling of 2026-12-06: the result depends on untouched stack in a process whose first KEM call is key generation, it appeared only in GCC builds of three sets, and the owner's own decapsulations fail from the first session.

Fix: Check every `pseudoXOF` status, return errors instead of skipping work in `poly.c` (its fixed-size buffers can live on the stack, which needs no allocation), and clear outputs on failure.

### Reproducing

```sh
sh kem-02/reproduce_alloc_failure.sh
```

The witness checks the cited lines and builds the ten trees with the CMake flags (GCC) and `malloc` wrapped. It confirms the KDF failure against unfaulted controls in every tree. In fresh processes it requires the seed-allocation failure to give the same working secret key in two processes at Amoeba-576 and -2304 (trying up to eight pairs), and the `PolyMul` failure to give a key that s = 0 decapsulates at Amoeba-864, -1728 and -2304, with unfaulted key generation as the control. It also builds a second binary per tree in which a fresh process's first KEM call is `kem_enc`, and requires an outsider to compute the session key after either `poly.c` buffer fails, with unfaulted and earlier-call controls. It takes about 35 seconds.

## kem-02-10: The KEM API ignores declared input lengths, and the supplier of a short input learns the byte after it

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All five Amoeba parameter sets, reference (run) and optimized (identical `api/`, `ccakem.c` and `cpapke.c`, by source) encapsulation and decapsulation; the ciphertext disclosure at Amoeba-576 and -2304
Discovery: Trivial
Exploitation: A caller-supplied public key or ciphertext shorter than its fixed size is read out of bounds and the call returns 0; the peer that supplied it recovers the byte after the caller's buffer, from the ciphertext (short public key, all sets) or from any observed use of the receiver's key (short ciphertext, Amoeba-576 and -2304), with 256 offline computations
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; ciphertext length independently reported earlier by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; byte recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #213](https://github.com/ngcc-dev/ngcc-harness/issues/213)
Follow-up source: [LK-PQC-Hunter's 2026-10-06 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/U4OYB4YVEA4BTBJKUYMCKIQBOZK7NTET/), posted before this entry was filed

`kem_enc` and `kem_dec` name `pk_len_bytes`, `sk_len_bytes` and `ct_len_bytes` only in their signatures (`src/api/KEM_AlgorithmInstance.c:49–71`, identical in all ten trees). Encapsulation decompresses the full public key (`backend/cpapke.c:425`, `Decompress_PK` at `:381–385`). Decapsulation decompresses the full ciphertext (`:441`, `Decompress_CT` at `:393–397`) and copies it into the key derivation (`backend/ccakem.c:78`). Under AddressSanitizer, a public key or ciphertext one byte short, in a heap buffer of exactly the declared length, is read past its end in `Decompress_PK` or `Decompress_CT` at all five reference levels, and both calls return 0. Full-length controls round-trip with no heap report.

The peer that supplied the short input can recover the byte read past the buffer. For a public key one byte short, the key owner decrypts the ciphertext and re-encrypts under each completion of its key; this identified the byte after the encapsulator's buffer in 7, 10, 16, 16 and 16 of 16 sessions at the five levels. At Amoeba-576 and -2304 decapsulation does not compare the last ciphertext byte, so a ciphertext one byte short is accepted. The returned key then hashes that byte with values the sender knows: in 16 of 16 sessions per set exactly one of the sender's 256 candidate keys matched, at the true byte. At Amoeba-864, -1152 and -1728 such ciphertexts are rejected.

Each session reveals one byte of whatever memory follows the caller's buffer, and only when the caller passes the attacker's length.

Fix: Return an error unless `pk_len_bytes == RLWE_CCA_PK_LEN` in `kem_enc`, and unless `sk_len_bytes == RLWE_CCA_SK_LEN` and `ct_len_bytes == RLWE_CCA_CT_LEN` in `kem_dec`, before reading the buffers.

### Reproducing

```sh
sh kem-02/reproduce_short_inputs.sh
```

The witness checks the ten wrappers by source and builds the five reference sets with recoverable AddressSanitizer. Honest operations also trip a separately recorded stack report, so only heap reports on the caller's buffers count. It requires both over-reads and clean controls, then runs both byte-recovery checks with the byte after the declared length inside the caller's allocation. It takes about 20 seconds.

## kem-02-11: Parse shifts the third byte of each triple by 8 bits instead of 4, so the public polynomial is not uniform

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All five Amoeba parameter sets, reference and optimized (byte-identical `backend/cpapke.c` in all ten trees); measured at the five reference sets
Discovery: Trivial
Exploitation: None demonstrated; in every coefficient of â, 224 residues are drawn twice as often as the others, so key generation and encryption do not use the uniform a of Theorem 3.1
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #301](https://github.com/ngcc-dev/ngcc-harness/issues/301)

Algorithms 5 and 6 (physical p. 7) expand â := Parse(XOF(ρ)). The specification does not define Parse, but Definition 2.1 (p. 10) and the proof of Theorem 3.1 (p. 19) sample a uniformly from R_q, with the XOF as a random oracle. `Parse` turns three XOF bytes b0, b1, b2 into two 12-bit candidates. The second is `(b1 >> 4) + (b2 << 8)` rather than `(b1 >> 4) + 16·b2` (`backend/cpapke.c:114`). Its bits 4–7 are always zero, so it passes `x2 < q = 3457` only for the 224 values 256h + l with h ≤ 13 and l ≤ 15. The first candidate can produce each of these values too.

Each coefficient therefore takes one of those 224 values with probability 2/3681, and any other residue with probability 1/3681. That is a statistical distance of 0.057 from uniform per coefficient, and 11.724 instead of 11.755 bits of entropy. Over a whole â it is 18 bits (Amoeba-576) to 72 bits (Amoeba-2304) below uniform. Over 2,000 seeds per set, the unmodified `Parse` put 12.10–12.17% of coefficients in the 224-value set, against a predicted 12.17% and a uniform 6.48%.

We know of no attack that uses this bias, and the lattice attacks behind the parameter estimates do not depend on how a is distributed. The submitted key generation is nevertheless outside the hypothesis of Theorem 3.1, whose RLWE instances take a uniform a. The bias comes from the byte layout, so an ideal XOF gives the same law, and the submitted KATs use this `Parse`.

Fix: Assemble the second candidate as `((uint16_t)arr[j + 2] << 4)` and define Parse in the specification. This changes â for every seed, so the KATs must be regenerated.

### Reproducing

```sh
sh kem-02/reproduce_parse_bias.sh
```

The script checks the line in all ten byte-identical trees and expands 2,000 public seeds per set with the unmodified `Parse` at the five reference sets. It compares the histogram with the predicted and the uniform law, and prints the exact per-coefficient and per-polynomial divergence. It takes about 10 seconds.
