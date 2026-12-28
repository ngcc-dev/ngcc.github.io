<!-- synchronized report: sign-15/report.md -->
Candidate: MORNING-ATLAS
Family: Lattice (Module-LWR, Fiat-Shamir)
Archive: [MORNING-ATLAS.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MORNING-ATLAS.zip) (SHA-256: `c796b106a7d43b2b3d6110ec2be426aa321cc7336f39a2cc027b2d6e8b4cc8c1`)

## sign-15-1: Returned-length error causes an out-of-bounds heap disclosure

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference API and supplied KAT, all four parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [Song-Anxiao's independent assessment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QUKIQWX7B5D2UYVTGSZ3JC6IVELQWA2Q/)

`sig_get_sn_len_bytes()` advertises a `CRYPTO_BYTES`-byte output buffer. `sig_sign()` writes exactly that detached signature, but returns `CRYPTO_BYTES + message_length` as though it had also appended the message. A caller that allocates the advertised size and serializes the returned length reads beyond the allocation.

The submitters' own KAT does exactly this. In its first records, the out-of-bounds `Sn` field contains allocator bytes followed by 41, 45, 40, and 41 bytes of the adjacent 64-byte KAT seed for the 128-, 192-, 256-, and 512-bit instances. From record 3 onward it includes all 64 seed bytes. That seed deterministically generates the KAT key material.

The KAT format also prints `Seed` and `SK` as separate fields, so these published vectors do not newly expose an otherwise secret value. They nevertheless provide a concrete demonstration that trusting the candidate's returned length discloses adjacent heap data; in another caller the adjacent object may be private. This is a serious API/memory-disclosure defect, distinct from the cryptographic malleability below.

### Reproducing

Inspect the included reference `lwrdsa128/SIG_lwrdsa128.c` at lines 33–34
(advertised buffer length) and 428 (returned length), then `lwrdsa128/KAT_SIG.c`
at lines 97–100 and 136–144 (allocation and output). The other three levels
have the same pattern. To check the quoted out-of-bounds **bytes** in the
submitter's KAT text, download and extract the official archive; the bulky
original KAT files are not retained in this harness.

```sh
rg -n 'return CRYPTO_BYTES|m_len_bytes \+ CRYPTO_BYTES|calloc\(sn_len_bytes|fprintstr\(file_output, "Sn = "' sign-15/Implementation/Reference_Implementation/lwrdsa128/{SIG_lwrdsa128,KAT_SIG}.c
IDS=sign-15 ./download.sh
./extract.sh sign-15
```

## sign-15-2: Non-canonical hint encodings violate SUF-CMA

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All four parameter sets, reference and optimized implementations (one `packing.c` per set)
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to position order, duplicates and the optimized trees by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-21
Follow-up source: [Song-Anxiao's independent assessment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QUKIQWX7B5D2UYVTGSZ3JC6IVELQWA2Q/); [GitHub issue #194](https://github.com/ngcc-dev/ngcc-harness/issues/194)

The signature decoder stops after the cumulative number of encoded hint indices but does not require the remaining fixed-size hint slots to be canonical. Verification compares only the decoded algebraic values and ignores changes in those unused slots.

For each of `lwrdsa128`, `lwrdsa192`, `lwrdsa256`, and `lwrdsa512`, flipping the high bit of the final unused hint-index byte in a valid signature produced a different byte string that still verified for the same message and public key.

The attack needs only one ordinary valid signature. It does not forge a new message and therefore does not by itself violate EUF-CMA, but it directly violates the specification's SUF-CMA claim.

Extended on 2026-12-12: the decoder also ignores the order and multiplicity of the used positions. `unpack_sig` sets `h->vec[i].coeffs[pos] = 1` for each listed position (`packing.c:224`, `:219`, `:217`; ATLAS-512 `:305`). It checks neither that positions increase within a polynomial nor that they are distinct, nor that the cumulative counts are non-decreasing and at most ω. Swapping two adjacent used positions, or repeating the last used position in the next slot and raising the counts from its polynomial on, leaves h unchanged and changes no unused byte. In both trees at all four sets, with the Makefile flags, both edits of 50 honest signatures per set verified, as did the unused-slot flip. Replacing a used position by one the polynomial does not use was rejected, and no variant verified for another message. A check that only zeroes the unused slots leaves both edits working.

Verification must require strictly increasing positions within each polynomial, non-decreasing counts of at most ω, and zero unused slots, including the 9-bit padding at ATLAS-512. The separate heap over-read (`sign-15-1`) and ATLAS-192 parameter shortfall (`sign-15-3`) are reported on this page and are not needed for this attack.

### Reproducing

```sh
make -C tools
make -C sign-15
for lib in sign-15/lib/*.so; do
    tools/ngcc_attack sig-hint-padding "$lib"
done
sh sign-15/reproduce_hint_order.sh
```

Each parameter set prints `CONFIRMED`: the driver changes bit 7 in an ignored
hint slot, restores the message buffer that this verifier unexpectedly
overwrites, and requires the byte-distinct signature to verify. The shell script builds both trees at all four sets with their Makefile flags and requires the swapped and duplicated encodings of 20 signatures per set to verify, a substituted position to be rejected, and no variant to verify for another message; about 18 seconds.

## sign-15-3: The ATLAS-192 challenge space is below 192 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: ATLAS-192 reference and optimized implementations; specified parameter set unaffected
Discovery: Trivial
Exploitation: Exact parameter shortfall; no separate attack required
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [Song-Anxiao's independent assessment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QUKIQWX7B5D2UYVTGSZ3JC6IVELQWA2Q/)

The submitted ATLAS-192 implementation uses `n=128` and `kappa=64`. Its challenge space therefore has

`log2(binomial(128,64) * 2^64) = 188.17143`

bits, below the advertised 192-bit level. The specification instead selects `kappa=69`, which gives about 192.61 bits. This is an implementation-only parameter mismatch, not a defect in the specified parameter set.

The submitted source acknowledges the mismatch directly: `params.h` comments that “KAPPA should be 69 not 64” and attributes the temporary value to an implementation limitation.

Extended on 2026-11-15: the implemented challenge is also not uniform over that space. `challenge()` fills a 136-byte buffer and, when it runs out, calls `pseudoXOF` again on the same input and restarts at position 0, so the same bytes are replayed (`SIG_lwrdsa192.c:138–149`). With 64 of 128 positions to fill, the buffer ran out in 99.87% of 20,000 challenges. Late positions were nonzero up to 84% of the time and early ones about 41%, against a uniform 50%. Summing the per-position entropies estimated from those frequencies, plus the 64 sign bits, gives about 185.6 bits. This is an empirical estimate from 20,000 samples, not a proven bound; the exact 188.17-bit ceiling above does not depend on it. ATLAS-128 and ATLAS-256 did not reach the replay in the same test.

### Reproducing

Reproduce the exact cardinality and source check with:

```sh
python3 security/design_parameter_audit.py --report-id sign-15-3
```

## sign-15-4: Repeated masking coefficients expose the signing key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: ATLAS-128, ATLAS-192, and ATLAS-256 reference and optimized implementations; ATLAS-512 does not have this paired-coefficient defect
Discovery: Moderate
Exploitation: Two valid signatures recover `s1` in polynomial time and enable new-message forgery
Credit: Xianhui Lu and Yijian Liu, with AI assistance; independent post-publication report by LK-PQC-Hunter (NGCC PKC Forum sender, 2026-12-27)
Date: 2026-09-23
Original source: [Yijian Liu's NGCC PKC Forum post on behalf of Xianhui Lu](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/L5UNKA72RZ2TBTCKZYIVJ5KFDU6XTWFB/)
Follow-up source: [Song-Anxiao's independent assessment and proof-premise check](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QUKIQWX7B5D2UYVTGSZ3JC6IVELQWA2Q/); [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/OIIJC57QAFKREWBGCJTBUANO7PIUTWU7/)

In `rej_gamma1m1()`, the second 20-bit decode overwrites `t` before either accepted coefficient is stored. Every masking polynomial therefore has `y[2i] = y[2i+1]`. Since the signature contains `z = y + c*s1` modulo `q`, subtracting each adjacent response pair cancels the mask and gives a noiseless linear equation in the secret `s1`. Two signatures supply a full-rank system for each secret polynomial in all three affected profiles. ATLAS-512 uses a separate three-byte sampler branch, so this paired-coefficient route does not apply there.

The local witness solves those equations using only two public, officially verified signatures, recovers every `s1` coefficient, and checks zero residuals on two further signatures. It then reconstructs the remaining signing-key fields from `s1` and the public key, chooses a fresh signing-randomness key, and produces a new-message signature accepted by the submitted verifier. It never uses the original secret key in the recovery or forgery stage.

### Reproducing

```sh
mamba run -n sage python sign-15/reproduce_mask_key_recovery.py
```

The command uses this host's Sage environment; elsewhere, use any Python with `sage.all` importable. The witness compiles only the archived reference and optimized C sources in a temporary directory. It prints six `CONFIRMED sign-15-4` lines, one for each affected implementation/profile combination. The optimized builds require AVX2.

## sign-15-5: Unchecked hint decoding causes out-of-bounds reads and writes

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference verifiers, all four parameter sets
Discovery: Trivial
Exploitation: Unauthenticated out-of-bounds reads and writes; downstream control is unshown
Credit: Song-Anxiao, with Xuanzhi CryptoLLM assistance
Date: 2026-09-27
Original source: [Song-Anxiao's PKC Forum assessment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QUKIQWX7B5D2UYVTGSZ3JC6IVELQWA2Q/)

`unpack_sig` takes both its loop limit and coefficient indices from the unauthenticated hint encoding, before checking the signature. In ATLAS-128 (`packing.c:223-224`) and -192 (`:218-219`), it writes `h->vec[i].coeffs[sig[j]] = 1` without checking that a byte-sized position is below `N=128`; a position such as 200 writes beyond the coefficient array. The count is also unchecked. In ATLAS-256, a count of 255 reads beyond the signature buffer. In ATLAS-512, it reads beyond `h_coeffs[OMEGA]` and can use the stray value as an index for a coefficient write.

The local witness links the submitted `packing.c` and calls the decoder used by verification. AddressSanitizer confirms four-byte heap-buffer-overflow writes in the 128- and 192-bit sets, a signature-buffer over-read in the 256-bit set, and an out-of-bounds hint-array read in the 512-bit set. In the submitted verifier the decoded output is on the stack, so the first two writes corrupt its frame.

### Reproducing

```sh
make -C sign-15 exploit-memory-safety
```

The target runs all four reference parameter sets.

## sign-15-6: Withdrawn — official NICCS DRNG rotates by the word size

Severity: Info
Status: Withdrawn
Layer: Evaluation
Affected: Shared official NICCS API DRNG, not ATLAS specifically
Discovery: Trivial
Exploitation: No ATLAS-specific vulnerability established
Credit: Song-Anxiao, with Xuanzhi CryptoLLM assistance
Date: 2026-09-27
Original source: [Song-Anxiao's PKC Forum assessment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QUKIQWX7B5D2UYVTGSZ3JC6IVELQWA2Q/)

The undefined shift is real: the SM3 helper in `drng.c:36` evaluates `(a << n) | (a >> (32-n))` with `n=0` reached at line 90. But the candidate's `drng.c` is the official NICCS API file, with only a final-newline difference in the archived copies. The same rotation appears across submissions that use that shared file. ATLAS calls the DRNG during key generation, not signature generation. This is an upstream API portability issue rather than an ATLAS-specific finding, so this report is withdrawn.

### Reproducing

Compare `sign-15/Implementation/Reference_Implementation/lwrdsa128/drng.c` with `api/API_PKC/Implementations/Reference_Implementation/AlgorithmInstance/drng.c` after normalizing the final newline.

## sign-15-7: Finite mask support leaks the specified ATLAS-128 signing key

Severity: Critical
Status: Confirmed
Layer: Design
Affected: ATLAS-128 as specified (Confirmed); ATLAS-192 as specified (Probable scope extension, leakage measured but no key recovered); ATLAS-256 and -512 as specified (Probable scope extension, leakage measured in a simulation of the specified signer and recovery extrapolated to about 2^50 and 2^51 signatures)
Discovery: Non-trivial
Exploitation: 3,000,000 ordinary chosen-message signatures; 996 seconds in our 12-worker rerun, followed by key recovery and forgery; for ATLAS-256 and -512, rounding recovery of s1 is projected from about 2^49.7 and 2^51.1 signatures for the median key (simulation of the specified signer, not run end to end)
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance; extension to ATLAS-256 and -512 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; ATLAS-256 and -512 recovery estimate by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-27
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3BUUSX5DBW37Y35QAEXA53ZAEU3JBDET/) and [pinned public analysis and reproducer](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/d03848f40a49a1d1d146e33c88ce251ac092439d/MORNING-ATLAS)
Follow-up source: [GitHub issue #184](https://github.com/ngcc-dev/ngcc-harness/issues/184)

The specification samples each mask coefficient from the finite interval `[-(gamma1-1), gamma1-1]`, publishes `z=y+c*s1`, and accepts only `|z| < gamma1-beta1`. Its translated-interval argument on pages 17–18 needs `|c*s1| <= beta1`; ATLAS-128 instead has `gamma1=2^19`, `beta1=51`, and `kappa*eta=31*16=496`. About 34% of coefficients exceed `beta1`, so this is not a rare tail. Intersection with the finite mask support loses `(|c*s1|-51)+` possible values and makes boundary responses secret-dependent. Page 21 itself notes that `beta1` is no longer close to `kappa*eta`.

The published recovery converts those boundary events into exact public half-spaces, combines them with the public Module-LWR relation and hint information, recovers all 768 coefficients of `s1` and all 1,152 coefficients of the omitted `t0`, and constructs an equivalent signing key. It uses corrected samplers matching the written distributions, so it is independent of `sign-15-4`'s repeated-mask implementation bug. A calibration key and a prospectively selected second key each yielded an accepted fresh-message forgery from 3,000,000 signatures.

We reran the hash-pinned public evidence and reconstruction checks, then independently ran the complete 3-million-signature pipeline from raw generation for the prospectively selected deterministic key 4. It retained 1,931,974 support rows, recovered a key satisfying all 1,152 public LWR residual bounds, and produced an accepted fresh-message forgery. The run took 996 seconds with 12 collection workers; the changed-message control rejected.

Extended on 2026-10-17 (Markku-Juhani O. Saarinen, with AI assistance): the same bound fails more severely for ATLAS-192, where Table 2 (physical p. 22) gives `beta1=33` against `kappa*eta=69*8=552`, so about 41% of `c*s1` coefficients exceed `beta1`. We built the frozen ATLAS-192 reference code with only `rej_gamma1m1` changed to decode the two independent 20-bit mask values the specification describes (`lwrdsa192/poly.c:512–526` overwrites the first decoded value and stores the second one twice). We kept the submitted challenge weight `kappa=64` (`params.h:68`). Each boundary response gives an exact public half-space on `c*s1`. A Chebyshev-centre estimate built from those half-spaces alone correlated with the true `s1` at 0.302, 0.347 and 0.372 after 60,000, 120,000 and 240,000 accepted signatures. A control key gave 0.026, -0.005 and 0.012, against a noise level of `1/sqrt(1280)=0.028`. The true key satisfied every derived half-space. The specified `kappa=69` gives a slightly higher modelled exclusion rate, so this run understates the specified leak. We did not complete an end-to-end ATLAS-192 key recovery, so this extension is Probable.

Extended on 2026-12-11: ATLAS-256 and -512 fail the same bound. Table 2 (physical p. 22) gives `beta1=73` against `kappa*eta=60*4=240`. A coefficient of `c*s1` is a sum of 60 terms uniform on `[-4,4]` with standard deviation 20, and its exact law gives `P(|c*s1| > 73) = 2.07e-4`, so 31.0% of ATLAS-256 signatures (1,792 coefficients) and 52.4% of ATLAS-512 signatures (3,584) have `||c*s1||_inf > beta1`. In 4,000 verifying signatures from each submitted reference signer, 1,293 and 2,240 did. The per-signature statistical distance from the uniform simulator is 1.82e-6 and 9.09e-7, so the "perfectly simulated" argument of p. 25 covers only about 2^18 and 2^19 signing queries, and the leak is at most 2.62e-6 and 1.31e-6 bit per signature. We simulated the specified signer (uniform `y`, rejection at `|z| >= gamma1-beta1`) for the responses within 16 values of the acceptance bound, where the leak lies, and summed their challenge rows into a public linear estimator weighted by the exact tail of `c*s1`. With the responses of 2^38.9 (ATLAS-256) and 2^40.9 (ATLAS-512) signatures, the estimate correlated with the true secret polynomial at 0.69 and 0.59; an unrelated key gave −0.06 and −0.03, and the estimator without the boundary selection 0.00 and −0.04. The error falls as the inverse square root of the sample. The response to each coefficient follows a public, mildly non-linear curve, scaled by a factor that depends on that polynomial's own coefficients, so the decoder fits the factor from the statistic and rounds at the curve midpoints. Extrapolated to rounding all seven polynomials of a key correctly, recovery needs about 2^49.7 and 2^51.1 signatures for the median of 64 keys, below the 2^64 messages each key must support, with work linear in the number of signatures. This is a projection, not an end-to-end recovery. Methods that also use the public key may need fewer signatures; methods using the leak alone need at least 2^31 and 2^33. The submitted ATLAS-256 and -512 signers have separate mask-sampler defects, so the simulation follows the specification.

### Reproducing

```sh
make -C sign-15 exploit-spec-key-recovery
ATLAS_FULL=1 NGCC_SAGE_PYTHON=/path/to/python make -C sign-15 exploit-spec-key-recovery
```

The first command uses stored recovered `s1` and `t0` values to rebuild an equivalent key and forgery, then verifies the fresh-message signature and changed-message control. It does not rederive that key from signatures. The second regenerates three million signatures and performs the full public recovery; it needs NumPy, SciPy, and fpylll. Our 12-worker run took 996 seconds; a smaller CPU may take substantially longer.

```sh
sh sign-15/reproduce_atlas192_mask_leak.sh
NGCC_LONG=1 NGCC_SAGE_PYTHON=/path/to/python sh sign-15/reproduce_atlas192_mask_leak.sh
```

The ATLAS-192 script builds a temporary copy of the reference code with the specified mask decoder. It signs 40,000 chosen messages and correlates a weighted sum of the public boundary half-spaces with the true `s1` and with a control key. It also checks that honest signatures verify, that changed messages reject and that the true key satisfies every half-space. The default run takes about 30 seconds on 8 cores. `NGCC_LONG=1` adds the 240,000-signature linear-programming estimate. That run needs NumPy and SciPy and took 2 minutes 44 seconds on 28 cores. It does not attempt key recovery.

```sh
sh sign-15/reproduce_atlas256_mask_leak.sh
NGCC_LONG=1 sh sign-15/reproduce_atlas256_mask_leak.sh
```

The ATLAS-256 and -512 script computes the exact law of `c*s1`, the simulator distance and the leakage bound. It counts signatures with `||c*s1||_inf > 73` from each submitted reference signer, using the secret key only for the count, and changed messages must reject. It then runs the simulation with an unrelated-key control and a control without the boundary selection, and projects rounding recovery from the measured noise for 64 keys, printing the median and range. The default (500 signatures per set; simulations equivalent to 2^36.9 and 2^38.9 signatures) takes about 2 minutes with two jobs; `NGCC_LONG=1` (4,000 signatures; 2^38.9 and 2^40.9) took 8 minutes.

## sign-15-8: The specified ATLAS-512 challenge space is only 322.67 bits

Severity: Critical
Status: Confirmed
Layer: Design
Affected: ATLAS-512 specification and conforming implementations
Discovery: Trivial
Exploitation: About 2^322.67 message trials for a public-key-only forgery
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6UCTMUFIYLOOSNAC7EAMPVCVANTUTFEO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/5e9e7d7b325415cd355a81667f3bd825a0a8a935/morning-atlas-512-shortfalls)

ATLAS-512 specifies `n=512,kappa=60` (Table 2, physical p. 22), so its signed sparse challenge space has `binomial(512,60)*2^60 = 2^322.67` elements, far below the 512-bit claim. The smallest `kappa` meeting the claim is 118. An attacker chooses a challenge, a short response, and `h=0`, computes the verifier's public commitment, then grinds messages until their hash maps to that challenge. No signing query is needed. Algorithm 3 (physical p. 14) lists response-bound, hint-weight, and challenge-equality checks; `h=0` meets the weight check, and the submitted verifier checks the response and challenge (`SIG_lwrdsa512.c:475,524–526`). Thus the specified challenge space caps this forgery at about `2^322.67` trials (§2.6, physical p. 21). This is a counting bound, not a full-width run.

### Reproducing

```sh
./sign-15/reproduce_512_shortfalls.sh
```

## sign-15-9: A 384-bit message representative caps ATLAS-256 and -512 forgery security at 192 bits

Severity: Critical
Status: Confirmed
Layer: Design
Affected: ATLAS-256 and ATLAS-512 specification, reference, and optimized implementations
Discovery: Trivial
Exploitation: About 2^192 hash evaluations and one signing query
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6UCTMUFIYLOOSNAC7EAMPVCVANTUTFEO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/5e9e7d7b325415cd355a81667f3bd825a0a8a935/morning-atlas-512-shortfalls)

The specification fixes `CRH` to 48 output bytes and uses the unsalted `mu=CRH(tr||M)` before challenge generation; every implementation sets `CRHBYTES=48`. A generic `mu` collision costs about `2^192`. A signature requested on one colliding message then verifies unchanged on the other, breaking EUF-CMA below both targets. Replacing the placeholder hash with an ideal 384-bit-output primitive does not change this bound.

The witness truncates only this output to five bytes, finds a collision from the public key, transfers a real signature to the never-signed message, and requires a control message to reject.

### Reproducing

```sh
./sign-15/reproduce_512_shortfalls.sh
```

## sign-15-10: A 256-bit mask key and key-generation seed cap ATLAS-512

Severity: Critical
Status: Confirmed
Layer: Design
Affected: ATLAS-512 specification, reference, and optimized implementations
Discovery: Moderate
Exploitation: About 2^256 trials, below the 512-bit claim
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6UCTMUFIYLOOSNAC7EAMPVCVANTUTFEO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/5e9e7d7b325415cd355a81667f3bd825a0a8a935/morning-atlas-512-shortfalls)

The specification samples a 256-bit `K` and deterministically derives each signing mask from `K`, the message representative, and a small counter. One known signature lets an attacker enumerate `K`; the correct guess makes `z-y=c*s1` short and yields the signing secret. Independently, the implementation draws only 256 bits in key generation and derives the complete key pair from that value (`SIG_lwrdsa512.c:191–206`), so public-key matching recovers an equivalent secret in `2^256` key generations. Algorithm 1 (physical p. 13) samples `rho`, `K`, and `s1` separately, so the single key-generation root is an implementation choice; the specified 256-bit `K` alone supports the Design classification.

The witness checks the key-generation-seed path: it observes the single 256-bit draw and uses a 14-bit scale model to enumerate it from the public key, recover the exact key, and produce an accepted signature. The mask-key route is argued from the specified 256-bit dimension; it is not executed. No full-width search was run.

### Reproducing

```sh
./sign-15/reproduce_512_shortfalls.sh
```

## sign-15-11: Unused challenge-sign bits violate ATLAS strong unforgeability

Severity: High
Status: Confirmed
Layer: Implementation
Affected: ATLAS-128, ATLAS-256, and ATLAS-512 reference and optimized implementations; ATLAS-192 uses all 64 bits
Discovery: Trivial
Exploitation: One valid signature; unused-bit flips give distinct accepted encodings
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6UCTMUFIYLOOSNAC7EAMPVCVANTUTFEO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/5e9e7d7b325415cd355a81667f3bd825a0a8a935/morning-atlas-512-shortfalls)

The packed challenge contains a 64-bit sign word, but `unpack_sig` reads only `kappa` sign bits. Flipping bits 31–63 for ATLAS-128 or 60–63 for ATLAS-256/512 therefore changes the signature byte string without changing its decoded challenge. Every such flip verified in both implementation families; flipping a used bit rejected. ATLAS-512 also allocates one extra signature byte (`params.h:165`) that `pack_sig` and `unpack_sig` never use (`packing.c:211–328`); changing that byte leaves verification unchanged. These aliases violate the specification's SUF-CMA claim (Definition 3.4, physical p. 24; Theorem 3.1, physical p. 25), though they do not sign a fresh message.

### Reproducing

```sh
./sign-15/reproduce_512_shortfalls.sh
make -C sign-15 lib/liblwrdsa512.so
python3 sign-15/reproduce_last_byte_alias.py
```

## sign-15-12: A byte-wide position index shrinks the ATLAS-512 challenge image

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: ATLAS-512 reference and optimized implementations
Discovery: Trivial
Exploitation: At most 2^277.45 candidate challenges, below the 512-bit target
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6UCTMUFIYLOOSNAC7EAMPVCVANTUTFEO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/5e9e7d7b325415cd355a81667f3bd825a0a8a935/morning-atlas-512-shortfalls)

The specified sampler draws positions from `0..i` for `i` up to 511 (Algorithm 14, physical p. 40; §4.6.2, physical p. 41), but the code declares `outbuf` as `unsigned char` and reads only one byte per draw (`SIG_lwrdsa512.c:109,151–152`). Positions 256–451 can never be selected, leaving at most 316 reachable positions. With `kappa=60`, the implemented challenge image is bounded by `binomial(316,60)*2^60 = 2^277.45`; a public-key-only forgery therefore needs at most about `2^277.45` message trials against the shipped code. The witness checks the bound and runs the sampler to observe its restricted support; the wrapper asserts both. A full-width forgery search was not run.

### Reproducing

```sh
./sign-15/reproduce_512_shortfalls.sh
```

## sign-15-13: Overlapping mask streams recover the ATLAS-512 signing key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: ATLAS-512 reference and optimized implementations
Discovery: Non-trivial
Exploitation: Two signatures recover all 3,584 coefficients of `s1`, enabling a fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

The signer starts the mask sampler for each polynomial at successive nonces (`SIG_lwrdsa512.c:326–327`), but the sampler itself increments its nonce after every output block (`poly.c:697–735`). A polynomial that needs multiple blocks therefore reuses parts of the next polynomial's stream, shifted by its rejection-sampling length. Since the public response is `z = y + c*s1`, matching stream coefficients between adjacent polynomials cancel `y` and give linear equations in `s1`.

In a fresh reference-build run, two ordinary signatures yielded 5,362 equations of full rank 3,584. Solving them from the public key and signature transcripts alone recovered every coefficient of `s1`; the recovered key produced a signature on a new message accepted by the submitted verifier, while a changed-message control rejected. The optimized build has the same stream-overlap path by source inspection; it was not run here.

### Reproducing

```sh
bash sign-15/reproduce_512_nonce_overlap.sh
```

The witness builds the submitted signer and verifier in a temporary directory, solves the public equations with FLINT, and checks the fresh-message forgery and negative control. It requires a C compiler and FLINT.

## sign-15-14: Verification hashes one message and returns another

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All four ATLAS sets, reference and optimized `sig_verify`
Discovery: Moderate
Exploitation: One signature on `0^r` verifies any `r`-byte message opened in the §4.7 signed-message mode; detached verification reads `r` bytes past the signature
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang (Shanghai AI Lab; AI-assisted discovery, human verified)
Date: 2026-11-09
Original source: [Yan, Cao, Tong and Zhang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AXKDEMO2FJGNOAOMLHHPJPPROOEMYME4/)

`sig_verify` hashes the bytes in its `m` buffer only when `sn != m`; otherwise the zero-filled buffer stands in for the message (`SIG_lwrdsa128.c:465–477`). After the challenge check it copies `sn[CRYPTO_BYTES..]` into `m` (`:525–526`). §4.7 (physical p. 41) and the function's own comment describe signed-message opening, where `sn = σ ‖ M` and the verified `M` is returned. In that mode, in place or into a separate zeroed buffer, the message hashed is `0^r` and the message returned is attacker-chosen. One chosen-message signature on `0^r` therefore opens to any message of the same length. We reproduced three such forgeries per set.

The NGCC API template instead passes a detached signature and an input message. There the correct message is hashed and the forged pairs reject. That mode still reads `r` bytes past the advertised `CRYPTO_BYTES` signature after every successful verification and overwrites the caller's message with them. The forgery is a fresh-message forgery through the documented signed-message mode, hence Critical; in our tests that mode also rejected honest signatures on nonzero messages.

### Reproducing

```sh
sh sign-15/reproduce_verify_substitution.sh
```

The script checks the hashing and copy code in all eight trees. It builds each unmodified reference set and checks the in-place and separate-buffer forgeries, then four controls: detached verification of the forged messages, and in-place opening of an honest signature on a nonzero message. Finally it places a detached signature before a guard page and requires the honest verification to fault. It takes about 10 seconds.

## sign-15-15: Sparse challenges break the claimed BUFF binding below each level

Severity: High
Status: Confirmed
Layer: Design
Affected: All four ATLAS parameter sets
Discovery: Moderate
Exploitation: Generic challenge collision under an attacker-chosen key: about 2^64.8 (ATLAS-128), 2^94.1 (ATLAS-192 as submitted), 2^128.5 (ATLAS-256) and 2^138.7 (ATLAS-512 as implemented) evaluations; not run
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang (Shanghai AI Lab; AI-assisted discovery, human verified)
Date: 2026-11-09
Original source: [Yan, Cao, Tong and Zhang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AXKDEMO2FJGNOAOMLHHPJPPROOEMYME4/)

§3.4 (physical p. 29) claims the BUFF properties M-S-UEO, MBS and NR, treating the challenge `c` as a collision-resistant digest of the key and message. The challenge is a sparse polynomial with at most `binomial(n, kappa)·2^kappa` values: 2^129.6, 2^188.2, 2^257.0 and 2^277.5 for the four sets as implemented (2^322.7 for the specified ATLAS-512). BUFF games let the adversary choose the key. With `t1 = 0` and signature `(z, h, c) = (0, 0, c)`, verification reduces to `c = H(mu ‖ pack(0))`. A birthday collision between two messages under one such key gives an MBS violation; two different `rho` values give an M-S-UEO violation. The cost is half the image exponent, below every set's level. BUFF is not an NGCC requirement, hence High.

### Reproducing

```sh
sh sign-15/reproduce_buff_collision.sh
```

For each unmodified reference set the script builds the `t1 = 0` key and a zero-response signature for one message. It requires verification to accept that message and reject another, then prints the challenge image and generic collision cost. A full-size collision is not searched.

## sign-15-16: ATLAS-128 and -192 sample secrets from a narrower, shifted range

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ATLAS-128 and ATLAS-192 reference and optimized implementations
Discovery: Moderate
Exploitation: Key distribution differs from the specification; public-key attack estimates remain far above target
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-09

KeyGen samples `s1` uniformly from `[-eta, eta]` (Algorithm 1; Table 2, physical p. 22: `eta = 16, 8, 4, 4`). `rej_eta` takes 4-bit values `t` and accepts `t <= 2·eta`, storing `eta - t` (`lwrdsa128/poly.c:411–418`). When `2·eta >= 15`, every nibble is accepted, so ATLAS-128 coefficients are uniform on `[1, 16]` instead of `[-16, 16]`, and ATLAS-192 coefficients on `[-7, 8]` instead of `[-8, 8]`. ATLAS-256 and -512 (`eta = 4`) match the specification.

For ATLAS-128 the shift is public. Subtracting 8 leaves a secret uniform on `[-7, 8]`, with half the specified standard deviation. Modelling the published `t1` (after the `q -> p` rounding and the 10 dropped bits) as LWE with error modelled as uniform on `[-2^14, 2^14)`, the lattice-estimator's best MATZOV cost falls from 2^315.3 to 2^289.3. Both remain far above 128 bits; no below-target attack is shown.

### Reproducing

```sh
sh sign-15/reproduce_secret_range.sh
LATTICE_ESTIMATOR_PATH=../lattice-estimator python3 sign-15/reproduce_secret_range_estimate.py
```

The first script generates one key per unmodified reference set and prints the observed `s1` range. The second needs lattice-estimator commit `53da598` in a Sage-enabled Python. It prints the specified and implemented ATLAS-128 public-key estimates and takes about a minute.

## sign-15-17: The secret sampler writes one coefficient past `s1`

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ATLAS-256 and ATLAS-512 reference and optimized key generation; the same bound is in all eight trees
Discovery: Moderate
Exploitation: Honest key generation wrote one secret coefficient past the stack `s1` object on 13/40 (ATLAS-256) and 10/40 (ATLAS-512) tested seeds; no attacker control
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-09

`rej_eta` limits its second write by `ctr < N` rather than by its `len` argument (`lwrdsa256/poly.c:465`). `poly_uniform_eta` resumes it at `a->coeffs + ctr` with `len = N - ctr` when one XOF block does not fill the polynomial. The resumed call can therefore store one coefficient beyond the polynomial; for the last polynomial of `s1`, this is past the stack object in `sig_keygen`. ATLAS-256 and -512 reject some values and need a second block; AddressSanitizer reported the write in 13 and 10 of 40 key generations. In ATLAS-128 and -192, every 4-bit value passes the acceptance test, so the first block always fills the polynomial and the call never resumes. Replacing `N` with `len` fixes the bound.

### Reproducing

```sh
sh sign-15/reproduce_rej_eta_overflow.sh
```

The script checks the bound in all eight trees, then runs unmodified reference key generation under AddressSanitizer for 40 seeds per set. It requires a write past `s1` in `rej_eta` for ATLAS-256 and -512. It takes about 10 seconds.

## sign-15-18: ATLAS-512 expands its public matrix with 24-bit coefficients

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: ATLAS-512; reference and optimized implementations. ATLAS-256 expands the full 23 bits
Discovery: Moderate
Exploitation: Every matrix coefficient lies in the lower half of the modulus; no attack demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
The public matrix `A` is specified as uniform over the ring modulo `q` (§4.6.1, p. 41), and ATLAS-512 uses `q = 2^25`. Its `expand_mat` assembles each candidate from three bytes of the XOF output, masks it with `0x1FFFFFF` and accepts it if it is below `q` (`SIG_lwrdsa512.c:73–78`). Three bytes hold 24 bits, so the mask and the comparison never reject and the top bit of every coefficient is zero.

Over 114,688 coefficients expanded by the archived code, the maximum was 16,777,154 and none reached `q/2`; the same test on ATLAS-256 covers the full 23-bit range. Signing and verification use the same matrix, so signatures verify. The module-LWR instance behind the public key is nevertheless defined over a matrix confined to half the range, which the parameter analysis does not consider. We did not estimate the effect.

### Reproducing

```sh
sed -n '70,78p' sign-15/Implementation/Reference_Implementation/lwrdsa512/SIG_lwrdsa512.c
grep -n 'define QBITS\|define Q ' sign-15/Implementation/Reference_Implementation/lwrdsa512/params.h
```

This is a source witness: three bytes per candidate against a 25-bit modulus. The coefficient ranges were observed with a driver against the archived code and are not part of the witness.

## sign-15-19: Every signing call leaks the message buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ATLAS-128, -192, -256 and -512; all eight reference and optimized trees
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running signer, 48 bytes plus the message length per signature; no disclosure or corruption
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #61](https://github.com/ngcc-dev/ngcc-harness/issues/61)

`sig_sign` allocates `buf = calloc(CRHBYTES + m_len_bytes, 1)` to hash `tr ‖ m` (`SIG_lwrdsa128.c:285`; `:284` in the reference ATLAS-512) and returns without freeing it (`:430`; `:435`). `sig_verify` allocates the same buffer and frees it on both exits (`:528`, `:536`). The two function bodies are the same in all eight trees.

Each tree was built with its Makefile optimisation flags and with the allocator wrapped. In every tree, 100 signatures on a 100-byte message left 100 blocks of 148 bytes, and 100 verifications, accepting and rejecting, left none. The leaked blocks hold the public-key hash and the message, both public.

Fix: Free `buf` after the message hash.

### Reproducing

```sh
sh sign-15/reproduce_sign_leak.sh
```

The script checks the source in all eight trees and counts the blocks left by signing and by verification. It takes about 15 seconds.

## sign-15-20: Discarded pseudoXOF failures make the verifier reuse the previous digest and the signer reuse the previous mask

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: ATLAS-128, -192, -256 and -512 reference implementations; the optimized trees contain the same calls (by source)
Discovery: Moderate
Exploitation: If `pseudoXOF`'s copy of the message fails after an earlier verification in the same process, a signature on the earlier message verifies for the new one; if the mask expansions fail, signing returns a valid signature that, with the previous one, gives s1; the failing allocations are inside the contest's hash helper
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; s1 recovery and forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #128](https://github.com/ngcc-dev/ngcc-harness/issues/128)

Verification recomputes µ := CRH(CRH(pk) ‖ M) (Algorithm 3, line 2, physical p. 14). `sig_verify` keeps `mu` in an uninitialised stack array (`SIG_lwrdsa128.c:454`) and ignores the status of the `pseudoXOF` call that fills it (`:487`; `:459` and `:492` at ATLAS-512). `pseudoXOF` returns before writing when it cannot allocate its input copy (`auxfunc.c:486–490`), so `mu` keeps what the slot held. At all four levels, after verifying (A, sigA), failing that copy made sigA verify for another message B; without the failure, or after verifying a third message instead, B was rejected. `RLIMIT_AS` with a 200 MiB message gave the same acceptance without injection. The outcome depends on the call sequence.

Signing samples y := Sam(K ‖ µ ‖ count) (Algorithm 2, line 8). On a `pseudoXOF` error, `poly_uniform_gamma1m1` returns from a `void` function without writing (`poly.c:564`; `:574`, `:611` and `:724` at -192, -256 and -512), so y keeps the previous call's accepted mask. With the L expansions of the first attempt failed, the signature verified, and with the previous signature it gave z2 − z1 = (c2 − c1)·s1. Solving that over the integers gave s1 at all four levels, and a key rebuilt from s1 and the public key signed a fresh message. One failed expansion gives one polynomial of s1.

Both failing allocations are inside the contest helper: the verifier's copy is sized by the message (the candidate's unchecked `calloc` of the same size must succeed first), and the mask copies are a fixed 86 bytes. The candidate's defect is discarding the status.

Fix: Check every `pseudoXOF` status, return one from the samplers, and reject or fail on error.

### Reproducing

```sh
sh sign-15/reproduce_pseudoxof_status.sh
```

For each reference set, the script fails pseudoXOF's input copy by size, once in a verification after a valid one and for the mask expansions of one signing attempt, with unfaulted and reordered controls. `NGCC_LONG=1` adds the `RLIMIT_AS` check. It takes about 10 seconds.

## sign-15-21: The norm check rejects z coefficients equal to −(γ1 − β1 − 1)

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ATLAS-128, -192, -256 and -512; all eight reference and optimized trees (one `poly_chknorm`)
Discovery: Trivial
Exploitation: About one signature in 1,100 to 5,000 from a signer that follows Algorithm 2 is rejected by the submitted verifiers; the submitted signer never emits the value; nothing outside the bound is accepted; no forgery
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #298](https://github.com/ngcc-dev/ngcc-harness/issues/298)

Algorithm 3 accepts ∥z∥∞ < γ1 − β1 (line 5, physical p. 14), and the implementation notes describe `poly_chknorm` as an absolute value in the centred range (p. 32). The code forms t = mod/2 − a and negates it with `t ^= (t >> 31)` (`poly.c:341–344`). That is a one's complement, so a negative centred coefficient −v is measured as v + 1. With B = γ1 − β1, the value −(B − 1) fails while +(B − 1) passes. `sig_sign` and `sig_verify` both check z this way (`SIG_lwrdsa128.c:365,470`).

Over every standard representative, for each bound the code uses at all four sets, only −(B − 1) is wrongly rejected, and no value at or above the bound is accepted. The submitted signers emitted no such coefficient in 140,000 signatures, all of which verified. A copy whose only change is a two's-complement negation stands in for a signer that follows Algorithm 2. The submitted verifiers rejected exactly its signatures containing −(B − 1): 18 of 40,000 at ATLAS-128, 21 and 37 of 40,000 at -192 and -256, and 4 of 20,000 at -512. The corrected copy accepted all of them.

Fix: Negate in two's complement, `m = t >> 31; t = (t ^ m) - m;`.

### Reproducing

```sh
sh sign-15/reproduce_chknorm_boundary.sh
```

The witness checks the function in all eight trees and runs the exhaustive bound check at all four sets. It then signs 10,000 ATLAS-128 messages with the submitted and corrected optimized builds and verifies them with the submitted reference and optimized verifiers. It needs AVX2 and takes about 75 seconds.

## sign-15-22: Signing leaks secret-key-dependent rejection paths in ct0/hint norm checks and secret-indexed challenge sampling on rejected attempts

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: ATLAS-128, -192, -256 and -512; all eight reference and optimized trees under both GCC and Clang (all 8 trees verified in full-matrix audit runs; representative subset executed in the standalone witness; excluding `pack_sig()`, which runs only on the final public signature)
Discovery: Moderate
Exploitation: Local branch and memory-index traces of unmasked long-term secret `c·t0` norm checks, hint-count rejections, and unpublished mask-derived `w1` challenges executed on 39–75% of signing attempts; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #521](https://github.com/ngcc-dev/ngcc-harness/issues/521)

Across all eight submitted MORNING-ATLAS trees (`Reference_Implementation` and `Optimized_Implementation` × `lwrdsa{128,192,256,512}`), `sig_sign` retains secret-dependent branches and secret-indexed memory accesses on two genuine signing paths:

1. **Unmasked `c·t0` early-exit norm check and hint-count branch:** `polyveck_chknorm(&ct0, GAMMA2_BAR, Q)` (`SIG_lwrdsa*.c:413`; Ref `lwrdsa512` `:418`) calls `poly_chknorm` (Ref `poly.c:346,356,394,486`; Opt `poly.c:618,690,627,782`), which checks each coefficient of unmasked long-term secret `c·t0` with an early-exit branch `if((uint32_t)t >= B) return 1;` (observed rejecting live on 1 of 918 signing attempts at ATLAS-128), followed by `if(n > OMEGA) goto rej;` (`:421`; Ref `lwrdsa512` `:426`; `make_hint` itself compiles branchlessly in both Reference and AVX2 builds). Both `poly_chknorm`'s Dilithium-copied comment ("independent of secret data") and `sign-15-spec.pdf` §5.1.2 (p. 44, claiming that rejection probabilities depend only on the public parameters `γ1` and `β1`) are false for unmasked `ct0` (and also false for `z` under `sign-15-7`, where `β1 < κ·η`).
2. **Secret-indexed `challenge()` sampling on rejected attempts:** `challenge(&c, mu, &w1)` executes `while(b > i);` (`SIG_lwrdsa*.c:152` in 6 of 8 trees; dead in `lwrdsa512` because `uint8_t b <= 255 < 452` per `sign-15-12`) and secret-indexed array load/store `c->coeffs[i] = c->coeffs[b];` (`:154` in all 8 trees) on unpublished mask-derived `w1` during every rejected signing attempt. In a separate full-matrix audit sweep of 250 reference signatures per set (10 keys), rejected attempts accounted for 72.8% of attempts at ATLAS-128 (918 attempts: 42 `z`, 625 `wcs20`, 0 `w1`, 1 `ct0`, 0 hint), 75.0% at ATLAS-192 (1,002 attempts: 54 `z`, 698 `wcs20`), 60.4% at ATLAS-256 (632 attempts: 71 `z`, 311 `wcs20`), and 39.0% at ATLAS-512 (410 attempts: 35 `z`, 125 `wcs20`); the standalone witness below checks the live rejection rate over 50 Reference `lwrdsa128` signatures. Combining a cache or branch trace of a rejected challenge `c` with the subsequent early-exit rejection check or failing index leaks direct linear inequalities on long-term secrets `t0` and `s1`.

**Scope exclusion (`pack_sig()`):** Issue #521 also reported Valgrind hits in `pack_sig()` (`packing.c:169,185` at ATLAS-128; `:164,180` at -192; `:162,178` at -256; `:228,255` at -512). Because `pack_sig(sn, &z, &h, &c)` is invoked exclusively at `SIG_lwrdsa*.c:426` (Ref `lwrdsa512` `:431`) after every rejection check has passed, its inputs `(z, h, c)` are the final public output signature. Those `1,152/1,664/2,048/4,096` hint-packing and `κ` challenge-packing hits arise solely from not declassifying the public signature before `pack_sig()` and are explicitly excluded as public-output false positives.

These defects directly contradict `sign-15-spec.pdf` §3.5 (p. 30, citing TIMECOP [1]): "The implementations of ATLAS do not use any conditional jump operation based on secret data, use secret data-dependent branches, or lookup tables to avoid timing attacks [1]."

Disassembly (`objdump -d -l`) of Optimized `lwrdsa128` at exact shipped Makefile flags (`-O3 -march=x86-64 -mavx2 -flto -fomit-frame-pointer`) confirms conditional jumps at `SIG_lwrdsa128.c:152`, `poly.c:618`, `SIG_lwrdsa128.c:413`, and `:421`, plus the indexed memory access `(%r...,%r...,4)` at `:154`. Under Valgrind 3.26 Memcheck with default inlining (Ref `-O2`, Opt `-O3 -march=x86-64 -mavx2`; untainted controls `0/0` across all builds), separate full-matrix audit runs covered all 8 trees under both GCC and Clang, while the standalone witness script below runs a representative subset (Ref `lwrdsa128` GCC `-O2` and Clang `-O2` [`t0`-only], Opt `lwrdsa128` GCC `-O3 -mavx2`, and Ref `lwrdsa512` GCC `-O2`):

- Tainting only long-term secret `t0` triggers `poly_chknorm(&ct0)` `K·N = 1,152/1,664/2,048/4,096` times in Reference (`144/208/256/512` AVX2 vector hits in Optimized `-O3`) plus `1` hit at `if(n > OMEGA)` across all 8 trees under GCC and Clang in full-matrix audit runs (the witness checks `1,152` on Ref `lwrdsa128` GCC/Clang, `144` on Opt `lwrdsa128` GCC, and `4,096` on Ref `lwrdsa512` GCC), explicitly excluding `pack_sig()`'s `1,152/1,664/2,048/4,096` public-output hits.
- Tainting only secret mask key `K` triggers `challenge():152` in 6/8 trees (`0` in `lwrdsa512` per `sign-15-12`) and secret-indexed memory accesses at `challenge():154` in all 8 trees in full-matrix audit runs (the witness checks Ref/Opt `lwrdsa128` and Ref `lwrdsa512` under GCC).
- Isolated `challenge(&c, mu, &w1)` with untainted `mu` and tainted `w1` reports `κ` secret-indexed hits at `:154` (`31` at ATLAS-128 plus `:152` loop hits; `60` at ATLAS-512 with `:152 = 0`), against `0` errors untainted (checked in the witness on Ref `lwrdsa128` and Ref `lwrdsa512`).
- A local branchless control patching **only** `poly_chknorm` and the combined `ct0`/hint rejection tail (not `challenge()`) on Reference `lwrdsa128` (GCC `-O2`, `t0`-only taint) drops `poly_chknorm(&ct0)` errors from `1,152` to `0` (leaving only the single combined rejection branch outside `pack_sig()`) while producing byte-identical verifying signatures.

Because no physical timing or cache channel or key recovery has been demonstrated and remediation is local, the finding is rated Low.

Fix: Make `poly_chknorm` scan all `N` coefficients branchlessly without early return, combine the `ct0` and `n > OMEGA` rejection flags before branching (declassifying only the single rejection bit and, after acceptance, the public signature passed to `pack_sig()`), and replace the secret-indexed swap in `challenge()` with a constant-time linear scan/conditional select (or evaluate `challenge()` only with constant-time index scatter). Across MORNING-ATLAS parameters (`N = 128` with `κ = 31` at ATLAS-128 and `κ = 64` implemented / `69` specified at ATLAS-192; `N = 256–512` with `κ = 60` at ATLAS-256 and -512), a constant-time `O(κ · N)` scan/scatter performs at most `60 × 512 = 30,720` (`3,968`–`30,720`) masked conditional selects per attempt—a bounded, unmeasured small local cost.

### Reproducing

```sh
sh sign-15/reproduce_sign_ct0_challenge_leak.sh
```

The script audits all eight trees' cited lines, verifies conditional jumps and indexed memory accesses in shipped Optimized `lwrdsa128` disassembly (`-O3 -march=x86-64 -mavx2 -flto -fomit-frame-pointer`), runs Valgrind Memcheck on Reference `lwrdsa128` (GCC `-O2` clean/`t0`/`K`/isolated `challenge`, plus Clang `-O2` `t0`-only), Optimized `lwrdsa128` (GCC `-O3 -mavx2` clean/`t0`/`K`), and Reference `lwrdsa512` (GCC `-O2` clean/`t0`/`K`/isolated `challenge`) explicitly separating `pack_sig()`, tests a branchless patched control on Reference `lwrdsa128` that patches only `poly_chknorm` and the `ct0`/hint rejection tail (not `challenge()`), and measures the live rejection rate over 50 Reference `lwrdsa128` signatures. It takes about 22 seconds.
