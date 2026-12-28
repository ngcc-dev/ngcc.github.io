<!-- synchronized report: sign-33/report.md -->
Candidate: VDOO
Family: Multivariate (UOV family)
Archive: [VDOO.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/VDOO.zip) (SHA-256: `4b7bb0f15388b395b9308ae480f25622105a734f0ab4a6bd16398438c4b9752a`)

## sign-33-1: Publicly reproducible signing keys

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized implementations, all three parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The implementation declares the API-provided `drng_algorithm` but never reads it. Key generation instead uses a second file-local global DRNG object that is never initialized by the shared-library wrapper and therefore starts from zero-initialized process memory.

Independent fresh-process tests with different API seeds generated identical VDOO public and secret keys. The result was directly reproduced against the built VDOO-256 library and the same RNG wiring is used by all submitted levels.

An attacker recovers the victim's secret signing key by starting a fresh process and invoking key generation once. No multivariate cryptanalysis is required.

All key-generation randomness must be derived from the initialized API DRNG; the uninitialized private generator must be removed or explicitly and securely seeded.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C sign-33
tools/ngcc_attack keygen-fresh sign-33/lib/libvdoo_128.so 0x01
tools/ngcc_attack keygen-fresh sign-33/lib/libvdoo_128.so 0x99   # same key digest
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## sign-33-2: A 256-bit implementation prehash limits forgery security to 128 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: VDOO-256 and VDOO-512 reference and optimized wrappers; specification leaves the wrapper prehash undefined
Discovery: Trivial
Exploitation: Approximately 2^128 hash evaluations
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The VDOO-256 and VDOO-512 wrappers first hash every arbitrary-length message to a 32-byte digest and pass only that digest to the specified signing transform. Two messages with the same inner digest therefore produce the same signing input. A generic birthday search costs about `2^128` hash evaluations; after obtaining a signature on one colliding message, the attacker transfers it unchanged to the other. This is below both the 256- and 512-bit classical claims.

The specification types its message hash as mapping directly to the MQ target space and does not clearly require this 32-byte truncation. This finding is therefore an implementation/specification conformance break, not a clean property of the normative VDOO design.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-33-2
```

The `sign-33-2` check traces the 32-byte wrapper prehash in the VDOO-256 and VDOO-512 sources.

## sign-33-3: The VDOO-256 and -512 proof bound contains a 128-bit salt term

Severity: High
Status: Proof gap
Layer: Design
Affected: VDOO-256 and VDOO-512 specification and proof
Discovery: Trivial
Exploitation: Proof gap; not by itself a concrete forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The VDOO specification fixes the salt at 16 bytes for both VDOO-256 and VDOO-512. Its own EUF-CMA bound contains the term `(q_s+q_h)q_s 2^-128`: it is already `2^-127` for one signing and one hash query and becomes order one around `2^64` signing queries. The [NGCC Evaluation Criteria](https://www.niccs.org.cn/niccs/Notice/tT7TSQiz.pdf) §1(2) permits up to `2^80` chosen-message signatures, so the submitted reduction fails to cover the evaluation budget by an even wider margin.

This is a specification-level parameter and proof gap: the stated reduction cannot substantiate either the 256- or 512-bit EUF-CMA claim. It is not, by itself, a concrete forgery and is reported separately from `sign-33-2`.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-33-3
```

The `sign-33-3` check verifies the normative salt length and the corresponding
term in the submitted EUF-CMA bound.

## sign-33-4: Signing reuses a publicly predictable randomness stream

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized implementations, all three parameter sets
Discovery: Trivial
Exploitation: Predictable and repeated signing randomness across fresh processes; key recovery or forgery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Signing uses the same never-initialized file-local generator identified in `sign-33-1` for the salt, free vinegar variables, and random diagonal solutions. A fresh process therefore restarts a publicly predictable signing-randomness stream. The defect remains even if KeyGen is repaired without also changing signing.

In a UOV-family construction, two signatures with reused vinegar values expose a difference in the secret oil-type subspace; a handful of such differences is the standard route to recovering that subspace and then the signing key. Starting one fresh process per signature supplies the reuse precondition here. VDOO's layered central map means the plain-UOV recovery does not carry over unchanged, and no VDOO-specific recovery, forgery, or complexity estimate is established. This is therefore a confirmed leak with a well-known candidate-relevant recovery path still needing a VDOO-specific step: High rather than Critical. Predictable salts also defeat the proof's assumption that each signing query receives fresh randomness.

Signing must initialize a per-operation generator from the API DRNG and domain-separate the randomness used for its salt, vinegar variables, and diagonal solving.

### Reproducing

The three `vdoo_sign.c` implementations obtain salt, vinegar, and diagonal randomness through `get_randombytes` backed by the uninitialized private generator. The permanent witness changes both the API seed and message between fresh processes:

```sh
tools/reproduce.sh sign-33
```

It reports identical signing-key and encoded-salt digests. Source inspection shows that the continued same generator stream supplies the vinegar and diagonal randomness as well.

## sign-33-5: Signing branches directly on private central-map coefficients

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: VDOO reference and optimized signers, all three parameter sets
Discovery: Trivial
Exploitation: Local timing/power side channel; no independent full-key extraction demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

`vdoo_sign.c` reads coefficients from the private central map `sk->F` and branches on whether each is zero (lines 21–35 and 85–103). Secret-derived diagonal and Gaussian pivots also control retries. Consequently the instruction/power trace depends directly on private key values. This is separate from the already stronger predictable-key defect `sign-33-1`; it matters if that RNG defect is repaired without making signing constant-time. No side-channel key-recovery experiment is claimed.

Constant-time fix (moderate, hence Medium): process every central-map coefficient unconditionally instead of skipping zeros, and use constant-time Gaussian elimination that adds candidate pivot rows under masks, a well-known technique in constant-time UOV and MAYO implementations. It processes every row at every step, a moderate cost; a retry on a singular system is the usual accepted exception.

### Reproducing

Inspect `vdoo_sign.c` lines 7–35, 82–105, and 127–159 in any reference parameter set. The `coeff` and `c` branch operands are obtained directly from `gfv_get_ele(sk->F, …)`. See `constant_time.md` for the secret/public review. This is a source/dataflow witness, not a measured remote timing exploit.

## sign-33-6: Restricted oil terms enable a public-key-only VDOO forgery

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: VDOO-128, -256, and -512 reference and optimized implementations share the restricted coefficient mask; the demonstrated forgery concerns VDOO-128
Discovery: Non-trivial
Exploitation: Public-key-only VDOO-128 fresh-message forgery accepted in 157 seconds with no signing queries; changed-message and changed-signature controls reject
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-25
Original source: [Feussner's pqc-forum post and attached analysis](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/mYN9Br_C8dg/m/BDmmwIE6BAAJ)

The VDOO specification gives each oil-layer equation products with every oil variable of that layer (§4.3, p. 7) and bases its security estimates on that map (§7.3, p. 22). The submitted coefficient filter permits a vinegar–oil product only when the oil variable has the same index as the output equation (`vdoo_keypair.c:194–225` in the reference trees and lines 192–224 in the optimized trees), identically in all three parameter sets. This creates a hidden one-variable-per-equation triangular system. The released VDOO-128 attack recovers the two oil quotient spaces and the diagonal flag from the public quadratic map, solves the resulting triangular system, lifts the solution, and emits an 85-byte fresh-message signature accepted by the submitted verifier.

We reproduced the complete uncached attack against the posted public key, which the package regenerates from the public 48-byte API seed `00..2f`. That seed can also regenerate the corresponding honest secret key, but the audited `--pk` attack path receives only the serialized public-key bytes. The full run recovered all structural layers and forged a different message without a signing query or secret-key input. The saved-evidence verifier separately requires message and signature mutations to reject. This establishes a public-key-only EUF-CMA break and upgrades the finding from Probable to Confirmed. The specified dense oil layers are unaffected.

### Reproducing

```sh
sign-33/reproduce_public_structural_forgery.sh
VDOO_FULL=1 sign-33/reproduce_public_structural_forgery.sh
```

The default mode downloads and hash-checks Feussner's [package at commit `91f2ddf`](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/91f2ddf0590a24ad39afc2ce2ee4f2627ec54726/VDOO), replays the saved public-key-only forgery, and requires changed-message and changed-signature controls to reject. `VDOO_FULL=1` repeats the uncached public-map recovery through the public-key-only `--pk` path and forges a different message (about 12 minutes on the reporter's machine; 157 seconds on the validation host). Both modes require Python with NumPy.

## sign-33-7: Moving the message/signature boundary forges new messages

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: VDOO-128, -256 and -512 reference and optimized implementations (all six wrapper files are byte-identical)
Discovery: Trivial
Exploitation: From one honest signature, a shorter prefix message and a longer extended message that were never signed verified at all three levels; no key material or cryptanalysis is needed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

The specification defines verification on a message and a fixed-format signature σ = (s, salt) (§4.6, Algorithm 5, pp. 9–10). The detached NGCC wrapper `sig_verify` never checks `sn_len_bytes`. It copies `m || sn` into one buffer and passes the concatenation to `crypto_sign_open` (`SIG_AlgorithmInstance.c:61–83`). That function always treats the last `CRYPTO_BYTES` as the signature and everything before them as the message (`api.c:39–48`). The boundary that the caller supplied is therefore discarded: any split of the same byte string `m || sn` into a message and a "signature" verifies.

Given a valid signature `sn` on `m`, an attacker chooses any nonempty suffix `x` of `m`, writes `m = m' || x`, and presents the fresh message `m'` with the detached signature `x || sn`. In the other direction, the extended message `m || sn[:k]` verifies with the signature `sn[k:]`. In both cases the wrapper rebuilds exactly the honestly signed `m || sn`. From a signature on "Transfer 1000 CNY to account 42", the unsigned message "Transfer 100" verified at VDOO-128, -256 and -512. This is a one-query existential forgery on a message that was never signed, which breaks the EUF-CMA claim (§5.7, p. 19).

The defect is in the API glue, not in the VDOO equations. The verifier must reject any `sn_len_bytes != CRYPTO_BYTES` and verify the caller's message and signature separately rather than re-splitting their concatenation.

### Reproducing

```sh
python3 sign-33/reproduce_boundary_forgery.py
```

At each level the script signs one message, then verifies two prefix forgeries and one extension forgery, each as the first library call in a fresh process. Controls (the honest signature, a changed message, the prefix with the unmodified signature, and each forged signature with one bit flipped) must give the expected verdicts. It takes about 80 seconds, mostly VDOO-512 key generation.

## sign-33-8: Four unused response bits in VDOO-128 are unauthenticated

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: VDOO-128 reference and optimized implementations; VDOO-256 and -512 store one GF(256) element per byte and have no padding
Discovery: Trivial
Exploitation: All 16 values of the high nibble of signature byte 68 verify for the same message; no fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

VDOO-128 packs its `N = 137` GF(16) response elements two per byte into `VDOO_N_BYTE = 69` bytes, followed by the 16-byte salt (`vdoo_config.h:5–9,51,80–82`). `vdoo_verify` reads only elements 0 through 136 (`vdoo_verif.c:35–36,82–100`). The high nibble of byte 68 would hold a 138th element and is never read or required to be zero. The signer zeroes it (`vdoo_sign.c:248`), but the verifier accepts any value. The specification's signature σ = (s, salt) has no such padding (§4.6, Algorithm 5, pp. 9–10).

A native scan flipped each of the 680 bits of an honest VDOO-128 signature. Exactly four flips verified, bits 4–7 of byte 68. All 15 nonzero high-nibble changes then verified in fresh processes, while changes to element 136 (the low nibble of byte 68), to element 135 and to the salt were rejected. Each honest signature therefore has 16 accepted encodings.

These are signature aliases on an already-signed message, not a forgery on a new message. VDOO claims EUF-CMA (§5.7, p. 19) and not strong unforgeability, so the defect matters to applications that identify signatures by their bytes (replay caches, transaction identifiers or deduplication). The verifier should reject a nonzero high nibble in byte 68.

### Reproducing

```sh
python3 sign-33/reproduce_padding_nibble.py
```

The script runs the 680-bit scan in a child process separate from the signer and requires exactly bits 68.4–68.7 to be accepted. It then re-verifies the 15 high-nibble aliases, the honest and changed-message controls and the low-nibble and salt controls, each in its own fresh process. It takes about 2 seconds.

## sign-33-9: A wedge-intersection attack on VDOO-512 is estimated at 2^379 gates

Severity: Critical
Status: Lead
Layer: Design
Affected: VDOO-512 specification and parameter set
Discovery: Non-trivial
Exploitation: Reported key-recovery estimate of about 2^379.18 gates under semi-regularity and generic-rank heuristics; not executed
Credit: Siyu Li, Hao Guo, Peigen Li, and Siyong Tao
Date: 2026-10-19
Reference: [Li, Guo, Li, and Tao, *Revisiting the Security of VDOO*, ePrint 2026/2528](https://eprint.iacr.org/2026/2528)

The authors [announced the `2^379` estimate on 2026-09-21](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/LA5Z--9hCTU), with details deferred to the paper. The paper observes that retaining only VDOO's last oil space gives a generalized UOV instance. For VDOO-512, the submitted parameters `(q, v, d, o1, o2) = (256, 260, 10, 10, 175)` yield `UOV(n = 455, o = 175, m = 195)`. Applying the published wedge-reconciliation estimate with `(k, D, l) = (123, 52, 1)` costs about `2^432.10` gates. The stronger wedge-intersection variant gives `UOV(n = 455, o = 70, m = 583)` and, with `(k, D, l) = (33, 37, 1)`, costs about `2^379.18` gates. Both figures are below the claimed 512-bit level; the latter is about 133 bits below it. The same calculation gives about `2^172.20` and `2^947.65` gates at the 128- and 256-bit sets, so this finding affects only VDOO-512.

After recovery of the final oil space, polar images are expected to span the corresponding hidden output space. The last layer can then be removed and the residual multilayer trapdoor recovered with polynomial overhead. The attack uses the specified VDOO structure and parameters; it does not depend on any implementation defect.

The numerical estimate assumes semi-regular public polynomials in the truncated ring used by the wedge analysis. The output-space step additionally assumes generic rank, although its full-span condition can be checked after recovering the oil space. Neither a full-size wedge computation nor VDOO-512 key recovery has been performed. The report therefore records a quantified below-target design attack as `Critical / Lead`, not as a confirmed key recovery.

### Reproducing

```sh
python3 sign-33/reproduce_wedge_estimate.py
```

The certificate recomputes the truncated-Hilbert-series coefficients and gate conversions for all four estimates quoted above. It confirms the paper's arithmetic, not its semi-regularity or generic-rank heuristics.

## sign-33-10: Concurrent key generations share static buffers and return public keys that anyone can sign for

Severity: High
Status: Confirmed
Layer: Implementation
Affected: VDOO-128, -256 and -512, reference and optimized implementations (source); forgery measured in the VDOO-128 and -256 reference trees
Discovery: Moderate
Exploitation: With three threads generating keys at once, every reference key pair was inconsistent and about one public key in three accepted keyless signatures on any message
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; end-to-end keyless forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #165](https://github.com/ngcc-dev/ngcc-harness/issues/165)

`generate_public_key` builds F∘T in four function-static arrays (`vdoo_keypair.c:299–300,311,344` reference, `:297–298,309,327` optimized), reads `FT` to form P = S∘F∘T and then clears it (`:352,354`; `:335,337`). Nothing locks them, so a concurrent call overwrites or clears `FT` mid-read, and `sig_keygen` still returns success. The reference `apply_S_to_FT` walks the monomials in the verifier's order (`:326–339`), so a clear in row r zeroes every later coefficient: P vanishes on span(e_{r+1}, …, e_{n−1}) and, once x_0, …, x_r are fixed, is affine in the remaining variables.

With the CMake flags (GCC 15.2) and the ICCS `get_random_number` serialised, three threads called `sig_keygen` together. All 228 VDOO-128 and 24 VDOO-256 key pairs rejected their owner's signatures. Under 73 and 8 of these public keys, a fresh-message signature computed from the public key alone verified; it was rejected under an honest key and on a changed message. Serial calls and a thread-local copy gave only consistent keys. The optimized trees accumulate P column by column: 56 of 60 VDOO-128 keys were wrong, none forgeable this way.

The API does not promise thread safety, and the single-threaded game is unaffected. No attacker input is needed; the damage lasts if the owner publishes the key without a sign-and-verify check, which the API does not perform.

Fix: Keep the four arrays in per-call storage.

### Reproducing

```sh
sh sign-33/reproduce_concurrent_keygen.sh
NGCC_LONG=1 sh sign-33/reproduce_concurrent_keygen.sh
```

The script checks the buffers in all six trees, builds reference VDOO-128 with the CMake flags and a serialised DRBG, runs ten rounds of three simultaneous key generations and forges under each zero-tail key. Controls are serial calls, a thread-local copy, and the forgery under an honest key and on a changed message. It takes about 35 seconds; `NGCC_LONG=1` adds VDOO-256 (2.5 minutes in all).

## sign-33-11: Honest signatures avoid the diagonal layer's secret hyperplanes, so the EUF-CMA proof's signing simulation does not hold

Severity: Medium
Status: Proof gap
Layer: Design
Affected: VDOO-128, -256 and -512 specification and proof; reference and optimized implementations
Discovery: Moderate
Exploitation: Honest signatures are at statistical distance at least 0.577 (VDOO-128) and 0.038 (VDOO-256, -512) from the simulated ones; bias measured with the signer's key; no forgery or key recovery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #168](https://github.com/ngcc-dev/ngcc-harness/issues/168)
Follow-up source: [GitHub issue #388](https://github.com/ngcc-dev/ngcc-harness/issues/388)

Each diagonal polynomial contains its variable x_k only in A_k(x)·x_k, where A_k = Σ_{i<k} α_{i,k} x_i is a secret linear form (§4.3, physical p. 7). When Algorithm 2 line 4 (p. 8) meets A_k = 0, the equation has q solutions or none; `solve_diagonal_eq` picks x_k at random or fails (`vdoo_sign.c:42–56`), and the signer redraws the vinegar and then the salt (`:177–196`, `:274–289`); §4.5 (p. 8) redraws the salt. Either way a preimage y is output with weight q^−z(y), where z(y) counts the A_k(y) that vanish. Among signatures Pr[A_k = 0] is 1/241 at q = 16 and 1/65281 at q = 256, not 1/q. Since y = T·s, each A_k(T·s) is a secret linear form of the signature.

The main security claim (§5.7, p. 19) simulates signing by sampling a uniform s and programming the hash to P(s); its bound has no term for the real-versus-simulated distance. A uniform s meets some A_k = 0 with probability 0.644 at VDOO-128 (d = 16) and 0.038 at VDOO-256/-512 (d = 10), an honest signature with at most 0.067 and 0.00016. The simulation fails after one VDOO-128 signing query.

Through the API, A_k(T·s) = 0 held in 22 of 4,800 signature–equation pairs at VDOO-128 and 0 of 3,000 at VDOO-256, against 305 and 13 for uniform s and 270 and 11 for another key's forms. Every signature verified.

The forms are hidden, and learning one is a noisy hidden-hyperplane problem with no known efficient solver: the reduction is incomplete, but no EUF-CMA attack follows.

Extended on 2026-12-24: Section 5.7's *Main security claim* (physical p. 19) copies an unconditional EUF-CMA bound while citing MAYO's Theorem 6 (`[10]`, [ePrint 2021/1144](https://eprint.iacr.org/2021/1144)), which assumes `Q_s·B < 1` and carries the factor `(1 − Q_s·B)^−1` for a bound `B` on the signing restarting probability. In VDOO, under the uniform model, a single diagonal-layer attempt (`solve_diagonal_eq`, `vdoo_sign.c:42–46` across all six trees; §7.4, physical p. 22) already hits the `A_k = 0, B_k ≠ t_k` retry branch with probability `1 − ((q^2 − q + 1)/q^2)^d ≈ 0.619431` at VDOO-128 (`q = 16, d = 16`) and `0.038236` at VDOO-256/-512 (`q = 256, d = 10`). Because VDOO's signer retries up to 100 vinegar attempts and up to 100 salts per signing query (`vdoo_sign.c:177–196, 274–289`), those per-attempt rates are not per-signing-query failure probabilities and do not establish a query cutoff by plugging directly into MAYO's `Q_s·B < 1` condition; rather, they show that §5.7 cannot import MAYO Theorem 6 verbatim without a VDOO-specific reduction covering its multi-attempt retry loop and resulting signature bias. No forgery or key recovery follows.

Fix: Bound the real-versus-simulated distance in the proof, or sign so that signatures are provably close to uniform preimages.

### Reproducing

```sh
sh sign-33/reproduce_diagonal_bias.sh
NGCC_LONG=1 sh sign-33/reproduce_diagonal_bias.sh
```

The script checks the retry code in all six trees and the §4.5 and §5.7 text, builds reference VDOO-128 with the CMake flags, signs 300 messages and counts zeros of the secret forms against uniform s and another key's forms; every signature must verify. It takes 40 seconds; `NGCC_LONG=1` signs 1,000 and adds VDOO-256 (about 4 minutes).

## sign-33-12: Key generation leaves F∘T in a static buffer, and the compiler removes its wipes of S and T

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: VDOO-128, -256 and -512, reference and optimized implementations; residue run for reference VDOO-128
Discovery: Trivial
Exploitation: A party that can later read the key-generating process's memory obtains F∘T, which with the public key gives S and shows the layer structure; no disclosure channel is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #170](https://github.com/ngcc-dev/ngcc-harness/issues/170)

Section 7.3 states that "once the public key is assembled, the transient factors S and T are zeroized" (physical p. 22). `apply_T_to_F` builds F∘T in the function-static `A_prime_tri` and copies it to `FT` (`vdoo_keypair.c:311–314` reference, `:309–312` optimized). `FT`, `tmp` and `A_prime` are cleared afterwards; `A_prime_tri` is cleared only before its next use. `generate_private_key` and `generate_keypair` clear their stack copies of S⁻¹, T⁻¹, S and T with `memset` just before returning (`:285–286,368–369`; `:283–284,351–352`). These are dead stores. GCC 15.2 at `-O2` (CMake and harness flags) and `-O3` (optimized flags), and Clang 21 at `-O2`, emit the same `.text` with and without the four lines; at `-O0` it differs.

After one `sig_keygen` in reference VDOO-128, all 330,855 bytes of `A_prime_tri` equalled S⁻¹∘P computed from the returned key pair, that is F∘T, and remained after the caller cleared its secret key. With the public key, F∘T determines S by linear algebra. Its polynomials keep the layer ranks (polar-form rank 68 to 98, against 132 to 136 for the public polynomials), which S exists to hide; recovering a signing key from it was not attempted. A copy that clears `A_prime_tri` after the copy left no residue and gave the same public key.

The residue stays until the next key generation in the process. Reading it needs a core dump, swap or another memory disclosure; a network attacker gains nothing.

Fix: Clear `A_prime_tri` after use, and wipe S, T, S⁻¹, T⁻¹ and the L and U factors with a clear the compiler cannot remove.

### Reproducing

```sh
sh sign-33/reproduce_keygen_residue.sh
```

The script checks the cited lines in all six trees and the §7.3 text, builds reference VDOO-128 with the CMake flags and compares the static buffer after `sig_keygen` with S⁻¹∘P, with a buffer-clearing copy as the control. It then compiles `vdoo_keypair.c` with and without the four wipes and compares the code at `-O2` and, as a control, at `-O0`. It takes about 10 seconds.

## sign-33-13: `hash_msg` discards `pseudoXOF` allocation failures, letting memory-limited signers and verifiers accept cross-message forgeries on long messages

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All 6 VDOO trees (vdoo_128, vdoo_256 and vdoo_512, Reference_Implementation and Optimzed_Implementation)
Discovery: Moderate
Exploitation: Under a memory limit (RLIMIT_AS) where SIG_AlgorithmInstance.c's message buffer succeeds while contest helper auxfunc.c:pseudoXOF's attacker-sized copy (m_len + 4 bytes) fails, sig_sign returns 0 signing an all-zero digest and a similarly memory-limited sig_verify accepts that signature for any other long message (demonstrated with zero fault injection on 128 MiB messages); single-side failure never breaks an unfaulted counterparty via SIG_AlgorithmInstance.h, and severity is capped at Medium because every silently ignored allocation is inside auxfunc.c
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; single-side negative controls, wrapper malloc check and zero-injection RLIMIT_AS reproduction across all 6 trees by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #343](https://github.com/ngcc-dev/ngcc-harness/issues/343)

In all six VDOO trees, `hash_msg` (`utils.c:13–17`) returns `void` and discards the status of the contest helper `pseudoXOF` (`auxfunc.c:482–530`). On allocation failure at either `cascade_msg_ct = malloc((msg_len_bits + 7) / 8 + 4)` (`auxfunc.c:486`) or `K = malloc((output_len_bits + 255) / 8)` (`:493`), `pseudoXOF` returns `MEMORY_ALLOCATION_FAILED` without writing `output`. Both `crypto_sign` (`api.c:24–25`) and `crypto_sign_open` (`api.c:45–46`) zero-initialize `unsigned char digest[HASH_LEN] = {0}` immediately before calling `hash_msg`, so a failed outer `pseudoXOF` leaves `digest` all-zero and proceeds into `vdoo_sign` (`vdoo_sign.c:263–301`, inner `hash_msg` at `:281`) or `vdoo_verify` (`vdoo_verif.c:82–101`, inner `hash_msg` at `:92`) without signaling an error.

Under the ignored-allocation-failure policy: (1) every silently ignored allocation sits exclusively inside the contest helper `auxfunc.c:pseudoXOF` — VDOO's own `SIG_AlgorithmInstance.c:45–47,73–75` checks both `malloc` calls and returns `-1` cleanly, and `vdoo_keypair.c` allocates nothing — strictly capping severity at Medium; (2) the outer `hash_msg` passes the raw message to `pseudoXOF`, making `auxfunc.c:486` attacker-sized (`m_len + 4` bytes, correcting the issue's fixed-size note, while `K` at `:493` is fixed 63 B), whereas the inner `hash_msg` hashes the 48-byte `digest || salt` with fixed sizes (52 B at `:486` and 66, 126 or 226 B at `:493` at VDOO-128, -256 and -512); and (3) unlike `sign-09-5` and `sign-05-8`, a single-side failure alone never breaks an unfaulted counterparty through `SIG_AlgorithmInstance.h` (signer-only outer OOM signs `0^32`, which an unfaulted verifier rejects `-1`; verifier-only outer OOM checks `0^32`, which rejects `-1` an honest signature; and inner OOM through `sig_verify` is preceded by outer `hash_msg`, clobbering the stack frame). Cross-message forgery through `SIG_AlgorithmInstance.h` requires both endpoints to fail outer `pseudoXOF`, which triggers deterministically with zero fault injection under `RLIMIT_AS` on attacker-chosen long messages whenever `m` plus `SIG_AlgorithmInstance.c`'s `sm` copy fit while `pseudoXOF`'s `m_len + 4` copy does not. Separately, direct internal callers of `vdoo_verify` (`vdoo_verif.c:82–101`) leave `unsigned char correct[VDOO_M_BYTE]` uninitialized on the stack (`:85`), retaining the previous message's `correct` target across back-to-back calls on an inner 52-byte OOM.

Across all 6 of 6 trees (reference `-O2` and optimized `-O3 -mavx2` `vdoo_128`, `vdoo_256` and `vdoo_512`) with `-Wl,--wrap=malloc` and 40-byte distinct messages `m1`, `m2`:
- Failing `SIG_AlgorithmInstance.c`'s `sm` allocation (125, 356 and 511 B) returned `-1` cleanly in both `sig_sign` and `sig_verify`.
- Failing only outer `pseudoXOF` (44 B) in `sig_sign(m1)` returned `0`, while an unfaulted `sig_verify` returned `-1` on both `m1` and `m2`; failing only outer `pseudoXOF` in `sig_verify` returned `-1` on an honest signature for both `m1` and `m2`.
- Failing outer `pseudoXOF` on both sides (either the 44-byte `cascade_msg_ct` or the 63-byte `K`) made `sig_verify` accept (`0`) `m1`'s signature on `m2`.
- Failing inner `pseudoXOF` (52 B) after an honest `sig_verify(m1)` returned `-1` through `sig_verify(m2)`, whereas back-to-back direct internal `vdoo_verify` calls retained stale `correct` and returned `0` on `m2`'s digest (versus `-1` unfaulted).

In a separate zero-injection binary (no linker wrappers) on 128 MiB distinct messages `m1` (`0x41`-filled) and `m2` (`0x42`-filled) for both reference and optimized `vdoo_128`, a child process capped with `RLIMIT_AS = vsize + 192 MiB` ran `sig_sign(m1)` and returned `0`; the unlimited parent's `sig_verify` rejected that signature on both `m1` and `m2` (`-1`), while a fresh `RLIMIT_AS`-bounded child's `sig_verify(m2)` accepted (`0`) and rejected a 1-bit-flipped signature (`-1`). An honest unlimited 128 MiB signature on `m1` verified unlimited (`0`), rejected `m2` (`-1`), and rejected `m1` under the `RLIMIT_AS`-bounded verifier (`-1`).

Fix: Make `hash_msg` return `pseudoXOF`'s status (or replace `pseudoXOF` with an allocation-free incremental SM3-KDF streaming over the message), check it in `crypto_sign`, `crypto_sign_open`, `vdoo_sign` and `vdoo_verify`, initialize `correct`, and fail closed on any error.

### Reproducing

```sh
sh sign-33/reproduce_hash_msg_oom.sh
NGCC_LONG=1 sh sign-33/reproduce_hash_msg_oom.sh
```

The script checks the cited lines across all six VDOO trees, runs the wrapped-`malloc` controls and dual-OOM forgery across all six trees (reusing the optimized tree's byte-identical key pair for reference `vdoo_256` and `vdoo_512` in default mode; `NGCC_LONG=1` also runs reference `vdoo_256` and `vdoo_512` `sig_keygen` and verifies byte-identity), and runs the zero-injection 128 MiB `RLIMIT_AS` reproduction on reference and optimized `vdoo_128` (~16 seconds).

## sign-33-14: Optimized key generation indexes the 8-KiB `__gf256_mul` table with secret `T` and `F ∘ T` entries

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All three Optimized VDOO trees (Implementation/Optimzed_Implementation/vdoo_{128,256,512}) during sig_keygen; Reference_Implementation trees use bitsliced blas_u32.h with 0 table lookups and are not affected
Discovery: Trivial
Exploitation: Local co-resident cache observation of the 8-KiB __gf256_mul lookup table (>= 128 64-byte cache lines, alignment-dependent; 512 B >= 8 lines via __gf16_mul alias at vdoo_128) indexed directly by secret T and F o T elements during sig_keygen (1,975,540 excess Memcheck errors in Optimized over Reference vdoo_128 sig_keygen, with Optimized hitting blas_avx2.h:120 via vdoo_keypair.c:304,306,322 vs 0 blas_avx2.h hits in Reference), directly contradicting sign-33-spec.pdf §7.1 (physical p. 21); confirmed via disassembly and Valgrind Memcheck taint under GCC and Clang, with no wall-clock timing/cache measurement or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #486](https://github.com/ngcc-dev/ngcc-harness/issues/486)

`sign-33-spec.pdf` §7.1 (physical p. 21) explicitly claims that VDOO's tower-field representation "naturally supports efficient constant-time arithmetic and SIMD-friendly vectorized implementations without requiring large lookup tables" for both `F_16` and `F_256` key generation, signing, and verification. In reality, all three optimized trees (`Implementation/Optimzed_Implementation/vdoo_{128,256,512}`) share byte-identical `blas.h`, `blas_avx2.h`, `blas_sse.h`, `gf16.c`, `parallel_matrix_op.c`, and `vdoo_keypair.c`, in which `blas.h:15,18,23` unconditionally maps `gf16v_madd` and `gf256v_madd` to `gf16v_madd_avx2` (`blas_avx2.h:120`) and `gf256v_madd_avx2` (`blas_avx2.h:170`). Both load a 32-byte row from `__gf16_mul + 32*b` or `__gf256_mul + 32*b`, where `gf16.c:345` aliases `__gf16_mul = __gf256_mul` and `nm -S gf16.o` confirms `__gf256_mul` is `0x2000` bytes (`8,192` B, spanning `>= 128` 64-byte cache lines depending on alignment since `gf16.c:63` declares `__attribute__((aligned(32)))`; the `512`-byte prefix accessed by 4-bit indices at `vdoo_128` spans `>= 8` cache lines). As a scope correction to issue `#486`, `gf16v_madd_sse` and `gf256v_madd_sse` (`blas_sse.h:178,209`) contain the same secret-indexed loads (`:180–181,:211–212`) but are uncalled in shipped AVX2 builds (`blas.h` dispatches exclusively to `*_avx2`; only `linearmap_8x8_accu_sse` is reached for `< 32`-byte tails with already-loaded registers).

During `sig_keygen` (`generate_public_key` -> `apply_T_to_F` at `vdoo_keypair.c:304,306` and `apply_S_to_FT` at `:322`), `batch_trimat_madd`, `batch_matTr_madd`, and `batch_S_FT_madd` (`parallel_matrix_op.c`) pass secret entries of the transient affine map `T` and intermediate `F ∘ T` directly as the scalar index `b`. Separate full-matrix compilation sweeps across GCC 15.2 (`-O2`, shipped CMake `-O3 -march=x86-64 -mavx2 -mtune=native -flto -fomit-frame-pointer` with and without `-flto`, and `-Os`) and Clang 21.1.8 (`-O2`/`-O3`/`-Os -mavx2`) confirmed that the indexed vector loads remain active across every configuration, producing `10`–`34` relocations to `__gf{16,256}_mul` and indexed `vmovdqa`/`vmovdqu` loads in `parallel_matrix_op.o` (`0` calls to `gf{16,256}v_madd_sse`).

Valgrind 3.26.0 Memcheck taint confirms the secret-indexed loads across all three optimized levels while Reference controls (`blas_u32.h`) remain clean:
- **Isolated batch operators (GCC `-O3 -mavx2` and Clang 21.1.8 `-O3 -mavx2`, identical counts)**: `0` errors on untainted clean controls across `vdoo_{128,256,512}`, versus `280` / `380` / `780` errors on `batch_S_FT_madd` (4 monomials of tainted secret `FT`), `144` errors on `batch_trimat_madd` (tainted secret `T`), and `32` errors on `batch_matTr_madd` (tainted secret `T`) at `blas_avx2.h:120` (`vdoo_128`) and `blas_avx2.h:170` (`vdoo_256`, `vdoo_512`). Isolated Reference `vdoo_128` and `vdoo_256` controls reported `0` clean and `0` tainted errors.
- **Full `apply_T_to_F` (`vdoo_128` Optimized, separate audit run)**: `0` clean errors versus `1,313,830` errors (`2` contexts) when tainting secret `T`.
- **End-to-end public-API `sig_keygen` (`vdoo_128`, GCC, wrapping `get_randombytes`)**: both Optimized and Reference reported `0` clean errors; under tainted randomness, the standalone witness recorded `1,975,983` tainted Memcheck errors (`11` contexts, hitting `blas_avx2.h:120` via `vdoo_keypair.c:304,306,322`) in Optimized versus `443` tainted errors (`8` contexts, `0` `blas_avx2.h` hits) in Reference—an excess of `1,975,540` total Memcheck errors in Optimized over Reference (a separate audit build recorded `1,975,954` Opt vs `414` Ref, yielding the same `1,975,540` excess). Because `eot − ert` is the difference in total Memcheck error counts rather than a direct per-context tally of `blas_avx2.h:120` loads assuming identical residual error sets, it is reported as excess Memcheck errors in Optimized over Reference alongside the confirmed `blas_avx2.h:120` (`vdoo_keypair.c:304,306,322`) hits in Optimized and `0` `blas_avx2.h` hits in Reference.

This finding is distinct from `sign-33-5` (signing-path `vdoo_sign.c` zero-skip branches and variable-time Gaussian elimination) and independent of `sign-33-1` (uninitialized RNG). Because no wall-clock timing/cache measurement or key recovery was demonstrated and remediation is local (computing the 32-byte `vpshufb` multiplication table in registers from the tower-field representation or using `blas_u32.h`/`blas_u64.h` already shipped in the tree, with zero KAT or format changes), severity is Low.

Fix: Replace the `__gf16_mul`/`__gf256_mul` memory-indexed loads in `blas_avx2.h` (and `blas_sse.h`) with in-register constant-time multiplication-table generation (`gf16v_generate_multab` / tower-field SIMD operations) or constant-time bitsliced multiplication from `blas_u32.h`/`blas_u64.h`.

### Reproducing

```sh
sh sign-33/reproduce_opt_gf256_table_leak.sh
```

The standalone witness audits all six VDOO trees in source (confirming `blas.h` dispatches to `blas_avx2.h:120,170` and leaves `blas_sse.h` madd helpers uncalled, while Reference uses `blas_u32.h`), verifies `vdoo_128` `__gf256_mul` size (`0x2000` B, `>= 128` 64-byte cache lines; `512` B `>= 8` lines at `vdoo_128`) and `parallel_matrix_op.o` relocations at shipped CMake `-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer` under `$CC` (and native host AVX2 Clang when available, plus `$CC -flto` symbol retention), runs isolated Valgrind Memcheck taint on `batch_S_FT_madd`/`batch_trimat_madd`/`batch_matTr_madd` across Optimized `vdoo_{128,256,512}` (`$CC` and optional Clang) vs Reference `vdoo_{128,256}` `blas_u32.h` controls, and runs `$CC` end-to-end public-API `vdoo_128` `sig_keygen` (asserting `0` clean errors, `blas_avx2.h:120` via `vdoo_keypair.c:304,306,322` in Opt, `0` `blas_avx2.h` hits in Ref, and `1,975,540` excess Memcheck errors `Opt - Ref`). The additional `-O2`/`-Os` compiler-flag matrix and standalone full `apply_T_to_F` Valgrind run (`1,313,830` errors) were established in separate full-matrix audit runs.
