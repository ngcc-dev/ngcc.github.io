<!-- synchronized report: sign-12/report.md -->
Candidate: Galas
Family: Symmetric (MPC/VOLE-in-the-Head)
Archive: [Galas Signature.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Galas%20Signature.zip) (SHA-256: `98d57af868fa10d74b2c0656e565aa14a42ff902646d6fc440ffb7355b75342c`)

## sign-12-1: Publicly reproducible signing keys

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all submitted parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The signing wrapper constructs a private DRNG but does not seed it from the API-provided `drng_algorithm`. Unless a non-API test helper is called, it initializes that generator with 32 zero bytes.

Independent fresh-process tests against Galas-160F generated identical public and secret keys in separate processes. The same implementation pattern is shared by the submitted Galas instances.

An attacker recovers the signing key by running the public key-generation implementation from its initial state. The advertised hard relation is irrelevant because the victim and attacker deterministically generate the same secret key.

Key generation must obtain its seed exclusively from the initialized API DRNG and must not provide a zero-seed production default.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C sign-12
tools/ngcc_attack keygen-determinism sign-12/lib/libGalas-160S.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## sign-12-2: 32-bit message-length truncation enables long-message forgeries

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All eight reference variants on platforms with 32-bit unsigned; runtime confirmation on Galas-160F and Galas-256F
Discovery: Trivial
Exploitation: One signing query and a 64-bit process able to reserve a 4 GiB virtual mapping
Credit: pq-CUC
Date: 2026-09-30
Original source: [pq-CUC's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7GPLR732HEXNMYOT37KSQDVDVHIRR2GH/)

Galas claims EUF-CMA security (§1.1 and §9.1). The reference API accepts a
64-bit byte count, but both signing and verification cast `m_len_bytes` to
32-bit `unsigned` before hashing (`ngcc/SIG_AlgorithmInstance.c:291,413`).
The helper itself takes an `unsigned msg_len` and passes only that many bytes
to H2 (`galas/sign_helpers.c:8-15`). These files are byte-identical across all
eight reference variants.

Consequently, a signature requested on any short message `M` also verifies on
the distinct message `M || X`, where `|X| = 2^32` bytes: both lengths reduce
to `|M|` inside the message hash. This is a one-query fresh-message forgery,
not only a large-input correctness failure. It is also within the call's
required message range of up to `2^63` bits
([Submission Requirements](https://www.niccs.org.cn/niccs/Notice/lDop1mav.pdf)
§2(2)).
The submitted optimized implementation was not assessed.

### Proposed fixes

The original post proposes hashing the entire message with its full 64-bit
length, or explicitly rejecting lengths the implementation cannot process,
and adding tests across the `2^32`-byte boundary. This section records the
proposal without evaluating it.

### Reproducing

```sh
make -C sign-12 reproduce-long-message
```

The witness signs 38 bytes and reserves, without physically allocating, a
`2^32 + 38`-byte anonymous mapping with the same prefix. Galas-160F and
Galas-256F accept the original signature for the long message and continue to
accept after its last byte changes; changing the first byte is rejected. The
two runs use about 6 MiB and 13 MiB peak resident memory, respectively.

## sign-12-3: Same-key S/F signatures recover the Galas secret key

Severity: Low
Status: Confirmed
Layer: Design
Affected: Galas-160/256/384/512 S/F pairs when the same key signs the same message in both profiles
Discovery: Moderate
Exploitation: Outside single-profile EUF-CMA: usually one same-message S/F pair under a shared key; exact secret-key recovery and fresh-message forgery
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-10-01
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XCHA74UPEQCVJTWA5QLLLPWK72W4SCT6/) and [pinned attack package](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/d0db6e0e0a28ef7ef41fe5dd826aa17ff743bcba/Galas)

Galas defines S and F profiles at each security level over the same public
relation and key format. Key generation depends only on `lambda` (Algorithm
19, p. 26), and the deterministic seed derivation has no profile tag (§4.2.1,
Table 5). The source likewise hashes `sk_key || mu`, with no profile identifier
(`ngcc/SIG_AlgorithmInstance.c:174–183,293–310`). Thus a same-key,
same-message S/F signature pair commits to the same VOLE randomness under two
different opening patterns.

For a geometrically suitable pair, combining the complementary openings
exposes the missing VOLE information and recovers the exact Galas secret key.
Failure is public and another common message can be queried; the reported
Galas-160 sweep succeeded on 509 of 512 pairs. Our minimal replay recovers the
key and creates a fresh signature accepted by the package's specification-oracle
F verifier; wrong-message, wrong-key and mutated-signature controls reject.
The package separately records validation against the submitted implementations
for all four S/F pairs.

This is conditional on composing two profiles with the same key and message;
separately typed keys for each profile are unaffected. Galas makes that mistake
plausible because key generation and the key format are shared by security
level, deterministic signing is the only mode, and the derivation has no
profile separation. It nevertheless lies outside the isolated single-profile
EUF-CMA experiment and no joint-security claim was found. The record is
therefore a Low cross-profile key-separation hardening finding, not a break of
either profile in isolation. Cross-context key reuse is treated more generally
by Patton and Shrimpton, [*Security in the Presence of Key Reuse*](https://eprint.iacr.org/2019/519).

### Reproducing

```sh
sh sign-12/reproduce_cross_variant_key_recovery.sh
```

The wrapper downloads an archive pinned by commit and SHA-256 and builds its
minimal Galas-160 specification-oracle reproducer, including the package's
documented helper repairs. It requires exact key recovery, an accepted
fresh-message forgery, and rejecting controls. It does not rerun the package's
separate all-level submitted-implementation validation.

## sign-12-4: Key generation resets the external DRBG as a seed expander

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight Galas reference implementations
Discovery: Trivial
Exploitation: Deterministic key generation depends on the particular external RBG stream; the stronger default-zero-seed failure is recorded separately
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

`sig_keygen` creates a local `DRNG_ctx`, resets it from the selected seed, and draws the secret key material from that stream (`ngcc/SIG_AlgorithmInstance.c:61–83`). This uses the external RBG as a deterministic seed expander: changing the RBG changes the key pair derived from the same seed. The issue is distinct from the implementation's use of a zero default seed.

The submitted `drng.c` fixes one working mapping, so this note records a Low deterministic-key/interoperability dependency rather than another key-recovery result. Key derivation should use a specified XOF.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id sign-12-4
```

## sign-12-5: Field arithmetic branches on bits and zero bytes of secret-key-derived values

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All eight reference implementations (bit-serial arithmetic and zero tests) and all eight optimized implementations (byte-wise zero tests only)
Discovery: Trivial
Exploitation: Local branch trace of secret field elements in key generation and in every signing call; in the optimized trees, only the number of leading zero bytes of each tested value; not measured, no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; optimized-tree zero tests by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-11-15
Follow-up source: [GitHub issue #163](https://github.com/ngcc-dev/ngcc-harness/issues/163)

The reference GF(2^n) code is bit-serial and skips work on zero bits. `gf_mul` continues past each zero bit of its second operand, `gf_sqr` flips an output bit only when the input bit is set, `gf_reduce_wide` skips zero bits of the product, and `gf_inv` returns early on zero (`galas/gf2n.c:84–102,104–136,147–149`). The file is identical in all eight reference trees.

`galas_owf_eval` uses these functions on the secret key `k` and on the S-box inputs derived from it (`galas/owf.c:56,61,98–100,114`). It runs in key generation and again in every `sig_sign`, which evaluates the one-way function to rebuild the witness (`ngcc/SIG_AlgorithmInstance.c:79–88,282`). The branch pattern of each call is therefore a function of secret bits, fixed per key. The code was not compiled or timed for this entry and no recovery was attempted.

Extended on 2026-12-11: the optimized implementation multiplies with carry-less instructions, but its zero test `bytes_is_zero` returns at the first nonzero byte (`galas_qs_gadgets.hpp:68–72`). Witness generation, which every `faest_sign` runs (`faest.inc:34`; `faest_keys.inc:165,184–186`), applies it to the three wide S-box inputs and z (`galas_qs_gadgets.hpp:303–304,321`), to each inversion input (`:113`) and to each norm input (`:236,251`). Built with the meson options and run under Valgrind with only k marked secret, one key unpacking executed 28 (Galas-160S) and 25 (Galas-256F) secret-dependent branches in `bytes_is_zero`. No other branch depended on k except the check of the two key bits that every valid key fixes. For a random key each test almost always stops at the first byte, but the pattern is fixed per key. The eight optimized trees are identical.

Constant-time fix (easy, hence Low): apply each operand bit as a mask, OR-reduce all bytes in the zero tests, and drop the zero shortcut in inversion, since 0^(2^n−2) = 0.

### Reproducing

```sh
d=sign-12/Implementations/Reference_Implementation/Galas-256F
sed -n '104,134p' "$d/galas/gf2n.c"; grep -n 'gf_mul\|gf_sqr\|gf_inv' "$d/galas/owf.c"
sh sign-12/reproduce_opt_zero_tests.sh
```

The first two lines are a source witness for the reference trees. The script checks the cited lines in all eight optimized trees and unpacks a Galas-160S and a Galas-256F key under Valgrind with k marked undefined; the unmarked run is the control. It takes about 40 seconds, and `NGCC_LONG=1` covers all eight sets.

## sign-12-6: Optimized Galas-512 signing and verification overflow the default stack in Clang builds

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Galas-512F and Galas-512S optimized implementation built with Clang 21.1; the tested GCC 15.2 build and the reference implementation are not affected; other compiler versions were not tested
Discovery: Trivial
Exploitation: The first Galas-512F or Galas-512S signing or verification in a process dies with SIGSEGV under the default 8 MiB stack limit; no memory corruption or disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-04
Original source: [GitHub issue #66](https://github.com/ngcc-dev/ngcc-harness/issues/66)

The optimized implementation keeps the Frobenius images of each Gala map in a function-local static `n × n` table of field elements. `gala_map_coeffs_frob` initialises it from a lambda that builds a local `std::array` and returns it by value (`galas_qs_gadgets.hpp:412–427`). At `n = 512` that array is 512 · 512 · 64 bytes = 16 MiB. `owf_constraints` requests the three tables (`owf_proof.inc:787–789`) in both signing and verification (`faest.inc:133,292`). The eight optimized directories are identical. The tree has no NGCC `sig_*` wrapper; its entry points are the C++ templates `faest_sign` and `faest_verify`.

Built by Clang 21.1 with the `meson.build` options (`-O3 -std=c++23 -flto -march=x86-64 -mavx2 -maes -mpclmul -mtune=native -fomit-frame-pointer`), each Galas-512 initialiser reserves 16,777,240 bytes of stack. Under an 8 MiB stack limit, Galas-512F and Galas-512S signing died with SIGSEGV in the first initialiser. So did a fresh process verifying an honest Galas-512F signature. With a 32 MiB limit, both sets signed, verified, and rejected a modified signature. GCC 15.2 with the same options reserved no frame of 1 MiB or more, and its Galas-512F and Galas-512S builds ran under 8 MiB. The Galas-384 initialisers take 7,077,952 bytes under Clang and also ran under 8 MiB, as did the reference Galas-512F and Galas-512S.

The table holds public constants and the overrun ends in a fault, hence Low.

Fix: Build the table in place, for example in heap storage allocated on first use, instead of returning it by value.

### Reproducing

```sh
sh sign-12/reproduce_opt_stack_frame.sh
```

The script checks the cited lines, builds the optimized tree with an x86-64 Clang and the meson options, and requires a 16 MiB frame in each Galas-512 initialiser. Under 8 MiB, signing at both sets and verification at Galas-512F must die with SIGSEGV, while Galas-512F at 64 MiB and Galas-256F at 8 MiB must pass. It takes about 75 seconds. `NGCC_LONG=1` adds the Galas-512S control and a GCC build.

## sign-12-7: Unsynchronised lazy QuickSilver tables let overlapping first signing calls publish a second opening that gives the secret key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All eight Galas parameter sets, reference implementation (byte-identical `galas/qs_proof_ref.c`); run for Galas-160F. The optimized tree has no such tables.
Discovery: Moderate
Exploitation: When the first two signing calls of a process overlap, the process occasionally returns, with status 0, a signature that differs from the deterministic one; with the deterministic signature on the same message it gives the secret key. Overlapping first calls also leave many processes failing every signature or rejecting every honest signature
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; key recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #149](https://github.com/ngcc-dev/ngcc-harness/issues/149)

`ensure_cache` builds the QuickSilver constant tables on first use (`galas/qs_proof_ref.c:112–169`). A caller that finds `ready` clear allocates zeroed tables, stores their pointers in the shared slot (`:89`, `:127–131`), fills each row by squaring the previous one through that slot, and sets `ready` only at the end (`:169`). Signing and verification both call it (`:669`, `:699`), and nothing locks it. When two first calls overlap, the later caller swaps in zeroed tables while the earlier one is still filling them, and rows derived from zero rows remain for the life of the process. The binary-field contexts are built the same way: `bf_ctx_64` and the `LAZY(N)` constructors clear or initialise a file-scope context and set its ready flag only afterwards, with no lock (`galas/bf.c:18–41`); they always write the same values, but a caller can read a context that another is still filling.

Galas signing is deterministic: the VOLE root key comes from sk and the message (`ngcc/SIG_AlgorithmInstance.c:297`), and the commitment does not use these tables. With corrupted tables, `galas_qs_prove` usually fails (`:345–350`) but sometimes returns a different proof, hence a different challenge and a second BAVC opening of the same commitment (`:362–366`). Where the two challenges differ, the verifier views satisfy q₁ ⊕ q₂ = u, so the published d = w ⊕ u gives the witness w, which begins with the key.

With the Makefile flags (GCC 15.2, `-O2`) and the ICCS DRBG serialised, two threads made the first calls in fresh Galas-160F processes. Of 1,780 signing processes, 126 failed and 125 kept failing; 3 returned differing status-0 signatures, and every one tried gave the exact key, which signed a new message that verified. Of 220 verifier processes, 48 rejected the honest signatures and kept rejecting them; none accepted a signature on another message. Serial first calls gave the deterministic signatures and accepted every honest one.

The ICCS API does not promise thread safety, and the single-threaded security game is unaffected. The attacker needs the differing signature and the deterministic signature on the same message, which any unaffected process returns.

Fix: Build the QuickSilver tables and the field contexts (`galas/bf.c:18–41`) once before any concurrent use, for example with `pthread_once` or as compile-time constants, and publish them only when complete.

### Reproducing

```sh
sh sign-12/reproduce_cold_start_race.sh
NGCC_LONG=1 sh sign-12/reproduce_cold_start_race.sh
```

The witness checks the cited lines in all eight trees, builds Galas-160F with the Makefile flags, and counts raced verifiers that keep rejecting honest signatures. It then repeats signing races, with serial controls, until a differing status-0 signature appears, recovers the key from it and signs a new message. Here one appeared within 60 to 1,200 processes. The default run stops after 120 seconds of races (about 2.5 minutes in all) and, if no differing signature appeared, confirms only the lasting table corruption; `NGCC_LONG=1` searches up to 30 minutes and requires the key recovery.

## sign-12-8: Key generation fixes two key bits, so exhaustive search needs only 2^(λ−2) Gala evaluations

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Galas-256S/F, -384S/F and -512S/F, specification and both implementations; Galas-160S/F remain above their 128-bit claim
Discovery: Trivial
Exploitation: Signing-key recovery from the public key by exhaustive search over 2^254, 2^382 or 2^510 keys, one Gala evaluation each; the search was not run
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #177](https://github.com/ngcc-dev/ngcc-harness/issues/177)

KeyGen draws k from F_{2^λ} and sets its first two serialized bits to 1 (Algorithm 19 line 2, physical p. 29; the Good predicate, §5.1.4, p. 16). The QuickSilver relation enforces this through constraint C1, k[0]·k[1] + 1 = 0 (§5.3.3, p. 19), so no other key signs. The reference generator rejects other draws (`ngcc/SIG_AlgorithmInstance.c:83–85`), and the optimized witness generation refuses them (`faest_keys.inc:121–125`), in all sixteen trees. The other clauses of Good remove only a negligible fraction of keys.

A valid key therefore has λ − 2 free bits. The public key pk = x ‖ y, with y = Gala_k(x), lets anyone test a candidate key with one Gala evaluation, and any key that maps x to y signs. Exhaustive search finds a key within 2^254, 2^382 or 2^510 evaluations, and in 2^253, 2^381 or 2^509 on average. That is two bits below the 256-, 384- and 512-bit classical claims (Table 1, p. 5), comparing either worst-case or average costs. It is also two bits below the specification's own exhaustive-search baseline (Table 16, p. 43), counted in evaluations. §9.5 (p. 37), §9.7 (p. 38) and §9.9.3 (p. 41) acknowledge the restriction but do not count it against the nominal λ-bit level. The 160-bit sets, with 2^158 keys, stay above their 128-bit claim.

Across 100 key generations per set, every key had both bits set, while the bits of x and key bits 2–7 varied. At Galas-256F, a key with the two bits cleared and y recomputed was rejected, and a key with bit 2 flipped verified.

Fix: sample k from the whole field and adapt the proof, or widen the 256-, 384- and 512-bit fields by at least two bits.

### Reproducing

```sh
sh sign-12/reproduce_fixed_key_bits.sh
NGCC_LONG=1 sh sign-12/reproduce_fixed_key_bits.sh
```

The script checks the cited lines in all sixteen trees and builds the four "F" reference sets with the Makefile flags. It generates 100 keys per set from distinct seeds, with the bits of x and the other key bits as controls. At Galas-256F it signs and verifies with a key whose two fixed bits are cleared and, as a control, with one whose bit 2 is flipped. It takes about 30 seconds; `NGCC_LONG=1` generates 1,000 keys per set and repeats the signing check at every set.

## sign-12-9: The third challenge reserves no bits for the degree-3 QuickSilver check, so a key-free forgery costs 2^(λ−1.58) hash calls

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Galas-256S/F, -384S/F and -512S/F, specification and both implementations; Galas-160S/F (2^158.42 calls) remain above their 128-bit target
Discovery: Moderate
Exploitation: Fresh-message forgery from the public key, succeeding with probability 3/2^λ per third-challenge hash call: about 2^254.42, 2^382.42 or 2^510.42 calls; the full-size search was not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; the same rule in ReSolveD-alpha was reported by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #175](https://github.com/ngcc-dev/ngcc-harness/issues/175)

The signer hashes chall2, the check value χQS, the proof θ1 ‖ θ2 and a counter into the λ-bit Δ until its last w_grind bits are zero and the opening fits T_open (Algorithm 21, physical p. 30). The other λ − w_grind bits select the opened leaves (Algorithm 18, p. 29); all of Δ is the QuickSilver challenge. The verifier recomputes χQS at Δ and accepts if the hash reproduces Δ (Algorithms 7 and 22, pp. 23 and 31; `qs_proof_ref.c:638–657`, `SIG_AlgorithmInstance.c:449–451`). The constraints have degree 3 (p. 32; `qs_proof_ref.c:16`; optimized `constants.hpp:260`). In all eight sets the decoder reads exactly λ − w_grind bits and the grinding check the other w_grind (`instances.c:6,9`, `challenge.c:19–50`; optimized `parameters.hpp:233`), so no checked bit lies outside Δ.

A prover without the key commits honestly to another key's witness for the victim's x. The verifier's check value is then f(Δ) + θ1Δ + θ2Δ², where the prover knows the cubic f and its leading coefficient E ≠ 0. Choosing θ1, θ2 and the hashed χQS so that the residual is E(Δ + z1)(Δ + z2)(Δ + z3) makes the check hold at three admissible Δ whose openings fit T_open. These values are hashed before the counter (`SIG_AlgorithmInstance.c:211–223`; optimized `faest.inc:169–171`), so each hash call succeeds with probability 3/2^λ, the term stated in §9.7 (p. 38).

The expected cost is 2^254.42, 2^382.42 and 2^510.42 calls, 1.58 bits below the claimed 256-, 384- and 512-bit levels (Table 1, p. 5).

Fix: lengthen chall3 by at least two zero-checked bits outside Δ; raising w_grind within λ bits does not change the per-call probability.

### Reproducing

```sh
sh sign-12/reproduce_chall3_degree.sh
NGCC_LONG=1 sh sign-12/reproduce_chall3_degree.sh
```

The script checks the cited lines in all sixteen trees and counts the chall3 bits. At Galas-160F and -256F it runs the shipped commitment, opening and QuickSilver code: an honest proof is accepted; the prover refuses another key's witness, which is rejected at random Δ; three planted roots are accepted and other admissible Δ are not; with the honest witness, shifting θ1 and θ2 plants only two. A GF(2^14) model enumerates every admissible Δ. It takes about 60 seconds; `NGCC_LONG=1` tests all eight sets in about 11 minutes.

## sign-12-10: A failed hash allocation makes the VOLE root key stack residue, which in some builds gives the secret key from one signature

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Galas reference implementation, all eight sets (identical `galas/xof.c` and `ngcc/SIG_AlgorithmInstance.c`); key recovered at Galas-160F and -160S built with Clang; the optimized C++ trees have the same unchecked call (`hash.hpp:43`), not run
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest hash fails while signing, the call returns a valid signature whose VOLE root key is stack residue; in a Clang build at λ = 160 the residue is a heap chunk size and two constants, so one signature gives the secret key; GCC builds and λ ≥ 256 hold pointers that need about 2^32 or more address-layout guesses; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; independently reported earlier by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; build and address-layout measurements by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #204](https://github.com/ngcc-dev/ngcc-harness/issues/204)
Follow-up source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/RTIH2ZHFETWODD3W4KX3LIYX5YKSWOFA/), posted before this entry was filed

Signing derives (K_root, iv_pre) ← H_seed(k, µ), runs VOLE.Commit(K_root, iv) and publishes d = w ⊕ u, where the witness w begins with the secret key k (Algorithms 20–21, steps 4–8, physical p. 30). `generate_hash` hashes each counter block with the contest `pseudohash` into a local `block[128]` and copies it out without checking the status (`galas/xof.c:59–68`); `pseudohash` returns before writing when one of its allocations fails. The first H3 squeeze is the root key (`ngcc/SIG_AlgorithmInstance.c:297`). The second recomputes the blocks, so iv_pre is correct and the verifier never sees the root key, and `sig_sign` returns 0 (`:384`) with a valid signature. Whoever knows the root key gets u from VOLE.Commit and k = d ⊕ u.

What `block` holds depends on the build. With Clang 21 and the harness flags it held, at λ = 160, the size of glibc's top heap chunk followed by 0x40 and 0x28. A calibration run of the same caller gave that value, and in a fresh process with a new key one faulted signature gave k at 160F and 160S. Without calibration the field is a multiple of 16 normally below 256 KiB, about 2^14 candidates at 19 ms each. At λ ≥ 256, and in GCC builds at every set tested, the residue held heap, code and stack pointers. Over 4,000 processes the executable and heap bases each spanned about 2^32 pages, the heap offset 2^18 and the stack 2^30 positions, so those builds need 2^32 or more commitments unless a pointer leaks.

Every allocation whose failure gives this result is a fixed-size buffer inside the contest helper; Galas's own allocations in `xof.c` crash instead. The candidate's defect is discarding the status and signing with unwritten memory.

Fix: Give `generate_hash`, `generate_prg` and `xof_squeeze` a status, propagate it through H0–H4 and `sig_sign`, clear the signature on failure, and hash into fixed stack buffers without allocating.

### Reproducing

```sh
sh sign-12/reproduce_h3_stale_rootkey.sh
NGCC_LONG=1 sh sign-12/reproduce_h3_stale_rootkey.sh
```

The witness fails the first allocation of H3's first `pseudohash` call. A Clang Galas-160F calibration process prints the root key; a second process with a fresh key and layout must yield k from its faulted signature, and an unfaulted control must not; a GCC build is probed for its pointer residue. About 10 seconds; `NGCC_LONG=1` adds 160S and the 256F and 512F probes (under 2 minutes).
