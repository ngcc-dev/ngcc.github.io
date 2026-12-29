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

## sign-12-11: Delegating Section 9.4 to FAEST v2/FAESTer leaves deterministic Galas without a QROM proof, with vacuous bounds at 2^80 queries for Galas-160 and 160-bit IVs

Severity: High
Status: Proof gap
Layer: Design
Affected: All eight Galas parameter sets in sign-12-spec.pdf §1.1, §4.2.2, §7.2, and §9.2–§9.4 (Galas-{160,256,384,512}{S,F}), claiming ROM and QROM EUF-CMA up to Q_sig <= 2^80
Discovery: Moderate
Exploitation: Proof gap with no concrete below-target forgery or key-recovery attack shown from this gap alone. Normative Galas is strictly deterministic (no randomizer rho), so the cited FAEST v2/FAESTer QROM EUF-CMA proof (which models H_3 as a PRF keyed by fresh rho) does not apply to any parameter set; moreover, substituting Galas's claimed Q_sig = 2^80 budget and fixed n_iv = 160 into the cited FAEST framework makes repaired Lemma 10.52 and Corollary 10.54 vacuous (>1) for Galas-160S/F and makes the pre-IV reprogramming bound vacuous (>1) for all eight sets from Q_sig >= 2^52.3
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (Galas specification/code audit and concrete bound evaluation, applying the FAEST v2/v3 proof analysis from Anthropic's crypto-notes)
Date: 2026-12-22

Galas claims ROM and QROM EUF-CMA security up to `Q_sig <= 2^80` distinct messages per public key across all eight parameter sets `Galas-{160,256,384,512}{S,F}`, with a fixed `n_{iv} = 160`-bit `iv_pre` and `iv` in every instance (`sign-12-spec.pdf`, 51 physical pages, printed = physical − 3; §1.1, phys p. 4 / printed p. 1; Table 1, phys p. 5 / printed p. 2; §4.2.2, phys p. 14 / printed p. 11; Table 9, phys p. 32 / printed p. 29). Sections 9.2 and 9.4 (phys pp. 35–37 / printed pp. 32–34) decline to reprove the VOLEitH/Fiat–Shamir framework and instead delegate EUF-CMA security to FAEST v2 `[BBB+25a]` and FAESTer `[BBB+25b]` (References, phys p. 48 / printed p. 45), giving only a schematic Theorem 1 (phys p. 36 / printed p. 33) with an unexpanded placeholder `Err_{FS/VOLE}(λ, Q_·)`. Applying the FAEST v2/v3 proof audit from [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/faest-v3-security/tex/spec-issues.tex) to Galas's specification and submitted source trees exposes four compounding proof gaps:

1. **Strict determinism invalidates the cited QROM EUF-CMA proof across all eight sets (`I13`; §7.2, phys p. 29 / printed p. 26; Alg. 21 line 4, phys p. 30 / printed p. 27; Table 5, phys p. 13 / printed p. 10)**: Section 7.2 explicitly mandates strictly deterministic signing with no randomizer `ρ` and no randomized mode, and Algorithm 21 line 4 / Table 5 compute `(K_root, iv_pre) <- H_seed(k, µ)` from `(k, µ)` alone. All eight byte-identical `Reference_Implementation` trees follow this rule in `ngcc/SIG_AlgorithmInstance.c:174–183,297` (`hash_r_iv_pre` hashes only `sk_k` and `mu`), and the `Optimized_Implementation` driver `test_sign.cpp:50–51` calls `faest_sign(..., nullptr, 0)`. (The unadapted FAEST benchmark wrapper `Optimized_Implementation/Galas-*/api.hpp:58–60` still passes `rand_bytes` into `faest_sign`, contradicting normative §7.2, whereas the normative NGCC `sig_sign` API and optimized sign test are strictly deterministic.) Both `[BBB+25a]` and `[BBB+25b]` (and FAEST v3 Theorem 10.53) prove QROM EUF-CMA by modeling `H_3` as a PRF keyed by a fresh per-signature randomizer `ρ`; `[BBB+25b]` Corollary 52 for deterministic signing holds in the classical ROM only, not the QROM. Thus **no Galas parameter set has a QROM EUF-CMA proof under the cited framework**.
2. **Inherited FAEST v2/v3 flaws and vacuous QROM bounds at `Q_sig = 2^80` (`I2`, `I3`, `I4`, `I7`, `I8`, `I11`)**: Delegating `Err_{FS/VOLE}` to `[BBB+25a, BBB+25b]` inherits FAEST v2's `I2`, `I3`, `I4`, `I7`, `I8`, and `I11` (`Alg. 21` line 5 sets `iv <- H_iv(iv_pre)` whereas the cited hiding/unpredictability lemmas assume uniform `iv` without a `Q_4` term). Evaluating Galas's Table 9 parameters (verified in `galas/instances.c`, `galas/instances.h:22`, `galas/random_oracle.h:21`, and `parameters.hpp:29,341–355`, all with `GALAS_IV_SIZE = SIG_IV_BYTES = 20`) at `Q_sig = 2^{80}` yields:
   - **Repaired FAEST v3 Lemma 10.52 (`I8`)**: Vacuous (`> 1`) on `Galas-160S` (`D = 15`: `6 sqrt(19) = 26.15` at `t = 1, Q_1 = 1`) and `Galas-160F` (`D = 12`: `6 sqrt(16) = 24.00` at `t = 1, Q_1 = 1`), with an unconditional floor (`AdvPRP = 0, Q_1 = 1`) of `6 sqrt(3) = 10.39 > 1`. Even at `Q_sig = 2^{64}`, counting the signer's own `H_com` (`H_1`) queries `Q_1 >= (τ + 1) Q_sig` leaves `Galas-160S/F` vacuous (`20.45` and `22.25`). On the larger sets at `Q_sig = 2^{80}`, solving `6 Q_sig sqrt((D + 1) t^2 / 2^λ) = 1` reduces provable quantum security to **43.3–43.5 bits** (`Galas-256S/F`, vs. 128-bit target), **107.3–107.5 bits** (`Galas-384S/F`, vs. 192-bit target), and **171.3–171.5 bits** (`Galas-512S/F`, vs. 256-bit target).
   - **Fixed `n_{iv} = 160` pre-IV reprogramming escape hatch (all eight sets)**: Because every Galas parameter set fixes `n_{iv} = 160` bits, the alternative pre-IV reprogramming bound `3 Q_sig sqrt((t + Q_sig) / 2^{160})` becomes **vacuous (`> 1`) across all eight sets** from `Q_sig >= 2^{52.28}` (`2^{52.3}`), reaching `2^{17.58}` at `Q_sig = 2^{64}` and `2^{41.58}` at `Q_sig = 2^{80}`.
   - **FAEST Corollary 10.54 QROM soundness term**: Including the simulated signer's own RO queries `Q >= (τ + 4) Q_sig` in `10 (τ + 3) Q^2 / 2^λ` at `Q_sig = 2^{80}` is likewise **vacuous (`> 1`)** for `Galas-160S` (`55,080 = 2^{15.75}`) and `Galas-160F` (`132,480 = 2^{17.02}`).
   - **Cited single-key PRP hybrid (`I7`)**: Under the cited FAEST single-key multi-hiding hybrid, `2 Q_sig τ (D + 1)` loses **88.8–90.9 bits in ROM** (`44.4–45.5` bits in QROM; `44.40–45.45`) at `Q_sig = 2^{80}`. Note fairly that unlike AES-based FAEST, Galas instantiates its tree/VOLE PRGs and leaf hashing with NGCC `pseudoXOF` (`§4.2.4`; `prg::shake` / `leaf_hash::shake` in `parameters.hpp`), so a dedicated multi-user XOF/RO proof could avoid the `I7` single-key PRP loss—however, `sign-12-spec.pdf` provides no such proof and delegates directly to `[BBB+25a, BBB+25b]`.
3. **Missing PRG assumption for the false-instance switch and `I10` restricted-key clause (§9.3–§9.5, phys pp. 36–37 / printed pp. 33–34)**: Section 9.3 assumes only one-wayness (`Gala relation hardness`: infeasibility of recovering an accepting witness for `(x, y)`), not pseudorandomness of `(x, Gala_k(x))` under `Good(k, x) = 1`. Yet Section 9.4 invokes FAEST's Katz–Wang false-instance switch without stating or justifying a PRG/indistinguishability assumption. In addition, `Good(k, x) = 1` restricts `k` to the `1/4` subspace `k[0] = k[1] = 1` (§9.5), inheriting FAEST's `I10` restricted-key-space accounting gap (complementing `sign-12-8`'s concrete 2-bit exhaustive-search break).

| Parameter set | `λ` | `τ` | `L` | `D` | `n_{iv}` | Lem. 10.52 `2^80` (`t=1` / q-bits) | Lem. 10.52 `2^64` (`Q_1=(τ+1)Q_sig`) | Cor. 10.54 `2^80` | Pre-IV `2^80` | Cited `I7` `2^80` (ROM / QROM) |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | :---: |
| `Galas-160S` | 160 | 14 | 27,648 | 15 | 160 | **26.15 (>1)** / vacuous | **20.45 (>1)** | **2^15.75 (>1)** | **2^41.58 (>1)** | 88.81 / 44.40 |
| `Galas-160F` | 160 | 20 | 4,096 | 12 | 160 | **24.00 (>1)** / vacuous | **22.25 (>1)** | **2^17.02 (>1)** | **2^41.58 (>1)** | 89.02 / 44.51 |
| `Galas-256S` | 256 | 21 | 79,872 | 17 | 160 | 9.77e-14 / **43.33** | 8.00e-14 | 2^-78.81 | **2^41.58 (>1)** | 89.56 / 44.78 |
| `Galas-256F` | 256 | 35 | 4,416 | 13 | 160 | 8.79e-14 / **43.51** | 9.04e-14 | 2^-76.86 | **2^41.58 (>1)** | 89.94 / 44.97 |
| `Galas-384S` | 384 | 32 | 118,784 | 17 | 160 | 5.30e-33 / **107.33** | 4.80e-33 | 2^-205.21 | **2^41.58 (>1)** | 90.17 / 45.08 |
| `Galas-384F` | 384 | 48 | 11,520 | 14 | 160 | 4.90e-33 / **107.46** | 5.30e-33 | 2^-203.60 | **2^41.58 (>1)** | 90.49 / 45.25 |
| `Galas-512S` | 512 | 42 | 172,032 | 18 | 160 | 2.94e-52 / **171.29** | 2.78e-52 | 2^-332.14 | **2^41.58 (>1)** | 90.64 / 45.32 |
| `Galas-512F` | 512 | 64 | 15,616 | 14 | 160 | 2.66e-52 / **171.46** | 3.08e-52 | 2^-330.44 | **2^41.58 (>1)** | 90.91 / 45.45 |

This finding has zero overlap with `sign-12-1` through `sign-12-10` (distinct from `sign-12-8`'s concrete `2^{λ-2}` key-search break and `sign-12-9`'s degree-3 grinding break). No new concrete forgery or key-recovery attack is demonstrated from these proof gaps alone.

Fix: Either add a per-signature randomizer `ρ` and supply a self-contained repaired QROM reduction for `pseudoXOF`-based VOLEitH (with an explicit PRG assumption on `Gala` under `Good(k, x) = 1`), or restrict the formal proof claim to the classical ROM and replace `n_{iv} = 160` and the `Q_sig <= 2^{80}` / `Galas-160` parameters so every concrete bound stays non-vacuous.

### Reproducing

```sh
python3 -B sign-12/reproduce_faest_proof_gaps.py
```

The script verifies strictly deterministic `hash_r_iv_pre` (no `ρ`) across all eight Reference `ngcc/SIG_AlgorithmInstance.c` trees and Optimized `test_sign.cpp` (recording the `api.hpp` wrapper discrepancy), confirms fixed 20-byte (160-bit) IVs and Table 9 parameters across all 16 trees, recomputes every I8 / pre-IV / Corollary 10.54 / I7 table entry, and asserts all vacuity bounds without reading the specification PDF.

## sign-12-12: A borrow-arresting multiplier reduces Gala key recovery to degree-O(sqrt(λ)) Boolean equations, lowering algebraic bit-operation estimates far below Table 15

Severity: Medium
Status: Lead
Layer: Design
Affected: All eight Galas parameter sets (Galas-{160,256,384,512}{S,F}), specification §5.1.3 and §9.9 (Table 15) and both implementations
Discovery: Non-trivial
Exploitation: Unconditional O(sqrt(λ))-degree Boolean key-recovery system in λ − 2 free key bits (BAM degree upper bounds D = 43, 55, 67, 78), lowering dedicated algebraic estimates under the Liu–Mahzoun–Øygarden–Meier FES model to 2^168.30, 2^264.79, 2^393.17 and 2^521.46 total bit operations (93 to 205 bits below Table 15's 4λ-variable F4/F5 baseline, with 2^128.6–2^327.7 bits of memory); all raw bit-operation totals remain above the 128-, 256-, 384- and 512-bit targets (falling to 2^240.79, 2^367.42 and 2^494.46 only if divided by λ^3 bit operations per Gala call), and the full-size FES solve is not executed
Credit: Hongsen Yang; independent verification, λ − 2 key-space restriction, and end-to-end bit-operation/memory/metric audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-29
Original source: [Hongsen Yang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XXOCQPB4IZYRET6CV26YODCCEZIHFUCV/)

In `sign-12-spec.pdf` §5.1.3 / Algorithm 1 (physical p. 16 / printed p. 13), `galas/owf.c:78–119`, and `galas_qs_gadgets.hpp:268–333`, a valid Gala key pair `(x, y)` and secret key `k ∈ F_{2^n}` (`n = λ ∈ {160, 256, 384, 512}`, `Good(k, x) = 1`) satisfy `y = z(k)^(-1) + L_3(k)` with `z(k) = sum_{i=0}^2 L_i(a_i(k)^(-1))`, where `a_0(k) = M_0(x ⊕ k ⊕ c_0)`, `a_1(k) = M_1(k ⊕ c_1)`, `a_2(k) = M_2(k ⊕ c_2)`, and `L_i(X) = sum_{t=0}^{n-1} b_{i,t} X^(2^t)`. Rearranging gives Constraint C3 (§5.3.5, physical p. 20 / printed p. 17):

```text
1 + (L_3(k) + y) * sum_{i=0}^2 sum_{t=0}^{n-1} b_{i,t} a_i(k)^(-2^t) = 0.
```

Section 9.9 (physical pp. 39–41, Table 15) evaluates dedicated algebraic attacks in `log_2` bit operations under two models only — linearized-polynomial univariate degree decomposition (`2^273.7`, `2^420.6`, `2^615.2`, `2^808.9` bit ops) and F4/F5 Gröbner bases on `24λ` quadratic Boolean equations in `4λ` variables (`3λ` auxiliary inverse variables `s_0, s_1, s_2`, `2^261.6`, `2^385.9`, `2^561.4`, `2^726.5` bit ops) — and does not consider clearing the three inverse denominators in `k` alone via a low-weight multiplier.

Hongsen Yang shows that multiplying directly by the **borrow-arresting multiplier (BAM)** `Q(k) = prod_{i=0}^2 a_i(k)^E` with the evenly spaced weight-`w` exponent `E_{n,w} = sum_{a=0}^{w-1} 2^(floor(a n / w))` (`2 <= w <= n - 1`) clears all `3n` Frobenius-shifted denominators without auxiliary variables:

```text
H(k) = prod_{i=0}^2 a_i(k)^E + (L_3(k) + y) * sum_{i=0}^2 sum_{t=0}^{n-1} b_{i,t} a_i(k)^(q_t) prod_{j != i} a_j(k)^E = 0,
```

where `q_t = (E_{n,w} − 2^t) mod (2^n − 1)`. Because `E_{n,w}`'s `w` set bits partition the `n`-bit cycle into gaps of length at most `ceil(n / w)` (with `2^0` always set), subtracting `2^t` arrests its borrow at the next set bit of `E_{n,w}`, proving `wt_2(q_t) <= w + ceil(n / w) − 2` for every `0 <= t < n` on this evenly spaced family (arbitrary non-evenly-spaced weight-`w` exponents can have larger `wt_2(q_t)`, e.g. `n = 10, w = 2, E' = 1 + 2^9` gives `wt_2(q_1) = 9`, whereas pigeonhole over cyclic gaps shows no weight-`w` exponent can make `max_t wt_2(q_t)` smaller than `w + ceil(n / w) − 2`). Every `a_i(k)` and `L_3(k) + y` is `F_2`-affine in `k` (all 28 submitted matrices `M_0..M_2, L_0..L_3` in `galas_params_{160,256,384,512}.h` also have full `F_2`-rank `n`, validating Yang's `k~ = L_3(k)` substitution, while keeping `k` directly avoids inverting `L_3` and immediately fixes `k[0] = k[1] = 1` from `sign-12-8`). Every output bit of `H(k)` therefore has Boolean ANF degree at most

```text
D(n, w) <= 3w + ceil(n / w) - 1 = O(sqrt(n)),
```

whose minima over the admissible BAM upper-bound family `w ∈ {2, ..., n − 1}` are `D = 43, 55, 67, 78` at `(n, w) = (160, 8), (256, 8), (384, 12), (512, 13)`. Furthermore, because `2 <= w <= n − 1` ensures `wt_2(E_{n,w}) = w >= 2` and `E_{n,w} < 2^n − 1` (excluding `w = 1`, where `E_{n,1} = 1` gives `q_0 = 0`, and `w = n`, where `E_{n,n} = 2^n − 1`), every `q_t = (E_{n,w} − 2^t) mod (2^n − 1) >= 1` for `0 <= t < n`, so `{k : H(k) = 0}` equals the exact set of true Gala preimages of `y` together with at most the three public zero-denominator constants `{x ⊕ c_0, c_1, c_2}` (keys with `z(k) = 0` give `H(k) = Q(k) != 0`). Exhaustive `2^n` evaluation and Fast Möbius Transform on scaled Gala instances (`n ∈ {10, 12, 14, 16}`, including `(12, 2) -> deg <= 11 < 12`, `(14, 2) -> deg <= 12 < 14`, and `(16, 2), (16, 3) -> deg <= 13, 14 < 16`) confirm both `deg(H) <= D` across all `n` output bits and exact root equivalence.

Pricing all four stages of the Liu–Mahzoun–Øygarden–Meier Fast Exhaustive Search model (`[LMØM23]`, *IACR ToSC* 2023(4):166–186) in bit operations over `N ∈ {n, n' = n − 2}` with `m = ceil(3 log_2 n)` coordinate equations — (i) Hamming-ball evaluations `N_{<=D}(N) = sum_{j=0}^D C(N, j)` at a modeled `8 n^3` bit-operation proxy per `H(k)` evaluation (`7` `n × n` `F_2` matrix-vector products, `3` `F_{2^n}` inversions, `3` weight-`w` Frobenius-chain exponentiations `a_i^E`, and `7` `F_{2^n}` multiplications; online stepping dominates preprocessing by `13–180` bits), (ii) truncated Möbius interpolation `m sum_{j=1}^D j C(N, j)` bit XORs, (iii) `[LMØM23]` Gray-code stepping `4 D log_2(N) · 2^N` bit ops, and (iv) survivor verification `(2^(N - m)) · 8 n^3` bit ops under uniform `2^-m` filtering (plus outer-variable hybrid guessing on `n_1` inner bits to lower memory) — gives the following analytical model figures:

| Parameter set | `(n, n', w, D)` | Table 15 F4/F5 (`log_2` bit ops) | Total modeled FES bit ops (`n` / `n'`) | `n^3`-normalized call ratio (`n` / `n'`) | Preprocessing bit ops (`n'`, eval + Möbius) | FES memory (`m`-bit packed / `[LMØM23]`) | Hybrid FES (`n_1`, total bit ops, packed mem) |
| --- | :---: | ---: | :---: | :---: | ---: | :---: | :---: |
| `Galas-160S/F` | `(160, 158, 8, 43)` | `261.6` | `2^170.31` / `2^168.30` | `2^148.34` / `2^146.34` | `2^155.24` | `2^134.74` / `2^143.88` bits | `n_1=145`: `2^168.30`, `2^128.60` bits |
| `Galas-256S/F` | `(256, 254, 8, 55)` | `385.9` | **`2^266.79` / `2^264.79`** | `2^242.79` / `2^240.79` | `2^214.88` | `2^192.46` / `2^202.86` bits | `n_1=180`: `2^264.70`, `2^161.27` bits |
| `Galas-384S/F` | `(384, 382, 12, 67)` | `561.4` | **`2^395.17` / `2^393.17`** | `2^369.42` / `2^367.42` | `2^280.77` | `2^256.72` / `2^268.17` bits | `n_1=212`: `2^393.03`, `2^192.28` bits |
| `Galas-512S/F` | `(512, 510, 13, 78)` | `726.5` | **`2^523.46` / `2^521.46`** | `2^496.46` / `2^494.46` | `2^340.68` | `2^315.44` / `2^327.67` bits | `n_1=240`: `2^521.29`, `2^219.82` bits |

Classification and metric boundary:
- **Established raw-bit-operation metric (`Medium / Lead`):** Consistent with Table 15's own `log_2` bit-operation unit and prior algebraic-attack dispositions in this evaluation (`GreatWall` on `2026-11-14` and `sign-14-6` on `2026-11-28`), dedicated algebraic bit-operation estimates are compared directly in raw bit operations against the `128 / 256 / 384 / 512`-bit targets rather than divided by `n^3` per OWF call. Under that metric, all four total FES estimates (`2^168.30`, `2^264.79`, `2^393.17`, `2^521.46` bit ops) exceed the claimed targets, so no `Critical` level break is established; however, BAM + FES cuts `93` to `205` bits off Table 15's dedicated algebraic baseline and beats `2^(n-2)` schoolbook/batched Gala evaluations in equal bit-operation units with sub-`2^n` memory, contradicting §9.9.3's claim that dedicated algebraic attacks do not beat exhaustive key search.
- **Alternative primitive-call reading and unvalidated FES assumptions (`Status: Lead`):** Dividing `4 D log_2(n) · 2^n` online bit operations by `n^3` bit operations per Gala call reproduces Yang's posted `2^148.33`, `2^242.78`, `2^369.41`, and `2^496.46` call equivalents (`2^146.33`, `2^240.78`, `2^367.41`, `2^494.45` online on `n − 2`; `+0.01` bits including survivor checks), which would fall `13.2–17.5` bits below `2^256, 2^384, 2^512` only if NGCC classical targets were denominated in `n^3`-cost Gala calls (and narrower by `~4–6` bits against batched Gray-code/Four-Russians/Montgomery-inversion Gala search). In either unit, `[LMØM23]`'s `4 D log_2(N) · 2^N` cost assumes unit-cost RAM updates across `D = 43..78` scattered entries in a `2^128`–`2^328`-bit table and uniform `2^-m` equation filtering, neither of which is empirically validated at scale.

Fix: Re-evaluate Section 9.9 and Table 15 against the degree-`O(sqrt(λ))` BAM Boolean system in `λ − 2` variables; if a `2^λ` margin in primitive-call equivalents (or a larger bit-operation margin) is desired, widen the 256-, 384- and 512-bit Gala fields or replace Gala's single-round parallel-inversion structure so no low-weight multiplier clears all denominators in the key bits alone.

### Reproducing

```sh
python3 -B sign-12/reproduce_bam_low_degree.py
NGCC_LONG=1 python3 -B sign-12/reproduce_bam_low_degree.py
```

The standalone script checks `galas/owf.c` and `galas_qs_gadgets.hpp`, verifies full `F_2`-rank `160/160` and `256/256` on all 14 submitted `Galas-160` and `Galas-256` matrices in `galas_params_{160,256}.h` (`NGCC_LONG=1` adds all 14 `Galas-384` and `Galas-512` matrices for all 28/28), verifies the BAM binary-weight bound and `q_t >= 1` across `w ∈ {2, ..., n − 1}` on the evenly spaced family `E_{n,w}` (`D = 43, 55, 67, 78` minimal over `w ∈ {2, ..., n − 1}`, alongside the non-evenly-spaced `n = 10, w = 2` counterexample), exhaustively evaluates scaled Gala instances (`n ∈ {10, 12, 14, 16}`) via Fast Möbius Transform to verify `deg(H) <= D` and exact root equivalence, and evaluates the four-stage `[LMØM23]` bit-operation and memory formulas. It certifies the algebraic representation and evaluates the analytical cost formulas rather than running a full-scale FES solve, taking about 6 seconds (`~2.5` minutes with `NGCC_LONG=1`).
