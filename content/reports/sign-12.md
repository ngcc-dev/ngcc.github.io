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

## sign-12-5: Reference field arithmetic branches on bits of the secret key

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All eight reference implementations; the optimized implementation is a separate code base and was not checked
Discovery: Trivial
Exploitation: Local branch trace of secret field elements in key generation and in every signing call; not measured, no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
The reference GF(2^n) code is bit-serial and skips work on zero bits. `gf_mul` continues past each zero bit of its second operand, `gf_sqr` flips an output bit only when the input bit is set, `gf_reduce_wide` skips zero bits of the product, and `gf_inv` returns early on zero (`galas/gf2n.c:84–102,104–136,147–149`). The file is identical in all eight reference trees.

`galas_owf_eval` uses these functions on the secret key `k` and on the S-box inputs derived from it (`galas/owf.c:56,61,98–100,114`). It runs in key generation and again in every `sig_sign`, which evaluates the one-way function to rebuild the witness (`ngcc/SIG_AlgorithmInstance.c:79–88,282`). The branch pattern of each call is therefore a function of secret bits, fixed per key. The code was not compiled or timed for this entry and no recovery was attempted.

Constant-time fix (easy, hence Low): apply each operand bit as a mask.

### Reproducing

```sh
d=sign-12/Implementations/Reference_Implementation/Galas-256F
sed -n '104,134p' "$d/galas/gf2n.c"; grep -n 'gf_mul\|gf_sqr\|gf_inv' "$d/galas/owf.c"
```

This is a source witness.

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
