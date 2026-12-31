<!-- synchronized report: sign-01/report.md -->
Candidate: Aigis-Sig+
Family: Lattice (Module-LWE/SIS, Fiat-Shamir)
Archive: [Aigis-Sig+.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Aigis-Sig%2B.zip) (SHA-256: `88242576a3ae8f9d090b0c9045020f04ee9b5ae828e01b839f25267959e9c7ea`)

## sign-01-1: Trivial signature malleability violates SUF-CMA

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference, AVX2, NEON and AArch64 implementations, all three parameter sets; AVX2 run, NEON and AArch64 by source
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to the AVX2, NEON and AArch64 trees by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-21
Follow-up source: [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/); [GitHub issue #192](https://github.com/ngcc-dev/ngcc-harness/issues/192)

The packed hint has a variable meaningful length inside a fixed-size signature buffer. Verification decodes the meaningful portion but does not require a unique, canonical encoding of the remaining bytes.

Changing a sampled unused packed-hint bit in a valid signature produces a different byte string that still verifies for the same public key and message. No secret key or signing operation is needed to construct the second signature.

This does not by itself forge a signature for a new message, so it is not an EUF-CMA break. It does directly violate the specification's strong-unforgeability claim, because an attacker transforms one valid signature into a distinct valid signature on the same message.

Extended on 2026-12-12: the AVX2 decoder repeats the flaw in separate code. `unpack4bits_avx2` unpacks both nibbles of every count byte and keeps `max` of them, and `unpack6bits_avx2` masks each 6-bit position with `0x3f` and keeps `k` (`Optimized_Implementation/avx2/Aigis-Sig+-*/packing.c:366–451`). Neither `unpack_h` (`:491–529`) nor `msig_verf` (`sign.c:156`) checks the unused bits. Built with its Makefile flags, the AVX2 verifier accepted 18 of 1,608 hint-bit flips over four honest signatures at set I, 4 of 4,088 at II and 16 of 2,928 at III. Exactly the predicted bits were accepted: the high nibble of the last count byte when `max` is odd, and the bits above 6k in the last position byte. The reference build gave the same signatures and accepted bits, and no flipped signature verified for another message. The NEON tree compiles the same decoder text through `neon_compat.h`, and the AArch64 tree's `packing.c` and `sign.c` equal the reference files; neither was run.

### Proposed fixes

The [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/) proposes fixed-length signature encoding, zero padding for unused hint bits and bytes, and verification checks for invalid markers, excessive counts, duplicate or out-of-order positions, and nonzero padding. This section records the proposal without evaluating it.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C sign-01
tools/ngcc_attack sig-malleable sign-01/lib/libAigis-sig1.so
sh sign-01/reproduce_hint_trees.sh
```

The shell script builds the AVX2 trees with their Makefile flags, flips every hint bit of four honest signatures per set and compares the accepted flips with the reference build (about one minute). `tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## sign-01-2: Malformed hint counts cause an attacker-controlled stack write

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Reference, AVX2, NEON and AArch64 implementations, all three parameter sets; AVX2 run, NEON and AArch64 by source
Discovery: Trivial
Exploitation: Unauthenticated denial of service; stronger memory-corruption impact is platform-dependent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to the AVX2, NEON and AArch64 trees by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-21
Follow-up source: [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/); [GitHub issue #193](https://github.com/ngcc-dev/ngcc-harness/issues/193)

`unpack_h` reads the first attacker-controlled hint byte into `max` and uses it without checking the fixed capacity of the stack array `t`. It then sums attacker-controlled decoded counts into `k`, calls `unpack6bits(pos, sm, k)` without checking the `OMEGA`-element stack array `pos`, and uses the decoded positions as coefficient indices.

The exhaustive signature-bit reproducer reaches this field and triggers `*** stack smashing detected ***` during verification; for Aigis-sig1, signature bit 15617 is one confirmed crashing input. Because verification processes unauthenticated signatures, this is a remotely reachable stack-buffer overflow in the submitted API, distinct from the noncanonical-signature malleability in `sign-01-1`.

Extended on 2026-12-12: in the AVX2 tree `unpack_h` passes `max` to `unpack4bits_avx2`, which copies `max` bytes from its 64-byte `tmp` into `unpack_h`'s 64-byte `t` (`memcpy(t,tmp,k)`, `packing.c:387`). The summed counts then set the number of `unpack6bits_avx2` vector stores into `pos[OMEGA]` (`:440`) and the rows of the coefficient writes (`:525`). With the count byte of an honest signature set to 255, the AVX2 verifier built with its Makefile flags aborted in glibc's fortified `memcpy` at all three sets, and AddressSanitizer reports the 255-byte stack write into `t` at set I. The NEON tree compiles the same decoder through `neon_compat.h` (`:349,402,487`), and the AArch64 `packing.c` equals the reference file; neither was run.

### Proposed fixes

The [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/) proposes checks for invalid hint markers, excessive hint counts, duplicate or out-of-order positions, nonzero padding, and signature lengths. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C api harness && make -C tools && make -C sign-01
tools/ngcc_attack sig-malleable sign-01/lib/libAigis-sig1.so
sh sign-01/reproduce_hint_trees.sh
```

The shell script also sets the count byte to 255 and requires the AVX2 verifier to abort at all three sets, with the AddressSanitizer stack-write report at set I. The first command reports both the accepted noncanonical flips for `sign-01-1` and the number of flips that crash the verifier. The source defect is shared by the three submitted parameter sets.

## sign-01-3: Signature API ignores declared key-buffer lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ reference wrappers, all three parameter sets; runtime witness on set I
Discovery: Trivial
Exploitation: Out-of-bounds read or crash on a caller-supplied short key; no disclosure shown
Credit: Askus Li, with Askus Operator (Luna High) assistance
Date: 2026-09-23
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2ZTM3BMRATA6QTPA2OZSSSEBVBCTPHM6/), [GitHub PR #14](https://github.com/ngcc-dev/ngcc-harness/pull/14)
Follow-up source: [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/)

The submitted `sig_sign` and `sig_verify` wrappers discard `sk_len_bytes` and `pk_len_bytes` before `unpack_sk` and `unpack_pk` read the fixed-size keys. A one-byte key declared with length zero triggers an AddressSanitizer out-of-bounds read in each path. Applications that always pass the advertised key sizes do not encounter this defect; no remote disclosure or stronger exploit is demonstrated.

### Proposed fixes

The [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/) proposes checks for key, signature, and message lengths and the signature-length output pointer, plus resetting the output length to zero on signing failure. This section records the proposal without evaluating it.

### Reproducing

```sh
bash sign-01/reproduce_memory_safety.sh
```

The source-built set-I tests require Linux/GCC AddressSanitizer and print separate `CONFIRMED` lines for the short secret and public keys.

## sign-01-4: Honest signing writes one polynomial past the mask vector

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ reference signers, all three parameter sets; runtime witness on set I
Discovery: Trivial
Exploitation: 2,048-byte stack-buffer write on the signer path; controlled corruption or key disclosure not shown
Credit: Askus Li, with Askus Operator (Luna High) assistance
Date: 2026-09-23
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2ZTM3BMRATA6QTPA2OZSSSEBVBCTPHM6/), [GitHub PR #14](https://github.com/ngcc-dev/ngcc-harness/pull/14)
Follow-up source: [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/)

`polyvecl_uniform_gamma1` fills `PARAM_L` polynomials and then calls `polyz_unpack(v->vec + i, outbuf)` once more after the loop, when `i == PARAM_L`. That writes an entire polynomial past the `polyvecl` object during honest signing. The extra call is present in all three reference sets. AddressSanitizer confirms the out-of-bounds stack write at `polyvec.c:214`; ordinary signing may appear to work because the adjacent stack layout varies. This is separate from `sign-01-2`'s attacker-input overflow in verification.

### Proposed fixes

The [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/) proposes removing the extra unpacking call after sampling `y`. This section records the proposal without evaluating it.

### Reproducing

```sh
bash sign-01/reproduce_memory_safety.sh
```

The set-I witness invokes the same mask sampler as the signer and requires an AddressSanitizer stack-buffer-overflow diagnostic at `polyvecl_uniform_gamma1`.

## sign-01-5: The challenge sampler collapses independent signs to one effective bit

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+-I and -II reference, AVX2, NEON, and AArch64 implementations
Discovery: Trivial
Exploitation: Most likely challenge costs about 2^213.46 trials in set II; set I admits about 2^68.59 generic Grover iterations
Credit: Yijian Liu, with Doubao assistance
Date: 2026-09-27
Original source: [Liu's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PKKXNPUY433TLJHGCS365LENBN75SHAZ/)
Follow-up source: [Aigis-Sig+ team's confirmation and fix summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/)

Algorithm 24 assigns an independent sign to every nonzero challenge coefficient. In the `PARAM_C <= 64` implementation branch, however, the sampler sets one coefficient from `signs & 1` and then executes `signs = 0` instead of shifting to the next bit. This affects both set I (24 nonzero coefficients) and set II (44). For each support, one sign-bit value gives the all-positive challenge; the other leaves one negative coefficient whose position can vary as the sampler swaps coefficients. Thus set II has about `45*binomial(512,44) = 2^217.95` distinct outputs, but the most likely output has probability `1/(2*binomial(512,44))`. Its min-entropy, and the corresponding generic challenge-search work, is only `213.4609` bits. The specification instead defines

`binomial(512,44) * 2^44 = 2^256.4609` possible uniformly signed challenges.

The most likely set-II challenge therefore costs about `2^213.46` trials, below its 256-bit claim. Set I similarly has `137.17` bits of min-entropy, corresponding to about `2^68.59` generic Grover queries or iterations. No end-to-end reversible-oracle gate cost is claimed for that quantum search. Set I remains above its 128-bit classical claim; set II independently sustains the Critical classification. Set III uses a separate branch and is unaffected. The team confirms the error.

### Proposed fixes

The [Aigis-Sig+ team's update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2BWLA2SMHII22YXJM6EWHVGE26WKG2PG/) proposes changing the random-sign handling for sets I and II in its reference, AVX2, and ARM implementations. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 sign-01/reproduce_challenge_entropy.py
```

The script checks the defective assignment in eight archived implementation copies across sets I and II. It computes the number of distinct outputs and the maximum output probability separately, since the outputs are not equally likely.

## sign-01-6: The printed abort bound exceeds one, outside the theorems' hypothesis

Severity: Low
Status: Confirmed
Layer: Design
Affected: Aigis-Sig+ PARAMS I and PARAMS III security analysis
Discovery: Moderate
Exploitation: The printed numerical bound lies outside the theorems' hypothesis; the theorems hold for any bound below one, and no forgery or key recovery is demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Sun Shuzhou's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XT47M5GJTH4JRXLV3H55P3BZ4C2RNGVU/)
Follow-up source: [Aigis-Sig+ team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NT4QDW5IZH2SKSEAI57BAY5V26JKPPUJ/)

Section 7.3 sets the signing-abort upper bound to

`pbar = (1-exp(-n*l*beta1/gamma1)) + (1-exp(-n*k*(beta2+eta1)/gamma2))`.

At the Table 1 parameters this is 1.07668, 0.98003, and 1.16094 for sets I–III. The §3.4 repetition estimate, evaluated in its product form before the exponential approximation, gives 6.408, 5.158, and 5.706, matching Table 2's rounded 6.41, 5.16, and 5.71. Theorems 1 and 2 and their supporting reductions explicitly require `0 < pbar < 1`, so the specification's chosen bound violates its own precondition for sets I and III. The sum double-counts overlap between the two abort events.

Theorems 1 and 2 are stated for any `0 < pbar < 1` and remain valid; the defect is confined to the printed instantiation. Section 3.4's own heuristic combined-abort estimate, `1-exp(-(a+b))`, is 0.844, 0.806, and 0.825. That estimate agrees with instrumented abort-rate measurements of the reference implementation, but it rests on the heuristic assumptions stated in §3.4 and does not by itself establish a uniform bound for every secret key. Correcting the loose union bound is local and leaves §7.3's final bound unchanged. This is a documented inconsistency in the submitted specification rather than a gap in the proof; the consequence is therefore Low / Confirmed.

The Aigis-Sig+ team confirms that the displayed sum is loose, says that
`1-exp(-a-b)` matches the measured abort rates, and notes that the proof only
requires some bound `pbar < 1`.

### Proposed fixes

In a private communication to the maintainer on 2026-10-01, the team states that a post-submission revision removes the concrete `pbar` value and relies only on the existence of a bound below one. This section records the revision without evaluating it; the archived submission remains the evaluated artifact.

### Reproducing

```sh
python3 sign-01/reproduce_abort_bound.py
```

The script evaluates the printed formula from the Table 1 parameters and checks the Table 2 repetition-rate control.

## sign-01-7: The external DRBG is used as a KDF

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+-I, -II and -III ICCS reference implementations
Discovery: Trivial
Exploitation: Replacing the external RBG changes deterministic polynomial and matrix expansion and breaks interoperability; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

Under `USE_ICCS`, `kdf_init` resets an ICCS `DRNG_ctx` from protocol input and `kdf_squeezeblocks` reads the stream (`hashkdf.c:82–89`). Signing and verification use it for deterministic polynomial and matrix expansion (`polyvec.c:61–82`; `poly.c:358–378`). The implementation therefore treats the external RBG as a scheme KDF whose exact output must agree across parties.

The archived `drng.c` is self-consistent, so no forgery or key recovery follows. A scheme-defined XOF/KDF should specify the required seed-to-stream mapping.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id sign-01-7
```

## sign-01-8: Short message representatives cap Aigis-Sig+ II and III below their claimed levels

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Aigis-Sig+ II and III specification, reference and AVX2 implementations
Discovery: Trivial
Exploitation: Generic collision and signature transfer in about 2^192 or 2^384 hash evaluations; no full-width collision was computed
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-03
Original source: [Sun Shuzhou's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PT5IXZ64ERV2IJY355ZM7ZFTMSJZGRB2/)
Follow-up source: [Aigis-Sig+ team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4SWZLXSTHJ5JMM2XTDHVYOEG2VFQZTBJ/)

Table 1 claims 256- and 512-bit classical security for PARAMS II and III.
Table 3, however, fixes their unsalted message representatives to
`XOF-256(tr || M, 48)` and `XOF-512(tr || M, 96)`, only 384 and 768 bits.
Signing and verification use the message only through that representative.
Consequently, a generic collision costs about `2^192` or `2^384` evaluations;
a signature requested on one colliding message transfers unchanged to the
other. PARAMS I uses the same 384-bit representative but remains above its
128-bit classical target.

The submitted reference and AVX2 implementations use the same 48- and 96-byte
values (`params.h`) and compute the representative before the remaining
signing or verification transcript (`sign.c`). Replacing the contest hash
placeholders with ideal primitives of the same external dimensions therefore
does not change the ceiling. The forum post additionally reports a
reduced-output collision-and-transfer experiment against v1.0.1; no
full-width collision was attempted. The explicit below-target forgery bounds
make this Critical under the classification policy.

The Aigis-Sig+ team confirms the issue and says that it will increase the CRH
output lengths for PARAMS II and III.

### Proposed fixes

The team proposes increasing the CRH output length to 512 bits for PARAMS II
and to 1024 bits for PARAMS III, with no other changes.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-01-8
```

The certificate checks the normative output lengths and security claims and
the corresponding reference source constants and message-hash data flow.

## sign-01-9: 32-bit message-length arithmetic gives long-message forgeries

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I, II and III reference implementation in the submitted USE_ICCS build (sign-01/lib), and the AVX2 USE_ICCS trees; NEON source-identical but not run; the spec-default USE_SHA3 reference build is not affected
Discovery: Trivial
Exploitation: A signature on a 32-byte message verified on fresh 2^29 + 32-byte messages, and one signature on a 256 MiB message verified on other contents and lengths, at all three levels in the reference library and all three AVX2 builds; the AVX2 builds also accepted a 2^32 + 32-byte message
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Aigis-Sig+ signs and verifies the message representative µ = CRH(CRH(pk) ∥ M) (§5.5, Algorithm 30 line 3, p. 33, and Algorithm 31 line 5, p. 34) and claims SUF-CMA security (§7.1, p. 38). In the USE_ICCS build, `kdf128/256/512(uint8_t *out, int outlen, uint8_t *in, int inlen)` call `pseudoXOF(outlen * 8, in, inlen * 8, out)` (`hashkdf.c:8–45`). Signing and verification pass `inlen = CRHBYTES + mlen` (`sign.c:87–98,167–174`). The bit length `inlen * 8` is computed in a 32-bit `int`. When `|M| = 2^29 + j`, `8 · (CRHBYTES + |M|)` wraps to `8 · (CRHBYTES + j)`, so µ depends only on `CRH(pk) ∥ M[:j]`. When `2^28 ≤ CRHBYTES + |M| < 2^29`, the bit length is negative, `pseudoXOF`'s `malloc` fails (`auxfunc.c:486–491`) and `kdf*` ignore the error. The output buffer then still holds `CRH(pk)`, and µ is the same for every message in that range. The AVX2 and NEON trees have the same `kdf*` code and also take `int32_t mlen` (`sign.c:75,145–147`), so a message of `2^32 + j` bytes is truncated to its first `j` bytes as well.

Two one-query forgeries follow. First, a signature on any short message `m` also verifies on every `2^29 + |m|`-byte message that begins with `m`, whatever the remaining bytes. Second, a signature on any message in the negative-length range (about 256 MiB) verifies on every other message in that range. Both lengths are within the call's required message range of up to `2^63` bits ([Submission Requirements](https://www.niccs.org.cn/niccs/Notice/lDop1mav.pdf) §2(2)), so these are fresh-message EUF-CMA forgeries and break the stronger SUF-CMA claim as well.

Natively, `lib/libAigis-sig1/2/3.so` and temporary AVX2 builds of all three sets accepted both forgeries in fresh processes. The AVX2 builds also accepted a `2^32 + 32`-byte message under the 32-byte message's signature. Changing the first byte of each long message, verifying the 256 MiB signature on a short message or on a message just below the range, and changing the short message were all rejected. The spec-default USE_SHA3 reference (`kdf*` call `shake*` with the byte length) rejected the `2^29 + j` case. The reference copy loops use `int i` over the 64-bit `mlen` (`sign.c:95,170`), so every reference build crashes rather than truncating at `|M| ≥ 2^31`. Lengths should be carried as `size_t`/`unsigned long long` throughout, and `pseudoXOF` failures must abort signing and verification.

### Reproducing

```sh
python3 sign-01/reproduce_kdf_length_overflow.py
```

The script tests the three prebuilt reference libraries and, when gcc and an AVX2/BMI2 CPU are present, builds the three unmodified AVX2 trees with `-DUSE_ICCS` in a temporary directory and tests them too (otherwise it skips that part). Long messages are anonymous `mmap` buffers, each verification runs in a fresh process, and controls are included. It takes about 80 seconds and needs about 1.5 GiB of memory.

## sign-01-10: A failed DRBG allocation in challenge expansion leaks the signing key and accepts forgeries

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I, II and III in the ICCS build, reference and AVX2 (NEON and AArch64 identical by source)
Discovery: Moderate
Exploitation: If one DRBG allocation fails, signing returns a valid-format signature under a fixed public challenge, from which and one honest signature s1 is solved; the same fault in the verifier accepts a signature built from the public key alone; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; key-recovery and forgery consequences and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/G5YWWTVFQMQVWYFTBWZXYZEROUW3R25A/)

`unpack_c` expands the challenge seed through `kdf_init`, a `void` wrapper that drops the status of `init_random_number` (`polyvec.c:61` at I and II, `:131` at III; `hashkdf.c:82–84`). The ICCS DRBG zeroes its context before its first `malloc` and returns if that allocation fails (`drng.c:243–249`). The squeeze then runs from an all-zero state, so the challenge becomes a fixed public polynomial `c0` whatever the seed.

- Signing is deterministic. A faulted call keeps the honest mask `y` and challenge seed and returns 0 with `z' = y + c0·s1`. With the honest `z = y + c·s1` on the same message, `z − z' = (c − c0)·s1` gives `s1` exactly.
- In verification (`sign.c:184`) the same fault makes the verifier use `c0`, and a signature constructed from the public key alone for `c0` is accepted for a fresh message.
- In key generation the same fault in the secret sampler (`poly.c:431,492`) returns a working key pair in which one secret polynomial is the fixed zero-state value.

The witness shows all three effects in the reference and AVX2 builds at all three levels, with unfaulted controls. Forging from the recovered `s1` was not run.

The failing allocation is the DRBG's fixed 55-byte buffer, not sized by the attacker; memory pressure or a resource limit is needed, and no remote method is shown. The candidate's defect is discarding the helper's status and returning success.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh sign-01/reproduce_challenge_fault.sh
```

The witness builds each tree with `-DUSE_ICCS` and `malloc` wrapped to fail the DRBG's first allocation once per targeted call.

## sign-01-11: Verification leaks memory on rejection and reads past a short signature

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I, II and III, all twelve trees by source; runtime witness on the reference implementation
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running verifier fed invalid signatures, and an out-of-bounds read from a caller-supplied short signature; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/G5YWWTVFQMQVWYFTBWZXYZEROUW3R25A/)

`msig_verf` allocates `buf = malloc(CRHBYTES + mlen)` (`sign.c:167`) and frees it only on the accepting path (`:203`). The rejecting returns at `:194` and `:201` leak it, so each rejected signature leaks the message length plus 48 or 96 bytes. At all three levels, 200 rejected verifications left 200 blocks allocated, while 200 accepted ones left none.

The verifier checks only that the declared signature length lies between the minimum and maximum packed sizes (`sign.c:159`), and `unpack_sig` then reads the fixed layout (`:163`). A valid signature in a heap buffer one byte shorter than its length, declared at that length, produces an AddressSanitizer heap-buffer-overflow read in `unpack_h` (`packing.c:262,325`) at all three levels. Callers that pass complete signatures are unaffected.

### Reproducing

```sh
sh sign-01/reproduce_verify_memory.sh
```

The leak count wraps `malloc` and `free`; the short-buffer case runs verification only, under AddressSanitizer.

## sign-01-12: AVX2 signing and verification read past correctly sized keys

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I, II and III AVX2 implementation; the NEON tree compiles the same unpacking code (not run); the reference and AArch64 trees are not affected
Discovery: Moderate
Exploitation: Every AVX2 signature reads 17 or 19 bytes past the secret key, and every AVX2 verification 1 or 23 bytes past the public key; a fault is possible when a key ends at a page boundary; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; independently reported earlier in the NEON tree by Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with in-house model assistance; public-key read by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FVZYRBA7CCZZPEPX5XK2NAIKKBQMXB64/)
Follow-up source: [Yan et al.'s 2026-10-19 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XKBM66O27ZR5D4NWZ7NGGIZQULUBB4KI/), posted before this entry was filed

The AVX2 `polyt0_unpack` (`packing.c:255`) decodes each polynomial with 32-byte `_mm256_loadu_si256` loads while advancing by `PARAM_D` bytes (15 at sets I and II, 13 at set III). The `t0` polynomials end the secret key (`:334`), so the last loads run 17 or 19 bytes past it. Verification's `polyt1_unpack` (`:40`) ends the public key the same way and reads 1 byte past it at sets I and II and 23 at set III. The extra bytes do not change the output.

Built with the candidate's AVX2 flags, signing with an exactly sized secret key that ends at an inaccessible page faults at all three sets; with 17 or 19 bytes of slack, or a readable page, signing succeeds and the signature verifies, and one byte less slack still faults. Verification with an exactly sized public key behaves the same with 1 or 23 bytes. This affects ordinary callers that pass correctly sized buffers.

### Reproducing

```sh
sh sign-01/reproduce_avx2_sk_overread.sh
```

## sign-01-13: AVX2 key generation writes past exactly sized keys, and its NTT tables are not 32-byte aligned

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I, II and III AVX2 implementation; the NEON tree compiles the same packing code (not run); the reference and AArch64 trees are not affected
Discovery: Trivial
Exploitation: Every AVX2 key generation writes 4 zero bytes past the public key (I, II) and 2 or 6 past the secret key (I/II, III); some Clang builds crash in key generation; no attacker control or disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; independently reported earlier in the NEON tree by Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with in-house model assistance
Date: 2026-12-03
Original source: [GitHub issue #46](https://github.com/ngcc-dev/ngcc-harness/issues/46)
Follow-up source: [Yan et al.'s 2026-10-19 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XKBM66O27ZR5D4NWZ7NGGIZQULUBB4KI/), posted before this entry was filed

The AVX2 `polyt1_pack` stores 32 bytes per step while advancing 28 bytes (`poly.c:1504`, sets I and II). `polyt0_pack` stores 32 bytes per step while advancing 30 bytes (`:1811`, I and II) or 26 (`:1724`, III). The `[POLT1_SIZE_PACKED + 7]` parameter declarations (`:1448`, `:1673`) reserve nothing at the call site. The last `t1` polynomial ends the public key (`packing.c:29`), and the last `t0` polynomial ends the secret key (`:82`), so `sig_keygen` writes past both. With the candidate's flags (GCC 15, `-O3 -march=native`) and 64 bytes of slack, key generation changed 4 bytes past `pk` and 2 past `sk` at sets I and II, and 6 past `sk` at set III. The bytes were zero, and signing and verification still succeeded. AddressSanitizer reports the 32-byte heap writes with exactly sized keys. With glibc's allocator the bytes fall into chunk padding; in a stack, static or packed buffer they overwrite the next object.

Separately, `zetas_avx` and `zetas_inv_avx` (`ntt.c:9,11`) have no `ALIGN(32)` but are read with `_mm256_load_si256` (`:24`, `:453`). GCC aligns these large arrays anyway. Clang 21 at `-O2 -mavx2` placed `zetas_avx` at 16 mod 32 in some links, and key generation then died with SIGSEGV; a copy with both tables aligned ran. Which set is affected depends on the link layout.

Fix: Store the last vector of each polynomial through a 32-byte temporary and copy only the valid bytes, as the 9-bit `polyt1_pack` branch does (`poly.c:1589`), and declare both tables `ALIGN(32)`.

### Reproducing

```sh
sh sign-01/reproduce_avx2_keygen_overflow.sh
```

The script counts the bytes that key generation changes in 64 bytes of slack, with a sign-and-verify control. It requires AddressSanitizer writes with exactly sized keys. If an x86-64 Clang is present, it checks that a misaligned `zetas_avx` crashes while an aligned copy does not. It takes about 20 seconds.

## sign-01-14: A failed seed-expansion allocation in key generation leaves the mask key as stack residue, which can give s1 from one signature

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I, II and III in the ICCS build, all twelve trees by source; s1 recovered at Aigis-Sig+ III (reference, GCC and Clang builds)
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest XOF fails during key generation, sig_keygen returns a working key pair whose public seed and mask key are stack residue; at Aigis-Sig+ III anyone rebuilt the mask key from the public key, directly or with a 2^18-step heap search, and solved s1 from one signature; after an earlier key generation the mask key repeats the earlier key's; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; key recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #232](https://github.com/ngcc-dev/ngcc-harness/issues/232)

Algorithm 29 expands ξ into (rnd, ρ, K) (line 2, physical p. 32), and every signing mask is derived from K ‖ µ. `msig_keygen` does this in place, `KDF(buf, 3 * SEEDBYTES, buf, SEEDBYTES)`, over an uninitialised stack array (`sign.c:26,39`), through `void` wrappers that drop the `pseudoXOF` status (`hashkdf.c:8–45`). If the 36- or 68-byte input copy or the output buffer cannot be allocated, `pseudoXOF` returns before writing (`auxfunc.c:486–497`). s1 and s2 still come from the fresh ξ, but ρ, published in the key, and K are whatever the stack held, and `msig_keygen` returns 0 (`:65`). The key pair signs and verifies normally.

The residue depends on the build and the caller. In fresh processes at III, the Clang build with the harness flags left ρ and K all zero in every run (40 of 40 in one driver), so ExpandMask(0 ‖ µ) gave the mask and c·s1 = z − y gave s1 from the public key and one signature. The GCC build at III published stack and code pointers in ρ, and K consisted of constants, those pointers at fixed offsets and one heap pointer; a search over the 2^18 pages of the kernel's brk range found it after 151,139 candidates, and the recovered K gave s1. At I and II the residue was zero only in some Clang runs and otherwise held values that ρ does not reveal. After an honest key generation in the same process, K equalled the earlier key's K, which only that key's owner can use. Unfaulted keys gave no solution.

Every failing allocation is a fixed-size buffer inside the contest helper; memory pressure or a resource limit is needed. The candidate's defect is discarding the status and expanding in place, so that a failure publishes stack memory.

Fix: Return the `pseudoXOF` status from the `kdf*` and `hash*` wrappers, clear `buf`, `pk` and `sk` and return an error when it fails in `msig_keygen`, and expand into a separate buffer.

### Reproducing

```sh
sh sign-01/reproduce_keygen_kdf_fault.sh
NGCC_LONG=1 sh sign-01/reproduce_keygen_kdf_fault.sh
```

The witness fails the expansion's input copy in fresh Aigis-Sig+ III processes. A Clang victim with K = 0, and a GCC victim whose K is rebuilt from ρ within 1,024 heap pages, must each yield s1, while unfaulted controls must not; about 5 seconds. `NGCC_LONG=1` searches the whole 2^18-page range and prints calibrations at I and II (about 3 minutes).

## sign-01-15: AVX2 signing and verification write 4 bytes past the challenge buffer and read past internal stack buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I and II AVX2 (write and reads) and III (reads); the NEON tree has the same code (not run); the reference and AArch64 trees are scalar and not affected
Discovery: Moderate
Exploitation: Every AVX2 signing and verification at sets I and II writes 4 zero bytes past a stack buffer, and signing also reads up to 17 bytes past two others; no attacker control, disclosure or wrong result shown
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with in-house model assistance; AVX2 call sites and the pack4bits read by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XKBM66O27ZR5D4NWZ7NGGIZQULUBB4KI/)

At sets I and II, `polyw1_pack` stores 16 bytes per 12-byte step (`poly.c:2169`), so its last store ends 4 bytes past the 192-byte packed polynomial. `challenge()` packs `PARAM_K` polynomials after µ into `buf[CRHBYTES + PARAM_K * POLW1_SIZE_PACKED]` (`sample.c:931`, `:935`), so the last store writes 4 bytes past `buf`. Signing (`sign.c:115`) and verification (`:186`) both call it; the 4 bytes were zero for 1,000 random w1. `polyz_unpack` loads 32 bytes per step (`poly.c:2062`), and in `polyvecl_uniform_gamma1` it reads up to 17, 15 and 12 bytes past the KDF output `outbuf` at the three sets (`polyvec.c:372`, `:380`). At set I, `pack4bits_avx2` loads 32 bytes from the 16-byte hint-count array (`packing.c:347`, `:459`). The NEON tree's `polyw1_pack` (`poly.c:2009`) and challenge buffer (`sample.c:825`) are identical. The post reported these loops in the NEON tree of a later release.

AddressSanitizer builds with 64 bytes of slack on keys and signatures report the 16-byte stack write in `polyw1_pack` at sets I and II, in signing and, in a separate process, in verification. They also report the `polyz_unpack` reads at all three sets and the `pack4bits_avx2` read at set I; the signatures verify.

Fix: Store the last vector of `polyw1_pack` through a 16-byte temporary, and load the last `polyz_unpack` vector and the `pack4bits_avx2` input through zero-padded temporaries.

### Reproducing

```sh
sh sign-01/reproduce_avx2_stack_tails.sh
```

The script builds the three AVX2 sets with recoverable AddressSanitizer (set III halts at its first report), signs and verifies in separate processes, and requires the reports above and a valid signature. It takes about 10 seconds.

## sign-01-16: `reject_uniform` advances by 13 bytes instead of 11 in its tail loop, breaking cross-implementation interoperability

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Aigis-Sig+ I, II and III: Reference and AArch64 implementations under both `-DUSE_ICCS` and `-DUSE_SHA3`, and AVX2 under `-DUSE_ICCS` (9 of 12 trees under `-DUSE_ICCS`, 6 of 12 under `-DUSE_SHA3`); AVX2 under `-DUSE_SHA3` and all three NEON trees are unaffected
Discovery: Trivial
Exploitation: About 1 in 24,372 matrix polynomials (1 in 6,093, 1,524 and 436 key pairs at sets I, II and III) diverges from Algorithm 22, so Reference and AVX2 `-DUSE_SHA3` builds reject each other's honest signatures on those keys; the matrix distribution remains uniform, and the negative-length `memcpy`/`memmove` overrun has probability about 2^-130 (USE_ICCS) or 2^-126 (USE_SHA3) per polynomial
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #331](https://github.com/ngcc-dev/ngcc-harness/issues/331)

Algorithm 22 (`Parse`, physical p. 28) and Algorithm 23 (`ExpandA`, p. 29) expand each matrix polynomial from contiguous 11-byte chunks (four 22-bit candidates `< q = 4,171,777`). In the second `while (ctr < n && pos + 11 <= buflen)` tail loop of `reject_uniform` (`Reference_Implementation/Aigis-Sig+-*/poly.c:299–343`; identical in `Additional_Implementation/aarch64/.../poly.c`; and in `Optimized_Implementation/avx2/.../sample.c:820–864` under the `#else` branch of `#ifdef USE_SHA3`, compiled under `-DUSE_ICCS`), the code unpacks `t[0..3]` from `buf[pos..pos+10]`, then redundantly re-unpacks `t[0]` using two `pos++` increments (`:317–320`, AVX2 `:838–841`) before executing `pos += 11;` (`:322`, `:843`). Each tail-loop iteration therefore advances `pos` by 13 bytes instead of 11.

The redundant `t[0]` unpack reproduces the same 22-bit value and does not duplicate any coefficient. Whenever `ctr < 512` still holds after one tail iteration, the next read skips two fresh, unused XOF bytes (`buf[pos+11..12]`), so every matrix coefficient remains independent and exactly uniform over `[0, q-1]` (zero distribution bias; verified across 832,000 polynomials). The output nevertheless diverges from Algorithm 22 at an exact rate of `4.103 × 10^-5` per polynomial (1 in 24,372), or 1 in 6,093, 1,524 and 436 key pairs at sets I, II and III (empirically 14/416,000 under `-DUSE_ICCS` and 20/416,000 under `-DUSE_SHA3`, vs 0/416,000 for AVX2 `-DUSE_SHA3`).

Under `-DUSE_SHA3`, the AVX2 tree uses `uniform_x4` / `rej_uniform_avx2` (`sample.c:319–441, 654–715`), which advances by 11 bytes cleanly. Reference and AVX2 `-DUSE_SHA3` builds therefore disagree on public keys and reject each other's honest signatures on diverging seeds (confirmed end to end at all three sets, e.g. DRBG seeds 14177, 322 and 495, while seed 0 produces identical keys and signatures that cross-verify). Under `-DUSE_ICCS`, Reference, AArch64 and AVX2 share the defect and agree with each other while diverging from Algorithm 22 and from the NEON tree's `reject_uniform_ref`.

If the tail loop runs at `pos == buflen - 11` or `buflen - 12` without reaching `ctr == 512`, `reject_uniform` returns `pos = buflen + 2` or `buflen + 1`, making `len = len - pos` negative (`-2` or `-1`) before `memcpy`/`memmove` in `poly_uniform` (confirmed synthetically on an all-`0xFF` buffer). Exact dynamic programming shows that under a uniform XOF this requires ~17 rejections in a ~20-candidate tail and occurs with probability `2^-130.35` per polynomial under `-DUSE_ICCS` and `2^-126.23` under `-DUSE_SHA3` (`2^-120.42` across 56 polynomials at set III), so it is unreachable in practice.

Fix: Remove the four redundant `t[0] = buf[pos++]; …` lines in `reject_uniform` across all six Reference and AArch64 `poly.c` files and all three AVX2 `sample.c` files.

### Reproducing

```sh
sh sign-01/reproduce_reject_uniform_pos13.sh
```

The script checks all twelve trees by source, builds Reference and AVX2 shared libraries for all three sets under both `-DUSE_ICCS` and `-DUSE_SHA3`, verifies matrix divergence and end-to-end `-DUSE_SHA3` cross-verification failure on pinned seeds against seed-0 controls, checks the synthetic negative-length return on `reject_uniform`, and computes the exact divergence and overrun probabilities. About 45 seconds.

## sign-01-17: AVX2 and NEON signing norm checks abort mid-polynomial on secret-dependent blocks

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Aigis-Sig+ I, II and III AVX2 (`Optimized_Implementation/avx2`, runtime-verified across Sets I–III under GCC and Clang and both `-DUSE_ICCS` and `-DUSE_SHA3` in full-matrix audit runs; representative subset executed in the standalone witness) and NEON (`Additional_Implementation/neon`, verified by source inspection only via `neon_compat.h`, not compiled or executed on ARM) implementations; Reference and AArch64 implementations lack `poly_emulate_z` and `poly_emulate_w0_cs2` and use branchless `poly_chknorm`
Discovery: Moderate
Exploitation: On rejected signing attempts, a local timing, branch-trace or instruction-count observer distinguishes which 8-coefficient block and which polynomial violated the norm bound (Callgrind `+828` to `+942 Ir/call` across failing index 0 vs 511); accepted signatures never take the early-return branches, and no key recovery is shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #487](https://github.com/ngcc-dev/ngcc-harness/issues/487)

Section 9 of `sign-01-spec.pdf` (physical p. 49) states that "existing design and implementation of Aigis-Sig+ follow a constant-time design paradigm, where the execution time is independent of secret-dependent values." Across all three AVX2 trees (`Optimized_Implementation/avx2/Aigis-Sig+-{I,II,III}/pspm.c`, byte-identical) and all three NEON trees (`Additional_Implementation/neon/Aigis-Sig+-{I,II,III}/pspm.c`, differing only in `#include "neon_compat.h"` at line 5), however, the signing norm checks in `poly_emulate_z` (`pspm.c:108–111`, Sets I–III) and `poly_emulate_w0_cs2` (`pspm.c:303–304` at Set I; `:441–444` at Sets II–III) abort mid-polynomial on every 8-coefficient vector via `if (check_norm(...)) return 1;`. This directly regresses from the AVX2 tree's own branchless `poly_chknorm` (`poly.c:316–336`), which accumulates all vector comparison masks with `_mm256_or_si256` (`vpor`) before a single `_mm256_movemask_epi8` after the loop; `pspm.c` even leaves unused `uint32_t res = 0;` declarations at `:70` and `:276`. In addition, the AVX2 and NEON `sign.c` (`:118–132`) short-circuit per polynomial across `PARAM_L` and `PARAM_K` (jumping to `rej` on the first failing polynomial), unlike the Reference and AArch64 implementations' branchless `polyvecl_chknorm` and `polyveck_chknorm`.

In separate full-matrix AVX2 audit runs across Sets I–III under both `-DUSE_ICCS` and `-DUSE_SHA3`, GCC 15.2 (`-O2 -mavx2` and the shipped Makefile `-O3 -march=native -mtune=native -fomit-frame-pointer -mpopcnt`) emits 4 (2 for Set I `w0`) `vpmovmskb; test; jne` mid-loop branches per iteration (`-Os` emits `call check_norm; test; jne`), and Clang 21.1.8 (`-O2`/`-O3`/`-Os`) emits 4 (2 for Set I `w0`) `vtestps; jne` branches; Valgrind 3.26 Memcheck (`ctgrind`, keeping the challenge `c` 100% untainted) confirms across all Sets I–III × `{GCC, Clang} -O3` × `{-DUSE_ICCS, -DUSE_SHA3}` that branchless `poly_chknorm` reports `0` errors on tainted inputs, whereas `poly_emulate_z` and `poly_emulate_w0_cs2` each report `64` conditional-jump errors (`16 × 4` or `32 × 2` blocks; `0` untainted). The NEON trees were verified by source inspection only (identical `pspm.c` apart from `#include "neon_compat.h"` and byte-identical `sign.c`) and were not compiled or executed on ARM.

The standalone witness script below executes a representative AVX2 subset: `objdump` disassembly across Sets I–III under shipped GCC flags (`-DUSE_ICCS` and `-DUSE_SHA3`) and Clang (`-DUSE_ICCS`); Valgrind Memcheck on standalone `poly_emulate_z`/`poly_emulate_w0_cs2` vs `poly_chknorm` across Sets I–III (`-DUSE_ICCS`, GCC and Clang `-O3`) plus Set I (`-DUSE_SHA3`, GCC `-O3`); an OR-accumulated (`res |= check_norm(...)`) patched control on Sets I–II (GCC `-O3`, `-DUSE_ICCS`), which drops all `64` Memcheck errors to `0` while preserving rejection behavior; Callgrind over `1,000` calls on Sets I–II (GCC `-O3`, `-DUSE_ICCS`, failing coefficient index `0` vs `511`), measuring `~0 Ir/call` loop delta for `poly_chknorm` (`14`–`88 Ir` total) compared with `+828 Ir/call` (`+828,029`–`+828,096 Ir`, Sets I–II) for `poly_emulate_z` and `+942 Ir/call` (`+942,042`–`+942,067 Ir`, Set I) / `+891 Ir/call` (`+891,042`–`+891,061 Ir`, Set II) for `poly_emulate_w0_cs2`; and end-to-end `msig_sign` on AVX2 Set I (GCC `-O3`, `-DUSE_ICCS`, tainting only `s1|s2|t0` in `sk` while leaving `rho|key|hashpk`, `y`, `w1` and `c` untainted), producing `0` clean errors versus `1,389`–`1,460` tainted errors directly hitting `poly_emulate_z` (`pspm.c:108–111` via `sign.c:119`) and `poly_emulate_w0_cs2` (`pspm.c:303–304` via `sign.c:123`).

The early-return branches execute only on rejected signing attempts; accepted signatures complete every block and polynomial without taking them. For a uniform mask `y` independent of `c·s1`, the marginal per-coordinate bound-violation probability is independent of `(c·s1)_i`, although here `c` is coupled through `w1 = HighBits(A·y)`, and `pspm.c` immediately precedes the norm loop with the `c->coeffs[i] != 0` branch already noted in `sign-01/constant_time.md`. No physical timing measurement or key recovery is shown.

Fix: Accumulate all `check_norm` masks in `poly_emulate_z` and `poly_emulate_w0_cs2` with bitwise OR (`vpor`) across the entire polynomial before returning (matching `poly_chknorm`), and accumulate the polynomial-loop rejection flags across `PARAM_L` and `PARAM_K` in AVX2 and NEON `sign.c:118–132` before branching to `rej`.

### Reproducing

```sh
sh sign-01/reproduce_avx2_emulate_norm_branch.sh
```

The script checks all twelve trees by source (NEON is checked by source inspection only and not executed on ARM) and checks `sign-01-spec.pdf` §9 (p. 49), verifies `objdump` mid-loop branches across AVX2 Sets I–III under shipped GCC (`-DUSE_ICCS` and `-DUSE_SHA3`) and Clang (`-DUSE_ICCS`), runs Valgrind Memcheck on standalone `poly_emulate_z`/`poly_emulate_w0_cs2` against `poly_chknorm` and untainted controls across Sets I–III (`-DUSE_ICCS`, GCC and Clang `-O3`) plus Set I (`-DUSE_SHA3`, GCC `-O3`), checks an OR-accumulated (`res |= check_norm(...)`) patched control and Callgrind instruction deltas (1,000 calls, index 0 vs 511) on Sets I–II (GCC `-O3`, `-DUSE_ICCS`), and runs end-to-end `msig_sign` taint on Set I (GCC `-O3`, `-DUSE_ICCS`). It takes about 15–20 seconds.

## sign-01-18: Key generation rejection sampling indexes 8-KiB and 1-KiB tables under SHA3 and branches on secret XOF candidates across all trees

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Aigis-Sig+ I, II and III across all twelve trees (AVX2 and Reference verified at runtime; NEON and AArch64 identical by source), under both shipped `-DUSE_SHA3` (`speed*_sha3` and normative §5.2 SHA3 instantiation) and `-DUSE_ICCS` (`PQCgenKAT_sign*_iccs` / harness; `-DUSE_NICCS_API` in NEON)
Discovery: Moderate
Exploitation: A local cache- or branch-trace observer during key generation learns secret-dependent rejection masks across at least 128 64-byte cache lines (`idx[256][4]`, 8,192 B, `>= 128` lines depending on alignment), at least 16 lines (`popcount[256]`, 1,024 B, `>= 16` lines depending on alignment), and secret-dependent cumulative output store addresses `&a[ctr]` under `-DUSE_SHA3`, or per-candidate rejection branches and refill counts across all trees; under an ideal XOF this leaks bits of the raw keygen XOF stream `XOF(rnd || nonce)` rather than directly revealing accepted `s1`/`s2` coefficients, and no cache/timing measurement or key recovery is shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #488](https://github.com/ngcc-dev/ngcc-harness/issues/488)

Section 9 of `sign-01-spec.pdf` (physical p. 49) states that the design and implementation "follow a constant-time design paradigm, where the execution time is independent of secret-dependent values." Both shipped builds—`-DUSE_SHA3` (the default `all` Makefile target `speed*_sha3` and normative §5.2 SHA3 instantiation) and `-DUSE_ICCS` (the shipped KAT target `PQCgenKAT_sign*_iccs` and NGCC harness flag; `-DUSE_NICCS_API` in the NEON Makefiles)—violate this claim during `msig_keygen` secret-polynomial sampling (`polyvecl_uniform_eta1` for `s1` and `polyveck_uniform_eta2` for `s2`).

Under `-DUSE_SHA3`, all three AVX2 trees (`Optimized_Implementation/avx2/Aigis-Sig+-*/poly.c`, byte-identical) and all three NEON trees (`Additional_Implementation/neon/Aigis-Sig+-*/poly.c`, byte-identical; verified by source inspection only) compute an 8-bit acceptance mask `t` from the secret keygen XOF stream in `rej_eta1_avx` (`poly.c:748,753,767,771` AVX2) and `rej_eta2_avx` (`:891,896,910,914` AVX2) and use `t` to index two static lookup tables: `idx[256][4]` (`0x2000` = `8,192` bytes, spanning `>= 128` 64-byte cache lines depending on alignment, `poly.c:338` AVX2 / `:281` NEON) and `popcount[256]` (`0x400` = `1,024` bytes, spanning `>= 16` 64-byte cache lines depending on alignment, `poly.c:596` AVX2 / `:539` NEON), even though the AVX2 Makefiles already enable `-mpopcnt`. In the same loops, the compacted vectors are written to secret-dependent cumulative output offsets via `_mm256_storeu_si256((__m256i *)&a[ctr], tmp)` (`poly.c:751,894` AVX2; `:694,792` NEON) and `_mm_storeu_si128((__m128i *)&a[ctr], tmp0)` (`poly.c:770,913` AVX2; `:713,811` NEON), leaking the running acceptance count `ctr` across cache lines of the `2,048`-byte polynomial `a` (`PARAM_N = 512` `int32_t` coefficients) even if `idx[t]` and `popcount[t]` were removed alone. Tail coefficients fall back to scalar branching loops `rej_eta1_ref` (`poly.c:632`) and `rej_eta2_ref` (`:779`).

Auditing all twelve trees expands the scope beyond issue #488's `eta1`-only `-DUSE_ICCS` check:
- Under `-DUSE_ICCS`, AVX2 `polyveck_uniform_eta2` also calls branching `rej_eta_5` (`polyvec.c:533–565`, branches at `:548–560`, at Set I where `ETA2 = 5`) and `rej_eta_1` (`polyvec.c:31–86`, branches at `:50–82`, at Sets II–III where `ETA2 = 1`), alongside `polyvecl_uniform_eta1`'s `rej_eta_1`.
- All six Reference and AArch64 trees (`Reference_Implementation/Aigis-Sig+-*/poly.c` and whitespace-identical `Additional_Implementation/aarch64/Aigis-Sig+-*/poly.c`, AArch64 verified by source inspection only) execute the same branching `rej_eta_1` (`:93–149`, branches at `:113–145`) and `rej_eta_5` (`:236–268`, branches at `:251–263`) under both `-DUSE_ICCS` and `-DUSE_SHA3`.
- The three NEON KAT Makefiles pass `-DUSE_NICCS_API` (rather than `-DUSE_ICCS`), routing `polyvecl_uniform_eta1` and `polyveck_uniform_eta2` (`neon/.../polyvec.c:172,322`) to branching `rej_eta_1` (`neon/.../poly.c:821`, called at `:896,901`) and `rej_eta2_ref` (`neon/.../poly.c:722`, called at `:964,969`), while NEON `speed*_sha3` uses `idx[t]`, `popcount[t]`, and `&a[ctr]` stores. All 12/12 submitted trees are therefore affected.

Valgrind 3.26 Memcheck (`ctgrind`, untainted controls reporting `0` errors throughout) confirms the table lookups, secret-offset stores, and branches across separate full-matrix audit runs (GCC 15.2 `-O3` and Clang 21.1.8 `-O3` across Sets I–III) and the faster standalone witness script below (GCC `-O3` across AVX2 Sets I–III, Reference Set I, and Set I E2E `msig_keygen`, plus Clang `-O3` on AVX2 Set I `-DUSE_SHA3`):
- **AVX2 `-DUSE_SHA3`** (`s1` and `s2`, only `rnd` tainted): `714`/`1,365`/`2,590` errors across Sets I/II/III in full-matrix audit runs (identical under GCC and Clang), and `731`/`1,373`/`2,614` on the witness seed (Sets I–III GCC plus Set I Clang in the witness), hitting `rej_eta1_avx`, `rej_eta2_avx`, `rej_eta1_ref` and `rej_eta2_ref`.
- **AVX2 `-DUSE_ICCS`** (`s1` and `s2`): `2,840`/`5,536`/`10,380` errors with a wrapped KDF in audit runs (identical under GCC and Clang), and `2,898` (audit Set I) / `2,874`/`5,444`/`10,330` (witness Sets I–III GCC) unwrapped with `drng.c`, hitting `rej_eta_1` and Set I `rej_eta_5`.
- **Reference Set I**: `2,840` (`-DUSE_ICCS`) / `2,804` (`-DUSE_SHA3`) in audit runs (`2,874` / `2,854` in witness GCC runs), hitting `rej_eta_1` (`poly.c:113–145`) and `rej_eta_5` (`poly.c:251–263`).
- **End-to-end `msig_keygen`** (AVX2 Set I, tainting only `randombytes`): hits `rej_eta1_avx`/`rej_eta2_avx`/`rej_eta1_ref`/`rej_eta2_ref` under `-DUSE_SHA3` (`1,138` audit / `1,202` witness vs `0` clean) and `rej_eta_1`/`rej_eta_5` under `-DUSE_ICCS` (`5,144` witness vs `0` clean), while untainted keys produce verifying signatures. A standalone 128-coefficient reimplementation control of a table-free branchless masked `rej_eta_1` (not a drop-in patch to `poly.c`) produces `0` Memcheck errors and identical coefficients.

Under an ideal XOF, observing acceptance masks `t`, cumulative store offsets `&a[ctr]`, per-candidate branch outcomes, or refill counts reveals bits of the secret keygen XOF stream `XOF(rnd || nonce)` (which candidates were rejected) and refill counts rather than directly revealing the accepted `s1`/`s2` coefficients themselves. No physical cache/timing measurement or key recovery is shown.

Fix: Replace `idx[t]` and `popcount[t]` in AVX2 and NEON `rej_eta1_avx`/`rej_eta2_avx` with register-only lane compaction and `_mm_popcnt_u32` (already enabled by `-mpopcnt`), and replace both the secret-dependent cumulative stores `_mm256_storeu_si256((__m256i *)&a[ctr], tmp)` / `_mm_storeu_si128((__m128i *)&a[ctr], tmp0)` (`poly.c:751,770,894,913`) and the conditional `a[ctr++]` branches in `rej_eta_1`, `rej_eta_5`, `rej_eta1_ref` and `rej_eta2_ref` across all twelve trees with oblivious compaction (e.g., an `O(N log N)` butterfly/sorting-network compaction) or fixed-length masked writes across the output array `a` (for Aigis-Sig+'s `PARAM_N = 512` across `PARAM_L + PARAM_K ∈ {4, 8, 15}` polynomials in one-shot key generation, this is a bounded, unmeasured small local cost); KAT outputs remain unchanged.

### Reproducing

```sh
sh sign-01/reproduce_keygen_eta_table_branch.sh
```

The script checks all twelve trees by source (including `&a[ctr]` stores; NEON and AArch64 by source inspection only) and `sign-01-spec.pdf` §9 (p. 49), checks `nm -S` symbol sizes of `idx` (`0x2000`, `>= 128` 64-byte lines) and `popcount` (`0x400`, `>= 16` 64-byte lines) on AVX2 `-DUSE_SHA3` `poly.o`, runs Valgrind Memcheck on AVX2 Sets I–III (`-DUSE_SHA3` and `-DUSE_ICCS`, GCC `-O3`, plus Set I `-DUSE_SHA3` Clang `-O3`), Reference Set I (`-DUSE_ICCS` and `-DUSE_SHA3`, GCC `-O3`), and end-to-end `msig_keygen` (AVX2 Set I, GCC `-O3`) against untainted controls and a standalone table-free branchless `rej_eta_1` reimplementation control (not a drop-in patch to `poly.c`). It takes about 15–20 seconds.

## sign-01-19: Hint generation uses secret-derived coefficient tests and rejects attempts whose inputs are not in the returned signature

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Aigis-Sig+ I, II and III across all twelve trees for the pre-`pack_sig` total-weight rejection; the scalar coefficient tests are in the six Reference/AArch64 trees (GCC machine code verified only on Reference Set I), while the six AVX2/NEON trees use source-inspected SIMD coefficient logic; the `NHW` block early return is source-audited in all twelve but was not exercised by the live deterministic run
Discovery: Moderate
Exploitation: A local branch-trace or timing observer can distinguish coefficient outcomes and a rejected hint attempt before any signature is packed; accepted-signature reconstruction does not make that rejected attempt's `tmp`/`w1` inputs public, but no physical timing measurement, secret recovery, or all-tree runtime result is shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #580](https://github.com/ngcc-dev/ngcc-harness/issues/580)

Section 9 (`sign-01-spec.pdf`, physical p. 49) says that execution time is independent of secret-dependent values. Figure 6 (p. 50) marks the post-gate second `r0`, `v`, `MakeHint`, `h`, and their rejection path as non-sensitive, while §9.1 (p. 51) requires rejection sampling and its intermediate values to remain masked before acceptance. That accepted-path classification does not establish that the inputs to an unpublished, rejected attempt are public.

In Reference Set I, `sign.c:125–141` computes `r0 = w0 - c·s2`, then `v = r0 + c·t0 = w0 - c·s2 + c·t0`, reduces it modulo `q`, and calls `polyveck_make_hint(&h, &tmp, &w1)` before `pack_sig`. Thus the coefficient arguments are `(a,b) = (v mod^+ q, w1)`. For an accepted signature only, verification computes `u = A·z - c·t1·2^d = w1·2γ2 + v`, so `v = u - w1·2γ2` is reconstructible from public values. On a hint-rejected attempt, no `(z,c,h)` triple is packed and the attempt's `tmp` and `w1` are not recovered from the eventual signature. The earlier formula that included an extra `w1·2γ2` term in the signing-side `a` was incorrect and is withdrawn.

All twelve trees were checked by source: each calls `polyveck_make_hint` and executes `if (n > OMEGA || n == -1) goto rej;` before `pack_sig`, and each has an `if (s > NHW) return -1;` block-weight exit in `polyvec.c`. The six Reference/AArch64 trees use scalar `make_hint` (`rounding.c:86–90`), whose short-circuit condition tests `a` and `b`. Unmodified Reference Set I compiled by GCC 15.2 at both `-O2` and `-O3` contains the conditional unsigned `ja` at function offset `0x82`. The available Clang is not host-matching and its object could not be disassembled by host `objdump`, so no Clang result is claimed. The six AVX2/NEON trees instead use `sec_make_hint` SIMD comparisons by source inspection; their coefficient path was not executed here, and their total-weight rejection and `NHW` early return remain relevant source-level control flow.

The standalone witness instruments only temporary copies of Reference Set I (`-DUSE_SHA3`) to log the nonce, `n`, coefficient-call count, and hashes of `tmp` and `w1`. Its deterministic run verified 88 accepted signatures and observed 89 hint attempts: message 87, nonce 2 produced `n = 78 > OMEGA = 72` after all 1,024 coefficient calls, followed by an accepted, verifying signature on that message. There were zero `NHW` early rejections and zero out-of-domain coefficient inputs in this run; consequently, the block early return is not claimed as dynamically observed. The rejected attempt's logged `tmp_hash=2057c53b2dd7f6d9` and `w1_hash=bb72627dee0c9921` belong to an attempt for which no signature was packed.

A temporary branchless scalar-coefficient control was exhaustively compared with the submitted expression for all 8,343,554 pairs `(a,b)` with `0 <= a < q` and `b ∈ {0,1}` (the post-`amodq` domain and the only distinction made by `b`). Original and control builds produced byte-identical instrumented traces and accepted signatures, and the control's `make_hint` had no conditional branch at GCC `-O2` or `-O3`. This is a functional coefficient-rewrite control only: it does not remove the `polyvec.c` block exit or the signer's total-weight rejection, and the instrumented signer is not a constant-time certification.

Fix: use branchless coefficient masks and fixed-work block/total-weight accumulation before any rejection, with rejected-attempt control flow included in the side-channel analysis rather than inferring safety from accepted-signature reconstructibility. If rejected-attempt traces are in scope, masking or another retry-countermeasure is still required; moving the final branch alone is insufficient.

### Reproducing

```sh
sh sign-01/reproduce_make_hint_rejected_branch.sh
```

The script audits all twelve trees by source, checks the specification pages, disassembles unmodified Reference Set I at GCC `-O2`/`-O3`, uses Clang only if host-matching, runs the deterministic rejected-attempt trace, exhaustively checks the branchless coefficient expression, and compares original/control traces and signatures. Dynamic execution and machine-code inspection are limited to Reference Set I; NEON, AArch64, and AVX2 are source-audited only, and no physical-channel or key-recovery claim is made.
