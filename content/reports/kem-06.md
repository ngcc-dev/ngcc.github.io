<!-- synchronized report: kem-06/report.md -->
Candidate: BRA
Family: Code-based (rank metric)
Archive: [BRA.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/BRA.zip) (SHA-256: `612a3fe69c7a28fae7ca87a226d29e67a9cffb6ce9e4cbe54ac9de37f7650d7a`)

## kem-06-1: Malformed inputs drive the BRA decoder out of bounds

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BRA-128, -256 and -512 reference and optimized decapsulation from remote ciphertexts
Discovery: Moderate
Exploitation: Random malformed ciphertexts reliably crash BRA-128 and BRA-256, and a ciphertext computed from the public key crashes all three sets; attacker-controlled memory corruption beyond termination is not demonstrated
Credit: Dariia Porechna ([@dariolina](https://github.com/dariolina)); remote-ciphertext extension independently reported by Zhenyu Xiong and Mingsheng Wang; public-key-derived ciphertext and BRA-512 extension by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-09-22
Original source: [ngcc-dev/ngcc-harness PR #6](https://github.com/ngcc-dev/ngcc-harness/pull/6)
Follow-up source: [GitHub issue #72](https://github.com/ngcc-dev/ngcc-harness/issues/72)

After an honest BRA-128 key generation, encapsulation, and decapsulation, changing secret-key byte 0 and decapsulating the otherwise honest ciphertext reaches an unchecked bound in the augmented-Gabidulin decoder. `rbc_qpoly_left_div2` initializes a signed counter to `k-1`, decrements it once per division iteration without checking for exhaustion, and passes it as the unsigned `p2_degree` argument to `rbc_qpoly_mul2`. The latter checks the polynomials' stored degrees, not the explicit iteration bounds it actually uses.

AddressSanitizer consequently reports a heap-buffer-overflow when `rbc_qpoly_mul2` reads `p2->values[j]` past the four-coefficient allocation at `qpoly.c:458`. The same defective control flow exists in all three submitted parameter-set sources.

The original deterministic witness reaches the bug after one-byte secret-key corruption. [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §6.5](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf) further show that an ordinary remote adversary can reach the same decoder failure with ciphertext input alone: 30/30 random malformed ciphertexts crashed each of BRA-128 and BRA-256, while BRA-512 and all BRQC controls did not crash. We reproduced the quick ciphertext-only experiment. This upgrades the issue from a corrupted-key robustness defect to remotely reachable unsafe decapsulation. It demonstrates reliable denial of service and an attacker-influenced out-of-bounds read, but not memory disclosure, key recovery, confidentiality loss, or control-flow exploitation. Under the classification policy, that demonstrated termination-only impact is Low.

A ciphertext with `u = 0`, a zero salt, `v[j] = 0` for `j < k` and `v[j] = c·A(g[j])` for `j ≥ k`, where `A` annihilates the first `k` entries of the public `g`, makes the decoder input independent of the secret key and leaves `V1_result` a constant. Each quotient term then has degree `k`, one more than the counter allows, so `rbc_qpoly_mul2` truncates it, the remainder never shrinks, and the counter wraps. GCC and Clang builds of all six BRA trees with the Makefile flags die, with SIGSEGV or, in the GCC reference builds of BRA-128 and -256, with SIGABRT from stack-smash detection. The random-ciphertext crashes have a second cause. `rbc_elt_inv(b_lead_coeff_inv, b_lead_coeff_inv)` (`qpoly.c:577`) is called in place, and `rbc_elt_inv` overwrites its input on the first iteration (`rbc_elt.c:286–295`). The inverse is therefore wrong for every element other than 0 and 1, and a non-monic divisor's leading term never cancels. Honest decoding had a monic divisor in 100 of 100 round trips at BRA-128 and BRA-512. With only that call fixed, 0 of 20 random BRA-128 and BRA-256 ciphertexts crashed, against 20 of 20 unfixed, while the public-key-derived ciphertext still crashes.

The decoder must reject an exhausted or negative division bound, validate the explicit multiplication degrees against both input and output allocations, and must not call `rbc_elt_inv` in place.

### Reproducing

```sh
make -C kem-06 exploit
sh kem-06/reproduce_ciphertext_crash.sh
sh kem-06/reproduce_decoder_crash.sh
```

The first target completes an honest round trip, then repeats decapsulation after changing only secret-key byte 0 and requires ASan to identify the unchecked q-polynomial access. Its narrow sanitizer ignore-list excludes a separate pre-decoder stack-redzone access in the submitted field multiplier so that the decoder witness can be reached; no decoder code is modified. The second command fetches the pinned public artifact and runs short random-ciphertext trials against all three unmodified BRA reference sets, with BRA-512 as the non-crashing control. The third command builds all six trees with their Makefile flags and checks an honest round trip. It requires the public-key-derived ciphertext to kill decapsulation, while a copy of `qpoly.c` whose division stops at a negative counter returns normally.

## kem-06-2: Reference field multiplication touches one limb past its output

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BRA-128 and BRA-256 reference implementations
Discovery: Trivial
Exploitation: Every field multiplication performs an out-of-bounds read-modify-write; no remote nonzero overwrite is demonstrated
Credit: Further extension to Dariia Porechna's analysis
Date: 2026-09-22
Original source: [ngcc-dev/ngcc-harness PR #6](https://github.com/ngcc-dev/ngcc-harness/pull/6)

Further extension to Dariia Porechna's analysis: the reference `rbc_elt_ur_mul` loop iterates `j` through `ELT_SIZE` inclusive and writes `o[j+offset]`. For the 67- and 83-bit fields, `ELT_SIZE` is 2, `offset` becomes 1, but `rbc_elt_ur` contains only three limbs. The `j = 2` iteration therefore reads and writes limb 3, one limb past the declared output. This is a real C out-of-bounds access rather than an ASan layout artifact: placing an exact-size output at a guard-page boundary makes the submitted function fault for both fields.

The access occurs in normal operation. `rbc_elt_mul` allocates an exact-size `rbc_elt_ur` on its stack and calls this routine; the polynomial multiplication used by honest key generation, encapsulation, and decapsulation calls `rbc_elt_mul`. A full ASan build stops during honest BRA-128 key generation at this access. The guard-page witness also provides two useful controls: multiplication returns when the following page is writable, and the 127-bit BRA-512 reference routine stays within its four-limb output when the following page is inaccessible. The optimized BRA-128 and BRA-256 sources likewise allocate four limbs and do not have this exact bound mismatch.

For canonical 67- and 83-bit operands, the fourth-limb contribution is mathematically zero, so ordinary layouts usually rewrite the adjacent word without changing its value. This limits the demonstrated impact to undefined behavior and possible faults on a hard allocation boundary; the audit has not shown attacker-controlled nonzero corruption, key recovery, or a remote KEM break. The reference loop should stop when `j + offset == ELT_UR_SIZE`, or the output representation should explicitly include the padding limb.

### Reproducing

```sh
make -C kem-06 exploit-field
```

The ordinary, unsanitized guard-page test confirms faults for GF(2^67) and GF(2^83), then confirms GF(2^127) as an in-bounds negative control.

## kem-06-3: The decoder address trace gives a candidate-specific key-recovery route

Severity: High
Status: Lead
Layer: Side-channel
Affected: Reference implementations, all three parameter sets
Discovery: Non-trivial
Exploitation: Exact BRA-128 secret-support recovery from an address-trace oracle; full-key costs are modeled, not executed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; recovery extension by Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-23
Follow-up source: [Sun Shuzhou's PKC Forum post of 2026-10-04](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5ZU7YRLNCOLVVV3RHDBKQFSDETQVTTRY/)

BRA decryption computes `v-u*y` using private `y` and the public ciphertext (`src/bra.c:277-288`). The augmented-Gabidulin decoder derives pivot `next` from discrepancies in that word and uses `next` directly to load and store `u0` and `u1` (`src/augmented_gabidulin.c:184-205`). Its memory-address trace is therefore a rank oracle on a secret-key-dependent word. The final KEM ciphertext comparison and fallback selection are masked, but occur after the decoder.

Further extension to the original analysis: Sun shows that ciphertexts `(u,v)=(1,t)` reveal membership in the secret support `E_y`, and that intersections with public random subspaces recover the full support adaptively. Instrumented formal BRA-128 decapsulation recovered `E_y` exactly for 3/3 keys in 3,443, 5,044, and 6,467 queries. Guessing the remaining `x` support and solving the resulting linear system gives modeled full-key costs of about `2^49.9`, `2^57.4`, and `2^71.5` at the three levels; a sharper accounting is lower.

No physical cache channel or wall-clock signal was demonstrated, BRA-256's real-decoder support experiment did not converge, and the final algebraic phase was not run at full parameters. The exact address-trace oracle plus a candidate-specific recovery chain warrants High / Lead. Although the specification explicitly claims that running time leaks no sensitive decoder information (physical p. 17), Critical under the side-channel policy requires end-to-end key recovery or forgery, which is not shown here.

Constant-time fix (local-to-moderate; High consequence floor): the decoder already computes the pivot and swap masks without branches. Scanning all positions and selecting `u0[next]` and `u1[next]` with masks removes the indexed access. The candidate-specific recovery route keeps the classification at High regardless of that remediation cost.

### Reproducing

Inspect `src/kem.c:214`, `src/bra.c:277-288`, and `src/augmented_gabidulin.c:184-205` under `Implementations/Reference_Implementation/BRA-128/`; the same pivot code is present in BRA-256/512. See `constant_time.md` for the source trace. The full recovery extension has no public reproducer and remains a Lead.

## kem-06-4: Ignored padding bits make ciphertexts malleable without changing the key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: BRA-128, BRA-256, and BRA-512 reference and optimized implementations (the optimized trees by source)
Discovery: Trivial
Exploitation: One decapsulation query on a byte-distinct copy of the challenge ciphertext
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

The `u` and `v` encodings end with 5 unused bits each, which `rbc_vec_from_string` ignores (`rbc_vec.c:789-809`). Decapsulation compares the re-serialized decoded vectors rather than the received bytes (`kem.c:241-252`), and the key hashes those re-serialized vectors (`kem.c:265-266`). Every honest ciphertext therefore has 1,023 byte-distinct variants that decapsulate to the same key. The submission claims IND-CCA2 security, which is trivially violated.

The specification's Algorithm 9 (§3.4) compares the received `(u, v)` with the re-encryption as algebraic values; it defines no byte parser or rule for accepting alternative wire encodings. The submitted byte parser discards the padding bits before the check, so the implementation never compares the original ciphertext bytes.

Extended on 2026-10-17: the optimized implementations of BRA-128, BRA-256, and BRA-512 use the same parser and comparison. In `Implementations/Optimized_Implementation/BRA-{128,256,512}/src/`, `kem.c` and `rbc-*/rbc_vec.c` are byte-identical to the reference files (`cmp`). The only other differences are the carry-less multiplication and squaring code in `rbc_elt.c` and the matching element-size macros in the `rbc_*.h` headers. `rbc_vec_from_string` and the helpers it calls (`rbc_elt_set_coefficient_vartime` and the zeroing routines) are unchanged. The optimized builds were checked by source only and were not run.

### Reproducing

```sh
python3 kem-06/reproduce_padding_alias.py
```

## kem-06-5: Secret-key expansion depends on the external DRBG

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BRA-128, -256 and -512 reference implementations
Discovery: Trivial
Exploitation: A serialized secret key changes meaning if the external RBG implementation changes; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

BRA stores a seed and reconstructs its secret supports and polynomials by resetting a local `random_source` from that seed (`parsing.c:56–89`). `random_source_seed_with_len` is a direct call to the external `init_random_number` (`lib/random_source/random_source.c:27–32`). Correct decapsulation therefore depends on the particular ICCS DRBG stream, although this operation is deterministic key expansion rather than fresh randomness.

The shipped implementation works with its bundled `drng.c`; the Low impact is key-format and implementation interoperability. The expansion should use a scheme-defined XOF.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-06-5
```

## kem-06-6: Short ciphertexts and public keys reach BRA's fixed-size parsing

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BRA-128, -256 and -512 reference and optimized decapsulation and encapsulation
Discovery: Trivial
Exploitation: A caller-supplied short ciphertext or public-key buffer causes an out-of-bounds read; no disclosure or key recovery is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; encapsulation extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Y2MQUP3EMML3ZFWM5NWM3SZN65PQAFHN/)
Follow-up source: [GitHub issue #215](https://github.com/ngcc-dev/ngcc-harness/issues/215)

All six `kem_dec` wrappers discard `ct_len_bytes` and pass `ct` to `bra_decaps`. Its parser reads two fixed-length vectors and the salt at fixed offsets (`src/parsing.c:166–169`). If the supplied buffer is actually shorter than the ciphertext size, the parser reads beyond it before rejecting the ciphertext. The forum post reports an AddressSanitizer reproduction on reference BRA-128; our certificate checks the same source path in all six trees. An out-of-bounds read is confirmed, but the available evidence does not show secret disclosure or a cryptographic break.

Extended on 2026-12-12: all six `kem_enc` wrappers also discard `pk_len_bytes` (`KEM_BRA-128.c:50`). `bra_encaps` copies `BRA_PUBLIC_KEY_BYTES` of the key into the G and H inputs (`src/kem.c:124`, `:136`) and parses it at fixed offsets (`src/parsing.c:122–129`). A public key one byte short, in a heap buffer of exactly the declared length, gives an AddressSanitizer heap-buffer-overflow read of the full key length at `src/kem.c:124` in all six trees, and `kem_enc` returns 0. Full-length keys encapsulate and decapsulate cleanly to equal keys.

### Reproducing

```sh
python3 kem-06/reproduce_short_ciphertext.py
sh kem-06/reproduce_short_public_key.sh
```

This source certificate checks the missing length guard and fixed-offset reads. The sanitizer observation is attributed to the forum post, not rerun by this command. The shell script builds the six trees with recoverable AddressSanitizer and requires the public-key over-read and clean full-length round trips; it takes about 30 seconds.

## kem-06-7: Failed hash or seeding allocations give zero coins and public-derived keys

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All three BRA parameter sets, reference and optimized implementations
Discovery: Moderate
Exploitation: If one helper allocation fails, encapsulation returns success under coins an attacker can compute, or key generation returns a key whose secret is computable from public data; the shared secret follows from the public key and ciphertext; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; zero-state consequences and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5QU7CXJYH4SUXPNMRIM2LQ6Z3LMAXICB/)

Encapsulation zero-initialises `theta` and derives it with `pseudohash` without checking the status (`src/kem.c:95,126`). The coin expander is then seeded through `random_source_seed_with_len`, which drops the status of `init_random_number` (`lib/random_source/random_source.c:30`, called at `src/bra.c:171`). Key generation seeds its secret-key expander through the same function (`src/bra.c:63`). The contest helpers return an error without writing their output when an internal allocation fails. `theta` then stays zero, or the expander runs from its all-zero initial state, and `kem_enc` or `kem_keygen` returns 0.

In all six trees the witness fails one of these allocations. With the theta hash or the coin seeding failing, an attacker who holds only the public key and the ciphertext runs the public encryptor with the zero-state coins, confirms the result against the ciphertext, decodes the message and computes the returned shared secret. With the secret-key seeding failing, the attacker reproduces the zero-state secret, checks it against the public key and decrypts honest encapsulations. Unfaulted controls fail every check.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-06/reproduce_zero_coins.sh
```

The witness wraps `malloc` to fail exactly the targeted allocation and runs each case with an unfaulted control.

## kem-06-8: Transposing the ideal code puts maximal-minors key recovery below the BRA targets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: BRA-128, -256 and -512 parameters in the specification's cost model (ω = 2); BRA-256 and -512 for every ω up to 3
Discovery: Non-trivial
Exploitation: Estimated classical key-recovery costs of 2^116.0, 2^166.5 and 2^321.8 at the specification's ω = 2, and 2^149.9, 2^205.4 and 2^371.7 at ω = 2.807; no attack executed
Credit: Tianrui Wang, Anyu Wang, Yuxuan Li, Qicheng Teng and Bo Pang; exponent sensitivity, cost replay and transposition check by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23
Original source: [Wang et al., *Decoding Cost Lens: Cost Estimation for Code-Based Cryptography*, ePrint 2026/2994](https://eprint.iacr.org/2026/2994), §4.4 and Tables 6–7
Follow-up source: the BRQC, BRA and C-Multi-UR-AG teams' replies of [2026-11-25](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/75FDLOEPQAYGUJS4KFKKZPTMLJPOSKST/), [2026-11-28](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5UF2PKWBR3B46V5DURMFKBZDE72E73II/), [2026-11-30](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FHP4FNBQKNBHXDBTWUEJUKGLWB5KGHBR/) and [2026-12-03](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GYMY7PS65WWR27H3RSPHB637DYAOW24S/); [Wang et al.'s reply of 2026-12-03](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GSS7AW5OCQ35DMZWGJD235T4JQC5NVYM/)

The public key gives `s = x + h·y` in `R = F_(2^m)[X]/⟨P(X)⟩`, where the secrets `x` and `y` have ranks `w_x` and `w_y` (Algorithm 3). The specification treats this as a rank-decoding instance over `F_(2^m)` with two blocks of length `n`, and prices the maximal-minors (MM) attack on it at 2^194, 2^304 and 2^556 with ω = 2 (Table 6, "Attack-2n", physical p. 30). In all three sets `n` is nearly twice `m`.

`P(X)` has coefficients in `F_2` and is irreducible (physical pp. 8, 14 and 16), so `F_2[X]/⟨P⟩` is a copy of `F_(2^n)` inside `R`. Multiplication by `h` is linear over that field too. The same relation is therefore a rank-decoding instance over `F_(2^n)` with two blocks of length `m`. If an element of `R` is written as an m × n binary matrix, this is the transposed matrix, and transposition keeps the rank. The transposed instance has shorter blocks and a larger extension degree, so MM has fewer unknowns and more equations for each minor. As exponents of 2:

| Set | Specification's instance, ω = 2 | Transposed, ω = 2 | ω = 2.807 | ω = 3 | Target |
|---|---:|---:|---:|---:|---:|
| BRA-128 | 194.6 | 116.0 | 149.9 | 158.0 | 128 |
| BRA-256 | 304.7 | 166.5 | 205.4 | 214.7 | 256 |
| BRA-512 | 555.9 | 321.8 | 371.7 | 383.6 | 512 |

The first column reproduces Table 6 with the same search, so the drop comes from the transposition alone. The specification sets ω = 2 as its conservative choice (physical p. 29), and under it all three sets are below target. BRA-256 and BRA-512 stay below target for every ω up to 3. BRA-128 is above its target at ω = 2.807 and 3; in the same model its cost reaches 2^128 near ω = 2.29. Wang et al.'s zero-direction variant (ZD-MM) lowers the ω = 2 costs to 2^112.1, 2^161.8 and 2^316.8.

These are cost estimates in the specification's own model: operation counts without constants, and MM equations assumed independent. No decoding was run.

In a [2026-11-25 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/75FDLOEPQAYGUJS4KFKKZPTMLJPOSKST/), the BRA team, with the BRQC and C-Multi-UR-AG teams, disputes the paper's ZD-MM model. They say its equation counts do not show that the matrices have the ranks it needs, and that it has not been run on an instance. They also say that the number of independent equations depends on the order of the blocks and is the minimum over all orders, as in their ePrint 2025/668. The costs claimed here are ordinary MM on overdetermined systems, the case the reply accepts, and their counts are already that minimum. At the cheapest configurations the equations outnumber the unknowns by 1.9%, 5.5% and 1.1% at BRA-128, -256 and -512, so the estimates need those equations to be independent, as the specification's Table 6 assumes. That reply did not address the transposition. The ZD-MM figures above are the paper's and have not been validated.

In a [2026-11-28 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5UF2PKWBR3B46V5DURMFKBZDE72E73II/), the same teams argue that transposition does not apply to rank decoding. Expanding an `F_(q^m)`-linear code over `F_q` gives a MinRank instance, and transposing it gives no `F_(q^n)`-linear code, because the expansion is only `F_q`-linear. They say the same holds for the ideal codes of BRA and BRQC. The argument is right for a generic `F_(q^m)`-linear code but not for this one. Here the code is the graph of multiplication by `h` in `R`, which commutes with the subring `F_2[X]/⟨P⟩ = F_(2^n)`, so the code is `F_(2^n)`-linear as well. Writing `T(u)` for the rows of the m × n binary matrix of `u`, which are elements of `F_(2^n)`, `s = x + h·y` becomes `T(s) = T(x) + H·T(y)`, with an m × m matrix `H` over `F_(2^n)` computed from `h` alone. The transposition check below confirms this identity and the ranks at all three sets, using the implementation's field moduli and the specification's `P(X)`. It also shows that a generic `F_(2^m)`-linear map of the same size fails the identity, and it recovers the secret of a toy instance (m = 5, n = 7) by solving the transposed form from the public data. The reply also repeats its ZD-MM objection, which does not affect the ordinary-MM costs. Those costs still assume that the MM equations of the transposed instance are independent; that has not been tested.

A 2026-11-30 reply asked for a derivation proving a one-to-one correspondence between the solution sets. The [derivation posted on 2026-12-02](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GZRMD45MTFA5SF3FJHCHKK2FAPWY5OJ2/) shows that `T` is a rank-preserving ring isomorphism from `R` onto `F_(2^n)[Y]/⟨f(Y)⟩`, where `f` is the modulus of `F_(2^m)`. `T` therefore maps the solutions of the original instance one to one onto those of the transposed instance, in both syndrome and generator form. Wang et al. confirmed the ring-isomorphism argument on 2026-12-03. The BRA team's replies of the same day do not dispute the derivation. They call it new analysis, say that ideal-code schemes with `m < n` may be substantially weaker than claimed, and ask for the reduction to be stated publicly.

### Reproducing

```sh
python3 security/rank_mm_costs.py --report-id kem-06-8
python3 kem-06/reproduce_transposed_instance.py
```

The first witness tests each `P(X)` for irreducibility, reproduces Table 6 on the specification's instance, and recomputes the transposed ordinary-MM and ZD-MM exponents to the paper's three decimals. The second is the transposition check. For each set it draws `h` and secrets of the specified ranks, computes `s` in `R`, and checks `T(s) = T(x) + H·T(y)` over `F_(2^n)`, the ranks, and the direct sum of the transposed supports. It also checks the generic-map control and solves the toy instance. It takes about 7 seconds.

## kem-06-9: An unlocked reference count lets concurrent KEM calls free the quotient-ring modulus under each other

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six BRA reference and optimized implementations (`src/rbc-*/rbc_qre.c`); run for BRA-128 reference and optimized and BRA-512 reference
Discovery: Trivial
Exploitation: Two threads of one process making KEM calls at once crash the process or make the library call `exit(1)`; every call that completed returned the correct result
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #148](https://github.com/ngcc-dev/ngcc-harness/issues/148)

The quotient-ring modulus and its inverse table are file-scope globals with a plain `static int` reference count (`src/rbc-67/rbc_qre.c:10–13` at BRA-128; the same lines in `rbc-83` and `rbc-127`). `rbc_qre_init_modulus` allocates and fills them when the count is 0 and increments it (`:24–36`); `rbc_qre_clear_modulus` decrements it and frees both when it reaches 0 (`:45–52`). `kem_keygen`, `kem_enc` and `kem_dec` call init on entry and clear on exit (`src/kem.c:47/68,109/154,198/288`), and the `bra.c` functions they call do so again (`src/bra.c:46/121,155/235,264/303`). Nothing locks the count, so one call can free or rebuild the modulus while another uses it. A lost update can also leave the count at 0 during a call, and `rbc_qre_mul` or `rbc_qre_inv` then prints "Call to rbc_qre_mul with uninitialized modulus" and calls `exit(1)` (`:344–347,364–367`). The ICCS API does not promise thread safety.

We built the trees with the Makefile flags (reference `-O2`, optimized `-O3 … -flto`), serialised the ICCS DRBG, and gave each of two threads its own key pair and ciphertext. With both threads decapsulating 100 times at once, 7 of 10 BRA-512 reference processes died of SIGSEGV. Of 10 BRA-128 optimized processes, 5 exited through the library's `exit(1)` and 1 died. Concurrent `kem_enc` and `kem_keygen` at BRA-128 also killed most processes. The same calls one after another in one thread never failed (2,000 correct decapsulations per control).

No completed call returned a wrong key, and nothing was exposed.

Fix: Build the modulus once (a constant table or `pthread_once`) instead of per call, and return an error instead of calling `exit(1)`.

### Reproducing

```sh
sh kem-06/reproduce_concurrent_modulus.sh
NGCC_LONG=1 sh kem-06/reproduce_concurrent_modulus.sh
```

The script checks the reference count in all six trees and builds BRA-128 reference and optimized with the Makefile flags and the ICCS DRBG serialised. For `kem_dec` and `kem_enc`, a one-thread control must be correct and exit normally, and four two-thread processes must die or exit. It takes under a minute; `NGCC_LONG=1` uses ten processes and adds `kem_keygen` (about 1.5 minutes).

## kem-06-10: `rbc_vec_set_random_from_support` leaks secret seeds through branches, secret-indexed writes, and frequent extra DRBG refills in BRA-256

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All six submitted BRA trees ({Reference,Optimized}_Implementation/BRA-{128,256,512}), across kem_keygen, kem_enc, and kem_dec (secret-key expansion and FO re-encryption)
Discovery: Trivial
Exploitation: Valgrind Memcheck flags secret-dependent branches and secret-indexed o[position % size] accesses in isolated secret-key expansion (1,095 BRA-128 / 1,620 BRA-256 errors) and encryption (2,158 / 3,205 errors, vs 0 untainted); in BRA-256 (37.11% rejection rate), 270/1,000 secret keys and 153/500 fixed-key FO re-encryptions trigger 1–2 extra SM3-DRBG refills (+26,077 Callgrind Ir in Optimized -O3), producing a +6,798-cycle (96.4% paired win rate) timing delta in Optimized -O3 -flto secret-key expansion and +6,798 cycles (59.1%, z≈5.8) in full unmodified Optimized kem_dec on a single fixed key; no key recovery is demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted in the 2026-11-15 constant-time review; BRA-256 extra-DRBG-refill timing channel, fixed-key kem_dec measurement and full call-graph audit); independently reported with Valgrind and disassembly confirmation by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #360](https://github.com/ngcc-dev/ngcc-harness/issues/360)

This channel was first noted at the source-audit level in `kem-06/constant_time.md` on 2026-11-15, is distinct from the decoder pivot-indexing finding (`kem-06-3`), and is promoted here with dynamic confirmation and measurement of the stronger BRA-256 extra-DRBG-refill timing leak. `rbc_vec.c`, `bra.c`, `parsing.c`, and `kem.c` are byte-identical (`cmp`) between `Reference_Implementation` and `Optimized_Implementation` at all three parameter sets (`rbc-67`, `rbc-83`, `rbc-127`), with identical line numbers.

With `copy_flag = 1`, `rbc_vec_set_random_from_support` (`src/rbc-{67,83,127}/rbc_vec.c:248–329`, reached via `rbc_qre_set_random_from_support` → `rbc_poly_set_random_from_support`) draws an initial `random1_size = 2 * support_size` byte buffer (`:255,:261`) and leaks secret-seed outputs through three mechanisms:
- **Rejection, collision, and conditional DRBG refill**: each byte is tested against `position < size * (256 / size)` and `rbc_elt_is_zero(o[position % size])` (`:268`), indexing directly into `o[position % size]` (`:268–269`, spanning `31`, `41`, and `56` 64-byte cache lines across BRA-128/256/512). Whenever `2 * support_size` bytes do not yield `support_size` distinct accepted coordinates, `:275–277` invokes an extra `random_source_get_bytes` call into the SM3-DRBG. In BRA-256 (`size = 161`), integer division gives `256 / 161 = 1`, rejecting `95/256` (`37.11%`) of all bytes (compared with `5.47%` at BRA-128 and `13.67%` at BRA-512), making extra SM3-DRBG refills common.
- **Secret-bit branches**: the second pass branches on occupancy `if (rbc_elt_is_zero(o[i]))` (`:287`) and on every linear-combination bit `if (random2[k] & 0x1) rbc_elt_add(...)` (`:290`), spanning `1,048`, `1,560`, and `2,580` bits for `(x, y)` and `2,064`, `3,084`, and `4,906` bits for `(r1, r2, e)` across BRA-128/256/512. Support generation also uses a rejection loop at `rbc_vec.c:184`.

Secret seeds reach `rbc_vec_set_random_from_support` in every KEM operation, including five calls per `kem_dec`: `kem_keygen` → `bra_pke_keygen` (`src/bra.c:80–81`); `kem_dec` → `bra_pke_decrypt` (`:276`) → `bra_secret_key_from_string` (`src/parsing.c:77–78`); and `kem_enc` plus `kem_dec` FO re-encryption (`src/kem.c:129,225`) → `bra_pke_encrypt` (`src/bra.c:192–194`). This contradicts the constant-time claims in `kem-06-spec.md` §5 (physical p. 17) and §8 (physical pp. 30–31).

Measured dynamically with GCC 15.2.0 and Valgrind 3.26.0 (full-audit measurements across all three levels, Reference `-O2` and Optimized `-O3` / `-O3 -flto`):
- **Disassembly** (Makefile flags without `-flto`): `rbc_vec_set_random_from_support` retains `33` conditional branches in Reference `-O2` and `31` in Optimized `-O3` at all three parameter sets.
- **Valgrind Memcheck** (`BRA-128` and `BRA-256`, Reference and Optimized): `0` errors on untainted controls; `1,095` (BRA-128) / `1,620` (BRA-256) errors in isolated `bra_secret_key_from_string` with `sk_seed` tainted (both Ref and Opt, hitting `Conditional jump or move` at `rbc_vec.c:184,268,287,290` and `Use of uninitialised value of size 8` on secret-indexed `o[position % size]` at `:268–269`); `2,158` / `3,205` errors in isolated `bra_pke_encrypt` with `theta` tainted; and `28,122` (Ref) / `27,881` (Opt) at BRA-128 and `47,649` (Ref) / `47,328` (Opt) at BRA-256 in full `kem_dec`.
- **Extra SM3-DRBG refills** (`--wrap` over 1,000 16-bit LE `sk_seed`s): `BRA-128` (`size = 121`, `5.5%` reject) triggers `0/1,000` extra refills (`5:1000`); **`BRA-256` (`size = 161`, `37.11%` reject)** triggers 1–2 extra SM3-DRBG refills in **`270/1,000` (`27.0%`)** of secret keys (`5:730, 6:253, 7:17`, with `id=1` at 5 calls and `id=16` at 7 calls; `rbc_elt_add` in `[711, 842]`, `Δ = 131`); `BRA-512` (`size = 221`, `13.7%` reject) triggers `1/1,000`. In fixed-key `BRA-256` FO re-encryption over 500 pre-generated honest ciphertexts (from DRNG seed `0..47`, where the fixed key's own `sk_seed` expansion already takes 1 extra refill for a baseline of 18 `random_source_get_bytes` calls per `kem_dec`), **`153/500` (`30.6%`)** honest ciphertexts trigger 1–2 extra SM3-DRBG refills (`18:347, 19:128, 20:25`; `ct0` = 18 calls vs `ct33` = 20 calls; all 500 shared secrets match).
- **Callgrind `Ir`** (`BRA-256`, repeat control `0`): for `bra_secret_key_from_string` (`id=1` [5 calls] vs `id=16` [7 calls]), `+29,721 Ir` (`204,581 → 234,302`) in Reference `-O2` and `+26,077 Ir` (`181,952 → 208,029`) in Optimized `-O3`, all attributable to `rbc_vec_set_random_from_support`. For full Optimized `kem_dec` on the fixed key (`ct0` vs `ct33`), `+24,814 Ir` (`16,748,312 → 16,773,126`).
- **Local RDTSC timing** (`BRA-256`, interleaved pairs): in `bra_secret_key_from_string` (`id=1` vs `id=16`), `+7,018` cycles (`+14.94%`, `95.6%` paired win rate, `z = +28.8` vs A/A `0` cycles, `46.5%`, 1,000 pairs) in Reference `-O2` and **`+6,798` cycles (`+16.68%`, `96.4%` paired win rate, `z = +29.3` vs A/A `0` cycles, `46.2%`)** in Optimized `-O3 -flto` (with `+7,084` / `+6,798` cycles over 2,000 pairs in the full audit run). In **full unmodified Optimized `-O3 -flto` `kem_dec` on a single fixed key** (`ct0` vs `ct33`, 1,000 pairs), **`+6,798` cycles (`+0.22%`, `59.1%` paired win rate, `z = +5.76`)** vs A/A `-770` cycles (`49.3%`, `z = -0.44`). No key recovery is demonstrated.

Fix: Replace the variable-iteration rejection/refill loop and secret-indexed `o[position % size]` writes with constant-time oblivious placement (for example, a fixed-draw Fisher–Yates shuffle or oblivious sort over all coordinates) and replace the `if (random2[k] & 0x1)` branch with masked `rbc_elt_add`. Because changing the sampling map alters `(x, y)` and `(r1, r2, e)` for a given seed, KATs must be regenerated.

### Reproducing

```sh
sh kem-06/reproduce_rbc_vec_support_timing.sh
```

The default witness checks the cited source lines and Reference/Optimized byte-identity across all six trees, counts conditional branches in `BRA-256` `rbc_vec_set_random_from_support` disassembly, verifies the exact `--wrap` refill sweeps (`0/1,000` BRA-128 control; `270/1,000` BRA-256 secret keys `5:730, 6:253, 7:17`; `153/500` BRA-256 fixed-key FO re-encryptions `18:347, 19:128, 20:25`), verifies a positive paired cycle timing delta on `BRA-256` `bra_secret_key_from_string` (`id=1` vs `id=16`, 1,000 pairs + A/A control) in Reference `-O2` and (when AVX2+PCLMUL are present) Optimized `-O3 -flto`, and—when `valgrind` and `<valgrind/memcheck.h>` are installed—verifies `0` untainted errors versus `1,620` tainted Memcheck errors hitting `rbc_vec.c:184,268,269,287,290`. It takes about 21 seconds. The BRA-512 sweep, `bra_pke_encrypt` / full `kem_dec` Valgrind runs, Callgrind `Ir`, and full fixed-key Optimized `kem_dec` timing above are from the separate full audit run.

## kem-06-11: Withdrawn — abstract Algorithm 4 tuple draw does not fix `seedexpander` byte-consumption order

Severity: Info
Status: Withdrawn
Layer: Implementation
Affected: None (withdrawn); Algorithm 4 in kem-06-spec.pdf defines an abstract seeded tuple draw without specifying a byte-level seedexpander consumption order
Discovery: Trivial
Exploitation: None; no normative interoperability violation is established without a specification-defined seed-to-output mapping
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; review and withdrawal analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #381](https://github.com/ngcc-dev/ngcc-harness/issues/381)

Withdrawn on 2026-12-22. In `kem-06-spec.pdf` (p. 14), Algorithm 4 writes `(r_1, e, r_2) ←_θ S^{(n,n,n)}_{(w_{r_1}, w_e, w_{r_2})}` as an abstract seeded draw from a product set, without defining the byte-level RBC sampling algorithms or requiring a specific order for consuming `seedexpander` bytes across components (cf. `kem-06-5`, which already records the unspecified SM3-DRBG / sampler dependency). Across all six submitted BRA trees (`{Reference,Optimized}_Implementation/BRA-{128,256,512}`), `bra_pke_encrypt()` (`src/bra.c:182–194`) splits `support_re` and invokes `rbc_qre_set_random_from_support()` sequentially in order `(r1, r2, e)`. Because Algorithm 4 fixes no normative byte-consumption order, testing the `(r1, e, r2)` consumption order on that sampler imposes one possible convention rather than establishing a deterministic interoperability defect. The same withdrawal applies to sibling C-Multi-UR-AG (`kem-10-9`). This ID is retained to record the withdrawal, not as an active vulnerability.

## kem-06-12: Clang compiles `rbc_elt_ur_mul` single-bit masking into secret-bit conditional branches across all reference trees

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BRA-128, BRA-256 and BRA-512 Reference_Implementation builds under Clang 21.1.8 (`-O2` and `-O3`, all three reference trees); GCC 15.2 (`-O2`/`-O3`) and all three Optimized_Implementation PCLMUL trees are unaffected
Discovery: Moderate
Exploitation: Local branch traces on individual bits of a secret first operand (`e1`) inside `rbc_elt_ur_mul`; isolated tests cover all three Reference trees and a wrapper-limited BRA-128 decapsulation run confirms a secret-tainted `e1` path at Clang `-O2`, but public-first `rbc_qre_mul` calls are not evidence and no keygen/encapsulation, physical timing, or key-recovery claim is made
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #577](https://github.com/ngcc-dev/ngcc-harness/issues/577)

Both `kem-06-spec.pdf` §5 (physical p. 17, `kem-06-spec.md:593`) and §8 (`kem-06-spec.md:1076`) explicitly state that both the reference and optimized implementations follow constant-time programming principles with no secret-dependent conditional branches. In all three reference trees (`Reference_Implementation/BRA-{128,256,512}/src/rbc-{67,83,127}/rbc_elt.c:410–439`), unreduced binary-field multiplication `rbc_elt_ur_mul(o, e1, e2)` scans every bit of `e1` and masks pre-shifted copies of `e2` via arithmetic multiplication:
`uint64_t multiplier = (e1[offset] >> shift) & 0x1; o[j+offset] ^= multiplier * shifts[shift][j];`.

The secret-`e1` claim is call-site-specific. In the audited BRA-128 `bra.c` calls, key generation uses `rbc_qre_mul(s, h, y)`, encapsulation uses `rbc_qre_mul(u, h, r2)` and `rbc_qre_mul(tmp, s, r2)`, and decryption uses `rbc_qre_mul(tmp, u, y)`. The first polynomial (`h`, `s`, or public ciphertext `u`) is public and flows through `rbc_poly_mulmod_sparse` / `rbc_kar_mul` to the `e1` side; these calls therefore do not themselves establish secret-`e1` leakage even when the second operand is secret. Other decoder/inversion call sites require individual attribution, and the registered end-to-end witness does not print source-call-site labels.

Disassembly (`objdump -d`) across all six submitted trees establishes a sharp compiler split:
- **Clang 21.1.8 `-O2` (all `3 / 3` Reference trees):** SSE2-vectorizes the first pair of 64-bit limbs in `o[j+offset]`, leaving the odd third limb (`RBC_{67,83,127}_ELT_SIZE + 1 = 3`) as a scalar tail that Clang lowers to a bit-test conditional jump `bt %r9,%r8; jb` on each bit of `e1`.
- **Clang 21.1.8 `-O3` (all `3 / 3` Reference trees):** hoists `test $0x1,%dl; je` around the entire inner XOR loop, branching directly on every bit of `e1`.
- **GCC 15.2.0 (`-O2` and `-O3`) and all `3 / 3` Optimized trees:** GCC compiles `multiplier * shifts[shift][j]` branchlessly (`neg; and; xor`), and `Optimized_Implementation/BRA-{128,256,512}` replaces schoolbook `rbc_elt_ur_mul` with carry-less `_mm_clmulepi64_si128` (`vpclmullqlqdq`), emitting `0` secret-bit branches under both GCC and Clang.

Valgrind 3.26 Memcheck confirms `0` errors on untainted controls and one secret-`e1` conditional-jump context in isolated `rbc_elt_ur_mul` for each of BRA-128, BRA-256, and BRA-512 under Clang `-O2` and `-O3` (`0` under GCC `-O2`). The registered wrapper-limited public BRA-128 `kem_dec` run at Clang `-O2`, with `sk_seed` tainted, reports `16` `rbc_elt_ur_mul` contexts against `0` under GCC `-O2` and `0` in the mask-barrier-patched Clang control. This establishes a secret-tainted-`e1` path in that tested decapsulation, but does not attribute the contexts to individual source call sites or test key generation, encapsulation, or public `-O3` decapsulation. The earlier `30`-context / `~3.92M`-hit unwrapped-run and `26`-context public-`-O3` figures are withdrawn because they are not produced by the registered witness. Replacing `multiplier * ...` with a barrier-protected all-ones mask eliminates the isolated branches at both Clang optimization levels. Distinct from `kem-06-2`, `kem-06-3`, and `kem-06-10`; the local fix and absence of a demonstrated physical attack support Low.

Fix: Replace `multiplier * shifts[shift][j]` in `rbc_elt_ur_mul` (`src/rbc-{67,83,127}/rbc_elt.c`) with an explicit all-ones bitmask `uint64_t mask = -multiplier;` protected by a compiler value barrier before `mask & shifts[shift][j]`.

### Reproducing

```sh
sh kem-06/reproduce_clang_rbc_ur_mul_branch.sh
```

The standalone witness checks `rbc_elt_ur_mul` in all three Reference trees and `_mm_clmulepi64_si128` in all three Optimized trees (plus `kem-06-spec.md` when present), verifies `objdump -d` across all six trees under GCC and Clang (`-O2`/`-O3`), and runs Valgrind Memcheck on isolated secret-`e1` tests across BRA-128/256/512 at Clang `-O2`/`-O3`. Public decapsulation Memcheck is limited to a wrapper-limited BRA-128 Reference run at Clang `-O2` against clean, GCC `-O2`, and patched controls; it does not attribute source call sites or claim all-API/all-tree runtime coverage.
