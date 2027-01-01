<!-- synchronized report: kem-12/report.md -->
Candidate: CTL
Family: Lattice-based
Archive: [CTL.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/CTL.zip) (SHA-256: `512caaf5fa04ea5ab51fb5eeee9e81f8c7c7c430b60727130067634bfb674d01`)

## kem-12-1: The specified CTL-512 public-key space has at most 256 bits of support

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CTL-512 specification and reference implementation
Discovery: Trivial
Exploitation: Approximately 2^256 key-generation trials
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [CTL submitters' 2026-09-23 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/H47RU2HKEEAZQOJNKMUFWNEJEHHSLPQQ/)

CTL-512 claims 512-bit security, but its normative short private-key format stores one 32-byte key-generation seed. The specification requires `f` and `g` to be regenerated deterministically from this seed and recomputes the public key as `h = f^-1 g mod q`.

Consequently, at most `2^256` public keys can be generated. An attacker can enumerate the seeds, recompute `h`, and compare it with the target public key; a match recovers the target trapdoor data. This ceiling is independent of the nominal lattice dimensions and is present in both the specification and submitted code.

### Proposed fixes

The [CTL submitters' response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/H47RU2HKEEAZQOJNKMUFWNEJEHHSLPQQ/) proposes a 64-byte CTL-512 key-generation seed, an expansion mechanism intended to preserve the target level, corresponding private-key and deterministic-regeneration changes, and a review of the complete entropy path. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id kem-12-1
```

The `kem-12-1` check verifies the short-key algorithms on physical PDF pages
24 and 28–36 and the corresponding reference constants.

## kem-12-2: CTL-512 returns only 384 shared-secret bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: CTL-512 reference adapter; the specification assigns a 64-byte output
Discovery: Trivial
Exploitation: The 384-bit output is 128 bits short of the required 512-bit encapsulated key; the key is also recoverable from (pk, ct) by enumerating the 48-byte message m (2^384, not run)
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [CTL submitters' 2026-09-23 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/H47RU2HKEEAZQOJNKMUFWNEJEHHSLPQQ/)

The CTL-512 adapter returns a 48-byte shared secret and instantiates the ciphertext hash component `c2` at 48 bytes. The specification assigns 64 bytes to CTL-512 `c2`.

The returned key therefore has at most 384 bits of delivered-key capacity and the ciphertext format contradicts the PDF. The NGCC [Submission Requirements](https://www.niccs.org.cn/niccs/Notice/lDop1mav.pdf) §2(2) require the encapsulated key to be at least as long as the corresponding classical security level. CTL-512 misses that explicit 512-bit target and is therefore Critical, even though this dimensional shortfall is not a separate IND-CCA attack. The CTL submitters acknowledge both findings; these reports remain scoped to the archived submission.

Extended on 2026-10-17: the encapsulation randomness is also only 384 bits, so lengthening the output alone would not reach the target. `kem_enc` draws a 48-byte seed (`KEM_AlgorithmInstance.c:68,84`), and `CTL_MK(3329, 2048, 48, ...)` sets `LVLBYTES = 48` (`ctl.h:249`). In `encapsulate_explicit_seed`, the seed is the message m. The code derives s from m (`api.c:677`), forms c1 from s and pk, and sets c2 = Hash_m(s) ⊕ m. It then derives the key from m alone (`api.c:708`). The rare retry path replaces m with H(m) (`api.c:691`), which is still a function of the seed. Given only (pk, ct), an attacker can enumerate the 2^384 values of m, re-encrypt each one, and match it against ct. This recovers the key without decapsulation queries, below the 512-bit target. The reference and optimized trees have the same lines. This extension was checked by source only. The enumeration was not run.

### Proposed fixes

For CTL-512's shared secret and `c2`, the [submitters' response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/H47RU2HKEEAZQOJNKMUFWNEJEHHSLPQQ/) proposes revising the length handling, key derivation, implementation, specification, documentation, test vectors, and validation. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id kem-12-2
```

The `kem-12-2` check verifies the CTL-512 output table and the corresponding
reference constants.

## kem-12-3: Reference CTL-512 multiplication branches on every bit of the encapsulation secret

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: CTL-512 (CTL-3329-2048) reference implementation; the optimized tree multiplies by NTT and is flat. Key generation in both trees
Discovery: Trivial
Exploitation: Secret-dependent instruction count and branch trace in encapsulation and in decapsulation's re-encryption; no shared-secret or key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

CTL encrypts by computing `c1 = round(h·s / k)` for a binary polynomial `s` derived from the message. The reference CTL-512 code does this with a schoolbook product whose inner loop skips zero coefficients of `s`: `if (b[j] == 0) continue;` (`kem3329.c:145`, called from `ctl_encrypt_3329` at `:452`). Encapsulation reaches it with the fresh `s` (`api.c:690`), and decapsulation reaches it with the decrypted `s` during re-encryption, before the comparison (`api.c:764`).

One call executes 25.5 million instructions for an all-zero `s`, 35.5 million at weight 1024 and 44.4 million at weight 2048. The optimized tree stays within 0.1% and returns the same ciphertext. The per-coefficient branch gives a local trace observer every bit of `s`, from which `m = c2 ⊕ Hash_m(s)` and the shared secret follow. Total time reveals only the weight of `s`, which is close to 1024 for honest messages. No extraction was attempted.

Key generation has a related one-time leak in both trees. `poly_inv_xn1_mod3329` inverts the private `f` by a polynomial Euclidean algorithm with degree-dependent loops and an `if (f != 0)` skip (`kem3329.c:163–191`, `:197`), and `mod3329_inv` divides secret-derived values with a data-dependent loop count (`:70–90`). Its consequence is unresolved.

Constant-time fix (easy, hence Low): use the NTT product of the optimized tree, or drop the skip; invert by a fixed-length exponentiation.

### Reproducing

```sh
sh kem-12/reproduce_s_branch.sh
```

The witness builds `ctl_encrypt_3329` from the archived reference and optimized CTL-3329-2048 trees and counts executed instructions under `valgrind --tool=callgrind` for `s` of weight 0 and 2048. It requires the reference count to grow by more than 50%, the optimized count to stay within 1%, and both trees to return the same ciphertext. It exits 77 without `gcc` or `valgrind`.

## kem-12-4: The printed key sampler rejected every tested draw, and the code compiles out its test and uses other α values

Severity: Low
Status: Confirmed
Layer: Design
Affected: CTL_128, CTL_256 and CTL_512 as specified (Algorithm 7, Table 1); the reference and optimized code do not follow Algorithm 7
Discovery: Moderate
Exploitation: None; an implementation that follows Algorithm 7 accepted no draw in 600 trials and would not return a key in practice, and the submitted keys come from an unspecified sampler with larger coefficients than Table 1 assumes; no security consequence shown
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance; acceptance-test measurements by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-04
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 9

Algorithm 7 (Sampler_fg, physical pp. 43–44) draws the squared embedding magnitudes of f̃ and g̃ independently and uniformly in [r², R²] (step 3a), with r = (α/3 + 2/(3α))·√q. Step 5 rounds f̃ and g̃ to f and g. Step 6 restarts unless |φ_i(f)|² + |φ_i(g)|² lies in [q/α², α²q] for every i. Before rounding, that sum is at least 2r², which is 1.84q at CTL_128 and 1.81q at CTL_256, above the upper bounds of 1.37q and 1.51q; at CTL_512 it is 1.78q, below the bound of 1.96q. Rounding moves the magnitudes, so this alone does not decide step 6. In 200 runs of steps 3–6 per set, as printed, no draw passed. On average 25, 61 and 235 of the 256, 512 and 1,024 embeddings were within the bounds, and the best draw had 39, 82 and 266. If the embeddings passed independently at these rates, a draw would pass with probability about 2^-855, 2^-1576 and 2^-2174. That is an estimate, not a proof, since rounding correlates the embeddings, but an implementation that follows the algorithm would not return a key in practice.

The submitted `keygen.c` instead draws the joint magnitude |φ_i(f)|² + |φ_i(g)|² uniformly in [r², R²] and splits it by an angle (reference CTL-257-512 `keygen.c:10991–10993`). All six trees set `CTL_ENFORCE_EMBED_CHECK` to 0 (`:28–29`), which compiles out the step 6 test (`:11010–11014`). With the test compiled in, including the code's own n/6 rounding slack, 2,000 of 2,000 sampled pairs failed it at each set, while the shipped builds generate keys. `keygen_solve_alpha`, documented as a bisection, returns 1.18 for n = 512 and 1.23 otherwise (`:11653–11663`), against α = 1.17, 1.23 and 1.40 in Table 1 (physical p. 27).

The submitted keys therefore come from a sampler that the specification does not describe. Their coefficients have standard deviation 0.58, 0.69 and 0.97, against Table 1's σ_f of 0.48, 0.47 and 0.64. With the official keys, PQC-X compute failure rates of about 2^-145, 2^-145 and 2^-180 for the worst key, against 2^-196, 2^-308 and 2^-426.1 in Table 1. Those remain out of reach within 2^80 decapsulations, and no security consequence is shown, hence Low.

Fix: Specify the joint draw that the code uses, replace step 6 by a test that rounded keys can meet or remove it, and align Table 1's α and σ_f with the code.

### Reproducing

```sh
sh kem-12/reproduce_sampler_acceptance.sh
python3 kem-12/reproduce_sampler_acceptance.py
```

The first script checks the sampler, the disabled test and the α selection in all six trees. It builds each reference set as shipped, and with the test compiled into an instrumented copy of `keygen.c`. Key generation must succeed in the shipped build, and none of 2,000 pairs may pass the test. It needs GMP and libquadmath and takes about 30 seconds. The second script runs steps 3–6 as printed 200 times per set with NumPy, and prints the radii, the bounds and the standard deviations. It takes under a second.

## kem-12-5: A failed allocation in CTL's EXPAND returns an unwritten shared-secret buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CTL-257-512, CTL-769-1024 and CTL-3329-2048 reference implementation; the optimized trees and the `中文资料` copies have the same `api.c` (by source)
Discovery: Moderate
Exploitation: If one fixed-size allocation in `EXPAND` fails, encapsulation, and decapsulation of an honest or tampered ciphertext, return 0 without writing the shared secret; the value returned is whatever the caller's buffer held; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #100](https://github.com/ngcc-dev/ngcc-harness/issues/100)

`EXPAND` (`api.c:56–68`) allocates `16 + seed_len` bytes and, if `malloc` returns NULL, returns from a `void` function without writing its output; it also discards the status of the contest `pseudoXOF` (`:66`). `make_secret` (`:172–178`) derives the shared secret through `EXPAND` and is the last step of `encapsulate_explicit_seed` and `decapsulate`, which then return 0 (`:708–710`, `:789–790`). `kem_enc` and `kem_dec` return 0 in turn, although `ctl.h:137–138` and `:172–173` promise a negative code and no secret on error. Algorithms 5 and 6 (physical pp. 42–43) always return `K = Hash_k(m)` or failure.

Failing exactly that allocation (32, 48 or 64 bytes) made `kem_enc` and `kem_dec` return 0 with the caller's buffer unchanged, at all three sets, for buffers pre-filled with `0x5A` and with zeros. For a tampered ciphertext the caller received its own buffer in place of the implicit-rejection key. Unfaulted controls agreed, and failing the wrapper's own first allocation returned −1.

The allocation is CTL's own and fixed in size. The returned value is not computed by CTL: it is the caller's prior buffer contents, which an outsider can predict only if the caller cleared or reused that buffer. `hash_and_sample_s`, `make_rr` and `make_kdf_seed_bad` (`:131–135`, `:94–98`, `:142–165`) ignore the same failures (by source).

Fix: Use a stack buffer in `EXPAND`, propagate the `pseudoXOF` status, and return a negative error from `encapsulate_explicit_seed`, `decapsulate` and the API wrappers.

### Reproducing

```sh
sh kem-12/reproduce_unwritten_secret.sh
```

The witness checks the cited lines, builds the three reference sets with the candidate Makefile's flags (GMP and libquadmath are needed), finds `make_secret`'s allocation in an unfaulted call, and fails it in encapsulation and in decapsulation of an honest and a tampered ciphertext. It takes about 16 seconds.

## kem-12-6: Static watermark kg_cw_max_v1_abs latches across calls, breaking CTL-3329-2048 short-key decoding and hanging keygen

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CTL-3329-2048 reference and optimized implementations (and identical `中文资料` copies) via public `kem_dec` and `ctl_3329_2048_decode_private_key`; the same static check is present in CTL-257-512 and CTL-769-1024 `keygen.c` but is mathematically unreachable through their public APIs
Discovery: Moderate
Exploitation: Passing a single malformed 3,105-byte short-format private key (`TAG_PRIVKEY_SHORT = 0x7B`) to public `kem_dec` or `ctl_3329_2048_decode_private_key` permanently breaks decoding of all valid short-format keys and causes every subsequent `kem_keygen` call in the process to spin in an infinite loop; no secret disclosure or memory corruption
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #322](https://github.com/ngcc-dev/ngcc-harness/issues/322)

`compute_w` and `compute_w_i16` track the maximum magnitude `|v1|` of the numerator `t1 = G·adj(g) + gamma2·F·adj(f)` in a file-static variable `kg_cw_max_v1_abs` (`keygen.c:254` in reference, `:257` in optimized) that is cleared only by the diagnostic helper `ctl_keygen_diag_reset` (`:563` / `:566`), which neither `api.c` nor `KEM_AlgorithmInstance.c` ever invokes. Instead of testing a per-call maximum against `lim1`, both functions update `kg_cw_max_v1_abs` monotonically and reject when `kg_cw_max_v1_abs >= lim1` (reference `CTL-3329-2048` `keygen.c:11193–11209`, `:11366–11382`; optimized `:11196–11212`, `:11369–11385`). Once any call reaches `lim1`, every later call to `compute_w` or `compute_w_i16` in the process returns `0`. Because `Zn(keygen)` retries in an unbounded `for (;;)` loop (`api.c:195–222`) and `Zn(decode_private_key)` calls `ctl_keygen_compute_w_3329` for `TAG_PRIVKEY_SHORT` (`api.c:409–416`), key generation hangs indefinitely and short-format private key decoding permanently fails, violating `ctl.h:61–66` (invalid keys must return `0`) and §3.5.4 / Algorithm 1 (physical pp. 31–33, 38–39).

In `CTL-257-512` and `CTL-769-1024`, public APIs cannot reach `lim1` (`4,260,814` and `2,130,407` at `scale_bits = 16`): `ctl_keygen_make_fg` bounds `sqrt(||f||_2^2 + ||g||_2^2) <= alpha·sqrt(q)` (`alpha = 1.18` and `1.23`), and both `solve_NTRU` and `ctl_rebuild_G_{257,769}` bound `|F_i|, |G_i| <= 31`, giving Cauchy-Schwarz ceilings of `18,765` and `172,537` (100 and 40 honest keygens reached at most `363` and `3,480`). In `CTL-3329-2048` (`gamma2 = 21`, `|F_i|, |G_i| <= 2047`, `lim1 = 1,065,203`), 65 honest keygens (15 reference, 50 optimized) stayed below `57,680` with zero `lim1` rejections, but `ctl_rebuild_G_3329_i16` reduces `G mod 3329` into `[-1664, 1664]`, which always passes the `2047` bound. Consequently, 50 of 50 random 3,105-byte `TAG_PRIVKEY_SHORT` inputs (random seed and random `F`) reached `compute_w_i16` and latched `kg_cw_max_v1_abs >= 1,065,203`.

In both reference and optimized `CTL-3329-2048`, honest keygen, encapsulation, and decapsulation of long- and short-format keys succeeded before the trigger. Passing one malformed 3,105-byte `TAG_PRIVKEY_SHORT` key to public `kem_dec` returned `-1` and caused subsequent `ctl_3329_2048_decode_private_key` and `kem_dec` on the valid short key to fail (`0` and `-1`), while valid long-format `kem_dec` still succeeded (`0`). A subsequent `kem_keygen` spun until killed after 3 seconds, whereas two back-to-back honest `kem_keygen` calls completed cleanly in an unpoisoned control process.

Fix: Compute `local_max_v1` in a function-local variable for the `scale_bits` loop and `lim1` check, and update `kg_cw_max_v1_abs` only as a read-only diagnostic counter.

### Reproducing

```sh
sh kem-12/reproduce_max_v1_latch.sh
```

The witness checks the static `kg_cw_max_v1_abs` comparisons in all six English `keygen.c` trees, builds reference and optimized `CTL-3329-2048` (AVX2, GMP, libquadmath and `timeout` are required), poisons `kg_cw_max_v1_abs` via one malformed `TAG_PRIVKEY_SHORT` key passed to public `kem_dec`, verifies permanent failure of valid short-key decoding alongside working long-key decoding and an unpoisoned keygen control, and confirms `kem_keygen` times out. It takes about 30 seconds.

## kem-12-7: Bitwise `&` instead of `+` in the mod-2 CRT parity lift halves the `c'` decoding radius, raising modelled CTL-257-512 and CTL-769-1024 honest DFR to 2^-29.6 and 2^-30.0

Severity: High
Status: Proof gap
Layer: Implementation
Affected: CTL-257-512 and CTL-769-1024, Reference_Implementation and Optimized_Implementation (and byte-identical 中文资料 copies); CTL-3329-2048 bypasses the faulty lift in normal execution via ctl_decrypt_3329_exact (its OOM NTT fallback fails 200/200 honest ciphertexts even when patched)
Discovery: Moderate
Exploitation: Exact 1D integer convolution of one coordinate over shipped keys gives single-coordinate failure lower bounds of 2^-38.55 (CTL-257-512) and 2^-39.96 (CTL-769-1024), and independent-coordinate model estimates of mean 2^-29.55 (worst-in-200 2^-28.67) and 2^-29.96 (worst-in-200 2^-27.85; up to 2^-21.45 under valid norm-passing failure boosting) — or 2^-44.50 and 2^-72.09 under Table 1's idealized σ_f — invalidating Theorem 2 well inside the 2^80 query ceiling and creating a secret-dependent failure oracle; no natural honest failure was observed in 20,000/10,000 trials and no key recovery was attempted
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; 1D-convolution DFR modelling and CTL-3329-2048 bypass analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #348](https://github.com/ngcc-dev/ngcc-harness/issues/348)

Algorithms 4, 6 and 9 (physical pp. 41–43, 45) decode `c' = (Q·f·c − f·ones − g·ones) mod qQ` (`Q = 2`) into `(-q, q]` before solving for `(e, s)`. In all three decryption routines, `c' mod q` is centered to `x ∈ [-(q-1)/2, (q-1)/2]` via `mq_snorm` and then lifted modulo `2q` to match the known parity `cp2 = parity(f + g)`:
`x += -(uint32_t)((x ^ cp2) & 1u) & -(uint32_t)q & (((x - 1) >> 16) & (2 * q));`
(`kem257.c:333–335` Ref / `:345–347` Opt, `kem769.c:354–356` Ref / `:366–368` Opt, `kem3329.c:739–741` Ref / `:897–899` Opt, and byte-identical `中文资料` copies). Because the second operator is bitwise `&` rather than `+` inside `(-(uint32_t)q + (((x - 1) >> 16) & (2 * q)))`, whenever a coefficient has the wrong parity (`|c'_u| > (q-1)/2`), the adjustment evaluates to `0` for `x > 0` (instead of `-q`) and to `(-(uint32_t)q) & (2*q) = 514` (`q = 257`), `1026` (`q = 769`) or `4610` (`q = 3329`) for `x <= 0` (instead of `+q`). Both branches leave the parity wrong and corrupt `c'_u`, so decoding succeeds if and only if every coefficient stays inside `[-(q-1)/2, (q-1)/2]`, halving the `c'` decoding radius from `(-q, q]` to `[-(q-1)/2, (q-1)/2]`. `CTL-3329-2048` bypasses this loop in normal execution via `ctl_decrypt_3329_exact` (`kem3329.c:514` Ref / `:672` Opt), which computes `c' mod 6658` directly; its OOM NTT fallback fails `0/200` honest ciphertexts even after patching the `&` typo.

Boundary sweeps over `max_u |c'_u|` confirm the sharp halved threshold in both Reference and Optimized builds: for `CTL-257-512`, `284/284` ciphertexts with `|c'| <= 128` succeeded while `0/216` with `|c'| ∈ (128, 257]` succeeded unmodified, rising to `215/216` with the `& -> +` patch (`c' = -257` lies outside `(-257, 257]`); for `CTL-769-1024`, `368/368` (`|c'| <= 384`) succeeded while `0/132` (`|c'| ∈ (384, 769]`) succeeded unmodified vs `132/132` patched; for `CTL-3329-2048`, `561/561` (`|c'| <= 1664`) and `239/239` (`|c'| ∈ (1664, 3329]`) succeeded unmodified via `ctl_decrypt_3329_exact`, whereas forcing its OOM NTT fallback failed `0/200` honest ciphertexts both unmodified and patched.

Table 1 and Figure 2 (physical p. 27) and §6.3 (pp. 51–52) claim honest DFR `2^-196` (`CTL-257-512`) and `2^-308` (`CTL-769-1024`) from the full `(-q, q]` radius. Even under Table 1's idealized Gaussian `σ_f` (`0.48` and `0.47`), halving the radius to `(q-1)/2` raises the modelled full-ciphertext `c'` DFR (under independent coordinates `1 - (1 - p_1)^n`) to `2^-44.50` (`p_1 = 2^-53.50`) and `2^-72.09` (`p_1 = 2^-82.09`) — already above `2^-80` independently of `kem-12-4`. Over real shipped keys (wider `σ_f ≈ 0.58` and `0.69`), exact 1D integer convolution of one coordinate `c'_u = (f·(2e−1) + g·(2s−1))_u` gives a coordinate-independence-free single-coordinate failure lower bound of `p_1 = 2^-38.55` (mean; worst-in-200 `2^-37.67`) for `CTL-257-512` and `p_1 = 2^-39.96` (mean; worst-in-200 `2^-37.85`) for `CTL-769-1024` — each already ~40 bits above `2^-80` without assuming independence across coordinates. Applying the independent-coordinate model `1 - (1 - p_1)^n` gives modelled full-ciphertext DFR estimates of mean `2^-29.55` (worst-in-200 `2^-28.67`) vs `2^-148.20` patched for `CTL-257-512`, and mean `2^-29.96` (worst-in-200 `2^-27.85`; up to `2^-21.45` under valid norm-passing failure boosting using `ctl_encrypt_769`'s `1.08×` norm slack) vs `2^-142.88` patched for `CTL-769-1024`. Over `20,000` (`CTL-257-512`) and `10,000` (`CTL-769-1024`) real honest ciphertexts (`10.24M` coordinates each), empirical `c'` variance and single-coordinate tail counts matched the exact 1D convolution within `0.03–0.4%`, with zero natural failures observed. Theorem 2 (physical p. 48) includes additive `q_H·δ` (ROM) and `24 q_T^2 sqrt(δ)` (QROM) terms that become vacuous well inside the `2^80` query ceiling (even from the single-coordinate lower bound alone), and `kem_dec`'s FO re-encryption check (Algorithm 6, §6.3) exposes a secret-dependent failure oracle on `(f, g)`; no key recovery was attempted, so the status is Proof gap and severity is High.

Fix: Replace `& -(uint32_t)Q & (((x - 1) >> 16) & (2 * Q))` with `& (-(uint32_t)Q + (((x - 1) >> 16) & (2 * Q)))` in `kem257.c`, `kem769.c` and `kem3329.c` across Reference, Optimized and `中文资料` trees, and remove or repair `CTL-3329-2048`'s broken OOM NTT fallback.

### Reproducing

```sh
sh kem-12/reproduce_crt_parity_lift.sh
```

The witness verifies the faulty lift lines (and `ctl_decrypt_3329_exact` bypass) across Reference, Optimized and `中文资料` trees, checks the algebraic delta and Table 1 idealized `σ_f` DFR (`2^-44.50` / `2^-72.09`), builds Reference and Optimized `CTL-257-512` and `CTL-769-1024` plus Reference `CTL-3329-2048` (unmodified and `& -> +` patched) in a temporary directory, runs boundary sweeps proving 0% pass in `((q-1)/2, q]` unmodified vs 100% patched on 257 and 769 (with 3329 bypassing via `exact` while its OOM fallback fails 0/20 both ways), and computes exact 1D single-coordinate integer convolution DP and independent-coordinate full-ciphertext model estimates over 20 real shipped keys per set confirming modelled DFR `> 2^-35` unmodified (single-coordinate lower bound `> 2^-45`) vs `< 2^-130` patched. It needs `gcc`, `python3`, AVX2, GMP and libquadmath, and takes about 25 seconds.

## kem-12-8: Unchecked `calloc` failures in `CTL-3329-2048` emit all-zero `c1` or `pk` with `rc = 0` and hang on persistent OOM

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CTL-3329-2048 in all Reference and Optimized trees (EN and ZH); CTL-257-512 and CTL-769-1024 make no dynamic allocations in kem257.c/kem769.c and are not affected
Discovery: Moderate
Exploitation: Candidate-owned fixed-size calloc/malloc failures in kem3329.c return rc=0 with all-zero c1 in kem_enc (false rejection on honest kem_dec) and all-zero pk in kem_keygen, and cause an unbounded infinite loop in kem_enc and kem_keygen on persistent calloc(2048,4) failure; m remains masked in c2 = Hash_m(EXPAND(m)) XOR m, and no passive recovery of m, ss_enc, or ss_dec was found by our tested s=0 check (eve_m=0, eve_ss_enc=0, eve_ss_dec=0), keeping severity Low
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; Optimized NTT malloc+calloc analysis, kem_keygen all-zero pk/hang discovery, passive Q1 check and patched control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #379](https://github.com/ngcc-dev/ngcc-harness/issues/379)

Distinct from `kem-12-5` (`EXPAND()` `malloc` in `api.c:56–68`) and `kem-12-6` (`kg_cw_max_v1_abs`), only `CTL-3329-2048` performs dynamic allocations inside its polynomial arithmetic (`kem3329.c`, byte-identical across English and `中文资料` Reference copies and across English and `中文资料` Optimized copies; `kem257.c` and `kem769.c` make zero dynamic allocations). Every failing allocation is candidate-owned and fixed-size:
- `poly_mul_negacyclic_mod3329` returns `void` and zeroes its output buffer `d` on OOM: Reference `kem3329.c:132–136` calls `calloc(2048, 8)` (`16,384` B), while Optimized `kem3329.c:269–294` tries an NTT fast path via `malloc(12,288)` (`3 * 2048 * sizeof(uint16_t)`) and falls through on `NULL` to `calloc(2048, 8)` (`16,384` B) at `:290–294`, zeroing `d` when both fail.
- `ctl_encrypt_3329` (Reference `kem3329.c:439–452`, Optimized `:597–610`) allocates `3 × calloc(2048, 4)` (`8,192` B each), returns `0` on failure into `api.c:690–694`'s unbounded `for (;;)` retry loop, and calls `poly_mul_negacyclic_mod3329` unchecked at Reference `:452` / Optimized `:610`.
- `ctl_make_public_3329` (Reference `kem3329.c:402–425`, Optimized `:560–583`) allocates `2 × calloc(2048, 4)` (`:402–409` / `:560–567`), returning `0` on failure through `ctl_keygen_make_fg` (Reference `keygen.c:11972`, Optimized `:11975`) into `api.c:195–202`'s unbounded `for (;;)` retry loop, and calls `poly_mul_negacyclic_mod3329` unchecked at Reference `:418` / Optimized `:576` to compute `h = g · f^-1 mod 3329`.

On unmodified Reference (`-O2`) and Optimized (`-O3 -mavx2`) `CTL-3329-2048`, unfaulted controls agreed (`enc_rc = 0`, `dec_rc = 0`, `ss_match = 1`, `c1_zeros = 6/2048` in the witness seed and `9/2048` in the audit seed). Injecting a single-shot `poly_mul` OOM (`calloc(2048, 8)` on Reference; `malloc(12,288)` + `calloc(2048, 8)` on Optimized, whereas failing `calloc(2048, 8)` alone on Optimized takes the NTT `malloc` fast path and succeeds with `ss_match = 1`) caused `kem_enc` to return `rc = 0` with `c1_zeros = 2048/2048`, which honest `kem_dec` silently rejected into implicit rejection (`dec_rc = 0`, `ss_match = 0`). Faulting `poly_mul` during `kem_dec`'s FO re-encryption caused silent false rejection on an honest ciphertext (`dec_rc = 0`, `ss_match = 0`) while still rejecting a crafted `(c1 = 0, c2 = Hash_m(0) XOR m)` ciphertext (`forged_ss_accepted = 0`). Failing the final `poly_mul` in `ctl_make_public_3329` during `kem_keygen` returned `rc = 0` with an all-zero public key (`pk_zeros = 2048/2048`), whose subsequent encapsulation yielded `enc_c1_zeros = 2048/2048` and failed round-trip decapsulation (`rt_match = 0`). Under persistent `calloc(2048, 4)` failure, both `kem_enc` (`~655k–677k` retries in 2 s) and `kem_keygen` (`~282–290` retries in 2 s) spun indefinitely until killed by `SIGALRM` (exit `124`).

Severity remains Low because no passive key-recovery attack from `(pk, ct)` was found: even when `c1 = 0`, `kem_enc` still derives `s = EXPAND(m_real)`, outputs `c2 = Hash_m(s) XOR m_real`, and computes `ss_enc = make_secret(m_real, 1)`, and in our tested check guessing `s = 0` from `c1 = 0`, recovery of `m_real`, `ss_enc`, or `ss_dec` was not observed (`eve_m = 0`, `eve_ss_enc = 0`, `eve_ss_dec = 0`). In a patched Reference control where `poly_mul_negacyclic_mod3329` returns an `int` allocation status and `ctl_encrypt_3329`, `ctl_make_public_3329`, `ctl_keygen_make_fg`, and `api.c` distinguish OOM (`-1` -> `CTL_ERR_NOSPACE`) from norm/invertibility retries (`0`), unfaulted behavior is unchanged (`ss_match = 1`), single-shot `poly_mul` OOM in `kem_enc`, `kem_dec`, and `kem_keygen` immediately returns `rc = -1`, and persistent `calloc(2048, 4)` OOM immediately returns `rc = -1` with `0` hangs.

Fix: Return an `int` allocation status from `poly_mul_negacyclic_mod3329` (or use caller-provided `tmp` scratch as in `kem257.c`/`kem769.c`), distinguish OOM (`-1`) from retryable failures (`0`) in `ctl_encrypt_3329`, `ctl_make_public_3329`, and `ctl_keygen_make_fg`, and return `CTL_ERR_NOSPACE` out of `api.c` so `KEM_AlgorithmInstance.c` returns `-1`.

### Reproducing

```sh
sh kem-12/reproduce_ctl3329_calloc_oom.sh
```

The witness verifies the `kem3329.c` and `api.c` OOM sites across Reference and Optimized `CTL-3329-2048` (plus byte-identical `中文资料` copies and zero dynamic allocations in `kem257.c`/`kem769.c`), builds unmodified Reference (`-O2`), unmodified Optimized (`-O3 -mavx2`), and a patched Reference control in a temporary directory with `-Wl,--wrap=calloc,--wrap=malloc,--wrap=free`, and verifies the unfaulted controls, Optimized `calloc`-only NTT fast-path control, single-shot `kem_enc` all-zero `c1` + passive `Q1 = No` check, `kem_dec` FO re-encryption fault (honest and crafted), `kem_keygen` all-zero `pk`, persistent `calloc(2048, 4)` hangs (`alarm(2)` -> exit `124`), and immediate `rc = -1` / `0` hangs on the patched Reference control. It needs `gcc`, `python3`, AVX2, GMP, and libquadmath, and takes about 15 seconds.

## kem-12-9: CTL-3329-2048 exact decryption branches on secret polynomial magnitudes and centered remainders

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: CTL-3329-2048 Reference_Implementation (`kem3329.c`) and Optimized_Implementation (`kem3329.c`, where `-DCTL_AVX2=1` is enabled by default in the shipped `Makefile`), plus byte-identical `中文资料` copies; `CTL-257-512` (`kem257.c`) and `CTL-769-1024` (`kem769.c`) lack both helpers and are unaffected
Discovery: Moderate
Exploitation: Local branch, instruction-count, or microarchitectural trace of secret centered remainders and polynomial magnitude thresholds during CTL-3329-2048 decapsulation prior to Fujisaki–Okamoto re-encryption validation; no wall-clock timing attack or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #499](https://github.com/ngcc-dev/ngcc-harness/issues/499)

Distinct from `kem-12-3` (which documented Reference `ctl_encrypt_3329`'s schoolbook zero-skip and key-generation Euclidean inversion while noting that Optimized encryption is flat), `CTL-3329-2048`'s exact decryption path branches on secret-derived values in both Reference and Optimized builds. Public `kem_dec` (`KEM_AlgorithmInstance.c:132`) calls `ctl_3329_2048_decapsulate` (`api.c:735` -> `ctl_decrypt_3329`), which unconditionally executes `ctl_decrypt_3329_exact` (Reference `kem3329.c:514`, Optimized `:672`) before the Fujisaki–Okamoto re-encryption comparison (`api.c:764–775`). The `中文资料` Reference and Optimized copies of `kem3329.c` are byte-identical to the English copies (SHA-256 `aff9c1a1...` Reference, `c959d9d7...` Optimized), and `kem257.c` and `kem769.c` contain neither helper.

Two secret-dependent control-flow sites occur in `ctl_decrypt_3329_exact`:
- **`center_mod_i64` (Reference `kem3329.c:19–32`, called at `:346,360`; Optimized `:27–40`, called at `:504,518`):** reduces each of the `2,048` secret coefficients of `c'` (`m = 6,658`) and `c''` (`m = 429,527,554`) via `y = x % m; if (y <= -h) y += m; else if (y > h) y -= m;`. Disassembly confirms secret-dependent conditional jumps across GCC (`-O2` and `-O3`: `2` jumps; `-Os`: `4` jumps plus `2` hardware `idiv` instructions for `x % m`) and Clang `21.1.8` (`-O2`, `-O3`, and `-Os`: `4` jumps).
- **`poly_mul_negacyclic_i64` magnitude-threshold dispatch (Optimized `kem3329.c:127–149`):** scans `max|a|` and `max|b|` and branches at `:141` (`if (maxa <= 32767 && maxb <= 32767 && poly_mul_negacyclic_i64_avx2_small(...))`) between the AVX2 inner kernel and the scalar blocked fallback. Correcting issue #499's framing of `-DCTL_AVX2=1` as merely opt-in, `-DCTL_AVX2=1` is enabled by default in all submitted Optimized `CTL-3329-2048/Makefile` builds (both English and `中文资料`: `-O3 -march=x86-64 -mavx2 -mtune=native -flto=auto -fomit-frame-pointer -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1`). Disassembly confirms `cmp $0x7fff` followed by `jg`/`jle` at `:141` under GCC `-O3` (including `-flto=auto`) and Clang `21.1.8` `-O3`. Across five honest keys, `max|w|` sat just above `32,767` (`35,349–36,702`, versus `max|f,g| <= 3`, `max|F,G| <= 56`, `max|c| = 208`; `36,495` on the witness key), so `6/10` calls use AVX2 and `4/10` fall back to scalar; crossing `max|w| <= 32,767` switches calls 7–8 (`cp*w`, `f*w`) to AVX2 (`8/10` AVX2 calls), reducing Callgrind executed instructions by `75.7M` (`247,018,909` -> `171,269,525`, `-30.7%`).

Valgrind Memcheck (ctgrind) runs tainting only `sk.{f, g, F, G, w}` (with untainted controls reporting `0` errors / `0` contexts and identical outputs `rc = 0`, `match = 1`) confirm secret-dependent branches across all tested builds: shipped Optimized GCC `-O3 -mavx2 -DCTL_AVX2=1 -DCTL_X86_ASM=1` (direct `ctl_decrypt_3329`, full `ctl_3329_2048_decapsulate`, and `-flto=auto`) reports `4,109` errors across `15` contexts (`2` at `center_mod_i64:34` and `13` at `poly_mul_negacyclic_i64:141`); Optimized without AVX2 (`-O2`) and Reference `-O2` direct `ctl_decrypt_3329` report `4,096` errors across `2` contexts (`center_mod_i64:26`; full Reference `ctl_3329_2048_decapsulate` additionally triggers `kem-12-3`'s schoolbook zero-skip for `4,198,400` errors across `3` contexts); Optimized AVX2 Clang `21.1.8` `-O3` reports `8,205` errors across `17` contexts (`4` `center_mod_i64` and `13` `poly_mul_negacyclic_i64`). Because the fix is local and no timing attack or key recovery has been demonstrated, this finding is rated Low.

Fix: Replace `center_mod_i64` with fixed magic-multiply reduction and branchless arithmetic-shift sign masks, and replace the runtime `maxa`/`maxb <= 32767` check in `poly_mul_negacyclic_i64` with static per-call-site dispatch (based solely on public worst-case coefficient bounds) or a single constant-time multiplier.

### Reproducing

```sh
sh kem-12/reproduce_ctl3329_decrypt_branches.sh
```

The witness checks the cited lines and default `-DCTL_AVX2=1` `Makefile` flag across Reference, Optimized, and `中文资料` `CTL-3329-2048` trees (and confirms `kem257.c`/`kem769.c` lack both helpers), verifies GCC `-O2`/`-O3`/`-Os` (including `2` `idiv` instructions at `-Os`) and Clang `-O3` disassembly via `objdump`, checks the live `6/10` vs `8/10` AVX2 dispatch jump across `max|w| <= 32,767`, and runs Valgrind Memcheck on Reference `-O2` and shipped Optimized `-O3 -mavx2 -DCTL_AVX2=1` decapsulation against `0/0` untainted controls. It needs `gcc`, `objdump`, `valgrind` (with `<valgrind/memcheck.h>`), AVX2, GMP, and libquadmath, and takes about 21 seconds.

## kem-12-10: Clang breaks `api.c`'s masked Fujisaki–Okamoto implicit-rejection select into `-O3` conditional branches and `-O2` pointer-selected single-source loads

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Byte-identical `api.c` in all 12 submitted English (`6`) and `中文资料` (`6`) Reference and Optimized CTL trees; Clang 21.1.8 disassembly was run on the six English trees, with the six `中文资料` copies inferred from source byte identity rather than separately compiled (`test; je` at `-O3`, and `cmove` pointer select + single-source loads at `-O2` on CTL-769-1024/CTL-3329-2048); GCC 15.2 is unaffected in the tested disassembly; Valgrind is limited to Reference CTL-257-512 and CTL-769-1024
Discovery: Moderate
Exploitation: Local branch (`-O3`) or stack-address/cache-line (`-O2`) side-channel leakage of the 1-bit Fujisaki–Okamoto ciphertext validity predicate (`d == 0` vs `d != 0`) during `kem_dec`, directly violating `api.c:777–782`'s explicit constant-time replacement mandate; no remote timing attack or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #579](https://github.com/ngcc-dev/ngcc-harness/issues/579)

All 12 submitted CTL trees — six English (`Reference_Implementation` and `Optimized_Implementation` × `{CTL-257-512, CTL-769-1024, CTL-3329-2048}`) and six byte-identical `中文资料` copies — share a byte-identical `api.c` (SHA-256 `3e4c8e347cef4db4...`). After Fujisaki–Okamoto re-encryption and comparison in `Zn(decapsulate)`, `api.c:777–788` carries an explicit constant-time requirement (*"We MUST NOT leak which was the case, and therefore we must always compute both hashes and perform constant-time conditional replacement"*) and implements bytewise XOR-mask selection between the decrypted message `m` and secret fallback `m_alt`:
`d = -((uint32_t)(d | -d) >> 31); for (u = 0; u < sizeof m; u ++) { m[u] ^= d & (m[u] ^ m_alt[u]); }`.
All six Reference `Makefile`s (and the harness `Makefile`) compile with `-O2`, while all six Optimized `Makefile`s compile with `-O3 -march=x86-64 -mavx2 -mtune=native -flto=auto -fomit-frame-pointer -std=c99 -w -DCTL_AVX2=1 -DCTL_X86_ASM=1`.

Disassembly (`objdump -d`) across the six English Reference and Optimized trees, together with source byte-identity for the six `中文资料` copies, shows the following compiler split. Valgrind evidence is separately limited to the registered Reference CTL-257-512 and CTL-769-1024 runs:
- **Clang `-O3` (six English disassembly builds; six source-identical `中文资料` copies):** Clang recognizes the loop-invariant all-zeros/all-ones mask and hoists `test %r13d,%r13d; je` around the replacement block in Reference and shipped Optimized `-O3 -march=x86-64 -mavx2 -DCTL_AVX2=1 -DCTL_X86_ASM=1` builds. Reference CTL-257-512 and CTL-769-1024 Memcheck each report one FO conditional-jump context. No Optimized or CTL-3329-2048 runtime result is claimed, so the earlier “one context per build across all 12” wording is withdrawn.
- **Clang `-O2` (six English disassembly builds; six source-identical `中文资料` copies):** CTL-769-1024 emits two and CTL-3329-2048 three `cmove` source-pointer selections followed by single-source SIMD loads; 16-byte CTL-257-512 retains a branchless dual-load SSE2 blend. Reference CTL-769-1024 Memcheck reports `2 + 2` conditional-move/tainted-address contexts on valid and tampered ciphertexts, and Reference CTL-257-512 reports zero at `-O2`. The earlier `3 + 3` CTL-3329-2048 Valgrind contexts and all-`8 / 12`-tree runtime wording are withdrawn because that dynamic run is not registered.
- **GCC 15.2.0:** the six English disassembly builds retain unconditional dual-source masked loads. Memcheck reports zero FO contexts only for the registered Reference CTL-257-512 `-O3` and CTL-769-1024 `-O2` runs, not “across all 12 trees.”

In the registered Reference CTL-769-1024 runs, placing `__asm__ __volatile__("" : "+r"(d));` immediately after `api.c:785` reduces the Clang `-O2` `2 + 2` and `-O3` `1 + 0` FO contexts to zero. This is a local compiler-barrier control, not an all-tree timing certification; no timing/cache exploit or key recovery is demonstrated, so severity remains Low.

Fix: Materialize the mask `d` through an explicit compiler value barrier (`__asm__ __volatile__("" : "+r"(d));` under GCC/Clang, or `volatile uint32_t` mask load per byte/word) at `api.c:785` across all English and `中文资料` Reference and Optimized trees so neither `-O2` nor `-O3` can turn the FO replacement into a branch or pointer select.

### Reproducing

```sh
sh kem-12/reproduce_clang_fo_select_sidechannel.sh
```

The standalone witness verifies byte-identity of `api.c` and the shipped flags across all 6 English trees (and all 6 `中文资料` copies when present), inspects `objdump -d` across the 6 English Reference and Optimized trees under GCC and Clang, and runs public `kem_dec` Valgrind Memcheck only on Reference CTL-257-512 and CTL-769-1024 against clean, GCC, and barrier-patched controls. It does not claim Optimized, CTL-3329-2048, Chinese-copy, or all-12-tree runtime coverage.

## kem-12-11: Section 6.1 cites a non-existent Theorem 3, leaves weakly-spread gamma uninstantiated, and states an explicit-rejection QROM bound vacuous below 2^64 and 2^80

Severity: High
Status: Proof gap
Layer: Design
Affected: CTL specification (kem-12-spec.pdf §6.1, printed p. 45 / PDF p. 48) across CTL_128 (CTL-257-512), CTL_256 (CTL-769-1024), and CTL_512 (CTL-3329-2048); all 12 submitted C api.c trees implement implicit rejection rather than Algorithm 6's explicit rejection
Discovery: Moderate
Exploitation: Proof gap in the specification's IND-CCA QROM argument; even at Table 1's own claimed decryption failure rates (`2^-196`, `2^-308`, `2^-426.1`), Theorem 2's explicit-rejection term `24 q_T^2 sqrt(delta)` (`q_T = 2(q_D + q_H)`) reaches `>= 1` at `Q = q_D + q_H = 2^45.71 < 2^64` (`CTL_128`) and `2^73.71 < 2^80` (`CTL_256`), while submitted C implementations use implicit rejection and no new attack beyond `kem-12-7` follows
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #641](https://github.com/ngcc-dev/ngcc-harness/issues/641)

Section 6.1 of `kem-12-spec.pdf` (printed p. 45 / PDF p. 48) leaves CTL's IND-CCA QROM proof incomplete and mismatched with the submitted KEM in three independent respects:

1. **Dangling `Theorem 3` reference:** Section 6.1 states verbatim that *"Theorem 3 gives the concrete-security statement of its IND-CCA security. Theorem 2 is adapted from [22], while these results were first proposed in [23] and [24]."* Across all 58 physical PDF pages, only `Theorem 1` (printed p. 43 / PDF p. 46) and `Theorem 2` (printed p. 45 / PDF p. 48) exist; `Theorem 3` is never stated or proved.
2. **Uninstantiated and colliding weakly-spread parameter `gamma`:** Theorem 2 bounds IND-CCA advantage in the QROM by `2 q_T sqrt(Adv_Pi^IND-CPA(A')) + 24 q_T^2 sqrt(delta) + 24 sqrt(q_T^3 q_D) * 2^-gamma/4` with `q_T = 2(q_D + q_H)`, assuming the underlying PKE is `gamma`-weakly spread. Because `Theorem 3` was omitted, the spreadness parameter `gamma` is never computed or lower-bounded anywhere in the specification, and its symbol collides directly with CTL's noise-balancing constant `gamma = sigma_e / sigma_s = sqrt((k^2 - 1)/3)` (`74.48`, `222.28`, `383.94`, printed as `74.18`, `222.00`, `383.86` in §3.4 Table 1, Algorithms 1/2/4, and §6.3).
3. **Explicit-rejection `24 q_T^2 sqrt(delta)` QROM bound vacuous below `2^64` and `2^80`:** Algorithm 6 (`CTL.KEM.Decapsulate`, printed p. 40 / PDF p. 43) specifies explicit rejection (`bot` on re-encryption mismatch), and Theorem 2 accordingly quotes DFMS22's `[24]` explicit-rejection `FO^bot` failure term `24 q_T^2 sqrt(delta) = 96 Q^2 sqrt(delta)` (`Q = q_D + q_H`), which requires `delta << Q^-4` rather than `Q^-2`. Even at Table 1's own claimed DFRs (independent of `kem-12-7`'s C `&` parity-lift bug), `96 Q^2 sqrt(delta)` reaches `1` at `Q* = 2^45.7075 < 2^64` (`q_T* = 2^46.7075 < 2^64`, evaluating to `2^36.585 ≈ 1.03 × 10^11` at `Q = 2^64` even for pure classical decapsulation queries `q_D` with `q_H = 0`) on `CTL_128` (`delta = 2^-196`), at `Q* = 2^73.7075 < 2^80` (`q_T* = 2^74.7075 < 2^80`, evaluating to `6,144 = 2^12.585` at `Q = 2^80`) on `CTL_256` (`delta = 2^-308`), and at `Q* = 2^103.2325 < 2^256` on `CTL_512` (`delta = 2^-426.1`).

By contrast, all 12 submitted C trees (`api.c` across English and `中文资料` Reference and Optimized `CTL-257-512`, `CTL-769-1024`, and `CTL-3329-2048`) implement implicit rejection via `make_kdf_seed_bad` and `m_alt`. A hypothetical matching implicit-rejection `O(Q sqrt(delta))` QROM bound would keep Table 1's intended DFR terms `<< 1` through `2^80` (`4 Q sqrt(delta) = 2^-16` on `CTL_128` and `2^-72` on `CTL_256`), but no such complete implicit-rejection proof is supplied; this numerical comparison is not a replacement proof. The actual implemented C DFR collapse on `CTL-257-512` and `CTL-769-1024` is separately tracked at `High` in `kem-12-7`.

The entry is `High / Proof gap / Design` under `security/REPORT_CLASSIFICATION.md:103–114`: the normative Algorithm 6/Theorem 2 explicit-rejection argument is candidate-specific and becomes vacuous below the applicable query budgets, while no attack is claimed. The submitted C's implicit-rejection mismatch, dangling `Theorem 3`, and uninstantiated/colliding `gamma` are additional conformance/proof defects; they do not lower the severity of the printed below-target bound.

Fix: Align Algorithm 6 and §6.1 with the implicit-rejection KEM implemented in `api.c`, state an implicit-rejection QROM reduction matching the multi-oracle KDF construction, rename and explicitly lower-bound the PKE spreadness parameter separately from the noise ratio `gamma`, and supply or remove the cited `Theorem 3`.

### Reproducing

```sh
python3 kem-12/reproduce_sec61_qrom_explicit_reject_gap.py
```

The dependency-free script verifies implicit rejection across all 6 English (and, when present, 6 `中文资料`) `api.c` trees, checks §6.1's dangling `Theorem 3` citation, colliding `gamma` notation, and Theorem 2 formula in `kem-12-spec.md`/`kem-12-spec.pdf` when present, and verifies the exact `24 q_T^2 sqrt(delta)` crossover exponents (`2^45.7075`, `2^73.7075`, `2^103.2325`).
