<!-- synchronized report: kem-22/report.md -->
Candidate: Mithril
Family: Lattice (radical-ring LWR)
Archive: [Mithril.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Mithril.zip) (SHA-256: `9fed68e7923c6bc9ede072183f7d3983058f88deec5534e779ed2200ee4f7f9f`)

## kem-22-1: Reversed decryption offset invalidates the failure estimate

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All Mithril sets use the formula; full KEM mismatch reproduced for Mithril-256
Discovery: Moderate
Exploitation: Honest encapsulation/decapsulation can disagree; attack probability and key-recovery impact unmeasured
Credit: Samuel J. G. G. (GitHub @SamuelJGG)
Date: 2026-09-23
Original source: [GitHub issue #15](https://github.com/ngcc-dev/ngcc-harness/issues/15)

Encryption adds `q/(2p)` before compressing `c_m`. Algorithm 1 specifies `p/(2t) - q/(2p)` during decryption, and the live decoder in `arith/packing.c:215` applies the corresponding `+126` for Mithril-256. (The similar `poly_subp` in `pke.c` is unused.) Centering the compression remainder instead requires `q/(2p) - p/(2t)`. The specified sign leaves the Mithril-128/-256 decoder substantially off center, whereas the submitted decryption-failure analysis assumes a centered error. The report does not establish a new key-recovery attack or a numerical honest-failure probability.

Samuel's concrete Mithril-256 record uses the submitters' own PKE and KEM functions: an honestly formed ciphertext gives different encapsulated and decapsulated secrets. Its wrong bit has LWR noise 136 and compression remainder 254; the specified offset yields 514, beyond the decision margin 512, while the centered offset yields 262. This pinned record depends on the submitted hash output and need not persist under an ideal replacement, but the erroneous decoder offset is independent of that hash choice.

### Reproducing

```sh
D=kem-22/Implementations/Reference_Implementation/Mithril-256
T=$(mktemp -d)
gcc -O2 -DRRLWR_SECURITY_LEVEL=256 -I"$D" -I"$D/utils" -I"$D/arith" \
    "$D"/arith/{poly,ring,packing,uniform}.c "$D"/{pke,kem}.c \
    "$D"/utils/{auxfunc,drng}.c kem-22/reproduce_decoding_constant.c -o "$T/repro"
"$T/repro"
```

The program prints `CONFIRMED` only when the official decapsulator returns a different secret for the pinned honest encapsulation. It does not estimate the failure rate.

## kem-22-2: The samplers apply the key-decoding map Dec_b to the XOF fields, which the specified D_A and D_s do not

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Mithril-128, -256 and -512; reference, optimized and additional implementations
Discovery: Trivial
Exploitation: An implementation that samples `A` as Section 4 specifies derives a different public key; its ciphertexts are implicitly rejected by the submitted decapsulation, and the reverse; no security consequence
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #89](https://github.com/ngcc-dev/ngcc-harness/issues/89)

Section 4 expands each `A_i` from the 208-byte stream `B_i = XOF_A(seedA, i, 0)` and sets `α_(i,j) = B_i[13j : 13(j+1)]`, a coefficient of `Z_q` with `q = 2^13`. `D_s` takes `σ_(i,j) = B[θ(in+j) : θ(in+j+1)]` from one stream `XOF_S(seed_s, 0, 0)` and states that the coefficients are uniform on `[−η, η − 1]`, `η = 2` (physical p. 23). The map `Dec_b(u) = 2^(b−1) − 1 − u` is defined only for unpacking serialised keys, ciphertexts and messages (physical pp. 23–24).

The code samples `A`, `s` and `s′` through `poly_unpack` (`arith/uniform.c:21, 53`), whose 13-bit and 2-bit cases store `(4095 − c) mod 2^13` and `(1 − c) mod q` (`arith/packing.c:115–122, 65–68`). The XOF inputs and bit order otherwise follow the text. Every coefficient of `A` therefore differs: on streams built from the specification's `AMX1` encoding, none of the 640, 1,152 and 2,176 coefficients at the three levels agrees with `α`, and all agree with `Dec_13(α)`. A build whose `D_A` follows Section 4 round-trips with itself but agrees with the submitted build on no shared secret in either direction, and `kem_dec` reports success through implicit rejection.

The printed 2-bit field `σ` lies in `[0, 3]`, outside the stated range for half the coefficients, and no map is given. Reading it as a two's-complement value in `[−2, 1]` also differs from the code in every coefficient and fails to interoperate in the same way. Because `Dec_b` is a bijection, the code's `A`, `s` and `s′` have the specified distributions, and there is no security consequence.

Fix: write the Section 4 coefficients as `Dec_b` of the fields, as the code and KATs do.

### Reproducing

```sh
sh kem-22/reproduce_sampler_map.sh
```

The witness compares the unmodified samplers with the Section 4 formulas on XOF streams built from the specification text, then cross-decapsulates between the submitted build and builds whose `D_A` or `D_s` follows Section 4. A build with the same replacements but the code's map is the control. About 30 seconds.

## kem-22-3: Encryption and decryption pack the message and c_m components in ascending x-degree order

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Mithril-256 and -512, reference implementation; the optimized and additional trees' generic C path has the same loop (source only); Mithril-128 (ℓ = 1) is unaffected
Discovery: Trivial
Exploitation: None; an implementation that follows Section 4 agrees with the submitted code on no shared secret at Mithril-256 and -512; the distribution is unchanged
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #242](https://github.com/ngcc-dev/ngcc-harness/issues/242)

Section 4 embeds the message in the ℓ top x-degrees of the ring element and fixes their order: "v_i = g_{k−1−i}. Thus the packed message and ciphertext components are serialized in descending x-degree order: the first R_{2,n} component is g_{k−1}(y), followed by g_{k−2}(y), …, g_{k−ℓ}(y)" (physical p. 21). Algorithm 1 adds message component i to `v′_i` and packs `c_m` in that order (Enc lines 5–6, physical p. 20). The reference `ring_mul_Awin_add_msg_pack_t` and `ring_mul_Awin_sub_cm_pack_msg` loop over degrees i = k − 1 down to k − ℓ and write slot `out = i − (k − ℓ)` with message block `out` (`arith/ring.c:127–142`, `:151–165`), so slot 0 holds degree k − ℓ: ascending order.

We multiplied `b·s′` out by schoolbook in `(Z[y]/(yⁿ+1))[x]/(x^k − y − 2)` (eq. (7)) from the submitted key and coins and re-packed every `c_m` slot. At Mithril-256, slot 0 holds degree 7 and slot 1 degree 8, where the specification puts degree 8 first; at Mithril-512, slots 0–3 hold degrees 13–16. A build whose two loops write slot k − 1 − i agreed with the submitted build in 0 of 200 KEM sessions in each direction at Mithril-256 and -512, and in 200 of 200 at Mithril-128, where the two orders coincide; each build agreed with itself. The reporter notes that the team's later v1.2 source uses the specified order; that revision was not evaluated. No security consequence follows.

Fix: Write slot k − 1 − i in both loops and regenerate the Mithril-256 and -512 KATs, or state the ascending order in Section 4.

### Reproducing

```sh
sh kem-22/reproduce_component_order.sh
```

The script checks the two loops in the three reference trees, reports which x-degree each `c_m` slot of the submitted encryption holds, and cross-decapsulates 200 sessions per direction between the submitted build and a copy with the specified order, with Mithril-128 as the control. It takes about 8 seconds.

## kem-22-4: A failed hash allocation leaves the previous session key in encapsulation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Mithril-128, -256 and -512, reference (run) and optimized (same wrapper and call, by source) implementations; the Additional_Implementation trees use SHAKE, which does not allocate
Discovery: Moderate
Exploitation: If one hash allocation fails, encapsulation returns success with the previous call's shared secret, which an earlier recipient already holds; no remote way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #222](https://github.com/ngcc-dev/ngcc-harness/issues/222)

`kem_enc` keeps the session key and the encryption coins in one uninitialised stack array `K_seedSp` (`kem.c:81`) and fills it with `RRLWR_KEM_HASH_G` (`:97`). That is a `void` wrapper whose last step is the contest `pseudoXOF` (`hash_domain.h:240–257`, `parameters.h:67–73`). When the helper's first allocation fails (`utils/auxfunc.c:486`), it returns without writing. `kem_enc` then encrypts under the stale `seedSp` (`:100`), copies the stale `K` into `ss` (`:103`) and returns 0 (`:108`). `kem_dec` uses the same wrappers; there a failure leads to rejection, or leaves the rejection key stale (`:147`, by source).

In the witness one process encapsulates to Mallory and then to Bob with that allocation failing. Called again from the same place, `K_seedSp` still holds the previous call's values, so the key returned for Bob equals the key Mallory decapsulates from her own ciphertext, and Bob derives the implicit-rejection key. This held at all three levels with `-O2` and `-O0`, and at -256 and -512 with `-O3` and with the Makefile flags. Without the fault, or with the stack overwritten between the sessions, Mallory's key does not match.

The failing allocation is a fixed-size buffer inside the contest helper, the reused value depends on the call sequence and the stack layout, and only the previous recipient holds it, hence Low.

Fix: Make the `hash_domain.h` wrappers return the `pseudoXOF` status, check it in `kem_enc`, `kem_dec` and `pke_*`, and clear `ss` on failure.

### Reproducing

```sh
sh kem-22/reproduce_stale_encaps_key.sh
```

The script checks the cited lines in the six SM3 trees and the SHAKE mapping of the Additional trees, builds the three reference trees with `malloc` wrapped, and requires Mallory to predict the Alice–Bob key in the faulted run only. It takes about 5 seconds.

## kem-22-5: Mithril-256 exact two-tail failures support reduced-margin key recovery and a conditional ~2^44.4 full-margin cost model

Severity: Critical
Status: Lead
Layer: Design
Affected: Mithril-256 (k = 9, ell = 2, log2 t = 3) across specification and Reference, Optimized, and Additional implementations
Discovery: Non-trivial
Exploitation: Conditional model ~2^44.45 honest encapsulations/decapsulations against a median static Mithril-256 key; exact 0/1,152 secret-coefficient recovery errors are executed on one genuine Reference key at reduced margin marg = 450. The shipped-margin marg = 512 tail harvest, deep deterministic-LWR extrapolation, and full cost remain unvalidated
Credit: Freeman Slaughter <fslaughter@usf.edu>; independent C/Python cold-start recovery verification and decomposition against kem-22-1 and kem-22-6 by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31
Original source: Direct email (maintainer-approved exception 2026-12-31): Freeman Slaughter; cover 2026-12-31; individual report 2026-12-30

Reported directly to the evaluation team by Freeman Slaughter (cover dated 2026-12-31; individual report dated 2026-12-30). In `Mithril-256` (`S_{q,n,k} = (Z_8192[y]/(y^128 + 1))[x]/(x^9 - y - 2)`, `p = 2048`, `t = 8`, `ell = 2`), public-key and ciphertext rounding satisfy `4 b ≡ A s + e_b (mod 8192)` and `4 b' ≡ A s' + e_b' (mod 8192)` with `s, s' ∈ {-2, -1, 0, 1}` and `e_b, e_b' ∈ {-1, 0, 1, 2}`. Encryption adds `q/(2p) = 2` before shifting right by `8`, leaving compression remainder `r_{a,c} = ((b s')_{a,c} + 2) mod 256 ∈ [0, 255]` on each message-bearing coordinate `(a, c)` (`a ∈ {7, 8}`, `0 ≤ c < 128`). Decryption adds the reversed constant `p/(2t) - q/(2p) = +126` (`kem-22-1`).

**Exact decoder identity.** Define `Z_{a,c} = (e_b' s - e_b s')_{a,c}`, `Delta = Z/4`, and `T = Delta + r + h - 2`, where `h = +126` for the shipped decoder and `h = -126` for the centered repair. Thus `T = Delta + r + 124` shipped and `T = Delta + r - 128` centered. Direct transcription of `packing.c:155–162,215–222` proves that the decoded bit is wrong **if and only if**

```text
u = T mod 2048,       512 <= u < 1536.
```

The message bit cancels from this failure predicate. The old upper-tail-only inequality is therefore not an exact identity: for example, `m = 0, y = 0, r = 0, Delta = -637` flips the output although the upper predicate is false, while `Delta = -636` does not fail. Over the reduced-margin harvest ranges, the corresponding symmetric form is `T >= marg || T < -marg`; at `marg = 512` it agrees with the exact modular window on those ranges. The registered witness exhaustively checks all `8 × 256 × 2 × 2048 = 8,388,608` simplified-decoder cases per offset, **16,777,216 cases across both offsets per build**, and compares the predicate with live decryption in Reference, Optimized, and Additional Mithril-256 (`16,384` message bits per tree, `0` mismatches). The pinned `kem-22-1` record has `Z = 544`, `Delta = 136`, `r = 254`, hence shipped `T = 514` (failure) and centered `T = 262` (no failure).

Because an attacker performing honest encapsulations knows `s'`, `e_b'`, and `r_{a,c}` for all 256 positions, each observed failure supplies a modular two-tail constraint on the `2,304`-dimensional `S = (s, e_b)`; in the reduced-margin local range these are upper/lower linear inequalities with opposite signs. The estimator marginalizes over every position and both tail signs, using `log_upper_tail(z)` and `log_upper_tail(-z)` and signed posterior weights; lower-tail observations negate the coefficient contribution. `true_tail` is recorded only for post-hoc attribution scoring and is never supplied to the attacker-side estimator. The attack directly recovers the **1,152 coefficients of `s`**; `e_b` is then determined by public `A`, `b`, and recovered `s` through `e_b = centre_q(4b - As)` (`pke.c:42–53`), rather than being 1,152 additional independently recovered secrets.

On one genuine unmodified Reference `pke_keygen` key at `marg = 450`, the repaired live harvest finds 23,997 failure ciphertexts from 7,920,000 honest ciphertexts (`DFR_meas = 2^-8.367`), uses 22,000 records, and attributes 98.14% to row `a = 7`. It records 24,132 upper-tail and **0 lower-tail positions** (multiple positions can fail in one ciphertext), with 0 centered-control failures. The strictly attacker-side three-pass Gram-whitened estimator finishes with 99.81% position/tail attribution, **0/1,152 secret-coefficient errors**, and a full public-key rounding match. Thus the lower-tail algebra is exhaustively verified, but this particular recovery run does not empirically exercise a lower-tail observation.

The script's Gaussian row-model decomposition gives log2 DFR values `-281.79` (centered + Appendix A.2 variance), `-220.17` (centered + `kem-22-6` variance), `-36.53` (shipped + Appendix A.2), and `-28.73` (shipped + `kem-22-6`), isolating `+245.3` bits from the offset and `+7.8` bits from the wrapped-variance correction. These are model outputs, not a full shipped-margin key-population measurement.

**Conditional full-margin cost and Lead boundary.** Using the submission's hardcoded median-tail input `DFR(512) = 2^-31.92` and hardcoded reduced-margin anchors, the script prints `N_fail(512) ≈ 5,907` and `Q ≈ 2^44.45` honest encapsulations. It does **not** derive those median/anchor inputs or execute `marg = 512`. The candidate-specific route remains `Critical / Lead` only conditionally: (1) deterministic-LWR independence `e_b' ⊥ s'` and the median deep tail are unmeasured across approximately 22.5 bits; (2) the `T'^-2` projection is asymptotic while the submission reports observed `T'^-4.11` scaling over its reduced-margin range, and that observed scaling is not reproduced by this registered witness; (3) no full `marg = 512` failure harvest or end-to-end `~2^44.45`-query recovery was executed; and (4) no lower-tail observation occurred in the live reduced-margin recovery run. The numerical cost is therefore a conditional model, not a demonstrated break.

Fix: Apply **both** the centered decryption offset `q/(2p) - p/(2t)` (`-126`, i.e. `+1922 mod 2048`) from `kem-22-1` **and** raise Mithril-256's compression parameter from `epsilon_t = 3` (`t = 8`) to `epsilon_t = 4` (`t = 16`) in the specification and code. Centered offset alone is modeled at only `2^-220.17`, short of Table 2's `2^-280` correctness bound. The combined repair is modeled at **`2^-297.28`**, with ciphertext `1,680 -> 1,712` bytes (`+32`, **+1.90%**), public key `1,648` bytes unchanged, and polynomial-operation counts unchanged. Scope: `Parameter set (large), specification and code`.

### Reproducing

```sh
sh kem-22/reproduce_mithril256_linear_failure_lead.sh
```

The self-contained witness audits all nine Mithril source trees, runs the 16,777,216-case simplified-decoder identity check per build, compares exact two-tail predictions with live Reference/Optimized/Additional decryption, executes the reduced-margin two-tail harvest and signed-posterior cold-start estimator on one genuine Reference key, and recomputes the Gaussian decomposition, explicitly hardcoded full-margin scaling illustration, and combined-repair DFR/size arithmetic. It does not execute a full-margin harvest or validate the deep-tail cost model.

## kem-22-6: Appendix A.2 underestimates radical-ring (y + 2) noise variance by 2.04x per wrapped product, overstating Mithril-256 and Mithril-512 failure bounds by 60–67 bits

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Mithril-256 (k = 9, ell = 2, log2 t = 3; 1 wrapped product on row x^7) and Mithril-512 (k = 17, ell = 4, log2 t = 8; 1..3 wrapped products on rows x^15..x^13) across specification §5.2.1, Tables 2–3, Appendix A.2, and Reference, Optimized, and Additional implementations; Mithril-128 (k = 5, ell = 1, 0 wraps) is unaffected
Discovery: Moderate
Exploitation: Under the specification's centered (-126 repaired) decoder, Table 2's claimed 2^-280 (Mithril-256) and 2^-230 (Mithril-512) failure bounds degrade by 59.8 and 66.6 bits to ~2^-220.2 and ~2^-163.4 (key-averaged; still < 2^-128); in the shipped +126 code it adds +7.8 bits to Mithril-256's honest DFR and concentrates >98% of kem-22-1/kem-22-5 failures into wrapped row a = 7
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #550](https://github.com/ngcc-dev/ngcc-harness/issues/550)

In `S_{q,n,k} = (Z_q[y]/(y^n + 1))[x]/(x^k - y - 2)` (`n = 128`, `q = 2^13`, `p = 2^11`, `D_s = D_e = U({-2, -1, 0, 1})`), computing row `i` (`0 ≤ i < ell`, corresponding to radical degree `x^{k - 1 - i}`) of `<e_b', s> - <e_b, s'>` combines `k - i` direct negacyclic products `p(y) = s(y) e(y) mod (y^n + 1)` and `i` wrapped products `w(y) = (y + 2) p(y) mod (y^n + 1)` (`w_j = 2 p_j + p_{j-1}` for `j >= 1`, `w_0 = 2 p_0 - p_{n-1}`, matching `poly_mul_x_plus_2` in Reference `arith/ring.c:21–27` and `compute_yp2` in Optimized/Additional `arith/ring.c:83–115`). Section 5.2.1 of `kem-22-spec.pdf` (printed p. 28 / physical p. 30) states that wrapped products receive a "worst-case factor 3", and Appendix A.2 (`get_failure_prob`, printed pp. 36–39 / physical pp. 38–41) models that via `se2 = iter_law_convolution(se, (k + 2*i) * n)` — convolving `3` independent copies of `se` per wrapped polynomial, which assigns variance `3 * 280 = 840` per wrapped `s(y) e(y)` term (`1,680` in the difference).

Appendix A.2 commits two compounding errors: (1) multiplying `p(y)` by `(y + 2)` forms `2 p_j ± p_{j-1}`, whose variance even for uncorrelated coefficients scales by `2^2 + 1^2 = 5` (`1,400`), not `3` (while a literal factor-3 amplitude scaling would multiply variance by `3^2 = 9`); and (2) because `U({-2, -1, 0, 1})` has nonzero mean `μ = -1/2` (`m_2 = E[s^2] = 3/2`, `Var(s_t e_u) = m_2^2 - μ^4 = 35/16`), cross-lag terms sharing `s_{d_0}` or `e_{d_1}` (`c_0 = d_0 + d_1`, `c_1 = d_1`) between `p_j` and `p_{j-1}` have positive covariance `m_2 μ^2 - μ^4 = 5/16` across `n - 1` same-sign and `1` opposite-sign pairs for each factor, yielding `Cov(p_j, p_{j-1}) = 2(n - 2)(5/16) = (5/8)(n - 2) = 78.75` (and `-Cov(p_0, p_{n-1}) = +78.75`). Exact polynomial expansion therefore gives per-coefficient wrapped variance

```text
Var(w_j) = 5 * (35/16) n + 4 * (5/8)(n - 2) = (215/16) n - 5 = 1,715
```

for every `0 ≤ j < 128` — an exact **`1,715 / 840 = 49 / 24 = 2.0417x`** underestimate per wrapped term (`3,430` vs `1,680` in `<e_b', s> - <e_b, s'>`). Consequently, row `i` (`0 ≤ i < ell`, degree `x^{k - 1 - i}`) has exact `Z_q` difference variance **`560 k + 2,870 i`** rather than Appendix A.2's **`560 k + 1,120 i`**:
- **`Mithril-128`** (`k = 5, ell = 1`): only `i = 0` (`x^4`, `0` wraps), variance `2,800` vs `2,800` (unaffected clean control).
- **`Mithril-256`** (`k = 9, ell = 2`): `i = 0` (`x^8`, `0` wraps) `5,040` vs `5,040`; **`i = 1` (`x^7`, `1` wrap) `7,910` vs `6,160` (`1.284x`)**.
- **`Mithril-512`** (`k = 17, ell = 4`): `i = 0` (`x^16`, `0` wraps) `9,520`; **`i = 1` (`x^15`, `1` wrap) `12,390` vs `10,640` (`1.164x`)**; **`i = 2` (`x^14`, `2` wraps) `15,260` vs `11,760` (`1.298x`)**; **`i = 3` (`x^13`, `3` wraps) `18,130` vs `12,880` (`1.408x`)**.

Live Monte Carlo measurements on unmodified `Reference_Implementation/Mithril-{128,256,512}` agree with `560 k + 2,870 i` within `< 1.6%` on every row and confirm `> 10x` tail-exceedance excess at `|d| > 500` on `Mithril-512` row `i = 3` (`x^13`). Under the specification's centered (`-126` repaired) Gaussian + exact discrete `e_2` model at threshold `q/4 = 2,048`, Table 2's claimed `2^-280` (`Mithril-256`) and `2^-230` (`Mithril-512`) degrade by **`59.8` and `66.6` bits** to **`~2^-220.24`** and **`~2^-163.42`** (key-averaged; still `< 2^-128`, whereas in the shipped `+126` `Mithril-256` code this variance error adds `+7.8` bits to the honest failure rate and concentrates `> 98%` of `kem-22-1` / `kem-22-5` failures into wrapped row `a = 7`).

Fix: Replace `iter_law_convolution(se, (k + 2*i) * n)` in Appendix A.2 with an estimator incorporating the exact `560 k + 2,870 i` row variance (including the nonzero-mean cross-lag covariance of `(y + 2)`), or use a zero-mean symmetric secret distribution alongside re-evaluated DFR bounds (and fix `kem-22-1`'s reversed decryption offset).

### Reproducing

```sh
python3 -B kem-22/reproduce_wrapped_y2_variance.py
```

The standalone stdlib-only Python + C witness verifies `(y + 2)` ring reduction across all nine Mithril source trees, checks exact symbolic/enumerated variance `1,715` vs `840` (`49 / 24 = 2.0417x`), compiles and runs an OpenMP C probe against unmodified `Reference_Implementation/Mithril-{128,256,512}` confirming clean `0`-wrap controls and `560 k + 2,870 i` on all wrapped rows, and recomputes the centered DFR bounds (`-615.10`, `-220.24`, `-163.42`) and shipped row-7 failure share (`> 98%`). It takes about 3 seconds.
