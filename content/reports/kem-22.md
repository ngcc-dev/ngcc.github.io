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
