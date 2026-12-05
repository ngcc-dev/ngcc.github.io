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
