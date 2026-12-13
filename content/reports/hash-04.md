<!-- synchronized report: hash-04/report.md -->
Candidate: CHAMP
Family: Symmetric (Cayley graph / matrix products)
Archive: [CHAMP.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/CHAMP.zip) (SHA-256: `8953f95618236d8d86191992b10e3580ae74520c28a36a715c2fc8bea2a9e8c1`)

## hash-04-1: Palindrome messages reduce CHAMP collision bounds to 128 and 256 bits

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CHAMP-512 and CHAMP-1024 construction and all conforming implementations
Discovery: Non-trivial
Exploitation: At most 2^128 and 2^256 hash evaluations and stored records for greater-than-0.39 collision probability; no full-size collision computed
Credit: Jean-Philippe (JP) Aumasson (earlier fixed-length determinant distinguisher); collision and palindrome bounds by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

CHAMP hashes a bit string by multiplying two public `2 x 2` matrices. Both generators have determinant 2, so every message of a fixed bit length `n` has determinant `2^n`. All fixed-length outputs therefore lie in one determinant fiber of size exactly `p(p^2-1)`, approximately `p^3`, rather than the full approximately `p^4` matrix space.

Jean-Philippe (JP) Aumasson published a [known-length CHAMP-512 determinant distinguisher](https://gist.github.com/veorq/243ce3ecfd2ce5ab04dc0beadb69ead8) on 2026-09-20. It demonstrates this invariant; the collision bounds here are our extension.

An invertible output encoding cannot enlarge that image. A stronger restriction follows for palindromic messages. Let `Q=[[9,14],[14,22]]`. Both `AQ` and `BQ` are symmetric, so for every palindrome `M`, the product `H(M)Q` is symmetric and has fixed determinant `2^(|M|+1)`. Its image has at most `p²−p` elements for both submitted primes. Sampling `2^128` palindromes of 544 bits or `2^256` palindromes of 1056 bits therefore gives a same-length collision with probability above 0.39, independent of the output distribution; repeated inputs contribute less than `2^-17`. This is below the [NGCC-required](https://www.niccs.org.cn/niccs/Notice/crlRB1ZY.pdf) 256- and 512-bit collision levels. No full-size collision was computed. This palindrome extension was added on 2026-10-09.

Follow-up analysis: [Yufei Yuan, Ruichen Wu, Shanpeng Wei, Junxu Shen, Jinpeng Liu, and Yixin Zhang, *Structural Analysis of Seven Hash Functions Submitted to the NGCC*](https://eprint.iacr.org/archive/2026/2152/20260923:103749), Sections 2.2 and 6 (2026-09-23), establish the earlier determinant-fiber collision bounds of `2^192` and `2^384`. The palindrome bounds above supersede those bounds; they are our further extension, not a result attributed to that paper.

### Reproducing

```sh
python3 hash-04/reproduce_structure.py
```

The exact-arithmetic certificate checks the generator and palindrome identities, the restricted image sizes, and a distribution-independent collision-probability bound. A separate internal check against compiles of the submitted reference C at both levels is recorded in `security/keccak_techniques/hash-04/h1_transpose_symmetry.py`; it is not part of the public command above. The full-size birthday search was not run.

## hash-04-2: Exact reduced-size subgroup collisions support a square-root full-size route

Severity: Critical
Status: Lead
Layer: Design
Affected: CHAMP-512 and CHAMP-1024 construction and all conforming implementations
Discovery: Non-trivial
Exploitation: Exact equal-length positive-word collisions over 16-28-bit safe primes; projected O(sqrt(p) log p) work with leading factors about 2^64 and 2^128, against 2^256 and 2^512 collision targets; no full-size collision run
Credit: Mounir IDRASSI <mounir@amcrypto.jp>, with AI assistance (Moonshot AI kimi-k3 and OpenAI GPT-6 Astra, as disclosed in his package), for the explicit subgroup search and collision certificates; original projective lead by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Additional reference: [Mounir IDRASSI, *CHAMP: technical assessment of the submitted specification*, release 1.0.1](https://github.com/amcrypto-jp/champ-cryptanalysis/tree/ec52ce8cc917280f10f796f6989918e49d1efb9f) (commit `ec52ce8`), §2 and [collision certificates](https://github.com/amcrypto-jp/champ-cryptanalysis/blob/ec52ce8cc917280f10f796f6989918e49d1efb9f/data/collisions.json)

Because `p = 7 mod 8`, 2 is a square. Scaling both generators by the inverse square root of 2 normalizes them into `SL2` without changing equal-length collisions. The exact generators satisfy `det(AB-BA)=2`, so they have no shared projective eigenline. The Mullan-Tsaban general-generator heuristic then suggests positive-word collisions in approximately `sqrt(p)` work. Its proven special case does not directly apply, because `det(A-B)=-5`.

Strengthened on 2026-10-17: Mounir IDRASSI's public package instantiates this route against CHAMP's exact determinant-2 generators, without the `SL2` conversion. The integer matrix `P=[[1,2],[2,3]]` conjugates `A` to `[[-4,1],[2,-1]]` and `B` to `diag(-1,-2)`. A first birthday search over the `p+1` projective points matches `M(u)^-1 ∞ = M(v) ∞`, which yields a positive word with an upper-triangular product. A second birthday search on the field code `(a-d)/b` of upper-triangular products finds two that commute. Expanding them gives ordinary CHAMP bitstrings `r` and `s` with `rs ≠ sr` and `M(rs) = M(sr)`. These are equal-length collisions between positive words: the messages contain no inverse letters, and the determinant constraint holds automatically.

The package supplies twelve complete certificates over safe primes of 16, 20, 24 and 28 bits, three per size. They use 1.65-3.68 times `sqrt(p)` total samples and messages of 1765-6883 bits. The package also includes an integer-product verifier that is independent of the search code. With `O(log p)`-symbol words at each stage, the projected cost is `O(sqrt(p) log p)` field work, about `sqrt(p)` stored records and messages of `O((log p)^2)` bits. The leading factors are about `2^64` for CHAMP-512 and `2^128` for CHAMP-1024, far below the [NGCC-required](https://www.niccs.org.cn/niccs/Notice/crlRB1ZY.pdf) 256- and 512-bit collision levels. The projection still depends on mixing and word-length assumptions that the reduced-size runs do not establish. No full-size collision was run, so this remains a Critical Lead rather than a Confirmed collision.

The later CHAMP paper by Demin, Ovchinnikov and Shpilrain ([ePrint 2026/2515](https://eprint.iacr.org/2026/2515), also [arXiv 2610.04442](https://arxiv.org/abs/2610.04442)) cites Mullan and Tsaban but does not assess this search. It states that the infeasibility of same-length collisions is unproved (§6.1), and it discusses only the determinant-fiber birthday bound (§6.3).

### Reproducing

```sh
python3 hash-04/reproduce_structure.py
python3 hash-04/reproduce_subgroup_certificates.py
```

The first certificate checks `det(A)=det(B)=2`, `det(A-B)=-5` and `det(AB-BA)=2`. The second script fetches the package at the pinned commit and checks pinned file hashes. It exits 77 when offline, or it uses a local copy named by `NGCC_CHAMP_PACKAGE`. It runs the package's own manifest and certificate verifiers, regenerates one seeded collision at each field size and checks that they replay the saved records. It then re-checks all sixteen pairs independently, using integer products of CHAMP's generators and the CHAMP finalization at the reduced prime; that model is first matched against the submitted CHAMP-512 and CHAMP-1024 libraries. Controls require that a one-bit mutation breaks each collision and that each pair stays distinct in both full-size libraries. The run takes about five seconds and does not attempt a full-size search.

## hash-04-3: Known-length preimages admit an exact square-root search

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CHAMP-512 and CHAMP-1024
Discovery: Moderate
Exploitation: `O(2^(m/2))` time and storage; 2^256 for a 512-bit input and 2^512 for a 1024-bit input
Credit: Mounir IDRASSI <mounir@amcrypto.jp>
Date: 2026-09-22
Original source: [GitHub issue #7](https://github.com/ngcc-dev/ngcc-harness/issues/7)

Decode the public finalization of a target digest to obtain its matrix `T`, and split an `m`-bit candidate as `uv`. Store every `M(u)` for `floor(m/2)`-bit prefixes and search the suffixes for `T M(v)^-1`. The actual split of any target generated by an `m`-bit message guarantees a match, giving an exact meet-in-the-middle preimage search without a mixing or integer-lifting assumption.

For a uniformly sampled 512-bit input to CHAMP-512, this gives a preimage in `2^256` time and storage; for a 1024-bit input to CHAMP-1024, it costs `2^512`. Both are below the NGCC requirement of `h`-bit preimage security for an `h`-bit digest ([Evaluation Criteria](https://www.niccs.org.cn/niccs/Notice/crlRB1ZY.pdf) §1(2)), so the result is Critical even though these full-scale costs are infeasible. The submitted witness recovers a 40-bit input for both variants with two lists of about `2^20` products. It does not give a distinct second preimage or a full-parameter collision.

Follow-up: [Freeman Slaughter, *CHAMPing at the Bit*](https://eprint.iacr.org/2026/2713), Theorem 3, gives a linear-arithmetic-time decoder for every main-generator message of at most 42 bits at CHAMP-512 or 84 bits at CHAMP-1024. The digest is inverted to its matrix, lifted to the unique small integer matrix, and peeled one generator at a time using disjoint first-column slope intervals. This is a stronger result for these very short inputs; it does not change the arbitrary-length scope or costs above.

Follow-up: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance ([GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 19), note that the lift covers most longer inputs and short windows inside known messages. Every input stays in the lift regime only up to 59 and 117 bits, where the all-zeros product leaves it, but random inputs grow more slowly. Through the submitted libraries, the decoder recovered 100 of 100 random 80-bit inputs at CHAMP-512 and 100 of 100 random 160-bit inputs at CHAMP-1024, and about half at 100 and 200 bits. With a known prefix and suffix, `M(prefix)^-1 T M(suffix)^-1` isolates an unknown window; 80- and 160-bit windows in random 1,000–1,999-bit messages were recovered in 20 of 20 trials. The costs and scope above are unchanged.

### Reproducing

The quick target uses 32-bit inputs; the full target repeats the submitted 40-bit experiment. Both generate and verify targets through the submitted C libraries and include a changed-input control:

```sh
make -C hash-04 reproduce
make -C hash-04 reproduce-full
python3 hash-04/reproduce_lift_window.py
```

The last command builds both reference libraries in a temporary directory and decodes random inputs and windows from their digests, with all-zeros and changed-bit controls; it takes about a second.

## hash-04-4: Unsupported digest lengths cause full-size writes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized CHAMP-512 and CHAMP-1024 implementations
Discovery: Trivial
Exploitation: A caller that sizes the output buffer from a shorter requested length receives a write beyond it; no secret disclosure or cryptographic break shown
Credit: Mounir IDRASSI <mounir@amcrypto.jp>
Date: 2026-09-22
Original source: [GitHub issue #8](https://github.com/ngcc-dev/ngcc-harness/issues/8)

Every implementation explicitly discards `digest_len_bits`, returns success, and unconditionally writes the instance's complete 512- or 1024-bit digest. For example, requesting 256 bits from CHAMP-512 still writes 64 bytes; requesting 512 bits from CHAMP-1024 still writes 128 bytes. A caller allocating the output buffer from the requested length therefore receives a fixed 32- or 64-byte overflow.

The local reproducer allocates the full output plus a guard, proving the return value and write extent without itself writing out of bounds. It also verifies that the full result equals an ordinary full-length call and that the trailing guard remains intact. Fixed-output instances should reject every request unequal to `DIGEST_BIT_LENGTH` before writing.

### Reproducing

The guarded check is included in:

```sh
make -C hash-04 reproduce
```

## hash-04-5: Message bytes index a large precomputed matrix table

Severity: High
Status: Confirmed
Layer: Design
Affected: Reference CHAMP-512 and CHAMP-1024
Discovery: Trivial
Exploitation: Cache side-channel dependent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

The absorption loop selects `byte_table[(unsigned char)msg[i]]` directly from each message byte (`CryptHash_AlgorithmInstance.c:279` in CHAMP-512; `:308` in CHAMP-1024). Entries contain four field elements and occupy distinct cache lines. The memory-address trace therefore reveals every absorbed byte to an observer able to distinguish table lines. Field reduction and inverse dispatch also branch on secret-dependent state. No end-to-end cache-extraction experiment was run. See [constant_time.md](../constant-time/hash-04.md).

Constant-time fix (hard, hence High and Design): the design's speed comes from indexing a 256-entry table of precomputed matrix products by each message byte. A constant-time version must scan the whole table with a masked select for every byte or build each byte's matrix from eight per-bit products, and field reduction and inversion need branch-free forms. We estimate this makes absorption several times slower. No competitive constant-time path is supplied or known, so the leakage is a property of the specified design rather than of this code.

### Reproducing

Inspect the cited table access. For equal-length first-byte choices `0x00` and `0x80`, the first table addresses differ by 128 entries; the two inputs differ only in secret content.

## hash-04-6: Explicit full-parameter collisions break CHAMP-512

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CHAMP-512 construction and submitted reference and optimized implementations; CHAMP-1024 has no explicit collision from this work
Discovery: Non-trivial
Exploitation: A published search produced distinct 41,800-byte messages with the same complete 512-bit digest; its recorded bridge search used 30,325 candidates and its 64-list relation search processed 32,517,717 intermediate pairs in about six seconds
Credit: Sunan Wang (sunan.wang, NGCC CryptHash Forum sender)
Date: 2026-10-28
Original source: [CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/3EQ3HHXXCOHEQCJZGMG4RIOFYXQEJW4H/)

At CHAMP-512's submitted prime `p = 2^128 − 15449`, Wang found two different, equal-length messages whose original products of CHAMP's public matrices agree exactly modulo `p`. Their complete 512-bit digests therefore coincide; the collision does not depend on the output encoding. The shorter pair is 334,400 bits per message. The [pinned construction and message files](https://github.com/snipernan/champ512-collisions/tree/cfefda841c614c825f61689cb51bc8a7a7751c9c) include a second, 427,262,006-bit collision pair.

For the short pair, an invertible change of basis exposes two equal-length blocks whose products differ by a nilpotent adjustment. A 269-bit bridge makes conjugation of that adjustment scale it by a fixed field element `ρ`. The product of 1,216 chosen blocks then depends on the choices through a weighted sum `Σ εᵢρⁱ mod p` and their parity. A 64-list generalized-birthday search found two distinct choices with equal sums and parity, giving identical original matrix products. The supplied search replay records 30,325 bridge candidates and 32,517,717 intermediate pairs in the relation search. This is a completed attack on the submitted 512-bit instance, well below its 256-bit collision-security target.

### Reproducing

```sh
python3 hash-04/reproduce_full_collision.py
```

The witness fetches the two short messages at the pinned commit, checks their SHA-256 values and distinctness, computes their original matrix products independently, and hashes both with the frozen CHAMP-512 library. It requires the full digest to match, then changes one input bit as a control. It also checks the long pair's equal-length matrix-product identity and modeled digest from a pinned 1.7 KB certificate, without downloading or hashing the 53 MB messages. As a separate local check, fresh builds of the submitted reference and optimized C sources accepted the short pair with the same digest. The reporter's package records direct C checks for both pairs. The search's general success rate and a CHAMP-1024 extension have not been established.

## hash-04-7: Short commuting palindromes have a distribution-free square-root collision search

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CHAMP-512 and CHAMP-1024 constructions with either specified generator pair; the submitted implementations use the main pair
Discovery: Non-trivial
Exploitation: Expected `O(sqrt(p))` class evaluations, `O(sqrt(p) log p)` field operations and `O(sqrt(p))` storage for equal-length 516- and 1028-bit collisions, without a distributional assumption; no full-size collision was computed by this method
Credit: Freeman Slaughter <fslaughter@usf.edu>
Date: 2026-11-05
Original source: [Freeman Slaughter, *CHAMPing at the Bit: Short Square-Root Collisions for Two-Generator Cayley Hashes*, ePrint 2026/2713](https://eprint.iacr.org/2026/2713), Theorems 1–2 and Proposition 3

CHAMP multiplies one of two public `2 x 2` matrices for each message bit, modulo `p = 2^128 − 15449` or `p = 2^256 − 36113`. For the implemented pair `A = [[−2,1],[4,−3]]`, `B = [[−5,2],[−6,2]]`, the symmetric matrix `S = [[22,−14],[−14,9]]` has determinant 2 and makes `SA` and `SB` symmetric. The specified alternative `B' = [[6,4],[−2,−1]]` has the same property with `S' = [[10,6],[6,1]]`, whose determinant is −26. Both forms are invertible at both submitted primes.

Reversing a word therefore sends its product `X` to `S⁻¹ Xᵀ S`; every palindrome product lies in the three-dimensional space where `SX` is symmetric. Its traceless part lies in a two-dimensional subspace. Its projective direction, plus one class for scalar matrices, gives only `p + 2` classes. Products in the same class commute. Choose distinct `m`-bit half-words `u`, form palindromes `Pᵤ = u·rev(u)`, and find two with the same class. Then `PᵤPᵥ` and `PᵥPᵤ` are distinct, equal-length messages with exactly the same matrix product and complete CHAMP digest.

With `m = ceil(log₂(p+3))`, the pigeonhole principle proves that such a pair exists among `2^m` half-words. For the distribution-free search, set `m₊ = ceil(log₂(2(p+2)))` and sample distinct half-words uniformly without replacement. Whatever the distribution of the `p + 2` classes, the probability of no match after `t ≤ p+2` draws is at most `exp(−t(t−1)/(4(p+2)))`. Thus the expected number of draws is at most `sqrt(π(p+2)) + O(1)`. Here `m₊` is 129 or 257, yielding 516- or 1028-bit collisions.

Each class evaluation takes `O(log p)` field operations. The leading square-root factors are about `2^64` and `2^128`, below the [required](https://www.niccs.org.cn/niccs/Notice/crlRB1ZY.pdf) 256- and 512-bit collision levels. Slaughter supplies a distinct 144-bit collision using CHAMP's main matrices at a 36-bit toy prime, but no collision at either submitted prime. The Confirmed status applies to the algebraic bound and search analysis; the full-size search was not run.

### Reproducing

```sh
python3 hash-04/reproduce_palindrome_classes.py
```

The independent witness checks both CHAMP generator pairs and reversal forms at the submitted primes, constructs class-based collisions at a small prime, verifies the paper's 144-bit toy collision and a changed-bit control, and exercises the short-message decoder on the main pair. It does not perform a full-size birthday search.

## hash-04-8: The C implementations write each digest entry little-endian, while the specification's reference listing writes it big-endian

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CHAMP-512 and CHAMP-1024; reference and optimized implementations
Discovery: Moderate
Exploitation: An implementation that follows the specification's listing outputs, for every message, the C digest with each of its four entries byte-reversed; the map is a public bijection, and no security consequence was identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Tsinghua Hash Lab <cuihr26@mails.tsinghua.edu.cn> and by Zhiqiang Yang, Lin Ao, Yue Li, Xin Yi, Ling Song and Lei Wang, using the CryptVerify tool (Cryptol and SAW)
Date: 2026-12-12
Follow-up source: [Tsinghua Hash Lab's CryptHash Forum post of 2026-09-22](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/QNMIAAKIPHG5FEK7QZEE2ZYBOWQHCZUE/); [Yang et al.'s revised CryptVerify report, item cv-9dd753416c](https://cryptverify-ngcc.github.io/) ([announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/OROKGTVREGTRN7RVWQLZLRY6TYLDLNGV/))

Section 5 (physical p. 3) inverts each nonzero entry of the matrix product H_M(X), converts it to a 256-bit string (128-bit for CHAMP-512) without stating a bit or byte order, and concatenates h11, h21, h12, h22. Listing 1 of Section 6 (pp. 4–5), the designers' reference code, writes entry k as `digest[32*(k-1)+j+1] = (vals[k] >> (8*(31-j))) & 0xff`, most significant byte first. Both C instances, in the reference and optimized trees, write the same four entries in the same order, but limb 0 first and the least significant byte of each limb first (reference CHAMP-512 `CryptHash_AlgorithmInstance.c:309–321` and CHAMP-1024 `:338–350`; optimized `:593–605` and `:718–730`). Each entry therefore comes out byte-reversed.

Ten messages of 0 to 1,031 bits were checked, including partial bytes. On all ten, all four builds differ from a model of the listing and equal the same model with each entry written little-endian. The KATs were generated from the C code, and the specification has no test vectors of its own.

Fix: Write each entry most significant byte first in the code, or state the code's byte order in Section 5 and change the listing to it.

### Reproducing

```sh
sh hash-04/reproduce_digest_byte_order.sh
```

The script builds both instances in the reference and optimized trees and compares their digests with a Python model of Listing 1 and with the same model writing each entry little-endian. It takes about two seconds.
