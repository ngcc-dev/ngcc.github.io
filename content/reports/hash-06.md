<!-- synchronized report: hash-06/report.md -->
Candidate: Cuishen
Family: Symmetric (double-block-length Merkle–Damgård, ARX block cipher)
Archive: [Cuishen.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Cuishen.zip) (SHA-256: `b9192c8a4046d8af48ea19ddefd538f11dd456766b2daf3597762c76a2cc0d6d`)

## hash-06-1: Reduced-round differential figures are contradicted by probability-1 trails

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification §5.2.1, Cases 1, 2 and 4; all three instances
Discovery: Moderate
Exploitation: Collisions for every message pair of a fixed difference when Octarx is cut to 6 rounds (Cuishen-512) or 5 rounds (Cuishen-768, -1024); no effect on the full 64 rounds shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-17

Section 5.2.1 (pp. 16–17) reports the best differential probabilities found for reduced-round Octarx and argues from their decay that 64 rounds are safe. For Case 1, a message-block difference with zero chaining difference before and after, it gives 2^-2, 2^-5 and 2^-13 for 4, 5 and 6 rounds of Octarx-256, and 2^-6 and 2^-16 for 4 and 5 rounds of Octarx-512.

Trails of probability 1 exist for those round counts. Each new word of the message register reaches a round key once, three rounds after it is made (`CryptHash_Cuishen-512.c:178-198`), and two round-key words feed the two addends of one addition (`:226`). Two message words that differ only in the top bit after rotation therefore cancel inside one round, and the difference stays out of the round keys for the next rounds. For Octarx-256 the differences 2^56 in word 12 and 2^43 in word 5 give zero state difference through 6 rounds; for Octarx-512 a four-word difference does the same through 5 rounds.

With the reference code's round loops cut to 6 rounds, Cuishen-512 gave full-digest collisions for 1,000 of 1,000 random message pairs with that difference; Cuishen-768 and Cuishen-1024 did the same at 5 rounds. A variant on bit 40 held for 497 of 1,000 pairs. One round more gave no collision, and neither did the full 64 rounds. Monte Carlo runs also contradict the Case 2 and Case 4 figures: 2^-3.2 at 6 rounds of Octarx-512 and 2^-3.0 at 7 rounds of Octarx-256, against stated bounds of 2^-14 and 2^-10.

The published figures understate what an attacker gets for free in the first 5 to 6 rounds, which is about 9% of the rounds. The decay argument was not re-derived from the corrected starting point, and no attack on more rounds was found.

### Reproducing

```sh
sh hash-06/reproduce_reduced_round_rk.sh
```

The witness builds the reference source with only the round count changed, first checks that 64 rounds reproduce the unmodified function, and then counts collisions at each reduced round count.

## hash-06-2: The specified XOF mode lacks domain separation from fixed-length Cuishen and outputs a collision-free CTR permutation stream

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specification §8.3 (prose-only XOF mode for Cuishen-512, Cuishen-768 and Cuishen-1024); the submitted fixed-length Cuishen-512/768/1024 implementations and Table 2 claims are unaffected, and no XOF source code is shipped
Discovery: Moderate
Exploitation: Under the natural starting index `j = 1`, `Cuishen(M) = Trunc_d(X_1(M))` identically across all 64 rounds (and `X_1(M)` appears as the second chunk for `j = 0`); independently of `j`, the raw fixed-key CTR permutation stream has zero `n`-bit block collisions and is distinguishable from a random oracle in `Theta(2^(n/2))` blocks (`2^128` for Cuishen-512, `2^256` for Cuishen-768/1024); no fixed-length collision, preimage or second-preimage break
Credit: Tsinghua Hash Lab (`cuihr26`)
Date: 2026-12-23
Original source: [Tsinghua Hash Lab's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/WHZCDZZ45BRY2GJAHW7UHP3HKCEK2VED/)

Section 3.5 (physical pp. 8–9, printed pp. 7–8; Algorithm 1, physical p. 7) finalizes fixed-length Cuishen without feed-forward by forming `K(M) = H_N || m_final || Cnt_final` and outputting `Cuishen(M) = Trunc_d(E_{K(M)}([2]_n) || E_{K(M)}([3]_n))`, with `n = 256` (Octarx-256) for Cuishen-512 and `n = 512` (Octarx-512) for Cuishen-768 and Cuishen-1024. The reference implementations follow this verbatim (`CryptHash_Cuishen-512.c:291–331`, `CryptHash_Cuishen-768.c:305–343`, `CryptHash_Cuishen-1024.c:306–344`).

Section 8.3 (physical p. 27, printed p. 26) sketches an XOF mode in prose (no XOF code or test vectors are shipped): *"The XOF mode is realized through domain separation. By fixing the finalization key `(H_N || m_final || Cnt)` and encrypting successive plaintext constants (`[2j]_n` and `[2j + 1]_n`), Cuishen generates an arbitrary-length pseudorandom output stream."* Two defects follow directly from that definition:

1. **Missing domain separation and unspecified starting index `j`:** Contrary to §8.3's domain-separation claim, XOF mode reuses the exact same finalization key `K(M)` with no domain tag and omits the initial value and range of `j`. At `j = 1`, `X_1(M) = E_{K(M)}([2]_n) || E_{K(M)}([3]_n)` equals `Cuishen(M)` bit-for-bit after `Trunc_d` across all 64 rounds (under `j = 0, 1, ...`, the fixed-length digest appears as the second chunk `X_1(M)`). Cross-checked against the submitted `Cuishen-512` implementation, `X_1("")` matches `babcf10a17748ef651c8ffd57a60991b...` and `X_1("abc")` matches `569999e639d7e71c688e96ef8b33d4b5...` on all 64 bytes (and `Trunc_768(X_1("abc"))` matches `Cuishen-768("abc")` on all 96 bytes). In a keyed deployment sharing `K` across fixed-length MAC and XOF interfaces, querying `XOF_K(M)` exposes `MAC_K(M)`.
2. **`O(2^(n/2))` missing-collision output-stream distinguisher:** Because Octarx-256 and Octarx-512 are invertible 64-round block ciphers applied with no feed-forward under fixed `K(M)`, encrypting `q` distinct constants produces `q` pairwise-distinct `n`-bit blocks (`Pr[collision] = 0`), whereas a random oracle collides with probability `~1 − exp(−q(q − 1)/2^(n+1))`. Regardless of the starting index `j`, the §8.3 XOF stream is distinguishable from an ideal XOF in `Theta(2^128)` blocks for Cuishen-512 (`n = 256`) and `Theta(2^256)` blocks for Cuishen-768/1024 (`n = 512`). Adding a bare Davies–Meyer feed-forward `E_{K(M)}(c_i) XOR c_i` does not remove this distinguisher because `c_i` is public.

Table 2 (physical p. 15) claims security only for the fixed-length DBL hash modes and states no separate XOF bound; the NGCC call does not require an XOF, and fixed-length `Cuishen-512`, `-768` and `-1024` are unaffected. Hence this is a Low specification-level design defect.

Fix: Specify a distinct domain tag (or independent key derivation), explicit starting index, counter encoding and maximum output length for §8.3 XOF mode, and replace the raw fixed-key CTR permutation stream with an analyzed PRF/XOF construction (such as a formally analyzed XOR-of-permutations or chained/re-keyed squeezing mode).

### Reproducing

```sh
sh hash-06/reproduce_xof_ctr_issues.sh
```

The script verifies the §3.5 and §8.3 specification text and the absence of shipped XOF code, builds a temporary harness against the submitted Reference `Cuishen-512` and `Cuishen-768` sources, confirms that `E_{K(M)}([2]_n) || E_{K(M)}([3]_n)` matches the shipped fixed-length digests on `""` and `"abc"` bit-for-bit, and directly inverts all 64 rounds of Octarx-256 and Octarx-512 to confirm exact bijectivity back to `[2]_n`.
