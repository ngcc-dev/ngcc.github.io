<!-- synchronized report: kem-39/report.md -->
Candidate: WeaverKEM
Family: Lattice (Module-LWR)
Archive: [Weaver.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Weaver.zip) (SHA-256: `9b0bad96e9bc836b0ff811492a70891066df5634ee47fda4d1518dccd4e09927`)

## kem-39-1: PRF substream reuse violates the IND-CPA proof's independence premise

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all three parameter sets
Discovery: Non-trivial
Exploitation: Shared PRF substream and violated proof premise confirmed; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [Weaver submitters' 2026-09-24 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TYYRYC5JRX3WVQTN3R66KOV2YWDA5EKP/)

The specification's encryption proof models randomized inverse-q lifting and the ephemeral secret `r` as independent PRF outputs obtained under distinct counters.

In the implementation, `polyvec_invq` receives its nonce by value and consumes counter 0 and later substreams internally. Its caller observes only one increment and begins sampling `r` at counter 1. The CBD input for `r[0]` is therefore a prefix of the same `PRF(seed1, 1)` stream already consumed by inverse-q lifting, with additional overlap depending on rejection and vector consumption.

The counter reuse is present in WeaverKEM-128, WeaverKEM-256, and WeaverKEM-512 and directly contradicts the independence premise used in Game 2 of the submitted proof. The correlation is confirmed, but it has not yet been converted into a concrete IND-CPA distinguisher or key-recovery algorithm. This is therefore a probable claim violation, not a claimed complete break.

The [submitters acknowledged the reference-code nonce propagation on 2026-09-24](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TYYRYC5JRX3WVQTN3R66KOV2YWDA5EKP/). This report concerns the archived submission.

### Proposed fixes

The [Weaver submitters' response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TYYRYC5JRX3WVQTN3R66KOV2YWDA5EKP/) proposes changing `polyvec_invq` to accept a `uint8_t *nonce`, so the caller observes the nonce advances performed inside the function. This section records the proposal without evaluating it.

### Reproducing

Fetch the official archive and compare `WeaverKEM-128/indcpa.c` lines 337–368
with `WeaverKEM-128/poly_invq.c` lines 88–103. `nonce++` passes zero by value
to `polyvec_invq`; that function consumes further nonces internally, while the
caller next uses one for `r`. The same data flow occurs in the 256 and 512
reference variants. This verifies the shared PRF substream, not a concrete
IND-CPA distinguisher.

```sh
IDS=kem-39 ./download.sh
./extract.sh kem-39
rg -n 'polyvec_invq|poly_getnoise_eta2|prf\(' kem-39/Implementations/Reference_Implementation/WeaverKEM-128/{indcpa,poly_invq}.c
```

## kem-39-2: WeaverKEM-256 omits its high-layer BCH decoder

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: WeaverKEM-256 reference and optimized implementations (Weaver-1024 in the specification)
Discovery: Trivial
Exploitation: Correctable high-layer errors change the decapsulated message; actual honest KEM failure rate unmeasured
Credit: Yijian Liu (with AI assistance)
Date: 2026-09-24
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DJRC6VQK5TYNKMAJBD2MIKUH7EAZ4VO6/)

Table 3's Weaver-1024 failure estimate (`2^-231.7` overall) assumes a high-layer BCH(255,223,4) decoder. The archived WeaverKEM-256 `poly_frommsg` encodes this redundancy, but the `WEAVER_MODE == 3` `poly_tomsg` branch in both submitted implementation families copies the hard-decision high bits into the message without calling the included `decode_bch_high_nibbles`. Other modes do call their high-layer decoder. Thus Table 3's correction-based bound does not describe the submitted implementations; no replacement failure probability or key-recovery attack is claimed.

### Follow-up Analysis

Zhenyu Xiong and Mingsheng Wang's [2026-09-30 Weaver analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N4VESPWVOKXHJJABPIENYA2GYFGLBC7K/) models the submitted decoder rather than the specified BCH-correcting decoder. It estimates an honest-ciphertext DFR near `2^-47.5` under its exact-noise model, or about `2^-45.5` when initialized from the specification's per-bit rate, rather than the claimed `2^-231.7`. Its failure-boosting estimates are about `2^41` to `2^47` decapsulation queries. These figures are model extrapolations, not raw observations of such rare honest failures or a completed key recovery, so the finding remains Medium.

### Reproducing

```sh
D=kem-39/Implementations/Reference_Implementation/WeaverKEM-256
T=$(mktemp -d)
gcc -O2 -DWEAVER_MODE=3 -I"$D" kem-39/reproduce_high_bch_omission.c \
    "$D"/{msgenc,bch_high,bch_low,reduce}.c -o "$T/repro"
"$T/repro"
```

The witness starts with a correctly encoded zero message, injects one high-layer bit error, and obtains `0x80` from the submitted decoder; the included BCH decoder corrects the same bit to `0x00`. This demonstrates the omitted correction, not the frequency of naturally occurring ciphertext failures.

## kem-39-3: BCH decoders mis-correct some errors within their designed radius

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: WeaverKEM-256 and -512 reference and optimized implementations (Weaver-1024 and -2048 in the specification)
Discovery: Moderate
Exploitation: Occasional decoder failure at or below the advertised correction radius; no target-level DFR or key-recovery failure demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's Weaver analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N4VESPWVOKXHJJABPIENYA2GYFGLBC7K/)

The Berlekamp–Massey discrepancy update in both the high- and low-layer BCH decoders sums locator coefficients only through iteration index `i+1`, rather than through the current locator-polynomial degree (`bch_high.c:209`, `bch_low.c:212`). When that degree grows faster than the iteration index, a required term is omitted and the decoder can mis-correct patterns whose weight is still within its advertised radius. The radius-two WeaverKEM-128 decoder is unaffected.

At exactly four errors, the archived WeaverKEM-256 high and low decoders recover 19,923/20,000 and 19,720/20,000 random trials. At exactly seven errors, WeaverKEM-512 recovers 19,832/20,000 and 19,398/20,000. A patched-loop control recovers 20,000/20,000 at every weight through the designed radius, while both versions fail at one error beyond it. This establishes a narrow robustness defect, but this report does not independently establish its contribution to the complete KEM's honest-failure rate.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N4VESPWVOKXHJJABPIENYA2GYFGLBC7K/) proposes changing the discrepancy loop in both BCH decoders to `for (j = 1; j <= t && j <= 2*i+2; j++)` and adding unit tests at every error weight through `t`. This section records the proposal without evaluating it.

### Reproducing

The pinned public artifact builds isolated original and patched copies, runs direct and codec-level tests, checks a minimal failing message, and compares KAT hashes:

```sh
sh kem-39/reproduce_bch_decoder.sh
```

In the archived WeaverKEM-256 tree, the whole-codec original and patched controls both still fail because a separate omission of the high-layer decoder precedes this BCH-loop defect. The direct decoder tests isolate the discrepancy-loop defect described here.

## kem-39-4: Matrix and lifting samplers differ from the normative parsers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized implementations; lifting in all sets and matrix expansion in WeaverKEM-256/-512
Discovery: Trivial
Exploitation: Independent implementations following the PDF derive different polynomials; no cryptographic attack demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's Weaver analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N4VESPWVOKXHJJABPIENYA2GYFGLBC7K/)

The specification's `ParseUniformq` consumes non-overlapping `ceil(log2 q)`-bit candidates. For `q=7681`, the WeaverKEM-256 and -512 implementations instead consume 16-bit words and apply Lemire's multiply-and-reject map. Both methods are uniform, but map the same XOF byte stream to different public matrices.

The randomized public-key lifting also differs in every set. Algorithm 3 derives each coefficient's bucket index from the separately domain-separated `SampleIndex(rho,i*n+j,|B|)`. The implementations instead draw a sequential PRF stream for each polynomial and continue it on rejection. This does not establish a bias, but it makes the normative construction and submitted KAT implementation non-interoperable and means the proof's specified random variables are not the ones instantiated by the source.

### Reproducing

```sh
python3 kem-39/reproduce_spec_mismatches.py
```

The certificate checks the PDF requirements and all six reference and optimized source trees.

## kem-39-5: Message encoding uses the wrong half-modulus

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All three reference and optimized implementations
Discovery: Trivial
Exploitation: Specification/code interoperability mismatch; no security consequence demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's Weaver analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/N4VESPWVOKXHJJABPIENYA2GYFGLBC7K/)

Weaver's message encoder specifies the high-layer representative `(q-1)/2`. The implementations define `WEAVER_HALFQ` as `(q+1)/2` and use it in both encoding and the lower-layer decision. Since all Weaver moduli are odd, these values differ by one: 1664 versus 1665 for `q=3329`, and 3840 versus 3841 for `q=7681`.

Encapsulator and decapsulator share the submitted convention, so self-generated tests remain consistent. An implementation following the normative algorithms, however, does not reproduce the submitted encoding and KAT behavior. No elevated DFR or confidentiality break is demonstrated.

### Reproducing

```sh
python3 kem-39/reproduce_spec_mismatches.py
```

## kem-39-6: The IND-CPA hybrid needs a public-key-dependent shift not covered by its assumption

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Weaver-640, -1024, and -2048 (submitted as WeaverKEM-128, -256, and -512); Theorem 4.5's Game 2 to Game 3 transition
Discovery: Moderate
Exploitation: The fixed-offset assumption does not directly justify the adaptive challenge-message hybrid; no IND-CPA distinguisher or key recovery demonstrated
Credit: Haotian (NGCC PKC Forum sender), with ChatGPT assistance
Date: 2026-10-21
Original source: [Haotian's PKC Forum comment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VM2AQVK23DIQDOXRBZZTAMO6OD6BTL6K/) and [harness issue #34](https://github.com/ngcc-dev/ngcc-harness/issues/34)

Definition 4.2 (printed p. 27) defines Shifted-MLWR for a **fixed** public
offset `Δ`. In Theorem 4.5 (printed pp. 28–30), however, the IND-CPA
adversary sees `pk = (A, Compressq(T, d_t))` before choosing its two challenge
messages. The Game 2 to Game 3 transition then uses
`Δ_b = (0, MsgEncode(μ_b))ᵀ` for the chosen message. Thus `Δ_b` can depend on
the public key and hence on the challenge matrix assembled from `A` and `T`.
A reduction given a sample for a predetermined `Δ` cannot generally choose
the required `Δ_b` only after it receives the adversary's messages.

Corollary A.9 (printed pp. 54–55) explicitly covers each *fixed* message.
Its bound being uniform over fixed messages does not by itself exchange the
quantifiers to cover a message selected after seeing the public matrix. An
adaptive-offset reduction, or an additional joint-distribution argument,
could close this gap; none is supplied for this game transition in the frozen
specification. Appendix A.4's pre-rounding statistical-distance argument
appears compatible with an offset computed from the public matrix, but the
appendix also says its sufficient entropy conditions are not established for
the concrete sets. Thus the immediate gap is the fixed-offset formulation of
the heuristic assumption used in Theorem 4.5, not evidence that the
submitted ciphertexts are distinguishable or that Weaver's concrete
parameters miss their target. The stronger adaptive assumption remains to
be justified for those sets, which is why this stays Medium.

### Reproducing

```sh
python3 kem-39/reproduce_adaptive_offset_gap.py
```

The certificate checks the fixed-offset definition, the adaptive challenge
game and the fixed-message corollary in the frozen specification. Its small
quantifier example illustrates why a bound for every predetermined offset
does not alone imply the same bound for offsets chosen from the public matrix;
it is not a Weaver attack.

## kem-39-7: Decapsulation decodes and re-samples with secret-dependent branches and addresses

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: WeaverKEM-128, -256 and -512, reference and optimized implementations (both encapsulation and decapsulation for `mod8_tab_half`; decapsulation for BCH decoding and lifting; the scalar `popcount_u32` loop affects reference -256 and -512 and non-AVX2 optimized builds)
Discovery: Moderate
Exploitation: Local branch and address trace of decryption errors, coin-derived values before the re-encryption check, and raw secret message nibbles in both encapsulation and decapsulation; no cache timing channel or key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; BCH encoder `mod8_tab_half` extension by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-11-15
Follow-up source: [GitHub issue #504](https://github.com/ngcc-dev/ngcc-harness/issues/504)

Three steps of decapsulation depend on secret values in their control flow or memory addresses.

- **BCH decoding.** `poly_tomsg` decodes the noisy message with `decode_bch_low` and `decode_bch_high` before the re-encryption check (`indcpa.c:419`, `msgenc.c:176–211`). The decoder indexes logarithm tables with syndrome values, branches on `if (tmp > elp->deg)` in the error-locator loop (`bch_low.c:191`), and writes each correction at the error position, `data[errloc[i]/8]` (`:320`). The trace shows whether and where a chosen ciphertext decrypted with errors.
- **Lifting.** The public-key lift accepts three-bit values under `t[j] < BUCKET_SZ[…]` (`poly_invq.c:76`). The values come from a PRF keyed by the encryption coins, which re-encryption derives from the decrypted message. The specification calls these inputs public (§4.3, p. 36); they are not.
- **Noise sampling.** `popcount_u32` loops `while (x)`, so its trip count is the bit length of each secret sampler input (`cbd.c:25–31`). WeaverKEM-256 and -512 use it for the secret, the encryption randomness and its re-derivation (in the optimized trees, `cmake/weaver_avx2_iccs.cmake:38` defines `WEAVER_USE_AVX_CBD=1`, dispatching `cbd.c` to `cbd_avx2.c`, while non-AVX2 builds fall back to `popcount_u32`).

The specification acknowledges that the decoder relies on table lookups indexed by secret values and that a constant-time decapsulation would cost about 10% (p. 36). No oracle or recovery was built.

Extended on 2026-12-28: byte-identical `bch_low.c` (`:52,57,340,346,357`) and `bch_high.c` (`:49,54,337,343,354`) across all six reference and optimized trees also index `static uint32_t mod8_tab_half[16]` (64 B, modes 1/3) or `[32]` (128 B, mode 5) directly by secret message nibbles inside `encode_bch_low`, `encode_bch_high`, `encode_bch_low_nibbles`, and `encode_bch_high_nibbles`. Unlike the syndrome/error-location leaks above, this table lookup is reached in **both** `kem_enc` (`indcpa_enc -> poly_frommsg`, Ref `msgenc.c:99,105,122,127` / Opt `:55,61,78,83` — contradicting `kem-39-spec.pdf` §4.3 physical p. 36, whose TIMECOP summary omitted `mod8_tab_half` from encapsulation) and `kem_dec` via three paths: `decode_bch_low/high[_nibbles]` (`bch_low.c:296,414`, `bch_high.c:293,411`), `poly_tomsg` re-encoding (Ref `msgenc.c:178,183` / Opt `:134,139`), and FO re-encryption `poly_frommsg`. In separate full-matrix Valgrind Memcheck audit runs (`0` errors in all tested untainted controls), standalone `poly_frommsg` triggered exact `32 / 64 / 128` secret-address errors across all six trees under GCC 15.2 and Clang 21.1.8 (`-O2` and `-O3`, 24/24 builds), and end-to-end `crypto_kem_enc_derand` / `crypto_kem_dec` on Reference (GCC/Clang `-O2`, all three levels) and Optimized (shipped GCC `-O3 -mavx2 -mbmi2 -mpopcnt -DWEAVER_USE_AVX_CBD=1 ...`, all three levels) triggered `32 / 64 / 128` `encode_bch_*` hits in `kem_enc` and `68 / 82 / 272` in `kem_dec` (`4+4+28+32`, `9+9+64`, `16+16+112+128`). Scope correction to `#504`: the cache-line span of `mod8_tab_half` is link-alignment-dependent (`1–2` cache lines for 64 B tables and `2–3` lines for 128 B tables, not always 2/3 in every compiled binary — e.g., both 64 B tables landed at `mod64 = 0`, 1 line, in E2E Reference WeaverKEM-256 Clang `-O2`, and both 128 B tables landed at `mod64 = 0`, 2 lines, in the prebuilt harness `libWeaverKEM-512.so`), though secret-indexed loads remain exposed to intra-line/address-trace leakage even at one line. (In `ngcc1`, `bch_low.c`/`bch_high.c` are extracted with LF line endings; converting to CRLF matches `#504`'s quoted SHA-256 digests.) No cache timing measurement or key recovery is demonstrated.

Reclassified from Low to Medium on 2026-12-28: although replacing `mod8_tab_half` alone is local and no cache timing channel or key recovery is demonstrated, this consolidated decapsulation/encapsulation side-channel finding meets `security/REPORT_CLASSIFICATION.md`'s Medium remediation-burden floor given the material constant-time rewrite required for the BCH decoder, lifting sampler, and scalar `popcount_u32` loop, together with the ~10% decapsulation computational overhead acknowledged in `kem-39-spec.pdf` §4.3 (p. 36).

Fix: Replace `mod8_tab_half` table lookups in `encode_bch_*` with bit-sliced/shift-XOR or constant-time full-table-scan polynomial division, and apply a constant-time BCH decoder with full table scans and masked correction, masked acceptance in the lift, and a fixed-length population count.

### Reproducing

```sh
d=kem-39/Implementations/Reference_Implementation/WeaverKEM-256
sed -n '188,193p' "$d/bch_low.c"; sed -n '316,320p' "$d/bch_low.c"
grep -n 'BUCKET_SZ\[r\[ctr\]\]' "$d/poly_invq.c"; sed -n '25,31p' "$d/cbd.c"
sh kem-39/reproduce_bch_mod8_table_leak.sh
```

The shell snippet inspects the four original source sites. Rather than re-running the full 24/24 GCC/Clang standalone and full-level E2E audit matrix above, `reproduce_bch_mod8_table_leak.sh` checks byte-identical `bch_low.c`/`bch_high.c` across all six trees and runs a faster representative subset under Valgrind Memcheck against `0`-error untainted controls: Reference WeaverKEM-128/256/512 under GCC `-O2` (`nm -S` `mod8_tab_half` sizes and alignment-dependent cache-line spans, standalone `poly_frommsg` `32 / 64 / 128`, and E2E `kem_enc` `32 / 64 / 128` and `kem_dec` `68 / 82 / 272`), optional Reference WeaverKEM-256 standalone `poly_frommsg` under Clang `-O2` (`64`), and optional Optimized AVX2 WeaverKEM-128 E2E under shipped GCC `-O3` flags (`32` / `68`).

## kem-39-8: A ciphertext with exactly t errors in a BCH codeword writes past the decoder's error-location array

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: WeaverKEM-128, -256 and -512 reference and optimized implementations (identical decoders by source; the witness runs the reference)
Discovery: Moderate
Exploitation: Unauthenticated stack write of 4 bytes from a crafted ciphertext; the value written is a fixed constant; a Clang `-O2` build of WeaverKEM-128 crashes, while GCC builds place a dead slot there
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19

`chien_search` stores `roots[count] = n − i` on every step, before it knows whether the step found a root, into the caller's `unsigned int errloc[BCH_T]` (`bch_low.c:260`, `:388` in the nibble variant, `bch_high.c:257`). `count` reaches `t` when the codeword holds exactly `t` errors, and the store then writes `errloc[BCH_T]`, one element past the array. The last value written is the constant `ecc_bits`; the ciphertext decides only whether the write happens.

A ciphertext with `u = 0` and `v` chosen to put exactly `t` errors into one BCH codeword gave an AddressSanitizer stack-buffer-overflow WRITE of size 4 in the low-layer decoder at all three levels, and in the high-layer decoder at WeaverKEM-128 and -512 (WeaverKEM-256 has no high-layer decoder); `t − 1` errors gave none. Honest ciphertexts never reach it, but about one in three random WeaverKEM-128 ciphertexts do, in the high-layer decoder. With Clang 21 at `-O2` the slot past `errloc` in `decode_bch_high` holds the spilled `data` pointer, and WeaverKEM-128 decapsulation of such a ciphertext dies with SIGSEGV; with one error, or with `errloc[BCH_T + 1]`, it returns 0. GCC at `-O0` to `-O3`, including the submitted `-O3 -fomit-frame-pointer`, places dead storage there, and the decoded messages are unchanged.

The array needs `BCH_T + 1` entries, or the store must move inside the root test.

Reclassified from High to Medium on 2026-11-22. The ciphertext decides only whether the fixed constant is written to the fixed slot, and the demonstrated effect is a crash in a Clang build; the submitted GCC builds are unaffected. High requires attacker-controlled memory corruption with credible impact beyond process termination (`security/REPORT_CLASSIFICATION.md`, High). An unauthenticated stack write that corrupts a live pointer in a mainstream build is more than a plain denial of service, so the finding is Medium.

### Reproducing

```sh
sh kem-39/reproduce_bch_bounds.sh
```

The witness builds the three reference sets with AddressSanitizer and an observation hook, crafts the t-error ciphertexts, and runs the Clang `-O2` crash with the one-error and enlarged-array controls (that part is skipped without Clang).

## kem-39-9: Decapsulation reads past the error-locator array, and the KEM API reads past short ciphertexts and public keys

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: WeaverKEM-256 and -512 for the error-locator read; all three sets for the ciphertext and public-key lengths; reference and optimized implementations (public key run on the reference trees)
Discovery: Trivial
Exploitation: Out-of-bounds stack reads on every honest WeaverKEM-256 and -512 decapsulation that write back unchanged values, and out-of-bounds reads of a caller-supplied short ciphertext or public key; no disclosure or corruption shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; encapsulation extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SCHPYCDJBS43AXI326FCVKOXSY4TQDJE/)
Follow-up source: [GitHub issue #227](https://github.com/ngcc-dev/ngcc-harness/issues/227)

`compute_error_locator_polynomial` updates `elp->c[j + k]` with indices up to `3t − 2` in a `2t + 1`-entry stack array (`bch_low.c:184`, `bch_high.c:181`). Under AddressSanitizer every honest WeaverKEM-256 and -512 decapsulation reports a stack-buffer-overflow READ there; WeaverKEM-128 is clean. The value XORed in is nonzero only for indices up to `2t − 1`, so the out-of-range bytes are rewritten unchanged: an instrumented copy saw no nonzero out-of-range XOR over honest, crafted and random ciphertexts and exhaustive or random sweeps of the decoder inputs, and a symbolic sweep of all discrepancy patterns gives the same bound.

All six `kem_dec` wrappers discard `ct_len_bytes`. An honest ciphertext in a heap buffer one byte short, declared at that length, is read past its end at all three levels; the full-length buffer is clean. Callers that pass complete ciphertexts are unaffected by this part.

Extended on 2026-12-12: all six `kem_enc` wrappers likewise cast `pk_len_bytes` to `void` (`KEM_WeaverKEM-128.c:83`; `:82` at -256 and -512). `crypto_kem_enc_derand` hashes `WEAVER_PUBLICKEYBYTES` of the key (`kem_cca.c:112`; `:109` in the optimized trees) before `indcpa_enc` unpacks it (`indcpa.c:349`). A public key one byte short, in a heap buffer of exactly the declared length, is read past its end by that hash at all three reference levels, and `kem_enc` returns 0. Full-length controls are clean and round-trip.

### Reproducing

```sh
sh kem-39/reproduce_bch_bounds.sh
sh kem-39/reproduce_short_public_key.sh
```

The second script builds the three reference levels with AddressSanitizer and requires the one-byte-short public-key over-read and clean full-length round trips; it takes about 5 seconds.

## kem-39-10: Optimized WeaverKEM AVX2 kernels access past stack arrays, and Clang WeaverKEM-256 builds fail every round trip

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Optimized (AVX2) WeaverKEM-256 (stack write) and WeaverKEM-128 (stack read); optimized WeaverKEM-512 and the reference implementation are not affected
Discovery: Trivial
Exploitation: Every WeaverKEM-256 key generation, encapsulation and decapsulation writes 8 zero bytes past a stack array, and a Clang 21.1 build with the tree's CMake flags derives mismatched keys in every honest session; WeaverKEM-128 reads 8 bytes past a stack buffer; no attacker control, disclosure or control-flow effect shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #45](https://github.com/ngcc-dev/ngcc-harness/issues/45)

`poly_compress_pack4x10` declares `uint16_t v[4]` and stores a 16-byte vector into it (`Optimized_Implementation/WeaverKEM-256/poly_compress_avx.c:98–99`). `poly_compress10_avx` calls it for every four coefficients (`:181`) when compressing the public key and the ciphertext (`polyvec.c:60, 327`). Key generation, encapsulation and the re-encryption in decapsulation therefore each write 8 bytes past `v`. The extra lanes are zero (`:45`), and the helper is used only when N = 256 (`:170`). In WeaverKEM-128, `cbd3_avx` loads 32 bytes at `buf[24·i]` for i = 0 to 3 (`cbd_avx2.c:111–112`) from the 96-byte buffer of `poly_getnoise_eta1` (`poly.c:120`). Its last load reads 8 bytes past the buffer, and the permutation discards them.

The optimized CMake files set `-O3 -fomit-frame-pointer -mavx2 -mbmi2 -mpopcnt` and do not choose a compiler. With GCC 15.2, WeaverKEM-256 matches the reference in 50 of 50 round trips. Under GCC AddressSanitizer, the first key generation reports the 16-byte stack write, and WeaverKEM-128 reports the 32-byte read. With Clang 21.1 and the same flags, all 50 honest round trips derived different keys at the two ends, while every call returned 0; the public keys also differ from the reference. A Clang build of a copy with `v[8]` agreed in all 50 round trips and reproduced the reference outputs.

The written bytes are constants at a fixed offset, and the read bytes do not reach the output. The Clang failure costs correctness and interoperability, but no attacker gains control, hence Low.

Fix: Declare `uint16_t v[8]` (or store with `_mm_storel_epi64`), and pad the eta1 noise buffer by 8 bytes.

### Reproducing

```sh
sh kem-39/reproduce_avx2_stack.sh
```

The script checks the cited lines and builds the optimized WeaverKEM-128 and -256 trees in a temporary directory. It requires both AddressSanitizer reports, and clean runs of the corrected copies. It then requires 50 of 50 GCC round trips to agree. If an x86 Clang is present, it also requires 50 of 50 failures of the shipped Clang build and none with `v[8]`. It takes about 70 seconds.

## kem-39-11: If every noise-PRF allocation after the first fails, key generation returns a secret that is recoverable from the WeaverKEM-128 public key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: WeaverKEM-128, -256 and -512, reference and optimized implementations, default ICCS build (the SHAKE build does not allocate); public-key recovery run at WeaverKEM-128
Discovery: Moderate
Exploitation: If the helper's allocations fail for every secret polynomial after the first (k − 1 failures in one key generation), `kem_keygen` returns 0 with a working key pair whose k secret polynomials are equal; at WeaverKEM-128 anyone recovers that secret from the public key by lattice reduction in about 15 minutes on one core and decapsulates every later encapsulation to it. A failed allocation while decapsulating an invalid ciphertext returns the caller's buffer, such as the previous session key; no way to force either failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; recovery from the public key by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #119](https://github.com/ngcc-dev/ngcc-harness/issues/119)

Algorithm 1 (physical p. 11) samples each `s[i]` from `PRF(seed_sk, ctr)` with a new counter and adds no error term, so the public key is `Compress_dt(NTT⁻¹(Â∘ŝ))`. The `prf` wrapper (`symmetric-iccs.c:73–80`) returns `void` and ignores the status of the contest `pseudoXOF`, which returns before writing its output when an allocation fails (`auxfunc.c:486, 493`). `poly_getnoise_eta1` decodes the stack buffer it passed to `prf` (`poly.c:118–120`); after a failure that buffer still holds the previous sample, so `s_i = s_{i−1}`. `crypto_kem_keypair_derand` returns 0 (`kem_cca.c:58`).

If the calls from `s_1` onward fail, the public key compresses `(Σ_j A_ij)·s_0`: kn rounding samples in only n = 128, 256 or 512 unknowns. In all six x86 builds these failures returned rc 0 with equal polynomials and a key pair that decapsulated 8 of 8 honest encapsulations. For WeaverKEM-128, an attacker holding only `pk` built the instance with the tree's own `gen_matrix`, NTT and base multiplication; BKZ recovered `s_0` at block size 55 in about 900 s (dimension 279), and the recovered key decapsulated 8 of 8 honest encapsulations, while the same reduction found nothing for an unfaulted key. Modelled as LWE with n unknowns, kn samples and the rounding error of `Compress_dt`, the lattice estimator gives 2^43.4, 2^74.6 and 2^123.9 for the three rank-one instances, each below its level; only the WeaverKEM-128 recovery was run. After a single failure two polynomials are equal and the secret keeps rank k − 1; no recovery is claimed for that case.

`rkprf` drops the same status. For an invalid ciphertext `ss` is then never written (`kem_cca.c:187`) and `cmov` copies the real key only for a valid one (`:190`), so `kem_dec` returns 0 with the caller's buffer, which in the witness held the previous session key. Every failing allocation is a fixed-size buffer inside the contest helper and no remote trigger is shown, so the entry is Medium although the exposed key is long-term.

Fix: Return the helper status from the `symmetric-iccs.c` wrappers through `poly_getnoise_eta1`, `indcpa_keypair_derand` and the KEM functions, and clear outputs and return an error on failure.

### Reproducing

```sh
sh kem-39/reproduce_rank1_keygen.sh
NGCC_LONG=1 sh kem-39/reproduce_rank1_keygen.sh
LATTICE_ESTIMATOR_PATH=../lattice-estimator sage -python kem-39/reproduce_rank1_estimate.py
```

The witness builds the six x86 trees with `malloc` wrapped, fails one or all noise-PRF allocations, and decapsulates an invalid ciphertext with the `rkprf` allocation failing; unfaulted controls must keep k distinct polynomials and must not return the previous key. It takes about 25 seconds. With `NGCC_LONG=1` and fpylll it recovers `s_0` from `pk` at WeaverKEM-128 (about 16 minutes), requiring 8 of 8 decapsulations; for an unfaulted key the solver must find nothing. The estimator script reads (n, k, q, η1, dt) from `params.h` and needs lattice-estimator commit 53da598; it takes about 20 seconds.

## kem-39-12: WeaverKEM-512 adds eight Montgomery products in 16 bits, so honest operations fail far above the stated failure rate

Severity: High
Status: Proof gap
Layer: Implementation
Affected: WeaverKEM-512 (Weaver-2048), reference and optimized implementations; WeaverKEM-128 and -256 multiply pointwise and are not affected
Discovery: Moderate
Exploitation: About one honest key generation or encapsulation in 2^63.7, and on average one decapsulation in 2^65.7, wraps and fails with every call returning 0; about 2^14 secret-dependent failures are expected in 2^80 honest decapsulations; none was observed and no key recovery was attempted
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-09
Original source: [GitHub issue #156](https://github.com/ngcc-dev/ngcc-harness/issues/156)

`polyvec_basemul_acc_montgomery` adds four base products with `poly_add` in `int16_t` and reduces once (reference `polyvec.c:492–498`, `poly.c:252`; optimized `polyvec.c:549–555`, `poly.c:285`). Each `basemul` coefficient sums two Montgomery products (`ntt.c:345–350`; `ntt7681_avx.c:456–460`), so an accumulated one sums eight. In A·ŝ, Aᵀ·r̂ and ŝᵀ·û (`indcpa.c:302,375,413`) one operand is in [0, q) and the other centred; each product lies in [−4284, 4284], so a sum can reach 34,272 and wrap by 2^16 ≡ −4088 mod q. tᵀ·r̂ (`:377`) stays below 32,509.

From the exhaustive law of the shipped `montgomery_reduce`, an odd coefficient wraps with probability 6.39·10^-23 (even ones add 3.2·10^-25 per call): 2^-65.7 per call, 2^-63.7 per key generation or encapsulation. 15.7 million odd sums from 300 real keys and 12,000 round trips matched the law (P(|S| ≥ 20,480): 5.20·10^-4 measured and computed), without wrap or failure; both trees and an exact-sum copy gave identical outputs. With a real key, an in-range û that wraps one coefficient changed 131 of 512 decrypted bits, and one wrap's error in key generation, encryption or decryption failed 50 of 50 round trips.

Table 3 (physical p. 18) states a failure rate of 2^-488.3, §3.3 (physical p. 21) requires at most 2^-128, and the q_D·δ term of Theorem 4.6 (physical p. 31) exceeds 1 near 2^66 queries. Decryption wraps depend on ŝ: across 36 keys the exact per-key rate ranged from 2^-75.5 to 2^-63.1, and about 10% of odd coefficients can wrap in each direction. No failure-based attack is shown.

Fix: Barrett-reduce after each `poly_add` in `polyvec_basemul_acc_montgomery`, or accumulate in `int32_t` and reduce once, in both trees.

### Reproducing

```sh
sh kem-39/reproduce_weaver512_acc_wrap.sh
NGCC_LONG=1 sh kem-39/reproduce_weaver512_acc_wrap.sh
```

The script checks the cited lines, builds both trees outside the tree with their CMake flags and wraps the shipped function with a recorder and an exact copy. It requires an in-range wrong witness, the exact rates, 1,000 identical failure-free round trips per tree, a changed decryption for a chosen wrap, and failures for injected wraps against a clean control. It takes about 40 seconds; the long run adds 12,000 round trips per tree, measured tails and 36 per-key rates (about 2 minutes).
