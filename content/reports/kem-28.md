<!-- synchronized report: kem-28/report.md -->
Candidate: OAEP-NTRU
Family: Lattice (NTRU)
Archive: [OAEP-NTRU.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/OAEP-NTRU.zip) (SHA-256: `aaab8e0692fd19dd2edda5384b5e85bba74661d478823b48cab3cccb53675756`)

## kem-28-1: Noncanonical ciphertext encoding defeats IND-CCA security

Severity: Critical
Status: Confirmed
Layer: Design
Affected: OAEP-NTRU-648, -1296, and -2592 reference implementations; the same decoder omission is present in the submitted optimized and additional sources
Discovery: Trivial
Exploitation: One decapsulation query for a byte-distinct encoding of an honest challenge ciphertext
Credit: Matthias Meijers (GitHub @mmtobs), with AI assistance; independently reported post-publication by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-09-25
Original source: [ngcc-harness pull request #17](https://github.com/ngcc-dev/ngcc-harness/pull/17)
Follow-up source: [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KDDVIDN2SAIZKJPHWZ256TZ4E5BKUARZ/)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §4](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

Specification Algorithms 12 and 14 unpack fixed-width coefficient fields without rejecting values at least `q`, and Algorithm 3 never rechecks the received ciphertext bytes. The reference `poly_frombytes` does the same (`poly.c:104`). When a ciphertext coefficient `c + q` still fits its field, replacing `c` with `c + q` changes the ciphertext bytes but leaves the polynomial residue used by decapsulation unchanged. `kem_dec` checks the confirmation tag but never checks that the received polynomial bytes are canonical (`KEM_AlgorithmInstance.c:170–204` in OAEP-NTRU-648, `:215–249` in -1296, and `:185–228` in -2592). A modified encoding of an honest ciphertext therefore returns its original shared secret. In the IND-CCA game, this byte-distinct alias can be submitted to the decapsulation oracle even though the challenge ciphertext itself cannot.

### Reproducing

Run `python3 kem-28/reproduce_noncanonical_ciphertext.py` against the built harness libraries. This independent witness reproduced 5/5 accepted `+q` aliases at each of the three levels (15/15 total), all with return code 0 and the honest shared secret. None of the 15 non-congruent `+q+1` controls returned that key. [PR #17](https://github.com/ngcc-dev/ngcc-harness/pull/17) separately reports 10/10 aliases per level; its code remains unmerged. The optimized and additional decoder omissions were checked in source, not executed by this witness.

## kem-28-2: Decapsulation returns the tag difference and writes the key before rejecting

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: OAEP-NTRU-648, -1296 and -2592; reference, optimized and additional implementations
Discovery: Moderate
Exploitation: For a ciphertext body that passes the range and SOTP checks, the return value reports each tag bit plane's match separately; a rejected call also leaves the derived key in the output buffer. No tag recovery for a chosen body, key recovery or IND-CCA attack demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

Algorithm 3 recomputes `(σ′, k′) = H(d‖s‖e)` from the decrypted pair and returns ⊥ unless `σ′` equals the received tag and the SOTP check passes (lines 14–16). The tag is what stops a chosen ciphertext body from being accepted. The submitted `kem_dec` accumulates the comparison as `fail |= ct[i] ^ sigma[i]` into an `int8_t`, copies `k′` to the caller's buffer unconditionally, and returns `fail` (`KEM_AlgorithmInstance.c:202–209` in reference OAEP-NTRU-648; the same three statements are in all nine trees).

Two things follow. First, the return value is the bytewise OR of the tag difference, not a validity bit: bit `b` is clear exactly when bit `b` of every tag byte matches. Flipping tag bit 0, 1, …, 7 of one byte of an honest ciphertext returns 1, 2, …, 64 and −128. A caller that reports the return code therefore reveals more than accept or reject: on a body that passes the other checks, the tag comparison leaks per bit plane instead of all-or-nothing. Bit 0 also carries the range and SOTP checks (`:184,190`), so for a body that fails either of them bit 0 stays set whatever the tag, and planes 1–7 are the only tag information. We observed the per-plane behaviour only on honest ciphertext bodies. Second, the rejected call has already written `k′`: with a wrong tag on an honest body, the output buffer holds the honest shared secret. A caller that reads the buffer without checking the return code gets the key the specification withholds.

The return value thus weakens the confirmation tag from an all-or-nothing check to one that leaks per bit plane, and the output buffer exposes a key the specification withholds. We did not show recovery of a complete tag for a chosen body, an accepted chosen ciphertext, or a key-recovery or IND-CCA attack. A caller that treats every nonzero return alike and discards the buffer is not affected. The consequence is unresolved, hence Medium.

### Reproducing

```sh
sh kem-28/reproduce_tag_return.sh
```

The witness checks the three statements in all nine trees, then builds each reference level and flips each bit of one tag byte of an honest ciphertext. It requires the eight return values 1, 2, …, 64, −128, the honest shared secret in the output buffer each time, and return 0 for the unmodified control. No tag search is run.

## kem-28-3: The KEM API ignores declared input lengths and over-reads short buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: OAEP-NTRU-648, -1296 and -2592; reference, optimized and additional implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short ciphertext or public key; no disclosure shown
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance (ignored ciphertext length); short-buffer reads and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported post-publication by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-22
Original source: [Hao Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XDA365CSK2MCI5DXCU44AOODDNHMAKY7/)
Follow-up source: [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KDDVIDN2SAIZKJPHWZ256TZ4E5BKUARZ/)

`kem_dec` never uses `ct_len_bytes` or `sk_len_bytes`, and `kem_enc` never uses `pk_len_bytes` (`KEM_AlgorithmInstance.c:98–210` in the reference OAEP-NTRU-648). Decapsulation unpacks the ciphertext polynomial at its fixed size (`:170`) and compares the tag up to the full ciphertext length (`:201–203`).

Under AddressSanitizer, an honest ciphertext in a heap buffer of exactly 16 bytes, or one byte short, gave a read 0 bytes past the buffer during decapsulation, reported as a heap-buffer-overflow or, where a vector load straddles the end, an unknown-crash. A public key one byte short gave one during encapsulation, in all nine trees. Full-length inputs ran cleanly and decapsulated to the encapsulated key. Callers that pass complete inputs are unaffected.

The post itself reports that a valid ciphertext with appended bytes decapsulates like the original. Such suffix aliases are not findings; that observation is recorded in the harvest note.

### Reproducing

```sh
sh kem-28/reproduce_short_inputs.sh
```

## kem-28-4: Encapsulation as specified subtracts the error, so the specified decapsulation rejects honest ciphertexts

Severity: Low
Status: Confirmed
Layer: Design
Affected: Algorithm 2 of the written specification, all three parameter sets; the submitted implementations add the error and are unaffected
Discovery: Moderate
Exploitation: An implementation written from Algorithm 2 produces ciphertexts that Algorithm 3 and the submitted code reject, 50 of 50 in a test build; no security consequence
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, using MechCrypto
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-encapsulation/kem-28_OAEP-NTRU)

Algorithm 2, line 11 (physical p. 7), computes the ciphertext as `c := ĥ ∘ ŝ − ê`. Algorithm 3 recovers `e := InvNTT(ĉ ∘ f̂) mod 3` and then `ŝ := ĥinv ∘ (ĉ − ê)` (lines 4–6). With `f = 3f′ + 1` and `h = 3g′·f^-1` (Algorithm 1), `c·f = 3g′s − 3f′e − e`, so line 4 returns `−e`. Line 6 still recovers `s`, but line 14 hashes the encoding of `−e` where encapsulation hashed the encoding of `e`, and line 15 derives the mask from `G(−e)`. The recomputed tag differs, and decapsulation returns ⊥ for every honest ciphertext with `e ≠ 0`.

The rest of the specification and the code use a plus sign. The scheme description and the correctness analysis write `c := hs + e` (physical pp. 17, 21 and 24). The reference and additional trees compute `poly_basemul_add(&p_c, &p_h, &p_s, &p_t)` (`KEM_AlgorithmInstance.c:137` in OAEP-NTRU-648, `:180` in -1296, `:144` in -2592).

In a copy of the reference OAEP-NTRU-648 tree with only that sign changed, the unmodified decapsulation rejected 50 of 50 honest ciphertexts; the unmodified tree gave 50 of 50 matching keys. The defect is a one-character error in the normative encapsulation algorithm with a single evident correction, which the code applies. Followed literally, Algorithm 2 gives ciphertexts that neither Algorithm 3 nor the submitted code accepts.

### Reproducing

```sh
pdftotext -f 7 -l 7 -layout kem-28/kem-28-spec.pdf - | grep -n ' c :=\|mod 3'
grep -n 'poly_basemul_add(&p_c' kem-28/Implementations/Reference_Implementation/OAEP-NTRU-*/KEM_AlgorithmInstance.c
```

This is a source witness.

## kem-28-5: A failed hash allocation in encapsulation returns success with a key computable from the ciphertext

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: OAEP-NTRU-648, -1296 and -2592; reference, optimized and additional implementations
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest pseudoXOF fails during `kem_enc`, the call returns 0 with a shared secret that anyone computes from the public key and ciphertext, or with the tag and key of the previous encapsulation; the recipient rejects; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; `hash_g` path and public key recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #114](https://github.com/ngcc-dev/ngcc-harness/issues/114)

`hash_g` and `hash_h_prime` are `void` wrappers around the contest `pseudoXOF` (`symmetric.c:17–40`, reference OAEP-NTRU-648), which returns an error without writing its output when either of its two fixed-size allocations fails (`auxfunc.c:486–497`). `kem_enc` never sets `fail` and returns it (`KEM_AlgorithmInstance.c:108, 151`). Two failures matter:

- **`hash_g`.** `kem_enc` draws e′ into `randomness`, sets `e := CBD1(e′)` (`:112–116`), and overwrites `randomness` with `r := G(e)` (`:120`). If G fails, r is still e′, so `s := SOTPEncode(0, r)` (`:122`) equals e and `c = h·e + e`. Anyone computes `e = c·(h + 1)^-1` from the public key and ciphertext, then `(σ, k) := H(pkDigest(pk) ‖ e ‖ e)`.
- **`hash_h_prime`** (`:142`). σ stays in the uninitialised stack array (`:106`) and is copied into the tag and the shared secret (`:145–146`). In GCC `-O3` builds without LTO, right after an encapsulation to A, the call returned A's tag and key; with the Makefiles' `-flto` flags it returned other stack contents.

In all nine trees, failing either `hash_g` allocation once made `kem_enc` return 0 with a key that a third party recovered from `(pk, ct)` alone, in 8 of 8 trials each, while the recipient's `kem_dec` rejected. Unfaulted controls gave no ternary e and no match.

The allocations have fixed sizes (167 and 193 bytes for `hash_g` at -648, 329 and 355 at -1296, 653 and 679 at -2592) and are inside the contest helper, which a replacement need not have; the attacker does not choose when they fail. The exposure is limited to the encapsulator's copy of one key and anything it protects. The candidate's defect is discarding the helper's status and returning success.

Fix: Return the status of `pseudoXOF` and `pseudohash` from `hash_f`, `hash_g` and `hash_h_prime`, and return an error from `kem_enc` and `kem_dec` on any failure.

### Reproducing

```sh
sh kem-28/reproduce_hash_alloc_failure.sh
```

The witness checks the cited lines in all nine trees, builds them with `malloc` wrapped (optimized trees only with AVX2), fails each `hash_g` and `hash_h_prime` allocation once, and compares with a fault armed on a size that is never allocated. It takes about 10 seconds.

## kem-28-6: CBD1 and the SOTP check use an interleaved bit order, so an encapsulator that follows Algorithm 6 is rejected

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: OAEP-NTRU-648, -1296 and -2592; reference, optimized and additional implementations
Discovery: Moderate
Exploitation: None; an implementation that follows Algorithms 5 and 6 does not reproduce the KATs and does not interoperate with the submitted code; the sampled distribution is unchanged
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #115](https://github.com/ngcc-dev/ngcc-harness/issues/115)

Algorithm 6 (CBD1, physical p. 8) sets `t := BytesToBits(buf)`, least significant bit first (Algorithm 7), and `s[i] := t[i] − t[i + n]`. Algorithm 5 (SOTPDecodeCheck, same page) reads the mask in the same order, `u[i] := y[i] + t[i + n]`. CBD1 samples f′ and g′ in key generation, e in encapsulation, and s inside SOTPEncode (Algorithms 1, 2 and 4, physical pp. 6–8).

The submitted `poly_cbd1` keeps one "+" bit and one "−" bit per coefficient but routes them elsewhere: at -648, bit `16k + l` of little-endian word `8i + j` goes to coefficient `256i + 16l + 2j + k` (`poly.c:133–180`, reference OAEP-NTRU-648). `poly_sotp_inv` checks in the same order (`:314`, index at `:332`). Of the 2n unit input bits, 84 of 1,296, 192 of 2,592 and 324 of 5,184 landed where Algorithm 6 puts them, and each bit reached exactly one coefficient. The AVX2 code gives the same map, and the additional trees' `poly.c` is identical to the reference.

We rebuilt Algorithm 2 from the library's own primitives, keeping the code's sign at line 11. With `poly_cbd1` the rebuild matched `kem_enc` byte for byte and decapsulated, 20 of 20 per level. With Algorithm 6 for e and inside SOTPEncode, the unmodified `kem_dec` rejected 20 of 20 at every level, in the reference and optimized trees, returning the SOTP check's bit. Conversely, Algorithm 5 as written rejected the SOTP encoding of every ciphertext the code produced. The code's map is a fixed permutation within each half, so the sampled law is exactly CBD1 and no security consequence follows.

Fix: Either write the interleaved order into Algorithms 5 and 6, or change `poly_cbd1`, `poly_sotp_inv` and their AVX2 versions together to Algorithm 6's order and regenerate the KATs.

### Reproducing

```sh
sh kem-28/reproduce_cbd1_order.sh
```

The witness checks the cited lines and Algorithm 6's text, then for each level of the reference and (with AVX2) optimized trees measures the bit map, runs the control rebuild against `kem_enc`, and decapsulates the Algorithm 6 ciphertexts. It takes about 7 seconds.

## kem-28-7: Optimized `OAEP-NTRU-2592` `poly_basemul_asm` branches on secret polynomial ranges via `ACCUM_OUT_OF_CENTER`

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Optimized_Implementation/OAEP-NTRU-2592 (asm/basemul_full.s poly_basemul_asm, called in kem_keygen, kem_enc, and kem_dec); Optimized OAEP-NTRU-{648,1296}, Reference_Implementation, and Additional_Implementation are not affected
Discovery: Moderate
Exploitation: Across 108 unrolled 24-coefficient blocks, poly_basemul_asm branches via vptest/jne to a +51-instruction slow path whenever any operand coefficient exceeds 14,256 in magnitude (Valgrind Memcheck flags 108/216 errors at the 4 jne sites vs 0 on 648/1296/Reference controls). In kem_dec, because ACCUM_OUT_OF_CENTER ORs both operands, any out-of-center secret-key block stays on the slow path regardless of the ciphertext (216,000/216,000 slow blocks observed across 1,000 real keys even at ct=0; under an independent-uniform-coefficient model, ~99.9987% of keys take 216/216 slow blocks and ~1.29e-5 have a centered block where a 1-block flip was unmeasurable in full kem_dec RDTSC, t_trim=-0.20). However, in kem_keygen, uncentered c2 outputs from poly_baseinv_finalize_asm trigger the slow path on 19.98% of blocks (9–34/108) on every honest key generation (+352 ticks / +6.9%, t=+9.77 in isolated poly_basemul_asm RDTSC); keygen is one-shot, no key recovery is shown, and deleting the fast path removes the leak with identical KATs and a slight speedup
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; active kem_keygen 19.98% trigger discovery (baseinv_full.s c2), chosen-ciphertext OR-trigger analysis, Callgrind/RDTSC measurements and branchless patched control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #374](https://github.com/ngcc-dev/ngcc-harness/issues/374)

In `kem-28-spec.pdf` (48 physical pages), §1 (pp. 2–3), §6.1 (p. 30), and §6.3 (pp. 32–33) argue that OAEP† is easier to protect against side-channel attacks than the Fujisaki–Okamoto transform, while §5.2 Table 4 (pp. 28–29) makes no explicit constant-time claim for the AVX2 assembly. Across all nine submitted trees (`{Reference,Additional,Optimized}_Implementation/OAEP-NTRU-{648,1296,2592}`), only `Optimized_Implementation/OAEP-NTRU-2592/asm/basemul_full.s` contains a data-dependent branch in polynomial base multiplication; Optimized `648` and `1296`, `Reference_Implementation`, and `Additional_Implementation` have none.

In `Optimized_Implementation/OAEP-NTRU-2592/asm/basemul_full.s` (compiled cleanly with `-DOAEP2592_ASM_NTT`), `BASEMUL8_BLOCK` is unrolled four times across a 27-iteration loop (`108` blocks of `24` coefficients). Each block tests all 48 loaded operand coefficients against `±14,256` via `ACCUM_OUT_OF_CENTER` (`:32–37`), executes `vptest %ymm10, %ymm10; jnz .Lbasemul_slow_\@` (`:111–119`), and diverts from a `101`-instruction fast path to a `152`-instruction slow path using `CENTER32_WIDE` (`:27–30`), adding exactly `+51` instructions per slow block (`Ir = 19,088 + 51 · n_slow` verified under Callgrind). `KEM_AlgorithmInstance.c` invokes `poly_basemul` at four sites:

- **`kem_keygen` (`KEM_AlgorithmInstance.c:112`, active honest trigger).** In `asm/baseinv_full.s`, `poly_baseinv_finalize_asm` computes `c2` into `%ymm6` (`:252`), applies `CENTER32` to `c0` (`%ymm5`, `:257`) and `c1` (`%ymm8`, `:262`), and stores `%ymm6` without centering (`:264`). Consequently `2.748%` of `finv` `c2` coefficients exceed `14,256`. Across a 1,000-keygen audit, this activated the slow path on `21,576/108,000` blocks (`19.98%`, range `9–34/108`, mean `21.58/108`, every honest keygen affected), producing a `+352`-tick (`+6.9%`, `t = +9.77`) timing gap in isolated `poly_basemul_asm` RDTSC on real `(g, finv)` pairs (`10` vs `34` slow blocks).
- **`kem_dec` (`KEM_AlgorithmInstance.c:226, 236`).** Secret polynomials `p_f` and `p_hinv` unpack unsigned in `[0, 28,512]` (`50.03% > 14,256`). Because `ACCUM_OUT_OF_CENTER` ORs both operands, any out-of-center secret-key block stays on the slow path regardless of the ciphertext: across 1,000 real keys, `216,000/216,000` blocks took the slow path even at `ct = 0` and on crafted sparse or non-canonical ciphertexts. Under an independent-uniform-coefficient model (`(14,257/28,513)^24` per block across 216 blocks), an estimated `~1.29 × 10^-5` of keys have at least one all-centered secret block (`~99.9987%` have none) where a chosen ciphertext can flip one block, which was unmeasurable in full `kem_dec` RDTSC (`t_trim = -0.20` over `N = 10,000`).
- **`kem_enc` (`KEM_AlgorithmInstance.c:179`).** Secret `p_s` is always centered in `[-14,256, 14,256]` (`0/108,000` slow blocks from `p_s`; `100%` slow from honest public keys `p_h`).

Under Valgrind Memcheck (`-O2 -mavx2 -mno-avx512f -DOAEP2592_ASM_NTT`), unmodified `OAEP-NTRU-2592` reports `0` errors untainted, `108` errors at the four `jne` PCs on `kem_dec` (honest `ct`) and `keygen_basemul`, and `216` errors on `kem_dec(ct = 0)`, versus `0` errors across all modes on Optimized `1296`, Optimized `648`, Reference `2592`, and a branchless-patched Optimized `2592`. Deleting `ACCUM_OUT_OF_CENTER`, the `vptest`/`jnz` check, and the fast path makes `poly_basemul_asm` run at a constant `21,680 Ir` (saving `2,916 Ir/call` vs the unpatched `24,596 Ir` slow path), yields byte-identical KATs, and eliminates the leak. Because keygen is one-shot and no key recovery is shown, this is rated Low.

Fix: Remove `ACCUM_OUT_OF_CENTER`, the `vptest`/`jnz` branch, and the fast path from `Optimized_Implementation/OAEP-NTRU-2592/asm/basemul_full.s` so `.Lbasemul_slow` executes unconditionally (preserving all KATs with zero Valgrind taint errors and a slight speedup on the common slow path).

### Reproducing

```sh
sh kem-28/reproduce_2592_basemul_branch.sh
```

The witness audits all nine submitted trees, disassembles `poly_basemul_asm` via `objdump -d` (`4` `vptest`+`jne` branches in unmodified `2592` vs `0` in branchless-patched `2592` and Optimized `1296`), runs 100 honest `kem_keygen`/`kem_enc`/`kem_dec` (+ `ct = 0`) trials via `-Wl,--wrap=poly_basemul_asm` (`2,150/10,800 = 19.91%` out-of-center `kem_keygen` blocks, range `13–30/108`, all `2,358` offending coefficients in `finv` `c2`, `0` from `p_s` in `kem_enc`, `21,600/21,600` in `kem_dec`, byte-identical KAT digest `c89f4c287d93368e` against patched `2592`), and when `valgrind` is present confirms `0` untainted, `216` `kem_dec(ct=0)`, and `108` `keygen_basemul` errors at the exact four `jne` addresses versus `0` on patched `2592` and `1296` controls. About 3 seconds.
