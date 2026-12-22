<!-- synchronized report: kem-11/report.md -->
Candidate: COMPASS-KEM
Family: Lattice-based
Archive: [COMPASS-KEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/COMPASS-KEM.zip) (SHA-256: `8fc838488ac0849d4c6afd161f8b9742c7a8b9a330bc3b79df70ced7e2d1d5e2`)

## kem-11-1: COMPASS-KEM-384 and -512 use a 256-bit key-generation root

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: COMPASS-KEM-384 and COMPASS-KEM-512 reference and optimized implementations and specification
Discovery: Trivial
Exploitation: Approximately 2^256 key-generation trials; the message and key of one captured ciphertext in at most 2^256 encapsulations
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; encapsulation-side search by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-09-21
Follow-up source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 20

The COMPASS-KEM algorithms define both the initial key-generation seed and the shared key as `n`-bit values. The submitted COMPASS-KEM-384 and COMPASS-KEM-512 implementations instead fix `SYMBYTES` and `SSBYTES` at 32 bytes.

The entire IND-CPA key pair is a deterministic function of one 256-bit `coins` value. There are therefore at most `2^256` generated public keys: enumerate the root, regenerate the public key, and compare it with the target to recover the corresponding secret key. The KEM output independently has at most 256 bits of delivered-key capacity.

Encapsulation has the same width. Algorithm 5 (physical p. 15) draws `m` from `B^(n/8)`, which is 64 bytes for both sets since `n = 512` (Table 1, physical p. 18). The code draws 32 bytes (`kem.c:120`) and derives the key and the coins from `G(m ‖ H(pk))` (`kem.c:87–96`; `86–95` in the optimized trees). It also zeroes message coefficients 256 to 511 (`poly.c:349`; optimized `poly.c:460`). A ciphertext is therefore a deterministic function of `pk` and 256 message bits. Re-encrypting candidate messages against a captured ciphertext gives `m` and the shared key in at most 2^256 encapsulations. This needs no decapsulation query and does not depend on the key-generation seed.

This caps both implementations at 256 bits despite their respective 384- and 512-bit classical claims. The specification is internally inconsistent: Algorithm 1 requests an `n`-bit seed, while its implementation notes on physical PDF page 25 say that one could store only a “32-byte core seed” and rerun key generation. The submitted code follows the shorter interpretation.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id kem-11-1
sh kem-11/reproduce_encaps_message_search.sh
```

The first check verifies the source constants and deterministic expansion against physical PDF pages 9, 12, 16, and 25. The second checks the cited encapsulation lines in all eight trees. In the reference and optimized builds, it recovers `m` and the key of a ciphertext by re-encryption over the low 10 bits of `m`; COMPASS-KEM-128 and -256 are controls. It takes about 40–80 seconds.

## kem-11-2: The Biased-MLWR reduction does not instantiate the concrete small-secret sets

Severity: Medium
Status: Proof gap
Layer: Design
Affected: All four COMPASS-KEM parameter sets
Discovery: Moderate
Exploitation: Proof gap; no distinguishing or key-recovery attack demonstrated
Credit: Make
Date: 2026-10-02
Original source: [Make's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VQEI56DFEV7TIEGRXDN6O4P2T6DZ66DE/)

COMPASS-KEM's IND-CPA proof states Theorem 2 on physical p. 20 and uses Biased MLWR for its Game 2-to-Game 3 transition on p. 21. Definition 2 instead defines that problem with a uniform secret, and Theorem 1 relies on a uniformly random bounded component satisfying its leftover-hash-lemma inequality (physical pp. 16–17). Concrete encryption samples `r` from `CBD_eta` with `eta` in `{2,3,4}` (Algorithm 2, physical p. 14; Table 1, p. 18; `indcpa.c:336–337`). The submission gives no reduction from these concrete distributions to the stated assumption.

Further extension to Make's analysis: even granting each concrete coefficient the greater entropy of a uniform draw over its full `2 eta + 1` support leaves the displayed inequality short by 6,307, 7,121, 14,629 and 14,357 bits at the 128-, 256-, 384- and 512-bit sets. This quantifies a missing proof bridge, not an attack; the heuristic lattice estimates are separate.

### Reproducing

```sh
python3 kem-11/reproduce_biased_mlwr_gap.py
```

The certificate extracts the theorem's condition, checks each implementation's parameters and CBD call, and evaluates the optimistic entropy bound.

## kem-11-3: A failed hash allocation leaves the previous session key in encapsulation or a stale-stack seed in key generation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: COMPASS-KEM-128, -256, -384 and -512, reference and optimized implementations; key generation run on the reference trees
Discovery: Moderate
Exploitation: If one hash allocation fails, encapsulation returns success with the previous call's shared secret, which an earlier recipient already holds, and key generation returns a working key pair whose secret is sampled from stale stack bytes; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; stale-key consequence and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to key generation by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-20
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QJQS6ALEKKNICEISNLNUZS265O4Y523T/)
Follow-up source: [GitHub issue #216](https://github.com/ngcc-dev/ngcc-harness/issues/216)

`crypto_kem_enc_derand` keeps the key and coins in an uninitialised stack array `kr` (`kem.c:85` in the reference trees, `:84` in the optimized) and fills it with `hash_g` (`:91`), a macro for the contest's `pseudohash` whose status is not checked (`symmetric.h:42–43`). When the helper's first allocation fails (`auxfunc.c:229`) it returns without writing `kr`. Encapsulation then encrypts with the coins in `kr` (`kem.c:94`), copies its first half into the shared secret (`:96`), and returns 0.

In the witness one process encapsulates to Mallory and then to Bob with that allocation failing. The stale `kr` is the previous call's, so the key returned for Bob equals the key Mallory decapsulated, in all eight builds. Without the fault, and when the stack is overwritten between the two calls, Mallory's key does not match. The reused value depends on the call sequence and on the compiler's stack layout.

The post lists the unchecked statuses of `pseudoXOF`, `sm3hash` and `pseudohash` as a maintenance detail; it does not report this consequence. The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. The candidate's defect is discarding the helper's status and returning success.

Extended on 2026-12-12: key generation hashes `coins ‖ K` in place with the same unchecked `hash_g` (`indcpa.c:257–259`; optimized `:451`). When the helper's first allocation fails, `buf` keeps the raw coins as the public seed and `K` followed by 31 stale stack bytes as the noise seed. The secret is sampled from that seed (`:263–264`) and `crypto_kem_keypair` returns 0 (`kem.c:26–36, 51–58`). With the Makefile flags, 16 of 16 fresh processes per set returned a working key pair whose secret we recomputed from `K ‖ stale bytes`. Between processes 17, 31, 14 and 20 of the 32 seed bytes varied at COMPASS-KEM-128, -256, -384 and -512, so these secrets come from at most 2^136, 2^248, 2^112 and 2^160 seeds. With another caller the -128 seed held only zeros, a canary-like value and an address; with the harness flags 29 bytes varied at every set. Byte 0 is always `K`, so a faulted COMPASS-KEM-256 key has at most 2^248 seeds in any build. No search was run, and no public value was found in the stale bytes.

Reclassified from High to Low on 2026-11-23. Only the recipient of the previous encapsulation holds the reused key, so the result does not work for an outside attacker, and the attacker cannot cause the failure.

### Reproducing

```sh
sh kem-11/reproduce_stale_encaps_key.sh
sh kem-11/reproduce_keygen_stale_seed.sh
```

The witness wraps `malloc` to fail the 66-byte allocation of `hash_g` in the second encapsulation and requires Mallory to predict the Alice–Bob key in that run only.

The second script fails the in-place `hash_g` of key generation in 16 fresh processes per set, recomputes each secret from `K` and the stale bytes and counts the seed bytes that vary, with an unfaulted control; about 5 seconds.

## kem-11-4: The KEM API ignores declared input lengths and over-reads short buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: COMPASS-KEM-128, -256, -384 and -512, reference and optimized implementations; the sampler over-read affects optimized COMPASS-KEM-128 and -384 only
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short ciphertext or public key; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; sampler over-read by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-20
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QJQS6ALEKKNICEISNLNUZS265O4Y523T/)

`kem_enc` and `kem_dec` discard `pk_len_bytes`, `sk_len_bytes` and `ct_len_bytes` (`KEM_AlgorithmInstance.c:52,63–64` in the reference trees, `:49,60–61` in the optimized), and the functions they call read their inputs at compile-time sizes. Under AddressSanitizer, an honest ciphertext in a heap buffer of exactly 16 bytes, or one byte short, gave a heap-buffer-overflow read in `poly_decompress` during decapsulation, and a public key one byte short gave one during encapsulation, in all eight trees. Full-length inputs ran cleanly and decapsulated to the encapsulated key. Callers that pass complete inputs are unaffected.

The optimized η1 = 3 sampler `poly_cbd3_avx` loads 16 bytes for every 12 it consumes (`cbd.c:189`), and the noise buffers in `polyvec_getnoise_eta1_avx` hold exactly `ETA1*N/4` bytes (`indcpa.c:23`). Its last load therefore reads 4 bytes past a stack buffer on honest key generation at COMPASS-KEM-128 and -384. The shuffle discards those bytes, so outputs are unaffected.

### Reproducing

```sh
sh kem-11/reproduce_short_inputs.sh
```

The optimized AddressSanitizer builds use `-mavx2 -mbmi2 -mpopcnt` without the Makefile's `-march=native`.

## kem-11-5: The failure analysis uses the variance of the compression error where its second moment is needed

Severity: Medium
Status: Confirmed
Layer: Design
Affected: COMPASS-KEM-128, -256, -384 and -512 as specified in Table 3 and in the reference and optimized trees
Discovery: Moderate
Exploitation: None demonstrated; the corrected rates of 2^-152.1, 2^-148.2, 2^-328.0 and 2^-205.0 keep honest failures far out of reach within 2^80 decapsulations, and no failure-based key recovery is shown
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 2

§2.3.3 (physical pp. 11–12; `poly.c:32–37`, `168–171`) defines `Comp_d(x) = ⌊(x − [x>0])/2^d⌋` and `Decomp_d(y) = y·2^d + 2^(d−1)`. Together they leave an error of mean −1/2. For `d = 2`, its second moment is 1.50 and its variance 1.25. §3.3 (physical p. 19) models `e_t^T r − e_1^T s` as `N(0, n(σ_et²σ_r² + σ_e1²σ_s²))` with these variances. `r` and `s` are centred but the errors are not, so each product has variance `E[e²]·E[r²]`, 1.2 times the value used. The stated model reproduces Table 3 to within 0.5 bits. With the second moment, the same model gives 2^-157.6, 2^-150.4, 2^-336.9 and 2^-207.9.

The exact law of one coefficient gives 2^-152.1, 2^-148.2, 2^-328.0 and 2^-205.0 over the n coefficients that Algorithm 3 decodes, 2^33 to 2^76 times the Table 3 values. At levels 384 and 512 the code's `poly_tomsg` decodes only 256 coefficients, so the rates of the submitted code are one bit lower there, 2^-329.0 and 2^-206.0. This computation takes the terms as independent and uses the decoder window of Algorithm 3 and `poly_tomsg`. Instrumented reference decryption over 512,000 coefficients per level has noise standard deviations of 88.4, 58.5, 111.0 and 111.9. The exact model predicts 88.2, 58.4, 111.3 and 112.4.

For honest ciphertexts the conclusion of §3.3 still holds: failures cannot be exploited within 2^80 decapsulations. The −1/2 mean does, however, shift each coefficient by −1/2 times a signed partial sum of `r`, which the encapsulator knows. PQC-X estimate that selecting on this shift gives a first failure within 2^80 queries after about 2^227 encapsulations at level 256. That estimate is a model, covers one failure only, and does not cost key recovery.

Fix: Use `E[e²]` in §3.3 and restate Table 3.

### Reproducing

```sh
python3 kem-11/reproduce_failure_rate.py
```

The script needs NumPy. It computes the error law from Comp/Decomp over Z_q and checks the compression lines. It also checks that `params.h` is identical in both trees. It then prints both Gaussian models and the exact convolution. The convolution is truncated, so the tails are lower bounds. It takes under a second.

## kem-11-6: The dual-hybrid attack puts COMPASS-KEM-384 key recovery below its 384-bit level

Severity: Critical
Status: Lead
Layer: Design
Affected: COMPASS-KEM-384 parameter set (Table 1) and every implementation tree that follows it
Discovery: Moderate
Exploitation: Estimated 2^378.8 operations for key recovery (lattice-estimator MATZOV dual hybrid, default gate-count model), with the public-key rounding modelled as independent uniform noise; not executed
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 16

The COMPASS-KEM-384 public key is `t = Comp_2(A·s)`, with module rank 3, ring dimension 512, `q = 7681` and a `CBD(3)` secret (Table 1, physical p. 18; Algorithm 1, p. 13; `COMPASS-KEM-384/params.h` in both trees). `Comp_2` drops two bits (p. 11), so `A·s` differs from the decompressed `4t + 2` by an error on four consecutive values. Section 4.2.1 (p. 22) treats this rounding error as additive noise. Written as LWE in the same way (dimension 1536, 1536 samples), the instance costs 2^378.8 for the dual-hybrid attack in the lattice-estimator's default MATZOV gate-count model (commit `53da598`, block size 1237), including repetition to 99% success. BDD costs 2^393.9 and uSVP 2^398.6. In ADPS16 core-SVP the dual hybrid gives 2^362.6.

The specification's own coded-dual estimate (Table 6, p. 24) is 383.06 bits, below 384. Section 4.2.2 raises it to about 384.75 by crediting the attack's 31% success rate. Only the two-step primal estimate of Table 4 (409.94 bits, p. 23) leaves a margin.

The figure is an estimate, not a run. It relies on the dual-attack heuristics the estimator adopts, and on modelling the deterministic rounding as independent noise, as the specification does. A block size near 1240 is also far beyond any experiment. In the same model COMPASS-KEM-128, -256 and -512 stay above their levels (2^137.9, 2^265.1 and 2^520.0).

Fix: Choose level-3 parameters whose dual-hybrid estimate exceeds 384 bits in the gate-count model.

### Reproducing

Install Martin Albrecht's [lattice-estimator](https://github.com/malb/lattice-estimator) at commit `53da5982597709ba0fdf94ea37a84d822310fd84`, then run with a Python interpreter that provides `sage.all`:

```sh
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  mamba run -n sage python kem-11/reproduce_dual_hybrid_384.py
```

The script checks the COMPASS-KEM-384 parameters in both trees and the estimator commit. It prints the MATZOV dual-hybrid and uSVP estimates for COMPASS-KEM-384, and, as a control, the dual-hybrid estimate for COMPASS-KEM-512, which must stay above 512. It takes about five minutes.

## kem-11-7: Unchecked `pseudoXOF` calls and unbounded `xof_squeezeblocks` cause stack over-reads, silent `rkprf` reuse, and public-key-only secret recovery on fresh-stack OOM

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All eight submitted COMPASS-KEM trees ({Reference,Optimized}_Implementation/COMPASS-KEM-{128,256,384,512}) across kem_keygen, kem_enc, and kem_dec
Discovery: Moderate
Exploitation: Every failing allocation is fixed-size inside contest helper auxfunc.c:pseudoXOF (capped at Medium). Beyond #378's ASan stack-buffer-overflow READ of 168 bytes in xof_squeezeblocks (under OOM + rejecting stack bytes) and silent rkprf failure leaving caller's ss untouched on invalid kem_dec across all eight trees, persistent xof_absorb OOM (38 or 8,223 bytes) in kem_keygen on a natural fresh process stack (shipped -O3, no stack pre-fill) emits pk = (t = 0, publicseed), allowing passive shared-secret recovery purely from public (pk, ct) on 320/320 (100%) unfaulted honest encapsulations across all eight trees (though owner decapsulation fails, parallel to sign-32-6); prf OOM in Reference keygen also yields working keys with 87.5%–91.7% of sk copied from public gen_a output
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; all-8-tree verification, fresh-stack xof_absorb passive shared-secret recovery (pk.t = 0), prf keygen public-data overlap and patched control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #378](https://github.com/ngcc-dev/ngcc-harness/issues/378)

All eight submitted COMPASS-KEM trees (`{Reference,Optimized}_Implementation/COMPASS-KEM-{128,256,384,512}`) share byte-identical `symmetric-shake.c`, `symmetric.h` (`XOF_BLOCKBYTES = 168`, `XOF_BUFFER_SIZE = 8192`), and `auxfunc.c` (`pseudoXOF` at `:482–530`), together with `gen_matrix` in `indcpa.c` (Reference `:205–229`, Optimized `:381–405`) and `crypto_kem_dec` in `kem.c` (Reference `:142–172`, Optimized `:142–173`). Distinct from `kem-11-3` (which covers unchecked `hash_g` / `pseudohash` calls in `kem_enc` and `kem_keygen`), this finding covers (1) a missing bounds check in `COMPASS_KEM_xof_squeezeblocks` (`symmetric-shake.c:48–55`), (2) the three `void` wrappers around `pseudoXOF` in `symmetric-shake.c` (`COMPASS_KEM_xof_absorb` at `:30`, `COMPASS_KEM_prf` at `:81`, and `COMPASS_KEM_rkprf` at `:112`), (3) `crypto_kem_dec`'s implicit rejection path (`kem.c:166–171` Reference, `:167–172` Optimized), and (4) passive shared-secret recovery when `xof_absorb` fails during fresh-stack key generation.

Every failing allocation is fixed-size inside the contest helper `auxfunc.c:pseudoXOF` (`cascade_msg_ct` at `:486` / `K` at `:493`), which returns `MEMORY_ALLOCATION_FAILED` (`-2`) without writing its output buffer:
- `xof_absorb`: `38` B / `8,223` B across all four levels;
- `prf`: `37` B / `223`, `159`, `415`, or `543` B at COMPASS-KEM-128, -256, -384, and -512;
- `rkprf`: `804`, `1,508`, `2,468`, or `3,300` B / `63` B at COMPASS-KEM-128, -256, -384, and -512.
Because every silently ignored allocation sits inside `auxfunc.c` with fixed sizes, severity is capped at Medium.

**Stack-buffer-overflow read in `xof_squeezeblocks`:** `COMPASS_KEM_xof_squeezeblocks` executes `memcpy(out, state->buf + state->pos, nblocks * 168); state->pos += bytes;` (`symmetric-shake.c:53–54`) without checking `state->pos + bytes <= XOF_BUFFER_SIZE`. When `xof_absorb` fails silently, `state->buf` retains uninitialized stack contents; if those bytes fail rejection sampling in `rej_uniform` (e.g., `0xFF`, producing 12-bit `0xFFF >= 3329` at levels 128/256 and 13-bit `0x1FFF >= 7681` at levels 384/512), `gen_matrix`'s `while (ctr < COMPASS_KEM_N)` loop keeps squeezing 168-byte blocks past the end of `state->buf[8192]`. In the all-8-tree AddressSanitizer audit, both `8,223` B and `38` B OOM under `0xFF` stack bytes triggered `ERROR: AddressSanitizer: stack-buffer-overflow` (`READ of size 168` at `symmetric-shake.c:53`, called from `gen_matrix`) across all eight trees, while unfaulted controls finished with `0` errors across all Reference trees and Optimized 256/512 (calling `kem_enc` directly on Optimized 128/384 avoids the unrelated `kem-11-4` AVX sampler over-read). Without OOM, uniform `pseudoXOF` output exhausts 8,192 bytes with probability `< 2^-5000`.

**Silent `rkprf` failure on invalid `kem_dec`:** When either `rkprf` allocation fails inside `crypto_kem_dec` on a modified ciphertext (`fail != 0`), `pseudoXOF` leaves `ss` untouched, `cmov(ss, kr, COMPASS_KEM_SSBYTES, !fail)` is a no-op, and `kem_dec` returns `0`. Across all eight trees under both ASan and shipped `-O3`, invalid `kem_dec` returned `0` while preserving whatever the caller left in `ss` (`0xA5` sentinel, a previous session key, or all zeros).

**Fresh-stack keygen passive secret recovery (`pk.t = 0`) and `prf` public-data overlap:** With shipped `-O3 -fomit-frame-pointer` flags on a natural fresh process stack (no stack pre-fill):
- Persistent `xof_absorb` OOM (`8,223` B or `38` B) across all `K^2` `gen_matrix` calls in `kem_keygen` reads OS-zeroed fresh stack pages as `A = 0`, so `pkpv = INTT(A · s) = 0` and `kem_keygen` returns `0` publishing `pk = (t = 0, publicseed)` (`t_nz = 0` across all eight trees). During any unfaulted honest `kem_enc(pk)`, `Decomp_2(0) = 2` adds only small noise to `v = t'^T r + Encode(m)`, so a passive eavesdropper seeing only public `(pk, ct)` computes `m = poly_tomsg(Decomp_{d2}(c2))` and `ss_honest = hash_g(m || hash_h(pk))[0..31]`. Across all eight trees this recovered `ss_honest` on `320/320` (`100%`, `16/16` fresh processes × `20` unfaulted encapsulations), while dirty-stack and single-call controls gave `0` recovery. Owner decapsulation fails (`bob_agrees = 0`) because Alice's unfaulted encapsulation expands the real `A^T` from `publicseed` — parallel to `sign-32-6` — and severity stays capped at Medium by `auxfunc.c`.
- Failing `prf`'s `37` B allocation in Reference `COMPASS-KEM-128` and `-384` `kem_keygen` leaves `gen_matrix`'s stale stack buffer inside `poly_getnoise_eta1`'s `buf`, producing a working key pair (`bob_agrees = 1`) with `168/192` bytes (`87.5%`, `-128`) and `352/384` bytes (`91.7%`, `-384`) of the secret-sampling noise buffer copied verbatim from public `pseudoXOF(publicseed || ...)` output (the remaining secret coefficients were not solved end-to-end).

A patched control changing `COMPASS_KEM_xof_absorb`, `COMPASS_KEM_xof_squeezeblocks`, `COMPASS_KEM_prf`, and `COMPASS_KEM_rkprf` to return `int`, enforcing `state->pos + bytes <= XOF_BUFFER_SIZE` before `memcpy`, zeroing output buffers on error, and propagating failures through `poly.c`, `indcpa.c`, and `kem.c` returns `-1` cleanly from `kem_keygen`, `kem_enc`, and `kem_dec` on OOM, zeroes `ss` on `rkprf` failure, prevents `pk.t = 0` publication, and passes ASan with `0` errors.

Fix: Check `pseudoXOF` return status in `COMPASS_KEM_xof_absorb`, `COMPASS_KEM_prf`, and `COMPASS_KEM_rkprf`, bounds-check `state->pos + nblocks * XOF_BLOCKBYTES <= XOF_BUFFER_SIZE` in `COMPASS_KEM_xof_squeezeblocks` (or re-squeeze on demand), clear output buffers on failure, and propagate errors as `-1` through `poly_getnoise_eta*`, `gen_matrix`, `indcpa_*`, and `crypto_kem_*`.

### Reproducing

```sh
sh kem-11/reproduce_xof_oom_sbo_and_rkprf.sh
```

The default witness audits `symmetric.h`, `symmetric-shake.c`, `indcpa.c`, `kem.c`, and `auxfunc.c` across all eight submitted trees, then builds unmodified and patched `Reference_Implementation/COMPASS-KEM-128` (`Q = 3329`, 12-bit) and `COMPASS-KEM-512` (`Q = 7681`, 13-bit) under both `-O3 -fomit-frame-pointer` and `-O0 -g -fsanitize=address` with `-Wl,--wrap=malloc`. It verifies: (1) unfaulted controls (`t_nz > 0`, `20/20` roundtrips, `0/20` passive recovery, `0` ASan errors); (2) fresh-stack `xof_absorb` OOM (`8,223` B, plus `38` B on `-128`) yielding `pk.t = 0` and `20/20` passive `ss` recovery per set (`bob = 0/20`) while patched `kem_keygen` returns `-1`; (3) `rkprf` OOM (`804`/`3,300` B and `63` B) on 1-bit-flipped ciphertexts returning `0` with caller `0xA5` sentinel and prior session key untouched while unfaulted control overwrites `ss` and patched `kem_dec` returns `-1` with `ss` zeroed; and (4) ASan `stack-buffer-overflow READ of size 168` at `symmetric-shake.c:53` (`gen_matrix`) under `xof_absorb` OOM (`8,223` B, plus `38` B on `-128`) with `0xFF` stack bytes while patched builds return `-1`, reject out-of-bounds `xof_squeezeblocks` directly, and report `0` ASan errors. It needs `gcc` (with ASan runtime) and `python3` and takes about 7–8 seconds.
