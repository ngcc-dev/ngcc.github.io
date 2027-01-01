<!-- synchronized report: kem-21/report.md -->
Candidate: MAMBA-Viper
Family: Lattice-based (Module-LWQ) KEM
Archive: [MAMBA-Viper.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/MAMBA-Viper.zip) (SHA-256: `cdf52bb77066664f74eb44872d5ab1785c22df194e50c603120432a169c61f4c`)

## kem-21-1: Viper-384 and -512 restrict the secret to a 256-bit seed

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: MAMBA-Viper-384 and MAMBA-Viper-512 reference implementations
Discovery: Trivial
Exploitation: At most 2^256 offline secret-seed trials against a public key
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

The specification's Viper.PKE.KeyGen (Algorithm 3) samples the long-term secret vector coefficient-wise from the full centered-binomial distribution, and Table 3 claims 384- and 512-bit classical security for these profiles. Both submitted implementations instead draw a single 32-byte `sseed` and deterministically expand it with SHAKE256 into the entire secret vector `s`. The independent 32-byte `rho` only determines public `A` and its dither; it is copied into the public key.

For a target public key, an attacker can enumerate all 2^256 candidate `sseed` values, regenerate `s`, recompute the public quantized vector using the observed `rho`, and compare it with the public key. A matching seed gives the long-term PKE secret required to decapsulate valid ciphertexts. This caps the implemented 384- and 512-bit profiles at 256-bit offline key-search work regardless of the full-distribution lattice estimate. The attack violates both advertised security claims, hence the Critical severity. It is not an attack on the specification's ideal secret sampler, and a full 2^256 search was not run.

### Reproducing

```sh
python3 kem-21/reproduce_seed_ceiling.py
```

The static witness checks the 32-byte draw, the deterministic secret expansion, and the public-key construction in both reference source trees. It does not claim a practical full-size key recovery.

## kem-21-2: Viper-384 and -512 derive the encapsulation secret from a 256-bit seed

Severity: Critical
Status: Confirmed
Layer: Design
Affected: MAMBA-Viper-384 and MAMBA-Viper-512, specification and all reference and optimized implementations
Discovery: Trivial
Exploitation: Shared key recomputed from (pk, ct) and the 32-byte σ alone, 20/20 per level, and recovered by a reduced 2^16 σ search; the full 2^256 enumeration was not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Viper.PKE.Enc (Algorithm 4, p. 8) takes coins ω ∈ {0,1}^512 and parses them as ω ↦ (σ, µ) ∈ {0,1}^256 × {0,1}^256 for every profile. The ephemeral secret is r ← GenSecret(σ), and µ, which only fixes the ciphertext dithers, is transmitted in the ciphertext. Viper.KEM.Encaps (Algorithm 7, pp. 9–10) feeds these coins from (K̂, ω) ← G(H(pk), m). Once r is known, m can be decoded from the ciphertext with public values, so every secret of the session hangs on 256 bits, while the 384- and 512-bit profiles target 384 and 512 bits (Table 2, p. 4, with MATZOV estimates of 410.2 and 564.6 bits). The submitted code follows the specification in effect. `kem.c:39–42` derives a σ of |K| bytes (48 or 64) and copies it into ω, but `viper_sample_secret` absorbs only `seed, 32` (`viper.c:425,437` in the reference trees, `viper.c:468,480` in the optimized trees), so the remaining 16 or 32 bytes never influence the ciphertext.

Given a public key and a ciphertext, an attacker enumerates σ ∈ {0,1}^256. For each candidate it computes r = GenSecret(σ), decodes m = Decode(v̂ − b̂ᵀr) using only public values, recomputes (K̂, σ′) = G(m ‖ H(pk)), and accepts when σ′ matches the candidate. The accepted m gives K = H(K̂, H(ct)). Each trial costs one sampler expansion, one module inner product and one hash. No decapsulation query and no secret-key information are needed, and the search is per session and passive. This recovers any Viper-384 or Viper-512 shared key in about 2^256 classical work, below both claimed levels, hence the Critical severity.

The defect lies in the specified coin width, not in a coding error, so it is independent of how the long-term secret key is generated and survives any change to key generation. All five reference and five optimized trees share `kem.c`, and their samplers read 32 seed bytes. At Viper-128, -192 and -256 the same search costs 2^256, which is at or above the target, so those profiles are not affected. A full 2^256 search was not run. The reproducer supplies σ by replaying the encapsulator's DRBG, standing in for the guess that the enumeration would find.

### Reproducing

```sh
sh kem-21/reproduce_sigma_ceiling.sh
```

The script checks that the sampler and `kem.c` are shared by all ten trees. It then builds an attacker harness from an unmodified copy of each reference tree in a temporary directory and runs key generation, encapsulation and decapsulation in the prebuilt `kem-21/lib` libraries. At Viper-384 and -512 it recomputes the library's shared key from (pk, ct, σ[0..31]) in 20/20 sessions, checks that inverting ω bytes 32 onward leaves the ciphertext unchanged, and recovers the key by a 2^16 search over the low bits of σ with the rest given as a hint. Controls: honest decapsulation matches, a one-bit-wrong σ prefix is rejected, and Viper-256 is run to show that its σ width equals its target. It takes about 55 seconds; `NGCC_LONG=1` widens the search to 2^20 (about 15 minutes).

## kem-21-3: The E8 message codec is variable-time on decrypted values

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All five MAMBA-Viper levels; reference and optimized implementations (all copies of `viper_e8.c` are identical)
Discovery: Moderate
Exploitation: Decapsulation's branch pattern and loop counts depend on the decrypted lattice point before the re-encryption check; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

Decapsulation decodes `v − sᵀu` with `viper_e8_decode` before the re-encryption check. The decoder is not constant-time. `d8_candidate` repairs parity only when the rounded coordinates have an odd sum (`viper_e8.c:141`) and then searches for the cheapest coordinate with data-dependent comparisons. `e8_rank` loops `for (v = 0; v < d[pos]; v++)` over each decoded digit and returns early on an invalid vector (`:72–88`). Each step reads `e8_count_cache` at an index formed from the running digit sum (`:35–38`). Encapsulation and re-encryption run `e8_unrank` on the message with an early `break` (`:51–69`). The specification states that all implementations are "structurally constant-time" (p. 4) and that message decoding avoids branching on secret data (§8.10, p. 27).

GCC 15.2 at the Makefile's `-O2` keeps conditional jumps at `viper_e8.c:141` and in the rank and unrank loops. The values that drive them derive from the private key and the ciphertext, so chosen ciphertexts change the trace before the validity decision. No oracle or recovery was built.

Constant-time fix (moderate): evaluate both parity cases and all digit positions with masks, and replace the rank loops by fixed-length table scans.

### Reproducing

```sh
d=kem-21/Implementations/Reference_Implementation/MAMBA-Viper-128
gcc -O2 -g -w -I"$d" -c "$d/viper_e8.c" -o /tmp/viper_e8.o
objdump -dl --no-show-raw-insn /tmp/viper_e8.o |
  awk '/^\/.*:[0-9]+/{loc=$1} /\tj[a-z]+ /{if ($2!="jmp") print loc, $2}' |
  grep -E 'viper_e8.c:(5[5-7]|7[6-9]|141)( |$)'
```

The listing shows conditional jumps attributed to the unrank loop, the rank loop and the parity test. No timing was measured.

## kem-21-4: Decapsulation never checks the ciphertext's `µ` field

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All five MAMBA-Viper levels; reference and optimized implementations
Discovery: Moderate
Exploitation: Ciphertexts with an arbitrary `µ` are accepted, so each message has many valid encryptions; no chosen-ciphertext attack demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

Algorithm 8 re-encrypts the decrypted message with coins `ω′` from `G(hpk, m′)` and accepts only if the result equals the received ciphertext. In the code, the coins are a seed `σ` and a 32-byte value `µ = H(K̄)` (`kem.c:39–41`). `µ` seeds the dither and part of the secret sampling, and is sent as the last field of the ciphertext.

`viper_reencrypt_check` does not recompute `µ`. It takes `µ` from the received ciphertext (`viper.c:562`), re-encrypts `u` and `v` under it, and then compares that pointer with the same ciphertext bytes (`:583`), which can never differ. Any `µ` therefore passes, provided `u` and `v` were formed with it. At every level, 50 of 50 ciphertexts built honestly except for a random `µ` returned the valid-path key.

Encryption as accepted is therefore not the deterministic function of `(m, G(hpk, m))` that the transform assumes: a party who knows `m` can produce 2^256 accepted ciphertexts for it. The shared key hashes the ciphertext, and forming `u` and `v` needs `m`, so we found no way to alter an honest ciphertext. The consequence for the IND-CCA argument is unresolved.

### Reproducing

```sh
sh kem-21/reproduce_mu_unchecked.sh
```

The witness checks the self-comparison in all ten trees, then builds each reference level and decapsulates 50 ciphertexts with an arbitrary `µ`. All must return the valid-path key; the same ciphertexts with one flipped bit of `u` must not.

## kem-21-5: The submitted E8 codec labels message blocks differently from the specified labelling

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All five MAMBA-Viper levels, reference and optimized implementations; Algorithms 1, 2, 9 and 10 of the specification
Discovery: Moderate
Exploitation: An implementation written from the specified labelling does not interoperate with the submitted code; the two maps were compared over every block value; no security consequence
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance; labelling comparison by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-encapsulation/kem-21_MAMBA-Viper)

Algorithm 1 (physical p. 7) splits each message block into integers `a_0, …, a_7` of widths `β = (b−1, b, b, b, b, b, b, b+1)` and stores `Label_E8(a)`. Algorithm 9 (physical p. 26) defines the label as `λ = B_E8·a mod M·Z^8` for a displayed basis `B_E8`, with `M = 2^b`, and the text below it stores `α·λ mod q` with `α = q/M`. Algorithm 10 inverts the map with `B_E8^-1`.

The submitted code uses another bijection. `viper_e8_encode` reads the block as one integer `label` and stores `d[j]·(α/2)`, where `d = e8_unrank(label)` is the `label`-th vector, in lexicographic order, of `{0, …, 2M−1}^8` with equal parities and coordinate sum divisible by 4 (`viper_e8.c:49–70,91–96,176–188`). Decoding inverts it with `e8_rank` (`:72–89,190–203`). The file is identical in all ten trees.

Both maps reach the same `2^(8b)` cosets but assign them to different messages. Evaluated over every block value, they agree on 4 of 256 at `b = 1` (Viper-128, -192, -256) and on 4 of 65,536 at `b = 2` (Viper-384, -512). For the Viper-128 block with only message bit 0 set, Algorithm 9 gives `(2048, 2048, 0, 0, 0, 0, 0, 0)` and the code gives `(0, 0, 0, 0, 0, 0, 2048, 2048)`.

An implementation written from Algorithms 1, 2, 9 and 10 therefore produces different ciphertexts from the same message and coins, and each side decodes the other's ciphertexts to a different message and rejects them. Section 8.11 (physical p. 27) requires message encoding to match the reference output, so the written labelling cannot be followed. The reporters noted that the numbered Algorithms 1 and 2 omit the scaling by `α` and its inverse, which only the text of Section 8.8 supplies. There is no security consequence.

### Reproducing

```sh
pdftotext -f 26 -l 26 -layout kem-21/kem-21-spec.pdf - | grep -A6 'Algorithm 9'
sed -n '49,70p;176,188p' kem-21/Implementations/Reference_Implementation/MAMBA-Viper-128/viper_e8.c
```

This is a source witness. The comparison of the two maps was run with a driver around the archived `viper_e8.c` and is not part of it.

## kem-21-6: A failed hash allocation returns an unwritten shared secret or the previous recipient's session key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MAMBA-Viper-128, -192, -256, -384 and -512, reference and optimized implementations (the `API_PKC` copies are identical)
Discovery: Moderate
Exploitation: If one helper allocation fails, `kem_enc` or `kem_dec` returns 0 with the caller's unwritten key buffer, or `kem_enc` reuses the previous call's message, so that the receiver accepts a session whose key the previous recipient computes; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #118](https://github.com/ngcc-dev/ngcc-harness/issues/118)

The hash wrappers in `viper_api_hash.c` return `void` and discard the status of the contest `pseudoXOF` (`:6–21`), which returns before writing its output when an allocation fails (`auxfunc.c:486, 493`). `crypto_kem_enc` and `crypto_kem_dec` return 0 on every path (`kem.c:47, 65`), and `KEM_AlgorithmInstance.c` checks only the RNG status (`:20, 28`).

If the final KDF fails (`kem.c:46` in encapsulation, `:64` in decapsulation), `ss` is never written and the call returns what the caller's buffer held. If the first hash of encapsulation fails, `mh` (`:34`) keeps stack bytes and becomes the message (`:35`); called again from the same place, those are the previous call's message. Algorithm 7 (physical p. 10) derives the key from `m`, `H(pk)` and `ct`, so the receiver accepts the ciphertext, and the previous recipient, who decrypts its own ciphertext to `m`, computes the new session key.

In all ten x86 builds, a failed KDF allocation left the caller's fill of `ss` in place. A failed first-hash allocation in Alice's encapsulation to Bob let Mallory, the previous recipient, compute the Alice–Bob key, and Bob agreed. Without the failure, or with the stack overwritten between the sessions, Mallory's key did not match; the reused value depends on the call sequence and stack layout. The failing allocations are fixed-size buffers inside the contest helper, and the results are the caller's own buffer or a key only the previous recipient holds, so the finding is Low.

Fix: Return the helper status from the hash wrappers, check it in `viper.c` and `kem.c`, and clear `ss` and `ct` and return an error on failure.

### Reproducing

```sh
sh kem-21/reproduce_hash_alloc_failure.sh
```

For each of the ten trees, the witness fails the final KDF allocation in `kem_enc` and `kem_dec`, and the first allocation of `kem_enc` after an encapsulation to Mallory. Controls without the failure, and with the stack scrubbed between sessions, must not give Mallory the key. It takes about 30 seconds.

## kem-21-7: `API_PKC/Native_Implementation` selects the FO shared secret with `ok ? kr : z` instead of `cmov`

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: kem-21/API_PKC/Native_Implementation/Reference_Implementation_KEM/kem.c and kem-21/API_PKC/Native_Implementation/AVX_Implementation_KEM/kem.c across all five parameter sets (VIPER_LEVEL 128, 192, 256, 384, 512); all twenty trees under Implementations/ and API_PKC/API_PKC/Implementations/ use cmov() and are not affected
Discovery: Trivial
Exploitation: GCC -O0 emits a direct conditional branch on ciphertext validity ok, while all 40 optimized builds (Reference and AVX × 5 levels × GCC 15.2 and Clang 21.1 × -O2 and -O3) lower ok ? kr : z to cmovne selecting between stack kr and caller-buffer sk-resident z followed by vector loads from the selected address; Valgrind Memcheck confirms the exact 1-error secret-dependent address leak in end-to-end crypto_kem_dec (vs 0 errors in cmov()-based Implementations/ controls even with -O3 -flto); no timing measurement or key recovery is demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted in the 2026-11-15 constant-time review; all-22-tree audit, all-level/Clang disassembly and Valgrind Memcheck verification); independently reported with GCC disassembly by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #363](https://github.com/ngcc-dev/ngcc-harness/issues/363)

First noted at the source-audit level in `kem-21/constant_time.md` (2026-11-15) and promoted here after multi-compiler disassembly and Valgrind Memcheck verification (matching `kem-41-9` and `kex-03-18`). Both byte-identical `kem-21/API_PKC/Native_Implementation/Reference_Implementation_KEM/kem.c` and `kem-21/API_PKC/Native_Implementation/AVX_Implementation_KEM/kem.c` include `verify.h` (`:8`) and ship `verify.c` defining `cmov()`, yet perform the Fujisaki–Okamoto implicit-rejection key selection with `memcpy(kdfin, ok ? kr : z, VIPER_SSBYTES);` (`kem.c:61`) across all five parameter sets (`VIPER_LEVEL = 128, 192, 256, 384, 512`, for both `VIPER_USE_E8_CODEC = 0` and `1`). By contrast, all twenty trees under `kem-21/Implementations/{Reference,Optimized}_Implementation/MAMBA-Viper-*` and `kem-21/API_PKC/API_PKC/Implementations/{Reference,Optimized}_Implementation/MAMBA-Viper-*` execute `memcpy(kdfin, z, VIPER_SSBYTES); cmov(kdfin, kr, VIPER_SSBYTES, (unsigned char)(ok != 0));` at `kem.c:61–62`.

This contradicts the specification's Section 1 (physical p. 4, stating that all implementations are structurally constant-time) and Section 8.10 (physical p. 27, stating that FO decapsulation performs key selection without branching on ciphertext validity and implements the selection by a mask or conditional move).

Disassembly confirms the leak across compilers and optimization levels: GCC 15.2 at `-O0` emits a direct conditional jump (`je`) on `ok` across all five levels, and all 40 optimized builds (`{Native Reference, Native AVX} × {128, 192, 256, 384, 512} × {GCC 15.2, Clang 21.1.8} × {-O2, -O3}`) lower `ok ? kr : z` to `cmovne` selecting a source pointer (stack-resident `kr` versus caller-buffer `sk`-resident `z`) followed by vector loads (`movdqu`/`movups` or `vmovdqu`/`vmovups`/`vmovdqu8`) from the selected address. The `Implementations/` controls instead call `cmov()`, which lowers to branchless `pxor`/`pand`/`pxor` masking.

Under Valgrind Memcheck (`ctgrind`), both isolated tainted `ok` (`--wrap=viper_reencrypt_check` across Reference `-O0/-O2/-O3` and AVX `-O3 -march=x86-64 -mavx2` under GCC 15.2 and Clang 21.1.8) and end-to-end unmodified `crypto_kem_dec` with `sk` marked undefined (`VIPER_LEVEL=384, VIPER_USE_E8_CODEC=0`, matching the Native Makefile's default `VIPER_USE_E8_CODEC=0` at `η = 1`) report `0` errors untainted and exactly `1` error (`Conditional jump or move depends on uninitialised value(s)` at `-O0`; `Use of uninitialised value of size 8` at `-O2/-O3`) at `crypto_kem_dec (kem.c:61)`. The `Implementations/` Reference (`-O2`) and Optimized (`-O3 -flto`) `cmov()` controls and a patched Native Reference copy using `cmov()` all report `0` errors (with byte-identical valid and rejected shared secrets). No timing measurement or key recovery is demonstrated, so the finding is Low.

Fix: replace `kem.c:61` in both `API_PKC/Native_Implementation` trees with `memcpy(kdfin, z, VIPER_SSBYTES); cmov(kdfin, kr, VIPER_SSBYTES, (unsigned char)(ok != 0));`, matching the `Implementations/` trees.

### Reproducing

```sh
sh kem-21/reproduce_native_kem_cmov.sh
```

The script audits `kem.c:61` across all 22 trees (2 affected Native trees and 20 clean `cmov` trees), verifies disassembly across all 5 GCC `-O0` builds and all 40 optimized Native builds (`{Ref, AVX} × 5 levels × {-O2, -O3} × {GCC, Clang}` when an x86 Clang is available) against `Implementations/` controls, and—when Valgrind is installed—runs Memcheck on Native Reference (`-O0` isolated `ok`-taint; `-O2` end-to-end `sk`-taint, untainted and patched controls), Native AVX (`-O3 -mavx2` end-to-end), and `Implementations/` Reference (`-O2`) and Optimized (`-O3 -flto`) controls. It takes about 13 seconds.

## kem-21-8: Biased +1/2-mean dithered quantization couples intra-block E8 errors, invalidating Table 5's independent DFR formula

Severity: Medium
Status: Confirmed
Layer: Design
Affected: MAMBA-Viper-128, -192, -256, -384 and -512 specification (Table 5, physical p. 11; Theorems 6.2–6.3, p. 19; Appendix B, pp. 29–30; Theorems C.2–C.3, p. 33) and all 22 `viper.c` implementations (10 Reference, 10 Optimized and 2 Native)
Discovery: Moderate
Exploitation: None; Table 5's independent marginal-product DFR figures are unconditionally refuted analytically on Viper-256 (DFR >= 2^-264.51 > 2^-272.99) and Viper-512 (DFR >= 2^-350.77 > 2^-421.06). Separate modeled single-block conditional-slice means (~2^-110.2 to ~2^-197.8) remain below 2^-80, so no decryption failure or attack is observed; those models are outside the Confirmed certificate
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #549](https://github.com/ngcc-dev/ngcc-harness/issues/549)

Table 5 of `kem-21-spec.pdf` (physical p. 11) reports decryption-failure rates $\log_2 \delta_{\mathsf{dec}} = -177.91, -172.22, -272.99, -351.83, -421.06$ for `MAMBA-Viper-128/192/256/384/512`, and Appendix B (pp. 29–30) states that those figures are computed from its "Discrete Marginal-Product Estimator", which treats the 8 coordinates of each $E_8$ decoding block as i.i.d. draws from the 1D marginal $\mathcal{D}_E$. However, across all 22 `viper.c` copies (`10` Reference and `10` Optimized across `Implementations/` and `API_PKC/API_PKC/Implementations/`, plus `2` under `API_PKC/Native_Implementation`), `quantize_shift` and `reconstruct_shift` (`viper.c:51–70`) generate uniform dithered quantization errors $e \in \{-\Delta/2 + 1, \dots, \Delta/2\}$ with nonzero mean $+1/2$ (explicitly noted in Theorem A.4, p. 28). In the decryption residual $\mathbf{e}_{\mathsf{dec}} = \mathbf{e}_{\mathsf{pk}}^\top \mathbf{r} - \mathbf{s}^\top \mathbf{e}_u + \mathbf{e}_v$ over $\mathbb{Z}_q[X]/(X^n + 1)$, this $+1/2$ bias induces positive intra-block covariance across all 8 coordinates of every $E_8$ block (conditioned on $(\mathbf{r}, \mathbf{s})$ with bulk negacyclic sign alignment, $\frac{1}{4}(\|\mathbf{r}\|_2^2 + \|\mathbf{s}\|_2^2)$ up to boundary signs; unconditionally $\mathrm{Cov}(e_t, e_{t'}) = \frac{1}{4} k (n - 2|t' - t|)(\mathbb{E}[r^2] + \mathbb{E}[s^2]) > 0$). Along the $E_8$ Voronoi half-root $\rho = (+1/2)^8$, the projection $Z_+ = \langle \mathbf{e}_{I_0}, \rho \rangle$ satisfies $2 Z_+ = 4 + B + U$ with variance ratio $\mathrm{Var}(Z_+) / (2\,\mathrm{Var}(e)) = 1.158\times, 1.468\times, 1.879\times, 1.376\times, 2.112\times$ (`1.15x..2.20x` measured empirically on unmodified Reference C builds, while the balanced pair-root control $e_0 - e_1$ cancels the $+1/2$ mean identically).

The rigorous `1/4` joint factor does not assume independence between `B_bnd` and `U`. `B_bnd` uses secret coefficients `0..7`, while `S_bulk` uses disjoint independent coefficients `8..n-1`; `B_bnd` is symmetric with an atom at zero, and `U` is conditionally symmetric given `(r,s)` with an atom at zero. Hence `Pr[B_bnd >= 0] > 1/2` and `Pr[U >= 0 | r,s] > 1/2`; independence of `B_bnd` and `S_bulk`, followed by conditioning on `(r,s)`, makes the intersection exceed `1/4` of the selected `S_bulk` point mass.

Both rigorous deterministic bounds and modeled single-block conditional-slice estimates establish the gap:

1. **Rigorous analytical refutation of Table 5 (zero Monte Carlo, zero saddlepoint approximation):** Writing $B = B_{\mathrm{bnd}} - 4 S_{\mathrm{bulk}}$ where $S_{\mathrm{bulk}} = \sum_{h=1}^k \sum_{m=8}^{n-1} (r_{h,m} - s_{h,m}) \sim \mathrm{Binomial}(4k(n-8)\eta, 1/2) - 2k(n-8)\eta$, exact symmetry of $B_{\mathrm{bnd}}$ and the zero-mean dither noise $U \mid (\mathbf{r}, \mathbf{s})$ ensures $\Pr[B_{\mathrm{bnd}} \ge 0] > 1/2$ and $\Pr[U \ge 0 \mid \mathbf{r}, \mathbf{s}] > 1/2$ for every $(\mathbf{r}, \mathbf{s})$. Whenever $-S_{\mathrm{bulk}} \ge 1024$ (with $\alpha = 2048$), $B_{\mathrm{bnd}} \ge 0$, $U \ge 0$, and $|e_t| < q/2$ for $t \in \{0..7\}$, we have $2 Z_+ \ge 4 + 4096 > 2\alpha$, forcing nearest-neighbor $E_8$ decoding failure on block $0$. Subtracting the rigorous Chernoff MGF mod-$q$ wraparound bounds (`2^-579.0` on Viper-256 and `2^-3297.5` on Viper-512) yields exact deterministic lower bounds of **`DFR >= 2^-264.51 > 2^-272.99`** (`+8.48` bits above Table 5) on `MAMBA-Viper-256` and **`DFR >= 2^-350.77 > 2^-421.06`** (`+70.29` bits above Table 5) on `MAMBA-Viper-512`, unconditionally proving that Table 5's i.i.d. formula is mathematically invalid on the shipped scheme.
2. **Modeled single-block Binomial-slice estimates:** Because large $-S_{\mathrm{bulk}}$ also biases the 8-coefficient sliding windows multiplying $\tilde{\mathbf{e}}_{\mathsf{pk}}, \tilde{\mathbf{e}}_u$, conditioning on $S_{\mathrm{bulk}} = -s_0$ on a single block $j = 0$ and single half-root $(+1/2)^8$ (calibrated against exact discrete convolution to `< 0.05` bits; labeled explicitly as modeled single-block estimates because the $B_{E_8}$ blocks share $\mathbf{s}$ and $\mathbf{r}$) gives **`~2^-126.5`**, **`~2^-110.2`**, **`~2^-133.7`**, **`~2^-176.3`**, and **`~2^-197.8`** (sample-mean; sample-median `~2^-131.0, ~2^-119.3, ~2^-135.3, ~2^-178.7, ~2^-198.7`) versus Table 5's `-177.91, -172.22, -272.99, -351.83, -421.06`. All five means remain below `2^-80`, so classical ROM Theorem 6.2 / C.2 ($q_D \delta_{\mathsf{dec}}$) is not driven above `1` within `2^80` queries. In contrast, evaluating QROM Theorem 6.3 / C.3's generic $4 q_G \sqrt{\delta_{\mathsf{dec}}}$ at `q_G = 2^80` with these **modeled means** gives approximately `2^18.75`, `2^26.90`, and `2^15.15` on Viper-128, -192, and -256 respectively (all `> 1`), while remaining below `1` on -384 and -512. These QROM consequences are model outputs, not part of the Confirmed analytical certificate, and no decryption failure or attack is observed.

`Status: Confirmed` applies **only** to item 1's exact analytical refutation of Table 5 on Viper-256 and Viper-512. Item 2's slice estimates and Theorem 6.3 evaluations remain explicitly modeled; no end-to-end attack is Confirmed.

Fix: Center the dithered quantization/reconstruction rule around zero (eliminating the $+1/2$ mean bias and intra-block drift coupling), and replace Appendix B's independent marginal-product formula in Table 5 with a correlation-aware joint $E_8$ failure bound before instantiating Theorems 6.2–6.3 / C.2–C.3.

### Reproducing

```sh
python3 -B kem-21/reproduce_biased_e8_dfr_coupling.py
```

The `scipy`-free pure-stdlib witness audits `viper.c` across all 22 trees (and `kem-21-spec.md` when present), verifies the `+1/2` mean at shifts `{2,3,5,6,8}` (`Delta = {4,8,32,64,256}`), compiles an ephemeral C probe against unmodified Reference builds to measure ratios `1.148, 1.389, 1.875, 1.296, 2.198` and the clean pair-root control, checks the deterministic analytical refutation and its disjoint-coefficient/conditional-symmetry `1/4` justification, and computes 24-draw single-block estimates with exact-convolution calibration tolerance `0.05` bits (observed difference `+0.0409`). Its final modeled range is computed dynamically rather than hardcoded.

## kem-21-9: Candidate malloc OOM fallback in ds_xof silently drops the 14-byte domain-separation label

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: MAMBA-Viper-128, -192, -256, -384 and -512; all 10 Reference_Implementation and Optimized_Implementation trees under `Implementations/` (plus all 10 byte-identical copies under `API_PKC/API_PKC/Implementations/`; the 2 `API_PKC/Native_Implementation` trees use `fips202.c` without `viper_api_hash.c` and are unaffected)
Discovery: Trivial
Exploitation: If candidate-owned fixed-size `malloc(14 + inlen)` fails inside `ds_xof()` (622 B for `pk` and 750 B for `ct` at `MAMBA-Viper-128`, rising to 3,214 B and 3,470 B respectively at `-512`), `kem_keygen`, `kem_enc`, or `kem_dec` returns 0 after computing an unlabeled `pseudoXOF` digest without the 14-byte `"Viper-shake256"` prefix, producing an unusable `sk.hpk` or mismatched session keys (`ss_enc != ss_dec`); no secret-key, shared-secret, or forgery recovery from public data is demonstrated, although `sk.hpk` itself is a digest of the public `pk`
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #581](https://github.com/ngcc-dev/ngcc-harness/issues/581)

Across all 10 Reference and Optimized trees under `Implementations/` (plus the 10 byte-identical `API_PKC/API_PKC/Implementations/` copies; Optimized `viper_api_hash.c` carries the identical lines `6–19` and forwards its `x4` wrappers at `:25–28` to `shake128`/`shake256` → `ds_xof`), `ds_xof` (`viper_api_hash.c:6–19`) prepends a 14-byte domain-separation label (`"Viper-shake128"` or `"Viper-shake256"`) using a 256-byte stack buffer, falling back to a **candidate-owned** heap allocation `buf = (unsigned char *)malloc((size_t)total);` (`:12`) whenever `total = 14 + inlen > 256` (`inlen > 242`, triggered on `pk` in `kem_keygen`/`kem_enc` and `ct` in `kem_enc`/`kem_dec`: `622` B and `750` B at `MAMBA-Viper-128`, rising to `3,214` B and `3,470` B respectively at `-512`, including the 14-byte label). When `buf == NULL`, line 13 executes an explicit fail-open fallback:

```c
if (!buf) { pseudoXOF(outlen * 8ULL, in, inlen * 8ULL, out); return; }
```

silently dropping the 14-byte domain-separation prefix while `kem_keygen`, `kem_enc`, and `kem_dec` return `0`.

Complementing `kem-21-6` (which covers ignored allocation failures inside contest `auxfunc.c:pseudoXOF`), live builds of Reference (`gcc -O2`, `clang -O2`) and Optimized (`gcc -O3 -march=x86-64 -mavx2`) `MAMBA-Viper-128` failing only candidate `malloc(622)` or `malloc(750)` (while `pseudoXOF` itself succeeds) confirm: in `kem_keygen`, `ds_xof(pk)` OOM returns `0` and stores unlabeled `pseudoXOF(pk)` in `sk.hpk`, causing every subsequent unfaulted `kem_enc`/`kem_dec` pair to disagree (`agree = 0`); in `kem_enc`, `ds_xof(pk)` or `ds_xof(ct)` OOM returns `0` while unfaulted `kem_dec` disagrees (`agree = 0`). No secret-key, shared-secret, or forgery recovery from public data is demonstrated (`Q1 = No` for those assets), so severity is Low. This is not an assertion that every faulted value is secret: the unlabeled `sk.hpk` is computable from the public `pk`. Live fault injection covers `kem_keygen` and `kem_enc`; the `kem_dec` path is established by source inspection.

Fix: Avoid heap allocation in `ds_xof` (size `stack_buf` to `14 + VIPER_PUBLICKEYBYTES` / `14 + VIPER_CIPHERTEXTBYTES`, or absorb `label` and `in` incrementally into a streaming XOF), or return an error status from `ds_xof` and propagate nonzero failure out of `kem_keygen`, `kem_enc`, and `kem_dec` instead of hashing `in` without its domain label.

### Reproducing

```sh
sh kem-21/reproduce_ds_xof_malloc_oom_drop_label.sh
```

The standalone witness verifies `viper_api_hash.c:6–19` across all 10 Reference and Optimized `Implementations/` trees (+10 `API_PKC` copies and 2 unaffected `Native_Implementation` trees), compiles Reference (`gcc -O2`, `clang -O2`) and Optimized (`gcc -O3 -mavx2`) `MAMBA-Viper-128` with `-Wl,--wrap=malloc`, and tests single-site candidate `malloc(622)` and `malloc(750)` failures across `kem_keygen` and `kem_enc` (~3.1 seconds).

## kem-21-10: viper_sample_secret indexes a 32-byte lookup table by secret nibbles at MAMBA-Viper-128

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: MAMBA-Viper-128 (`VIPER_LEVEL == 128`, `eta == 2`); all 6 active `VIPER_LEVEL == 128` trees/configurations (2 Reference `MAMBA-Viper-128` and 2 Optimized `MAMBA-Viper-128` across `Implementations/` and `API_PKC/API_PKC/Implementations/`, plus 2 `API_PKC/Native_Implementation` builds at `VIPER_LEVEL=128`; all 22 `viper.c` copies share the code, while `MAMBA-Viper-192/256/384/512` use `eta` in `{3, 1}` and execute the arithmetic branch)
Discovery: Trivial
Exploitation: Secret-indexed memory loads into 32-byte `uint16_t cbd2_lut[16]` during `kem_keygen`, `kem_enc`, and `kem_dec` FO re-encryption (512 Valgrind Memcheck address-taint errors per `viper_sample_secret` call across GCC and Clang Reference and Optimized AVX2 builds); 1-in-4 64-B cache-line straddle under 16-B stack/`.rodata` alignment and intra-line bank/offset leakage under 32-B-aligned GCC `-O3 -mavx2` stack frames; no timing measurement or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; initial constant-time review note by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #588](https://github.com/ngcc-dev/ngcc-harness/issues/588)

Section 1 of `kem-21-spec.pdf` (physical p. 4, *"All implementations are structurally constant-time"*) and §§6.5.1, 8.10 (pp. 20, 27) claim constant-time execution without secret-dependent memory indexing. Across all 22 `viper.c` copies (`11` byte-identical Reference-style copies at `viper.c:422–434` and `11` byte-identical Optimized/AVX-style copies at `viper.c:465–477`), `viper_sample_secret` samples centered-binomial secrets for `eta == 2u` (`VIPER_LEVEL == 128` exclusively across all 22 `viper_params.h` files; `192/256` set `eta = 3` and `384/512` set `eta = 1`, taking the arithmetic bit-extraction loop) via a 32-byte table lookup:

```c
uint16_t cbd2_lut[16] = {0, 1, 1, 2, VIPER_QMASK, 0, 0, 1, VIPER_QMASK, 0, 0, 1, VIPER_Q - 2, VIPER_QMASK, VIPER_QMASK, 0};
...
s[i][j] = cbd2_lut[nibble];
```

Disassembly (`objdump -d`) on `MAMBA-Viper-128` confirms that every tested x86-64 compiler and optimization level emits explicit secret-indexed `movzwl (..., %reg, 2)` memory loads (`2` loads under GCC 15.2 `-O2`, `-O3`, and `-O3 -march=x86-64 -mavx2`; `4` under Clang 21.1.8 `-O2`/`-O3` and `8` under Clang `-O3 -march=x86-64 -mavx2`). Under 16-byte stack alignment (scalar GCC `-O2`/`-O3`) or 16-byte `.rodata` alignment (Clang), the 32-byte array straddles two 64-byte cache lines `1 / 4` (`25%`) of the time, whereas under GCC `-O3 -march=x86-64 -mavx2` (`viper_sample_secret.part.0`), `%rsp` is 32-byte aligned (`0%` cross-cache-line straddle, leaving sub-cache-line bank/VIPT/Valgrind address leakage).

Valgrind 3.26.0 Memcheck on `MAMBA-Viper-128` reports `512` `Use of uninitialised value of size 8` errors (`VIPER_K * VIPER_N = 2 * 256`) in `viper_sample_secret` during `kem_keygen` and `kem_dec` FO re-encryption across Reference GCC `-O2` (`2` contexts), Optimized GCC `-O3 -mavx2` (`2` contexts), and Optimized Clang `-O3 -mavx2` (`16` contexts), versus `0` on untainted controls and `0` `cbd2_lut` address errors on a 5-line SWAR arithmetic CBD2 patch (`((nibble & 1) + ((nibble >> 1) & 1)) - (((nibble >> 2) & 1) + ((nibble >> 3) & 1))` mod `q`, KAT-identical).

Fix: Replace `cbd2_lut[nibble]` in `viper_sample_secret` (`viper.c`) across all 22 copies with branchless bitwise arithmetic `(uint16_t)((((int)(nibble & 1u) + (int)((nibble >> 1) & 1u)) - ((int)((nibble >> 2) & 1u) + (int)((nibble >> 3) & 1u))) & VIPER_QMASK)`.

### Reproducing

```sh
sh kem-21/reproduce_cbd2_lut_secret_index.sh
```

The standalone witness checks all 22 `viper.c` and `viper_params.h` copies (and `kem-21-spec.md` when present), verifies `movzwl` indexed loads in GCC and Clang (`-O2`, `-O3`, `-O3 -mavx2`) disassembly against a SWAR-patched control, and runs Valgrind Memcheck on Reference and Optimized `MAMBA-Viper-128` `kem_keygen` and `kem_dec` FO re-encryption (~5.8 seconds).
