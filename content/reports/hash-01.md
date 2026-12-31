<!-- synchronized report: hash-01/report.md -->
Candidate: AFS-TrEDM
Family: Symmetric (sponge hash)
Archive: [AFS-TrEDM.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/AFS-TrEDM.zip) (SHA-256: `6a4b3d3ca5c225ad7d8714878e12f10cbf92aa6e081a8b85f504b6eeb2f4188b`)

## hash-01-1: Partial-message bits control a branch, with a measurable timing dependence

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference and optimized AFS-TrEDM-512/768/1024 on non-byte-aligned messages
Discovery: Trivial
Exploitation: Running time depends on the Hamming weight of the final partial block of a secret message, measured locally; no message recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

For a message that is not byte-aligned, the final-block framing loop passes each remaining message bit to `set_lane_bit_msb` (`afs_tredm.c:215`), which branches on that bit (`:99`). The loop covers the whole partial block, up to one bit short of the rate. On x86-64, GCC `-O2` retains a `bt` followed by a conditional jump. Byte-aligned inputs use a separate copy path.

The channel is measurable in the reference AFS-TrEDM-512 built with the submission's own flags. For 501-bit messages the instruction count of a call is exactly a constant plus 11 per message 1-bit. Over 60,000 messages the running time rose by 2.3 cycles per message 1-bit (46 standard deviations), and an all-zero message ran 882 cycles faster than random ones. A 504-bit control showed no dependence. The optimized tree has the same function and a similar timing difference. The figures vary with the host; they expose the Hamming weight of the final partial block, not individual bits, and no message was recovered. See [constant_time.md](../constant-time/hash-01.md).

Constant-time fix (easy): set each bit arithmetically, e.g. `lane |= (uint64_t)bit << pos`, instead of branching on it. The repair is local; the rating is Medium because the channel is measured.

### Reproducing

```sh
sh hash-01/reproduce_secret_branch_timing.sh
```

The witness requires the taint result and the exact instruction-count relation, with a byte-aligned control, and prints the timing figures as information. It needs Valgrind.

## hash-01-2: Missing final-block separation gives a 2^64-query distinguisher

Severity: High
Status: Confirmed
Layer: Design
Affected: Specified AFS-TrEDM-512, -768, and -1024 constructions and reference implementations
Discovery: Moderate
Exploitation: Approximately 2^64 permutation evaluations; this is an indifferentiability distinguisher, not a collision or preimage
Credit: Qinghe Crypto Group
Date: 2026-09-29
Original source: [CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/IBTHTO24MZQCJUE4GCUI3HJKPA2B4Q6E/)
Follow-up source: [AFS-TrEDM team's CryptHash Forum response](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/CW6EWBRZQZ4T36T7W4HO6F4OQSBBSOLJ/)

AFS-TrEDM applies the same absorbing core to ordinary and final framed blocks. Write the state after hashing `M` as `R || z || u`, where `R` is the rate, `z` is the published digest, and `u` is the only unrevealed 64-bit capacity suffix. Hash the distinct extended message `M' = P(M) || R`, where `P(M)` is the complete rate-aligned framing of `M`. Processing its `P(M)` prefix recreates the original final state; absorbing `R` then cancels the rate before `g`, leaving `0^r || z || u`. The following core output and the fixed fresh framing block for `M'` therefore depend only on public `z` and guessed `u`.

A distinguisher enumerates the `2^64` possible values of `u`, fixes the resulting candidate-digest set, obtains `R` through later permutation queries, and tests whether `H(P(M) || R)` belongs to that set. The real construction always matches, whereas an ideal `d`-bit oracle matches a fixed set of at most `2^64` values with probability at most `2^(64-d)`. This contradicts the specification's ideal-permutation indifferentiability and length-extension discussion. It does not establish a collision, preimage, or second preimage, so the violation of this additional claimed property is High rather than Critical under the classification policy. Capacity-domain separation for the actual final block would prevent the replay.

### Follow-up Analysis

The AFS-TrEDM team confirms that the submitted construction lacks finalization domain separation and is affected by the prefix-replay and rate-cancellation distinguisher.

### Proposed fixes

The team's response proposes XORing a fixed nonzero marker into the capacity only for the genuine final block, before applying `g`, capacity feed-forward, and `h`; ordinary blocks would omit that marker. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 hash-01/reproduce_final_block_replay.py
```

The witness compiles the archived permutation at all three parameter sets. It checks the candidate's framing against `CryptHash`, confirms that absorbing the exposed rate produces exactly the same complete state as starting that call from `0^r || z || u`, processes the fresh extended-message padding, and matches the resulting candidate to the full submitted hash. Flipping one bit of the appended rate is a nonmatching control. The script certifies the construction underlying the `2^64` enumeration; it does not execute that enumeration.

## hash-01-3: Reference afs_tredm_hash() dispatches digest length at runtime against compile-time permutation rounds

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference_Implementation AFS-TrEDM-512, -768, and -1024 public internal interface `afs_tredm_hash()`; public `CryptHash()` and shipped Optimized_Implementation builds (`-DAFS_TREDM_OPT64_PORTABLE=1`) reject mismatched digest lengths
Discovery: Trivial
Exploitation: A caller invoking the documented Reference public internal interface `afs_tredm_hash()` with a `digest_len_bits` other than the compiled instance's `DIGEST_BIT_LENGTH` silently receives return code `0` and a wrong-round digest (e.g., 12-round digests for 768- and 1024-bit requests in `AFS-TrEDM-512` instead of the specified 20 or 24 rounds); callers through public `CryptHash()` and shipped Optimized builds are unaffected
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `hash-01/pseudocode.md` (2026-09-21); independently reported with runtime witness by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #529](https://github.com/ngcc-dev/ngcc-harness/issues/529)

`hash-01/AFS-TrEDM/Implementations/README.txt:75-77` explicitly documents `afs_tredm.c / afs_tredm.h` in `Reference_Implementation/AFS-TrEDM-{512,768,1024}/` as the *"public internal hash interface"*, and `afs_tredm.h:18-21` declares `int afs_tredm_hash(int digest_len_bits, const unsigned char *msg, unsigned long long msg_len_bits, unsigned char *digest);`. In `afs_tredm.c:296-344`, `afs_tredm_hash()` dispatches `digest_len_bits` at runtime across all three valid lengths (`512`, `768`, and `1024` at `:312-326`), selecting the corresponding rate, capacity, and IV. However, block absorption (`afs_tredm.c:159,165`) invokes `afs_p1600_g()` and `afs_p1600_h()` (`afs_p1600.c:56-65`), whose round count `AFS_P1600_SPLIT_ROUNDS` is fixed at compile time from `DIGEST_BIT_LENGTH` (`afs_p1600.h:30-51`: `6U` -> 12 rounds for `AFS-TrEDM-512`, `10U` -> 20 rounds for `AFS-TrEDM-768`, `12U` -> 24 rounds for `AFS-TrEDM-1024`).

Built with the shipped Reference flags (`-std=c99 -O2`), calling `afs_tredm_hash()` with a mismatched profile length silently returns `0` (`AFS_TREDM_SUCCESS`) and outputs a non-standard wrong-round digest. On `"abc"` (24 bits; the same holds for the empty message):

- In Reference `AFS-TrEDM-512`, `afs_tredm_hash(512, ...)` returns `0` and matches `CryptHash(512, ...)` byte-for-byte (`3c053a45577d4c777467f696284c840c...`), whereas `afs_tredm_hash(768, ...)` and `afs_tredm_hash(1024, ...)` silently return `0` with reduced-round 12-round digests (`af1d6e0c884912464fd367777cf9183d...` and `8189a0afeddeb6e3d15757ac8c40339f...`) instead of the specified 20-round (`c127b916e603ae3209aa6be020a7954c...`) and 24-round (`89946087efceca389424f1419030553d...`) digests, matching `-DAFS_TREDM_TIERED_SPLIT_ROUNDS=6U` builds of `AFS-TrEDM-768` and `-1024` byte-for-byte.
- In Reference `AFS-TrEDM-1024`, `afs_tredm_hash(512, ...)` silently returns `0` with a wrong 24-round digest (`b823b794e543aee4d035bb3c193fc6b9...`, matching `-DAFS_TREDM_TIERED_SPLIT_ROUNDS=12U` byte-for-byte), and `afs_tredm_hash(768, ...)` likewise computes a 24-round digest (`9991aef6b2ee122059f3c0430bb5cad6...`).
- In Reference `AFS-TrEDM-768`, `afs_tredm_hash(512, ...)` and `(1024, ...)` silently return `0` with wrong 20-round digests (`5aa6bcc649ac395036000352af010d25...` and `a8f3aa99f94ac4ba69d762da3172a21a...`, matching `-DAFS_TREDM_TIERED_SPLIT_ROUNDS=10U` byte-for-byte). Unsupported lengths (e.g., `256`) return `-1` (`AFS_TREDM_BAD_DIGEST_LENGTH`).

Two scope boundaries apply:

1. The public ICCS entry point `CryptHash()` (`CryptHash_AlgorithmInstance.c:23-25`, the sole hash symbol exported by the harness libraries `libAFS-TrEDM-{512,768,1024}.so`) checks `digest_len_bits != DIGEST_BIT_LENGTH` and rejects mismatched requests with `-11`, so callers using `CryptHash()` and all KATs are unaffected.
2. Every build target in the shipped `Optimized_Implementation/AFS-TrEDM-{512,768,1024}/Makefile` defines `-DAFS_TREDM_OPT64_PORTABLE=1`, which compiles the guarded path in `Optimized_Implementation/AFS-TrEDM-{512,768,1024}/afs_tredm.c` (`:621-624` in `-512`/`-768`, `:706-709` in `-1024`) returning `-1` (`AFS_TREDM_BAD_DIGEST_LENGTH`) on any `digest_len_bits != DIGEST_BIT_LENGTH`. Optimized builds are therefore unaffected under shipped flags; their unguarded `#else` branch is reached only if `-DAFS_TREDM_OPT64_PORTABLE=1` is omitted.

Fix: Reject `digest_len_bits != DIGEST_BIT_LENGTH` with `AFS_TREDM_BAD_DIGEST_LENGTH` at entry to Reference `afs_tredm_hash()` (matching `CryptHash()` and the shipped Optimized path), or pass the runtime split-round count (`6`, `10`, or `12`) selected from `digest_len_bits` to `afs_p1600_permute()` rather than calling compile-time-fixed `afs_p1600_g()` / `afs_p1600_h()`.

### Reproducing

```sh
sh hash-01/reproduce_ref_digest_len_rounds.sh
```

The standalone witness compiles unmodified Reference `AFS-TrEDM-{512,768,1024}` with shipped `-std=c99 -O2` (plus `-DAFS_TREDM_TIERED_SPLIT_ROUNDS={6U,10U,12U}` controls) and Optimized `AFS-TrEDM-{512,768,1024}` with shipped `-std=c99 -O3 -DAFS_TREDM_OPT64_PORTABLE=1` in a temporary directory. On `"abc"` and empty input it verifies that `CryptHash()` rejects mismatched lengths with `-11`, matching-length `afs_tredm_hash()` matches `CryptHash()`, all six mismatched Reference `afs_tredm_hash()` calls return `0` with wrong-round digests matching the corresponding `SPLIT_ROUNDS` builds byte-for-byte, and all six mismatched Optimized `afs_tredm_hash()` calls return `-1` (`AFS_TREDM_BAD_DIGEST_LENGTH`). It takes about one second.

## hash-01-4: Fixed-constant differential carry correlation and S-box LAT correlation clustering in AFS64_t5_k2 refute Section 2.2.4's insensitivity claim and fixed-constant per-box bounds, with full-output 9–10/12-round mid-state distinguishers

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specified AFS-TrEDM-512, -768, and -1024 fixed-constant S-box bound and insensitivity claims (hash-01-spec.pdf §§2.1.3, 2.2.4, 3.3.1, Table 10, and Appendix D.2) and unmodified AFS64_t5_k2 implementations; reduced 9/12-round (g_3 + h_6, official fixed IV_512 valid 832-bit 1-block) and 10/12-round (g_4 + h_6, free-start) full-1600-bit compression-output mid-state distinguishers on AFS-TrEDM-512
Discovery: Non-trivial
Exploitation: Bonferroni-significant (null_z >= +4.0 sigma) fixed-constant sampled exceedances above 2^-10 single-box differential probability (60/150 g_6 S-boxes at N = 2^20; 78/150 at N = 2^22, contradicting §2.2.4's <= 10^-5 constant-insensitivity claim in the registered runs; all observed hits share one 4-addition trail, without exhaustive DDT uniqueness) and above 2^-6 total S-box LAT correlation (75/150 g_6 S-boxes at N = 2^20; 81/150 at N = 2^22, with RMS correlation 2^-5.53 to 2^-5.54 > 2^-6), plus live full-output 9/12-round and 10/12-round compression-function mid-state observations requiring the full 1600-bit output state after public h_6^-1 peel-off (the 10/12 lane-pair result is limited to five registered sampled pairs); no multi-round Table 10 single trail below 480 or 288 bits, no truncated-digest distinguisher, and no full-round fixed-IV hash impact demonstrated
Credit: Tsinghua Hash Lab (cuihr26); observed 4-addition internal-trail / Bonferroni / approximate sample-SE statistical audit and end-to-end 10-round differential-linear verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-29
Original source: [Tsinghua Hash Lab's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/UEJAAXNMQTOXTH74UIP2MSOQTJRR3MMT/)

Sections 2.1.3 item 4 (PDF p. 26), 2.2.2 (p. 27), and 3.3.1 (p. 37) of `hash-01-spec.pdf` define `MEDCP <= 2^-10` and `MELCC <= 2^-6` as *expected* single-characteristic differential probability and linear correlation of the 4-addition ARX circuit `AFS64_t5_k2` (`afs_sbox64.c:11–26`), and Table 10 (p. 37) and Appendix D.2 (p. 64) multiply active-box counts `N_R >= 48, 72, 96` by per-box weights `w_D = 10` and `w_L = 6` to state lower bounds on optimal multi-round single-trail weights (`48 * 6 = 288 == c/2` at `AFS-TrEDM-512`). To justify using `w_D = 10` and `w_L = 6` under fixed round constants, §2.2.4 (p. 28) asserts that the bounds were *"verified by a fixed-key experiment with 2^28 random samples (deviation <= 10^-5, insensitive to the round constant)"*, and §3.3.1 (p. 38) remarks that active-box counting is conservative because plugging in transition probabilities from *"the actual AFS-64 differential distribution table"* (and *"actual differential/linear distribution of the S-box"*) can only raise multi-round weights.

Evaluating `AFS64_t5_k2` under the actual public SplitMix64 constants `RC32(r, l)` (`afs_p1600.c:14–20`) shows that while the 150-constant differential mean stays near `2^-10`, fixed-constant single-box transitions frequently exceed `2^-10` and `2^-6`:

- **Fixed-constant differential carry correlation with one trail observed in the registered finite runs (Bonferroni `null_z >= +4.0σ` above `2^-10` on `60/150` `g_6` boxes at `N = 2^20`, `78/150` at `N = 2^22`):** For `d_in = 0xa0502000400000a0 -> d_out = 0x8000010080000101` at `RC32(0, 0) = 0x1273A74A`, the registered default run (`N = 2^22 = 4,194,304`) records `5,457` hits (`DP = 2^-9.5861`, null-hypothesis `null_z = +21.28σ` above `2^-10`, approximate Wald sample-SE `±4σ` interval `[2^-9.6664, 2^-9.5101]`, deviation `+3.24e-4`), and the `NGCC_LONG=1` run (`N = 2^26 = 67,108,864`) records `87,504` hits (`DP = 2^-9.5829`, `null_z = +85.85σ`, approximate Wald sample-SE `±4σ` interval `[2^-9.6026, 2^-9.5636]`, deviation `+3.27e-4` — `33×` above §2.2.4's `<= 10^-5` insensitivity claim). Tracing **all four** post-addition word differences `(dx_0, dy_1, dx_2, dy_3)` across `afs_sbox64.c:17,18,23,24` on every hit found that all observed hits on `RC32(0, 0)` and across all `150` `g_6` constants in the registered finite runs follow the same internal 4-addition characteristic `(0xa0000000, 0x40000000, 0x80000100, 0x80000101)`. This is a finite observation, not an exhaustive `2^64` evaluation or a structural uniqueness proof; it does not establish that the external 64-bit DDT probability equals that single internal trail's probability. Across all `150` `g_6` constants, the empirical mean (`2^-9.9924` at `N = 2^20`, `2^-9.9881` at `N = 2^22`) remains consistent with key-averaged `MEDCP ≈ 2^-10`, while fixed-constant inter-step carry correlation puts `60/150` `g_6` S-boxes at `null_z >= +4.0σ` above `2^-10` at `N = 2^20` (`50/150` at `null_z <= -4.0σ`; raw `> 2^-10` on `78/150`, top box `RC32(5, 0) = 0xCB806EAB` with `1,489 / 2^20 = 2^-9.4599`, `null_z = +14.54σ`, approximate Wald sample-SE `±4σ` interval `[2^-9.6176, 2^-9.3177]`) and `78/150` at `null_z >= +4.0σ` at `N = 2^22` (`71/150` at `null_z <= -4.0σ`; top box `RC32(5, 12) = 0x02003D21` with `5,987 / 2^22 = 2^-9.4524`, `null_z = +29.56σ`, approximate Wald sample-SE `±4σ` interval `[2^-9.5289, 2^-9.3797]`). The registered runs therefore contradict §2.2.4's stated fixed-constant insensitivity experiment, and the largest sampled frequencies correspond to `~9.45 < 10` bits. The `60/150` and `78/150` figures are multiplicity-adjusted sample counts, not exhaustive counts of proven true DDT violations or exact DDT weights; no multi-round characteristic across `>= 48` active boxes is shown to fall below Table 10's `480`-bit cumulative bound.
- **Fixed-constant total S-box LAT correlation exceedances (Bonferroni `null_z >= +4.0σ` above `2^-6` on `75/150` `g_6` boxes at `N = 2^20`, `81/150` at `N = 2^22`):** For linear masks `m_in = 0x810000c001014301 -> m_out = 0x0001810100000181` across all 150 `g_6` constants, `75/150` registered samples have estimated total input–output mask correlation above `2^-6` with `null_z >= +4.0σ` at `N = 2^20` (raw `> 2^-6` on `108/150`, mean `|cor| = 2^-5.5826`, RMS `sqrt(mean(cor^2)) = 2^-5.5303 > 2^-6`, top box `RC32(0, 2) = 0x1BEE1902` at `|cor| = 2^-5.0098`, `null_z = +15.78σ`, approximate Wald sample-SE `±4σ` interval `[2^-5.2038, 2^-4.8389]`), and `81/150` registered samples exceed `2^-6` with `null_z >= +4.0σ` at `N = 2^22` (raw `> 2^-6` on `109/150`, mean `|cor| = 2^-5.5889`, RMS `2^-5.5412 > 2^-6`, top box `RC32(1, 2) = 0x6D15EC7F` at `|cor| = 2^-5.1154`, `null_z = +27.08σ`, approximate Wald sample-SE `±4σ` interval `[2^-5.2165, 2^-5.0209]`). Because this measurement evaluates total 64-bit S-box LAT (linear-hull) correlation rather than decomposing individual internal 4-addition linear trails, it does not by itself refute a key-averaged single-characteristic `MELCC <= 2^-6` bound or construct a multi-round single trail below Table 10's `288` bits, but it provides reproducible sampled evidence that `w_L = 6` does not upper-bound the measured fixed-constant total-LAT entries (`~5.01`–`5.54` bits). This is not an exhaustive LAT computation or a proof about every fixed-constant entry.
- **Live 9/12-round and 10/12-round full-output mid-state compression distinguishers (`AFS-TrEDM-512`):** Because `F_12(X) = h_6(g_6(X) xor (0^1024 || X_c))` applies no feed-forward around `h_6`, any caller observing the **full 1600-bit compression output** (`25` lanes — not the truncated 512-bit hash digest) can apply `h_6^-1` to expose the inner half:
  - On **9/12 rounds (`g_3 + h_6`, full 1600-bit `F_9` output)** from official fixed `IV_512` (`afs_tredm.c:11–26`) with valid 832-bit (104-byte) 1-block framing (verified byte-identical to `afs_tredm_hash(512)`), solving `L_0(ΔB_0) ⊆ {1, 6, 10, 18, 20}` over message lanes `0..12` yields a 64-bit subspace supported on the 6 active message lanes `{2, 3, 4, 9, 11, 12}`; varying all 448 free message bits `{0, 1, 5, 6, 7, 8, 10}` gives `448 / 1600` exact zero bits across the 7 lanes `{1, 6, 13, 14, 20, 22, 24}` of `L_2^-1(Δh_6^-1(F_9))` with probability 1 (`100/100` pairs vs. `0/100` on a 1-bit control, mean HW `190.1 / 448` default, `191.2 / 448` under `NGCC_LONG=1`).
  - On **10/12 rounds (`g_4 + h_6`, free-start, full 1600-bit `F_10` output)**, the five registered lane pairs `(j_1, j_3) ∈ {(2, 13), (10, 23), (19, 16), (21, 18), (23, 9)}` were each tested with 50 deterministic samples, yielding observed `64/64` zero bits on `L_3^-1(Δg_4)[j_3]` in `250/250` samples versus `0/250` adjacent-lane controls (mean HW `31.7 / 64` default, `32.3 / 64` under `NGCC_LONG=1`). This is a finite result for those five pairs, not an exhaustive `25 × 25 = 625`-pair enumeration or a proof of universal probability-1 behavior or that exactly five pairs exist. Anchoring a 1-bit difference at `S_3` (`ΔA_3[21] = 1 << 41` via `ΔB_2[0] = 0x0002000000020001`) gives a measured end-to-end 10/12-round full-output `F_10` differential-linear correlation `|cor| = 0.7276 = 2^-0.459` (`+372.6σ` over `2^18` pairs vs. `3.4σ` control; `|cor| = 0.7297 = 2^-0.455`, `+528.4σ` over `2^19` pairs under `NGCC_LONG=1`).

Both reduced-round full-output tests require all 25 output lanes to invert `h_6` (so neither yields a digest-only distinguisher), and no full-round fixed-IV hash collision, preimage, or second-preimage impact is demonstrated (note also that §3.3.1 p. 37 expressly states Table 10 does not directly establish preimage resistance). `Low / Confirmed / Design` applies to the registered source reasoning and reproducible experiments with controls, not to universal trail uniqueness, exhaustive DDT/LAT bounds, or completeness of the five-pair screen.

Fix: Replace the inaccurate fixed-constant insensitivity assertion in §2.2.4 and qualify §3.3.1 / Table 10 with explicitly scoped fixed-constant sampled DDT and total-LAT evidence (and raise `AFS-TrEDM-512`'s `6+6` round count if positive wide-trail linear margin above `c/2 = 288` is intended under actual S-box LAT weights).

### Reproducing

```sh
sh hash-01/reproduce_sbox_hull_midstate.sh
NGCC_LONG=1 sh hash-01/reproduce_sbox_hull_midstate.sh
```

The standalone witness compiles unmodified `Reference_Implementation/AFS-TrEDM-512/{afs_sbox64.c,afs_lmds1600_s6.c,afs_p1600.c,afs_tredm.c}` in a temporary directory with fixed deterministic PRNG seeds, verifies 1-round equivalence and 832-bit 1-block framing against `afs_tredm_hash(512)`, traces all four modular additions on every differential hit across all 150 `g_6` constants and reports the common trail observed in those finite runs (not exhaustive uniqueness), reports `RC32(0,0)` and top-3 per-box hits, approximate Wald sample-SE `±4σ` intervals (`sample_4s_CI`; both endpoints use the estimated SE), and null-hypothesis `z`-scores (`AFS_DUMP_ALL_BOXES=1` dumps all 150 differential and linear boxes) alongside Bonferroni `null_z >= +4.0σ` sample counts (`60/150` diff and `75/150` linear at default `N = 2^20`; `78/150` diff and `81/150` linear at `NGCC_LONG=1` `N = 2^22`). It executes the live `100/100` `9/12`-round valid 1-block fixed-`IV_512` test, the `250/250` samples on only the five registered `10/12`-round lane pairs (not all 625 pairs), and the `2^18`-pair (`2^19` with `NGCC_LONG=1`) `F_10` differential-linear test with negative controls. Default runtime is about 6 seconds (`~16` seconds with `NGCC_LONG=1`).

## hash-01-5: Full 12-round (g_6 + h_6) heuristic 6-round rebound limited-birthday distinguisher on AFS-TrEDM-512's g_6 half-permutation and h_6^-1(F_12) core

Severity: Low
Status: Lead
Layer: Design
Affected: AFS-TrEDM-512's 12-round (g_6 + h_6) TrEDM compression core F_12 and inner 6-round permutation g_6; no fixed-IV AFS-TrEDM-512 hash impact is demonstrated, and AFS-TrEDM-768 (10+10) / AFS-TrEDM-1024 (12+12) are not covered
Discovery: Non-trivial
Exploitation: Conditional heuristic free-start limited-birthday distinguisher on g_6 (u = 768, v = 704, generic bound 2^352) and directly on h_6^-1(F_12) (u = 576, v = 384, generic bound 2^192) at modeled costs 2^109.885345 and 2^109.332002 g_6-equivalents (2^117.114164 and 2^116.560821 table lookups, or ~2^173.885345 and ~2^173.332002 table-free) and O(2^96) memory; requires free chosen capacity inputs, full 1600-bit F_12 outputs, a selected full-support vector, and unvalidated Phase-2 boundary compatibility and DDT/MITM assumptions, with no fixed-IV collision or preimage demonstrated
Credit: Tsinghua Hash Lab (cuihr26)
Date: 2026-12-29
Original source: [Tsinghua Hash Lab's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/UEJAAXNMQTOXTH74UIP2MSOQTJRR3MMT/)

In `AFS-TrEDM-512` (`hash-01-spec.pdf` §2.3, PDF p. 29; `afs_p1600.h:33–36`, `afs_tredm.c:156–166`), one compression call evaluates `F_12(X) = h_6(g_6(X) xor (0^1024 || X_c))` with `6 + 6` rounds, and each linear layer `L_r` (`afs_lmds1600_s6.c`) mixes five 64-bit lanes per column over bitsliced `GF(32)` without full-state diffusion in a single round. Neither §3.3.4 (p. 39) nor Appendix D (`C1–C3`, pp. 62–66) evaluates inbound–outbound rebound / limited-birthday distinguishers (LBDs) after peeling the unkeyed outer bijection `h_6`.

In the known-input compression-function setting, observing `F_12(X)` exposes both `h_6^-1(F_12(X)) = g_6(X) xor (0^1024 || X_c)` and `g_6(X)` directly. Exact `GF(2)` linear algebra over the `1600 × 1600` round matrices `L_0..L_5` extracted from unmodified `afs_lmds1600_s6.c` confirms two 6-round (`2b + 2in + 2f`, inbound across `S_2 -> L_2 -> S_3`) rebound LBD configurations:

Here `ΔB_2` is the **S_2-output / L_2-input** difference and `ΔA_3 = L_2(ΔB_2)` is the **S_3-input / L_2-output** difference (not S_2-input / S_3-output). Full `64/64` projection rank proves surjectivity onto each active lane, not that every nonzero vector in `D_in` has full support. The witness deterministically selects and emits one full-support vector per variant (sample `0`), including its fingerprint and all 28 active lane differences; it does **not** certify Phase-2 boundary compatibility or execute the complete rebound search. Consequently, every DDT/MITM cost below is a conditional heuristic model, not a certified attack complexity.

1. **Variant 1 — on `g_6(X) = h_6^-1(F_12(X)) xor (0^1024 || X_c)` (`m_1 = {20, 22}` at `A_1`, `m_4 = {13, 18}` at `B_4`, 128 bits of boundary DoF each):**
   - Backward propagation `A_0 = L_0^-1(m_1)` activates `w_0 = 13` lanes (`{1, 5, 7, 8, 9, 12, 13, 16, 19, 20, 22, 23, 24}`, including 6 capacity lanes), leaving **`u = 768` input zero bits**; forward propagation `B_5 = L_4(m_4)` activates `w_5 = 14` lanes, leaving **`v_lin = 704` linear output zero constraints** on `L_5^-1(Δg_6)` (generic 1600-bit LBD query bound `Q_gen = 2^(min(u, v_lin)/2) = 2^352`, since `u + v_lin − 1600 = −128 < 0`).
   - Forward `A_2 = L_1(m_1)` activates `w_2 = 13` `S_2` lanes (12 inactive `B_2` lanes) and backward `B_3 = L_3^-1(m_4)` activates `w_3 = 15` `S_3` lanes (10 inactive `A_3` lanes). The inbound difference subspace `D_in = {dB_2 ∈ supp(A_2) : L_2(dB_2) ∈ supp(B_3)}` has exact dimension **`192` bits** and full `64/64` projection rank on **every one** of the `13` `S_2` and `15` `S_3` lanes. That rank does not imply universal full support. For the deterministic sample-`0` vector emitted by the witness, all `13 + 15 = 28` lane differences are nonzero; its `SHA-256(ΔB_2 || ΔA_3)` fingerprint is `afe9ba208511b55b4855257651a27900ef77d89d7b5b67123fc19bd6670556b6`. This certifies that selected vector, not an arbitrary nonzero member of `D_in`.
   - Linear value matching from the 12 inactive `B_2` lanes (`768` bits) into the 15 active `A_3 = L_2(B_2)` lanes (`960` equations) has exact rank **`768` (`12/15` lanes)**, leaving a **`192`-bit (`3`-lane) linear MITM condition** and **zero** outbound nonlinear conditions.
   - For the selected full-support vector `ΔB_2*` (not an arbitrary nonzero member of `D_in`), the witness emits nonzero **S_2-output / L_2-input** differences on the `13` active `S_2` lanes and nonzero **S_3-input / L_2-output** differences `ΔA_3* = L_2(ΔB_2*)` on the `15` active `S_3` lanes (`28` active S-boxes in total). The following model additionally assumes compatible `m_1`/`m_4` Phase-2 boundary values and the unverified random-64-bit-permutation DDT hit-rate heuristic `p = 1 − e^(-1/2) ≈ 2^-1.3457` (`~1.6487` early-abort lookups/trial); neither compatibility nor the complete search is certified by the witness. Under those assumptions, Phase 1 prices `28` single-difference per-lane DDT rows (`28 · 2^63` unordered pairs = `28 · 2^64 = 2^68.807355` S-box calls `≈ 2^61.578536` `g_6`-equivalents), and Phase 2 varies the `128`-bit boundary subspaces `m_1` and `m_4` against that fixed vector to collect `2^96` survivors per side (`2^113.49` Side-A and `2^116.19` Side-B trials, both `< 2^128` boundary DoF) in **`2^117.114164` modeled DDT lookups (`≈ 2^109.885345` `g_6`-equivalents at 150 S-boxes/`g_6`)** and **`O(2^96)` memory** (dominated by the modeled `2^96` Side-A MITM table). Without Phase-1 DDT tables, solving each 64-bit S-box differential on the fly costs `2^63` pair tests (`2^64` S-box evaluations) per lookup, giving **`~2^173.885345` modeled `g_6`-equivalents** (`2^(117.114164 + 64) / 150`) and `O(2^96)` memory.
2. **Variant 2 — directly on `h_6^-1(F_12(X))` without subtracting `X_c` (`m_1 = {20, 23}`, `m_4 = {17, 18}`):**
   - `A_0 = L_0^-1(m_1)` activates `w_0 = 16` lanes (`u = 576` zero bits, 5 active capacity lanes `{16, 20, 22, 23, 24}`), `w_2 = w_3 = w_5 = 14`, and `dim(D_in) = 256` bits with full `64/64` projection rank on all `14 + 14 = 28` inbound lanes (again, surjectivity rather than universal full support). The deterministic sample-`0` vector has all 28 lane differences nonzero and fingerprint `0bf869c301a9a2bc1cdd662e25fed91c21a97e1dba5f32c558557b8bbd5ebc1c`. Value-matching rank is `704 / 896` (`192`-bit MITM deficit), and `dim(L_5(supp(B_5)) + span(cap_act)) = 1216` leaves **`v_ff = 384` exact linear zero constraints** directly on `Δh_6^-1(F_12)` (`Q_gen = 2^192`). Conditional on the same uncertified fixed-vector Phase-2 compatibility and DDT/MITM assumptions, the model gives **`2^116.560821` lookups (`≈ 2^109.332002` `g_6`-equivalents** with `28` single-difference DDT rows, `2^114.84 < 2^128` trials/side, or **`~2^173.332002` modeled `g_6`-equivalents** table-free) and `O(2^96)` memory.

Because the `2^109.885345` / `2^109.332002` figures rest on unexecuted random-permutation DDT and uniform-MITM syndrome heuristics **and uncertified fixed-vector Phase-2 boundary compatibility**, require free chosen capacity inputs (`5` or `6` active capacity lanes) and full 1600-bit `F_12` outputs, and demonstrate no fixed-IV impact on `AFS-TrEDM-512` (nor cover `AFS-TrEDM-768`/`-1024`), this is classified as `Low / Lead / Design` (paralleling `hash-35-7`). The exact matrix/rank checks and the selected full-support vectors do not cure those missing attack premises.

Fix: Increase `AFS-TrEDM-512`'s split round count beyond `6 + 6` (for example to `8 + 8` or higher) or apply capacity feed-forward across the full permutation so public `h_6^-1` inversion cannot expose a 6-round permutation.

### Reproducing

```sh
sh hash-01/reproduce_rebound_lbd_structure.sh
```

The standalone witness compiles a small C dumper against unmodified `Reference_Implementation/AFS-TrEDM-512/afs_lmds1600_s6.c` to extract the exact `1600 × 1600` binary matrices `L_0..L_5`, inverts all six over `GF(2)`, verifies every active-lane set, zero-bit count (`u = 768, v_lin = 704` and `u = 576, v_ff = 384`), inbound subspace dimension (`192` and `256`), `64/64` per-lane projection rank across all 28 active inbound S-boxes, value-matching rank (`768/960` and `704/896`, `192`-bit MITM deficit), and generic LBD query bound. For each variant it deterministically selects sample `0`, prints the full-support vector's SHA-256 fingerprint and all 28 S_2-output/L_2-input and S_3-input/L_2-output lane differences, and explicitly reports Phase-2 compatibility as not certified. It evaluates only the conditional heuristic lookup/table-free formulas (`2^117.114164 / 2^116.560821` lookups, `2^109.885345 / 2^109.332002` and `~2^173.885345 / ~2^173.332002` `g_6`-equivalents, with Phase-1 `28 · 2^64 = 2^68.807355` calls `= 2^61.578536` `g_6`-equivalents). It does not execute or certify the complete DDT/MITM search, running in about 2 seconds.

## hash-01-6: Appendix E.14 applies k = 2, 4 QRPM lifting to multi-block AFS-TrEDM without localization and uses an invalid sequential full-permutation conditioning step

Severity: Low
Status: Proof gap
Layer: Design
Affected: AFS-TrEDM specification (hash-01-spec.pdf Theorem 1 p. 34 and Appendix E.14 / Theorem E-7 pp. 73–74) across AFS-TrEDM-512, AFS-TrEDM-768, and AFS-TrEDM-1024
Discovery: Moderate
Exploitation: Proof gap in the secondary conservative QRPM generic-lifting baseline (Theorem E-7); no quantum attack below the claimed (d/3, d/2, d/2) generic baseline is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #575](https://github.com/ngcc-dev/ngcc-harness/issues/575)

In `hash-01-spec.pdf` Appendix E.14 / Theorem E-7 (pp. 73–74; classified in §3.2.5 p. 33 and Table E-3 p. 76 as the secondary *"QRPM generic-lifting baseline I"* `(d/4, d/8, d/8)` beneath the primary `(d/3, d/2, d/2)` generic-attack claims of Appendix E.13), the dual-permutation QRPM proof for `AFS-TrEDM`'s compression core `C_{g,h}(X) = h(g(X) ⊕ E_S(P_S(X)))` (`b = 1600`, `d ∈ {512, 768, 1024}`, `c = d + 64 ∈ {576, 832, 1088}`, `r = 1600 - c ∈ {1024, 768, 512}`, `D_d(X) = T_d(P_S(C_{g,h}(X)))`) has two structural proof gaps plus minor display defects:

1. **Missing quantum multi-block-to-single-core localization reduction:** Appendix E.14 applies QRPM lifting (`[21]`) with single-core graph-point arities `k = 2` (`k_g = k_h = 1`, preimage) and `k = 4` (`k_g = k_h = 2`, collision and second preimage) directly to multi-block `AFS-TrEDM` without a quantum wrapper/localization reduction from an `L`-block hash witness to Lemma E-1's single-core relations `R_pre`, `R_co`, `R_spr` (and omitting the `+ L` / `+ 2L` chain-recomputation queries inside `8q + 1`, though across valid `< 2^64`-bit messages `ℓ_max < 2^56` shifts `AFS-TrEDM-512`'s `d/8` crossover by at most `0.0227` bits).
2. **Invalid two-step sequential full-permutation conditioning on `(g, h)` (p. 74):** To lift over two independent random permutations `(g^{±1}, h^{±1})` on `{0, 1}^b`, p. 74 fixes one entire permutation globally as side information, extracts `k_1` points on the first permutation, then fixes the second permutation globally and claims the conditional classical 1-witness probability over the remaining permutation still obeys `δ_coll <= 2^-d + 2 · 2^-c` (or `<= 2^-d + 2 / 2^b`). That conditioning claim is mathematically false: once `g` is fixed globally over `{0, 1}^b`, the intermediate map `V_g(X) = g(X) ⊕ E_S(P_S(X))` already has `E[# pairs] = 2^{2r} C(2^c, 2) / (2^b - 1) ≈ 2^{b-1} = 2^1599` colliding input pairs `X != X'` with `V_g(X) = V_g(X')` (and even in an outer-masked TrEDM variant `Trunc_d(h(g(X) ⊕ X) ⊕ g(X))`, `b - d >= 576` excess bits leave `Θ(2^{b-d})` pairs colliding simultaneously on `g(X) ⊕ X` and the `d`-bit mask with overwhelming probability `1 - exp(-Ω(2^{b-d}))`). On every such pair, `C_{g,h}(X) = h(V_g(X)) = h(V_g(X')) = C_{g,h}(X')` holds **identically for every permutation `h` with conditional probability `1`** (`0` queries to `h`). Verified exhaustively on a finite toy model (`b = 3, r = 1, c = 2, d = 2`, all `8! = 40,320` permutations `g` × `40,320` permutations `h`): `38,912 / 40,320` (`96.51%`) of permutations `g` admit a `V_g`-collision on which conditional collision probability over `h` is **`1.0 > 1/2^d + 2/2^c = 0.75`** (`40,320 / 40,320` `h`). Conversely, conditioning on `h` globally first either makes `D_d(h(V_g(X))) = Z` purely a `1`-query `g`-relation (leaving nothing independent to lift over already-fixed `h` in step 2) or provides no `h`-free `g`-predicate of probability `< 1`. A valid proof must lift over the joint dual-permutation oracle `(g^{±1}, h^{±1})` simultaneously.

Minor transcription defects on pp. 34 and 74: Theorem E-7 (p. 74) prints `(h/4, h/8, h/8)` using the permutation symbol `h` in place of digest length `d` (vs Table E-3's `(d/4, d/8, d/8)` on p. 76, and p. 33 §3.2.6 prints `C(X) = d(g(X) …)` in place of `h(g(X) …)`). Separately, Theorem 1 (p. 34) omits `+ ε_{str,coll}` while displaying `(N^2 + 2N) / 2^d` (`N = σ + 2 ℓ_max`) in place of Theorem E-1's (p. 69) `C(N, 2) 2^-d + 2 C(N, 2) 2^-c + ε_{str,coll}`; note that because `c = d + 64` and Theorem 1 dropped the `1/2` factor on `N^2 / 2^d`, `(N^2 + 2N) / 2^d` actually **overbounds** Theorem E-1's ideal-model collision sum by `~2×` for every `N >= 1` rather than underbounding it.

Fix: Lift the single-core relations `R_pre`, `R_co`, `R_spr` simultaneously over the joint oracle `(g^{±1}, h^{±1})` rather than conditioning on one full permutation first, add an explicit multi-block wrapper step (`+ L` / `+ 2L` queries), fix `(h/4, h/8, h/8)` → `(d/4, d/8, d/8)` in Theorem E-7, and align Theorem 1's displayed RHS on p. 34 with Theorem E-1 (`+ ε_{str,coll}`).

### Reproducing

```sh
python3 hash-01/reproduce_appe14_dual_qrpm_gap.py
```

The standalone script checks Reference `AFS-TrEDM-{512,768,1024}/afs_tredm.c` (and verifies PDF/Markdown anchors when present), runs the exhaustive `8! × 8!` finite dual-permutation counterexample refuting sequential full-permutation conditioning (plus an outer-masked TrEDM check), and verifies `E[# V_g-collisions] ≈ 2^1599`, the `+ 2 ℓ_max` query shift (`<= 0.0227` bits), and `S_Thm1(N) > S_E1_ideal(N)` for `N >= 1` (< 1 second).
