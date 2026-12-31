<!-- synchronized report: kex-07/report.md -->
Candidate: NEV-AKE
Family: Lattice (NTRU/Ring-LWE AKE)
Archive: [NEV-AKE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/NEV-AKE.zip) (SHA-256: `da75005b4060167f25125cbd1a769ed872c8b6fcb770fe0827a599e44536e8e6`)

## kex-07-1: Both party identities are hard-wired to zero

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Uniform-API reference wrappers, all nine parameter sets
Discovery: Trivial
Exploitation: One copied or byte-distinct re-encoded key registration and one relayed exchange give an unknown-key-share on all nine sets; no key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Every submitted `kat_test/KEX_AlgorithmInstance.c` allocates the initiator and responder identities as all-zero `SEED_BYTES` arrays. The wrappers pass those constants into responder processing and initiator key derivation for all nine profiles.

The official `KEX_AlgorithmInstance.h` API exposes no identity argument, so the wrapper had no channel through which an application could supply the modeled identities. A sound integration could instead derive stable identities from the parties' public keys; hard-wiring both to zero removes the binding entirely.

The core `ake.c` code hashes both identities into the session-key computations, and the specification's CK+ model distinguishes the session holder and peer identities `i` and `j`. The wrapper therefore collapses every deployment and every pair of parties onto one fixed identity pair instead of instantiating the protocol's modeled identity binding.

This is a confirmed integration security defect. Extended on 2026-10-17: a complete unknown-key-share now runs through the fixed API on all nine sets. GC-AKE derives `K = H(m_i, m_j, K~, i, j, M, M')` (specification Fig. 5, physical p. 19, and Algorithms 3–4, p. 20; `ake.c:29–48`). Here `M = (c_j, pk~)` and `M' = (c_i, ct~)` carry only ciphertexts and the ephemeral key. The transcript therefore does not contain the static public keys, which corrects the earlier statement that it did, and the zero identities are the only explicit peer binding. Suppose Eve registers a copy of Alice's public key, Alice initiates to Bob, and Eve tells Bob that the initiator is Eve. Bob encrypts `m_i` under the copied key, Alice decrypts it consistently, and both parties hash identical inputs. They hold the same key while Alice's peer is Bob and Bob's peer is Eve, which violates the holder and peer agreement of matching sessions (Definition 9, p. 13). With distinct identities in `i` and `j`, the two keys would differ.

The copied key does not have to be byte-identical, because the public-key decoders do not range-check coefficients. At q = 1409, `decode16` (`pack.c:140–141`) decodes `(x1 + 1409)·1409 + x0 < 2^21` as `x1 + 1409 ≡ x1`. At q = 769, the trailing `n mod 5` coefficients are read raw from 10 bits (`pack.c:329–350`), so `x + 769 < 1024` also decodes to `x`. Every tested key at q = 1409 and about 50–80% of keys at q = 769 have such a byte-distinct alias, and the alias gives the same unknown-key-share. A certification authority that rejects only byte-identical duplicates therefore does not prevent the attack. The attack still needs a certificate on a copied or re-encoded key. It recovers no key, so the Medium rating is unchanged.

### Reproducing

The zero-initialized `idi` and `idj` arrays are at lines 105–106 and 165–166
of `NEV-AKE-C1/kat_test/KEX_AlgorithmInstance.c`; the other eight reference
wrappers have the same assignments.

```sh
make -C kex-07
python3 kex-07/reproduce_uks.py
```

The script checks those wrapper lines and confirms that `ake_hash_h` has no
public-key input. It then runs 20 seeded trials per set on all nine prebuilt
libraries. Each trial runs a copied-key and a byte-distinct alias
unknown-key-share and requires equal keys. Its controls require an honest
exchange to agree, and an independently generated key or a non-congruent
re-encoding of the same coefficient to give different keys. It runs in about
a second; pass a larger trial count as the first argument.

## kex-07-2: Short protocol messages and peer keys reach fixed-size decoding without a length check

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All nine NEV-AKE parameter sets; reference (run) and AVX2 (same wrappers, by source) uniform-API wrappers
Discovery: Trivial
Exploitation: A short peer-supplied initiator or responder message, or a short caller-supplied peer public key, is read out of bounds; the responder reads the first protocol message before authenticating anything; no secret disclosure or protocol break demonstrated
Credit: fa1c4 (University of Science and Technology of China); responder-side extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; peer public-key over-read by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-20
Original source: [NGCC harness issue 33](https://github.com/ngcc-dev/ngcc-harness/issues/33)
Follow-up source: [GitHub issue #230](https://github.com/ngcc-dev/ngcc-harness/issues/230)

`kex_derive_ss_a` discards `mb_len_bytes` and passes `mb` to `ake_der_init` in all nine wrappers (`kat_test/KEX_AlgorithmInstance.c:158–173` in C1). The core splits that pointer into a fixed-size PKE ciphertext and KEM ciphertext before decrypting both (`ake.c:177–207`). A one-byte responder buffer therefore does not constrain either read. The reporter observed an AddressSanitizer error. The second witness below reproduces the over-read; no disclosure is shown.

Extended on 2026-12-12: the responder's `kex_generate_pass2_msg_b` casts `m1_len_bytes` and `pka_len_bytes` to `void` (`kat_test/KEX_AlgorithmInstance.c:109–110`) and passes both to `ake_der_response` (`:111`). That function splits M1 at a fixed offset into c_j and the ephemeral key pk~ (`ake.c:146–147`), encrypts to the initiator's key (`:164`) and encapsulates to pk~ (`:167`). All 18 reference and AVX2 wrappers are identical here. Under AddressSanitizer, at all nine reference levels, the following were read past their end, each in a heap buffer of exactly the declared length: an M1 one byte short or of a single byte, an initiator public key one byte short, and an M2 one byte short passed to `kex_derive_ss_a`. The honest session completed with equal keys and no report. M1 is the first protocol message, so any peer can send it.

### Reproducing

```sh
python3 kex-07/reproduce_short_message.py
sh kex-07/reproduce_short_messages.sh
```

The certificate traces the length discard and fixed-size decryption in all nine submitted trees. It does not execute a malformed exchange. The second builds the nine reference sets with AddressSanitizer and requires the four over-reads and a clean honest session; about 15 seconds.

## kex-07-3: Re-encryption rejection-samples from coins derived from the decrypted message

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Every NEV-AKE parameter set whose `params.h` sets `ETA_R` to 9, including NEV-AKE-C1 and its compressed form; reference and AVX2 implementations. Sets with a smaller `ETA_R` (R1, R2) sample `r` without rejection
Discovery: Moderate
Exploitation: Local branch trace of a pattern that depends on the decrypted message of an attacker-supplied ciphertext; no recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
Each party decrypts the peer's ciphertext, derives `ρ = G(m′)` and re-encrypts to check it (`ake.c:96–106`). For the parameter sets with `ETA_R` equal to 9, the re-encryption draws its randomness with `poly_sample_r` (`owpke.c:136`), which is the rejection sampler of the specification's `Ternary1/3`: each byte of the KDF output is used only `if (x < 243)` (`sample.c:87–106,198–219`).

Which bytes are rejected is a function of `ρ`, hence of `m′`, and `m′` is the private-key decryption of a ciphertext the peer chose. A branch-trace observer therefore sees a fingerprint of the decrypted message before the comparison takes effect. The accepted values are not revealed, the effect on total time is small, and no oracle or recovery was built.

Constant-time fix (moderate): sample without rejection, or compact a fixed surplus of bytes with masks.

### Reproducing

```sh
d="kex-07/Implementations and Test_Vectors/Implementations/Reference_Implementation/NEV-AKE-C1"
grep -n 'x < 243' "$d/sample.c"; grep -n 'poly_sample_r' "$d/owpke.c"
grep -n 'ow_pke_enc_interal(cmp, m, pk, rho)' "$d/ake.c"
```

This is a source witness: the decrypt-and-verify path, the sampler call and the rejection test.

## kex-07-4: AVX2 key generation over-reads a sampler buffer and relies on an unaligned table being 32-byte aligned

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AVX2 implementation, all 9 NEV-AKE sets (table alignment); NEV-AKE-C2, -C3, -C2-c and -C3-c (sampler over-read)
Discovery: Trivial
Exploitation: Long-term and per-session key generation read up to 12 bytes past a stack array, and builds that place `NTT_Y` at 16 mod 32 crash in the first key generation; no memory corruption or disclosure
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #55](https://github.com/ngcc-dev/ngcc-harness/issues/55)

`poly_bias8_ternary` fills a `3N/8`-byte stack array `buf` (`sample.c:332`). Then, for `i < N/32`, it loads 16 bytes at `buf + 2N/8 + 4i` and uses only the low four (`:352–353`). The last three iterations read 4, 8 and 12 bytes past `buf`. The four sets whose `f` or `g` distribution has parameter 8 run it in long-term key generation (`ake.c:110`). They also run it in the initiator's ephemeral key generation in every session (`ake.c:135`). AddressSanitizer reports the 16-byte read in `kex_init_a` at all four sets; the extra bytes are discarded.

`poly.c` defines `NTT_Y` without `ALIGN(32)` (`poly.c:11,13,15,34`) but reads it with the aligned `_mm256_load_si256` (for example `:1048`) in the inversions of key generation. With the Makefile's flags and KAT program, GCC 15.2 placed `NTT_Y` at 0 mod 32 in all 9 sets. Clang 21 placed it at 16 mod 32 in 7 of 9 (all but NEV-AKE-C1 and NEV-AKE-C1-c), and each of those programs died of SIGSEGV in `poly_mont2_inverse` under `ake_party_keygen`. Adding `ALIGN(32)` to `NTT_Y` alone removed every crash.

Neither defect writes memory. The crash is a deterministic denial of service in affected builds, hence Low.

Fix: Load four bytes in the sampler tail, and declare `NTT_Y` with `ALIGN(32)` or use unaligned loads.

### Reproducing

```sh
sh kex-07/reproduce_avx2_sampler_alignment.sh
```

The script checks the cited lines and requires the AddressSanitizer read in the four sampler sets, with an AVX2 NEV-AKE-C1 exchange as the clean control. It then builds all 9 sets with an x86 Clang. Every build with `NTT_Y` at 16 mod 32 must crash, aligned builds must agree, and `ALIGN(32)` copies must agree in all 9. It takes about 30 seconds.

## kex-07-5: The submitted NEV-AKE-C2 key distributions give a 2^-141.6 failure bound, not the published 2^-162

Severity: Medium
Status: Confirmed
Layer: Design
Affected: NEV-AKE-C2 and NEV-AKE-C2* as submitted (Table 2; the `PARAMS` 8 and 2 blocks of all 18 `params.h` copies, reference and AVX2)
Discovery: Moderate
Exploitation: None demonstrated; about 2^-61.6 failures are expected among 2^80 decryptions under one long-term key with the submitted distributions, and no failure-based key recovery is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #82](https://github.com/ngcc-dev/ngcc-harness/issues/82)

Table 2 (physical p. 28) assigns `(χf, χg) = (B1, T1/8)` to NEV-AKE-C2*, and the text on physical p. 27 gives NEV-AKE-C2 the same parameters, with a decryption-failure probability of 2^-162. Table 7 (physical p. 57) bases its failure-attack cost for NEV-AKE-C2 on `p* = 2^-173`. Every submitted `params.h` sets `ETA_F 1` and `ETA_G 8` in the `PARAMS` 8 (NEV-AKE-C2) and `PARAMS` 2 (NEV-AKE-C2*) blocks (`NEV-AKE-C2/params.h:23–24, 101–102`). Key generation draws `f′` and `g` from these selectors (`owpke.c:27,34,106,113`; `sample.c:843–879`). That applies to the long-term key (`ake.c:110`) and to the initiator's per-session key (`owkem.c:25,32`).

With this assignment, the union bound of §4.2, eqs. (3)–(6) (physical pp. 24–25), evaluated exactly for each sign vector, is 2^-141.55 for NEV-AKE-C2. For NEV-AKE-C2*, taking the compression error of `pack.c` as `r`, it is 2^-141.32. With `χf` and `χg` exchanged, the same computation gives 2^-163.10. As a control, NEV-AKE-C1 gives 2^-161.22, against a published 2^-160.

The rate stays below the 2^-128 target set on physical p. 27, so honest failures remain out of reach within 2^80 queries. Table 7's failure-attack cost was not recomputed for the submitted distributions.

Fix: Exchange the two selectors in the `PARAMS` 2 and 8 blocks and regenerate the C2 KATs, or restate the C2 rows of Tables 2 and 7 for `(B1, T1/8)`.

### Reproducing

```sh
python3 kex-07/reproduce_failure_rate.py
```

The script needs NumPy. It checks the selectors in all 18 `params.h` copies, the Makefile parameter numbers and the sampler mapping. It then evaluates the bound for NEV-AKE-C1 and for NEV-AKE-C2 with the selectors exchanged, as controls, and for NEV-AKE-C2 and NEV-AKE-C2* as submitted. It takes about 5 seconds.

## kex-07-6: AVX2 NEV-AKE-R3 multiplies unreduced ephemeral-KEM operands, so 16-bit lane sums wrap in about one honest session in 2,000

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AVX2 NEV-AKE-R3 (`PARAMS` 6, q = 1409, 32 slots per NTT lane); the reference implementation and the other eight sets are not affected by this input-addition overflow (for the distinct post-`poly_reduce` `mont_mul16`/`poly_mont_mul` overflow affecting both reference and AVX2 NEV-AKE-R3, see `kex-07-10`)
Discovery: Moderate
Exploitation: About one honest AVX2 session in 2,050 derives mismatched keys with every call reporting success; the trigger depends only on the public `pk~` or `ct~` or on the initiator's per-session `sk~`, so no long-term secret is involved
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-05
Original source: [GitHub issue #77](https://github.com/ngcc-dev/ngcc-harness/issues/77)

For `PARAM_N / NTT_DIM == 32`, the AVX2 `poly_mont_mul` (`poly.c:2393`, through `mont_mul16`, `mont_mul8` and `mont_mul4`) is a Karatsuba multiplication. Its all-sum path adds the 32 coefficients of one NTT lane with 16-bit additions. Unpacked coefficients lie in [0, 1408], so that sum can reach 45,056. When q = 1409, `owpke.c:146–148` and `:172–175` reduce the operands first, but `ow_kem_enc_internal` and `ow_kem_dec` do not (`owkem.c:49–57`, `:73–75`). Their operands are the initiator's ephemeral `pk~` (at the responder, `ake.c:167`), and the initiator's ephemeral `sk~` and the returned `ct~` (`ake.c:206`). A lane sum above 32,767 wraps, and 2^16 is not a multiple of q.

The builds used the Makefile flags under GCC 15.2; Clang 21, with `NTT_Y` aligned, gave identical keys. 157 of 322,000 honest AVX2 sessions derived different keys, with all calls succeeding. Each failing session had a lane sum above 32,767 in `pk~`, `ct~` or `sk~`, and one of 158 such sessions still agreed. Reference sessions never failed, and neither did AVX2 sessions with the `owpke.c` guards copied into `owkem.c`. Mixed reference/AVX2 pairs failed when the AVX2 party multiplied the overflowing operand.

The trigger is a public message or a key used for one session, so a failure reveals nothing about long-term secrets. An active attacker can force a mismatch through `pk~` or `ct~`, but modifying any message already does that. (A distinct `mont_mul16` / `poly_mont_mul` output-recombination overflow in `NEV-AKE-R3`, affecting both Reference and AVX2 long-term static-key `ow_pke_dec` even with `owpke.c`'s `poly_reduce` guards enabled, is recorded separately in `kex-07-10`.)

Fix: Copy the two `PARAM_Q == 1409 && PARAM_N / NTT_DIM == 32` guards from `owpke.c` into `owkem.c`.

### Reproducing

```sh
sh kex-07/reproduce_owkem_overflow.sh
NGCC_LONG=1 sh kex-07/reproduce_owkem_overflow.sh
```

The script checks the cited lines and builds the AVX2 tree, an AVX2 copy with the guards, and the reference. Three pinned sessions, one per operand, must fail only in the unmodified AVX2 build. In 10,000 sessions every AVX2 failure must have a lane sum above 32,767, with none in the controls. It takes about 45 seconds; the long run adds 56,000 sessions.

## kex-07-7: Pt2noise puts the parity block first, so a peer that follows Fig. 6 never completes a session with the submitted code

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All nine NEV-AKE parameter sets; reference implementation (one `sample.c`, identical in the nine trees), run for all nine; the AVX2 `sample.c` keeps the parity in block 0 (source)
Discovery: Trivial
Exploitation: None; a peer whose Pt2noise follows Section 4.1 fails every session with the submitted code in either role; the noise distribution is unchanged
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #231](https://github.com/ngcc-dev/ngcc-harness/issues/231)

Pt2noise parses the random string as `s_0, …, s_{2kη−2}`, sets `s_{2kη−1} = M ⊕ (⊕_i s_i)`, and uses column j of the resulting 2η × n bit array as the coins of coefficient `i·n/k + j` (§4.1 and Fig. 6, physical p. 22). The submitted `get_noisem_cbd*` write the KDF output to blocks 1 … 2kη−1 and the parity to block 0 (`sample.c:232–239` in `get_noisem_cbd1`, and likewise in the other nine samplers). `ake_pke_decrypt_verify` re-encrypts with `poly_get_noisem` (`owpke.c:137`; `:57` in the three `-c` sets) and compares (`ake.c:96–106`), on the responder side (`ake.c:169`) and on the initiator side (`ake.c:205`). Decoding reads only the XOR of each column, so decryption succeeds and the comparison fails.

With the KDF replaced by a buffer copy, we traced every bit of every block to its coefficient. Read in the storage order of Section 6.1, where sub-polynomial l sits at offset NTT_DIM·l (physical p. 28), code block b lands where Fig. 6 puts `s_b` at all nine sets, with one fixed bit order inside a block for all blocks, so each coefficient still draws its 2η coins from one column and the parity position is the only difference in the placement of the blocks. A copy of `sample.c` with the KDF output in blocks 0 … 2kη−2 and the parity last completed 50 of 50 sessions with itself and 0 of 50 with the submitted code, with either party as initiator, at every set. No security consequence follows.

Fix: In all ten samplers of the reference and AVX2 `sample.c`, write the KDF output first and the parity to the last block, then regenerate the KATs.

### Reproducing

```sh
sh kex-07/reproduce_pt2noise_parity.sh
NGCC_LONG=1 sh kex-07/reproduce_pt2noise_parity.sh
```

The script checks the ten samplers in the nine reference trees, runs the layout probe, and builds a session driver that links the submitted code and a parity-last copy. By default it runs NEV-AKE-C1-c, -R1 and -C3 with 20 sessions per pairing in about 9 seconds; `NGCC_LONG=1` runs all nine sets with 50 sessions.

## kex-07-8: Discarded `pseudoXOF` allocation failures let an active attacker impersonate either NEV-AKE role with chosen session key `G(m)`

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All 18 NEV-AKE trees (9 Reference and 9 AVX2); both initiator and responder impersonation occur under GCC -O3 (shipped Makefile flags) and -O2, and responder impersonation also occurs under Clang 21 -O2/-O3
Discovery: Moderate
Exploitation: When a fixed-size (47 to 11,077 B) allocation inside contest helper auxfunc.c:pseudoXOF fails during ake_hash_h, compiler stack-slot reuse between inlined ake_pke_decrypt_verify's rho=G(m') and uninitialized k_good lets an active attacker knowing only the victim's public key force either party to succeed with attacker-chosen session key G(m_att) (no prior session or stack priming needed); capped at Medium because every failing allocation is inside auxfunc.c
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; active public-key-only G(m) stack-slot impersonation across both roles and all 9 sets by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #341](https://github.com/ngcc-dev/ngcc-harness/issues/341)

In `symmetrics/hashkdf.c:58–119` (identical across all 18 Reference and AVX2 NEV-AKE trees), the `USE_ICCS` wrappers `kdf128`, `kdf256`, `kdf512`, `hash128`, `hash512` and `hash1024` are `void` functions that discard the status returned by the contest-supplied `pseudoXOF` and `pseudohash` helpers. Every NEV-AKE hash (`ake_hash_g`, `ake_hash_h`, `ake_hash_hi`, `ake_hash_hr` in `ake.c:21–94`) calls `KDF -> pseudoXOF`, which performs two fixed-size heap allocations in `symmetrics/auxfunc.c:486,493` (`cascade_msg_ct` and `K`) and returns `MEMORY_ALLOCATION_FAILED` (`-2`) without writing its output buffer when either fails. Across all 18 NEV-AKE trees, candidate-owned library code makes zero dynamic allocations; every failing allocation is exclusively inside contest `symmetrics/auxfunc.c` (with only `auxfunc.c`, contest `kat_test/drng.c`, `kat_test/KAT_KEX.c` and `speed_test/speed_print.c` calling `malloc`/`calloc`). In `ake.c:140–212`, both `ake_der_response` (`:140–175`) and `ake_der_init` (`:177–212`) declare an uninitialized stack array `uint8_t k_good[AKE_KEY_BYTES]`, invoke `static ake_pke_decrypt_verify` (`:96–106`), call `ake_hash_h(k_good, ...)`, copy `k_good` to the output key, and `cmov` with `k_bad` only when verification failed; `kat_test/KEX_AlgorithmInstance.c:59–194` unconditionally returns `1` from `kex_generate_pass2_msg_b` and `0` from `kex_derive_ss_a` and `kex_derive_ss_b`.

Because `ake_pke_decrypt_verify` (`ake.c:96–106`) is `static`, optimizing compilers inline it directly into both `ake_der_response` and `ake_der_init`. Inside the inlined call, `ake_pke_decrypt_verify` decrypts the peer ciphertext `c` to `m'`, computes `rho = G(m')` (`ake_hash_g(rho, m')`, of identical width `AKE_MSG_BYTES == AKE_KEY_BYTES`) on the stack, re-encrypts `m'` with `rho`, and checks `verify(c, cmp) == 0`. Immediately after `ake_pke_decrypt_verify` finishes, `rho`'s lifetime ends and `k_good`'s begins, so the compiler assigns `k_good` the exact stack slot that still holds `rho = G(m')`. An active attacker knowing only the victim's static public key `pk_v` can therefore choose any `m_att`, compute `rho_att = G(m_att)` and `c_att = ow_pke_enc_internal(m_att, pk_v, rho_att)`, and send a forged `M1 = (c_att, pk_tilde)` to responder B or a forged `M2 = (c_att, ct_tilde)` to initiator A. Decryption verification succeeds (`fail = 0`) with `G(m_att)` left in `k_good`'s slot; if either fixed-size allocation in `ake_hash_h`'s `pseudoXOF` fails (`cascade_msg_ct`: 2,339–11,077 B across the 9 parameter sets; `K`: 47–95 B), `k_good` is never overwritten and the victim completes the exchange with the attacker-chosen session key `G(m_att)`—requiring no prior session, no shared process state and no stack priming.

In separate standalone verification runs under GCC `-O3 -march=native -fomit-frame-pointer` (the shipped Makefile flags, plus `-Wno-incompatible-pointer-types -mavx2 ...` for AVX2) with `-Wl,--wrap=malloc` failing either `cascade_msg_ct` or `K` inside `ake_hash_h` alone, all 9/9 Reference sets (`NEV-AKE-{C1-c,C2-c,C3-c,R1,R2,R3,C1,C2,C3}`) and AVX2 `NEV-AKE-R2` confirmed both active attacks with zero prior session or stack spray: initiator impersonation against responder B returned `rc=1` from `kex_generate_pass2_msg_b` and `rc=0` from `kex_derive_ss_b` with `ssb == G(m_j)` (`imp_B = 1`), and responder impersonation against initiator A returned `rc=0` from `kex_derive_ss_a` with `ssa == G(m_i)` (`imp_A = 1`). In those same standalone checks on Reference `NEV-AKE-R2`, GCC `-O2` reproduced both (`imp_A = 1, imp_B = 1`); Clang 21 `-O2` and `-O3` still reproduced responder-side impersonation on both allocations (`imp_B = 1`) while `kex_derive_ss_a` fell back to the previous session key or stack residue (`imp_A = 0, prev = 1`); GCC `-O0` and `-O1` did not alias the two slots (`imp_A = 0, imp_B = 0`). Unfaulted controls on every build completed honest sessions cleanly and derived keys distinct from `G(m_att)` on forged messages. As a secondary path from the same ignored `KDF` status, in `owkem.c:48–51` on sets with `ETA_R == ETA_E` (`NEV-AKE-R1`, `NEV-AKE-R2`), a `pseudoXOF` allocation failure during `poly_sample_m` leaves the stack buffer just filled by `poly_sample_r` intact, forcing `m == r`, `ct_tilde = (h + 1) * r` and `kt = poly_extract(r)` (verified in a separate check on Reference `NEV-AKE-R2`).

Here any active attacker knowing only the victim's public key can choose and compute the victim's accepted session key `G(m_att)` for either role. Because every failing allocation is a fixed-size buffer inside the contest provisional helper `symmetrics/auxfunc.c` (with zero candidate-owned dynamic allocations across all 18 trees), severity is capped at **Medium** per the ignored-allocation-failure policy (Q2), matching `kex-03-16`.

Fix: Propagate `pseudoXOF` and `pseudohash` return codes through `symmetrics/hashkdf.c` (`kdf*`, `hash*`) into `ake.c` (`ake_hash_*`, `ake_pke_decrypt_verify`, `ake_init`, `ake_der_response`, `ake_der_init`), `owpke.c`, `owkem.c` and `sample.c`; zeroize `rho`, `k_good`, `k_bad` and key buffers on failure, and return a negative error code from the `kat_test/KEX_AlgorithmInstance.c` wrappers (or replace the allocating `auxfunc.c` wrappers with allocation-free SM3 helpers).

### Reproducing

```sh
sh kex-07/reproduce_ake_hashkdf_oom.sh
```

The public witness checks `hashkdf.c`, `auxfunc.c`, `ake.c` and `KEX_AlgorithmInstance.c` across all 18 NEV-AKE trees, then builds and runs three Reference sets (`NEV-AKE-R1`, `NEV-AKE-R2`, `NEV-AKE-C3`) plus AVX2 `NEV-AKE-R2` at shipped `-O3` flags in a temporary directory with `-Wl,--wrap=malloc` (the remaining six Reference sets, the Clang 21 / GCC `-O0`..`-O2` matrix, and the secondary `owkem.c` check were run separately). For each built set, failing either `ake_hash_h` allocation (`cascade_msg_ct` or `K`) in fresh processes with zero stack spray must confirm both public-key-only initiator impersonation (`ssb == G(mj), rc=1`) and responder impersonation (`ssa == G(mi), rc=0`) against unfaulted controls. It takes about 5 seconds.

## kex-07-9: `poly_tomsg()` centers at `floor(q/2)` and compares `< q` instead of Section 4.1's `(q+1)/2` and `< q-1`, flipping both decoding boundaries

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eighteen submitted NEV-AKE trees ({Reference,Optimized}_Implementation × NEV-AKE-{C1,C1-c,R1,C2,C2-c,R2,C3,C3-c,R3}), across q = 769 and q = 1409; standalone NEV is filed separately as kem-25-11
Discovery: Trivial
Exploitation: No mismatches were observed in 50 honest decryptions per build (0/900 across all 18 builds; any honest tail shift sits in the boundary region where the spec's own noise model places DFR at 2^-133..2^-163, without computing the exact real joint-distribution shift), but pack.c contradicts both Section 4.1 Noise2Pt and the code's own poly_add_vinv center (q+1)/2 on both decoding boundaries (0→1 and 1→0 on non-uniform 4-tuples), causing exact 0.3248% (q=769) and 0.1774% (q=1409) per-bit disagreement — i.e., 20.3%–81.1% disagreement on uniform/malformed ciphertexts directly observable in ow_pke_dec and non-FO ow_kem_dec
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in kex-07/pseudocode.md; upper-boundary 1→0 mismatch discovery, exact q^4 combinatorics across q=769/1409 and all-18-tree verification); independently reported on NEV-AKE-C1 by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #377](https://github.com/ngcc-dev/ngcc-harness/issues/377)

In `kex-07-spec.pdf`, Section 4.1 defines `Noise2Pt(w)` (printed p. 19 / physical p. 22; Lemma 3, printed pp. 19–20 / physical pp. 22–23; Masked `Noise2Pt`, printed p. 58 / physical p. 61) for `k = 4` by centering each coefficient at `(q+1)/2` modulo `±q`, `w̃_i = (w_i - (q+1)/2) mod± q`, accumulating `t_j = Σ_{i ≡ j mod n/4} |w̃_i|`, and outputting `1` iff `t_j < k(q-1)/4 = q - 1`. The code's own `poly_add_vinv` uses `(PARAM_Q + 1) / 2` across all 18 trees (Reference `poly.c:1209–1215`, AVX2 `poly.c:116–122`), confirming `(q+1)/2` is the `Pt2noise(1)` center. By contrast, `pack.c` across all 18 submitted NEV-AKE trees (`q = 769` with `NTT_DIM = 128` for `C1..C3-c`; `q = 1409` with `NTT_DIM = 64` for `R1..R3`) centers at `floor(q/2) = (q-1)/2` and tests `t < q`: Reference `pack.c:362` (`r = r - PARAM_Q / 2;` in `flipabs`) and `:383`/`:410` (`t - PARAM_Q`), and AVX2 `pack.c:39,86` (`NTT_DIM == 64`, `hfq = _mm256_set1_epi16(PARAM_Q / 2)` and `_mm256_sub_epi16(u, q16x)`) and `:101,122–123` (`NTT_DIM == 128`). This constant discrepancy was first noted qualitatively in `kex-07/pseudocode.md`.

Relative to `|(w - (q+1)/2) mod± q|`, `|caddq(w) - (q-1)/2|` shifts the per-coefficient distance by `-1` on `w ∈ [1, (q-1)/2]`, `0` on `w = 0`, and `+1` on `w ∈ [(q+1)/2, q-1]`, while the decision threshold increases from `q - 1` to `q`. The two offsets do not cancel and flip both decoding boundaries. On uniform 4-tuples `(w, w, w, w)` with `w ∈ [0, q-1]`, `2/q` inputs flip `0→1` (`Spec = 0, Code = 1`) at `{(q-1)/4, (q+3)/4}` = `{192, 193}` (`q = 769`: `t_spec = 772, 768 ≥ 768` vs `t_code = 768, 764 < 769`) and `{352, 353}` (`q = 1409`: `t_spec = 1412, 1408 ≥ 1408` vs `t_code = 1408, 1404 < 1409`), plus 2 negative pre-`caddq` values in `[-q, -1]` (`{-577, -576}` and `{-1057, -1056}`). On non-uniform 4-tuples, the upper boundary flips in the opposite direction (`Spec = 1, Code = 0`, missed by uniform sweeps in #377): `((3q-3)/4, (3q-3)/4, (3q-3)/4, (3q+1)/4)` = `(576, 576, 576, 577)` (`q = 769`: `t_spec = 765 < 768 → 1` vs `t_code = 769 ≥ 769 → 0`) and `(1056, 1056, 1056, 1057)` (`q = 1409`: `t_spec = 1405 < 1408 → 1` vs `t_code = 1409 ≥ 1409 → 0`). Exact combinatorics over all `q^4` 4-tuples yield: for `q = 769`, `1,135,997,192 / 349,707,832,321 = 0.3248%` per bit (`871,166,088` = `0.2491%` `0→1`, `264,831,104` = `0.0757%` `1→0`), i.e., `34.06% / 56.52% / 81.10%` per uniform ciphertext for `n = 512 / 1024 / 2048`; for `q = 1409`, `6,990,161,032 / 3,941,340,648,961 = 0.1774%` per bit (`5,359,914,568` = `0.1360%` `0→1`, `1,630,246,464` = `0.0414%` `1→0`), i.e., `20.33% / 36.52% / 59.70%`.

Reference and AVX2 matched bit-for-bit across all 18 compiled NEV-AKE trees. In every build, `50/50` honest `ow_pke_dec` decryptions agreed `100%` with Section 4.1. On 1,000 deterministic random canonical ciphertexts per set, `ow_pke_dec` disagreed on `332` (`C1`), `333` (`C1-c`), `557` (`C2`), `556` (`C2-c`), `813` (`C3`) and `820` (`C3-c`) at `q = 769`, and on `191 / 346 / 592` (`R1 / R2 / R3`) at `q = 1409`; non-FO `ow_kem_dec` (which calls `poly_tomsg` directly with no re-encryption check) disagreed on `355 / 562 / 790` (`q = 769`) and `194 / 382 / 584` (`q = 1409`), with both `0→1` and `1→0` bit flips in every build (in the representative witness: `NEV-AKE-C1` `ow_pke_dec` `332/1000` with `301` `0→1` and `91` `1→0`, `ow_kem_dec` `355/1000` with `327` `0→1` and `106` `1→0`; `NEV-AKE-R1` `ow_pke_dec` `191/1000` with `150` `0→1` and `59` `1→0`, `ow_kem_dec` `194/1000` with `160` `0→1` and `56` `1→0`). In our 50 honest trials per build (`0/900` mismatches across all 18 builds), no honest-session disagreement was observed; shifting the four-term decoding threshold by at most `±4` out of `q - 1 ∈ {768, 1408}` affects only boundary noise tuples (where the specification's own noise model places honest failure rates at `2^-133..2^-163`, though we did not compute the exact joint-distribution tail shift). Patched Reference and AVX2 `pack.c` controls matched Section 4.1 with `0` diffs across all uniform, upper-boundary, `w = 0` wrap-around, honest, and random-ciphertext checks.

Fix: Center `flipabs` and AVX2 `poly_tomsg` at `(PARAM_Q + 1) / 2` modulo `±q` (for example, `caddq(caddq(x) - 1) - PARAM_Q / 2` so `w = 0` wraps to `(q - 1) / 2` rather than `(q + 1) / 2`) and compare the four-term sum against `PARAM_Q - 1`, matching Section 4.1 and `poly_add_vinv`.

### Reproducing

```sh
sh kex-07/reproduce_poly_tomsg_boundary.sh
```

The witness verifies `pack.c` and `poly.c` across all 18 NEV-AKE trees, recomputes the exact `q^4` combinatorics for `q = 769` and `q = 1409`, and compiles submitted and patched Reference and AVX2 builds of `NEV-AKE-C1` (`q = 769`) and `NEV-AKE-R1` (`q = 1409`) in a temporary directory. It confirms exact `2/q` positive and `2` negative uniform mismatches, the upper-boundary `1→0` witnesses `(576, 576, 576, 577)` and `(1056, 1056, 1056, 1057)`, `50/50` honest control matches, 1,000-random-ciphertext mismatches in both `ow_pke_dec` and `ow_kem_dec` with both `0→1` and `1→0` flips, and `0` diffs on the patched Section 4.1 controls. It takes about 5 seconds.

## kex-07-10: NEV-AKE-R3 static-key multiplication overflows `int16_t` in `mont_mul16` and `poly_mont_mul` even on post-`poly_reduce` inputs

Severity: Medium
Status: Proof gap
Layer: Implementation
Affected: NEV-AKE-R3 (`PARAMS` 6, n = 2048, q = 1409, NTT_DIM = 64, K = 32); both submitted Reference and AVX2 implementations; standalone NEV-R3 is filed as kem-25-13
Discovery: Moderate
Exploitation: Deterministic `int16_t` wrap even on centered post-`poly_reduce` `[-704, 704]` inputs (`val = 180 -> -34,109`) and on a real reduced static secret key `f` paired with coordinate-searched `v` in both Reference and AVX2, causing `128/128` responder-side and `128/128` initiator-side honest AKE session key mismatches on injected single-slot static-key `ow_pke_dec` wraps; `0` natural wraps were observed in finite random sweeps; under a calibrated independent-slot sub-Gaussian saddlepoint model (`p_64 ≈ 2^-38.9` per block, `~2^-37.9` combined; `~2^-38.3` on unreduced Reference `[0, 1408]`), the modeled rate would exceed Table 2's `2^-147` and `< 2^-128` / `2^80`-query claims and render Theorems 6–7 vacuous, though no honest-distribution lower bound is proved and no static-key recovery is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (sibling NEV-AKE-R3 verification during audit)
Date: 2026-12-26
Original source: [GitHub issue #427](https://github.com/ngcc-dev/ngcc-harness/issues/427)

Both submitted `NEV-AKE-R3` (`PARAMS == 6`, `n = 2048`, `q = 1409`, `NTT_DIM = 64`, `K = 32`) trees — `Implementations and Test_Vectors/Implementations/Reference_Implementation/NEV-AKE-R3/poly.c` and `Optimized_Implementation/avx2/NEV-AKE-R3/poly.c` — are byte-for-byte identical to standalone `kem-25` `NEV-R3` (`kem-25-13`) across all of `mont_mul4`, `mont_mul8`, zero-Barrett `mont_mul16` (Ref `:375–396`, AVX2 `:650–700`), and the `#elif PARAM_N/NTT_DIM == 32` `poly_mont_mul` branch (Ref `:1079–1110`, AVX2 `:2393–2468`), differing only by appending `poly_extract` at the end of the file. In `NEV-AKE-R3`, `ake_pke_decrypt_verify` (`ake.c:96–106`) calls `ow_pke_dec` under each party's long-term static secret key in both `ake_der_response` (`ake.c:169`, decrypting `cj` under `skj_pke`) and `ake_der_init` (`ake.c:205`, decrypting `ci` under `ski_pke`). Whereas `kex-07-6` covered only the `~1/2,050` unreduced input-addition lane overflow in AVX2 ephemeral `owkem.c` and assumed that the Reference implementation and the `poly_reduce`-guarded AVX2 `owpke.c` path (`owpke.c:146–148,172–175`) were unaffected, the zero-Barrett `mont_mul16` -> `poly_mont_mul` recombination sums `117` unreduced signed Montgomery products in `int16_t` at `r[27]` (`i = 11`) and `r[3]` (`i = 19`) and wraps even when both operands are already centered in `[-704, 704]` by `poly_reduce`, affecting both Reference and AVX2 on long-term static-key `ow_pke_dec` (Reference `owpke.c:164` additionally omits the `poly_reduce` guards).

Compiled with the shipped Makefile `-O3` flags (`-DPARAMS=6 -DUSE_ICCS`) in both `kex-07` Reference and AVX2, clean controls (`val = 1`) gave `0/2048` mismatches against an exact `int32_t` ring product and `20/20` honest full AKE sessions (`ake_party_keygen` / `ake_init` / `ake_der_response` / `ake_der_init`) derived identical session keys (`K == K'`). On canonical post-`poly_reduce` inputs `a[i*64] = b[i*64] = 180` (unchanged by `poly_reduce`, strictly inside `[-704, 704]`), both `kex-07` Reference and AVX2 wrapped identically at `blk = 27` (exact pre-twist sum `-34,109` wrapping to `+31,427`, giving `raw = 31957`, `mod q = 959` vs exact `237`, `delta = 722 = 65536 mod 1409`) and `blk = 3` (`raw = -5928`, `mod q = 1117` vs exact `45`, `delta = 1072 = -337 mod 1409`). On an actual `ake_party_keygen` long-term static secret key `f` after `poly_reduce(&f)` (`[-704, 704]`), coordinate search over canonical `v` strictly inside `[-704, 704]` found an uninjected arithmetic wrap in unmodified `poly_mont_mul(&r, &f, &v)` identically in both Reference and AVX2 (exact `-33,612 -> +31,733` at `blk = 27`, `delta = 722`, in the witness below). Injecting a single `±65536` (`±722 mod 1409`) wrap once at block 27 inside static-key `ow_pke_dec` (leaving re-encryption and `owkem.c` untouched) across all `64` NTT slots × `2` signs caused `128/128` responder-side (`ake_der_response`) and `128/128` initiator-side (`ake_der_init`) honest AKE sessions to fail verification (`fail_j = 1` / `fail_i = 1`, switching to the implicit-rejection key `k_bad`) and derive mismatched session keys (`K != K'`) in both Reference and AVX2.

No natural static-key wrap was observed in finite random sweeps (consistent with the modeled rate). Because `poly_mont_mul` and the `ow_pke_dec` distributions are identical to `kem-25-13`, the same calibrated `K = 117` sub-Gaussian Daniels saddlepoint model (independent-slot assumption, effective uniform half-width `a ≈ 708`) gives a modeled honest static-key `ow_pke_dec` wrap rate of `p_64 ≈ 2^-38.9` per block (`~2^-37.9` combined across `r[27]` and `r[3]`) on reduced `[-704, 704]` inputs (and `~2^-38.3` combined on unreduced Reference `[0, 1408]` inputs). Conditional on that independent-slot model applying to the honest joint distribution, the resulting failure rate would exceed `kex-07-spec.pdf` §5's `< 2^-128` / `2^80`-query-infeasibility target (physical p. 27) by ~42 bits and Table 2's claimed `Dec. Failure = 2^-147` for `NEV-AKE-R3` (physical p. 28) by ~109 bits, which would make the `δ_P` terms in the CK+ security proofs of Theorems 6 and 7 (`+ 12 S^2 N^2 (q_G + 1) · δ_P` in the ROM and `+ 96 S^2 N^2 (q_G + 3) · δ_P` in the QROM, physical pp. 45–46) vacuous well below `2^80` queries. As in `kem-25-13`, adding `poly_reduce` guards or applying `kem-25-8`'s `mont_mul4` block-3 fix alone does not bound all `mont_mul16` recombination sums. Because no natural wrap was observed in finite random sweeps, the real static-key example required coordinate search over `v`, the session-mismatch tests injected single-slot wraps, no honest-distribution tail lower bound is proved, and no static-key recovery is demonstrated, this is rated Medium / Proof gap.

Fix: Barrett-reduce block 3 of `mont_mul4` and `mont_double_mul4` AND Barrett-reduce the outputs of `mont_mul16` (along with the `K = 32` `poly_mont_mul` intermediate differences) — or widen the Karatsuba recombination accumulators to `int32_t` before final Barrett reduction — in both Reference and AVX2 `NEV-AKE-R3` `poly.c` (verified with `0` mismatches on `val = 180` and the real static-key witness in the patched Reference control).

### Reproducing

```sh
sh kex-07/reproduce_nevaker3_mont_mul_overflow.sh
```

The witness checks both `kex-07` `NEV-AKE-R3` trees in source, then compiles Reference, AVX2 (when supported by the host CPU), and a full Barrett-reduced Reference control directly from `kex-07/Implementations and Test_Vectors/Implementations/` in a temporary directory. It confirms the `val = 1` control (`0` mismatches), `20/20` honest full AKE sessions, the deterministic post-`poly_reduce` `val = 180` wrap at blocks `3` and `27` (`-34,109`, `deltas = 1072, 722`), an uninjected arithmetic wrap on a real reduced static secret key `f` with coordinate-searched `v` in both Reference and AVX2 (`0` mismatches on the full-Barrett control), `128/128` responder-side and `128/128` initiator-side AKE session key mismatches on injected single-slot static-key `ow_pke_dec` wraps, and the calibrated `K = 117` sub-Gaussian saddlepoint model. It takes about 6 seconds.

## kex-07-11: NEV-AKE-R3 static-key Karatsuba int16_t overflow causes natural decapsulation errors and reduced-threshold single-lane NTT recovery; a public AKE reaction oracle remains unvalidated

Severity: High
Status: Lead
Layer: Implementation
Affected: NEV-AKE-R3 (PARAMS 6, n = 2048, q = 1409, NTT_DIM = 64, K = 32), both submitted Reference and AVX2 implementations; NEV-AKE-R1, NEV-AKE-R2, and the six q = 769 C1..C3-c sets are not affected (standalone sibling NEV-R3 shares the same poly_mont_mul overflow and NTT-domain secret key in kem-25-13)
Discovery: Non-trivial
Exploitation: Natural uninjected wraps were executed on genuine Reference and AVX2 static keys and changed decapsulation output relative to exact wide arithmetic; blinded 32/32 single-lane NTT recovery was executed at reduced white-box threshold T = 15,500. No natural-wrap public AKE reaction oracle, full-threshold multi-lane recovery, or validated end-to-end attack cost is demonstrated
Credit: Freeman Slaughter <fslaughter@usf.edu>; AVX2/R1/R2 scope correction and reduced-threshold audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31
Original source: Direct email (maintainer-approved exception 2026-12-31): Freeman Slaughter; cover 2026-12-31; individual report 2026-12-30

Reported directly to the evaluation team by Freeman Slaughter (cover dated 2026-12-31; individual report dated 2026-12-30), building on the `mont_mul16` / `poly_mont_mul` `int16_t` overflow documented in `kex-07-10`. Because `kex-07-spec.pdf` §4.2 and Algorithms 20–24 (physical pp. 23, 37–38) specify exact ring multiplication in `R_q` (`Dec. Failure = 2^-147`, Table 2, physical p. 28), this is a `Layer: Implementation` defect in `poly.c`. Two scope points are verified: (1) **both submitted Reference and AVX2 `NEV-AKE-R3` implementations are affected** — AVX2's `poly_reduce` guards do not prevent the 117-term recombination wrap, and Reference's shipped C99 flags evaluate the promoted sums before narrowing back to `int16_t` without `-fwrapv`; and (2) **`NEV-AKE-R1` (`K = 8`) and `NEV-AKE-R2` (`K = 16`) do not enter the affected `mont_mul16` branch**, with the R2 `L = 36` hot-store model having zero tail at 32,768.

The repaired witness establishes the following directly:

- **Scoped exact tail model:** Exact rational `L = 117` Irwin–Hall integration gives `2^-45.291289` per audited hot store. An explicit model of 64 lanes × two audited stores (`C3` and `B27`) gives `2^-38.291289` per decryption; two such decryptions in a two-pass session give `2^-37.291289` per session. These are model outputs under the stated store selection and independence assumptions, not measured full-scheme rates; other stores and operand-sharing dependence are not bounded by this witness.
- **Natural wrap and exact-decoding control:** Coordinate search on genuine static keys produces uninjected wraps with `|acc| = 49,536` (Reference) and `47,424` (AVX2). Replaying the selected lane against 200 fresh honest static keys gives `0 / 200` wraps. On the same naturally wrapping ciphertext, shipped `ow_pke_dec` differs from exact wide outer-product decoding in **2 message bytes** in both shipped builds; the full-Barrett Reference control has **0** differing bytes. Twenty honest full-AKE runs complete with matching session keys in each build.
- **Reduced-threshold recovery:** Because `owpke.c:124` serializes the static secret key directly in NTT domain, recovering 32 coefficients in one lane requires no lattice step. Strictly blinded recovery at white-box reduced threshold **`T = 15,500`** recovers **`32 / 32`** coefficients, with `24 / 24` overlap agreement and `0 / 32` on the unthresholded control. These observations do not themselves overflow `int16_t` or exercise a public AKE oracle.

The earlier AKE loop flipped an arbitrary `M1` byte and did not use its naturally wrapping ciphertext. Replacing that byte string with an arbitrary wrapping ciphertext would not fix the causal gap: `ake_pke_decrypt_verify` re-encrypts the decoded message and can reject the ciphertext independently of overflow. The repaired witness therefore compares natural decapsulation against exact arithmetic and retains only an honest-AKE control; it **does not claim a natural-wrap public session-key mismatch oracle**.

This is **High / Lead / Implementation**, not Critical on the current evidence. A full-scale attack still requires a genuine public observation channel, full-`T = 32,768` harvesting, multi-lane sign/store disambiguation, and validation of the diluted recovery cost. For scale only, if the separate extrapolated `G_crit = 2^21.6` assumption is imposed, the explicit 128-store model gives approximately `2^59.89` decryptions, or `2^58.89` two-decryption sessions; that conditional illustration is not a reproduced attack cost and is not used to support a Critical rating.

Fix: Apply `poly_reduce` before `poly_mont_mul` in Reference `owpke.c:142,164` (matching AVX2 `owpke.c:146–148,172–175`), Barrett-reduce block 3 in `mont_mul4` and `mont_double_mul4`, and Barrett-reduce the `15` recombination outputs of `mont_mul16` (or widen `mont_mul16` / `poly_mont_mul` recombination accumulators to `int32_t` before final Barrett reduction) in both Reference and AVX2 `NEV-AKE-R3` `poly.c`.

### Reproducing

```sh
sh kex-07/reproduce_nevaker3_reaction_recovery_lead.sh
```

The self-contained witness audits Reference and AVX2 `NEV-AKE-R3` (plus R1/R2 controls), recomputes the exact per-store tail and explicit 128/256-store models, compiles unmodified Reference and AVX2 plus a full-Barrett Reference control, and verifies the natural-wrap/exact-decoding results above, `0 / 200` fresh-key replays, `20 / 20` honest AKE controls, and blinded `32 / 32` recovery at `T = 15,500`. It prints any full-scale cost only as a conditional model and does not insert an arbitrary wrapping ciphertext into AKE or claim a public reaction oracle.
