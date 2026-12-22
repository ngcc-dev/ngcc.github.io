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
Affected: AVX2 NEV-AKE-R3 (`PARAMS` 6, q = 1409, 32 slots per NTT lane); the reference implementation and the other eight sets are not affected
Discovery: Moderate
Exploitation: About one honest AVX2 session in 2,050 derives mismatched keys with every call reporting success; the trigger depends only on the public `pk~` or `ct~` or on the initiator's per-session `sk~`, so no long-term secret is involved
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-05
Original source: [GitHub issue #77](https://github.com/ngcc-dev/ngcc-harness/issues/77)

For `PARAM_N / NTT_DIM == 32`, the AVX2 `poly_mont_mul` (`poly.c:2393`, through `mont_mul16`, `mont_mul8` and `mont_mul4`) is a Karatsuba multiplication. Its all-sum path adds the 32 coefficients of one NTT lane with 16-bit additions. Unpacked coefficients lie in [0, 1408], so that sum can reach 45,056. When q = 1409, `owpke.c:146–148` and `:172–175` reduce the operands first, but `ow_kem_enc_internal` and `ow_kem_dec` do not (`owkem.c:49–57`, `:73–75`). Their operands are the initiator's ephemeral `pk~` (at the responder, `ake.c:167`), and the initiator's ephemeral `sk~` and the returned `ct~` (`ake.c:206`). A lane sum above 32,767 wraps, and 2^16 is not a multiple of q.

The builds used the Makefile flags under GCC 15.2; Clang 21, with `NTT_Y` aligned, gave identical keys. 157 of 322,000 honest AVX2 sessions derived different keys, with all calls succeeding. Each failing session had a lane sum above 32,767 in `pk~`, `ct~` or `sk~`, and one of 158 such sessions still agreed. Reference sessions never failed, and neither did AVX2 sessions with the `owpke.c` guards copied into `owkem.c`. Mixed reference/AVX2 pairs failed when the AVX2 party multiplied the overflowing operand.

The trigger is a public message or a key used for one session, so a failure reveals nothing about long-term secrets. An active attacker can force a mismatch through `pk~` or `ct~`, but modifying any message already does that.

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
