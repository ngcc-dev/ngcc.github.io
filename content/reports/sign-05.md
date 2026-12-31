<!-- synchronized report: sign-05/report.md -->
Candidate: Chinith
Family: Symmetric-key (VOLE-in-the-head) signature
Archive: [Chinith.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Chinith.zip) (SHA-256: `4d31ba3fe8718f59901b7efdf01b4179912ef8e04f58b4b6dbba84186f002283`)

## sign-05-1: The final Fiat–Shamir challenge omits ã0, allowing public-key-only universal forgery

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All 14 SM4th, uBlockith and Vistrutith parameter sets, reference and optimized implementations
Discovery: Moderate
Exploitation: No signing queries or secret information; one ordinary signing computation (0.01–6 s) per forged message
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-25
Original source: [Feussner's pqc-forum post and attached analysis](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/_WrUbtphjHw/m/fHXYK5hJBAAJ)
Follow-up source: [Chinith team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MJ6BBVT2VGSSN4YD45HOK4X7BPDDZ6UX/)

The submission claims EUF-CMA security (§9.1.5–9.1.6), which is trivially violated: anyone can sign any message under any public key.

The specification binds the QuickSilver constant term into the final challenge, `chall3 ← H32(chall2 ∥ ã0 ∥ ã1 ∥ … ∥ ãd−1 ∥ ctr)` (SM4th.Sign line 24, physical PDF page 60; uBlockith line 23, page 71; Vistrutith line 19, page 92). The verifier reconstructs ã0 from the public key and the committed witness and recomputes that hash (SM4th.Verify lines 19–21, page 63). ã0 is the only value that depends on whether the committed witness satisfies the public one-way-function relation.

The implementations never hash ã0. `hash_challenge_3_init` absorbs `chall_2` and then `deg − 1` field elements starting at the signature's ã1 (`sm4th_d3_128f_loose/sig_impl.c:104-113`). The signer computes `a0_tilde` and frees it unused (`:440-458,516`). The verifier also computes it (`:652-658`), hashes only ã1…ãd−1 (`:670-671`), compares `chall_3` (`:675`), and frees `a0_tilde` (`:679`). uBlockith (`utils_ublock/sig_impl_ublock.c:203`) and Vistrutith (`utils_vistrutah/sig_impl_vistrutith.c:205`) do the same, as do all optimized copies. A forger therefore runs the ordinary signer with the victim's public key and a false witness, for example the extended witness of an all-zero key. All remaining commitment, consistency and grinding checks are honestly satisfied. Signer and verifier share the defect, so self-generated KATs pass.

### Follow-up Analysis

The Chinith team confirms that every implementation must bind `a_tilde_0` through `a_tilde_(d-1)` and describes the omission as an implementation oversight. The same response lists three additional specification corrections concerning the `d=2`/`d=3`, EM/non-EM, and degree-lifting formulas; those errata are not separately classified here.

### Proposed fixes

The team's response proposes including every coefficient `a_tilde_0, ..., a_tilde_(d-1)` in both signing and verification. This section records the proposal without evaluating it.

The [Chinith team's 2026-11-02 announcement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TTYYGAPMWVQY6NPTZPUJKY6MOJERAWW3/) links its [version 0.0.2 specification and implementations](https://github.com/AntCPLab/Chinith/tree/main/0.0.2) and says they address the reported issues. This revision has not been evaluated here; the finding concerns the archived submission.

### Reproducing

```sh
make -C sign-05 exploit
for b in sign-05/bin/reproduce_forgery_*; do "$b"; done
```

For each parameter set, the witness generates a victim key pair with `sig_keygen` and wipes the secret key. It checks that the all-zero OWF key is not a preimage of the public key, then signs with that key's witness while claiming the victim's OWF output. The public `sig_verify` accepts the forged signature, and a one-bit message change is rejected. Each set prints `ATTACK sign-05-1 <set> CONFIRMED`; all 14 were confirmed.

## sign-05-2: Signing indexes lookup tables with the secret key

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All 14 SM4th, uBlockith and Vistrutith parameter sets, reference and optimized implementations as built by default
Discovery: Trivial
Exploitation: Local cache observer; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-27

Key generation evaluates the one-way function on the secret key (`sm4th_d3_128f_loose/sm4th_d3_128f_loose.c:43`). Every signature re-derives its output and the extended witness from the secret key again (`:64,72`). The submitted Makefiles select table S-boxes (`sm4th_d3_128f_loose/Makefile:4`, `vistrutith_d3_512f/Makefile:4`, and `USE_SBOX_TABLE ?= 1` in the optimized trees). SM4th therefore reads the 256-byte `SM4_S` table at key-dependent round words (`utils_sm4/sm4_sbox.c:42-45`, `utils_sm4/sm4_core.c:208-216`). uBlockith reads eight 2-KiB T-tables in its middle rounds (`utils_ublock/ublock_core.c:61-62,137`); its comments acknowledge the Flush+Reload risk and harden only the first and last rounds. Vistrutith reads AES T-tables (`utils_vistrutah/vistrutah.c:37,105-134`). A co-resident cache observer can therefore see secret-key-dependent addresses on each signature. No key recovery is demonstrated.

Constant-time fix (easy, hence Low): the submission already contains table-free code. Building without `SM4_SBOX_TABLE` computes the SM4 S-box as an affine map, inversion by fixed exponentiation with masked multiplication, and another affine map (`utils_sm4/sm4_sbox.c:47-126`, `fields.c:253-286`). Vistrutith has a computed S-box path when `SBOX_TABLE` is undefined (`vistrutah.c:187`). Faster constant-time options are AES instructions between two `pshufb` affine transforms for SM4, AES instructions for Vistrutah, and a 16-entry in-register `pshufb` lookup for uBlock's 4-bit S-box.

### Reproducing

Inspect the cited build flags and table reads in any reference variant; the lookup indices are round words derived from the secret one-way-function key.

## sign-05-3: The specified opening-rejection retry cannot make progress

Severity: Low
Status: Confirmed
Layer: Design
Affected: SM4th, uBlockith, and Vistrutith signing pseudocode; concrete witness for SM4th-d3-128s-lo
Discovery: Moderate
Exploitation: A reachable challenge makes the specified signer loop forever; no efficient attacker trigger or implementation impact shown
Credit: changke
Date: 2026-09-30
Original source: [changke's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AGYNQF4QEWLJTPFESMNWASPA2BN6M7GL/)
Follow-up source: [Chinith team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6V7CWIE6JHSUTRBQK4U6BHNHEFAME76E/)

The three signing algorithms increment `ctr` only when `chall3` fails the trailing-zero grinding condition. If that condition passes but `BAVC.Open` returns bottom because the opening exceeds `Topen`, the loop repeats with the same counter and otherwise unchanged hash input. It therefore derives the same challenge and rejects the same opening forever (SM4th.Sign lines 23–31, physical PDF page 60; uBlockith.Sign lines 22–30, page 71; Vistrutith.Sign lines 18–26, page 92).

The rejection branch is reachable. For SM4th-d3-128s-lo, the valid indices `(0,100,...,1000)` map to eleven leaf positions whose root-path union contains 135 nodes. The specified opening uses `135-2·11+1=114` sibling seeds, exceeding `Topen=102`. The tuple fits the 121 index bits and can be followed by the required seven zero grinding bits. This proves a specification-level non-progress case, not a practical chosen-message denial of service: no transcript producing that tuple was searched, and the inspected implementation advances the counter after a rejected batch.

### Follow-up Analysis

The Chinith team confirms that the counter must advance after either grinding rejection or opening rejection. Its response also corrects the stated one-trial probability from `2^-wgrind` to `2^-wgrind·alpha`, where `alpha` is the probability that `BAVC.Open` accepts.

### Proposed fixes

The team's response proposes breaking only after both the grinding test and `BAVC.Open` succeed, returning failure if the 32-bit counter is exhausted, and otherwise incrementing the counter before retrying. This records the proposal without evaluating it.

### Reproducing

```sh
python3 sign-05/reproduce_open_retry.py
```

The witness recomputes every leaf position, the path-union size, and the opening-size rejection. Inspect the cited signing algorithms for the unchanged-counter retry.

## sign-05-4: uBlockith-EM witness misalignment reduces the specified relation to a two-round fixed point

Severity: Critical
Status: Probable
Layer: Design
Affected: Specified uBlockith-EM 256s and 256f; the submitted source has the corresponding completeness failure after binding the final Fiat–Shamir constant term
Discovery: Hard
Exploitation: Spec-literal universal forgery estimated at about 2^135.5 work; the 2^108 guess enumeration was not run
Credit: IIE-AIC Team
Date: 2026-09-30
Original source: [IIE-AIC Team's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q5TTRVDKJ2I2AZUK3YHZWORRNX6O27CN/) and [pinned artifact](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/729616512528d6e8aa06e85707e68cd4cf09a62a/chinith-em-misalignment)

The specification's 3,072-bit EM encryption witness begins with the secret input `S0`, yet `uBlockith.OWFConstraints` selects the encryption witness from offset `l_ke=0`, and `uBlockith.EncCstrnts` prepends the same input again (Table 2 and physical PDF pages 67–69). The checked chain is therefore

```text
S0 || S0 || S2 || ... || S22 || out.
```

Its first constraint is only `DoubleRound_0(S0)=S0`; the remaining constraints follow freely chosen intermediate blocks, and the loop stops at `S22` without reading `out=S0 xor pk2`. Thus the specified relation does not bind the public output. A fixed point of the first two public-keyed uBlock rounds gives a witness for any `pk2` and any message.

The posted guess-and-determine method fixes 108 nibble-spread input bits and SAT-solves the residual system. At this same `g=108` point, eight wrong guesses for a real public first component took 17.1 seconds on average, while the planted-instance mean was 22.3 seconds. This gives the reported extrapolation `2^108 · 2^27.5 = 2^135.5` double-round evaluations. The full enumeration was not run, so the empirical cost remains Probable, but the real-key measurement directly supports the extrapolation and its large margin below the claimed 256-bit level supports Critical severity.

### Further extension to IIE-AIC Team's analysis

The artifact estimates that about `1-1/e ≈ 63%` of public first components have a fixed point under the random-permutation heuristic. Accounting also for the independent `w[0]·w[1]=0` constraint thins the expected fixed-point count from 1 to `3/4`, so about `1-exp(-3/4) ≈ 53%` of first components are expected to have an admissible fixed point. This changes the affected-key fraction, not the attack cost when such a point exists.

The source duplicates the first witness block too (`ublockith_ublock_256.c:181,190,264`; `ublock_constraints.c:778–784`), but its final-round branch reads `out` directly. It therefore does not have the spec-literal forgery relation. Instead, once the final Fiat–Shamir challenge is corrected to bind the reconstructed constant term, honest uBlockith-EM signatures fail. The post reports this for both parameter sets and implementation families; our reference-256f replay obtained 0/5 valid signatures, while the non-EM control and a one-block-offset repair each gave 5/5.

### Proposed fixes

The post proposes either selecting the EM encryption witness after `S0` or not prepending `in` inside `EncCstrnts`. This records the proposal without evaluating it.

### Reproducing

```sh
sh sign-05/reproduce_em_constraints.sh
```

The wrapper downloads the public artifact at a pinned commit, applies its instrumentation only to temporary copies of the archived source, checks the uBlock core against its public vector, and replays the non-EM, EM, and shifted-witness controls. It also validates the clear constraint reduction for two unrelated public outputs. The final `LIMITATION` line records that the `2^135.5` estimate is an extrapolation rather than a completed enumeration.

## sign-05-5: Vistrutith combines three constraint families as one polynomial

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Vistrutith 512s and 512f, reference and optimized implementations
Discovery: Moderate
Exploitation: Honest signatures fail once the final Fiat–Shamir constant term is bound; no forgery is demonstrated
Credit: IIE-AIC Team
Date: 2026-09-30
Original source: [IIE-AIC Team's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/Q5TTRVDKJ2I2AZUK3YHZWORRNX6O27CN/) and [pinned artifact](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/729616512528d6e8aa06e85707e68cd4cf09a62a/chinith-em-misalignment)

Vistrutith creates three separate arrays of normal, input/output-0, and input/output-1 constraints. The prover passes one tag from each array to `zk_hash_SSS_3_update` as though they were the three coefficients of one degree-two polynomial (`vistrutith_vistrutah_512.c:139–145`). The verifier correspondingly hashes `z_norm + delta·z_io0 + delta^2·z_io1` (`:163–170`). This is not the coefficient decomposition of any one submitted constraint and loses the intermediate coefficients of the three actual constraint polynomials. The file is byte-identical in both parameter sets and implementation families.

After instrumenting signing and verification to bind the reconstructed constant term, honest Vistrutith-512f signatures failed 5/5. A clear-value control simultaneously found zero nonzero values in each of the three 576-element constraint arrays, excluding an invalid witness as the cause. The current final-challenge omission masks this independent completeness error. No forgery or security-level reduction follows, so the finding is Low.

### Reproducing

```sh
sh sign-05/reproduce_em_constraints.sh
```

The Vistrutith portion prints five signer/verifier constant-term mismatches, followed by two controls in which all 1,728 honest constraint values are zero.

## sign-05-6: The specified SM4th-EM relation omits the public output

Severity: Low
Status: Confirmed
Layer: Design
Affected: Specified SM4th-EM-d2-128s/f-loose/tight relation; delivered code is not affected
Discovery: Moderate
Exploitation: A closed-form witness gives a public-key-only forgery for about 74% of keys under the literal inconsistent relation; 0.34 seconds reported
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-04
Original source: [Sun Shuzhou's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/CK2POU5VLEHP35QIY5FY4PFNJNDEI3KM/)

For every SM4th-EM set, Table 2 gives `l_ke=0` and `l_enc=1024`. `SM4th.OWFConstraints` nevertheless selects `w[0..1024)` as the encryption witness after separately taking `w[0..128)` as the secret input (physical p. 58). `SM4th-EM.EncCstrnts` then prepends that input again (p. 57). Its effective word sequence is therefore `X0,...,X3,X0,...,X31,out`, and its 32 five-word windows stop at `X31`: the public output `out=X0 xor pk2` is never read.

The first four duplicated-output constraints form an invertible four-word linear system in `X0,...,X3` once the public round keys and patched-inversion constants are fixed. Every later witness word can then be computed forward. This gives a closed-form satisfying witness independent of `pk2`; only the separate two-bit keyspace constraint filters candidates. The post reports that the witness satisfies the literal relation for 2,048/2,048 random keys, with 74.22% passing that filter, and that a signer built with the specified offset produces an accepted public-key-only forgery in 0.34 seconds.

The surrounding specification contradicts that literal slice: the witness layouts on physical pp. 51, 53, 55, and 57 define the encryption witness as the 896-bit middle portion, and the constraint input on p. 57 has length `32(R-4)` bits. The post also reports that none of 2,048 honest witnesses satisfies the literal relation, so a functioning implementation cannot use it unchanged. The delivered prover and verifier instead skip the already supplied input block (`Implementations/Reference_Implementation/sm4th_em_d2_128s_loose/sm4th_sm4_128.c:216–244, 835–859`); all eight reference and optimized copies agree. This is therefore a confirmed transcription/type inconsistency in the frozen design, but the submitted implementation follows the only interoperable reading and is unaffected. It is Low rather than a break of the working signature scheme.

### Proposed fixes

The [Chinith team's 2026-10-09 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GH3SK7LIQDBJMWBOI6AYHPE6GYDQMTDT/) proposes an explicit EM-case witness slice in the revised specification while retaining the delivered implementation's middle-block selection. This is recorded without evaluating the revision.

### Reproducing

```sh
python3 sign-05/reproduce_sm4th_em_spec_relation.py
```

The certificate checks the PDF's slice and prepend operations, the four parameter rows, the window boundary that excludes `out`, the invertibility of the four-word system, and both corrected prover/verifier calls in all eight SM4th-EM source copies. It does not replay the reported 0.34-second patched-build forgery.

## sign-05-7: Verification keeps per-call scratch buffers in file-scope caches and fails under concurrent calls

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 14 SM4th, uBlockith and Vistrutith parameter sets, reference and optimized implementations (source); run for sm4th_em_d2_128f_loose and sm4th_d3_128f_loose
Discovery: Trivial
Exploitation: Honest signatures are rejected when two or more threads verify at once; no memory corruption shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-23
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BR2JNQGEYZO5DSN73ZTQMX6TMP2EKZ7Q/)

`bavc.c` and `vole.c` keep verification scratch memory in the file-scope caches `g_bavc_scratch` and `g_vole_scratch` (`sm4th_d3_128f_loose/bavc.c:221`, `vole.c:26`). `reconstruct_keys` and `bavc_reconstruct_em` take the opening-path map, the reconstructed tree keys and the leaf commitments from the first (`bavc.c:537,640`), and zero the key buffer on every call (`:265`). `vole_reconstruct` takes its row workspace from the second. Nothing locks them, so concurrent calls overwrite each other's intermediate values. The ICCS API does not promise thread safety.

With four threads each verifying its own honest signature, 3,910–3,989 of 4,000 verifications failed in the two reference instances and 3,971–3,982 in their optimized trees, with the submitted flags and with GCC 15.2 and Clang 21.1. Every single-thread control passed. Each call site requests a size fixed by the parameter set and the caches are never freed, so after first use the effect is wrong values, not invalid memory; no crash was seen. While threads verified one honest signature, altered copies of that signature on the same message were accepted 35 times in 15,600 calls; all were rejected on single-threaded replay. No other message was accepted.

### Reproducing

```sh
sh sign-05/reproduce_thread_race.sh
```

The witness checks the two declarations in all 28 trees, builds two reference instances in a temporary directory with their Makefile flags, and prints failed and total honest verifications for one thread and for four threads. The count varies between runs. It does not replay the altered-signature acceptances.

## sign-05-8: A failed buffer allocation drops the message, so a signature on the empty message verifies for long messages

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All 14 SM4th, uBlockith and Vistrutith parameter sets, reference implementation; the 14 optimized trees share `random_oracle.c` and `hash_mu` (by source)
Discovery: Moderate
Exploitation: Under a memory limit, a verifier accepts one signature on the empty message for every message long enough that buffering it fails, and the attacker chooses the length
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #138](https://github.com/ngcc-dev/ngcc-harness/issues/138)

Signing and verification compute µ ← H(pk ∥ msg; 2λ) (SM4th.Sign line 3 and Verify line 2, physical pp. 60 and 63; uBlockith pp. 71–72; Vistrutith pp. 92–93). `hash_mu` absorbs the OWF input, the OWF output and then the message through the candidate's buffering wrapper (`sig_impl.c:10–20` in reference sm4th_d3_128f_loose, called at `:351` and `:557`). `new_hash_update` grows its heap buffer with `realloc` and returns without copying the data or reporting anything when that fails (`random_oracle.c:116–142`, return at `:133–136`). The public key needs at most 256 bytes, so only the message update asks for a large buffer: the next power-of-two multiple of 64 bytes above the buffered length plus |msg|, between |msg| and 2|msg| bytes. If it fails, `H2_0_final` hashes the public key alone from a stack buffer, and µ is exactly that of the empty message. The message is lost before any hash runs, so ideal hash primitives give the same result.

At all 14 reference sets, failing that `realloc` once made a signature on "" verify for a 1 MiB message and for the same message with one bit flipped; without the failure both were rejected. A signer whose `realloc` failed returned 0 with a signature that verified for "" and not for its message. At sm4th_d3_128f_loose and vistrutith_d3_512f, with no injected failure, `RLIMIT_AS` made the 512 MiB request for a 300 MiB message fail, with the same acceptance.

The failing buffer is the candidate's own, and its size is set by the attacker's message, so a long message makes it fail under a memory limit. The accepted messages were never signed; the attacker needs one signature on the empty message, or any signature that a memory-limited signer returns for a long message.

Fix: Return a status from `new_hash_update` and `new_hash_final`, propagate it through `hash_mu`, and reject or fail on error, or hash the message through a streaming front end.

### Reproducing

```sh
sh sign-05/reproduce_dropped_message.sh
NGCC_LONG=1 sh sign-05/reproduce_dropped_message.sh
```

The script checks the silent return in all 28 copies of `random_oracle.c` and the message update in `hash_mu`, then builds the seven "f" reference sets with their Makefile flags and `realloc` wrapped to fail the 2 MiB message buffer once per call. It takes about 30 seconds; `NGCC_LONG=1` adds the "s" sets and the `RLIMIT_AS` check at two sets (about 2 minutes, 1.2 GB of memory).

## sign-05-9: The third challenge reserves no bit for the degree-d QuickSilver check, so a key-free forgery costs 2^(λF − log2 d) hash calls

Severity: Critical
Status: Confirmed
Layer: Design
Affected: SM4th-d3-128s/f-lo, SM4th-EM-d2-128s/f-lo, uBlockith(-EM)-d3-256s/f and Vistrutith-d3-512s/f; specification, and both implementations once ã0 is hashed; the -ti sets remain above 128 bits
Discovery: Moderate
Exploitation: Fresh-message forgery from the public key alone, succeeding with probability d/2^λF per hash call (2^126.4 to 2^510.4 calls); not run at full size
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; the same rule in ReSolveD-alpha was reported by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #175](https://github.com/ngcc-dev/ngcc-harness/issues/175)

The signer hashes chall2, ã0, …, ãd−1 and a counter into the λF-bit chall3 until its last w_grind bits are zero (Sign, physical pp. 60, 71, 92). The other bits open the τ trees (p. 11); Δ is all of chall3. The verifier recomputes ã0 = q̃(Δ) + Σ ãi·Δ^i and accepts if the hash reproduces chall3 (pp. 59, 63). The degree d is 3 (2 for SM4th-EM; Table 1, p. 12). In all 28 trees the decoder reads exactly λF − w_grind bits, the grinding check the rest, and the verifier loads all of chall3 as Δ (`sm4th_d3_128f_loose/params.c:54–61`, `vole.c:41–76`, `sig_impl.c:482,543`, `sm4th_sm4_128.c:1282,1313–1315`).

A keyless prover commits honestly to another key's witness and, knowing every VOLE value, can evaluate q̃ at any Δ. It picks d admissible values zi whose openings fit T_open and sends as ã0, …, ãd−1 the coefficients of the polynomial of degree below d through (zi, q̃(zi)); the check then holds at every zi. Each counter value costs one hash call and succeeds with probability d/2^λF, the term in Theorem 1 (p. 101); new roots give fresh counters. The submitted code does not hash ã0 (`sig_impl.c:104–113`); hashing it as specified turns the verifier's ã0 into exactly this check.

This is 1.58 bits (d = 3) or 1 bit (d = 2) below the 128-, 256- and 512-bit levels; the -ti sets need about 2^158.4 or 2^159 calls. A forgery attempt succeeds 2.25 or 1.5 times as often as a key-search trial over the 3·2^(λF−2) allowed keys (p. 101).

Fix: hash chall3 to λF + ⌈log2 d⌉ bits and require the bits outside Δ to be zero.

### Reproducing

```sh
sh sign-05/reproduce_chall3_degree.sh
NGCC_LONG=1 sh sign-05/reproduce_chall3_degree.sh
```

The script checks the cited lines in all 28 trees and counts chall3 bits with the shipped decoder. Per reference set, the QuickSilver prover and verifier accept d planted values but no random admissible Δ; one coefficient fewer plants only d − 1; SM4th-d3 and uBlockith-d3 accept an honest proof. A GF(2^14) model compares the grind with key search. About 70 seconds; `NGCC_LONG=1` tests 32 random Δ per check, not 4.

## sign-05-10: The VOLEHash pad reuses the second QuickSilver mask, so each degree-3 signature exposes λF bits of a cubic function of the witness

Severity: Critical
Status: Probable
Layer: Implementation
Affected: The ten degree-3 SM4th, uBlockith and Vistrutith sets, reference and optimized implementations (nine reference sets run)
Discovery: Moderate
Exploitation: Each honest signature gives λF public cubic equations in the extended witness; linearization needs at most 2^22.6–2^26.7 signatures and 2^90–2^107 bit operations; only 18-bit windows were solved, with the other witness bits given
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #178](https://github.com/ngcc-dev/ngcc-harness/issues/178)

The signer commits ℓ̂ = ℓ + dλF + B VOLE bits u (Sign line 6, physical p. 60). VOLEHash hashes u[0, ℓ + (d − 1)λF) and xors the last λF + B bits on as a one-time pad, which makes it hiding (pp. 30–31, Lemma 2). The QuickSilver masks are u*0 = u[ℓ, ℓ + λF) and u*1 = u[ℓ + λF, ℓ + 2λF), with ã2 = ZKHash(a2 ∥ u*1) (pp. 58, 60, 71, 92). The code xors the pad from bit ℓ + λF (`sm4th_d3_128f_loose/universal_hashing.c:377`, `ublockith_d3_256f/universal_hashing.c:421`, `vistrutith_d3_512f/universal_hashing.c:325`, and the batched and λF = 160 copies), so with d = 3 its first λF bits are u*1 (`sm4th_sm4_128.c:788,804–805`) and the last λF bits of u are unused.

A signature thus publishes 3λF + B masked bits (ã1, ã2, ũ) driven by 2λF + B mask bits. Given the Q, Δ, d, chall1 and chall2 that any verifier recomputes, λF fixed combinations of them are a public function of the extended witness. On signatures accepted by `sig_verify`, the mask map had rank 272 of 400 (SM4th-d3-128f-lo), 336 of 496 (-ti), 528 of 784 (uBlockith-d3 and -EM-d3-256f) and 1,040 of 1,552 (Vistrutith-d3-512f). The true witness always reproduced the check bits, while another key's witness and one-bit changes never did. With the pad at ℓ + 2λF, the rank was full and signatures verified. The check bits have degree 3 in the witness bits.

Linearizing over all monomials of degree at most 3 gives the costs above, below the 128-, 256- and 512-bit levels. With all other witness bits given, 18 unknown bits of three encryption words, and of three key-schedule words, were solved exactly from 9 signatures each. The full system was not built or solved.

Fix: xor the pad from bit ℓ + (d − 1)λF in `vole_hash` and all its variants.

### Reproducing

```sh
sh sign-05/reproduce_volehash_pad.sh
NGCC_LONG=1 sh sign-05/reproduce_volehash_pad.sh
```

The script checks the cited lines in all 28 trees, signs and verifies through the ICCS API while recording the verifier's values, and compares the check bits for the true witness, another key's witness and one-bit changes; the control moves the pad to ℓ + 2λF. It takes about 45 seconds; `NGCC_LONG=1` runs nine sets, three controls, a degree test and both windows (about 25 minutes).

## sign-05-11: Concurrent signing masks the witness with another call's VOLE values, exposing the signing key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All 14 SM4th, uBlockith and Vistrutith parameter sets, reference and optimized implementations (source); key recovery run for sm4th_d3_128f_loose in both trees, whole-witness recovery for the sm4th_em_d2_128f_loose, ublockith_d3_256f and vistrutith_d3_512f references
Discovery: Moderate
Exploitation: In a process that signs while other threads sign or verify, the holder of another key used there, or a party that only submits a signature for verification, recovers the signer's key from a signature returned with status 0 and signs any message; single-threaded signing is unaffected
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; key recovery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #233](https://github.com/ngcc-dev/ngcc-harness/issues/233)

`vole_commit` takes the signer's `ui` rows and tree workspace from the file-scope cache `g_vole_scratch` (`sm4th_d3_128f_loose/vole.c:26,181–185`), which verification's `vole_reconstruct` also uses (`:261–263`). The mask u is row 0 of `ui` (`:156,194,207`), and the signature carries d = w ⊕ u (`sig_impl.c:429`), where w[0..15] are the SM4 round keys K0..K3 (`sm4_witness.c:228`). Nothing locks the cache, so another call can leave its values in row 0 before the signer reads it.

With the Makefile flags and the ICCS DRBG serialised, two threads signed under keys A and B in synchronised rounds. Every concurrent signature was invalid but returned 0. In 25 of 32 rounds (reference) and 61 of 64 (optimized), d_B ⊕ d_A ⊕ w_A was B's whole witness: its K0..K3 passed the public check against pk_B and signed a new message that verified under pk_B. The same recovery worked at sm4th_em_d2_128f_loose, ublockith_d3_256f and vistrutith_d3_512f (71 of 72 rounds). When one thread signed while another verified a signature supplied by the attacker, d ⊕ one of the 6,272 rows that the verifier computes from that signature, which the attacker obtains by running the verifier on its own input, gave the signer's key for 30 of 49 invalid signatures (reference) and 64 of 123 (optimized). One thread returned only valid signatures.

The ICCS API does not promise thread safety, and the single-threaded game is unaffected; the attacker needs a signature that the process returned with status 0.

Fix: Allocate the VOLE and BAVC scratch per call, or pass a context through `sig_sign` and `sig_verify`, and clear it before returning.

### Reproducing

```sh
sh sign-05/reproduce_sign_race.sh
NGCC_LONG=1 sh sign-05/reproduce_sign_race.sh
```

The witness checks the shared cache in all 28 trees and builds sm4th_d3_128f_loose with the Makefile flags (`NGCC_LONG=1` adds the optimized tree). It runs a one-thread control, two-key rounds ending in a signature under pk_B, and sign-and-verify rounds with the attacker's verifier replay. It takes about 15 seconds, or 25 with `NGCC_LONG=1`.

## sign-05-12: A failed H3 output allocation zeroes the VOLE root key and IV, exposing the signing key from one valid signature

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All 14 SM4th, uBlockith and Vistrutith parameter sets, reference and optimized implementations (source); end-to-end key recovery and forgery run on all seven fast sets in both trees
Discovery: Moderate
Exploitation: If one fixed-size 32-, 64- or 96-byte output allocation in `random_oracle.c` fails during `H3_final`, `sig_sign` returns 0 with a signature accepted by `sig_verify` whose all-zero `iv_pre` flags the fault; from that single signature and the public key, anyone recomputes the VOLE mask, recovers the exact long-term secret key, and signs any message; no way to force the failure is shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #338](https://github.com/ngcc-dev/ngcc-harness/issues/338)

Signing derives `(r, iv^pre) ← H3(sk2 ∥ µ ∥ ρ)` and `iv ← H4(iv^pre)`, runs `VOLECommit(r, iv, ℓ̂)`, and publishes `iv^pre` and `d = w ⊕ u[0, ℓ)` (SM4th.Sign lines 4–7 and 17, physical PDF p. 60; uBlockith p. 71; Vistrutith p. 92). Verification never calls `H3`; it computes `iv ← H4(iv^pre)` from the signature (pp. 63, 72–73, 93). In all 28 trees, `hash_r_iv` calls `H3_final` (`sm4th_d3_128f_loose/sig_impl.c:31–48`), which calls `new_hash_final` and then squeezes `root_key` and `iv_pre` without checking status (`random_oracle.c:381–387`, `:341–347` in SM4th-EM, `:393–399` in uBlockith and Vistrutith). When `new_hash_final`'s `realloc(ctx->output, out_bytes_len)` returns NULL (`:147–156`, `:112–121`, `:109–118`), it leaves `ctx->output` NULL and `ctx->output_bytes_len` zero and returns `void`. `new_hash_squeeze` then sees zero remaining bytes and fills both `root_key` and `iv_pre` with zeros (`:168–183`).

The allocation sits in the candidate's own `random_oracle.c` and asks for a fixed 32 bytes (loose SM4th), 64 bytes (tight SM4th and uBlockith) or 96 bytes (Vistrutith). Because `vole_commit(0, H4(0))` is public and `d = w ⊕ u`, one faulted signature exposes the first `λ/8` bytes of the extended witness `w`, which hold `K0..K3 = MK ⊕ FK` in non-EM SM4th (`sm4_witness.c:219–228`) and the raw secret `owf_key` directly in SM4th-EM, uBlockith, uBlockith-EM and Vistrutith. Distinct from `sign-05-8` (`new_hash_update` dropping long messages in `hash_mu`), this failure occurs on short messages and permanently exposes the long-term secret key, hence High even though the allocation is fixed-size and not attacker-triggered.

Built with the submitted Makefile flags (`-DNDEBUG -O3`, plus `-flto=auto` on SM4th and `-march=native` on optimized) and `realloc` wrapped to fail only that single `H3_final` output allocation on an 11-byte message, all seven fast sets in both the reference and optimized trees (14 of 14 builds) returned status 0 with a signature accepted by an unfaulted `sig_verify` and carrying an all-zero `iv_pre`. From `(pk, sig)` alone, recomputing `vole_commit(0, H4(iv_pre))` recovered the exact secret key byte for byte, and the unmodified `sig_sign` produced a fresh-message signature that `sig_verify` accepted (while rejecting a one-bit message flip). On every unfaulted control, `iv_pre` was nonzero, the same recovery produced a wrong key, and its signature was rejected.

Fix: Make `new_hash_final` and every `H*_final` return a status (or write into caller-supplied fixed stack buffers without `realloc`), propagate failure through `hash_r_iv` and `sig_sign`, wipe partial buffers, and return an error instead of zeroing outputs.

### Reproducing

```sh
sh sign-05/reproduce_h3_zero_rootkey.sh
NGCC_LONG=1 sh sign-05/reproduce_h3_zero_rootkey.sh
```

The script checks `new_hash_final`, `new_hash_squeeze`, `H3_final` and `hash_r_iv` in all 28 trees, then runs end-to-end 1-signature exact secret-key recovery, fresh-message forgery and unfaulted controls on the seven fast reference sets (~15 s); `NGCC_LONG=1` adds the seven fast optimized sets (~25 s).

## sign-05-13: Signing with an invalid EM secret key zeroes and frees an uninitialized stack pointer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six EM parameter sets (SM4th-EM-d2-128s/f-loose/tight and uBlockith-EM-d3-256s/f), reference and optimized implementations (12 trees); run on the three fast sets in both trees; the 16 non-EM trees share the cleanup pattern without a reachable early return
Discovery: Trivial
Exploitation: Passing a caller-corrupted secret key whose key part has bits 0 and 1 both set makes `sig_sign` run `explicit_bzero` and `free` on an uninitialized stack pointer, crashing the process (`SIGSEGV` or `SIGABRT`); keys from `sig_keygen` never have both bits set, and no disclosure or control-flow hijack is shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #321](https://github.com/ngcc-dev/ngcc-harness/issues/321)

Key generation for the EM sets enforces `k[0] ∧ k[1] = 0` (SM4th.KeyGen lines 3–5, physical PDF p. 60; uBlockith.KeyGen lines 1–3, p. 71; `sig_keygen` in `*_AlgorithmInstance.c:55–58`). In all 12 EM trees, `<inst>_sign_with_randomness` declares `unpacked_sk` uninitialized on the stack (`sm4th_em_d2_128f_loose.c:104`, `ublockith_em_d3_256f.c:86`), calls `<inst>_unpack_private_key(&unpacked_sk, sk)`, and on any nonzero return calls `<inst>_clear_unpacked_private_key(&unpacked_sk)` (`:107`, `:89`). `<inst>_unpack_private_key`, however, rejects any key with `(SK_KEY(sk)[0] & 3) == 3` and returns `1` (`:60–62`, `:46–48`) before initializing or allocating `unpacked_sk->witness` (`:76`, `:57`). `<inst>_clear_unpacked_private_key` then tests `if (key->witness)` on the uninitialized pointer and calls `explicit_bzero(key->witness, witness_bytes)` and `free(key->witness)` (`:144–148`, `:134–138`).

Built with the submitted Makefile flags (`-DNDEBUG -O3`), all three fast EM sets in both the reference and optimized trees (6 of 6 builds) signed and verified honest keys from `sig_keygen` cleanly even after filling the stack with `0x5a`. Mutating `sk[sklen/2] |= 3` after that stack fill killed every build in `sig_sign` with `SIGSEGV` (exit 139). At `ublockith_em_d3_256f`, calling `sig_sign` with `sk[32] |= 3` immediately after `sig_keygen` with no artificial stack poisoning also crashed both trees (`SIGABRT` / `free(): double free detected in tcache 2` in reference, `SIGSEGV` in optimized) because `sig_keygen` left a stale pointer in that stack slot.

Fix: Zero-initialize `unpacked_sk = {0}` in `<inst>_sign_with_randomness` across all 28 trees (and set `unpacked_sk->witness = NULL` at entry to `<inst>_unpack_private_key`).

### Reproducing

```sh
sh sign-05/reproduce_em_uninit_witness.sh
NGCC_LONG=1 sh sign-05/reproduce_em_uninit_witness.sh
```

The script checks the pattern in all 12 EM trees and runs the valid-key control, poisoned-stack invalid-key crash and (for `ublockith_em_d3_256f`) unpoisoned post-keygen crash on the three fast reference EM sets; `NGCC_LONG=1` adds the three optimized trees.

## sign-05-14: Section 9.1.4–9.1.7 inherits FAEST v2 proof errors and drops multi-hiding PRP terms, leaving the repaired QROM bound vacuous for SM4th

Severity: High
Status: Proof gap
Layer: Design
Affected: All fourteen Chinith parameter sets in sign-05-spec.pdf §9.1.4–§9.1.7 (SM4th-{d3,EM-d2}-128{s,f}-{lo,ti}, uBlockith-{d3,EM-d3}-256{s,f}, Vistrutith-d3-512{s,f})
Discovery: Moderate
Exploitation: Proof gap with no concrete below-target forgery or key-recovery attack shown from these reductions alone. Restoring generic AdvPRP(t) and the dropped Lemma 9 multi-hiding PRP terms cuts the ROM proof bound to 55.1–55.3 bits single-key (39.1–39.3 bits at U=2^16) on SM4th-*-lo, 166.1–166.3 bits on uBlockith-*, and 421.0–421.2 bits on Vistrutith-*; replacing Lemma 11's broken linear QROM unpredictability with repaired FAEST v3 Lemma 10.52 makes the QROM bound vacuous (>1) on all four SM4th-*-lo sets and (under printed 2^-lambda) all four SM4th-*-ti sets, and reduces uBlockith-* and Vistrutith-* to 43.4–43.5 and 171.3–171.5 bits
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (Chinith specification audit and concrete bound recomputation, applying the FAEST v2/v3 proof analysis from Anthropic's crypto-notes)
Date: 2026-12-22

Sections 9.1.4–9.1.6 of `sign-05-spec.pdf` (125 pp., physical and printed page numbers identical) lift the VOLE commitment lemmas and ROM/QROM EUF-KO and EUF-CMA theorems directly from FAEST v2.0 (ref. `[21]`, p. 124), and §9.1.7 (pp. 103–109, Tables 12–13) derives concrete query-cost claims from those bounds. Applying the FAEST v2/v3 proof audit in [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/faest-v3-security/tex/spec-issues.tex) ([notes/000006-faest](https://github.com/anthropics/crypto-notes/tree/main/notes/000006-faest)) to Chinith's exact definitions and parameters exposes seven inherited or introduced proof gaps (following the crypto-notes issue numbering I2, I3, I4, I7, I8, I10, I11):

1. **Multi-hiding hybrid mismatch and CTR-PRG collision distinguisher (I2; Lemma 9 Eq. (36), p. 100):** The ideal hiding game `G_1^*` in Lemma 9 keeps real `com^j` and `decom_{I^j}`, whereas the FAEST v2 proof's final hybrid replaces unopened sibling keys and hidden leaf commitments with uniform random strings. Across all 14 Chinith parameter sets, `BAVC.LeafCommit(r, iv, twk)` (p. 32; verified in `bavc.c` and `prg.c` across all 28 reference and optimized trees) evaluates CTR-mode `PRG(r, iv, twk; 2 N_block)` (p. 28), whose two `N_block`-bit output blocks are distinct ciphertexts under one PRP key and therefore collide with probability `0` in `G_1^*` versus `2^{-N_block}` in the uniform hybrid. The reduction also inherits separate leaf-commitment and VOLE-expansion hops under the same leaf key `r` (pp. 32, 33, 39) and states `r^j ∈ {0,1}^λ` even though `SM4th-*-ti` uses `N_block = 256` with `λ = 128`.
2. **Broken QROM EUF-KO passive-prefix delegation (I3; Theorem 3, p. 102):** Theorem 3 delegates QROM EUF-KO soundness directly to `[21]` (FAEST v2 passive-prefix Lemmas 57–58), whose Case 1 erroneously assigns probability `0` to `H_4` witness completion even though `iv = H_4(iv_pre)` determines leaf commitments and enters `chall_1`, yielding probability at least `(k / (τ + 3)) · 2^{-λ_iv}`. Separately, Theorem 2 (p. 101) copy-pastes `H_0` and `Q_0` from FAEST even though Chinith defines no `H_0` oracle (only `H_1`, `H_2^0..H_2^3`, `H_3`, `H_4`, p. 14).
3. **Missing `Q_{2,0}` and programmed-point terms in EUF-CMA (I4; Theorem 2 Eq. (38), p. 101; Theorem 4, p. 102):** Both EUF-CMA theorems omit `Q_{2,0}` and every term bounding the probability that an adversary's forgery hits an oracle point programmed during signing simulation, dropping both the `H_2^0` quantum collision term `20 (Q_{2,0} + Q_sig + 3)^3 / 2^{2λ}` and the `H_2^2 -> H_2^3` preimage term.
4. **Dropped Lemma 9 multi-hiding PRP terms and constant-`AdvPRP` treatment (I7; Lemma 9 p. 100, Thms. 2 & 4 pp. 101–102, §9.1.7 pp. 103, 106–109, Tables 12–13):** Theorems 2 and 4 absorb Lemma 9's exponential factor into `ρ` (which remains `<= 2` across all 14 sets) but silently drop Lemma 9's additive multi-hiding PRP advantage `ρ · Q_sig · τ · (⌈log_2 L⌉ · AdvPRP[1] + AdvPRP[N_0] + AdvPRP[1])`, keeping only Lemma 10's `(⌈log_2 L⌉ + 1) · AdvPRP[1]`. Section 9.1.7 Item 1 (p. 103) further treats `AdvPRP` as a query-independent constant and excludes it from Tables 12 and 13 altogether. Restoring generic `AdvPRP_ROM(t) = t / 2^{N_block}` and `AdvPRP_QROM(t) = t^2 / 2^{N_block}` together with the dropped Lemma 9 terms (at `ρ = 2` as in §9.1.7 p. 106, total PRP multiplier `M_PRP = τ(⌈log_2 L⌉ + 2) + (⌈log_2 L⌉ + 1)`) cuts the proven query bounds far below Tables 12–13:
   - `SM4th-*-lo` (`N_block = 128`, `q_sig = 2^{64}`, `U = 2^{16}`): `55.1–55.3` bits single-key ROM (`39.1–39.3` bits multi-key) and `27.6–27.7` bits single-key QROM (`19.6–19.7` bits multi-key), versus `107.4–108.0` / `76.5–76.7` in Tables 12–13.
   - `SM4th-*-ti` (`N_block = 256`, `q_sig = 2^{80}`): survives I7 alone at `166.7–167.0` bits ROM and `83.4–83.5` bits QROM thanks to its 256-bit Ballet PRG.
   - `uBlockith-*` (`N_block = 256`, `q_sig = 2^{80}`): `166.1–166.3` bits ROM (`83.0–83.2` bits QROM), versus `251.4` / `124.0` in Tables 12–13.
   - `Vistrutith-*` (`N_block = 512`, `q_sig = 2^{80}`): `421.0–421.2` bits ROM (`210.5–210.6` bits QROM), versus `507.4` / `252.0` in Tables 12–13.
   Additionally, §9.1.7 Item 3 (p. 103) and p. 108 Eq. (45) drop the square on `Q_{H_3}` (and `q_F`) from §9.1.2 Eq. (33) (p. 97), replacing `4 sqrt(2 q_H^2 q_F / 2^ξ)` with `sqrt(Q_{H_3} / 2^ξ)` (overstating the `H_3` QROM query budget from `2^{44.5}` at `q_F = 1` or `2^{4.5}` at `q_F = q_sig` up to `2^{94.0}` on `SM4th-*-ti`).
5. **Broken QROM unpredictability and vacuous repaired bound on SM4th (I8; Lemmas 10–11 pp. 100, 102; Thm. 4 p. 102):** Lemmas 10 and 11 hand the full output `C` — including `decom`, which contains the root seed `r` and all GGM tree keys — to the stage-2 adversary, and Lemma 11 asserts a linear-in-`AdvPRP` QROM unpredictability bound that does not follow in the QROM. Substituting the repaired FAEST v3 Lemma 10.52 bound `6 Q_sig sqrt((⌈log_2 L⌉ + 1) AdvPRP + 3 sqrt(Q_1) 2^{-h} + Q_{2,1} 2^{-2h})` makes the QROM EUF-CMA bound **vacuous (> 1)** even at `Q_1 = 1` (zero PRP queries) on all four `SM4th-*-lo` sets (`6 sqrt(3) ≈ 2^{3.38}` single-key, `2^{19.38}` at `U = 2^{16}`, under both `h = λ = 128` and `h = N_block = 128`; the `by_iv` bypass is likewise vacuous since `q_sig^2 / 2^{λ_iv} = 1` single-key / `2^{16}` MK and `6 q_sig 2^{-λ_iv/2} = 6`) and on all four `SM4th-*-ti` sets under Chinith's printed `h = λ = 128` (`2^{19.38}`; under a charitable `h = N_block = 256` reading matching `H_1`'s `2 N_block`-bit digest, the `AdvPRP` term inside the square root still drops `SM4th-*-ti` to `43.4–43.6` bits). On `uBlockith-*` and `Vistrutith-*`, the repaired `AdvPRP` square-root term reduces the QROM proof bound to `43.4–43.5` bits and `171.3–171.5` bits respectively. Independently, counting the `(τ + 4) q_sig` oracle queries made by Theorem 4's signing simulator inside Theorem 3's `Q` makes `80 d Q^2 2^{-λ_F}` exceed `1` on all eight `SM4th-*` sets (`2^{15.1}–2^{17.2}`).
6. **OWF-vs-PRG conflation and vacuous 3/4-keyspace reduction (I10; Thm. 1 p. 101; §9.1.3 Eq. (34) & Lemmas 6–7 p. 98):** Theorem 1's lossy-key step requires pseudorandomness `AdvPRG^OWF` on the 3/4 valid keyspace `K' = {k : k[0] ∧ k[1] = 0}`, yet equates it to Equation (34), which bounds only one-wayness `AdvOWF` on uniform keys `K` (and Lemma 7 proves only OWF security for EM variants). Moreover, any 1-sample PRP-to-PRG reduction from full-keyspace PRP security to `K'` is vacuous: a cipher mapping `x` uniformly into a `3/4`-density set `S_1` for `k ∈ K'` and into `S_1^c` for `k ∈ K \ K'` satisfies `AdvPRP_K[1] = 0` identically while achieving `AdvPRG^{K'} = 1/4`, which multiplied by Theorem 1's lossy factor `1 / (1 - 3/4) = 4` equals `1`.
7. **Unmodeled `iv = H_4(iv_pre)` in VOLE lemmas (I11; Lemmas 9–11 pp. 100, 102; Thms. 2 & 4 pp. 101–102; `Sign` pp. 60, 71, 92):** Lemmas 9–11 assume uniformly sampled `iv`, whereas `SM4th.Sign`, `uBlockith.Sign`, and `Vistrutith.Sign` derive `iv = H_4(iv_pre)` and publish `iv_pre` in the signature without any `Q_4` term in Theorems 2 or 4.

This finding documents proof-level gaps and does not exhibit a new concrete forgery or key-recovery attack beyond the separate breaks in `sign-05-1` through `sign-05-13` and `sign-05-15`.

Fix: Re-prove the VOLE commitment and EUF-KO/EUF-CMA reductions against Chinith's actual primitives and keyspace (tracking `AdvPRP(t)` and all Lemma 9 multi-hiding terms, fixing the CTR leaf-commitment and shared-seed hybrids, replacing Lemma 11 with a valid QROM unpredictability proof such as FAEST v3's repaired framework, accounting for `Q_{2,0}`, `Q_4`, simulator queries, and Eq. (33)'s full `q_H^2` term, and stating an explicit PRG assumption on the `3/4` keyspace) and adjust `N_block`, `λ_iv`, and `q_sig` if non-vacuous QROM bounds at the claimed query budgets are required.

### Reproducing

```sh
python3 sign-05/reproduce_faest_proof_gaps.py
```

The standalone pure-Python (`Decimal`) script verifies all 28 reference and optimized `Implementations/` trees against Tables 1–3 (`params.c`, `params.h`, CTR-mode `BAVC.LeafCommit`, `H_4`, and absence of `H_0` calls), recomputes Tables 12–13 under I7, repaired FAEST v3 Lemma 10.52 (I8), Theorem 3 simulator queries, and Eq. (33) vs Eq. (45), and verifies the exact I10 `3/4`-keyspace counterexample (< 0.2 s).

## sign-05-15: Specified Sign(msg, sk, pk) and exported internal signing APIs omit pk == OWF(sk) checks, enabling master-key recovery under fresh randomness once sign-05-1 is fixed

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Chinith specification (SM4th.Sign p. 60, uBlockith.Sign p. 71, Vistrutith.Sign p. 92) and exported internal signing APIs (*_unpacked_sign_with_randomness, sm4th_sign, ublockith_sign, vistrutith_sign_opt_*) across all twenty-eight Reference and Optimized trees; submitted top-level NGCC sig_sign(sk, ...) recomputes owf_output from sk and is not affected
Discovery: Non-trivial
Exploitation: Against the submitted top-level NGCC sig_sign(sk, ...) wrapper, not exploitable (recomputes pk from sk); against unmodified internal APIs, sign-05-1 omits a0_tilde from chall_3 so verify(wrong_pk, sig) accepts without leaking via chall_3. Once a0_tilde is hashed into chall_3 per the specification (fixing sign-05-1), calling the unchecked internal signing API with perturbed owf_output and fresh random rho recovers the full 256-bit master key of uBlockith-d3-256f in 32 calls (4,542 offline hashes, ~5.7 s) with zero other code changes, 8 final-round secret bytes of SM4th-d3-128f-loose in 8 calls (2,048 hashes, <1 s), and—once SM4th-EM-d2's d=2 q_star completeness bug is also fixed—the full 128-bit master key of SM4th-EM-d2-128f-loose in 16 calls (4,096 hashes, <1 s) with verified fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (Chinith specification/API audit, d=2 q_star discovery, and full end-to-end key-recovery witnesses on uBlockith-d3, SM4th-d3 and SM4th-EM-d2, adapting the mismatched-public-key FAEST attack from Anthropic's crypto-notes)
Date: 2026-12-22

All three Chinith signing specifications — `SM4th.Sign(msg, sk, pk; param)` (physical PDF p. 60), `uBlockith.Sign(msg, sk, pk; param)` (p. 71), and `Vistrutith.Sign(msg, sk, pk; param)` (p. 92) — take the secret key `sk = (sk_1, sk_2)` and public key `pk = (pk_1, pk_2)` as separate inputs without verifying `pk == OWF(sk)`, while binding the QuickSilver constant term `ã_0` into `chall_3 = H_2^3(chall_2 ∥ ã_0 ∥ … ∥ ã_{d-1} ∥ ctr)`. Across all 28 reference and optimized source trees, the submitted top-level NGCC `sig_sign(sk, ...)` entry point (`*_AlgorithmInstance.c`) calls `<set>_sign_with_randomness`, which calls `<set>_unpack_private_key` and recomputes `owf_output` from `sk` — so `sig_sign` is unaffected. However, every tree also exports `<set>_unpacked_sign_with_randomness` (`ublockith_d3_256f.c:96–107`, `sm4th_em_d2_128f_loose.c:117–127`, `vistrutith_d3_512f.c:106–117`) and the core `sm4th_sign`, `ublockith_sign`, and `vistrutith_sign_opt_*` routines, all of which forward a caller-supplied `owf_output` directly to `hash_mu` and the OWF prover without checking consistency against `sk`.

Adapting the mismatched-public-key FAEST attack from [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/faest-v3-security/python/misuse/wrong_public_key.py) ([17-faest-pitfalls.md](https://github.com/anthropics/crypto-notes/blob/main/notes/000006-faest/17-faest-pitfalls.md)), when the signer computes an honest extended witness `w` for `sk` (satisfying `y_true = OWF(sk)`) but runs `OWFProve` with a perturbed public output `y' = y_true ⊕ δ_y`, only final-round constraints reading `out` become nonzero, producing an exact public-key-reconstructible discrepancy `ã_0^V ⊕ ã_0^P = Δ^d · ZKHash_body(chall_2; e(w, y'))`. Given only `(pk_true, y', msg, sig)` — even with fresh random `ρ` on every signing call — an offline attacker runs the public verifier up to `ã_0^V`, enumerates the small secret state slice determining the nonzero residual `e(w, y')`, and tests `H_2^3(chall_2 ∥ ã_0^cand ∥ ã_1 ∥ … ∥ ctr) == chall_3`.

Three shipped implementation defects interact with this specification flaw:
- **Masking by `sign-05-1`:** All 28 unmodified trees omit `ã_0` from `hash_challenge_3_init`, so unmodified binaries accept `verify(wrong_pk, sig) == 0` without leaking `ã_0^P` via `chall_3`.
- **Shipped `d = 2` `q_star` completeness bug in `SM4th-EM-d2`:** In all eight reference and optimized `SM4th-EM-d2` trees, `sm4_128_prover` masks `a1_tilde` with `bf_v_star_1 + bf_u_star_0` (`sm4th_em_d2_128f_loose/sm4th_sm4_128.c:183–184`) and `sm4_128_verifier` sets `q_star = q_star_0 + delta * q_star_1` (`:793–795`), leaving an uncanceled `u_star_1 · Δ^2` term so even honest signatures satisfy `ã_0^P ⊕ ã_0^V == u_star_1 · Δ^2 != 0` once `ã_0` is bound.
- **Independent completeness bugs** in `uBlockith-EM` (`sign-05-4`) and `Vistrutith` (`sign-05-5`) likewise prevent honest verification once `ã_0` is bound without separate repairs.

We verified the exact end-to-end behavior on temporary builds of the reference implementations (every signing call using fresh random `ρ`, offline recovery using only public `(pk_true, y', msg, sig)`):
1. **Unmodified controls (`uBlockith-d3-256f`, `SM4th-EM-d2-128f-loose`):** NGCC `sig_sign` is unaffected (`verify(true_pk) == 0`, `verify(wrong_pk) == -1`); unmodified `*_unpacked_sign_with_randomness` with perturbed `owf_output` passes unmodified `verify(wrong_pk) == 0` due to `sign-05-1`; unmodified `SM4th-EM-d2` honest prover/verifier confirms `ã_0^P != ã_0^V` and `ã_0^P ⊕ ã_0^V == u_star_1 · Δ^2` byte-for-byte.
2. **`uBlockith-d3-256f` (ONLY `sign-05-1` `ã_0` hash fix, zero edits to prover/verifier/constraints/`ublockith_d3_256f.c`):** Pushing the optimal `(0x4, 0x8)` inverse-S-box nibble differences through the forward linear layer `M` in 16 four-nibble groups (2 calls/group) recovers all 256 bits of the final inverse-S-box input `U`, hence `rk[24] = pk_out ⊕ M(U)`, and inverts the 24-round uBlock-256/256 key schedule back to the **full 256-bit master key `rk[0]`** in **32 calls** (`4,542` offline hashes, worst case `8,192`, `5.67 s`), producing a fresh-message forgery accepted (`0`) by `sig_verify` (1-bit message flip rejected `-1`).
3. **`SM4th-d3-128f-loose` (ONLY `sign-05-1` `ã_0` hash fix):** Rounds 31 and 30 have degree-2 I/O constraints whose clear values are absorbed into `ã_2`, but Rounds 29 and 28 involve degree-2 anchor words (`X[29]`, `K[32]`) and leak at `Δ^3`. Perturbing `X[33]` (`out[8..11]`) and `X[32]` (`out[12..15]`) via `SM4_L` recovers all **8 secret S-box input bytes** of Rounds 29 and 28 in **8 calls** (`2,048` offline hashes, `256`/byte, `0.74 s`), matching ground truth byte-for-byte.
4. **`SM4th-EM-d2-128f-loose` (`sign-05-1` fix + 2-line `d = 2` `q_star` fix):** All four final rounds (`31..28`) leak at `Δ^2`. Perturbing `X[35]`, `X[34]`, `X[33]`, and `X[32]` one byte at a time (subtracting previously recovered later-round residuals) recovers all 16 S-box input bytes of Rounds 31–28 in **16 calls** (`4,096` offline hashes, `256`/byte, `0.45 s`), algebraically solves for `(X[32], X[33], X[34], X[35])` in closed form with zero brute force, recovers the **full 128-bit master key `k = ct ⊕ y_true`**, and produces a fresh-message forgery accepted (`0`) by `sig_verify` (1-bit flip rejected `-1`).

Fix: Derive `pk` exclusively from `sk` (or verify `pk == OWF(sk)` before signing and return an error on mismatch) in the `SM4th.Sign`, `uBlockith.Sign`, and `Vistrutith.Sign` specifications and in every exported `*_unpacked_sign_with_randomness`, `sm4th_sign`, `ublockith_sign`, and `vistrutith_sign_opt_*` entry point, alongside fixing `sign-05-1` and `SM4th-EM-d2`'s `d = 2` `q_star` mask (`bf_u_star_0` in prover, `q_star = q_star_0` in verifier).

### Reproducing

```sh
sh sign-05/reproduce_wrong_pk_key_recovery.sh
```

The standalone script audits all 28 reference and optimized trees, builds inside a temporary directory directly from `sign-05/Implementations/Reference_Implementation/`, runs the unmodified controls on `uBlockith-d3-256f` and `SM4th-EM-d2-128f-loose` (including the `u_star_1 · Δ^2` check), and executes all three end-to-end key-recovery witnesses under fresh randomness (~13 s total).

## sign-05-16: Withdrawn — SM4th-d3 unsynchronized prover/verifier globals show no independent unmodified-API failure

Severity: Info
Status: Withdrawn
Layer: Implementation
Affected: None through the unmodified API (withdrawn); all 8 SM4th-d3-128{s,f}-{loose,tight} trees (4 reference and 4 optimized) contain the unsynchronized sm4th_sm4_128.c globals, but sign-05-1 masks them from unmodified sig_sign/sig_verify
Discovery: Trivial
Exploitation: None through the unmodified public API (0/60 signing and 0/60 verification failures once g_bavc_scratch and g_vole_scratch are isolated, because sign-05-1 omits a0_tilde from chall_3); concurrent API failures appear only after patching sig_impl.c to bind a0_tilde per specification
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #396](https://github.com/ngcc-dev/ngcc-harness/issues/396)

Withdrawn on 2026-12-26. All 8 `sm4th_d3_128{f,s}_{loose,tight}` trees (4 reference, 4 optimized) keep per-call prover/verifier mode and challenge values in three unsynchronized file-scope globals in `sm4th_sm4_128.c`: `g_sm4_current_delta`, `g_sm4_current_delta_sq`, and `g_sm4_norm_verifier_mode` (lines 61–63 in reference `sm4th_d3_128f_loose`, 63–65 in reference `tight` and optimized `loose`, and 65–67 in optimized `tight`). `sm4_128_prover` writes `g_sm4_norm_verifier_mode = 0` (`:774`), `sm4_128_verifier` writes `g_sm4_norm_verifier_mode = 1`, `g_sm4_current_delta = bf_delta`, and `g_sm4_current_delta_sq = bfSSS_sqr(bf_delta)` (`:1283–1285`), and the shared `sm4_norm_*` constraint helpers read those globals during execution (`:263,265,384,669,707,1314`). All 8 `sm4th_em_d2_128*` trees have no such globals, and the 12 `ublockith*`/`vistrutith*` trees do not compile `sm4th_sm4_128.c`. This race is distinct from `g_bavc_scratch` and `g_vole_scratch` (`sign-05-7` and `sign-05-11`) and remains intact after those caches are isolated.

Built with the submitted Makefile flags (`-O3 -flto=auto -DNDEBUG` reference; `-O3 -march=native -flto=auto -mpclmul -DNDEBUG` optimized) without sanitizer and without calling `bavc.c` or `vole.c`, isolated two-thread concurrent `sm4_128_prover` + `sm4_128_verifier` runs corrupted 499/500 reference (498/500 optimized) prover `(a0_tilde, a1_tilde, a2_tilde)` outputs and 1/500 reference (2/500 optimized) verifier `a0_tilde` outputs; concurrent `sm4_128_verifier` + `sm4_128_verifier` runs corrupted 500/1,000 verifier `a0_tilde` outputs in both trees (272+228 reference, 259+241 optimized), versus 0/60 mismatches in single-threaded controls.

In unmodified code, however, `sign-05-1` omits `a0_tilde` from `hash_challenge_3_init`/`hash_challenge_3` (`sig_impl.c:104–113,457–468,654–679`), so corrupting `(a1_tilde, a2_tilde)` in the prover or `a0_tilde` in the verifier does not cause unmodified `sig_verify` to reject on its own; unmodified public-API failures in the original report were therefore driven by `g_bavc_scratch`/`g_vole_scratch` (`sign-05-7`/`sign-05-11`). In public-API isolation on reference `sm4th_d3_128f_loose` (`-O3 -flto=auto -DNDEBUG`, DRBG mutex-serialized, `g_bavc_scratch` and `g_vole_scratch` made `_Thread_local`, `sm4th_sm4_128.c` unmodified), unmodified `sig_impl.c` gave 0/60 `sig_sign` rejections and 0/60 `sig_verify` failures despite emitting invalid QuickSilver proofs. Only after patching `sig_impl.c` to bind `a0_tilde` into `chall_3` per specification (`SM4th.Sign` physical p. 60, `SM4th.Verify` p. 63) did racing the three `sm4th_sm4_128.c` globals corrupt 25/80 `rc = 0` `sig_sign` outputs (rejected by single-threaded `sig_verify`) and fail 55/80 concurrent honest `sig_verify` calls in sign+verify and 80/160 (49+31) in verify+verify, with 0/80 forged unsigned-message acceptances (making those three globals `_Thread_local` eliminated all failures: 0/80 sign, 0/80 SV, 0/160 VV, 0/80 forged). Under the concurrency classification policy (rate what concurrent calls through the unmodified API do at shipped flags), because no independent unmodified-API failure is shown without patching `sig_impl.c`, this ID is withdrawn and retained as `Info` to record the latent globals for hardening when `sign-05-1` is repaired.

Fix: When repairing `sign-05-1`, pass `verifier_mode`, `delta`, and `delta_sq` in a stack-local context struct through `sm4_128_prover`, `sm4_128_verifier`, and the `sm4_norm_*` helpers instead of file-scope globals.

### Reproducing

```sh
sh sign-05/reproduce_sm4_norm_global_race.sh
```

The standalone script audits all 28 trees (confirming 8 `sm4th_d3_128*` trees with the globals, 8 `sm4th_em_d2*` trees without them, and 12 non-SM4 trees), runs isolated concurrent `sm4_128_prover`/`sm4_128_verifier` checks with single-threaded controls at shipped `-O3 -flto=auto -DNDEBUG` without sanitizer, and runs public-API isolation builds confirming `0` unmodified-API failures due to `sign-05-1` masking alongside the patched-`sig_impl.c` failures and clean TLS controls.

## sign-05-17: uBlockith and Vistrutith batch-H1 scratch global races under concurrent calls and strips OOM checks under NDEBUG

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: 10 of 28 Chinith trees (reference and optimized `ublockith_d3_256f`, `ublockith_em_d3_256f`, `ublockith_em_d3_256s`, `vistrutith_d3_512f`, `vistrutith_d3_512s`); reference `ublockith_d3_256s` guards the global under undefined `SM3_ACCE` and is unaffected in shipped builds, and the other 17 trees omit it
Discovery: Trivial
Exploitation: Concurrent `bavc_commit`, `sig_sign`, or `sig_verify` calls silently corrupt H1 commitment digests, returning status 0 with invalid signatures and failing honest verification; 0 forged unsigned-message acceptances and no key exposure shown; under shipped `-DNDEBUG`, a `pseudohash` OOM also strips `assert(h1_rc == 0)` and makes `sig_sign` return 0 with an invalid signature
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #443](https://github.com/ngcc-dev/ngcc-harness/issues/443)

Across 10 of 28 Chinith trees — both reference and optimized `ublockith_d3_256f`, `ublockith_em_d3_256f`, `ublockith_em_d3_256s`, `vistrutith_d3_512f`, and `vistrutith_d3_512s` — `bavc.c` keeps batch-H1 scratch memory in unsynchronized file-scope globals `g_h1_batch_scratch` and `g_h1_batch_scratch_cap` (`ublockith_d3_256f/bavc.c:28–29`), reserved via `bavc_h1_batch_scratch_reserve` (`:31–42`) and written by `h1_finalize_batch4_same_len_portable` (`:47–91`, called from `bavc_commit_em` at `:418` and `bavc_reconstruct_em` at `:863`). Unlike `g_bavc_scratch` and `g_vole_scratch` (`sign-05-7` and `sign-05-11`), `g_h1_batch_scratch` lives in distinct functions, breaks concurrent `bavc_commit` and `sig_sign` (which `sign-05-7` never touches), and persists after `g_bavc_scratch` and `g_vole_scratch` are isolated. An eleventh file containing the symbol, `Reference_Implementation/ublockith_d3_256s/bavc.c:31–46`, guards it inside `#ifdef SM3_ACCE` which is undefined in shipped Makefiles (and `auxfunc_acce.h` is absent in that tree), so only 10/28 trees are active in shipped builds (verified 0/40 concurrent mismatches on reference `ublockith_d3_256s`); the remaining 17 trees omit `g_h1_batch_scratch`.

Built at shipped `-O3 -DNDEBUG` (plus `-march=native` on optimized) without sanitizer, two-thread concurrent `bavc_commit` calls (which never touch `g_bavc_scratch` or `g_vole_scratch`) corrupted `bavc.h` in 364/400 calls on reference `ublockith_d3_256f`, 394/400 on optimized `ublockith_d3_256f`, and 74/80 on reference `vistrutith_d3_512f`, against 0/20 in single-threaded controls, 0/40 on reference `ublockith_d3_256s`, and 0/400 when `g_h1_batch_scratch` and its capacity were made `_Thread_local`. In public-API isolation on reference `ublockith_d3_256f` (DRBG mutex-serialized, `g_bavc_scratch` and `g_vole_scratch` made `_Thread_local` so only `g_h1_batch_scratch` raced), concurrent `sig_sign` + `sig_sign` returned `rc = 0` with invalid signatures rejected by single-threaded `sig_verify` in 59/60 calls, concurrent `sig_verify` + `sig_verify` failed 40/60 honest verifications (22/30 + 18/30), and concurrent honest + unsigned-message `sig_verify` accepted 0/30 forged messages; making `g_h1_batch_scratch` `_Thread_local` reduced all failure counts to 0/60, 0/60, and 0/30. Because `g_h1_batch_scratch` buffers only leaf commitments hashed into `bavc.h` (never `sd`, `u`, or the witness), no signing-key leakage or forgery occurs.

Additionally, all shipped `sign-05` Makefiles default to `-DNDEBUG`, which strips `assert(p)` (`bavc.c:39`) and `assert(h1_rc == 0)` (`:448,479,527,558,960,974`) after `h1_finalize_batch4_same_len_dispatch`. On reference `ublockith_d3_256f` at `-O3 -DNDEBUG`, failing one `auxfunc.c:232` `pseudohash` allocation (`16,384–17,000` bytes) during `sig_sign` caused `sig_sign` to return `0` with an invalid signature (unfaulted `sig_verify` returned `-1`), while the same failure in `sig_verify` failed closed (`-1`).

Fix: Allocate the batch-H1 scratch buffer per call (or on the stack/context) instead of in file-scope globals, and check both allocation and `h1_finalize_batch4_same_len_dispatch` return codes explicitly rather than via `assert()`.

### Reproducing

```sh
sh sign-05/reproduce_h1_batch_scratch_race.sh
```

The standalone script audits all 28 trees (10 active, 1 `#ifdef SM3_ACCE`-guarded, 17 absent), runs direct `bavc_commit` concurrency and controls at shipped `-O3 -DNDEBUG` without sanitizer, runs public-API isolation on reference `ublockith_d3_256f` with a full TLS control, and confirms the `-DNDEBUG`-stripped `assert(h1_rc == 0)` `pseudohash` OOM behavior.

## sign-05-18: Shipped -DNDEBUG builds strip assert(mu) and assert(bavc->h), making sig_sign omit hash inputs on malloc OOM and return 0 with an unverified signature

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 14 SM4th, uBlockith and Vistrutith parameter sets, reference and optimized implementations (28/28 shipped Makefiles define -DNDEBUG)
Discovery: Moderate
Exploitation: Under single-site candidate-owned malloc OOM on mu (32–128 B) or bavc->h (32–80 B), sig_sign silently skips writing and absorbing that digest and returns 0 with a corrupted signature; representative Reference/Optimized sm4th_d3_128f_loose runs rejected the signed message, a second message, and the empty message (-1), with no secret-key leakage or forgery demonstrated, while failing bavc->com, bavc->sd, or bavc.sd under -DNDEBUG dereferences NULL and crashes with SIGSEGV
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #571](https://github.com/ngcc-dev/ngcc-harness/issues/571)

All `28 / 28` shipped `Makefile`s across `Reference_Implementation` (`14`) and `Optimized_Implementation` (`14`) set `NDEBUG ?= 1` and append `-DNDEBUG` to `CFLAGS` (building without `-DNDEBUG` fails to compile in `vole.c`). Consequently, every shipped build compiles out `assert(mu);` after `uint8_t* mu = malloc(params->lambda_bytes * 2);` in signing and verification (`sig_impl.c:347–348,553–554` in SM4th, plus the corresponding functions in `utils_ublock/sig_impl_ublock.c` and `utils_vistrutah/sig_impl_vistrutith.c`), as well as `assert(bavc->h && bavc->com && bavc->sd);` in `bavc.c` (`:302–306` in `sm4th_d3_128f_loose`, and `bavc_commit_em` / `bavc_reconstruct` across the remaining trees).

In `random_oracle.c` (`28 / 28` trees), `new_hash_update` (`:116–122`) and `new_hash_squeeze` (`:168–171`) guard `NULL` pointers with silent early returns (`if (!input || ...) return;` and `if (!dst || !len) return;`). When `malloc` returns `NULL` for `mu` (`32`, `64`, or `128` B) or `bavc->h` (`32`–`80` B) during `sig_sign`:

- On `mu` OOM, `H2_0_final` → `new_hash_squeeze` skips writing `mu`, `hash_r_iv` (`H3`) and `hash_challenge_1` (`H2_1`) absorb `0` bytes for `mu` via `new_hash_update`, `free(NULL)` is a C-standard no-op, and `sig_sign` returns `0` (success) with a message-independent corrupted signature (two distinct messages signed under the same DRNG seed produce `100%` byte-identical signatures). Unfaulted `sig_verify` always allocates and absorbs a `2 * lambda_bytes`-byte `mu` (never `0` bytes, unlike `sign-05-8` where `realloc` dropped the message before `H2_0_final`); in the representative runtime checks, it rejected (`-1`) the faulted signature for the signed message, a second message, and the empty message `""`.
- On `bavc->h` OOM, `H1_final` skips writing `bavc->h`, `H2_1` absorbs `0` bytes in place of `bavc->h`, `free(NULL)` is a no-op, and `sig_sign` likewise returned `0` with a corrupted signature rejected (`-1`) by unfaulted `sig_verify` in the representative signed-message and empty-message checks.
- By contrast, when `malloc` fails for `bavc->com` or `bavc->sd` in `bavc_commit` (or `bavc.sd` in `sig_verify`), the stripped `assert` leads immediately to a `NULL`-pointer dereference (`SIGSEGV`).

Dynamic fault injection was limited to Reference and Optimized `sm4th_d3_128f_loose`; the other 26 trees are source-audited only. Message independence was observed for two messages under the same DRNG seed in that representative build, not proven for every parameter set and message.

In those representative runs, no faulted signature verified in the tested checks and no secret-key recovery or forgery was demonstrated (`Q1 = No` for the tested fault model, distinct from `sign-05-8` and `sign-05-12` and matching `sign-05-17`), supporting Low without an all-tree runtime claim.

Fix: Replace every `assert()` on heap allocations in `sig_impl*.c`, `bavc.c`, and `vole.c` across all 28 trees with explicit runtime `if (!ptr)` checks that free partial allocations and return a non-zero error code (or stack-allocate small fixed-size digests such as `mu` and `bavc->h`), and make `random_oracle.c` propagate errors rather than silently ignoring `NULL` buffers.

### Reproducing

```sh
sh sign-05/reproduce_ndebug_malloc_oom_sign.sh
```

The standalone witness audits all `28 / 28` Reference and Optimized trees, compiles unmodified Reference and Optimized `sm4th_d3_128f_loose` in a temporary directory with shipped `-DNDEBUG` and `-Wl,--wrap=malloc`, and verifies `mu` and `bavc->h` silent-`0` invalid-signature emission (plus `bavc->com` `NULL`-dereference `SIGSEGV`) against unfaulted controls (< 3 seconds).
