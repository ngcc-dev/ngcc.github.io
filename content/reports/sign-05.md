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
