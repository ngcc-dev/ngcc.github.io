<!-- synchronized report: sign-24/report.md -->
Candidate: Sigurd
Family: Code-based (regular syndrome decoding)
Archive: [Sigurd.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Sigurd.zip) (SHA-256: `443ab14257658d89a60e14ad0d4b7f4df9fcdd06da4f42fcb29bbbfc75a97153`)

## sign-24-1: Chunked Reed–Solomon encoding reveals the signing witness

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Sigurd-128, -256, and -512 reference implementations
Discovery: Moderate
Exploitation: Witness recovery and accepted fresh-message forgeries from 4–8 ordinary signatures in independent tests
Credit: Guoxiao Liu (Tsinghua University); independently Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance; independently Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25
Original source: [Feussner's pqc-forum post and attached analysis](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2lO14yYyDK4/m/UYKYkWM7BAAJ)
Follow-up source: [Sigurd team's confirmation and repair](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5DEREMB3PTPDFONWGHOJ4MQR4OP3V3AQ/)

The specification's vector commitment pads the witness with fresh random tail elements and applies one Reed–Solomon encoding. The submitted `RS_encode` instead divides the input into 32 independently encoded chunks (`sig_core.c:640–745` in Sigurd-128; the same structure appears in the other reference sets). Early chunks contain only the unchanged witness prefix; the fresh tail cannot hide their evaluations. Signatures expose selected encoded-witness symbols, so openings accumulated across signatures interpolate those chunks. The public syndrome then determines the short remaining witness suffix. An independent whole-scheme witness recovered all 217/458/946 blocks from 4–8 ordinary signatures and forged a fresh message accepted by each submitted verifier; changing one recovered one-hot block made the control forgery reject. The flaw is in the submitted encoding, not the specified single-code construction.

The Sigurd team confirms that Guoxiao Liu first disclosed the issue privately and that Feussner and Saarinen found it independently shortly afterward. The frozen archive above remains the target of this finding.

### Proposed fixes

The [Sigurd team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5DEREMB3PTPDFONWGHOJ4MQR4OP3V3AQ/) proposes replacing the 32 short codes with one global Reed–Solomon code in every parameter set, regenerating the KATs, and making the evaluation domain explicit. This section records the proposal without evaluating it. The post gives the updated code at `github.com/QinLangT/Sigurd`, which was not evaluated.

### Reproducing

```sh
make -C sign-24 exploit
tools/reproduce.sh sign-24
```

The [independent driver](https://github.com/ngcc-dev/ngcc-harness/blob/dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/security/sigurd_chunk_recovery.c) queries `sig_sign` for ordinary signatures, parses only public transcripts, interpolates witness-only chunks, solves the remaining public-syndrome system, and calls the submitted `Prover` with the recovered witness. The original [forum analysis](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2lO14yYyDK4/m/UYKYkWM7BAAJ) reports broader 35-key testing; our witness tests two different keys at each level.

## sign-24-2: Zero 16-bit challenge exposes the signing witness

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Sigurd-128, -256, and -512
Discovery: Moderate
Exploitation: An unmodified Sigurd-128 signer naturally reached zero after 3,458 same-key signatures in one test stream, exposing the witness; the expected query count is about 2^16
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06
Follow-up source: [Sigurd team's 2026-10-10 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KZ6F7H6D7SFO6KUFF2E4UH3YKACH3AE4/)

The submitted implementation takes `zeta` from a 16-bit expansion word without excluding zero (`Sigurd-128/sig_core.c:1711–1728`, `Sigurd-256/sig_core.c:1717–1734`, and `Sigurd-512/sig_core.c:1717–1733`). The specification does not prescribe this scalar width or a `zeta`-scaled mask; its extension-field requirement is `ιτ > λ` precisely so the challenge and masking space is sufficiently large (physical p. 17). The code's final public response is `G = E + zeta * F` (`Sigurd-128/sig_core.c:1408–1452`). When `zeta=0`, masking term `F` disappears. The public response, public transcript, one-hot witness-block constraints, and public syndrome then form a linear system for the signing witness. Under the intended random-oracle interpretation of the XOF word, each signature has probability 2^-16 of this event. The signing and verification paths do not resample or reject zero. A recovered witness suffices for signing independently of the secret seed.

In a natural run, the unmodified Sigurd-128 signer reached `zeta=0` on the 3,458th signature of one same-key worker stream. Its submitted verifier accepted that signature, and a solver using only the public key, message, signature and derived transcript recovered the exact witness, checked against the secret kept separately. The run used parallel worker streams sharing that key; 3,458 is the count in the successful stream, not the aggregate across workers. No fresh-message forgery was executed. Independently, forced-zero test builds at all three levels yielded full-rank systems and exact witness recovery (ranks 1302/1302, 2748/2748 and 5676/5676). Same-seed nonzero controls were inconsistent and yielded no witness. The natural run confirms the trigger at 128; the higher levels are supported by source identity and forced-zero tests, not a natural long run.

### Proposed fixes

The [Sigurd team's 2026-10-10 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KZ6F7H6D7SFO6KUFF2E4UH3YKACH3AE4/) says its revised implementations take the first nonzero challenge word and make that rule explicit in the revised specification. It reports unchanged test vectors. The revision is recorded without evaluation. The reply gives the updated code at `github.com/QinLangT/Sigurd`, which was not evaluated.

### Reproducing

```sh
bash sign-24/reproduce_zero_zeta.sh
python3 sign-24/reproduce_natural_zero.py
```

Both wrappers build only in fresh temporary directories, with no changes to the submitted source tree. The first runs forced-zero and unforced controls at every level; the second uses up to 14 native workers to find a natural zero at 128. `solve_zero_zeta.py` receives only the public-equation file, and a separate file is used solely to check its recovered answer.

## sign-24-3: Signing rebuilds the public state with secret-dependent control flow

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Sigurd-128, -256, and -512, reference and optimized implementations
Discovery: Moderate
Exploitation: Source inspection and execution profiling establish repeatable control flow depending on the long-term witness; no timing or cache observation, witness recovery, or forgery is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-17
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DIUN6YFVFWQRI556USJFCCEELQ5FXGXR/)
Follow-up source: [Sigurd team's 2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/)

Every signing operation calls `sig_build_public_state_direct`, which expands the secret `e_seed` into the long-term error vector `e` and evaluates the public matrix on it. Inside the public-matrix loop, all six submitted implementations branch on `e_bits[col]` before conditionally updating `y_bits` (`Reference_Implementation/Sigurd-128/sig_core.c:567,589–592`; corresponding reference lines 573,595–598 at 256/512; optimized lines 2271–2274, 2120–2123 and 2324–2327). The branch condition is therefore secret and repeats under every signature made with one key. Replacing the conditional update with a masked or unconditional XOR is a local implementation change.

The forum post reports callgrind profiles in which the body count changes when only the secret portion of a hybrid key changes and remains stable across messages and signing randomness for one key. Its statement that this count equals the Hamming weight of `e` is not literal: `random_e` sets exactly one position in each six-coordinate block, so the weight is fixed. Because the secret branch is nested under the public matrix-bit branch, the count is instead a public-matrix-weighted function of the secret support. This correction does not remove the secret-dependent control flow. No externally observable timing or cache channel, and no route from the aggregate counts to key recovery, was demonstrated; the finding is Low under the side-channel policy.

### Proposed fixes

In their [2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/) (`github.com/QinLangT/Sigurd`, commit `c699fa02ee`), the Sigurd team reports replacing secret-dependent branches and secret-indexed writes on `e` across all six trees (`sig_build_public_state_direct`, `embed_e_raw`, `random_e`, and `generate_y`) with branchless/masked arithmetic. This section records the team's announcement without evaluating commit `c699fa02ee`.

### Reproducing

```sh
python3 sign-24/reproduce_secret_branch.py
```

The certificate checks all three reference and all three optimized sources for the fixed-weight secret expansion, the signing-time state reconstruction, and the conditional update on `e_bits`. It does not replay the reporter's callgrind measurements.

## sign-24-4: Field multiplication indexes 64K-entry tables with secret operands

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Sigurd-128, -256 and -512; reference and optimized implementations
Discovery: Trivial
Exploitation: Local cache or address trace of witness- and mask-dependent table indices during signing; no recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
Every GF(2^16) multiplication in the prover is a logarithm-table product: `mul_gf2_16` returns early if either operand is zero and otherwise computes `gf_exp_table[gf_log_table[a] + gf_log_table[b]]` (`sig_core.c:184–201`). The Reed–Solomon encoder has its own copy (`rsencode.c:116–124`), and the optimized trees use the same construction. Each table has 2^16 16-bit entries.

Signing multiplies and encodes the embedded witness and the per-signature masks with these functions. The table addresses and the zero test therefore depend on secret operands, and with 128 KB tables a cache-line observation narrows the logarithm of an operand considerably. This is separate from the control-flow dependence of sign-24-3. No recovery was built.

Constant-time fix (moderate): use carry-less multiplication, or a bit-sliced multiplier with masked reduction.

### Reproducing

```sh
d=sign-24/Implementations/Reference_Implementation/Sigurd-128
sed -n '184,201p' "$d/sig_core.c"; sed -n '116,124p' "$d/rsencode.c"
```

This is a source witness.

## sign-24-5: Signature deserialization under-checks the length and over-reads a short signature

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Sigurd-128, -256 and -512; reference and optimized implementations
Discovery: Trivial
Exploitation: Out-of-bounds read of a caller-supplied short signature during verification; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-20
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/66R4HUTQO7P5PO3U52BC4QAHECJVPOUJ/)
Follow-up source: [Sigurd team's 2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/)

`sig_verify` passes the caller's signature length to `sig_deserialize_signature` (`SIG_AlgorithmInstance.c:571` in the reference Sigurd-128). That function first requires only the root hashes, two raw polynomials and 4 bytes (`:359`): 108, 452 and 1,156 bytes at the three levels. It then unpacks `2*SIGMA_REPETITIONS + 6 + N_PRIME_LEN` more polynomials and the 4-byte proof-hash count at fixed offsets (`:364–392`) before it checks the length again (`:398`). That prefix is 8,468, 22,500 and 84,932 bytes, so any signature length between the two bounds is read out of bounds. The other five trees have the same code.

Under AddressSanitizer, signatures in heap buffers of exactly the entry bound, and one byte short of the fixed prefix, gave heap-buffer-overflow reads in all six trees. An honest Sigurd-128 signature verified at full length and overflowed when cut to 108 bytes. Lengths below the entry bound and the full prefix were rejected cleanly. Only signature bytes are read out of bounds; the destination arrays are fixed-size. Callers that pass complete signatures are unaffected.

### Proposed fixes

In their [2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/) (`github.com/QinLangT/Sigurd`, commits `38b05c9fa8` and `c699fa02ee`), the Sigurd team reports validating the full fixed prefix plus the `opennum * RAW_POLY_BYTES` opening block (including the new 4-byte `mask_nonce` in Sigurd-256 and -512) at entry to `sig_deserialize_signature` across all six trees. This section records the team's announcement without evaluating those commits.

### Reproducing

```sh
sh sign-24/reproduce_short_signature.sh
```

## sign-24-6: Signing and verification use static workspaces and fail, crash or accept an altered message under concurrent calls

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Sigurd-128, -256 and -512, reference and optimized implementations (source); run for Sigurd-128; altered-message acceptance, crashes and swapped signatures in the optimized implementation only
Discovery: Moderate
Exploitation: In the optimized implementation, while other threads verify a genuine signature, a concurrent verification of that signature on a one-bit-altered message returned success in 0.1% to 0.6% of calls, depending on the test driver; honest signatures are rejected in both implementations; concurrent signing returns invalid signatures with status 0, and with one key the optimized signer can return the signature on another caller's message
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; optimized-tree crashes and altered-message acceptance by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to signing by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-23
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5BVPSZDVXABUO5JUUZF6RAK76OPLE5A3/)
Follow-up source: [GitHub issue #239](https://github.com/ngcc-dev/ngcc-harness/issues/239); [Sigurd team's 2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/)

The reference `RS_encode` copies its input into one static workspace, encodes in place and copies the result out (`g_rs_workspace`, `Sigurd-128/sig_core.c:55,640–745`); the verifier calls it on the signature's `w` polynomial (`:1071`). The optimized `sig_verify` runs the whole verifier on a static `g_cached_verifier_workspace` and reads a static per-key cache (`SIG_AlgorithmInstance.c:70–74,622,664,679`). Nothing locks this state. The ICCS API does not promise thread safety.

With four threads each verifying its own honest signature, about 77% of verifications failed in the reference Sigurd-128 and about 90% in the optimized tree, with the submitted flags and with GCC 15.2 and Clang 21.1. Every single-thread control passed. The optimized tree also terminated: `sig_hash_ctx_update` aborts on its capacity check (`sig_core.c:193–197`), and a worker thread segfaulted in `raw_collect_nonzero_terms` (`:347`). When all threads shared one key and genuine signature, the optimized tree accepted that signature for a message with one bit flipped 27 times in 28,000 such calls; single-threaded, all 27 were rejected. With different keys in the threads, and in the reference tree, no altered input was accepted. Whether other messages can be accepted the same way was not tested.

Extended on 2026-12-12: signing uses the same kind of state. The reference signer encodes v̂′ and ê′ through `RS_encode` (`Commitment_Raw`, `sig_core.c:929–947`). The optimized `sig_sign` runs `Prover` on the static `g_cached_prover_workspace` and, when the caller's key is the cached one, reads the static `g_sign_state_cache`, which a call with another key rewrites (`SIG_AlgorithmInstance.c:71,73,515–524,541,548,558`). With the ICCS DRBG serialised, the reference Sigurd-128 returned status 0 with an invalid signature in 1,999–2,000 of 2,000 two-key calls released together, 333–345 of 2,000 free-running, and every one-key call. With one key and two messages, the optimized signer gave about half of all calls the byte-identical signature that the other thread received, valid only for that thread's message; with two keys it returned 403–640 invalid signatures per 2,000 free-running calls. No output verified under the other key for the caller's message, or under the caller's key for a message of an overlapping call of the other thread (4,000 reference and 6,000 optimized two-key calls). One thread returned only valid signatures.

### Proposed fixes

In their [2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/) (`github.com/QinLangT/Sigurd`, commit `c699fa02ee`), the Sigurd team reports moving optimized per-call workspaces and key caches into thread-local storage cleaned up via `pthread_key` destructors, guarding one-time initialization with `pthread_once` / atomics, eagerly initializing read-only tables in `sig_run_self_test()`, replacing Sigurd-512's static `g_open_selection_pool` with a stack array, and serializing `drng_algorithm` access across all six trees. This section records the team's announcement without evaluating commit `c699fa02ee`.

### Reproducing

```sh
sh sign-24/reproduce_thread_race.sh
sh sign-24/reproduce_sign_race.sh
```

The witness checks the static workspaces in all six trees, builds the reference Sigurd-128 in a temporary directory with the Makefile's `CFLAGS`, and prints failed and total honest verifications for one thread and for four threads. The count varies between runs. It then builds the optimized Sigurd-128 with the Makefile's `OPT_CFLAGS` (skipped without AVX2) and runs 32 child processes in which, for 500 rounds, three threads verify the genuine message and a fourth verifies the same signature on the message with one bit flipped; it prints how often the altered message was accepted, the single-thread controls and how many children aborted or segfaulted. In one run, 89 of 15,565 altered verifications were accepted and 2 of the 32 children aborted. The whole witness takes under a minute. The second builds Sigurd-128 from both trees, runs one-thread controls, two- and one-key signing rounds, and checks every output against both keys and the overlapping requests; about 25 seconds.

## sign-24-7: Rejected signatures leave verifier threads unjoined, leaking their stacks and crashing the verifier under load

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Sigurd-128 and Sigurd-512 optimized implementation (leak at both, crash shown at Sigurd-128); Sigurd-256 optimized and the reference trees verify without threads
Discovery: Trivial
Exploitation: Each rejected signature that fails a Merkle group leaves one (Sigurd-128) or up to seven (Sigurd-512) 8 MiB thread stacks mapped, and under CPU load a Sigurd-128 worker that outlives the call crashes the process; no wrong verdict seen
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; plain-build crashes by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-04
Original source: [GitHub issue #65](https://github.com/ngcc-dev/ngcc-harness/issues/65)
Follow-up source: [Sigurd team's 2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/)

`Commitment_Open_Verifier_Raw` starts one thread per Merkle group, 2 at Sigurd-128 and 8 at Sigurd-512. Each thread gets a pointer into the local arrays `tasks[]` and `w_encoded_open[]` (Sigurd-128 `sig_core.c:1635,1637,1675,1696`; Sigurd-512 `:1532,1534,1571,1592`). The join loop returns 0 at the first failed group without joining the later threads (`:1714–1724`; Sigurd-512 `:1610–1620`). Those threads keep their stacks mapped for the life of the process. They can still read `tasks[]`, and write `tasks[i].success`, after the frame that holds them has returned. A full-length signature whose opened values are altered fails group 0, since no challenge hashes those values. At Sigurd-128, a genuine signature checked against another message also leaks a thread every time.

With the Makefile's `OPT_CFLAGS` under GCC 15.2 and Clang 21.1:
- Each rejected Sigurd-128 verification added one 8 MiB stack to VmSize, and each Sigurd-512 verification with all opened values altered added seven. Resident memory grew 8–24 KiB per stack, and genuine verifications added nothing.
- Under an address-space limit of VmSize + 1 GiB, 200 rejections left no room for a 256 MiB allocation that had succeeded before. Sigurd itself then verifies the groups inline (`:1700–1703`) and stays correct.
- With the CPUs loaded, 19 and 20 of 20 processes in two GCC runs died of SIGSEGV in an unjoined worker thread. Each process verified the altered signature 30 times and cleared a local array after every call. With the genuine signature, none died.
- AddressSanitizer with `detect_stack_use_after_return=1` reports a stack-use-after-return on `tasks`.

No verdict changed in 2,000 interleaved rounds per compiler. No crash was seen at Sigurd-512, whose threads finished before the call returned. The stray write is a 4-byte 0 or 1 into reused stack, and no effect beyond the crash was shown.

Fix: join every launched thread before testing any `tasks[i].success`.

### Proposed fixes

In their [2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/) (`github.com/QinLangT/Sigurd`, commit `c699fa02ee`), the Sigurd team reports unconditionally calling `pthread_join()` on every launched Merkle-group worker thread in `Commitment_Open_Verifier_Raw` before returning on failure. This section records the team's announcement without evaluating commit `c699fa02ee`.

### Reproducing

```sh
sh sign-24/reproduce_unjoined_threads.sh
NGCC_LONG=1 sh sign-24/reproduce_unjoined_threads.sh
```

The witness checks the join loop in both trees and builds them with the Makefile's `OPT_CFLAGS`. It compares the VmSize growth of genuine and rejected verifications, and shows an address-space limit being exhausted. It also prints the AddressSanitizer report for information. It takes about 30 seconds. `NGCC_LONG=1` adds the crash step, which loads every CPU, uses a genuine-signature control, and counts worker-thread crashes; their number depends on scheduling.

## sign-24-8: The degree-6 regularity check has no margin at ιτ = λ, so Sigurd-256 and -512 forgeries cost less than their targets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Sigurd-256 and Sigurd-512 specification, reference and optimized implementations
Discovery: Moderate
Exploitation: A key-free forgery needs about 2^253.4 (Sigurd-256) or 2^509.4 (Sigurd-512) Fiat–Shamir trials, each one hash and one XOF call; scaled runs produced accepted forgeries
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; scaled end-to-end forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #174](https://github.com/ngcc-dev/ngcc-harness/issues/174)
Follow-up source: [Sigurd team's 2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/)

The regularity proof (Algorithm 5.2, physical pp. 25–26) checks an identity of degree B = 6 in the challenge Δ ∈ F_{2^ιτ}. Lemma 5.2 (p. 26) gives soundness error (B+1)/2^ιτ, but the parameter rule asks only ιτ ≥ λ (p. 15), and Table 2 (p. 30) takes ιτ = λ = 256 and 512. Δ is hashed from the response coefficients G (reference Sigurd-256 `sig_core.c:1929–1932`, identity at `:1954`; the other trees match).

A forger solves He = y from the public key for a binary e that is not block-regular and runs the commitment and syndrome layers honestly. The Δ^6 coefficient E = Σ τ_i F(e_i) is then nonzero. Sending G' = G + E·(X^6 + Π_k (X + z_k)) leaves a difference E·Π_k (Δ + z_k), so exactly six chosen values of Δ are accepted. Fresh roots give a fresh Δ, so each trial succeeds with probability 6/2^λ: 2^253.42 or 2^509.42 trials. Theorem 8.2's own bound, ε_reg + ε_Σ = 2^-252.83 or 2^-508.83 (p. 44), also misses the claim. Sigurd-128 (ιτ = 160) needs 2^157.4.

At full size, such an e passed the opening and syndrome checks and failed only the identity, which a planted G' satisfies at exactly its six roots. With Δ restricted to GF(2^16) in copies of signer and verifier, grinding hit a root after 12,398 (Sigurd-256) and 2,625 (Sigurd-512) trials, and both trees' scaled verifiers accepted the forgery. The margin counts hash calls; charging the roughly 13 or 33 SM3 compressions per trial would close it.

Fix: Require ιτ ≥ λ + ⌈log2(B+1)⌉, by enlarging τ or grinding three bits before Δ.

### Proposed fixes

In their [2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/) (`github.com/QinLangT/Sigurd`, commit `c699fa02ee`), the Sigurd team reports adding 3-bit proof-of-work grinding on a 4-byte little-endian `mask_nonce` serialized after `G_coeffs_raw` (`(fs_value_mask[0] & 0xE0) == 0`, `+4` bytes to signature size) across reference and optimized Sigurd-256 and -512, regenerating KATs and planning to update the specification. This section records the team's announcement without evaluating commit `c699fa02ee`.

### Reproducing

```sh
sh sign-24/reproduce_regularity_planting.sh
NGCC_LONG=1 sh sign-24/reproduce_regularity_planting.sh
```

The witness builds copies of all four trees, checks the full-size identity with honest and altered-message controls, then grinds and verifies the scaled forgery (about 50 seconds). `NGCC_LONG=1` adds a 2^20-trial rate measurement against a one-root control.

## sign-24-9: The single-code commitment pads Sigurd-128 and -512 with only Q_VC random coefficients, so a few signatures reveal the witness

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Sigurd-128 and Sigurd-512 specification (Table 2); the reference and optimized trees use the same tail lengths
Discovery: Moderate
Exploitation: With the encoder replaced by the specified single code, the submitted signer's witness was recovered from 4 (Sigurd-128) or 5 (Sigurd-512) ordinary signatures and fresh-message forgeries were accepted
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; end-to-end witness recovery and forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #179](https://github.com/ngcc-dev/ngcc-harness/issues/179)
Follow-up source: [Sigurd team's 2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/)

Algorithm 4.1 (physical p. 19) commits to one Reed–Solomon codeword padded with Q_VC + r random coordinates, which Appendix A.2 (pp. 52–53) needs to hide the Q_VC opened symbols and U(z); here r is the extension degree, 1 in Sigurd's hybrid F_sVOLE^(2^ιτ, 1, n+B) (p. 26), so p. 53 asks for uniformity over Q_VC + 1 values. Table 2 (p. 30) gives TAIL_LEN = 175, 193 and 293, of which tΣ + 5 are masks that other signature fields fix: aux_s through p_poly_s and the syndrome (Sigurd-128 `sig_core.c:1593`), r̂ through G = E + ζF (`:1441–1448`). That leaves 160, 172 and 256 padding coefficients against Q_VC = 160, 171 and 256, as `EXTRA_RANDOM_TAIL = opennum` sets at Sigurd-128 and -512 (`sig_core.h:43`, `:62`; optimized `:28`, `:42`).

At those two sets the dual weights λ_x = 1/(x^j0 · Π_{y≠x}(x − y)) over the opened points and z cancel every padding monomial, so Σ λ_x U(x) is affine in the 6n witness bits: 160 or 512 equations per signature. With the syndrome and one-hot rows the rank reaches 1,302 after 4 signatures and 5,676 after 5.

In the submitted reference code with only `RS_encode` replaced by one code of length N at g^(p+1), a solver given the public key, messages and signatures recovered the witness for three keys per set; its fresh-message forgeries were accepted, and moving one witness block made a forgery reject. Sigurd-256 (172 coefficients) and a Sigurd-128 copy with 161 cancel all but one padding monomial, and their systems are inconsistent. The submitted 32-chunk encoder is not one code; this defect remains once the encoding follows Algorithm 4.1.

Fix: Pad with Q_VC + 1 coefficients at Sigurd-128 and -512 (TAIL_LEN 176 and 294), as Sigurd-256 does.

### Proposed fixes

In their [2026-12-27 update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XU73L6V76RN3FAY7AVZ37HGQLOSVCCXA/) (`github.com/QinLangT/Sigurd`, commit `c699fa02ee`), the Sigurd team reports updating `EXTRA_RANDOM_TAIL` to `opennum + 1` in reference and optimized Sigurd-128 and -512 (`TAIL_LEN` 176 and 294; Sigurd-512 `group_size` 2478 → 2480), regenerating all six KAT files, and planning to update Table 2 in the revised specification. This section records the team's announcement without evaluating commit `c699fa02ee`.

### Reproducing

```sh
sh sign-24/reproduce_tail_deficit.sh
NGCC_LONG=1 sh sign-24/reproduce_tail_deficit.sh
```

The witness replaces only the encoder in temporary copies, signs through the tree's API, solves from public data and forges with the tree's `Prover` (about 40 seconds). Controls: a one-block-altered forgery, Sigurd-256, and Sigurd-128 with 161 coefficients. `NGCC_LONG=1` uses three keys.

## sign-24-10: Zero 16-bit interactive-check scalar γ_s exposes 144 witness equations per hit, recovering the signing witness

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Sigurd-128, -256, and -512 specification (§6 Algorithms 6.2, 6.4, 6.7, and 6.8), reference and optimized implementations
Discovery: Moderate
Exploitation: An unmodified optimized Sigurd-128 signer produced four natural γ_s = 0 hits across 20 workers in 6.28 s, recovering all 1,302 witness bits from public data alone and forging an accepted fresh-message signature; forced-zero tests recover the witness and forge fresh messages across all six reference and optimized trees (4/8/16 hits; modeled expected signatures 26,214.4 / 32,768.0 / 32,768.0, about 2^14.68–2^15.00)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #409](https://github.com/ngcc-dev/ngcc-harness/issues/409)

While abstract Algorithm 5.3 (Syndrome Σ-Check, physical p. 27) omits any masking scalar γ_s, normative Section 6 explicitly mandates drawing each γ_s as an unchecked 16-bit word: Algorithm 6.2 (`hash_to_rand_InterCheck`, physical p. 34) interprets the `*:intercheck` expansion stream as consecutive 16-bit words using the first word of each block as γ_s without excluding zero, and Algorithms 6.4, 6.7, and 6.8 (physical pp. 36–42) multiply the reserved interactive tail coordinates by γ_s with no resampling, abort, or rejection (Remark 6.2 specifies probability-1 completeness; Remark 6.3 claims stateless reuse for at least 2^64 messages). Unlike sign-24-2, where Algorithm 6.2 leaves ζ's bit width unspecified (`Layer: Implementation`), Section 6 fixes γ_s as a raw 16-bit word without excluding zero, so every conforming implementation is affected (`Layer: Design`). All six submitted `sig_core.c` files implement this directly: `hash_to_rand_InterCheck` loads `gamma_vec[i] = load_u16_be(...)` (reference `Sigurd-128:1692–1709` [`:1702`], `-256:1698–1715` [`:1708`], `-512:1699–1715` [`:1708`]; optimized `-128:2151–2168` [`:2161`], `-256:2000–2017` [`:2010`], `-512:2206–2222` [`:2215`]), `Interactive_Check_Raw_Prover` forms `gamma_e` via `scalar_mul_raw` (which zeroes the output when `gamma == 0`: reference `128:1554–1607` [`:1593`], `256/512:1560–1613` [`:1599`]; optimized `128:2019–2069` [`:2058`], `256:1866–1916` [`:1905`], `512:2071–2121` [`:2110`]), and `Interactive_Check_Raw_verify` checks only the response identity and `p_poly[s].coeffs[5] == 0` (reference `128:1614–1668` [`:1661`], `256/512:1620–1674` [`:1667`]; optimized `128:2075–2127` [`:2120`], `256:1922–1976` [`:1969`], `512:2127–2181` [`:2174`]).

Whenever `gamma_vec[s] == 0` in any of the `t_Σ = 10 / 16 / 32` repetitions of a signature, `gamma_e` vanishes identically and `p_poly[s]` becomes a known GF(2)-linear function of the witness `e`, exposing exactly 144 independent GF(2) witness equations per hit at all three parameter sets: 9 of 10 coefficients at Sigurd-128 (`coeffs[5]` is fixed by public `p_0`, while reduction `y^10 = y^4 + y^3 + x·y + 1` makes `p_poly[s]` evaluated at `y = 1` nontrivial), and 9 of 11 active coefficients `coeffs[0..10]` at Sigurd-256 and -512 (`coeffs[5]` is fixed by `p_0`, `p_poly[s]` evaluated at `y = 1` is implied by the public one-hot constraints, and `coeffs[11..RAW_POLY_LEN-1]` vanish identically). Combined with the public syndrome (`576 / 1,184 / 2,456` bits) and one-hot block constraints (`217 / 458 / 946` blocks; initial ranks `793 / 1,302`, `1,642 / 2,748`, and `3,402 / 5,676`, leaving `509 / 1,106 / 2,274` degrees of freedom), `4`, `8`, and `16` zero-γ hits supply `576`, `1,152`, and `2,304` equations (surplus `67`, `46`, and `30`; modeled rank-deficiency probability `≈ 2^-67`, `1.41 × 10^-14`, and `9.31 × 10^-10`). Under an ideal XOF (`p = 2^-16` per slot), the modeled expected signature counts are `k · 2^16 / t_Σ = 26,214.4` (`≈ 2^14.68`) at Sigurd-128 and `32,768.0` (`2^15.00`) at Sigurd-256 and -512 (exact discrete-signature `E[T_k] = 26,214.85`, `32,768.47`, and `32,768.48`).

In a natural unmodified run against `Optimized_Implementation/Sigurd-128` compiled with the submitted `OPT_CFLAGS` (including `-flto`, with no wrappers or edits), 20 forked worker processes signing distinct messages under one key pair collected four natural `gamma_vec[s] == 0` signatures in 6.28 s (slots 1, 7, 4, and 6 across workers; roughly 26.6k aggregate signatures). All four passed unmodified `sig_verify`. Given only `(pk, 4 messages, 4 signatures, slots)`, a public-data-only GF(2) solver reached rank `1,302/1,302` (`incons = 0`, rank gains `144 + 144 + 144 + 77`) and matched `1,302/1,302` bits of the ground-truth witness; signing a fresh message via `Prover` from `(pk, recovered_e)` passed unmodified `sig_verify` (return `0`), while shifting one block's one-hot bit rejected (`-1`). Independently, `-Wl,--wrap=pseudoXOF` forced-zero tests across all six unmodified reference and optimized trees (two keys each, varying slot indices) recovered all `1,302 / 2,748 / 5,676` witness bits, produced unwrapped fresh-message forgeries accepted by `sig_verify` (`0`), rejected one-block-altered controls (`-1`), and yielded inconsistent systems (`incons > 0`) on untouched nonzero-γ signatures. Direct sampling of unmodified `auxfunc.c:pseudoXOF` under the three `*:intercheck` labels observed 11 natural zero hits in 1,000,000 slots at Sigurd-128 (expected 15.26), 9 in 524,288 at Sigurd-256 (expected 8.00), and 5 in 524,288 at Sigurd-512 (expected 8.00) — 25 hits in 2,048,576 slots against 31.26 modeled expected (`z = -1.12`).

This finding is independent of sign-24-1 and sign-24-9 (Reed–Solomon commitment layer) and of sign-24-2 (`zeta` in `hash_to_rand_PolyRes` / `ProverPolynomialResponse_Final_Raw`): repairing the RS encoder, tail padding, and nonzero `zeta` leaves zero-γ witness recovery fully exploitable.

Fix: Resample the first nonzero 16-bit word `γ_s ∈ GF(2^16)*` in `hash_to_rand_InterCheck` (and reject `γ_s = 0` in `Interactive_Check_Raw_verify`, updating Algorithm 6.2), or fix `γ_s = 1` as in abstract Algorithm 5.3. Lifting `γ_s` to a non-constant extension-field polynomial `γ_s(y) ∈ GF((2^16)^τ)*` breaks completeness because `e_hat_prime[TAIL_INTERACTIVE_OFFSET + s]` zeroes only `coeffs[5]`, so multiplying by degree `≥ 1` polynomials mixes nonzero coefficients into `coeffs[5]` and fails the verifier's `p_poly[s].coeffs[5] == 0` check.

### Reproducing

```sh
sh sign-24/reproduce_zero_gamma_recovery.sh
sh sign-24/reproduce_zero_gamma_recovery.sh --natural
```

The default run checks all six `sig_core.c` trees, runs `-Wl,--wrap=pseudoXOF` forced-zero witness recovery, unwrapped fresh-message forgery, and negative controls (untouched nonzero-γ signatures and one-block-altered forgery) across all six unmodified reference and optimized trees, and measures natural zero-γ hits directly from unmodified `auxfunc.c:pseudoXOF` across all three `*:intercheck` labels. Passing `--natural` adds the 100% unmodified, zero-wrapper natural `Optimized_Implementation/Sigurd-128` recovery and fresh-message forgery.

## sign-24-11: Lemma 4.2 and Theorem 8.2 leave zero proximity-gap slack at Sigurd-512 and omit Lemma 2.13's finite-field DEEP error at ιτ = λ

Severity: High
Status: Proof gap
Layer: Design
Affected: Sigurd specification (sign-24-spec.pdf Lemma 2.13 printed p. 13 / PDF p. 14, §3.1.3 printed p. 14 / PDF p. 15, Lemma 4.2 printed p. 20 / PDF p. 21, Table 2 printed p. 29 / PDF p. 30, Theorem 8.2 printed pp. 43–45 / PDF pp. 44–46, Appendix A.1 printed pp. 49–50 / PDF pp. 50–51); Sigurd-512 and Sigurd-256 across all six Reference and Optimized trees (Sigurd-128 has +32.0 bits of query slack and ιτ = 160)
Discovery: Moderate
Exploitation: Proof gap in the vector-commitment knowledge-soundness bound; no new concrete forgery below target demonstrated beyond sign-24-1, sign-24-2, sign-24-8, sign-24-9, and sign-24-10
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #567](https://github.com/ngcc-dev/ngcc-harness/issues/567)

In `sign-24-spec.pdf` §3.1.3 (printed p. 14 / PDF p. 15), Lemma 4.2 (printed p. 20 / PDF p. 21), Theorem 8.2 (printed pp. 43–45 / PDF pp. 44–46), and Appendix A.1 (printed pp. 49–50 / PDF pp. 50–51), the vector-commitment knowledge-soundness error subtracted in the concrete EUF-CMA bound is `ε_VC + negl(λ)` with `ε_VC = (1 - δ_VC)^{Q_VC}`, strict Reed–Solomon proximity slack `ε_RS ∈ (0, 1 - sqrt(ρ))`, and `δ_VC ∈ [0, 1 - sqrt(ρ) - ε_RS]`. Because `1 - δ_VC >= sqrt(ρ) + ε_RS > sqrt(ρ)`, the verified proximity arithmetic breaks the `2^-λ` soundness claim at the default Sigurd-512 point and at the stated concrete Sigurd-256 slacks; the separately unquantified DEEP/CA errors prevent repairing this simply by taking `ε_RS → 0^+`:

1. **Zero proximity-gap query slack on `Sigurd-512` (and `0.5`-bit margin on `Sigurd-256`):** Across all six Reference and Optimized `sig_core.h` trees, `Sigurd-512` (`λ = 512`) defaults to `ρ = 1/16, Q_VC = 256` (`N_VC = 19,824`), and **both** Reference and Optimized `sig_core.h:27–41,59–65` also provide the optional `SIG512_RS_RATE_FACTOR == 4` branch with `ρ = 1/4, Q_VC = 512` (`N_VC = 5,980`). At both points `(sqrt(ρ))^{Q_VC} = 2^-512` has **zero slack**, so `(sqrt(ρ) + ε_RS)^{Q_VC} > 2^-512` **strictly for every `ε_RS > 0`**. At concrete Johnson-bound slacks `ε_RS = 1/(2 sqrt(N_VC))` and `1/(2 sqrt(ρ N_VC))`, `ε_VC` degrades to `2^-506.79` and `2^-491.59` on default `Sigurd-512` (and `2^-502.51` and `2^-493.14` on the `ρ = 1/4` branch, `9.5`–`20.4` bits short). At `Sigurd-256` (`ρ = 1/8, Q_VC = 171, N_VC = 5,208`), `(sqrt(ρ))^{171} = 2^-256.50` leaves `0.50` bits of slack and exceeds `2^-256` whenever `ε_RS > 7.1729 × 10^-4` (`2^-251.71` at `1/(2 sqrt(N_VC))` and `2^-243.19` at `1/(2 sqrt(ρ N_VC))`).
2. **Unquantified Lemma 2.11 / Lemma 2.13 errors prevent taking `ε_RS → 0^+` without further proof:** Appendix A.1 hides the finite-field correlated-agreement and DEEP-uniqueness errors inside `negl(λ)`. Table 2 sets `ιτ = λ` on Sigurd-256 and Sigurd-512, while Sigurd-128 uses `ιτ = 160 > 128`. Lemma 2.13 requires a fixed word/value and two sufficiently close bounded-degree polynomials. The bare ratio `(m_VC - 1)/(|F| - N_VC)` is only a root-count bound for a fixed polynomial pair, **not** a lower bound on the lemma's uniqueness-failure event; no construction establishing the required close pair is supplied here. Accordingly, this report withdraws the earlier numerical DEEP “floor” and does not claim one. The zero proximity slack above independently supports `High / Proof gap / Design`. (Appendix A.1 p. 51 also defines `Bad_RS` on `(ũ, ṽ)` prior to `Δ` while applying `(1 - δ)^{Q_VC}` to `w̃ = Δ ũ + ṽ` without explicitly invoking Lemma 2.11; compare `sign-24-8`, `sign-24-9`, and `sign-24-10`.)

Rated `High / Proof gap / Design` under `security/REPORT_CLASSIFICATION.md:109–114,178–194` because default Sigurd-512 has `(1/4 + ε_RS)^{256} > (1/4)^{256} = 2^-512` for every `ε_RS > 0`, so the candidate-specific soundness bound has zero slack at its claimed level. No concrete forgery follows.

Fix: Enlarge the extension field `F_{2^{ιτ}}` on `Sigurd-256` and `Sigurd-512` so `ιτ - λ` comfortably absorbs the concrete Lemma 2.11 / Lemma 2.13 correlated-agreement and DEEP list-uniqueness denominator (`poly(N_VC) / ε_RS^c`), fix an explicit `ε_RS > 0` in Table 2, and increase `Q_VC` (`opennum`, together with `EXTRA_RANDOM_TAIL = Q_VC + 1` per `sign-24-9`) so `(sqrt(ρ) + ε_RS)^{Q_VC}` plus the concrete DEEP/CA error lies strictly below `2^-λ`.

### Reproducing

```sh
python3 sign-24/reproduce_lemma42_deep_soundness_gap.py
```

The standalone high-precision `Decimal` script parses all six Reference and Optimized `sig_core.h` files (and checks PDF/Markdown anchors when present), verifies zero query slack in the default **and optional rate-1/4** Sigurd-512 branches in both families, and evaluates concrete Johnson-bound slacks against the Sigurd-128 positive-slack control. It prints DEEP/CA errors as unquantified and does not infer a numerical floor from a bare root-count ratio (< 1 second).
