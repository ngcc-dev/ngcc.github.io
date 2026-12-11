<!-- synchronized report: sign-13/report.md -->
Candidate: GreatWall Signature Algorithm
Family: Symmetric-key (VOLE-in-the-head) signature
Archive: [GreatWall.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/GreatWall.zip) (SHA-256: `814cd3b977ddc0cc59828861c145580473b1a62a66da852b078edbaf689f5a8d`)

## sign-13-1: SHAKE256 capacity reduces GreatWall-512 forgery cost to about 2^256

Severity: Critical
Status: Confirmed
Layer: Design
Affected: GreatWall-512s and GreatWall-512f
Discovery: Moderate
Exploitation: Approximately 2^256 classical Keccak evaluations and one signing query
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-30
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UCS5CCGZNZYKBBJZAE6PKT275GPRPGGP/)
Follow-up source: [GreatWall team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GRYYNLVAGU7VH5LLUWN7XY4EE4SSOQTL/)

GreatWall specifies `H1 : {0,1}* -> {0,1}^{2λ}` as collision resistant and instantiates every hash with SHAKE256 when `λ>128` (§2.3.4). For the 512-bit sets, signing and verification compute `mu=SHAKE256(pk || m || 0x01,1024)` (Algorithms 2 and 13; `faest.c:351–355,542–546`). The 1024-bit output does not raise SHAKE256's 512-bit sponge capacity.

For the fixed public-key prefix, a birthday search over one controlled rate block finds two post-permutation states with equal capacity in about `2^256` work. A second block cancels their public rate difference, making the complete states equal before common padding. The resulting distinct messages have the same `mu`; a signature requested on one therefore verifies unchanged on the other. This is a one-query EUF-CMA forgery at about `2^256` classical work (about `2^170.7` generic quantum queries), below GreatWall's 512-bit classical claim and therefore Critical.

### Proposed fixes

The team acknowledges the SHAKE256 strength limit in its submitted, provisional hash instantiation and says it will clarify the hash requirements for each parameter set and instantiation. This proposed clarification is recorded without evaluating a revised candidate. The team's [updated source](https://github.com/GreatWall-Crypto/NGCC-GreatWall) of 2026-10-12 (commit `4732e16`) adds a build option, selected by default, that routes every hash through the contest's placeholder `pseudoXOF`; its v2 specification still instantiates every hash above λ = 128 with SHAKE256 (§2.3.4). This revision is recorded without evaluation.

### Reproducing

```sh
python3 sign-13/reproduce_shake_capacity.py
```

The witness checks the archived SHAKE256 selection and message-hash path, then executes the exact two-block construction in a scaled permutation model. It certifies the structural attack and full-size generic bound; it does not perform the infeasible `2^256` search.

## sign-13-2: Malformed public-key padding aborts verification

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All eight profiles in both reference and optimized GreatWall source trees under the submitted build flags
Discovery: Trivial
Exploitation: Unauthenticated process termination; no forgery or memory corruption
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-05
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UQJ3OVIKPMTVMMWCZ2NDHRUH2HYSHVS7/)
Follow-up source: [GreatWall team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GRYYNLVAGU7VH5LLUWN7XY4EE4SSOQTL/)

`sig_verify` unpacks attacker-supplied public-key field elements through `faest_unpack_public_key` (`faest.c:117–130,609`). The `block*_load_to_block` routines use live `assert` statements to validate their high padding bits; the submitted Makefiles do not define `NDEBUG`. A noncanonical public key therefore terminates the verifier with `SIGABRT` instead of returning invalid.

The local witness generates an honest GreatWall128f signature, checks the valid-key control, and forks a fresh verifier for each of the two field-padding bytes. Both mutations reach the assertion and abort. The forum post additionally reproduced reference 128s/128f/192f/256f and optimized 128f; the remaining source trees contain the analogous assertion.

### Proposed fixes

The team reports fixing the implementation-level issue in its [updated source](https://github.com/GreatWall-Crypto/NGCC-GreatWall). This change is recorded without evaluating the revised code.

### Reproducing

```sh
make -C sign-13
python3 sign-13/reproduce_malformed_pk_abort.py
```

## sign-13-3: Unindexed internal GGM nodes enable multi-target seed recovery below the claimed levels

Severity: Critical
Status: Probable
Layer: Design
Affected: All eight profiles (GreatWall-128s/f, -192s/f, -256s/f and -512s/f), reference and optimized trees
Discovery: Moderate
Exploitation: Opened-target counts from real signatures and a reduced-width (2^20) parent-seed recovery with the submitted code; no full-width search or end-to-end forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

GreatWall commits to all VOLE seeds with one batched GGM tree. Algorithm 4 (physical p. 17) expands every internal node with the same map `(K_{2a+1}, K_{2a+2}) := PRG(K_a || iv_vole; 2λ)`, and Algorithm 14 (p. 26) reconstructs the tree with that map. Neither the node position nor the level enters the PRG, and `iv_vole` is the same for every node of a signature. The implementation matches: `expand_chunk` takes only a seed and the IV (`vector_com.c:60`), gives every node the signature IV (`vector_com.c:80`), and serves both the signer's expansion and the verifier's (`vector_com.c:579,822`). The file is byte-identical across all eight profiles in both source trees. BAVC.Open (Algorithm 12) publishes the sibling seed of every hidden node that has exactly one hidden child, so a signature contains `T <= T_open` PRG outputs whose parents are secret.

A recovered parent is therefore valid for whichever opened seed it hits. The attacker guesses a λ-bit `K`, computes `PRG(K || iv_vole)` once, and looks up the left half among all opened left children and the right half among all opened right children of the signature. A hit yields a hidden parent and hence its hidden child. Expanding that child reaches at least one hidden leaf, which the attacker confirms against the published leaf commitment. The hidden leaf seed completes that vector's VOLE secret `u_i`. The public correction `c_i = u_0 xor u_i` gives `u_0`, and `d xor u_0[0..l)` is the witness `w = (pt, x1)`, which contains the signing key `pt`. The expected cost against one signature is `2^λ/(T+1)` PRG evaluations. Signatures cannot be pooled, because each has its own `iv_vole`.

The median opened-target counts of the submitted KAT signatures are 98/107 (128s/128f), 173/163 (192s/192f), 233.5/221 (256s/256f) and 474/459 (512s/512f). These give `2^121.37`/`2^121.25`, `2^184.56`/`2^184.64`, `2^248.13`/`2^248.21` and `2^503.11`/`2^503.16`, below the classical levels of 128, 192, 256 and 512 bits that Table 3 (p. 31) claims for each variant. GreatWall-192 stays above the 128-bit NGCC floor but falls below its own 192-bit claim. The 128-, 256- and 512-bit sets fall below their required levels outright.

The status is Probable. The reduced-width experiment runs the submitted commitment, opening and expansion code, but no full-width search or scaled end-to-end forgery was run. The multi-target cost is the expected position of the first hit among the `T` genuine targets (an order statistic); it is not a generic proof-tightness term. The general need for per-node separation in multi-instance GGM PPRFs is discussed by Bui et al. ([ePrint 2024/252](https://eprint.iacr.org/2024/252)). This submission exposes the unseparated targets in every signature, and the resulting costs fall below its concrete claims.

### Reproducing

```sh
python3 sign-13/reproduce_ggm_multitarget.py tree
```

The script checks the unindexed expansion in all 16 `vector_com.c` files and in the text of Algorithms 4 and 14. It then signs with all eight `lib/*.so` libraries, counts the opened seeds (cross-checked against a recomputation from `chall3`, with honest-verify and bit-flip-reject controls) and requires the resulting exponents to agree with the KAT values to within 0.25 bits. Next, it builds a temporary GreatWall128s copy whose PRG keys are truncated to 20 bits, and recovers a hidden parent, confirmed by a published leaf commitment, in 32/32 genuine openings by searching all opened seeds at once. A single-target control runs about `(T+1)/2` times slower, a wrong-IV control recovers nothing, and every result is checked against ground truth. The default run takes about 1 minute. `NGCC_LONG=1` signs 100 times per profile (20 at 512) and repeats the recovery at 128s, 128f, 192f and 256f.

## sign-13-4: Unindexed leaf commitments enable multi-target seed recovery below the claimed levels

Severity: Critical
Status: Probable
Layer: Design
Affected: All eight profiles (GreatWall-128s/f, -192s/f, -256s/f and -512s/f), reference and optimized trees
Discovery: Moderate
Exploitation: Leaf-target counts from real signatures and a reduced-width (2^20) hidden-leaf seed recovery with the submitted code; no full-width search or end-to-end forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

GreatWall derives each committed seed and its leaf commitment as `(sd_{i,j}, leafcom_{i,j}) := H0(K_{L-1+t} || iv_vole)` (Algorithm 4 line 20, physical p. 17; Algorithm 14 line 36, p. 26). Section 2.3.4 (p. 27) defines `H0 : {0,1}^{λ+128} -> {0,1}^λ x {0,1}^{2λ}`, so the input has no room for the leaf position `t` or the VOLE-vector number `i`. The implementation matches. `write_leaf` calls `expand_chunk(1, 1, 3, iv, ...)` (`vector_com.c:362`). The leaf PRG absorbs only `K || iv || 0x00` (`hash.h:125–127`). The signer and the verifier commit every leaf position with this one function (`vector_com.c:594,832`), and the file is byte-identical across all eight profiles in both source trees. Every signature publishes the commitments `hleaf_0, ..., hleaf_{τ-1}` of the τ hidden leaves (Algorithm 14 line 11), and the iv is the same for all of them.

The attacker guesses a λ-bit `K`, computes `H0(K || iv_vole)` once, and compares its 2λ-bit commitment half with all τ published hidden-leaf commitments of the signature. Because the commitment is 2λ bits wide, a match identifies the hidden seed `sd_{i,I_i}` of vector `i`. That seed completes the vector's VOLE secret `u_i`. The public correction `c_i = u_0 xor u_i` gives `u_0`, and `d xor u_0[0..l)` is the witness `w = (pt, x1)`, which contains the signing key `pt`. The expected cost against one signature is about `2^λ/τ` H0 evaluations. Signatures cannot be pooled, because each has its own `iv_vole`.

This gives `2^124.54`/`2^124.00` for 128s/128f (τ = 11/16), `2^188.00`/`2^187.42` for 192s/192f (τ = 16/24), `2^251.54`/`2^251.00` for 256s/256f (τ = 22/32) and `2^506.54`/`2^506.00` for 512s/512f (τ = 44/64). All are below the classical levels that Table 3 (p. 31) claims for each variant. GreatWall-192 stays above the 128-bit NGCC floor but falls below its own 192-bit claim. The 128-, 256- and 512-bit sets fall below their required levels outright.

The status is Probable. The reduced-width experiment runs the submitted commitment, opening and H0 code, but no full-width search or scaled end-to-end forgery was run. The cost is the expected position of the first hit among τ genuine targets; it is not a generic proof-tightness term.

### Reproducing

```sh
python3 sign-13/reproduce_ggm_multitarget.py leaf
```

The script checks the unindexed H0 call in all 16 `vector_com.c` files, the leaf PRG input in `hash.h`, and the text of Algorithms 4 and 14 and Section 2.3.4. It signs once with each of the eight `lib/*.so` libraries, confirms τ distinct published leaf commitments (with honest-verify and bit-flip-reject controls) and prints the costs. It then builds a temporary GreatWall128s copy whose PRG keys are truncated to 20 bits, and recovers a hidden leaf seed in 32/32 genuine openings by searching all τ commitments at once. A single-target control runs about `(τ+1)/2` times slower, a wrong-IV control recovers nothing, and every result is checked against ground truth. The default run takes about 1 minute, and `NGCC_LONG=1` extends the recovery to 128f, 192f and 256f.

## sign-13-5: Reference field multiplication branches on bits of key-derived values

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All eight reference implementations; the optimized implementations multiply with carry-less multiplication instructions
Discovery: Moderate
Exploitation: Key-dependent instruction count and branch trace in every signing call; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
Signing recomputes the Pylon witness from the secret key on every call: `faest_compute_witness` applies two field inversions, each a fixed square-and-multiply chain, to a state derived from `sk` (`faest.c:150–290`, inversions at `:171,184`). In the reference trees the field multiplication is `ref_gf_mul`, which adds a shifted copy of one operand only `if ((b[word] >> bit) & 1u)`, and `ref_reduce_poly`, which skips every zero bit of the product (`block_impl.h:70–102`). The file is identical in all eight reference trees.

The exponent is public, so the sequence of multiplications is fixed, but the work inside each depends on the bits of secret intermediate values. Three GreatWall128s keys with the same public `owf_iv` took 3,214,814, 3,316,325 and 3,216,520 instructions for one public-key computation, and the same key repeats exactly. A branch-trace observer sees the operand bits themselves. The values are fixed per key, so each signature repeats the same trace. No recovery was attempted.

The reference AES also uses a table S-box (`aes_impl.c:6,39`) on secret tree seeds in the 128-, 192- and 256-bit sets.

Constant-time fix (easy, hence Low): add under a mask and reduce without the skip, as a portable fallback for the carry-less code in the optimized trees.

### Reproducing

```sh
d=sign-13/Implementations/Reference_Implementation/GreatWall128s
sed -n '70,95p' "$d/block_impl.h"; grep -n 'mersenne_inverse' "$d/faest.c" | head -2
grep -c ref_gf_mul sign-13/Implementations/Optimized_Implementation/GreatWall128s/block_impl.h
```

This is a source witness; the last command prints 0 for the optimized tree. The instruction counts above came from a callgrind run of `faest_pubkey` on fixed keys and are not part of the witness.

## sign-13-6: Verification leaks the commitment tree when a signature sets a grinding bit of the challenge

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: GreatWall128s/f, GreatWall192s/f and GreatWall256s/f, reference and optimized implementations; GreatWall512s/f are unaffected
Discovery: Trivial
Exploitation: Each rejected byte string of signature length with one of those bits set leaks 98 kB to 3.9 MB, measured in all six affected reference sets; repeated calls exhaust memory; no forgery or disclosure
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-13_GreatWall-Signature-Algorithm)

`batch_vector_verify` allocates the GGM tree of the vector commitment, `BATCH_VECTOR_COMMIT_NODES` blocks (`vector_com.c:766–767`). It then checks that the last `ZERO_BITS_IN_CHALLENGE_3` bits of the challenge `delta` are zero and returns 0 directly if one is set (`:772–775`). Every later exit goes through the `end:` label, which frees the tree (`:835–836`); this one does not. The optimized trees have the same sequence (`vector_com.c:741–750,810–811`).

The check runs before anything in the signature is authenticated. `sig_verify` tests only the two lengths (`SIG_AlgorithmInstance.c:75–81`), and `faest_verify` reads `delta` from its fixed offset in the signature and calls `vole_reconstruct` at once (`faest.c:552–567`). The sender needs no valid signature and no key: any byte string of the signature length with one of those bits set takes the leaking exit.

The zero-bit count is 7 or 8 at 128 bits, 8 at 192 and 6 or 7 at 256 (`config.h:10`), so six parameter sets are affected. It is 0 for GreatWall512s/f, where the loop body never runs. At GreatWall128s the tree has 45,055 blocks of 16 bytes, 720,880 bytes. The same macros with the reference block sizes give 98,288 bytes (128f), 245,736 (192f), 2,359,272 (192s), 466,912 (256f) and 3,932,128 (256s).

With each affected reference set built from its unmodified sources, heap use grew by the tree size plus allocator overhead per `sig_verify` call, 720,896 bytes at GreatWall128s, both for a valid signature with the top bit of the last `delta` byte set and for a signature-length string of `0xFF` bytes. It did not grow for an accepted signature, for a signature rejected after a flipped first byte, or for an all-zero string, and GreatWall512f leaked on no input. A long-running verifier that receives such inputs runs out of memory.

### Reproducing

```sh
sh sign-13/reproduce_verify_leak.sh
```

The script checks the early return in all 16 trees, then builds the six affected reference sets and GreatWall512f with `sign-13/reproduce_verify_leak.c` and measures the heap growth per call with `mallinfo2` for the five inputs. It needs libcrypto and runs in about 3 minutes, so `tools/reproduce.sh` runs it only for `sign-13` or with `NGCC_SLOW=1`. GreatWall512s signs too slowly for a routine run and is checked by source only.

## sign-13-7: Optimized GreatWall512 PRG copies 32-byte-aligned keys into a buffer that malloc aligns only to 16 bytes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: GreatWall512f and GreatWall512s optimized implementation; crashes shown with GCC 15.2 and Clang 21.1 on glibc 2.43, other toolchains not tested; the other optimized sets and the reference implementation are not affected
Discovery: Trivial
Exploitation: Honest signing, and verification of an honest signature, died with SIGSEGV in every run we made; no memory corruption or disclosure
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; verification and Clang crashes by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-04
Original source: [GitHub issue #67](https://github.com/ngcc-dev/ngcc-harness/issues/67)

At `SECURITY_PARAM == 512`, the optimized `prgs.h` builds the tree and VOLE PRGs from SHAKE. `prg_tree_gen` and `prg_vole_gen` copy each key into a scratch array from `malloc` (`prgs.h:38–53`, allocation at `:44`, copy at `:47`). The key type `block_secpar` is `block512`, two `__m256i` (`block.h:367`, `block_impl.h:18–21`). Compilers therefore copy it with aligned 256-bit stores, while glibc's `malloc` guarantees only 16-byte alignment. The tree PRG expands the commitment tree in signing and reconstructs it in verification (`vector_com.c:80`). Elsewhere the tree allocates these types with `aligned_alloc(alignof(block_secpar), …)`, for example at `vector_com.c:566`.

The builds used the Makefile flags (`-O3 -march=x86-64 -mavx2 -maes -mpclmul -mtune=native -flto -fomit-frame-pointer -std=c11`); GCC 15 also needs `-Wno-error=implicit-function-declaration`. GCC 15.2 and Clang 21.1 builds of both sets completed key generation and then died in the first `sig_sign`. The fault is a `vmovdqa` or `vmovaps` store to an address at 16 mod 32, in all four heap layouts tried per build (glibc 2.43). A copy that uses `aligned_alloc(32, …)` at line 44 signed and verified in every layout. A signature from that copy killed the unmodified verifier in `batch_vector_verify`. The other optimized sets compile the AES branch of `prgs.h`, the reference trees use `uint64_t` blocks, and the reference GreatWall512f signed and verified.

Whether a run crashes depends on where `malloc` places the buffer, and the submitted benchmark log records completed GreatWall512 runs. The stored bytes are the honest keys and the effect is termination, hence Low.

Fix: Allocate `keys` with `aligned_alloc(alignof(block_secpar), …)`, as elsewhere in the tree.

### Reproducing

```sh
sh sign-13/reproduce_opt512_prg_alignment.sh
```

The script checks the cited lines. It builds both sets with GCC and, if one is present, an x86-64 Clang, alongside `aligned_alloc` copies. Each unmodified build must crash in at least one of four heap layouts, and each copy must sign and verify in all four. A signature from the copy must crash the unmodified GCC verifier. It takes about 80 seconds.

## sign-13-8: Optimized GreatWall128 field arithmetic reads and writes 8 bytes past 24-byte operands

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: GreatWall128f and GreatWall128s optimized implementation; the other optimized sets and the reference implementation are not affected
Discovery: Trivial
Exploitation: Every key generation and signing reads 8 bytes past, and writes 8 zero bytes past, stack field elements; no output change, attacker control or disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-04
Original source: [GitHub issue #68](https://github.com/ngcc-dev/ngcc-harness/issues/68)

A GF(2^137) element `block137` is `uint64_t data[3]`, 24 bytes (`block.h:10–13`). `block137_sqr` and `block137_mul` hand their operands to the carry-less routines as two `__m128i`, 32 bytes (`block_impl.h:290–300`). `sqr137` loads `a[1]` (`:273`), and `clmul_schoolbook137` loads `a[1]` and `b[1]` (`:206`). Each reads 8 bytes past its operand, of which only the low halves are used. `reduce_clmul137` stores `out[1] = _mm_set_epi64x(0, …)` (`:258`), writing 8 zero bytes past the result. The file is identical in all eight optimized trees, but `block137` is used only at the 128-bit level. There, the two inversions of `faest_compute_witness` (`faest.c:144,157`) run `block137_pow_bin` (`block_impl.h:313–333`) on stack locals. The witness is computed in key generation and in every signing, not in verification.

GCC 15.2 AddressSanitizer builds with the Makefile flags report 16-byte stack-buffer-overflow reads in `sqr137` and `clmul_schoolbook137`, and writes in `reduce_clmul137`. They fall on the `result`, `base` and `tmp` locals of `block137_pow_bin`. Both sets report them under `sig_keygen` and `sig_sign`, and none under `sig_verify`. A copy with `block137` padded to four words is clean. Uninstrumented GCC builds with the Makefile flags produce `KAT_SIG` output byte-identical to the reference implementation for all 10 records at both sets. In a GCC object, each `block137` local of `block137_pow_bin` occupies a 32-byte slot, so the extra bytes fall into padding. Clang 21.1 does not link these trees with the Makefile flags (`_bswap64`, `aes_impl.h:110`).

The written bytes are zeros at a fixed offset and no output changed, hence Low.

Fix: Pad `block137` to four words, or go through 32-byte local copies as `block263_sqr` does.

### Reproducing

```sh
sh sign-13/reproduce_opt128_block137_overrun.sh
```

The script checks the cited lines and builds GreatWall128f and GreatWall128s with GCC AddressSanitizer. It requires the read in `sqr137` and the write in `reduce_clmul137` under key generation and signing, with a padded-`block137` copy as a clean control. It then requires the `KAT_SIG` output of uninstrumented builds to equal the reference implementation's. It takes about 90 seconds.

## sign-13-9: The third challenge reserves no bit for the degree-2 QuickSilver check, so a key-free forgery costs 2^(λ−1) hash calls

Severity: Critical
Status: Confirmed
Layer: Design
Affected: GreatWall-128s/f, -256s/f and -512s/f, specification and both implementations; GreatWall-192s/f remain above their 128-bit target
Discovery: Moderate
Exploitation: Fresh-message forgery from the public key, succeeding with probability 2^(1−λ) per third-challenge hash call: about 2^127, 2^255 or 2^511 calls; the full-size search was not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; the same rule in ReSolveD-alpha was reported by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #175](https://github.com/ngcc-dev/ngcc-harness/issues/175)

The signer hashes chall2, ã, b̃ and a counter into the λ-bit chall3 until its last w_grind bits are zero and the opening fits T_open (Algorithm 2 lines 22–30, physical p. 15). The first λ − w_grind bits select the τ hidden leaves (pp. 13–14, 28), and all of chall3 is the QuickSilver key Δ (Algorithm 15, p. 27). The verifier recomputes b̃ = q̃ − ã·Δ and accepts if the hash reproduces chall3 (p. 25; `quicksilver.c:114–124`, `faest.c:605–631`). The constraints have degree 2 (pp. 11–12; `quicksilver.h:305–315`). In every set and tree, `batch_vector_open` decodes exactly λ − w_grind bits and rejects a set bit among the other w_grind (`vole_params.h:12–18`, `vector_com.c:701–716,772–786`; w_grind = 7/8, 8, 6/7 and 0 in `config.h:10`). No checked bit lies outside Δ.

A prover without the key extends another key's witness and commits honestly. The verifier's b̃ then differs from the prover's by a known E·Δ(Δ + 1), E ≠ 0. Adding E(z1 + z2 + 1) to ã and E·z1z2 to b̃ makes the difference E(Δ + z1)(Δ + z2), which vanishes at two admissible z1 and z2. ã and b̃ are hashed before the counter (`faest.c:478–482`, `vector_com.c:616,642–647`), so each counter value costs one hash call and succeeds with probability 2^(1−λ); new roots give fresh counters. Definition 2 (p. 54) claims ε_ks ≤ 2^−λ.

The expected cost is 2^127, 2^255 and 2^511 calls, one bit below the 128-, 256- and 512-bit classical levels (Table 3, p. 31); GreatWall-512 has no grinding bits and decodes all 512. Key search costs more (n > λ key bits, Table 2, p. 10). GreatWall-192 needs about 2^191 calls: above its NGCC Level 1 target, one bit below its own 192-bit claim.

Fix: require log2 d = 1 more zero bit of a longer chall3, outside Δ; raising w_grind within λ bits does not change the per-call probability.

### Reproducing

```sh
sh sign-13/reproduce_chall3_degree.sh
NGCC_LONG=1 sh sign-13/reproduce_chall3_degree.sh
```

The script checks the cited lines in all 16 trees and the specification. Per reference set it counts the chall3 bits that `batch_vector_open` decodes or rejects and runs the shipped QuickSilver on explicit VOLE correlations: the honest proof is accepted, a false witness leaves E·Δ(Δ + 1), both planted roots are accepted, other admissible Δ are not, and a degree-1 control plants one root. It takes about 80 seconds (GreatWall512s: bit count only); `NGCC_LONG=1` adds Δ values and the optimized trees.
