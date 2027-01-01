<!-- synchronized report: sign-29/report.md -->
Candidate: Tins
Family: Multivariate (MPC-in-the-head)
Archive: [Tins.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Tins.zip) (SHA-256: `84affc1f7cbdeec48a7cb6df3349b5708644672f2ac12140c529e74f6d57ca21`)

Tins was withdrawn on 2026-09-25. These findings evaluate the frozen submitted artifact and remain in the historical record.

## sign-29-1: One signature reveals the complete signing witness

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Tins128, Tins256, and Tins512
Discovery: Non-trivial
Exploitation: One signature and binary Gaussian elimination on at most 1,044 unknowns
Credit: Tianyuan Xie
Date: 2026-09-22
Original source: [NGCC PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ECMH3PMGM2NWJG4JIBQBCKQ6U5CBUDDA/)
Follow-up source: [Tins team's 2026-09-25 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AJF5VVYQAJTICBWFFS5DHIO4U2FZZOXT/)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §16](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

Tianyuan Xie reported the attack in the [NGCC PKC Forum](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ECMH3PMGM2NWJG4JIBQBCKQ6U5CBUDDA/). Tins masks its binary witness `(alpha,beta)` with vectors over the 12-bit subfield, while publishing `p_mid` in `GF(2^k)`. After substituting the verifier-reconstructed evaluations into `p_mid`, the bilinear witness terms cancel in characteristic two. Only a 12-bit additive mask remains, confined to the final subfield coefficient.

Every execution therefore exposes `k-12` public binary equations in the `2(n-2)` witness bits. Two executions from one signature have full rank for each submitted set: the reported ranks after the first and second executions are 264 then 276, 516 then 532, and 1,032 then 1,044. Recovering the witness is deterministic and inexpensive; the witness satisfies the public NSBC relation and can run the specified signer on arbitrary messages, violating EUF-CMA.

The local reproducer independently performs the attack on a fresh Tins128 key and signature. It uses only the public key and signature after signing, obtains rank 276/276 from two executions, and validates the recovered witness against the public relation. Xie additionally reports end-to-end accepted forgeries on all three sets and exact recovery from all ten usable Tins128 and Tins256 KAT signatures.

On 2026-09-25, the Tins team [confirmed Xie's attack and withdrew the proposal](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AJF5VVYQAJTICBWFFS5DHIO4U2FZZOXT/). They said sampling the masking polynomial over the smaller subfield had been a known design risk chosen for efficiency.

### Reproducing

```sh
make -C sign-29 exploit
```

## sign-29-2: Deterministic TINS expansion depends on the external DRBG

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Tins128, Tins256 and Tins512 reference implementations
Discovery: Trivial
Exploitation: Public-key expansion and transcript generation depend on the particular external RBG stream; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

TINS resets local external DRBG contexts from the public and secret seeds during key generation, signing and verification (`SIG_TINS256.c:57–58,167–168,380`). BAVC commitment and challenge expansion does the same (`bavc_commit.c:339,485,573`). Since the verifier must reconstruct identical values, the exact ICCS DRBG stream is an unstated part of the signature format.

The archived implementation interoperates with itself. The Low defect is the use of an external RBG as a protocol PRG; these expansions should use a specified XOF.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id sign-29-2
```

## sign-29-3: Unchecked signature length overflows the verifier's path buffer

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Tins128, Tins256 and Tins512 reference, optimized and additional verifiers
Discovery: Trivial
Exploitation: An oversized untrusted signature causes an attacker-sized stack overwrite before verification; no control-flow exploit was attempted
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; inserted-node extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BZPZIT2TNBMEG7CPGNOUELVXPYUAQTDZ/)
Follow-up source: [GitHub issue #195](https://github.com/ngcc-dev/ngcc-harness/issues/195)

`sig_verify` derives `path_size = (sn_len_bytes - NTemp) / NODE_SIZE` without checking either bound, then copies `NODE_SIZE * path_size` bytes into fixed `node path[T_OPEN]` (current reference `SIG_TINS128.c:350–365`; analogous code in the other tiers). An oversized supplied signature writes beyond that stack array; a short signature can underflow the unsigned subtraction or be read before this point. We independently reproduced a 3,140-byte write into Tins128's 2,500-byte `path` with AddressSanitizer. This is attacker-controlled memory corruption, not merely a build failure; code execution has not been shown.

Extended on 2026-10-17 (Markku-Juhani O. Saarinen, with AI assistance): the same missing exact-length check also lets a verifier ignore appended bytes. For an honest signature `sn_len_bytes - NTemp` is a multiple of `NODE_SIZE`, so appending `r < NODE_SIZE` bytes leaves `path_size` and every later parse offset unchanged, and the extra bytes are never read. The verifier therefore sees exactly the inputs of the honest signature (local trees `SIG_TINS128.c:354–371`, `SIG_TINS256.c:352–369`, `SIG_TINS512.c:360–377`, with `NODE_SIZE` = 16, 32 and 64 bytes). Appending `NODE_SIZE` bytes adds one path node and shifts every later field. In a fresh-process test, each signature ended at a `PROT_NONE` guard page while `sn_len_bytes` claimed up to `NODE_SIZE − 1` extra bytes, and all three verifiers returned without touching the guard page. Moving the last real signature byte into the guard page, or appending `NODE_SIZE` bytes, faulted. Tins256 accepted its honest signature and every extension in fresh processes. For Tins128 and Tins512 the verdict is not useful evidence: the Tins128 verifier compares the recomputed challenge with an uninitialized buffer, and the Tins512 verifier decodes overwritten auxiliary data, so both rejected even the honest signature in a fresh process. An earlier in-process run, after signing in the same process, saw Tins128 accept 1, 5 and 15 extra bytes. That run did not exclude stale stack state. A direct ctypes loop over appended lengths aborts at the first `NODE_SIZE` extension when `path_size` is already `T_OPEN`, because the prebuilt libraries' `_FORTIFY_SOURCE` check catches the oversized copy into `path[T_OPEN]`. That abort is the overflow described above. The guard-page reproducer runs each case in its own process for this reason. The extension yields signature aliases, not a fresh-message forgery, so it does not change the rating.

Extended on 2026-12-12: whole nodes inserted where the opening path ends are also ignored, so the statement above that an appended node shifts every later field does not hold for an insertion. `bavc_rec` receives no path length and copies, in order, only the revealed nodes it needs (`bavc_commit.c:215–250`), and nothing compares that count with `path_size`. Honest Tins256 signatures carried 250–254 path nodes in our runs (T_OPEN = 255). With 32 junk bytes inserted before `proof` and `sn_len_bytes` raised by 32, `path_size` grows by one and every later field keeps its position. In the reference, optimized and additional Tins256 trees, all six signatures per tree verified with one inserted node, and five of five with two. Flipping the last real path byte, appending the same node at the end, or verifying the aliased signature for another message was rejected. A bound `path_size ≤ T_OPEN` and a divisibility check on `sn_len_bytes − NTemp` both pass these signatures. Tins128 and Tins512 share the parsing; their verifiers reject honest signatures for the reasons given above.

Fix: Compute the number of revealed nodes from the challenge before parsing and require `sn_len_bytes = NTemp + NODE_SIZE·revealed`, or have `bavc_rec` return the number of nodes it consumed and reject unless it equals `path_size`.

### Reproducing

```sh
python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-3
sh sign-29/reproduce_path_overflow.sh
python3 sign-29/reproduce_appended_bytes.py
sh sign-29/reproduce_path_insert.sh
NGCC_LONG=1 sh sign-29/reproduce_path_insert.sh
```

The first command checks the current SHA-256-pinned ZIP's bounds and copy. The second rebuilds that ZIP and checks a normal-length control and the oversized-signature write under AddressSanitizer; it needs a C compiler and archive download unless `TINS_ARCHIVE` points to a local copy. The third uses the prebuilt `sign-29/lib` libraries (built from the local extracted trees) and runs the guard-page test for appended bytes at all three levels, with the read-detection and `NODE_SIZE` controls. It takes about one minute. The fourth builds the reference and optimized Tins256 trees with their README commands and requires inserted-node aliases to verify while the three controls reject (about 35 seconds); `NGCC_LONG=1` adds the additional tree and six signatures per tree, about 2 minutes 15 seconds.

## sign-29-4: Tins128 compares its challenge with an uninitialized buffer

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Tins128 reference, optimized and additional verifiers in the current submitted ZIP
Discovery: Trivial
Exploitation: Challenge consistency depends on uninitialized stack contents; honest-verification failure is reproduced, but a fresh-message forgery is not independently established
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BZPZIT2TNBMEG7CPGNOUELVXPYUAQTDZ/)

The current ZIP sets `LAMBDA=160`, making `hash_t` 40 bytes, but Tins128 signing hashes only 256 bits (`SIG_TINS128.c:288`). Verification declares `test_h_piop`, recomputes into `h_piop` instead, and compares all 40 bytes against the uninitialized `test_h_piop` (`:414,430–436`). A separate-process gcc build rejected an honest signature in our check. The post reports changed-message acceptance on its clang build; our clang build did not reproduce that result, so no forgery is claimed here. The local extracted Tins128 tree predates the ZIP version cited in this report.

### Reproducing

```sh
python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-4
```

## sign-29-5: Tins512 verification overwrites the supplied signature

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Tins512 reference, optimized and additional verifiers
Discovery: Trivial
Exploitation: Verification reads uninitialized auxiliary data and can reject honest signatures; no forgery is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BZPZIT2TNBMEG7CPGNOUELVXPYUAQTDZ/)

Signing copies compressed auxiliary data from `stmp` into `sn`. Verification repeats that copy direction rather than reading from `sn` into `stmp` (`SIG_TINS512.c:325,328,379–382`). It overwrites the caller's signature with mostly uninitialized stack bytes and decodes those bytes. The post's fresh-process tests reject all 20 honest signatures under both tested compilers; our certificate establishes the source defect, not that rate. This is a correctness and availability failure in the submitted verifier.

### Reproducing

```sh
python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-5
```

## sign-29-6: An odd challenge count writes past Tins512's stack array

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Tins512 reference, optimized and additional signing and verification
Discovery: Trivial
Exploitation: Every honest signing attempt writes four bytes past a stack array; AddressSanitizer aborts, but no further impact is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/BZPZIT2TNBMEG7CPGNOUELVXPYUAQTDZ/)

Tins512 has `TAU=47`. `ExpandChallengePoint` loops while `2*i < TAU` but writes both indices `2*i` and `2*i+1` (`bavc_commit.c:497–521`). At `i=23`, the second write is `challenge_points[47]`, past the 47-element caller array. We reproduced the honest-signing stack-buffer-overflow under AddressSanitizer; the normal build's effect depends on stack layout. A following odd-tail branch does not undo the write.

### Reproducing

```sh
python3 sign-29/reproduce_implementation_findings.py --report-id sign-29-6
```

## sign-29-7: Public-salt GGM expansion exposes the complete signing witness

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Tins128, Tins256 and Tins512 reference, optimized and additional implementations; end-to-end forgery reproduced on Tins256 reference
Discovery: Moderate
Exploitation: One signature, public mask reconstruction, and a fresh-message forgery; no exponential search
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

The specification defines `ChildrenNodesGen(salt, seed, idx)` as expansion from a parent `seed` (physical p. 11). Every submitted `ChildNodeGen` implementation accepts that parent parameter but constructs both child seeds solely from the public `salt` and node index (`bavc_commit.c:108–124`). The root `rseed` is therefore irrelevant below the root: anyone knowing the salt can reconstruct every GGM leaf. `CommitPoly` derives the per-leaf mask streams from `salt || leaf` and publishes `aux[e] = (alpha,beta) XOR mask[e]` in the signature (`bavc_commit.c:329–406`). Recomputing the mask with a zero witness and arbitrary root, then XORing it with the decoded public `aux`, reveals the actual `(alpha,beta)` in every repetition.

Against the submitted Tins256 reference code, the local witness recovered one common `(alpha,beta)` in all 24 repetitions from one signature and checked it against the true signing witness. It then supplied only that recovered witness and the public key seed to the submitted signer through a linker wrapper around its two witness draws. A signature on a fresh message passed the unmodified Tins256 verifier; the same signature failed on a changed message. The wrapper only substitutes the recovered witness in signing and passes all verifier calls through unchanged. Whole-scheme forgery was tested at Tins256; the all-tier claim is limited to the source-level mask exposure.

### Reproducing

```sh
python3 sign-29/certify_public_tree_source.py
sh sign-29/reproduce_public_tree_witness.sh
```

The source certificate checks all nine local implementation trees. Pass `--archive /path/to/Tins.zip` to check the SHA-256-pinned submitted archive as well. The runtime witness compiles the submitted Tins256 reference sources into a temporary directory; no candidate source is patched.

## sign-29-8: The grinding test reads challenge bits when the repetition count is even

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Tins128 and Tins256; reference, optimized and additional implementations. Tins512 behaves as specified
Discovery: Moderate
Exploitation: The last opened leaf index is confined to 256 of 4,096 values and signing grinds 4 or 16 times longer than specified; no forgery below target follows from this alone
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
Algorithm 11 expands τ 12-bit challenge indices and ω grinding bits and accepts a counter when the grinding bits are zero. `ExpandChallengePoint` computes the grinding value as `(buffer[last] >> 4) | (buffer[(TAU - 1) / 2 * 3 + 1] << 4)` (`bavc_commit.c:507` in Tins128, `:501` in Tins256, `:523` in Tins512). For odd τ the second byte holds grinding bits. For even τ it is the byte whose low half is the top four bits of the last challenge index.

Tins128 (τ = 12, ω = 6) and Tins256 (τ = 24, ω = 4) therefore test eight bits, four of them belonging to the challenge. Over 200,000 counters the acceptance rate was 1 in 267 for Tins128 and 1 in 257 for Tins256, against the specified 1 in 64 and 1 in 16, and every accepted challenge had its last index below 256. Tins512 (τ = 47) accepted 1 in 65.5 with last indices up to 4,094.

The challenge distribution thus differs from the specification: the last tree opens one of 256 leaves, not 4,096, and only four fresh bits are ground. For Tins128 the probability that a counter passes and matches a guessed challenge is 2^-148, where the specification gives 2^-150. Signers also grind longer than specified.

### Reproducing

```sh
grep -n 'v_grinding = ' sign-29/Implementations/Reference_Implementation/Tins*/bavc_commit.c
grep -n 'define TAU\|define Omega' sign-29/Implementations/Reference_Implementation/Tins*/params.h
```

This is a source witness: the same expression with τ = 12, 24 and 47. The acceptance rates came from calling the archived `ExpandChallengePoint` on 200,000 counters per set and are not part of the witness.

## sign-29-9: Algorithms 16 and 17 hash different Hash2 transcripts, so a verifier written from the specification rejects honest signatures

Severity: Low
Status: Confirmed
Layer: Design
Affected: Tins128, Tins256 and Tins512 specification; the nine submitted implementation trees all use the Algorithm 16 order
Discovery: Trivial
Exploitation: A verifier that follows Algorithm 17 as printed rejects signatures from Algorithm 16 and from the submitted code; no forgery or key recovery
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-29_Tins)

Algorithm 16 (Sign, physical p. 16, line 8) computes

`h_piop = Hash2(seed_pk, salt, msg, h_sh, p_mid[0], …, p_mid[τ−1], p_base[0], …, p_base[τ−1], v_{n−1})`.

Algorithm 17 (Verify, physical p. 17, line 6) recomputes

`h'_piop = Hash2(seed_pk, v_{n−1}, salt, msg, h_sh, p_mid[0], p_base[0], …, p_mid[τ−1], p_base[τ−1])`

and accepts when the two digests are equal. The two inputs place `v_{n−1}` at different positions and order the `p_mid` and `p_base` values differently. For an honest signature they are different strings, so the comparison fails except on a hash collision. The protocol description gives a third form, with interleaved pairs after `h_sh`, in both its signing and its verification step (physical pp. 8–9). The specification therefore does not fix one transcript.

The submitted code uses the Algorithm 16 order on both sides. In Tins256 the signer builds `0x02 ‖ seed_pk ‖ salt ‖ msg ‖ h_sh ‖ p_mid ‖ p_base ‖ v_{n−1}` (`SIG_TINS256.c:273–287`) and the verifier builds the same string (`:416–430`). Tins128 (`SIG_TINS128.c:277–288,419–430`) and Tins512 (`SIG_TINS512.c:274–292,426–439`) do the same, and so do the optimized and additional trees. A verifier written independently from Algorithm 17 would reject every signature the submitted signer produces, and the choice between the printed orders can only be settled from the source. No security consequence follows.

### Reproducing

```sh
d="sign-29/Implementations/Reference_Implementation/Tins256"
sed -n '273,287p' "$d/SIG_TINS256.c"; sed -n '416,430p' "$d/SIG_TINS256.c"
```

This is a source witness.

## sign-29-10: Four unused public-key bits give every Tins128 and Tins512 key 16 accepted encodings

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Tins128 and Tins512 reference, optimized and additional implementations; Tins256 has no unused bits
Discovery: Trivial
Exploitation: Anyone holding a public key can publish 15 other byte strings under which all of its holder's signatures verify; no fresh-message forgery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #133](https://github.com/ngcc-dev/ngcc-harness/issues/133)

A Tins public key is `(seed_pk, v_{n−1})` (Algorithm 15, line 4, physical p. 16), and v_{n−1} is packed into ⌈K/8⌉ bytes: 35 at Tins128 (K = 276) and 131 at Tins512 (K = 1044). The low four bits of the last byte are unused, and key generation writes them as zero (`ff_arith.c:701`). `sig_verify` decodes v_{n−1} with `fe_decompress(pk + PK_SEEDLEN, v + N_TUPLE − 1, 1)` (`SIG_TINS128.c:389`, `SIG_TINS512.c:400`), whose odd-length tail reads only the high half of that byte (`ff_arith.c:743`, Tins512 `:737`). Hash2 then hashes `seed_pk` and the re-encoded v_{n−1} (`SIG_TINS128.c:420,428–430`). Nothing else reads the four bits.

In all six Tins128 and Tins512 trees, the unmodified `fe_decompress` returned the same v_{n−1} for all 16 values of the low nibble, and flipping bit 0x10 changed it. The unmodified Tins128 verifier recomputed the signature's Hash2 digest under the honest key and the 15 other encodings, although its final comparison reads an uninitialized buffer and rejects even the honest key. With only that line fixed, Tins128 accepted the signature under all 16 encodings, and so did Tins512 with only its auxiliary-data copy fixed. Flipping bit 0x10, or changing the message, was rejected. The mathematical key is unchanged, but systems that identify a key by its bytes or their hash see 16 keys.

Fix: Reject a public key whose unused bits are not zero.

### Reproducing

```sh
sh sign-29/reproduce_pk_pad_bits.sh
```

The script decodes random encodings in all six affected trees, with Tins256 as the control. It runs Tins128 unmodified with `sm3hash` wrapped only to record the recomputed digest, and runs Tins128 with the one comparison line fixed. It takes about 45 seconds; `NGCC_LONG=1` adds Tins512 with its copy line fixed (about 3 minutes).

## sign-29-11: A 4 GiB message makes signing and verification write past a 64-byte heap block

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Tins128, Tins256 and Tins512; `sig_sign` and `sig_verify` in all nine reference, optimized and additional trees
Discovery: Trivial
Exploitation: A valid signature submitted with a message of 2^32 + 64 − base bytes makes the verifier copy the message past a 64-byte heap block until it faults; messages of 2^31 bytes write to address 0; no effect beyond termination demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #135](https://github.com/ngcc-dev/ngcc-harness/issues/135)

Algorithms 16 and 17 hash `msg ∈ {0,1}*` into Hash2 (physical pp. 16–17). `sig_sign` and `sig_verify` build that input in one buffer whose size is an `int`, `NBytes = 1 + PK_SEEDLEN + SALT_SIZE + m_len_bytes + sizeof(hash_t) + (K*2*TAU+K+7)/8` (`SIG_TINS128.c:273–274,416–417`, the same in all nine trees), while the copies and the hash length use the 64-bit `m_len_bytes`. With base = 944, 3,395 and 12,719 bytes for the three sets, a message of 2^32 + 64 − base bytes makes `NBytes` 64: `calloc` returns a 64-byte block and the whole message is copied into it (`:280`, `:422`). At Tins256 and Tins512 the salt or seed copy overruns it first. For lengths between 2^31 − base and 2^32 − base, `NBytes` is negative, `calloc` fails unchecked, and `nonce[0] = 2` writes to address 0 (`:277`, `:419`).

In verification the message arrives with the signature, and a valid signature on any message reaches this code. With the message as a read-only 4 GiB mapping, AddressSanitizer reported a 4,294,966,416-byte write 0 bytes after the 64-byte block allocated at `SIG_TINS128.c:417`, the same in signing, and a write to address 0 for a 2^31-byte message. Built with `-O2`, verification died at all three levels, with SIGSEGV or, where `_FORTIFY_SOURCE` is on by default, SIGABRT; a 64 MiB message completed. The bytes written are the message's, but the copy is longer than the heap and every run ended in a fault.

Fix: Compute the size in `size_t`, reject lengths whose sum overflows and check the allocation, or absorb the message into the hash incrementally.

### Reproducing

```sh
sh sign-29/reproduce_hash2_int_size.sh
```

The script checks the `int` size in all nine trees and builds Tins128 with `-O2` and with AddressSanitizer. It requires the verifier fault with the long message, the ASan heap writes in signing and verification, the write to address 0, and the 64 MiB and `"abc"` controls. It takes about 10 seconds; `NGCC_LONG=1` adds Tins256 and Tins512 (about a minute).

## sign-29-12: The signature API ignores declared key lengths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Tins128, Tins256 and Tins512 reference, optimized and additional implementations (the same unchecked parameters in all nine trees; run at Tins128 reference)
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public or secret key; no disclosure shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #135](https://github.com/ngcc-dev/ngcc-harness/issues/135)

`sig_sign` and `sig_verify` take `sk_len_bytes` and `pk_len_bytes` (`SIG_TINS128.c:161–162, 332–333`) but never compare them with `SK_SIZE` and `PK_SIZE`. Signing reads `SK_SEEDLEN + PK_SEEDLEN` bytes of the secret key (`:170–171`), and verification reads the seed and the packed `v_{n−1}` of the public key (`:380, 389`). Under AddressSanitizer, a 16-byte Tins128 public or secret key, in a heap buffer of exactly that length, gave heap-buffer-overflow reads in `fe_decompress` called from `:389` and in `init_random_number` called from `:170`. Full-length keys sign and verify. Callers that pass keys of the advertised size are unaffected.

Fix: Reject any `pk_len_bytes` other than `PK_SIZE` and any `sk_len_bytes` other than `SK_SIZE`.

### Reproducing

```sh
sh sign-29/reproduce_hash2_int_size.sh
```

The witness's last check builds Tins128 with AddressSanitizer and requires both over-reads for 16-byte keys declared at 16 bytes. The whole script takes about 10 seconds.

## sign-29-13: `CommitPoly` and `bavc_rec` ignore `calloc` failures, returning success with uninitialized stack residue in invalid signatures

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 9 submitted Tins trees (Reference_Implementation, Optimized_Implementation and Additional_Implementation across Tins128, Tins256 and Tins512)
Discovery: Trivial
Exploitation: Failing fixed-size candidate-owned allocations (0.79 to 24.6 MB) in bavc_commit.c lets sig_sign return 0 with uninitialized stack residue in aux and h_sh, but every faulted signature fails unfaulted verification and exposes no witness bytes (alpha, beta); bavc_rec allocation failures in sig_verify only reject signatures
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #344](https://github.com/ngcc-dev/ngcc-harness/issues/344)

Across all nine submitted Tins trees, `CommitPoly` and `bavc_rec` in `bavc_commit.c` have `void` return types and silently `return;` when their candidate-owned fixed-size heap allocations fail (`0.79` to `24.6` MB for `seeds`, `tree`, `coms`, and `Tins512`'s `msg1`, plus `8.1` to `31.8` MB for `seed_expander`). Specifically, `CommitPoly` allocates `seeds = calloc(TAU, sizeof(node[N]))` and `seed_expander = calloc(TAU, sizeof(DRNG_ctx[N]))` (`malloc` in `Tins512_add`) and returns early without populating `aux`, `base`, `delta`, or `h_sh` (`bavc_commit.c:315–316,327–331` in Ref/Opt `Tins256`, `:316–317,328–332` in Ref/Opt `Tins128`, `:337–338,349–353` in Ref/Opt `Tins512`, and `:356–357,368–372`, `:380–381,393–397`, `:396–397,408–412` in `Tins128/256/512_add`). In `Tins512`, `bavc_commit` also silently returns on `msg1 = malloc(N_LEAVES * COMMIT_SIZE + 1)` failure (`bavc_commit.c:156–159` in Ref/Opt, `:182–185` in `Tins512_add`). Because `SIG_TINS*.c` calls `CommitPoly` with no error check (`SIG_TINS256.c:262`, `SIG_TINS128.c:266`/`243`, `SIG_TINS512.c:263`), `sig_sign` continues through `ComputePoly`, `OpenRandomEva`, and signature serialization and returns `0`. Likewise, `bavc_rec` silently returns on `tree` or `coms` allocation failure (`bavc_commit.c:239–240,266–270` in Ref/Opt `Tins256`, and analogous lines in all nine trees, plus `revealed` and `msg1` in `Tins512`), leaving `H_com` and `seeds` unpopulated while `ComputeEva` proceeds.

In Reference `Tins256` with `-Wl,--wrap=calloc`, failing either `seeds` or `seed_expander` in `CommitPoly` makes `sig_sign` return `0` (`rsg = 0`). Because `SIG_TINS256.c` zeroes `base` and `delta` before calling `CommitPoly`, `ComputePoly` produces `0/1584` nonzero `p_mid` bytes, while uninitialized stack residue in `aux` and `h_sh` is serialized into the signature (with a `0xA5`-painted stack, `aux` carries `780` `0xA5` stack bytes under a partial stack paint, or `396/1596` packed and `1548/1632` decompressed `0xA5` bytes under a 256-KiB stack paint in the witness). Every faulted signature is rejected by unfaulted `sig_verify` (`1`), and even on an unpainted stack immediately after `sig_keygen`, `0` bytes of the signing witness `(alpha, beta)` leak into the signature. Failing `tree` or `coms` inside `bavc_rec` during `sig_verify` only rejects honest, wrong-message, and crafted signatures (`1`/`1`). Because no forgery and no witness exposure occur under allocation failure, the finding is rated Low.

Fix: Change `CommitPoly`, `bavc_commit`, and `bavc_rec` to return `int` error codes on allocation failure, propagate non-zero errors out of `sig_sign` and `ComputeEva`/`sig_verify`, and clear stack buffers on failure.

### Reproducing

```sh
sh sign-29/reproduce_bavc_calloc_oom.sh
```

The script verifies all nine Tins trees in source, builds Reference `Tins256` in a temporary directory with `-Wl,--wrap=calloc`, confirms the unfaulted control, reproduces `CommitPoly` `seeds` and `seed_expander` OOM returning `0` with `0xA5` stack residue in `aux`, `0/1584` nonzero `p_mid`, `0` witness bytes leaked, and unfaulted `sig_verify` rejection (`1`), and confirms `bavc_rec` OOM rejection.

## sign-29-14: Theorem 1 breaks G_3 -> G_4 by dropping random-oracle consistency and omits the BAVC GGM tree depth, Encrypt-λ and ctr grinding

Severity: Medium
Status: Proof gap
Layer: Design
Affected: All three Tins parameter sets in sign-29-spec.pdf §6.1 Theorem 1 (Tins-128, Tins-256, Tins-512)
Discovery: Moderate
Exploitation: Proof gap distinct from sign-29-1 (which breaks HVZK and recovers the witness in one signature), with no additional attack shown from these proof omissions alone. Game G_3/G_4 faces a contradiction between Eq. (3) and Eq. (4) (either abort probability 1 on any repeated hash query or a 1 - 2^(-2*lambda) distinguisher when verifying one signature), G_4 -> G_5 omits the unmodeled Encrypt-lambda BAVC GGM binary tree of depth 16–18 (49,152–192,512 leaves), and Eq. (6) omits 64-bit ctr grinding queries while leaving Theorem 1 classical-ROM-only
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (Tins specification proof audit triggered during VOLEitH/MPCitH cross-review against Anthropic's crypto-notes)
Date: 2026-12-22

In `sign-29-spec.pdf` (23 pp., physical == printed pages), Section 6.1 Theorem 1 (pp. 17–20) claims EUF-CMA security for Tins-128, Tins-256, and Tins-512 via a five-game hop `G_1 → G_5`. Independently of `sign-29-1` (which breaks HVZK and recovers the full signing witness from one signature, refuting `G_5`'s unconstructed ZK simulator) and `sign-29-7` (where the submitted `ChildNodeGen` drops `rseed`), the proof of Theorem 1 fails at multiple game hops and omits core primitives and adversary queries (audited during VOLEitH/MPCitH proof cross-review against [anthropics/crypto-notes](https://github.com/anthropics/crypto-notes)):

1. **Invalid `G_3 → G_4` hop (`Game G_3` pp. 18–19 Eq. (3), `Game G_4` p. 19 Eq. (4)).** `G_3` defines event `F_2` as *"an input to `Hash_1`, `Hash_2`, or `Hash_3` has appeared in a previous query"* and aborts when `F_2` occurs, yet Eq. (3) bounds only signing-oracle `salt` collisions: `Pr[F_2] ≤ q_s · (q_s + 3q') / 2^{2λ}`. `G_4` then replaces the outputs of `Hash_1`, `Hash_2`, and `Hash_3` (`h_sh`, `h_piop`, `commit_{e,i}`, `h_com`) with fresh independent uniform values on every query — dropping random-oracle consistency rather than programming the oracles only for signing-oracle queries — and asserts `Pr[Suc_3] = Pr[Suc_4]` in Eq. (4) on the ground that `G_3` already aborts on any repeated query. This creates a direct contradiction between Eq. (3) and Eq. (4):
   - Under literal `F_2`, an adversary that queries `Hash_1(x)` twice (`q_s = 0`) or queries `O_sig` once and verifies the signature triggers `F_2` with probability `1`, refuting Eq. (3) (`0` at `q_s = 0`, or `< 2^{-238}` at `q_s = 1` for Tins-128); even the challenger's own `Verify` at the end of EUF-CMA re-queries `Hash_{1,2,3}` on inputs already queried by a valid forger.
   - Under salt-only `F_2` (matching Eq. (3)'s derivation), repeated hash queries do not abort, so `G_3` (consistent RO) and `G_4` (fresh uniform string per call) are distinguishable with exact probability `1 − 2^{-2λ}` (`1 − 2^{-256}`, `1 − 2^{-512}`, `1 − 2^{-1024}`) using a single repeated query or one honest verification, refuting Eq. (4); moreover, `Verify` in `G_4` draws a fresh uniform `h'_piop` independent of `h_piop`, collapsing even valid verification to probability `2^{-2λ}`.
2. **Omitted BAVC GGM tree depth and unmodeled `Encrypt-λ` in `G_4 → G_5` (`Game G_5` p. 19 Eq. (5)).** Eq. (5) claims `|Pr[Suc_4] − Pr[Suc_5]| ≤ τ · q_s · ε_PRG`, treating each repetition's unopened leaf as a single direct `PRG` call. In the specification, `BAVC.Commit` (Algorithm 5, p. 12) expands one batched GGM binary tree of `τN ∈ {49,152, 98,304, 192,512}` leaves (depth `D = ⌈log_2(τN)⌉ = 16, 17, 18` for Tins-128, Tins-256, and Tins-512, Table 2 p. 17; confirmed across all nine submitted `params.h` and `bavc_commit.c` trees) via `ChildrenNodesGen` (Algorithm 4, p. 11), which invokes the block cipher `Encrypt-λ` (§4.1.1, p. 10) `2(τN − 1)` times (`98,302`, `196,606`, `385,022` calls per signing) before `ExpandSeeds` (Algorithm 8, p. 13) applies `PRG` to each leaf. `Encrypt-λ` does not appear anywhere in Theorem 1's statement, assumptions, or Eq. (5). Replacing the `τ` unopened leaf seeds requires a multi-level/multi-leaf GGM hybrid over `Encrypt-λ` — an illustrative hybrid cost is `q_s · τ · D · ε_PRP` across root-to-leaf paths (`+4.00` to `+4.17` bits above `τ`), or `q_s · (T_open + τ − 1) · ε_PRP` (`136, 278, 556` unrevealed internal nodes per signature under the exact pruned-tree identity `unrevealed_internal = |revealed| + τ − 1`, `+3.50` to `+3.56` bits above `τ`) — together with a selective-opening reduction and accounting for `BAVC.Open` Algorithm 6 line 9's `T_open`-abort check (`|revealed| ≥ T_open`, coded as `total_revealed > T_OPEN`). None of this is proved or included in Theorem 1. `G_5` also invokes an undefined zero-knowledge simulator `S` that cannot exist by `sign-29-1`.
3. **Additional Theorem 1 gaps (pp. 17–20).** `ExpandChallengePoint(h_piop, ctr)` (Algorithm 11, p. 14; invoked in a loop by `OpenRandomEva`, Algorithm 12, p. 15) grinds a 64-bit counter `ctr` via `PRG(h_piop ‖ bin_64(ctr), τu + ω)` from a single `Hash_2` digest `h_piop`, yet Eq. (6) bounds `Pr[Suc_5 ∩ ¬F_3]` by `2^{-ω} · q' · (2/N)^τ` using only `q' = max(q_1, q_2, q_3)` (`Hash_2` queries) without modeling `ExpandChallengePoint`'s `PRG` as a random oracle or counting `ctr`-grinding queries (up to `2^64` counters per `h_piop`, lifting a single-`Hash_2`-query bound from `2^{-138}`, `2^{-268}`, `2^{-523}` to `2^{-74}`, `2^{-204}`, `2^{-459}` if uncounted). Page 19 also asserts `Pr[Suc_5 ∩ F_3] ≤ ε_NSBC` without constructing any witness extractor (and extraction from `Hash_3` queries is incompatible with `G_4`'s broken oracle consistency), and Theorem 1 is strictly classical-ROM-only despite §1 (p. 3) presenting Tins as a post-quantum signature scheme.

No additional attack beyond `sign-29-1` and `sign-29-7` is demonstrated from these proof omissions alone, and Theorem 1's hash-collision term Eq. (2) stays below `2^{-64}` even at `q_s = q' = 2^{80}` (`2^{-64.24}`, `2^{-318.25}`, `2^{-828.31}`), so this proof gap is rated Medium.

Fix: Rebuild the EUF-CMA proof in the QROM (or explicitly scope it to classical ROM): in `G_3 → G_4`, restrict `F_2` to signing-oracle `salt` collisions and program `Hash_{1,2,3}` only on fresh signing-oracle queries while preserving random-oracle consistency for all other and verification queries; include `Encrypt-λ` explicitly in Theorem 1 and prove the batched GGM/BAVC hiding hybrid (`T_open` abort and depth `D = 16–18`); model `ExpandChallengePoint` as a random oracle / XOF and count `ctr`-grinding queries in Eq. (6); construct an explicit NSBC extractor; and fix the underlying HVZK failure (`sign-29-1`) before asserting `G_5`'s simulator.

### Reproducing

```sh
python3 -B sign-29/reproduce_thm1_proof_gaps.py
```

The script inspects the submitted Tins trees present under `sign-29/Implementations/` (all three Reference trees, plus the Optimized and Additional trees when present), verifies exact parameter sets (`τN = 49,152 / 98,304 / 192,512`, GGM depth `D = 16 / 17 / 18`), checks the `G_3/G_4` dilemma and exact `1 − 2^{-2λ}` distinguisher (plus an exact 8-bit toy oracle enumeration), simulates `BAVC.Open` to verify `unrevealed_internal = |revealed| + τ − 1` and the illustrative omitted `Encrypt-λ` GGM hybrid factors (`+4.00` to `+4.17` bits), and checks Eq. (6)'s `ctr`-grinding gap and Eq. (2) at `q_s = 2^{80}`. It uses only the Python 3 standard library and takes under 1 second.

## sign-29-15: `SIG_TINS*.c` and `bavc_commit.c` discard `init_random_number` allocation failures across all nine trees, enabling 0-signature keyless forgery from `pk` alone

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All nine submitted Tins trees (`Reference_Implementation`, `Optimized_Implementation`, and `Additional_Implementation` across `Tins128`, `Tins256`, and `Tins512`, `72` unchecked call sites total; all nine audited by source, Reference `Tins256`, Optimized `Tins256_opt`, and Additional `Tins256_add` executed on x86-64)
Discovery: Trivial
Exploitation: If one fixed-size allocation inside contest `drng.c` fails when `sig_keygen` initializes `sk_expander`, `sig_keygen` returns 0 with non-zero random seed bytes in `pk` and `sk` while secret witness `(alpha_0, beta_0)` was drawn from the public all-zero `DRNG_ctx`, enabling **0-signature keyless universal forgery from `pk` alone** accepted by unfaulted `sig_verify`; `init_random_number` failures in `sig_sign` and `bavc_commit.c` likewise proceed on zeroed `DRNG_ctx` state (`Q1 = Yes`, capped at Medium by contest `drng.c`)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; Optimized and Additional nine-tree scope expansion and 0-signature `pk`-only keyless forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #612](https://github.com/ngcc-dev/ngcc-harness/issues/612)

Expanding issue #612's 3-tree `Reference_Implementation` report to **all nine submitted Tins trees** (`Reference_Implementation/Tins{128,256,512}`, `Optimized_Implementation/Tins{128,256,512}_opt`, and `Additional_Implementation/Tins{128,256,512}_add`), every tree contains `8` unchecked `init_random_number(...)` calls (`72` unchecked sites across the 9 trees, `0` return-code checks):
- **`SIG_TINS*.c` (`5` calls per tree):** `pk_expander` and `sk_expander` in `sig_keygen` (`:60–61` in Ref/Opt `Tins128`; `:61–62` in `Tins128_add`; `:57–58` in all six `Tins256*` and `Tins512*` trees), `pk_expander` and `sk_expander` in `sig_sign` (`:170–171` in Ref/Opt `Tins128`; `:148–149` in `Tins128_add`; `:167–168` in all six `Tins256*` and `Tins512*` trees), and `pk_expander` in `sig_verify` (`:380` in Ref/Opt `Tins128` and all `Tins256*`; `:357` in `Tins128_add`; `:391` in all `Tins512*`).
- **`bavc_commit.c` (`3` calls per tree):** `seed_expander[e][i]` in `CommitPoly` and `bavc_rec`, plus `cp_expander` in `ExpandChallengePoint` (`:342, 491, 582` in Ref/Opt `Tins128`; `:387, 551, 650` in `Tins128_add`; `:339, 485, 573` in Ref/Opt `Tins256`; `:413, 574, 670` in `Tins256_add`; `:361, 507, 596` in Ref/Opt `Tins512`; `:422, 586, 679` in `Tins512_add`).

When `init_random_number(&sk_expander, sk, SK_SEEDLEN)` (call #2 in `sig_keygen`) fails its fixed-size `seed_material` allocation inside contest `drng.c:244` (`55` bytes at `Tins128`/`256`, `64` bytes at `Tins512`), `SM3_DRNG_Instantiate` zeroes `sk_expander` and returns `-2`. Because `sig_keygen` discards `-2`, it samples the secret witness `(alpha_0, beta_0)` from the public all-zero `DRNG_ctx`, solves `v[N_TUPLE - 1]` against the honestly expanded `(u, v[0 .. N_TUPLE - 2])` from `pk[0 .. PK_SEEDLEN - 1]`, packs `v[N_TUPLE - 1]` into `pk + PK_SEEDLEN`, and returns `0` (while both `pk` and `sk` still carry non-zero random seed prefixes). In `sig_sign`, unchecked `init_random_number` failures in `SIG_TINS*.c` (`sk_expander`, returning `0` with an unverified signature) or `bavc_commit.c` (`seed_expander` / `cp_expander`, reusing deterministic zero-context streams) likewise fail open.

Separating the 9-tree source audit from live x86-64 builds across all three implementation families (`Reference_Implementation/Tins256`, `Optimized_Implementation/Tins256_opt`, and `Additional_Implementation/Tins256_add`), failing `sk_expander` in `sig_keygen` (`irn_rc = -2`, `rc_keygen = 0`) and wiping `sk` immediately afterwards confirms **0-signature keyless universal forgery from `pk` alone**: from public `pk` and an all-zero `DRNG_ctx`, the attacker reconstructs `(alpha_0, beta_0)` (verified against the NSBC public-key relation, which fails with `-2` on unfaulted keys), signs an arbitrary chosen message, and **completely unfaulted `sig_verify` accepts the forgery (`0`) across all three Reference, Optimized, and Additional builds**.

This defect is distinct from `sign-29-1` (HVZK algebraic recovery requiring `1` observed signature, whereas here `0` signatures are needed), `sign-29-2` (unfaulted protocol dependency on the external `drng.c` stream), and `sign-29-13` (candidate `calloc`/`malloc` OOM in `bavc_commit.c` yielding invalid signatures). Because `Q1 = Yes` while every failing allocation is fixed-size inside contest `drng.c`, severity is capped at Medium.

Fix: Check the `int` return value of every `init_random_number` call across `SIG_TINS*.c` and `bavc_commit.c` in all nine trees, propagate nonzero errors out of `sig_keygen`, `sig_sign`, and `sig_verify`, and clear output buffers on failure (or replace the external DRBG expanders with a specified stack-only XOF per `sign-29-2`).

### Reproducing

```sh
sh sign-29/reproduce_keygen_rng_oom_fixed_key.sh
```

The standalone witness audits all 72 unchecked `init_random_number` sites (`0` checks) across all nine Reference, Optimized, and Additional `SIG_TINS*.c` and `bavc_commit.c` trees by source, then builds and executes `Reference_Implementation/Tins256`, `Optimized_Implementation/Tins256_opt` (when AVX2 is supported), and `Additional_Implementation/Tins256_add` on x86-64 to confirm 0-signature keyless universal forgery from `pk` alone under `sk_expander` OOM against unfaulted controls.
