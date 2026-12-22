<!-- synchronized report: hash-34/report.md -->
Candidate: WChain Hash Function
Family: Symmetric (iterated hash)
Archive: [WChain.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/WChain.zip) (SHA-256: `1ffeb0bd3f3645ea43decaacb0233c7dd23b9b127ac092efc0c12d6661f84023`)

## hash-34-1: A four-block reset prefix gives second preimages below the required levels

Severity: Critical
Status: Probable
Layer: Design
Affected: WChain-V1-512 and WChain-V2-1024
Discovery: Moderate
Exploitation: Reporter estimates about 2^292 and 2^580 work to find one reusable reset prefix; no full-size matching pair has been computed
Credit: Bishwajit Chakraborty, with AI assistance
Date: 2026-10-09
Original source: [Chakraborty's WChain analysis](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/VGEPD4W2SY3QKSBGYKAGDMLSBXU5UEVR/)
Follow-up source: [Chakraborty's draft announcement](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/XTTKQT2PU5TFQKX6CGJZYGLW6UKJVAOT/) and [pinned draft](https://github.com/bishwajitchakrabort/ngcc/blob/85131094d6ed476049582d0490e95df369307021/wchain-second-preimage/wchain_ngcc_note.pdf)

WChain uses `CF(V,B)=P_B(V)⊕V`, two-step feedback `H_i=CF(H_{i−1},M_i)⊕H_{i−2}`, an XOR checksum of padded blocks, and zero initial states (specification §3 and §5.1, physical pp. 6–8, 18–20; reference `wchain_c.c:297–330,372–437`). Suppose full blocks `X,Y` satisfy `P_X(0)=P_Y^{-1}(0)=A`. Then `CF(0,X)=CF(A,Y)=A`; absorbing `X‖Y‖Y‖X` visits states `A,A,0,0` and adds zero to the checksum. Consequently, for every message `M`, `Hash(X‖Y‖Y‖X‖M)=Hash(M)` after ordinary padding and finalization.

A meet-in-the-middle search matches `P_X(0)` with `P_Y^{-1}(0)` in roughly `2^(b/2)` evaluations and comparable memory for a `b`-bit state (`b=576` or `1152`). The reporter's larger round-equivalent estimates, about `2^292` and `2^580`, remain far below the [NGCC-required](https://www.niccs.org.cn/niccs/Notice/crlRB1ZY.pdf) `2^512` and `2^1024` second-preimage levels. The state-reset identity follows exactly from the submitted mode. Its full-size cost assumes birthday-like behavior of the submitted message-keyed permutations; neither a full-size pair nor a full-size second preimage has been computed, hence Probable.

The later draft reports full-size compression-identity checks and reduced-width runs of WChain's round function through 45 state bits (V1) and 36 bits (V2), with search costs near `2^(b/2)`. Its public code demonstrates only a generic-permutation toy model. These results support, but do not establish at full size, the birthday-like cost estimate; the status remains Probable.

### Reproducing

```sh
python3 hash-34/reproduce_reset_prefix.py
```

The certificate checks the frozen reference source's feedback, checksum and finalization paths, then finds a matching pair and verifies the identity in a reduced-width permutation model. It also compiles the submitted full-width compression and checks the conditional four-block identity in 256 trials at each level, with reordered-block controls. These full-width trials start from constructed nonzero states; they do not find a zero-start reset pair or execute the full-size search.

## hash-34-2: Short-message checksum cancellation defeats the stated length-extension argument

Severity: Medium
Status: Confirmed
Layer: Design
Affected: WChain-V1-512 and WChain-V2-1024
Discovery: Moderate
Exploitation: A two-hash-query relation can be checked with 2^64 or 2^128 offline compression evaluations; no collision, second preimage, or one-query extension forgery is shown
Credit: Liting Zhang
Date: 2026-10-09
Original source: [Zhang's WChain analysis](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/K4VVZ3FDHGSZ7O7BGEC3ONLT7TYVJX44/)

For a message `m` shorter than one block, let `p` be its single padded block. The first two feedback terms vanish, so `Hash(m)=Trunc(CF(CF(0,p),p))`. For `m'=p‖m`, padding gives `p‖p` and the checksum is zero. Thus, if `H=CF(CF(0,p),p)` is the full final state, `Hash(m')=Trunc(CF(H,0))`. The digest reveals all but 64 bits of `H` in V1 or 128 bits in V2 (specification §3 and §5.1.1, physical pp. 6–8, 18–19; reference `wchain_c.c:326–330,371–437,445–479`). Enumerating those hidden bits therefore gives a candidate set that contains the second digest, contrary to §5.1.1's statement that the attacker would additionally need a pre-finalization state and checksum relation.

This is a restricted short-message relation, not a demonstrated arbitrary-message length-extension forgery. Without the second hash response or a verification oracle, enumeration alone does not identify which candidate is correct. WChain makes no indifferentiability claim, and this finding establishes no violation of the call's collision or preimage targets.

### Reproducing

```sh
python3 hash-34/reproduce_two_query_relation.py
```

The witness builds the submitted reference compression and hash functions in a temporary directory. At both levels it checks the relation using the full internal state, verifies that the published digest is its prefix, and checks changed-message and changed-hidden-word controls. It does not perform the 2^64 or 2^128 enumeration.

## hash-34-3: Optimized WChain-V1 AVX2 and AVX-512 compression functions run 20 rounds instead of 18

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Optimized_Implementation/WChain-V1-512/wchain_c.c and Optimized_Implementation/WChain-V2-1024/wchain_c.c (exported wchain_v1_compress4_avx2 and wchain_v1_compress8_avx512 and built-in selftest_simd); single-message CryptHash(), WChain-V2 SIMD functions, Reference_Implementation, and Optimized_Implementation/WChain-V1-512-avxopt are not affected
Discovery: Trivial
Exploitation: Direct callers of wchain_v1_compress4_avx2 or wchain_v1_compress8_avx512 produce wrong compression outputs on 100% of lanes (64/64 matching 20-round scalar instead of 18-round scalar) and fail built-in selftest_simd(); single-message CryptHash() calls scalar wchain_v1_compress_loaded only, build_kat.sh dead-strips the SIMD functions with -flto, and executing 20 rather than 18 rounds causes no cryptographic weakening
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; full 5-tree/V2-control audit, 20-round equivalence proof, CryptHash reachability and provenance check by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #361](https://github.com/ngcc-dev/ngcc-harness/issues/361)

WChain-V1 specifies `R = 18` rounds with final feed-forward XORing `B̂_18` (`hash-34-spec.pdf` §2.2 Table 1, p. 6; §3.3, pp. 9–10; §3.5, p. 14). Both `wchain_v1_compress4_avx2` and `wchain_v1_compress8_avx512` are publicly declared in `wchain_c.h:22,24` and described in §6.3–§6.4 and Table 15 (pp. 30–32) as rebuilt for `R = 18` with regenerated self-tests.

In byte-identical `Optimized_Implementation/WChain-V1-512/wchain_c.c` and `Optimized_Implementation/WChain-V2-1024/wchain_c.c` (`#define WCHAIN_V1_ROUNDS 18` at `:30`), the scalar compression function `wchain_v1_compress_loaded` (`:297–331`) executes rounds `0..17` (`:302–319`), computes `b0 = B̂_18` (`:320`), and XORs `b0` into the feed-forward (`:322–330`). By contrast, `wchain_v1_compress4_avx2` (`:729–766`) executes rounds `0..17` (`:738–755`), then executes two extra rounds `round_v1_inject_256(x, b0, 18)` (`:756`) and `round_v1_inject_256(x, b1, 19)` (`:757`), advances `b2 = B̂_20` (`:758`), and XORs `b2[i]` in the feed-forward (`:762`). Because `PI16_ROT[24][18]` contains 24 rows (sized for WChain-V2), indexing rounds 18 and 19 causes no out-of-bounds read. `wchain_v1_compress8_avx512` (`:938–975`) has the identical two-round overrun at `:965–967` and `b2[i]` feed-forward at `:971`. Provenance confirms an unsynchronized fix: `Optimized_Implementation/WChain-V1-512-avxopt/wchain_c.c` differs from `WChain-V1-512/wchain_c.c` by only those 6 lines, and its `wchain_v1_18round_server_report_cn.md` §3 records that the submitters caught and fixed the leftover 20-round SIMD unrolling 14 minutes later without propagating the change back to `WChain-V1-512` and `WChain-V2-1024`.

Compiling `WChain-V1-512/wchain_c.c` or `WChain-V2-1024/wchain_c.c` directly fails the built-in `selftest_simd()` (`:1028–1047`), whereas `WChain-V1-512-avxopt/wchain_c.c` and `Reference_Implementation` pass. Across 64 differential test lanes each, both `wchain_v1_compress4_avx2` and `wchain_v1_compress8_avx512` in `WChain-V1-512` and `WChain-V2-1024` diverge from 18-round scalar `wchain_v1_compress_c` on `64/64` lanes and match a 20-round scalar reference with `B̂_20` feed-forward on `64/64` lanes. All controls pass: `WChain-V1-512-avxopt` and `Reference_Implementation` (which loops `1..WCHAIN_V1_ROUNDS` in scalar, AVX2, and AVX-512) match 18-round scalar on `64/64` lanes; `wchain_v2_compress4_avx2` and `wchain_v2_compress8_avx512` match 24-round scalar on `64/64` lanes across all trees; and single-message `CryptHash()` calls scalar `wchain_v1_compress_loaded` exclusively (`0` SIMD calls), matches KATs across every tree, and `build_kat.sh` dead-strips the SIMD functions with `-flto`. Because single-message hashing is unaffected and running 20 rather than 18 rounds causes no cryptographic weakening, the severity is Low.

Fix: copy the 6-line fix from `Optimized_Implementation/WChain-V1-512-avxopt/wchain_c.c` into `Optimized_Implementation/WChain-V1-512/wchain_c.c` and `Optimized_Implementation/WChain-V2-1024/wchain_c.c`, removing rounds 18–19 and feeding forward `b0 = B̂_18`.

### Reproducing

```sh
sh hash-34/reproduce_v1_simd_20rounds.sh
```

The witness audits all five WChain trees (confirming `WChain-V1-512` and `WChain-V2-1024` are byte-identical, `WChain-V1-512-avxopt` differs by only those 6 lines, and `Reference_Implementation` loops `1..WCHAIN_V1_ROUNDS`), runs built-in `selftest_simd()` (requiring `FAIL` on Optimized `WChain-V1-512` and `WChain-V2-1024` and `PASS` on `WChain-V1-512-avxopt` and `Reference_Implementation`), and executes 64-lane differential checks on AVX2 and (when supported by the CPU) AVX-512F alongside V2 SIMD, `CryptHash()`, and `-flto` dead-stripping controls. It takes about 13 seconds.
