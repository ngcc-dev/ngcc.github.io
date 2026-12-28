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
