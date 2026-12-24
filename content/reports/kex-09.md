<!-- synchronized report: kex-09/report.md -->
Candidate: TriQ-KEX
Family: Code-based authenticated key exchange
Archive: [TriQ-KEX.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/TriQ-KEX.zip) (SHA-256: `dde9bf3e8d75fc3df53bcbcacaba4faed39272b8ef2f1ac199ae0128d327b505`)

## kex-09-1: Decapsulation re-expands its secret key with a variable-length sampler

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: TriQ-KEX reference and optimized implementations (128, 256, 384, 512)
Discovery: Trivial
Exploitation: Secret-seed-dependent control flow and work on each decapsulation; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; optimized-tree sibling flagged in GitHub issue #382 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-23
Follow-up source: [GitHub issue #382](https://github.com/ngcc-dev/ngcc-harness/issues/382)

`crypto_kem_dec()` passes the persistent secret PKE seed to `triq_pke_decrypt()`, which calls `triq_dk_pke_from_string()` on every decapsulation. That function expands the seed through `vect_sample_fixed_weight1()`. Its support sampler repeats on rejected or duplicate secret-derived positions (`vector.c:69-90`), and refills an XOF buffer when the extra draws cross its boundary. Thus otherwise identical decapsulation calls perform a secret-key-dependent number of loop iterations and XOF calls. The four reference variants share the same sampler. This is a secret-dependent timing/control-flow leak, not an established full-key attack; see `constant_time.md` for the data-flow trace.

Extended on 2026-12-24: All four `Optimized_Implementation/TriQ-KEX-{128,256,384,512}` trees share the same secret-seed-dependent sampler on both the static KEM decapsulation path (`KEX_AlgorithmInstance.c:404–463` → `src/common/kem.c:156`) and the ephemeral wKEM decapsulation path (`KEX_AlgorithmInstance.c:228`) → `src/opt/triq_pke.c:183` (128/256/384) / `:218` (512) → `src/opt/parsing.c:19–22` → `src/opt/vector.c:70–101,188–192`. Independent Valgrind memcheck verification at the submitted Makefile flags confirmed secret-dependent branches in `vect_generate_random_support1` across all four parameter sets when only `dk_pke` is marked undefined (GCC 15.2: 1,192 / 2,605 / 4,153 / 5,785 errors; Clang 21.1.8: 1,232 / 2,732 / 4,390 / 6,136 errors; 0 errors unmarked and 0 errors with only `sigma` marked), and in a full `TriQ-KEX-128` KEX session (`kex_ss_equal=1`, 2,384 GCC / 2,465 Clang errors vs 0 unmarked).

Constant-time fix (moderate, hence Medium): store the expanded support in the private key instead of re-deriving it on every decapsulation, which changes the key format and storage, or sample it with a fixed number of draws and constant-time duplicate handling. Both are well-known techniques with moderate cost.

### Reproducing

From the repository root, compile the witness against the submitted TriQ-128 source:

```sh
ct_dir=$(mktemp -d)
ref=kex-09/TriQ-KEX/Implementations/Reference_Implementation/TriQ-KEX-128
cc -std=c99 -O3 -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -I "$ref/src/common" -I "$ref/src/common/triq-128" \
  -I "$ref/src/ref" -I "$ref/src/ref/triq-128" -I "$ref" \
  -o "$ct_dir/repro" kex-09/reproduce_ct_sampler.c \
  "$ref/src/common/symmetric.c" "$ref/auxfunc.c"
"$ct_dir/repro"
```

The witness counts XOF fetch calls in the unmodified reference sampler. It prints `CONFIRMED` after finding two secret seeds (first byte 0 and 11 in this build) that require different call counts. An extra fetch performs another XOF invocation and allocation, making the paths observably different without a statistical timing test.

For the optimized trees:

```sh
sh kex-09/reproduce_opt_support_sampler.sh
NGCC_LONG=1 sh kex-09/reproduce_opt_support_sampler.sh
```

The script checks the source call chain across all four optimized trees and runs Valgrind memcheck on optimized `TriQ-KEX-128` (`NGCC_LONG=1` adds -256, -384 and -512) KEM decapsulation and a full `TriQ-KEX-128` KEX session (both static and ephemeral wKEM seeds), with unmarked and `sigma`-only controls.

## kex-09-2: FO re-encryption leaks the decrypted message through sampler timing

Severity: Medium
Status: Lead
Layer: Side-channel
Affected: TriQ-KEX reference and optimized implementations, 128/256/384/512; timing measured on TriQ-KEX-128's internal KEM
Discovery: Moderate
Exploitation: Chosen-ciphertext timing classifier; full key recovery not demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 and Anthropic Claude Opus 5.5 assistance
Date: 2026-09-30
Original source: [PKC Forum post and verification package](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FJSWIK5YXD6SNYN22H6GT3XE6A5RRKN4/)

The KEX's internal KEM decapsulation decrypts `m_prime`, derives `theta_prime` from it, and re-encrypts before comparing the ciphertext (`src/common/kem.c:156–171`). Re-encryption calls the bounded-density sampler twice (`src/ref/triq_pke.c:96–98`). That sampler exits as soon as a candidate passes its density test, so its iteration count depends on `theta_prime` and hence on the secret-dependent decrypted message (`src/ref/vector.c:244–255`); the optimized trees contain the same early exit. The masked final validity selection does not hide this earlier work. This operational dataflow contradicts the specification's statement that the bounded-density condition is public and independent of secret data (§III-B, p. 9).

The unauthenticated `ct_a` is decapsulated with the long-term KEX secret before peer authentication (`KEX_AlgorithmInstance.c:404`), so an active party can reach this path. The reporters measured a 7.9% probability that a full internal-KEM re-encryption needs at least one extra draw across its two sampler calls, corresponding to about 4.1% per call under the same model. Its two timing classes differed by 37,227 cycles: one averaged 10,220,477 cycles and the one-extra-rejection class 10,257,704 cycles (`z` about 4.4); a quieter-host run reached `z=5.6`. A separate microbenchmark measured one extra sampler iteration at roughly 15,674 cycles, so the figures are not measurements of the full KEX. This is the re-encryption leakage mechanism used by the published [Don't Reject This attack](https://eprint.iacr.org/2021/1485) on related code-based KEMs. A TriQ-specific classifier is demonstrated, but a complete secret-key recovery is still in progress.

Constant-time fix (moderate, hence Medium): run a fixed, message-independent number of sampler candidates and use masks to select the first acceptable one. The original analysis estimates about 78% extra sampler work for a two-candidate schedule; that performance estimate and its residual failure probability have not been independently validated.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FJSWIK5YXD6SNYN22H6GT3XE6A5RRKN4/) proposes running exactly `N_max` sampler iterations with masked selection, or using another fixed message-independent schedule. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kex-09/reproduce_reencrypt_sampler.py
```

The compact witness checks the decrypted-message-to-sampler dataflow and early exit in all four archived trees. It deliberately does not claim to reproduce a stable timing classifier or key recovery on every host.

## kex-09-3: Role labels instead of identities permit a copied-key unknown-key-share

Severity: Medium
Status: Confirmed
Layer: Design
Affected: TriQ-KEX-128, TriQ-KEX-256, TriQ-KEX-384 and TriQ-KEX-512 when certification permits duplicate public keys
Discovery: Trivial
Exploitation: One duplicate-key registration and one relayed honest exchange against the unmodified libraries; no break of the distinct-key formal model
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

TriQ-KEX instantiates the FSXY transformation and targets CK+ security (specification physical pp. 1 and 3). In FSXY, the session transcript begins with the initiator and responder party identities. TriQ instead defines `U_A` and `U_B` as "role labels for the initiator and responder" (p. 4), sets `ST = (U_A, U_B, ek_A, ek_B, CT_A, ek_T, CT_B, CT_T)` (p. 8), and implements the labels as the fixed four-byte strings `ID_A` and `ID_B` (p. 13). Every reference and optimized wrapper does the same: `KEX_AlgorithmInstance.c:62–63` defines the constants, and the `APPEND_ST` block (lines 271–279 at TriQ-KEX-128) hashes them ahead of the key and ciphertext bytes. A party's identity therefore enters the session key only through its public-key bytes.

If Eve obtains a certificate for Bob's key under her own name, Alice can initiate to "Eve" and Eve can relay both messages unchanged to Bob, who believes his peer is Alice. Both parties compute the same `ST` and the same key, while Alice records the peer as Eve and Bob records the peer as Alice. The mirror attack also works: Eve registers Alice's key, and Bob believes he is talking to Eve. Revealing one session's key gives the other session's key, even though the sessions do not match.

The attack requires a certificate for a duplicated key. A deployment that rejects duplicate registrations, or that binds certified identities into `ST`, is not affected by this particular attack.

### Reproducing

```sh
make -C kex-09
python3 kex-09/reproduce_copied_key_uks.py
```

On all four prebuilt libraries and with two seeds each, the script runs both copied-key directions. It requires the role labels to appear on the wire and the two keys to be equal. Its controls require an honest exchange to agree and an independently generated key for Eve to produce different keys. When the sources are present, it also checks the `ST` layout. It runs in about 8 seconds.

## kex-09-4: Session state is not erased after the session key is derived, although the specification requires it

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEX-128, TriQ-KEX-256, TriQ-KEX-384 and TriQ-KEX-512; reference and optimized wrappers
Discovery: Trivial
Exploitation: The retained bytes are available only to a party that can read the caller's memory; no disclosure channel is shown
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-exchange/kex-09_TriQ-KEX)

Section III-G ends: "After outputting SK, each party erases its local state and the intermediate values used only for the final derivation" (physical p. 8). The forward-secrecy statement is made "under the CK+ freshness conditions and erasure of non-public per-session values after session completion" (physical p. 3).

The submitted wrappers erase nothing on that path. `kex_derive_ss_a` and `kex_derive_ss_b` receive `sta` and `stb` as writable buffers, read them only through `const` pointers, and return without clearing them (`KEX_AlgorithmInstance.c:435–487` in TriQ-KEX-128). After a successful derivation `sta` still holds the ephemeral decapsulation key and `K_A` (layout at `:44–47`, written at `:352–353, 365, 369`), and `stb` still holds `K_A`, `K_B` and `K_T` (layout at `:56–60`, written at `:404–412`). `kex_derive_ss_a` also leaves its local copies of `K_B` and `K_T` on the stack (`:448–449`). Only the helper `triq_fsxy_final_key` clears its own temporaries (`:294–301`). The text of the two functions is byte-identical in all eight wrappers and contains no clearing call. The interface has no other function that releases the state.

The retained responder state is sufficient to recompute the session key. `kex_derive_ss_b` reads only the public-key prefix of the static key (`:470`) and takes every secret input from `stb` (`:473–477, 484`). A later disclosure of a completed session's state buffer therefore gives that session's key, which is the case the erasure requirement excludes.

This is a deviation of the code from a stated requirement. It gives a network attacker nothing, and a caller that clears `sta` and `stb` itself after derivation is not affected.

### Reproducing

```sh
sed -n '435,487p' kex-09/TriQ-KEX/Implementations/Reference_Implementation/TriQ-KEX-128/KEX_AlgorithmInstance.c
pdftotext -f 8 -l 8 -layout kex-09/kex-09-spec.pdf - | grep -n -A1 'After outputting SK'
```

This is a source witness.

## kex-09-5: Optimized TriQ-KEX-256 hashes the wrong ciphertext lengths into the rejection key and reads past the stack

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEX-256 optimized implementation, every KEM decapsulation; the reference trees and the other optimized levels are not affected
Discovery: Trivial
Exploitation: Every decapsulation reads 120 bytes past a stack object into the rejection-key hash, and keys derived from rejected ciphertexts differ from the reference; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #59](https://github.com/ngcc-dev/ngcc-harness/issues/59)

The specification computes the rejection key as `K̄ ← J_KEM(H_KEM(ek_KEM) ‖ σ ‖ c_KEM)` over the whole ciphertext (physical p. 6). The optimized TriQ-KEX-256 `hash_j` passes `u` with `VEC_N1N2_SIZE_BYTES` (6144) and `v` with `VEC_N_SIZE_BYTES` (6296) (`src/common/symmetric.c:121–122`). The other seven trees pass `VEC_N_SIZE_BYTES` for `u` and `VEC_N1N2_SIZE_BYTES` for `v`. The hash input therefore omits the last 152 bytes of `u`, so the rejection key does not depend on them. Starting at `v`, it copies 6144 bytes of `v`, the 32-byte salt, and 120 bytes past the end of the stack `c_kem_t` (`kem.c:143`). `crypto_kem_dec` computes this hash on every call (`kem.c:168`), which the wrapper reaches in pass 2 and in `kex_derive_ss_a` (`KEX_AlgorithmInstance.c:406,459`).

Built with the Makefile flags (GCC 15, `-O3`), the reference and optimized trees derive the same session key in an honest handshake. With one byte of `ct_a` flipped at each of three positions, so that the responder uses the rejection key, all three keys differed between the trees. A copy of the optimized `symmetric.c` with the two lengths swapped back matched the reference. AddressSanitizer reports a 6296-byte stack read in `hash_j` that overflows `c_kem_t`.

Honest sessions are unaffected, because the honest path masks the rejection key out. The over-read bytes enter a hash that also takes the secret σ, and no disclosure follows.

Fix: Pass `VEC_N_SIZE_BYTES` for `u` and `VEC_N1N2_SIZE_BYTES` for `v`, as the other trees do.

### Reproducing

```sh
sh kex-09/reproduce_hash_j_lengths.sh
```

The script checks the argument order in all eight trees. It compares the honest and rejection keys of the reference, the optimized build and the corrected copy, and requires the AddressSanitizer read. It takes about 10 seconds.

## kex-09-6: A reflected initiator ciphertext cancels two session-key terms when the peer key is the initiator's own

Severity: High
Status: Confirmed
Layer: Design
Affected: TriQ-KEX-128, TriQ-KEX-256, TriQ-KEX-384 and TriQ-KEX-512, reference and optimized, when an initiator runs a session whose peer public key is its own: a self-session, or two endpoints that share one static key pair
Discovery: Moderate
Exploitation: One altered second message against the unmodified libraries gives an initiator session with no matching session whose key a keyless attacker computes; no break is claimed for a model that excludes self-sessions
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #78](https://github.com/ngcc-dev/ngcc-harness/issues/78)

The session key is `SK = G_{K_A'}(ST) ⊕ G_{K_B'}(ST) ⊕ G_{K_T'}(ST)` with `K_X' = KDF(s, K_X)` and one public salt `s` (Fig. 1, physical p. 5; §III-G, p. 8). The three terms share one PRF, one label and one transcript (`KEX_AlgorithmInstance.c:282–291` at TriQ-KEX-128), so equal `K_A` and `K_B` cancel.

When the initiator's peer key is its own, `CT_A` is a ciphertext to the initiator's own static key. An attacker with no key material intercepts `M1` and replies with `CT_B := CT_A` and a `CT_T` that it encapsulated to `ek_T` itself. `kex_derive_ss_a` checks only lengths and the role labels (`:451–455`) before decapsulating `CT_B` with the initiator's static key (`:457`), which gives `K_B = K_A`. The session key is then `G_{KDF(s, K_T)}(ST)`, which the attacker computes from public values and its own `K_T`, and the initiator returns success. No responder session has this transcript, and no secret was revealed. The responder role is not affected, because it encapsulates a fresh `CT_B`.

The specification claims CK+ security by instantiating the FSXY theorem (Theorem V.1, p. 11) and defines `U_A` and `U_B` as "role labels for the initiator and responder" (p. 4). It does not say whether a party may run a session with its own key, and the API accepts one: an honest self-session completes with agreeing keys. That is why the rating is High rather than Critical.

Fix: Separate the three `G_FSXY` terms by domain, for example with one label per term, or derive `SK` with one PRF call keyed by all three intermediate keys.

### Reproducing

```sh
sh kex-09/reproduce_self_reflection.sh
```

The script runs three seeds on each reference tree and on optimized TriQ-KEX-128. It requires each reflected session's key to equal both the attacker's §III-G computation and the library's responder derivation with `K_A = K_B = 0`. Reflection against a distinct peer, and a fresh attacker `CT_B`, must give other keys; honest exchanges and self-sessions must agree. It takes about 40 seconds.

## kex-09-7: A failed allocation in static key generation returns success with a publicly computable key pair

Severity: High
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEX-128, TriQ-KEX-256, TriQ-KEX-384 and TriQ-KEX-512, reference and optimized; the candidate's own failing allocation is in the reference trees and optimized TriQ-KEX-384 and -512, while optimized TriQ-KEX-128 and -256 fail open only through the contest helper
Discovery: Moderate
Exploitation: If one fixed-size allocation fails during `kex_init_a` or `kex_init_b`, the call returns success with a static key pair whose decapsulation key anyone can compute, and anyone can then act as that party; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #79](https://github.com/ngcc-dev/ngcc-harness/issues/79)

`crypto_kem_keypair` draws `seed_kem` with `prng_get_bytes` (`src/common/kem.c:46`) and returns 0 unconditionally (`:70`). Its stream function `aux_xof_stream` returns `void` (`src/common/symmetric.c:25–45`). It writes zeros to the output when the `malloc` of its stream buffer fails (`:28–33`) or when the contest `pseudoXOF` reports an error (`:36–38`), which happens when that helper cannot allocate its 101-byte input buffer (`auxfunc.c:486–490`) or its output buffer (`:493`). The checks on `crypto_kem_keypair` in `kex_init_a` and `kex_init_b` (`KEX_AlgorithmInstance.c:320, 336` at TriQ-KEX-128) never fire, and the call returns 0 with the key pair for `seed_kem = 0`, one fixed key pair per level. Optimized TriQ-KEX-128 and -256 keep the stream buffer on the stack (`symmetric.c:28`), so only a `pseudoXOF` failure reaches the zeroing (`:30–32`).

With the unmodified sources and Makefile flags, failing the first or second allocation in `kex_init_a`'s key generation made two key generations from different DRBG seeds return the same key, in all eight trees. That key equalled `KeyGen(seed_kem = 0)` computed from public inputs, and an attacker holding only its decapsulation key completed a session as A with an honest responder that derived the same key. A passive eavesdropper learns no session key from this key alone.

The requests have fixed sizes, so the attacker does not choose when they fail, but the exposed key is long-term. High applies to the six trees with the candidate's own allocation; optimized TriQ-KEX-128 and -256 alone would be Medium.

Fix: Return a status from `aux_xof_stream` through `prng_get_bytes`, `xof_get_bytes` and `crypto_kem_keypair`, and clear the partial key on failure.

### Reproducing

```sh
sh kex-09/reproduce_keygen_alloc_failure.sh
```

For each of the eight trees, the script fails the first or second allocation inside `kex_init_a`'s key generation and prints the failing site. An unfaulted control must give distinct keys and no attacker session. It takes about 40 seconds.

## kex-09-8: A wrong Barrett constant drops positions from the TriQ-KEX-256 and -384 secret vectors

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEX-256 and TriQ-KEX-384, reference and optimized, static and ephemeral (wKEM) keys; TriQ-KEX-128 and -512 are not affected
Discovery: Moderate
Exploitation: Most keys have x or y below the specified weight and two positions never occur; the estimated (x, y) key-recovery cost of a median key falls by about 4.8 bits at 256 and 2.3 bits at 384, far above target; no attack
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #91](https://github.com/ngcc-dev/ngcc-harness/issues/91)

TriQ-KEX generates its static and ephemeral keys with TriQ.PKE.KeyGen (physical p. 6), which samples x and y uniformly with weight 132 and 196 at TriQ-KEX-256 and -384 (Table 1, p. 10). Static keys come from `crypto_kem_keypair` in `kex_init_a` and `kex_init_b`, ephemeral wKEM keys from `triq_kem_keypair_from_seed` (`KEX_AlgorithmInstance.c:322, 338, 371, 178` at TriQ-KEX-256); both reach `vect_sample_fixed_weight1` (`src/ref/triq_pke.c:44–45`, `src/opt/triq_pke.c:54–55`). Its `barrett_reduce` is documented as using floor(2^32/n) (`src/ref/vector.c:29–42`), but the 256 and 384 trees set 85284 and 43984 instead of 85280 and 43982 (`triq-256/parameters.h:54`, `triq-384/parameters.h:56`). Top residues wrap to near 2^32, the sampler keeps the value (`:82`), and `vect_write_support_to_vector` sets no bit for it (`:135–156`).

Through the real sampler, 0.741% (256) and 0.228% (384) of accepted draws leave [0, n); the top 744 and 444 positions are under-sampled, and n−2 and n−1 never occur. Over 4,000 static keys per set, wt(x) < w in 62.8% and 35.2% and wt(y) < w in 61.1% and 35.7%. The joint deficit averaged 1.95 and 0.88 positions, at most 9 and 6. Reference and optimized trees gave identical keys, and sessions still agree.

Each missing position lowers the (x, y) decoding cost by about one bit, and the under-sampled positions give a further 2.8 bits at 256 and 1.3 at 384. A median key loses about 4.8 and 2.3 bits. Table 4 (p. 12) takes its estimates from the companion TriQ-KEM analysis, whose (x, y) figures are 277.08 and 404.62 bits, so a median key keeps about 272 and 402 bits. That is below Table 4's 277.04 and 404.13 but above target, hence Low.

Fix: Define `PARAM_N_MU` as `((1ULL << 32) / PARAM_N)` and regenerate the 256 and 384 KATs.

### Reproducing

```sh
sh kex-09/reproduce_secret_weight.sh
```

The script passes every accepted draw through the real sampler, with TriQ-KEX-128, -512 and corrected copies as controls. It measures 300 keys per tree (4,000 with `NGCC_LONG=1`), requires identical reference and optimized keys, and prints the model. It takes about 45 seconds.

## kex-09-9: The optimized TriQ-KEX-128 Reed–Muller decoder can return the farther codeword inside its decoding radius

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEX-128 optimized implementation; the reference implementation and the other optimized sets are not affected
Discovery: Moderate
Exploitation: None shown; constructed blocks inside the unique decoding radius misdecode, but honest decryption noise gave no difference from the reference, and the natural failure rate in the specification's model stays 2^-121.90
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #92](https://github.com/ngcc-dev/ngcc-harness/issues/92)

TriQ-KEX encrypts with TriQ.PKE (physical p. 6), whose inner code is a threefold repeated RM(1,7), [384, 8, 192], decoded by the fast Hadamard transform; the companion TriQ-KEM specification's failure analysis assumes a maximum-likelihood decoder (its §V-B.4). The optimized `find_peaks` finds the largest Hadamard value by a binary search that starts from `width = 1 << (5 + MULTIPLICITY / 2)` (`src/opt/reed_muller.c:168`), which is 64 for M = 3. It can rank values only up to 64, although they reach 192, and it then takes the lowest index whose value exceeds 64. A block at distance t, 65 ≤ t ≤ 95, from the sent codeword and 192 − t from another has values 192 − t and t, both above 64, and decodes to the other codeword when that has the lower index. The reference decoder returns the nearer one. At M = 6, 7 and 9 the search reaches the needed 32M.

With the Makefile flags (`-std=c99 -O3 -mavx2 -mpclmul -mbmi2`), under GCC 15.2 and Clang 21.1, a block at distances 95 and 97 decoded to the farther codeword, and 9,873 of 19,846 random blocks of this form misdecoded; the reference decoded all of them. Under the specification's honest noise (p = 0.33746, Lemma V.3), 10.08 million blocks gave 3,670 failures in each decoder and no disagreement. A union bound puts the extra failures below 2^-34.7 per block, against the specification's 2^-11.25 bound, and leaves the natural DFR of 2^-121.90 (Table 4, p. 12) unchanged. The rejection key of the static KEM does not depend on the decoded message (`src/common/kem.c:168–174`), so crafted ciphertexts are rejected alike. The ephemeral wKEM decapsulation has no re-encryption check (`KEX_AlgorithmInstance.c:214–233`), so an altered CT_T can give optimized and reference initiators different K_T; altering CT_T already breaks agreement with the responder. No security consequence is shown, hence Low.

Fix: Start the search from the smallest power of two not below 64·MULTIPLICITY.

### Reproducing

```sh
sh kex-09/reproduce_rm_peak_width.sh
```

The script builds the optimized decoder with the Makefile flags (and Clang when present) and links the reference decoder under renamed symbols. It decodes the fixed block and 20,000 random inside-radius blocks, with TriQ-KEX-256 and a noiseless round trip as controls, then 840,000 noisy blocks (10 million with `NGCC_LONG=1`) and the DFR model. It takes about 13 seconds.

## kex-09-10: Concurrent calls share the static PRNG context and PKE workspaces, giving two parties one static key pair or a static key that opens without a secret

Severity: High
Status: Confirmed
Layer: Implementation
Affected: TriQ-KEX-128, -256, -384 and -512: the PRNG context in all eight trees, the PKE workspaces in the four optimized trees; exposures measured in the reference trees and optimized TriQ-KEX-128
Discovery: Moderate
Exploitation: With eight threads, 0.6–0.8% of reference `kex_init_a`/`kex_init_b` callers received a static key pair that another party also holds; in optimized TriQ-KEX-128, a quarter of two-thread static keys opened without any secret
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, following the pattern reported in GitHub issue #147 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-07

`kex_init_a` and `kex_init_b` reseed the file-scope `prng_ctx` from the DRBG on every call, and `crypto_kem_keypair` draws `seed_kem` from it (`src/common/symmetric.c:12`, `:82–93`; `KEX_AlgorithmInstance.c:77–89`, `:317`, `:333` at TriQ-KEX-128; `src/common/kem.c:46`). `aux_xof_stream` advances it without a lock (`symmetric.c:25–45`). The optimized PKE also keeps keys, samples and products in `static` arrays (`src/opt/triq_pke.c:34–38`, `:93–100`, `:165–168`; at -512 `:37–41`, `:110–117`, `:200–203`), and key generation publishes `s = x + h·y` from arrays that a concurrent call clears (`:45–47`, `:60–65`, `:73–75`).

We built the trees with the Makefile flags (GCC 15.2), serialised the ICCS `get_random_number`, and released the threads together for each call:
- reference, eight threads: 98 pairs of parties in 24,000 `kex_init` calls received one static key pair, and each second party completed a session as the first with an honest responder (-256, -384, -512: 8–12 pairs in 4,800). Two threads gave none in 12,000;
- optimized TriQ-KEX-128, two threads: 1,994 of 2,000 static keys failed their owner. 503 opened without any secret (in one run all 60 such keys had an all-zero `s`), and a keyless attacker completed a session as the owner for 502; another caller's secret opened 260. At -256 and -384 every key failed, without exposure;
- optimized TriQ-KEX-128, four concurrent sessions: all 4,800 ended with different keys, and from the public keys and both messages an eavesdropper computed the responder's key in 11 and the initiator's in 9.

Serial calls and concurrent reference sessions gave none of these. The API does not promise thread safety and the single-threaded game is unaffected, but such a static key lets others act as its owner for its lifetime.

Fix: keep the PRNG context and the PKE workspaces in per-call storage.

### Reproducing

```sh
sh kex-09/reproduce_concurrent_state.sh
NGCC_LONG=1 sh kex-09/reproduce_concurrent_state.sh
```

The script checks the declarations in all eight trees and builds both TriQ-KEX-128 trees with the Makefile flags and the DRBG serialised. It counts shared and keyless static keys and eavesdropper session keys against serial controls. Counts vary with scheduling; it takes about 45 seconds, `NGCC_LONG=1` about 75.

## kex-09-11: Same-key multi-instance decoding of the static TriQ-KEM ciphertexts puts all TriQ-KEX sets below target

Severity: Critical
Status: Confirmed
Layer: Design
Affected: TriQ-KEX-128, -256, -384 and -512, specification and all eight trees, for honest sessions received under one static key
Discovery: Non-trivial
Exploitation: Conditional `2^127.522`, `2^255.557`, `2^383.352` and `2^511.537` bit-operation estimates to decode one static ciphertext among `2^73`, `2^77`, `2^77` and `2^78` honest sessions under one static key; with the CK+ reveals of that session's initiator static key and responder ephemeral secrets, its session key follows; full-size decoding not executed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #246](https://github.com/ngcc-dev/ngcc-harness/issues/246)

Every session encapsulates once to each party's static TriQ-KEM key: CT_A under ek_B in M1 and CT_B under ek_A in M2 (§III-E and §III-F, physical pp. 7–8; `KEX_AlgorithmInstance.c:365, 408` at TriQ-KEX-128, with the keys from `kex_init_a`/`kex_init_b`, `:320, 336`). The first ciphertext component is u = r1 + h·r2, with r1 and r2 of fixed weight 67, 132, 196 or 260 (Table 1, physical p. 10; `src/ref/triq_pke.c:96–102`). All eight `parameters.h` files equal the TriQ-KEM files of the same tree. Ignoring the public bounded-density restriction gives a conservative [2n, n] syndrome-decoding instance of weight 2w_r, each ciphertext with n cyclic rotations, and the FSXY coins make the honest ciphertexts independent targets. A decoder returning (r1, r2) exposes r2; subtracting s·r2 from v leaves a publicly decodable codeword, and the message and salt give that ciphertext's K_A or K_B.

| Set | Honest sessions under one key | DS-DOOM time | Memory, bits | Target |
|---|---:|---:|---:|---:|
| TriQ-KEX-128 | `2^73` | `2^127.522` | `2^100.993` | 128 |
| TriQ-KEX-256 | `2^77` | `2^255.557` | `2^108.243` | 256 |
| TriQ-KEX-384 | `2^77` | `2^383.352` | `2^110.152` | 384 |
| TriQ-KEX-512 | `2^78` | `2^511.537` | `2^112.533` | 512 |

These are the first below-target points under May and Sá Diogo's pinned heuristic DS-DOOM estimator; each preceding exponent is above target. The margins are below one bit, and another operation-cost convention could change the verdict. Neither the specification nor the API limits the sessions per static key, and Table 4 (physical p. 12) gives single-instance estimates only.

SK = G_{K′A}(ST) ⊕ G_{K′B}(ST) ⊕ G_{K′T}(ST) (§III-G, p. 8), so a passive observer obtains one component, not a session key. TriQ-KEX claims CK+ security (Theorem V.1, p. 11), whose freshness permits revealing the initiator's static key and the responder's ephemeral secrets (r_B, r′_B, r_T,B) of a matched Test session. These give K_B = Decaps(dk_A, CT_B) and K_T, while the FSXY coins of CT_A stay hidden and K_A rests on the static KEM alone. Choosing the decoded session as the Test session gives its key at the costs above. The ephemeral CT_T is one ciphertext per key and is not affected.

Fix: Choose w_r and n so that the same-key decoding cost with n rotations and 2^80 sessions stays above the level, or state and enforce a per-key limit below the first crossing (2^72, 2^76, 2^76 and 2^77 sessions).

### Reproducing

```sh
NGCC_ESTIMATOR_PYTHON=/path/to/python-with-numpy-scipy sh kex-09/reproduce_multi_instance.sh
```

The script checks the parameters, ciphertext randomness and static encapsulations in all eight trees against the TriQ-KEM files. It then runs the hash-pinned DS-DOOM estimator through `security/reproduce_code_multi_instance.py` and reports the four crossings with their above-target controls; it exits 77 when the estimator cannot be downloaded.

## kex-09-12: GCC compiles the optimized Reed-Muller find_peaks mask into branches on bits 4 to 6 of every decoded symbol

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: TriQ-KEX-128, -256, -384 and -512 optimized implementations built with GCC at the submitted -O3 AVX2 flags (static KEM decapsulation and ephemeral wKEM decryption); reference builds, Clang builds and GCC -O2 builds are unaffected
Discovery: Moderate
Exploitation: Secret-dependent conditional jumps and instruction-count variation on bits 4–6 of every decoded Reed-Muller symbol during static KEM and ephemeral wKEM decapsulation (13/11/8 fewer instructions per block for values 2/3/4 at TriQ-KEX-128, and 10/7/5 at 256/384/512); no wall-clock timing channel or key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-24
Original source: [GitHub issue #383](https://github.com/ngcc-dev/ngcc-harness/issues/383)

All four optimized TriQ-KEX trees carry `src/opt/reed_muller.c` byte-identical per level to TriQ-KEM (`kem-37-9`), reachable during every session through both static `crypto_kem_dec` (`KEX_AlgorithmInstance.c:404–463` → `src/common/kem.c:156`) and ephemeral wKEM `triq_wkem_dec` (`KEX_AlgorithmInstance.c:228`) → `triq_pke_decrypt` (`src/opt/triq_pke.c:194` at 128/256/384, `:241` at 512) → `code_decode` (`src/common/code.c:52`). In `find_peaks` (`src/opt/reed_muller.c:186–190`), the loop that computes `message_mask = (-(int16_t)(_mm256_testz_si256(bitmap, bitmap) == 0)) >> 15` and updates `message ^= message_mask & (message ^ (unsigned)i << 4)` is intended to be branchless.

At the submitted Makefile flags (`-std=c99 -O3 -mavx2 -mpclmul -mbmi2` for TriQ-KEX-128 and -256; `-std=c99 -O3 -mavx -mavx2 -mbmi -mpclmul` for -384 and -512), GCC 15.2 unrolls the loop and compiles the mask update into `vptest` / `sete` followed by `test` + `je` (128) or `test` + `jne` (256/384/512) conditional jumps on bits 4–6 of every decoded symbol. Under Valgrind memcheck across all 256 byte values, `reed_muller_decode` reports 20,160 / 43,008 / 72,576 / 91,392 errors from 3 contexts at `find_peaks` (`src/opt/reed_muller.c:189`), and a full `TriQ-KEX-128` KEX session hits the same `find_peaks` branch sites. Under Valgrind Callgrind, blocks with bits 4–6 equal to 2, 3 or 4 execute 13, 11 or 8 fewer instructions at TriQ-KEX-128 (10, 7 or 5 fewer at -256, -384 and -512) than blocks with values 0, 1, 5, 6 or 7. Reference builds, Clang 21.1.8 `-O3` builds and GCC `-O2` builds report 0 memcheck errors and constant instruction counts.

No wall-clock timing distinguisher or key recovery is demonstrated, hence Low.

Fix: Insert a compiler value barrier (`__asm__("" : "+r"(message_mask));`) after `message_mask` at `src/opt/reed_muller.c:188`; under GCC 15.2 `-O3` this removes the jumps, drops Valgrind memcheck errors to 0, and gives constant Callgrind instruction counts across all eight groups.

### Reproducing

```sh
sh kex-09/reproduce_rm_find_peaks_branch.sh
NGCC_LONG=1 sh kex-09/reproduce_rm_find_peaks_branch.sh
```

The script checks the cited lines in all four optimized trees, verifies the GCC `-O3` disassembly, Valgrind memcheck errors at `find_peaks` (`reed_muller.c:189`) standalone and in a full `TriQ-KEX-128` KEX session, and Callgrind `Ir` deltas on TriQ-KEX-128 (`NGCC_LONG=1` adds -256, -384 and -512), against reference, GCC `-O2`, value-barrier-patched and x86-64 Clang controls.
