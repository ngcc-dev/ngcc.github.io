<!-- synchronized report: kex-02/report.md -->
Candidate: AFS-KEX
Family: Lattice (Module-LWE AKE)
Archive: [AFS-KEX.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/AFS-KEX.zip) (SHA-256: `7d902107b74870e512c84da82c6bfb386633ca864ddc7df2f7b0b183511f983a`)

## kex-02-1: The ephemeral key is generated once as long-term state

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Uniform-API reference wrappers, all three parameter sets
Discovery: Trivial
Exploitation: Trivial after later long-term-key compromise; a former peer of both parties needs only their static secret keys
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; failure count under the kept key and static-key reach by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance; independent post-publication confirmation by LK-PQC-Hunter (NGCC PKC Forum sender, 2026-12-27 UTC)
Date: 2026-09-21
Follow-up source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 7; [PQC-X follow-up afs-kex-implem-1](https://pqaic.org/ngcc/finding/afs-kex-implem-1.html); [AFS-KEX team's 2026-12-28 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DAUESCBC52C7MSK42HHDKWEPWZ5Q53ZB/); [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JBTLQAFFY6D2FB7RTZPABH5ADM5UIQ6H/)

The specification requires fresh AFS ephemeral key material for each session and claims completed-session forward secrecy after later compromise of long-term keys.

The uniform wrapper instead generates `seed_e` and calls the ephemeral key generator inside `kex_init_self`. It embeds the resulting `pk_e/sk_e` into the composite public and secret keys returned as the party's long-term material and stores `seed_e` in the persistent state. Later pass functions reuse that material and never generate a fresh per-session ephemeral key.

This gives a direct completed-session key-recovery attack. A passive attacker records `m1 = ct_B` and the `ct_A` prefix of `m2`. After the session completes, compromise of the two API long-term secret keys exposes `csk_B` and `csk_A` in their first halves. The attacker decapsulates the recorded ciphertexts to recover `K_B` and `K_A`, then computes the public session KDF `XOF(K_B || K_A)`. The result is the exact erased session key. No cryptanalysis or search is required.

Extended on 2026-12-12: a former peer needs only the static keys. Each session sends the party's stored `seed_e` to its peer as `c_seed = K_ENC ⊕ seed` (`KEX_AlgorithmInstance.c:198`, `:228`), and the peer recovers it to check the composite key (`:235`, `:264`); Fig. 3 (physical pp. 10–11) does the same with a seed drawn for each session. With the kept seed, an attacker that has completed one ordinary session with A, as responder, and one with B, as initiator, holds `seed_A` and `seed_B` for all their sessions. When only the static KEM secret keys `sk_s` (the second halves of `ska` and `skb`) are later revealed, it adds `sk_e(seed)` to them, which gives both composite keys (equal to the API's `csk` except for the rejection value `z`). It then decapsulates a recorded A–B session's `m1` and `ct_A` and recovers that session's key at C128, C256 and C512; the static keys alone do not. The interface offers no way to refresh the ephemeral key: a second `kex_init` also replaces `pk_s`, and a fresh seed placed in the state makes the peer's pass 4 return −1. The fifteen wrapper copies are identical.

Ephemeral AFS keys must be generated for each protocol execution, kept outside long-term key serialization, and erased when the session completes.

The kept key also removes the premise of the argument against decryption-failure attacks (physical pp. 22 and 25). That argument accepts `δ_AFS = 2^-67.98` for C128 (Table 1, physical p. 17) because each combined key `csk = sk_s + sk_e` serves one session. In the wrapper, every session decapsulates under the same `csk` (`KEX_AlgorithmInstance.c:81`). Its secret and error are sums of two CBD(6) keys. For the nearest-point decoder of `BWcoding.c`, the union over the 240 Voronoi faces then gives 2^-74.4 to 2^-74.2 per decapsulation. That is about 2^5.6 to 2^5.8 failures in 2^80 honest decapsulations under one key. The model's coefficient standard deviation is 157.7, and instrumented reference decryption under a `kex_init_b` key measures 157.0. A peer that runs sessions with the key holder sees each failure, because the returned seed ciphertext decrypts to the key holder's seed only when decapsulation succeeded. Recovering the key from these failures has not been costed. C256 and C512 (2^-122.24 and 2^-124.13 in Table 1) are not affected.

### Proposed fixes

In a [2026-12-28 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DAUESCBC52C7MSK42HHDKWEPWZ5Q53ZB/), `hywei` (The AFS-KEX Team) confirms the ephemeral-key reuse defect in the submitted Round-1 reference implementation and announces updated reference implementations and test vectors at [NGCC-AFSKEX-Codes](https://github.com/fdu-pqc-lab-codes/NGCC-AFSKEX-Codes) across all three parameter sets, moving fresh ephemeral seed and keypair generation out of `kex_init_a`/`kex_init_b` into `kex_generate_pass1_msg_a`/`kex_generate_pass2_msg_b` and clearing session-state buffers after key derivation while instructing callers to retain full state-buffer capacity and reset state lengths to zero between handshakes (reporting 4,096 consecutive handshakes per parameter set from a single initialization). The team notes that the updated protocol changes key and message formats. This section records the proposal without evaluating its completeness or security; in this audit's assessment, those format changes make the update a revised candidate requiring separate evaluation and leave the archived Round-1 submission's `Critical` rating unchanged.

### Reproducing

```sh
make -C kex-02 exploit
kex-02/reproduce_pfs_break
kex-02/reproduce_pfs_break_c256
kex-02/reproduce_pfs_break_c512
```

The three drivers complete honest C128, C256, and C512 exchanges, erase both session-state buffers, and recover each session key using only the recorded first two flights and the subsequently compromised API long-term keys. They also check that the true static-key halves alone do not recover the key.

```text
ATTACK kex-pfs-recovery AFS_KEX_C128 CONFIRMED recorded m1/m2 plus later API long-term-key compromise recovered erased session key 1218217aea48c0aee27983653641600a (static-only control differs)
ATTACK kex-pfs-recovery AFS_KEX_C256 CONFIRMED recorded m1/m2 plus later API long-term-key compromise recovered erased session key 40076703841413297c9105f888a439d48f6015ab23774c9539b3ce6e19eeff5e (static-only control differs)
ATTACK kex-pfs-recovery AFS_KEX_C512 CONFIRMED recorded m1/m2 plus later API long-term-key compromise recovered erased session key 12033302a024a20f0d4498daafdc87c3c91d7c9b7479be51280d1cacf286a0b9eab8d3593771c3260f60eaf02cdc4101b3828a0e4d9ebc3bbe742aee77830a1f (static-only control differs)
```

The failure count uses PQC-X's script, which needs only the standard library and takes about 7 seconds:

```sh
python3 kex-02/reproduce_natural_failures.py
```

It computes the C128 failure rate under one composite key from the submitted parameters, noise calls and block code.

```sh
sh kex-02/reproduce_peer_seed.sh
```

This script runs one session of an attacker with each party and a later A–B session at C128, C256 and C512, and recovers that session's key from the attacker's two seeds and the static secret keys, with three controls. It takes about 3 seconds and needs gcc.

## kex-02-2: Secret-derived decryption coefficients take a sign branch

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: AFS_KEX_C128 reference implementation
Discovery: Trivial
Exploitation: Secret-dependent decapsulation control flow; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

The C128 KEM decapsulator decrypts the ciphertext using the secret polynomial, forming `mp = v - skpv*b` (`indcpa.c:354-364`). Message conversion then branches on the sign of each secret-derived centered coefficient (`poly.c:174-193`). This exposes a key- and ciphertext-dependent branch pattern on repeated decapsulation. C256/C512 use different conversion code and are not included in this finding. A KyberSlash-style full-key attack would also need an observable per-coefficient oracle and a chosen-ciphertext recovery argument; neither has been demonstrated here, so this is not rated Critical. See `constant_time.md` for the data-flow trace.

Constant-time fix (easy, hence Low): derive each message bit from the coefficient with arithmetic masks, as in Kyber's `poly_tomsg`, instead of branching on its sign.

### Reproducing

The reference Makefile uses `-O2`. On x86-64 GCC, the following prints the conditional `jns` in the compiled C128 `poly_tomsg` path:

```sh
cd 'kex-02/Implementations and Test_Vectors/Implementations/Reference_Implementation/AFS_KEX_C128'
gcc -O2 -std=c99 -I. -DBWKEM128_INTERNAL_COMPAT -DBWKEM_C128_USE_ICCS_AUXFUNC -S -o - poly.c | sed -n '/bwkem128_poly_tomsg:/,/\.size[[:space:]]*bwkem128_poly_tomsg/p' | grep -E '\bjns\b'
```

The source-level secret dependency is the `indcpa_dec` → `poly_tomsg` chain above; the assembly check confirms that this particular compiler/build does not erase the branch. No timing-based key recovery is claimed.

## kex-02-3: Leaking one in-session encapsulated key permits initiator impersonation

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specified pMAKE-BW protocol, all three parameter sets
Discovery: Moderate
Exploitation: Public initiator key plus exposure of one in-session encapsulated key
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-09-30
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6J2L7XPCKMT7VFS4LRE7DSP3BMJRUFEV/)
Follow-up source: [AFS-KEX team's initial statement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/M4U5QIFRBYA3T6XQ7UCLJV3RDA6J5IIA/), [response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KWCCXWCNCLZBXRLN5GQJCMFUHCFSECXM/), and [further response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5LFINDPHMLECJ6YRWV7QCCMAV7J6JBFL/)

Figure 3 authenticates an initiator by extracting `pk'_A = cpk_A - t_e(seed_A)` and checking `CAVerf(id_A,pk'_A)`. Given Alice's public key, an attacker can choose its own `seed*` and publish `cpk* = pk_A + t_e(seed*)`; extraction then returns Alice's certified public key. If the in-session encapsulated key `K_A` is exposed, the attacker completes the remaining exchange, derives `K_SESSION = PRF(K_A,K_B)`, and is accepted by Bob as Alice. Alice does not participate, and no secret of hers other than the assumed `K_A` exposure is used.

This demonstrates the consequence of exposing an in-session encapsulated key, but it does not contradict the formal proof. Section 9.1 limits `RevealEph` to ephemeral material that can be precomputed offline, assumes encapsulation randomness is erased, and Remark 9.1 discusses retained precomputed keys rather than the in-session `K_A` used here. The same exposure defeats the authentication role of the KEM contribution in many KEM-authenticated AKEs. The confirmed protocol behavior is therefore a Medium model-boundary finding, not a break of AFS-KEX's stated primary game.

The spec-faithful protocol witness built from each submitted reference primitive succeeds in 200 of 200 trials, derives Bob's exact session key, and is rejected in 200 of 200 controls without the `K_A` exposure.

### Follow-up Analysis

The AFS-KEX team states that its intended model excludes arbitrary exposure of in-session ephemeral state and characterizes the protocol as ephemeral KEX. That position is consistent with the report's model-boundary classification; it does not change the reproduced impersonation behavior under the stated exposure.

### Proposed fixes

The original post proposes correcting the public description of which secret authenticates the exchange. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kex-02 reproduce-protocol-findings
```

The pinned wrapper runs the protocol experiment at C128, C256, and C512 and requires both exact key agreement and the no-leak rejection controls. It prints `ATTACK kex-02-3 ... CONFIRMED`.

## kex-02-4: A copied certified public key enables an unknown-key-share

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specified pMAKE-BW protocol, all three parameter sets, when certification permits duplicate public keys
Discovery: Trivial
Exploitation: One duplicate-key registration and one relayed honest session
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-09-30
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6J2L7XPCKMT7VFS4LRE7DSP3BMJRUFEV/)
Follow-up source: [AFS-KEX team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KWCCXWCNCLZBXRLN5GQJCMFUHCFSECXM/) and [further response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5LFINDPHMLECJ6YRWV7QCCMAV7J6JBFL/)

The protocol derives `K_SESSION = PRF(K_A,K_B)`. Neither party identity enters that KDF or a MAC. An attacker Eve registers a copy of Alice's public key under Eve's identity, relays an Alice–Bob exchange, and changes the cleartext `id_A` in round 3 to `id_E`. Alice accepts Bob, Bob's certification check accepts the same public key for Eve, and Bob accepts Eve; both honest parties derive the same key while disagreeing about its peer identity. The defect is specifically that the peer identity is not bound into the derived key.

The witness reproduces this unknown-key-share in 200 of 200 sessions at every parameter set using only public-key copying and message relay. The specification says authentication is obtained through public-key recovery and certification, but the formal Setup generates distinct honest public keys and excludes duplicate-key registration. Because the attack depends on a certification policy outside that model, it is a Medium identity-binding gap rather than a break inside the stated game.

### Follow-up Analysis

The team states that its certification model disallows duplicate public-key registration and that, in a deployment permitting it, identities should enter the key derivation. This agrees with the report's stated precondition and does not change the reproduced behavior under that precondition.

### Proposed fixes

The original post proposes including `id_A`, `id_B`, and a transcript hash in the session-key PRF. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kex-02 reproduce-protocol-findings
```

The pinned wrapper runs the copied-key relay at C128, C256, and C512 and requires equal keys together with different recorded peer identities. It prints `ATTACK kex-02-4 ... CONFIRMED`.

## kex-02-5: An unauthenticated responder observes decapsulation failures

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Specified pMAKE-BW protocol, all three parameter sets
Discovery: Trivial
Exploitation: Stable chosen-ciphertext reaction oracle; key recovery not demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-09-30
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6J2L7XPCKMT7VFS4LRE7DSP3BMJRUFEV/)
Follow-up source: [AFS-KEX team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KWCCXWCNCLZBXRLN5GQJCMFUHCFSECXM/) and [further response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5LFINDPHMLECJ6YRWV7QCCMAV7J6JBFL/)

The KEM uses implicit rejection, and the initiator sends round 3 for both valid and invalid ciphertexts. An unauthenticated responder nevertheless knows the valid ciphertext's encapsulated key. It can decrypt the returned protected seed with the key derived for the valid path and check whether that seed reconstructs the initiator's certified public key. After a ciphertext modification triggers implicit rejection, this check fails, revealing the decapsulation-validity bit even though the message flow is unchanged.

At each parameter set, the validity check succeeded for 200 of 200 honest ciphertexts and failed for 200 of 200 deliberately modified ciphertexts. This confirms the observable reaction bit, not a recovery attack. The specification already argues that a fresh composite key permits at most one relevant failure observation per session. Aggregating useful conditions across independently refreshed composite keys has not been validated, and no natural-failure run or long-term-key recovery is claimed.

### Follow-up Analysis

The team emphasizes that the composite public key changes each session and argues that the resulting failure observations cannot be accumulated against one key. That is already the limitation stated here; no cross-session recovery is claimed.

### Reproducing

```sh
make -C kex-02 reproduce-protocol-findings
```

The pinned wrapper checks the honest and injected-failure seed-recovery controls at C128, C256, and C512. It prints `ATTACK kex-02-5 ... CONFIRMED`.

## kex-02-6: Failure terms make the stated QROM bounds non-tight

Severity: Info
Status: Proof gap
Layer: Design
Affected: pMAKE-BW and pUAKE-BW with C128, C256, C384, C512, C128-s, or C512-s; the failure term alone does not establish this result for C256-s or C384-s
Discovery: Moderate
Exploitation: None demonstrated; the submitted QROM bounds exceed target advantages at one session
Credit: 923930258@qq.com (NGCC PKC Forum sender), with Xuanzhi Cryptography Large Model assistance; minimal-budget calculation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-13
Original source: [PKC Forum AFS-KEX evaluation, PROOF-002](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7GVGL2Z2NBJHFZNFP6MNHFWC35GPHMOP/attachment/6/AFS-KEX-Security-Evaluation-Report.md)

Theorem 9.3 (physical p. 61) includes `16 N S² δ` in the pMAKE key-secrecy bound. Theorem 10.6 (physical p. 65) includes `5 N S² δ` for pUAKE in the QROM. Both require the underlying AFS-KEM to be `δ`-correct; Table 1 (physical p. 17) supplies its `δ_AFS` estimates. Even with `N=S=1`, C128's stated `δ_AFS=2^-67.98` leaves at most 63.98 and 65.66 bits of proof-bound margin against the 80-bit quantum target. The corresponding pMAKE/pUAKE margins are 118.24/119.92 at C256, 162.17/163.85 at C384, and 120.13/121.81 at C512, below their 128-, 192-, and 256-bit quantum targets. C128-s and C512-s also miss; C256-s and C384-s do not miss through this term alone. More parties or sessions enlarge the stated terms.

This is an insufficient reduction, not evidence of an efficient attack or a measurement of the true failure rate. The failure-term loss is a generic property of this proof form; no candidate-specific recovery route follows. It is recorded as Info, separately from any observed per-ciphertext failure reaction. The candidate's deliberately high stated DFR merits further analysis, but the bound alone does not establish a vulnerability.

### Reproducing

```sh
python3 kex-02/reproduce_failure_bound.py
```

The arithmetic certificate recomputes all eight BW-set bounds from transcribed Table 1 values at `N=S=1`; check the theorem text and values in the frozen PDF separately. It does not measure failures or execute a protocol attack.

## kex-02-7: Incoming message lengths are ignored before fixed-size reads

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AFS_KEX_C128, AFS_KEX_C256 and AFS_KEX_C512 uniform-API wrappers across all 15 submitted trees (byte-identical `KEX_AlgorithmInstance.c` in Reference_Implementation, AVX2 package Reference_Implementation, AVX2 performance- and resource-optimized, and ARM Cortex-M4 reference); ASan runtime witness run on Reference C128, C256 and C512
Discovery: Trivial
Exploitation: Short caller- or peer-supplied key, message, or state buffers trigger out-of-bounds reads (confirmed by AddressSanitizer `heap-buffer-overflow` READ at `kem.c:92`, `indcpa.c:104`, and `KEX_AlgorithmInstance.c:264,:291`), and `kex_generate_pass4_msg_b` leaves the required `[out]` `*m4_len_bytes` unwritten; no memory disclosure, out-of-bounds write, or protocol break demonstrated
Credit: fa1c4 (University of Science and Technology of China); pass-1 `pkb_len_bytes` analysis and ASan extension by LK-PQC-Hunter
Date: 2026-10-20
Original source: [NGCC harness issue 32](https://github.com/ngcc-dev/ngcc-harness/issues/32)
Follow-up source: [LK-PQC-Hunter's 2026-12-27 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JBTLQAFFY6D2FB7RTZPABH5ADM5UIQ6H/); [AFS-KEX team's 2026-12-28 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DAUESCBC52C7MSK42HHDKWEPWZ5Q53ZB/)

The receive-side pass-2, pass-3 and pass-4 functions accept `m1_len_bytes`, `m2_len_bytes` and `m3_len_bytes` respectively, then discard them. Passes 2 and 3 feed the caller buffers into fixed-size KEM decapsulation; pass 3 also reads the seed suffix of `m2`, and pass 4 reads `m3[i]` for every seed byte (in the three reference trees originally examined). A peer can supply a one-byte buffer with its true length, yet the wrapper proceeds to read the expected full message. The original certificate confirmed this path statically; the 2026-12-28 ASan extension below confirms out-of-bounds reads across the three parameter sets without demonstrating disclosure.

Extended on 2026-12-28: the same missing input-length validation affects all six handshake and derivation functions across all 15 submitted AFS-KEX trees (`KEX_AlgorithmInstance.c` is byte-identical across every tree, SHA-256 `186fdf2d8e1d4914...`). In particular, `kex_generate_pass1_msg_a` (`KEX_AlgorithmInstance.c:141–163`) discards `(void)pkb_len_bytes;` (`:149`) before passing `pkb` to `crypto_kem_enc_derand` (`:154–158`), where `kem.c:92` (present in all 15 trees) executes `memcpy(buf + KYBER_INDCPA_MSGBYTES, pk, PREFIXHASHBYTES)` (`17`, `33`, and `65` bytes for C128, C256, and C512 respectively). Likewise, `kex_generate_pass2_msg_b` (`:165–203`), `kex_generate_pass3_msg_a` (`:205–245`), and `kex_generate_pass4_msg_b` (`:247–274`) discard the length arguments for the key, message, and pass-4 state buffers they read (`skb_len_bytes`, `pka_len_bytes`, `m1_len_bytes`; `ska_len_bytes`, `pkb_len_bytes`, `m2_len_bytes`; `pka_len_bytes`, `m3_len_bytes`, `stb_len_bytes`), while `kex_derive_ss_a` (`:276–294`) and `kex_derive_ss_b` (`:296–314`) cast `ska`/`pkb`/`mb` and `skb`/`pka`/`ma` (and their length arguments) to `(void)` without reading those buffers, reading only `sta` (`:291`, ignoring `sta_len_bytes`) and `stb` (`:311`, ignoring `stb_len_bytes`) respectively. (Passes 1–3 also write into `sta`/`stb` at `:154–158`, `:196`, and `:226` without checking caller-supplied buffer capacity, which is a separate output-capacity issue; no out-of-bounds write was demonstrated.) Separately, `kex_generate_pass4_msg_b` (`:259–260`, `:273`) exhibits an additional Low API-contract defect: it discards both `m4` and `m4_len_bytes` and returns `1` without assigning the required `[out]` `*m4_len_bytes` (`KEX_AlgorithmInstance.h:145–146`), leaving the caller's length variable unmodified. Built with GCC `-O2 -std=c99 -fsanitize=address` on Reference C128, C256, and C512, passing a 1-byte `pkb` (`pkb_len_bytes = 1`) to `kex_generate_pass1_msg_a` triggers an immediate AddressSanitizer `heap-buffer-overflow` READ of size `17`, `33`, and `65` bytes at `kem.c:92` from `KEX_AlgorithmInstance.c:154`, while full-length controls (`1568`, `3136`, and `6272` bytes, passing `m4` into `kex_derive_ss_a` per `KEX_AlgorithmInstance.h:160–161` and `KAT_KEX.c:279–280`) complete honest 4-pass handshakes cleanly (`rc = 0`) while confirming that pass 4 leaves a sentinel `m4l = 0xDEADBEEF12345678` untouched across all three parameter sets. On Reference C128, 1-byte inputs also trigger `heap-buffer-overflow` READs on pass 2 (`m1_len_bytes = 1` at `indcpa.c:104`, `pka_len_bytes = 1` of size `17` at `kem.c:92`), pass 3 (`m2_len_bytes = 1` at `indcpa.c:104`), pass 4 (`m3_len_bytes = 1` at `KEX_AlgorithmInstance.c:264`), and `kex_derive_ss_a` (`sta_len_bytes = 1` of size `16` at `KEX_AlgorithmInstance.c:291`). Because no memory disclosure, out-of-bounds write, or control-flow impact is demonstrated, the severity remains `Low`.

Fix: Validate every caller-supplied key, message, and state length argument against its exact expected byte length (and check non-null pointers) before reading the corresponding buffers in all six functions of `KEX_AlgorithmInstance.c`, returning a negative error code on mismatch; also assign `*m4_len_bytes = 0` in `kex_generate_pass4_msg_b`.

### Proposed fixes

In a [2026-12-28 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DAUESCBC52C7MSK42HHDKWEPWZ5Q53ZB/), `hywei` (The AFS-KEX Team) confirms the missing input-length checks in the submitted Round-1 reference implementation and announces updated reference implementations and test vectors at [NGCC-AFSKEX-Codes](https://github.com/fdu-pqc-lab-codes/NGCC-AFSKEX-Codes) across all three parameter sets that validate input lengths across all handshake and derivation functions, reject mismatches with negative error codes, and clear session state after derivation while instructing callers to retain full state-buffer capacity and reset state lengths to zero between handshakes. The team notes that the updated protocol changes key and message formats. This section records the proposal without evaluating its completeness or security; in this audit's assessment, those format changes make the update a revised candidate requiring separate evaluation and leave the archived Round-1 submission's `Low` rating unchanged.

### Reproducing

```sh
python3 kex-02/reproduce_short_messages.py
sh kex-02/reproduce_short_pkb_oob_read.sh
```

The first script checks the three receive functions in the three reference parameter sets statically. The second verifies byte-identity of `KEX_AlgorithmInstance.c` (including the discarded `m4`/`m4_len_bytes` at `:259–260`) and `kem.c:92` across all 15 trees, builds Reference C128, C256, and C512 with GCC AddressSanitizer in a temporary directory, confirms `heap-buffer-overflow` READs on 1-byte `pkb` at `kem.c:92` across all three levels and on C128 pass 2, 3, 4, and `kex_derive_ss_a` short inputs, and checks full-length honest 4-pass controls (passing `m4` to `kex_derive_ss_a` and confirming pass 4 leaves `*m4_len_bytes = 0xDEADBEEF12345678` untouched); it takes about 3 seconds.

## kex-02-8: A failed hash allocation in key generation makes the C256/C512 long-term key public

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: AFS_KEX_C256 and AFS_KEX_C512 in all five trees (reference, the AVX2 package's reference, AVX2 resource- and performance-optimized, ARM Cortex-M4 reference); C128 is not affected
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest pseudohash fails during `kex_init_a` or `kex_init_b`, the call returns 0 with a long-term pair `(pk_s, sk_s)` that is the same public value for every party; anyone who then completes one session with that party holds its composite secret key and can act as it; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; impersonation witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #105](https://github.com/ngcc-dev/ngcc-harness/issues/105)

`kex_init_self` takes `(pk_s, sk_s)` from `crypto_kem_keypair_derand` (`KEX_AlgorithmInstance.c:66`, reference C256), which derives `(ρ, σ)` with `kyber_iccs_hash_g` (`indcpa.c:218`). At C256 and C512 that hash is the contest `pseudohash`, which allocates a copy of its input first (`auxfunc.c:229`, `:358`) and returns an error without output if that fails. `hash_g` then zeroes `(ρ, σ)` and returns `void` (`symmetric-iccs.c:31–35`), key generation returns 0 (`kem.c:37`), and `kex_init_a` and `kex_init_b` return 0 without checking `kex_init_self` (`:128–129, 137–138`). The stored composite secret is `csk = sk_s + sk_e` (`:81`), and each peer recovers the other party's `seed_e` in pass 3 or 4 (`:233–240, 262–269`).

Failing that 35-byte (C256) or 67-byte (C512) allocation once made `kex_init_b` return 0 with identical `pk_s` and `sk_s` for two DRBG seeds, with `ρ = 0`; `cpk` still differed. An attacker ran one ordinary session with such a B as initiator, using its own key pair, read `seed_B` from its own state, and added `sk_e(seed_B)` to the `sk_s` from its own faulted key generation. The result equalled B's composite secret apart from `z`. With it the attacker answered an honest initiator as B: the initiator's pass 3 accepted and both derived the same session key. Against an unfaulted B the same steps failed (pass 3 returned −1). At C128 `hash_g` is SM3, which does not allocate.

The allocation has a fixed size and is inside the contest helper, which a replacement need not have, so the entry is Medium although the exposed key is long-term.

Fix: Propagate the `pseudohash` status through `hash_g` and `crypto_kem_keypair_derand`, and return `kex_init_self`'s status from `kex_init_a` and `kex_init_b`.

### Reproducing

```sh
sh kex-02/reproduce_hash_alloc_failure.sh
```

The witness checks the cited lines, builds C128, C256 and C512 with `malloc` wrapped, fails the first allocation of `kex_init_b`, and runs the impersonation against a faulted and an unfaulted B; C128 is the negative control. It takes about 3 seconds.

## kex-02-9: AFS-KEX C128 draws the encryption error e1 from B6, while Fig. 1 and the stated failure rates use B5

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AFS_KEX_C128 in all five C128 trees (reference, the AVX2 package's reference, AVX2 resource- and performance-optimized, ARM Cortex-M4 reference); C256 and C512 are not affected
Discovery: Moderate
Exploitation: C128 ciphertexts differ from those of Fig. 1, so a peer that follows Fig. 1 completes no session with the submitted code, and by Theorem 7.2's criterion a composite-key decapsulation fails at 2^-62.1 rather than 2^-67.6; with the specified one-session use of each composite key no failures accumulate, but under the submitted wrapper, which keeps the composite key, the expected honest failures in 2^80 decapsulations rise from below one to about 2^5.7; recovering a key from such failures has not been costed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #107](https://github.com/ngcc-dev/ngcc-harness/issues/107)

BW-PKE.Enc draws both encryption errors from one distribution, `(e1, e2) := SampleE_η2(r) ∈ B^k_η2 × B_η2` (Fig. 1, line 3, physical p. 9). Fig. 14 repeats this for AFS-PKE-BW (physical p. 44), and Theorem 7.2 takes e1 from it (physical p. 45). For C128, Table 1 (physical p. 17) gives `(ηs, ηe, ηct) = (6, 6, 5)`. The C128 `params.h` sets `KYBER_ETA1` to 6 and `KYBER_ETA2` to 5 (`params.h:53–55, 88–89`), and `indcpa_enc` draws e1 with `poly_getnoise_eta1`, from B6, and e2 from B5 (`indcpa.c:311–312`, reference C128). The other four C128 trees make the same call; the C256 and C512 trees draw e1 with `poly_getnoise_eta2`.

We rebuilt all 3,200 BW-PKE encryptions of 800 reference C128 sessions (pass-1 and pass-2 encapsulations and the re-encryptions in decapsulation) from the library's own primitives. Drawing e1 from B6 reproduced every u, and drawing it from B5 none; v matched both. When the pass-1 ciphertext was replaced by the one Fig. 1 gives for the same message and coins, the unmodified parties completed 0 of 400 sessions, against 400 of 400 without the change.

Theorem 7.2's criterion gives a composite-key failure rate of 2^-67.6 with e1 from B5, close to Table 1's δ_AFS = 2^-67.98, and 2^-62.1 with B6. The nearest-point decoder of `BWcoding.c` fails at 2^-80.3 and 2^-74.4. The specification accepts these per-decapsulation rates because each composite key serves one session (physical pp. 22 and 25), and with that use the higher rate has no security consequence. The submitted wrapper, however, decapsulates every session under the same composite key (`KEX_AlgorithmInstance.c:81`). Under that reuse the decoder model gives about 2^5.6 to 2^5.8 expected failures in 2^80 honest decapsulations with e1 from B6, against 2^-0.3 to 2^-0.1 with B5, so this defect is what brings failures within the query budget once the key is kept. A peer that runs sessions with the key holder would see each failure. The accumulation itself comes from the reuse, which the specification does not allow, and no key recovery from the failures has been costed, so the entry stays Low.

Fix: Draw e1 with `poly_getnoise_eta2` in every C128 tree and regenerate the KATs, or specify e1 ∼ B_ηe in Figs. 1 and 14 and restate δ and δ_AFS.

### Reproducing

```sh
sh kex-02/reproduce_e1_distribution.sh
python3 kex-02/reproduce_natural_failures.py
```

The first script checks the cited calls in the five C128 trees and the C256 and C512 controls, rebuilds every encryption of 800 reference C128 sessions under both hypotheses, and runs the Fig. 1 interoperability test, in about 4 seconds. The second evaluates the failure model for both e1 widths in about 7 seconds.

## kex-02-10: Independent-coefficient float64 models do not reproduce Table 1's six `BW_32` `δ_AFS` figures; a joint Theorem 7.2 certificate remains open

Severity: Medium
Status: Proof gap
Layer: Design
Affected: AFS-KEX specification Table 1 and Theorem 7.2 for `C256`, `C384`, `C512`, `C256-s`, `C384-s`, and `C512-s`; this is a numerical model comparison and proof-coverage gap, not a confirmed joint-bound, runtime-decoder, or QROM-margin finding
Discovery: Moderate
Exploitation: No attack, runtime decoding failure, or security-margin shortfall is demonstrated. The script's independent-coefficient float64 model produces `delta_AFS` estimates approximately 27–63 bits above Table 1's printed figures, but coefficient dependence and floating-point/truncation error prevent those outputs from certifying Theorem 7.2's joint probability
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #540](https://github.com/ngcc-dev/ngcc-harness/issues/540)

Theorem 7.2 defines a **joint** probability over strided blocks (`kex-02-spec.md:1803–1809`). The registered script instead derives one coefficient law and repeatedly convolves that law as though block coefficients were independent (`reproduce_composite_dfr_table1.py:129–181`). Ring convolution does not establish that premise: dependence can increase joint-tail mass, so the calculation is not a conservative upper bound. Its `float64` arithmetic and probability truncation also lack directed rounding and discarded-mass accounting. Accordingly, all intervals and gap figures printed by the script are model outputs, not certified lower/upper brackets.

For reference, Table 1 prints `delta_AFS = 2^-122.24`, `2^-166.17`, `2^-124.13`, `2^-158.22`, `2^-223.72`, and `2^-168.48` for C256, C384, C512, C256-s, C384-s, and C512-s, respectively (`kex-02-spec.md:603–610`). The independent-coefficient model prints larger estimates for all six rows, with gaps of roughly 27–63 bits depending on the row and endpoint. This justifies investigating a possible Table-1/transcription or proof-model inconsistency; it does not establish that Theorem 7.2 itself gives those values, that all eight standard-key entries match, or that any QROM target fails.

The script executes no decoder or protocol run. Its separate 146,880-face Voronoi calculation is another nearest-point/iid model and covers only C256 and C512. C384 and the strengthened rows are not implemented (`kex-02/pseudocode.md:37–39`); shipped code uses contiguous 32-coefficient blocks rather than Theorem 7.2's strided blocks; and the existing source review does not validate the recursive decoder as a correct BW decoder (`kex-02/pseudocode.md:292–294`). The earlier claims of actual runtime safety below `2^-138` and confirmed C256-s/C384-s QROM shortfalls are therefore withdrawn, and the Batch-2 cross-reference additions to `kex-02-1` and `kex-02-6` have been removed.

`Medium / Proof gap / Design` records the unvalidated concrete application of Theorem 7.2 behind Table 1's six `BW_32` `δ_AFS` figures: the registered independent-coefficient models differ by approximately 27.5–63.1 bits, and no joint certificate, attack, or cryptanalytic cost reduction has been established. `Lead` is therefore inapplicable; `Confirmed` would also overstate the evidence. The generic QROM loss alone is not this finding.

Fix: Derive the joint block distribution or prove the required independence, use exact rational or directed-rounding arithmetic with explicit discarded-mass bounds, and validate the decoder and block layout before substituting any value into Theorems 9.3/10.6. Restate Table 1 only after that certificate exists.

### Reproducing

```sh
python3 -B kex-02/reproduce_composite_dfr_table1.py
```

The standalone script checks the submitted source/parameters and prints explicitly labeled independent-coefficient float64 model intervals, forensic comparisons, and limited Voronoi model outputs. It does not execute a decoder, certify Theorem 7.2's joint probability, establish runtime safety, or confirm QROM margin shortfalls.
