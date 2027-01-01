<!-- synchronized report: kex-03/report.md -->
Candidate: CreTAKE
Family: Lattice (composite AKE: KEM + signature)
Archive: [CreTAKE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/CreTAKE.zip) (SHA-256: `0b356074741bc20fa82132719e1678e001083b9746f5c4c582425b727b511741`)

## kex-03-1: Bits-versus-bytes error reduces the ephemeral secret to 64 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, 23 source files: all six S2S, six K2S and six S2K instances and the five generic K2K instances (K2K-PLAC128, K2K-PLAC256, K2K-ZEN128, K2K-ZEN256, K2K-ZEN512)
Discovery: Trivial
Exploitation: 2^64 offline
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [CreTAKE team's 2026-10-10 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/T624LE7EOQZEMDHF5TZI42TYSPMGW3YP/)

The responder requests 64 bytes (512 bits) of fresh randomness:

`get_random_number(&drng_algorithm, buf, SEED_BYTES * 8ULL)`

It then expands that value with:

`pseudoXOF((MSG_LEN_BYTES + SEED_BYTES) * 8, buf, SEED_BYTES, buf2)`

The third `pseudoXOF` argument is a bit count, but `SEED_BYTES` is 64. Only the first eight bytes of the 64-byte buffer are absorbed. The correct `SEED_BYTES * 8` form appears commented out immediately above related call sites. The erroneous pattern occurs in 23 reference source files and is preserved by every submitted test vector.

In the six S2S instances, this 64-bit value is the only secret input to the session-key computation. A passive eavesdropper enumerates the `2^64` possible inputs, regenerates the deterministic encryption coins and candidate plaintext, and matches the observed ciphertext. This recovers the session key offline at every claimed 128-, 256-, and 512-bit level.

### Reproducing

This is a source and key-space review; a `2^64` search is not run. Fetch the
official archive and inspect the responder call in, for example,
`CreTAKE128/CreTAKE-S2S-BiT128-eZEN128/KEX_AlgorithmInstance.c` line 156. The
second `pseudoXOF` length argument is 64 **bits**, not the intended 64 bytes.

```sh
IDS=kex-03 ./download.sh
./extract.sh kex-03
rg -n -F 'buf, SEED_BYTES, buf2' kex-03/Implementations/Reference_Implementation
```

The same defect reduces the claimed weak forward secrecy of K2S and S2K instances to `2^64` after compromise of the complementary long-term KEM key. This is an implementation error, not a cryptanalytic attack on the specified primitives.

Extended on 2026-10-17: five of the 23 files are the generic K2K double-key encapsulation `twokem_enc` (`CreTAKE128/CreTAKE-K2K-PLAC128/twokem.c:87–90`, `CreTAKE256/CreTAKE-K2K-PLAC256/twokem.c:84–87`, `CreTAKE128/CreTAKE-K2K-ZEN128/twokem.c:85–88`, `CreTAKE256/CreTAKE-K2K-ZEN256/twokem.c:81–84`, `CreTAKE512/CreTAKE-K2K-ZEN512/twokem.c:81–84`). There, the 64 absorbed bits determine the second-component message `m` and its encryption coins under the initiator's ephemeral `p̃k`, and `m` enters the double-key KEM secret `k_i = H(pk_i‖K1‖m)` (ZEN128 `twokem.c:96–100`). K2K claims weak forward secrecy (Figure 3, Theorem 3 and §4.2; physical pp. 10, 25 and 18). Consider an honestly matched K2K session whose two long-term keys are corrupted afterwards. The attacker decapsulates `c1` with `sk_i` to obtain `K1` and decapsulates `c_j` with `sk_j` to obtain `k_j`. It then enumerates the 2^64 inputs, identifies the correct one by re-encrypting the second component under the public `p̃k`, and computes the session key without the ephemeral secret key. K2K weak forward secrecy is therefore 2^64 at every claimed level. The K2K-PLAC512 and K2K-PLAC512Star encapsulations do not contain this call.

```sh
sh kex-03/reproduce_k2k_wpfs.sh
```

The K2K reproducer checks the five `twokem.c` call sites. It then builds unmodified K2K-ZEN128 and K2K-ZEN512 objects in a temporary copy and shows that changing bytes 8–63 of the 64-byte draw leaves the transcript and the key unchanged. After both long-term keys are corrupted, a reduced 2^16 search recovers the session key, with the other 48 of the 64 bits supplied as a hint. Flipping one hinted bit gives no match. It runs in about 25 seconds and does not perform the full 2^64 search.

### Proposed fixes

The [CreTAKE team's 2026-10-10 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/T624LE7EOQZEMDHF5TZI42TYSPMGW3YP/) says it corrected the affected hash/XOF bit-length arguments in a revision to be released at the next permitted update. This is recorded without evaluating the revision.

## kex-03-2: Omitting signatures from the KDF breaks transcript matching

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All 18 specified K2S, S2K, and S2S instances
Discovery: Trivial
Exploitation: One alternate valid signature and standard AKE reveal queries
Credit: ManojG
Date: 2026-09-30
Original source: [ManojG's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/E7ZJE4X2VS7GIUMYIAAJXKRNIUYPYUWG/)
Follow-up source: [CreTAKE team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SXWBPLGXZT2GP6LFHK24VX3Y53A76GTC/)

CreTAKE says its KDF binds the complete public transcript and claims IND-AA or IND-StAA security for the four frameworks (§4.1). However, Figures 1, 2, and 4 include signature bytes in the exchanged messages while their KDF inputs omit those signatures. The reference implementation does the same in every signature-bearing instance.

An adversary corrupts the signature-credential holder and replaces its valid signature with a distinct valid signature on the same authenticated string. It chooses that holder's session as the test session, without revealing its state; this is not excluded by the adopted [IND-(St)AA game](https://eprint.iacr.org/2018/928). The peer accepts, but the two sessions are non-matching because their complete wire transcripts differ. Their KDF inputs and session keys are nevertheless identical. Revealing the non-matching peer session therefore supplies the test session's real key and distinguishes it from random. This is a polynomial-time break of the claimed AKE security, hence Critical; it requires no signature forgery.

The submitted BiT signer is randomized. Two calls with the same key and message readily produce distinct signatures that both verify, so the condition needed by the attack holds in the concrete instances rather than only for a contrived EUF-CMA scheme.

### Proposed fixes

The CreTAKE authors' revised KDFs, as quoted in the original post, include the signature bytes in the transcript hash. This section records the proposal without evaluating it.

The later team response says its revised reductions carry the complete signed messages through the games and announces separate framework-and-role tags when credentials are shared. These proposals are recorded without evaluating them.

### Reproducing

```sh
make -C kex-03 lib/libCreTAKE-K2S-PLAC128-BiT128.so
python3 kex-03/reproduce_binding_attacks.py
```

The witness checks all 18 KDF implementations, generates two distinct valid BiT signatures on one string, and shows the resulting distinct transcripts retain the same KDF input and key.

## kex-03-3: The generic double-key KEM fails its claimed first-key CCA game

Severity: High
Status: Confirmed
Layer: Design
Affected: Figure 7 and the five generic PolarLAC/ZEN double-key KEM instances
Discovery: Trivial
Exploitation: Two allowed second-key leaks and one allowed decapsulation query
Credit: ManojG
Date: 2026-09-30
Original source: [ManojG's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/E7ZJE4X2VS7GIUMYIAAJXKRNIUYPYUWG/)
Follow-up source: [CreTAKE team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SXWBPLGXZT2GP6LFHK24VX3Y53A76GTC/)

Figure 7 derives the double-key KEM output as `h(pk1,K1,m')`, omitting the second public key and both ciphertext components. The five generic `twokem.c` implementations reproduce this construction. It is not `[IND-CCA,IND-CPA]` secure under Definition 8.

The first-key CCA game lets the adversary obtain two generated second-key pairs. For the challenge `(c1*,c2*)` under `pk2*`, it decrypts `c2*` with the leaked `sk2*`, re-encrypts the recovered `m'` under the other leaked `pk2'`, and asks the permitted CCA query `(pk2',(c1*,c2'))`. Decapsulation recovers the unchanged `K1` and `m'`, so it returns exactly the challenge key. The adversary distinguishes with overwhelming probability without learning the first secret key.

This breaks an explicitly claimed component property. The outer K2K framework hashes the complete AKE transcript, so the post does not establish a session-key attack on CreTAKE-K2K itself; the finding is therefore High rather than Critical.

### Proposed fixes

The original post proposes deriving the key from a domain-separation tag, both public keys, both ciphertexts, `K1`, and `m'`. It does not supply a proof. This section records the proposal without evaluating it.

The team separately proposes `K = h(pk', K1, m', c)` with the complete two-part ciphertext and says it will revise Figure 7 and the component proof. This proposal is recorded without evaluating it.

### Reproducing

```sh
python3 kex-03/reproduce_binding_attacks.py
```

The witness checks the five submitted generic implementations and executes the cross-key query algebra with a correctness-preserving PKE model. The attack depends only on PKE correctness and on the displayed KDF inputs.

## kex-03-4: Initiator length-unit error removes the NAXOS long-term-key binding

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All 12 S2K and S2S instances in the reference and optimized source trees
Discovery: Moderate
Exploitation: One permitted initiator StateReveal and public data recover the session key without search
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VFESLNXKIUQ44DF72VJJCBSVOHOEN6FO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/996e9e01bb71210b4debd44e565f543833d0d135/cretake-naxos-binding)

The initiator hashes `r || sk_i` with a byte count passed to a bit-length API (for example reference `CreTAKE-S2S-BiT128-eZEN128/KEX_AlgorithmInstance.c:117,187` and `CreTAKE-S2K-BiT128-PLAC128/KEX_AlgorithmInstance.c:124,204`, against `auxfunc.c:460`; the other S2K and S2S instances make the same calls at nearby lines). It absorbs all 64 bytes of `r` but only 177, 464, or 1,072 bytes of the BiT secret key. Those bytes are exactly a public-key prefix. A permitted initiator StateReveal therefore supplies the only nonpublic input: the attacker regenerates the ephemeral wKEM key, decrypts the transcript, and derives the session key without search.

This contradicts the specification's state-reveal argument (physical pp. 19–20; Theorems 2 and 4 on physical pp. 23–26). All 12 reference instances recovered 20/20 keys. Changing the length to bits gave 0/20, while correcting only the responder's expansion length left recovery intact. Source inspection confirms the same call in all 12 optimized wrappers; four optimized ZEN runs hit an unrelated alignment crash on this host.

### Proposed fixes

The [CreTAKE team](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/T624LE7EOQZEMDHF5TZI42TYSPMGW3YP/) says it corrected the affected hash/XOF input lengths in a revision to be released at the next permitted update. This is recorded without evaluating the revision.

### Reproducing

```sh
./kex-03/reproduce_naxos_and_lengths.sh
```

## kex-03-5: Ignored KEX message lengths cause pre-authentication out-of-bounds reads

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 25 CreTAKE instances in the reference and optimized source trees
Discovery: Trivial
Exploitation: Out-of-bounds reads on truncated unauthenticated messages; no disclosure, write, or control-flow effect demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VFESLNXKIUQ44DF72VJJCBSVOHOEN6FO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/996e9e01bb71210b4debd44e565f543833d0d135/cretake-naxos-binding)

The KEX wrappers parse fixed-size fields while discarding the caller's `m1_len_bytes` or `m2_len_bytes`. In K2S, for example, a buffer allocated to the attacker-supplied length is passed to PKE code that reads the fixed `TPK_LEN`; K2S and K2K reach these paths before authentication.

With buffers sized to the bytes received, AddressSanitizer reported invalid reads for all 150 tested truncations across the 25 reference instances. No out-of-bounds write, memory disclosure, or control-flow consequence was demonstrated, so this is Low.

### Proposed fixes

The [CreTAKE team](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/T624LE7EOQZEMDHF5TZI42TYSPMGW3YP/) says it will check expected message lengths before parsing or invoking the underlying primitives. This proposal is recorded without evaluation.

### Reproducing

```sh
./kex-03/reproduce_naxos_and_lengths.sh
```

## kex-03-6: POLARLAC reference and optimized vectors derive different shared secrets

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 13 POLARLAC-based CreTAKE reference/optimized instance pairs
Discovery: Moderate
Exploitation: Cross-implementation key agreement can fail; no confidentiality attack is demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NPW7UHH4G3Y5MTSWGK7H6KHPKFFCUIMD/)
Follow-up source: [PolarLAC team's 2026-10-11 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/WNOO6XRQXQX2H3ROIC2TGRGHAYC7SEMY/)

In the frozen official archive, each of the 13 POLARLAC-based reference and optimized KAT pairs starts with the same 64-byte seed but records a different shared secret. All 12 ZEN-based pairs agree under the same check. For example, K2K-PLAC128's first reference and optimized `SS` fields begin `8DA4C53F` and `35C82311`. We independently checked the archive's published SHA-256 and these vector fields. The forum additionally reports that mixed reference/optimized parties complete `derive` but obtain different keys on 4/4 seeds. That protocol experiment was not rerun here; the archived vectors alone establish inconsistent submitted implementations, not which one is correct. This is a Low interoperability defect.

### Proposed fixes

The [CreTAKE team](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/T624LE7EOQZEMDHF5TZI42TYSPMGW3YP/) said the PolarLAC team would correct the underlying incompatibility. The PolarLAC team now reports revised NTT, sampling and serialization conventions, with cross-implementation tests. These changes are recorded without evaluating the revised candidate.

### Reproducing

```sh
python3 kex-03/reproduce_kat_interop.py
```

The script downloads the pinned official archive, verifies its SHA-256, and checks first-record seeds and shared secrets for all 25 instance pairs. It exits with SKIP status 77 if the archive is unavailable; `--archive /path/to/CreTAKE.zip` permits offline replay.

## kex-03-7: K2K-PLAC512 encryption coins depend on only 128 message bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: CreTAKE-K2K-PLAC512 and -PLAC512Star, reference and optimized implementations
Discovery: Moderate
Exploitation: About 2^128 offline candidate encryptions, given the initiator StateReveal allowed for an honestly matched session
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; session-key-recovery extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; public-key digest length by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NPW7UHH4G3Y5MTSWGK7H6KHPKFFCUIMD/)
Follow-up source: [GitHub issue #304](https://github.com/ngcc-dev/ngcc-harness/issues/304)

In the reference trees for `CreTAKE-K2K-PLAC512` (`twokem.c:107,155`) and `CreTAKE-K2K-PLAC512Star` (`twokem.c:108,156`), `sizeof(buf3) = 128` is passed to `pseudoXOF` as a *bit* length. The XOF copies only 16 bytes (`auxfunc.c:482–507`), all from the 64-byte random message `m`; the remaining message bytes and public-key digest do not affect its output. Thus the two encryption seeds and double-key KEM secret have at most 128 bits of input entropy. The 128/256-bit and ZEN512 K2K variants use the correct `* 8` length. The certificate below inspects and executes only the reference tree; the optimized call sites are source-inspected.

The first POLARLAC ciphertext component is generated from an encryption seed and public key, independently of `m` (`POLARLAC-512/pke.c:144–190`). An attacker can enumerate the 2^128 message prefixes, derive candidate seeds, and check that component against the observed ciphertext. This recovers the K2K secret `k_i`; the search is a concrete bound, not a run we performed. The full ciphertext is still compared on decapsulation—this is not a truncated re-encryption check.

CreTAKE claims IND-StAA for K2K (§4.2.2 and Theorem 3). In the [adopted model](https://iacr.org/archive/pkc2020/12110176/12110176.pdf), an initiator StateReveal of an honestly matched test session is permitted without corrupting that party's long-term key (Figure 14, physical pp. 23–24). The revealed initiator state contains the independent `k_j` (`KEX_AlgorithmInstance.c:131–145`). Alternatively, corruption of the responder's static KEM key permits decapsulation of the public `ct_j` to obtain `k_j`. With both `k_i` and `k_j`, the attacker computes the transcript-bound session key. This below-target attack is conditional on one of those preconditions; a passive attack on every session is not claimed.

### Proposed fixes

The [CreTAKE team](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/T624LE7EOQZEMDHF5TZI42TYSPMGW3YP/) says it corrected the affected XOF length argument in a revision to be released at the next permitted update. This is recorded without evaluating the revision.

Extended on 2026-12-20: the public-key digest in that input has the same unit error. `twokem_enc` and `twokem_dec` hash `buf = pk ‖ p̃k` with `pseudohash(SEED_BYTES*8, buf, sizeof(buf), buf2)` (`twokem.c:102,150`; PLAC512Star `:103,151`; both trees). Only 4,232 or 5,044 bits are hashed: the first 529 or 630.5 bytes of the initiator's long-term `pk`, and nothing of `p̃k`. Figure 9 instead derives (seed, seed′, K) ← G(m ‖ H(pk, pk′)) (physical p. 14). As submitted the digest has no effect, because the next call reads only `m[0..15]`. With only `sizeof(buf3)` corrected, K and both seeds still ignore `p̃k` and the last 1,587 or 1,891.5 bytes of `pk`, so that build still disagrees with Figure 9. Re-encryption and the session-key hash use the full keys, and no attack follows from the digest alone. The fix must also pass `sizeof(buf) * 8` in the four `twokem.c` files.

### Reproducing

```sh
python3 kex-03/reproduce_k2k_prefix.py
```

The certificate checks both 512-bit PLAC source variants, the bit-length conversion, and the session-state layout. It also tests that changing bytes after the first 16 does not alter the submitted XOF's effective input. It does not perform the 2^128 search.

```sh
sh kex-03/reproduce_k2k_pk_digest.sh
```

The second witness builds the K2K-PLAC512 and -PLAC512Star pairs as submitted, with only `sizeof(buf3)` corrected, and with both lengths corrected, and checks which public-key bytes change the session key in each; about 5 seconds.

## kex-03-8: Generic QROM reduction terms give loose one-query bounds

Severity: Info
Status: Proof gap
Layer: Design
Affected: CreTAKE-K2S, -S2K and -S2S at the 128-, 256-, and 512-bit levels
Discovery: Moderate
Exploitation: None demonstrated; generic QROM proof-error terms exceed the target advantages at one query
Credit: 923930258@qq.com (NGCC PKC Forum sender), with Xuanzhi Cryptography Large Model assistance; one-session and S2S extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-13
Original source: [PKC Forum evaluation attachment, PROOF-001/002](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7GVGL2Z2NBJHFZNFP6MNHFWC35GPHMOP/attachment/11/CreTAKE-Security-Evaluation-Report.md)

Theorems 1, 2 and 4 of the submitted specification (physical pp. 21, 23 and 25) contain additive QROM terms proportional to `1/sqrt(|K|)`. With `S=N=q=1` (one session, two parties and one oracle query), and setting component advantages and collision terms to zero, their coefficients are respectively 6, 10 and 8. The submitted key widths are 128, 256 and 512 bits. The resulting proof-error exponents are about 61/125/253 bits for K2S and S2S and 60/124/252 bits for S2K, all below the corresponding 80-, 128-, and 256-bit quantum targets even at this minimal positive-query budget. Larger session or query budgets only weaken these stated bounds.

This is a generic reduction loss, not a demonstrated attack or evidence that the underlying KEM and signature components are weak. It gives no candidate-specific recovery route and is recorded as Info rather than a vulnerability. A tighter reduction would be needed to certify the targets from these particular theorems.

### Reproducing

```sh
python3 kex-03/reproduce_proof_bound.py
```

The arithmetic certificate checks the minimal positive-query terms; the theorem text and key-width instantiations must be checked in the frozen specification and implementation.

## kex-03-9: The embedded BiT signing oracle enables credential recovery and impersonation

Severity: Critical
Status: Confirmed
Layer: Design
Affected: CreTAKE-K2S-PLAC128-BiT128 (end to end); K2S-ZEN128-BiT128, S2K-BiT128-PLAC128, S2K-BiT128-ZEN128, S2S-BiT128-ePLAC128 and S2S-BiT128-eZEN128 by source (same signer, signatures exposed by the protocol); the six BiT-256 instances (K2S-PLAC256-BiT256, K2S-ZEN256-BiT256, S2K-BiT256-PLAC256, S2K-BiT256-ZEN256, S2S-BiT256-ePLAC256 and S2S-BiT256-eZEN256) by source, with an equivalent key recovered from signatures of the embedded BiT-256 copy; the six BiT-512 instances (K2S-PLAC512-BiT512, K2S-ZEN512-BiT512, S2K-BiT512-PLAC512, S2K-BiT512-ZEN512, S2S-BiT512-ePLAC512 and S2S-BiT512-eZEN512) as a Probable scope extension (leakage measured on the embedded copy, no key recovered)
Discovery: Moderate
Exploitation: 250,000 signatures harvested through the K2S responder API, an equivalent BiT-128 key recovered from public data, and 5/5 fresh responder impersonations in which the attacker knows the honest initiator's session key; S2K and S2S impersonations were not run; at BiT-256, 1,400,000 ordinary signatures of the embedded copy gave an equivalent key and an accepted fresh-message forgery, and about 2 million signatures are estimated at BiT-512
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance (BiT-128 shared-sign recovery method and code); CreTAKE signing-oracle application by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to the BiT-256 and BiT-512 instances by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-17
Follow-up source: [BiT team's 2026-10-12 PKC Forum update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ONSUXJ3MD4PYXHBRPIVGKBXW5CZ7ONIT/); [GitHub issue #248](https://github.com/ngcc-dev/ngcc-harness/issues/248)

CreTAKE instantiates its signature credentials with BiT (§3.2.2 and Figure 12, physical pp. 14–15), and its K2S, S2K and S2S security theorems assume that BiT is EUF-CMA (Theorems 1, 2 and 4, physical pp. 21, 23 and 26). The embedded BiT-128 signer draws one bit `b` per signature and negates the whole challenge with it. It then adds the same `±c·s` to every response row, while rejection sampling is applied coefficient by coefficient (`Common/primitives/sig/BiT-128/sign.c:132–149`). The `z0` row has the constant secret 1, so it reveals the shared sign statistically. Weighting the other rows by that posterior and regressing on `c` converges to the secret `s`. [Martin Feussner's public attack](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/91f2ddf0590a24ad39afc2ce2ee4f2627ec54726/BiT) applies this to recover an equivalent BiT-128 signing key from about 200,000 to 250,000 signatures.

CreTAKE supplies those signatures. The K2S responder `kex_generate_pass2_msg_b` (`CreTAKE128/CreTAKE-K2S-PLAC128-BiT128/KEX_AlgorithmInstance.c:129–177`) accepts any first message as the ephemeral key `p̃k`, even random bytes, and accepts any claimed initiator key. It encrypts to them and signs `p̃k‖c̃‖c_i` with its long-term BiT key (`:169`; ZEN variant `:161`). No step authenticates the initiator, and the responder keeps no replay state, so every query returns a fresh signature. The other BiT-128 frameworks expose the same signer in different ways. S2S responders re-sign `p̃k‖c̃` each time an observed first message is replayed (`CreTAKE-S2S-BiT128-eZEN128/KEX_AlgorithmInstance.c:163`). S2K initiators sign `p̃k‖c_j` in every session (`CreTAKE-S2K-BiT128-ZEN128/KEX_AlgorithmInstance.c:131`), so their signatures can be collected passively.

With an equivalent key, the attacker impersonates the K2S responder to an honest initiator. It answers with its own `c̃` under the initiator's `p̃k`, an encapsulation `c_i` to the initiator's long-term KEM key, and a valid signature, so it knows `k̃` and `k_i` and hence the session key. This breaks a fresh initiator session in the IND-AA game without a Corrupt query on the responder, contrary to Theorem 1. In the executed run, 250,000 signatures were harvested through the unmodified K2S-PLAC128-BiT128 library. The rounded candidate failed the compressed public-key relation, and Feussner's public low-confidence search over 24 bits completed an equivalent key that differs from the real one. The initiator then accepted all five impersonated sessions with the attacker's key. A fresh, unrelated BiT key in the same position was rejected.

One key was run end to end. Feussner reports that three of four keys succeed at 200,000 signatures and the fourth at 250,000. The other five BiT-128 instances use the same signer, but their impersonations (S2S in either role, S2K initiator) were not executed.

Extended on 2026-12-12: the BiT-256 and BiT-512 instances embed the same construction and expose it in the same ways (`CreTAKE256/CreTAKE-K2S-PLAC256-BiT256/KEX_AlgorithmInstance.c:169`, ZEN `:161`; S2K `:133`/`:132`; S2S `:123, 166`/`:120, 163`; the same lines at 512). One sign bit per attempt negates the whole challenge (`Common/primitives/sig/BiT-256/sign.c:135, 140`; the same lines at BiT-512), and rejection is coefficientwise (`:151`). The embedded copies give the same keys, messages and signatures as the BiT submission's reference trees on all ten KAT seeds. From ordinary signatures of the embedded copies, the posterior of the shared sign given z_{1,0} weights the other rows' scores: 20,000 BiT-256 and 6,000 BiT-512 signatures gave Z = 20.9 and 14.8 against the key's s0, with random-sign controls of 0.07 and −0.89. At BiT-256, 1,400,000 signatures left one wrong coefficient. A search of the least confident coefficients against the public key found it after 32 candidates, and the completed key's fresh-message signature verified while a changed message was rejected. BiT-512 was not recovered; about 2 million signatures are estimated. All counts are far below the 2^64 signatures per key, and the K2S responder returns one per unauthenticated first message.

### Proposed fixes

The [BiT team's 2026-10-12 PKC Forum update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ONSUXJ3MD4PYXHBRPIVGKBXW5CZ7ONIT/) reports replacing BiT's coefficientwise rejection with a parabolic rejection sampler over the full response vector, and transmitting the complete public key instead of compressing it. The CreTAKE team has proposed no change to CreTAKE. The revision is recorded without evaluation.

### Reproducing

```sh
sh kex-03/reproduce_bit_oracle_recovery.sh
NGCC_LONG=1 sh kex-03/reproduce_bit_oracle_recovery.sh
```

Both modes fetch Feussner's `bit_global_sign.c` at commit `91f2ddf` and hash-check it. The file is not redistributed, and the script exits with 77 when it cannot be fetched. Both modes then compile it, with only `main` renamed, against CreTAKE's own BiT-128 source in a temporary directory. All signatures come from `kex_generate_pass2_msg_b` in the prebuilt library. The default run takes about 35 seconds. It checks that 20 random first messages are signed with valid and distinct signatures, while changed messages reject. It then harvests 30,000 signatures and measures the shared-sign leak against the true key, used only for evaluation. As controls, it repeats the measurement with an unrelated key and with each signature's sign posterior replaced by the previous signature's. `NGCC_LONG=1` harvests 250,000 signatures and recovers the key from public data only. It then requires 5/5 impersonated sessions and rejection of the unrelated-key control, in about 4.5 minutes.

```sh
sh kex-03/reproduce_bit_higher_sets.sh
NGCC_LONG=1 sh kex-03/reproduce_bit_higher_sets.sh
```

The second script checks the cited lines and the K2S signing calls, compares the embedded BiT-256 and BiT-512 copies with the BiT submission's KATs, and runs the shared-sign statistic, a random-sign control and the public completion of s0 into an accepted forgery on each copy (about 55 seconds). `NGCC_LONG=1` adds the public BiT-256 recovery from 1,400,000 signatures in two processes (about 13 minutes).

## kex-03-10: A copied certified key causes identity misbinding

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All 25 CreTAKE instances (K2K, K2S, S2K and S2S at every level), reference implementation, when certification permits duplicate public keys
Discovery: Trivial
Exploitation: One duplicate key registration and one relayed exchange on every instance; no break of the distinct-key formal model
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

CreTAKE states that each framework must bind its hidden contribution "to the identities and complete public transcript", and that the session key "is derived from the identities, public transcript, and all KEM-derived secrets" (§4.2, physical p. 18). In the code, the only identity material is the pair of long-term public keys. For example, `derive_session_key` hashes `p̃k‖pk_I‖pk_R‖c̃‖c_i‖k̃‖k_i` (`CreTAKE128/CreTAKE-K2S-PLAC128-BiT128/KEX_AlgorithmInstance.c:27–48`), and the other frameworks follow the same pattern. No signed string and no KDF input contains a party name. Definition 1 (physical p. 5) has `KG` take a party identity, but that identity never reaches `Init` or `Der`.

Suppose a registration authority certifies Bob's public key under the name Eve as well. An initiator that addresses Eve then runs the exchange on Bob's key, Bob answers, and both parties accept with equal session keys. The initiator's session names Eve as the peer, while the key is actually shared with Bob. Eve needs no secret and sends no message. Bob's authenticated traffic can therefore be attributed to Eve, which is an unknown-key-share.

The attack needs duplicate-key certification, which lies outside the distinct-key setting of CreTAKE's IND-AA and IND-StAA proofs. It is an identity-binding gap, not a key-recovery attack inside the model. Binding the certified identity strings into the session-key derivation removes it, and so does a registration authority that enforces key uniqueness.

### Reproducing

```sh
python3 kex-03/reproduce_copied_key_alias.py
```

The script uses the prebuilt `kex-03/lib/libCreTAKE-*.so` on all 25 instances. On each one it checks three things: an honest exchange agrees, the exchange addressed to the duplicate "Eve" certificate agrees with Bob, and a control that substitutes an independently generated responder key fails to agree. It runs in under a second.

## kex-03-11: The K2K-PLAC512 rejection key covers only the first 584 ciphertext bytes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: CreTAKE-K2K-PLAC512 and CreTAKE-K2K-PLAC512Star; reference and optimized implementations
Discovery: Moderate
Exploitation: Different invalid ciphertexts that agree on their first 584 bytes decapsulate to the same key; no session-key or long-term-key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

The double-key KEM derives its implicit-rejection key as `pseudoXOF(SS_KEY_BYTES*8, buf_rej, sizeof(buf_rej), ss_reject)`, where `buf_rej` holds the 64-byte rejection seed followed by the ciphertext (`twokem.c:131,162–164` in PLAC512; `:165` in PLAC512Star). The third argument of `pseudoXOF` is a bit length, but `sizeof(buf_rej)` is the byte count 5,184. Only 648 bytes are absorbed: the seed and the first 584 of the 4,608 ciphertext bytes.

The rejection key is therefore not a function of the whole ciphertext. Two different invalid ciphertexts that share their first 584 bytes return the same 64-byte key, while a change in byte 583 changes it. A party who can compare keys derived from rejected ciphertexts can tell that both were rejected. The key exchange hashes the transcript into the session key, so the end-to-end consequence is unresolved; the defect is that the KEM's rejection output is not the pseudorandom function of the ciphertext that implicit rejection requires.

### Reproducing

```sh
sh kex-03/reproduce_reject_key_prefix.sh
```

The witness checks the call in the four affected trees, builds the unmodified reference K2K-PLAC512 sources, and decapsulates an honest ciphertext and three invalid ones. It requires equal rejection keys for two different ciphertexts that agree on bytes 0–583 and a different key after flipping byte 583.

## kex-03-12: Signed strings carry no framework or role tag, so an S2S responder signature verifies as an S2K initiator signature

Severity: Low
Status: Confirmed
Layer: Design
Affected: All six S2K and six S2S instances, reference and optimized trees, when one BiT key is used in both frameworks
Discovery: Trivial
Exploitation: Needs one BiT credential used as S2S responder and as S2K initiator with the same KEM family and level; no session key is obtained and neither single-framework theorem is contradicted
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-exchange/kex-03_CreTAKE)

The S2K initiator signs `p̃k‖c_j`, the ephemeral wKEM public key followed by a KEM ciphertext for the responder (Figure 2, physical p. 9). The S2S responder signs `p̃k‖c̃`, the received ephemeral public key followed by its wKEM ciphertext (Figure 4, physical p. 11). Neither string contains a framework name, a role or a party identity. In the code the two calls are `sig_sign(ska, …, m1, TPK_LEN + C_R_LEN, …)` (`CreTAKE-S2K-BiT128-PLAC128/KEX_AlgorithmInstance.c:133`) and `sig_sign(skb, …, signmsg, TPK_LEN + C_TILDE_LEN, …)` (`CreTAKE-S2S-BiT128-ePLAC128/KEX_AlgorithmInstance.c:166`). `C_R_LEN` and `C_TILDE_LEN` are the same constant in every PolarLAC instance (`cretake_params.h:14–15`) and in every ZEN instance, and the BiT wrapper hashes the message bytes unchanged. The two signed strings therefore have the same length and layout at each level.

The specification presents the four frameworks as a matrix from which a deployment selects "according to the credentials currently provisioned at its two endpoints" (physical p. 4), so one BiT credential serving both frameworks is the described use. In that setting a signature that a party issues as S2S responder is a valid S2K initiator signature under the same key. The S2K responder's only initiator check is `sig_verify` over the first `TPK_LEN + C_R_LEN` bytes of `m1` (`:159`), so it accepts a first message that the key holder never produced as an S2K initiator.

Theorems 2 and 4 (physical pp. 23 and 26) are stated per framework and make no joint claim. The transplanted second component is not a ciphertext under the S2K responder's key, so the session key still depends on that responder's own decapsulation, and no key recovery is shown. A framework and role prefix in each signed string removes the overlap.

### Reproducing

```sh
d=kex-03/Implementations/Reference_Implementation/CreTAKE128
grep -n 'sig_sign(\|sig_verify(' $d/CreTAKE-S2K-BiT128-PLAC128/KEX_AlgorithmInstance.c $d/CreTAKE-S2S-BiT128-ePLAC128/KEX_AlgorithmInstance.c
grep -n 'C_TILDE_LEN\|C_R_LEN' $d/CreTAKE-S2K-BiT128-PLAC128/cretake_params.h
```

This is a source witness.

## kex-03-13: The optimized ZEN primitives write past 16-byte protocol buffers and need 32-byte-aligned messages

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Optimized implementation: the four CreTAKE-128 instances that use ZEN_128 (buffer overruns), and the 12 ZEN-backed instances (alignment; 11 crash)
Discovery: Trivial
Exploitation: Honest sessions write 16 bytes past stack arrays, and Clang builds of K2K-ZEN128 and K2S-ZEN128-BiT128 derive mismatched keys in every session; message buffers that are not 32-byte aligned crash the exchange; no attacker control of the written bytes shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; the alignment crash was first reported by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; Clang session failures by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #57](https://github.com/ngcc-dev/ngcc-harness/issues/57)

Additional reference: [LK-PQC-Hunter's CreTAKE post of 2026-10-06](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NPW7UHH4G3Y5MTSWGK7H6KHPKFFCUIMD/)

In `Common/primitives/kem/ZEN_128`, `poly_bit2byte_pack` and `poly_byte2bit_unpack` always handle 32 bytes (`poly.c:845–924`), while ZEN-128 messages and the packed `f2` are 16 bytes. The protocol code calls the PKE functions directly on 16-byte stack arrays:
- S2S-BiT128-eZEN128: `kex_derive_ss_a` runs `pke_keygen_derand` into `tsk[TSK_LEN]` and `pke_dec` into `k_tilde[16]` (`KEX_AlgorithmInstance.c:185–195`). Both write 16 bytes past the array (`poly.c:873`, from `pke.c:88` and `:262`).
- S2K-BiT128-ZEN128 does the same (`:209–219`).
- K2S-ZEN128-BiT128 writes past `k_tilde` (`:164,179`).
- K2K-ZEN128 writes past `m` in `twokem_dec` (`twokem.c:117,126`).

The matching `pke_enc` calls read 16 bytes past their messages. AddressSanitizer reports these on an honest exchange.

The writes go to fixed offsets and carry message bits and stack contents. GCC 15.2 builds agreed in 20 of 20 sessions. Clang 21 `-O3` builds of K2K-ZEN128 and K2S-ZEN128-BiT128 derived different keys in 20 of 20; bounding the two loops restored agreement in 20 of 20.

The ZEN ciphertext codec in all three sets also uses the aligned `_mm256_store_si256` and `_mm256_load_si256` on the message buffers (`poly.c:1163,1174`; ZEN_256 `:2214,2225`; ZEN_512 `:2091,2102`). With both message buffers at 16 mod 32, 11 of the 12 ZEN-backed instances died of SIGSEGV; K2K-ZEN128 completed. The submitted test programs allocate 32-byte-aligned buffers.

### Reproducing

```sh
sh kex-03/reproduce_zen_avx2.sh
NGCC_LONG=1 sh kex-03/reproduce_zen_avx2.sh
```

The default run checks the cited lines and requires three results:
- the AddressSanitizer writes in S2S-BiT128-eZEN128 and K2K-ZEN128;
- Clang key mismatches in 5 K2K-ZEN128 sessions, with bounded-loop and GCC builds as controls;
- an alignment crash of K2K-ZEN256, with aligned and `loadu`/`storeu` builds as controls.

It takes about 15 seconds. The long run adds 20 Clang K2S sessions and all 12 instances, and takes about a minute.

## kex-03-14: K2K-PLAC512 decryption reduces modulo q incompletely, reads `llr_table[-1]` and silently fails honest sessions

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: CreTAKE-K2K-PLAC512 and -PLAC512Star, reference and optimized trees; silent failures measured in reference K2K-PLAC512 builds that link `fips202.c`
Discovery: Moderate
Exploitation: About one honest K2K-PLAC512 session in 200 silently derives mismatched keys, with a trigger that depends on the initiator's secrets; no failure-based key recovery attempted
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-04
Original source: [GitHub issue #73](https://github.com/ngcc-dev/ngcc-harness/issues/73)

Figure 8 (physical p. 14) decrypts with `c_m ← v − u − u′ ∈ R_q`. `twopke_dec` reduces both products to `[0, q)`, then adds `q` at most once to `v.coeffs[i] - subar_i - suprime_i` (`twopke.c:142–143`, PLAC512Star `:136–137`, in both trees), although the difference reaches `−2q + 2`. `Decode_m` absorbs every resulting negative value but one. A difference of −321 (−961 at `q = 769`) leaves `centered = -RATIO`, which the strict `< -RATIO` test misses, so `llr_table[-1]` is read instead of the last entry (`POLARLAC-512/poly.c:366–369`, optimized `:545–548`; Star `:339–342`, `:530–533`).

When all primitive sources are linked, `KeccakF_RoundConstants` precedes `llr_table`, and the read returns `0x8000000080008008`. Polar decoding then fails, re-encryption selects the rejection key, and `kex_derive_ss_a` still returns 0. With GCC and Clang `-O2`:
- 43 of 10,000 honest sessions disagreed, as did 1,045 of 192,000 GCC sessions under 24 fixed key pairs: about `2^-7.5`, against the `2^-175` bound in §3.2.3 (physical p. 16);
- every session that read index −1 failed, and canonical reduction removed all failures.

The trigger needs the residues of the long-term and ephemeral secret products to sum to `v_i + 321` where the decryption noise sits on the decision boundary. A responder who knows `m` and all coins cannot evaluate this, so each failure is a secret-dependent reaction. Per-key failure rates were not distinguishable.

The submitted Makefiles link the primitive as a static archive without `fips202.o`. There the preceding 8 bytes were 0 or `0x0000007400000074`, and 10,000 sessions agreed. The optimized trees read index −1 in 2 of 10,000 sessions without failing, and PLAC512Star never did. Malformed responder messages reach the read before authentication in all four trees, and are then rejected.

Fix: `hatm[i] = rl_kem_mod_q((int32_t)v.coeffs[i] - subar_i - suprime_i);` in the four `twopke.c` files.

### Reproducing

```sh
sh kex-03/reproduce_twopke_reduction.sh
NGCC_LONG=1 sh kex-03/reproduce_twopke_reduction.sh
```

The script checks the cited lines and builds temporary copies, with canonical-reduction copies as controls. It requires silent mismatches in 1,000 honest K2K-PLAC512 reference sessions under GCC and Clang. It also requires AddressSanitizer reports of `llr_table[-1]` for an honest session, and for malformed messages in all four trees. It takes about 20 seconds; `NGCC_LONG=1` runs 10,000 sessions per compiler in about 70 seconds.

## kex-03-15: The embedded ZEN-256 inverse NTT wraps 16-bit sums and silently fails honest CreTAKE sessions

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: The four CreTAKE256 instances that use ZEN_256 (K2K-ZEN256, K2S-ZEN256-BiT256, S2K-BiT256-ZEN256, S2S-BiT256-eZEN256): reference self-sessions and reference/optimized pairs; measured on K2K-ZEN256, the others by source
Discovery: Moderate
Exploitation: About one honest reference K2K-ZEN256 session in 170,000 derives mismatched keys with every call reporting success, some through decryption under a long-term key; reference and optimized parties disagree in about one session in 870; no key recovery attempted
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-05
Original source: [GitHub issue #76](https://github.com/ngcc-dev/ngcc-harness/issues/76)

`Common/primitives/kem/ZEN_256` in both trees is the ZEN-256 code. Its `base_mul` returns sums of up to twelve unreduced Montgomery products (`ntt.c:198`). `poly_intt` adds them through seven butterfly levels in `int16_t` (`ntt.c:95–96`), and the optimized `ntt.S` does the same. A sum outside [−32768, 32767] wraps and moves a ciphertext coefficient by about q/5. K2K-ZEN256 encrypts three times per session (`KEX_AlgorithmInstance.c:132,162,166`; `twokem.c:77,88,118,122`):
- `ct_j` and `c1` through the FO KEM, under the parties' long-term keys;
- `c2` through bare `pke_enc`, under the initiator's ephemeral key.

The builds used the Makefile flags with GCC 15.2; Clang 21 gave identical keys in 140,000 sessions. 10 of 1.68 million honest reference sessions derived different keys, with every call returning success. Each traced to a wrapped ciphertext that did not decrypt even with exact arithmetic: `c2` in 6, `c1` (the initiator's long-term key) in 2, and `ct_j` (the responder's long-term key) in 2. In 140,000 sessions per pairing, reference/optimized pairs disagreed in 161 and 163 sessions, and reference/exact-arithmetic pairs in 160 and 162. Optimized and exact self-sessions never disagreed.

Whether a wrapped `c1` or `ct_j` decrypts depends on the recipient's long-term secret key, which the sender cannot evaluate, so a failed session is a secret-dependent reaction. No failure-based key recovery was attempted.

Fix: Reduce the `base_mul` outputs, and reduce inside `poly_intt`, in both `ZEN_256` copies.

### Reproducing

```sh
sh kex-03/reproduce_zen256_intt.sh
NGCC_LONG=1 sh kex-03/reproduce_zen256_intt.sh
```

The script checks the cited lines and builds K2K-ZEN256 from both trees, and from a reference copy with exact `poly_intt` sums. Three pinned honest reference sessions, failing through `c2`, `c1` and `ct_j`, must derive different keys while the exact copy agrees. 1,000 sessions per pairing must show cross-build disagreement, and none in the exact or optimized self-pairs. It takes about 20 seconds; the long run adds 1.4 million reference sessions, about 3 minutes.

## kex-03-16: A failed session-key KDF allocation makes the responder finish with an all-zero key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All 25 CreTAKE instances, reference and optimized (all 50 `KEX_AlgorithmInstance.c` files by source; run on the 25 reference instances and optimized K2K-ZEN128)
Discovery: Moderate
Exploitation: If one allocation inside the session-key KDF fails, pass 2 reports a finished exchange and `kex_derive_ss_b` returns the 64-byte zero key whenever the responder reuses its state buffer, and the initiator returns its unwritten buffer; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #101](https://github.com/ngcc-dev/ngcc-harness/issues/101)

The session key is K = H(pk_i, pk_j, …) (physical p. 8). Every instance computes it in `derive_session_key`, which ends with `pseudoXOF(K_LEN * 8, in, off * 8, outK)` and discards the status (`KEX_AlgorithmInstance.c:48` at K2K-PLAC128). The contest `pseudoXOF` returns an error without writing its output when its message copy or output block cannot be allocated (`auxfunc.c:486–498`). `kex_generate_pass2_msg_b` derives into the state buffer `stb`, sets its length to `K_LEN` and returns 1, "key exchange is finished" (`:167–171`; `KEX_AlgorithmInstance.h:129`). `kex_derive_ss_b` checks only that length, copies `stb` to `ssb`, erases `stb` and returns 0 (`:203–211`). `kex_derive_ss_a` derives into `ssa` and returns 0 (`:197–200`). `kex_init_b` leaves `stb` untouched (`:106–111`).

The responder's key in a faulted session is therefore the previous contents of `stb`. After any completed session these are 64 zero bytes, from CreTAKE's own erasure; the submitted `KAT_KEX.c` allocates `stb` once and reuses it (`:106`, `:114`). In all 25 reference instances, failing either allocation in a reused buffer made pass 2 return 1 and `kex_derive_ss_b` return 0 with the zero key, while the initiator derived the correct key. A fresh buffer holding `0xA5` gave the `0xA5` key, and a fault in `kex_derive_ss_a` returned the initiator's old buffer.

Both allocations have fixed sizes and are inside the contest helper, which caps the entry at Medium. Anyone can compute the zero key and read what the responder protects with it in that session. The initiator's faulted key depends on its caller's buffer.

Fix: Return the `pseudoXOF` status from `derive_session_key`, clear the key buffer on failure, and return an error from pass 2 and `kex_derive_ss_a`.

### Reproducing

```sh
sh kex-03/reproduce_kdf_alloc_failure.sh
```

The witness checks the cited lines in all 50 files, builds the 25 reference instances with `malloc` and `pseudoXOF` wrapped, and fails each KDF allocation in pass 2 or `kex_derive_ss_a` only. Unfaulted sessions before and after must agree on a nonzero key. It takes about 17 seconds.

## kex-03-17: Failed allocations in the embedded BiT signer leak the long-term signing key through handshake signatures

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: The 18 BiT-backed instances (K2S, S2K and S2S at all three levels), reference and optimized trees by source; run on CreTAKE-K2S-PLAC128-BiT128 (reference)
Discovery: Moderate
Exploitation: If one fixed-size allocation inside the contest XOF fails while a party signs, the handshake carries a valid signature made with stale masks; two such K2S responder signatures gave the responder's long-term s0 from public data; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; mask-seed route and handshake runs by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #129](https://github.com/ngcc-dev/ngcc-harness/issues/129)

CreTAKE signs K2S responder, S2K initiator and S2S messages with its bundled BiT (for example `CreTAKE128/CreTAKE-K2S-PLAC128-BiT128/KEX_AlgorithmInstance.c:169`) and generates the long-term key with it in `kex_init_b` (`:107`). The BiT XOF helpers cast the status of the contest's `pseudoXOF` to `void` (`Common/primitives/sig/BiT-128/symmetric.c:72,95,126`; the same in all six copies), and `pseudoXOF` returns before writing when either of its fixed-size allocations fails (`auxfunc.c:486–497`). Signing then expands its masks from a stale seed (`sign.c:99,105`) or builds a mask polynomial from the previous sampler output (`sample.c:22`) and returns 0; the handshake ignores the status anyway. Key generation samples the secret through the same helpers (`sign.c:41–42`).

Built as the harness does, the K2S responder produced 16 accepted sessions when the mask-seed copy failed. From the published messages alone, 13 pairs of these signatures shared a mask, and each pair gave s0 = (z1 − z1′)/(z0 − z0′), equal to the responder's key. A failure in the y1 sampler gave an exact difference of two s0 polynomials in 4 of 20 accepted sessions. A failure in `kex_init_b` returned a working long-term key with two equal secret polynomials at 5 of 6 positions. Sessions without failures showed none of these relations.

The failing allocations are fixed-size buffers in the contest's helper, which a replacement need not have, and the attacker cannot cause them. Anyone who records the handshake can use the result.

Fix: Return the `pseudoXOF` status from the BiT helpers and samplers, make `sig_keygen` and `sig_sign` fail on it, and check `sig_sign`'s status in the KEX wrappers.

### Reproducing

```sh
sh kex-03/reproduce_bit_alloc_failure.sh
```

The witness checks the six BiT copies and the K2S signing call, builds K2S-PLAC128-BiT128 from source with `malloc` wrapped, and runs mask-seed, sampler and key-generation failures against an honest initiator, with unfaulted controls. About 5 seconds.

## kex-03-18: With Clang, the embedded ZEN decapsulation loads the returned key from an address chosen by the validity bit

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: K2K, K2S and S2K frameworks with ZEN at all three levels, through the optimized ZEN_128/256/512 and reference ZEN_256/512 primitive copies built with Clang and their Makefile flags; GCC builds, reference ZEN_128 and the S2S-eZEN frameworks are not affected
Discovery: Moderate
Exploitation: A local cache or address-trace observer learns whether each ZEN ciphertext received in an exchange was rejected; no key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #120](https://github.com/ngcc-dev/ngcc-harness/issues/120)

The ZEN primitives under `Common/primitives/kem/ZEN_*` select the decapsulated key with `ss[i] = (ssp[i] & (-mask)) | (kr[i] & (~(-mask)))`, where `mask` is the ciphertext-comparison result (`KEM_AlgorithmInstance.c:161/165` in optimized ZEN_128, `:169/173` in reference ZEN_256). The K2K, K2S and S2K frameworks call this `kem_dec` on the peer's ciphertext (for example `CreTAKE-K2K-ZEN128/twokem.c:122` and `KEX_AlgorithmInstance.c:200`).

Built with the primitive Makefile flags (`-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer`, reference `-O2`), Clang 21.1.8 compiles the selection into a `cmov` of the source pointer followed by a load from it in the optimized ZEN_128, ZEN_256 and ZEN_512 copies and in reference ZEN_256 and ZEN_512. With the secret key marked undefined, Valgrind's memcheck reports "Use of uninitialised value of size 8" at the select line in these builds and in none of the GCC builds. Which buffer is read therefore depends on whether the peer's ciphertext was rejected.

A rejected ciphertext also makes the session keys differ, which the peer can observe from the exchange. The local channel adds no key recovery, and none was measured.

Fix: add a value barrier after the mask is formed, for example `__asm__("" : "+r"(mask));`.

### Reproducing

```sh
sh kex-03/reproduce_zen_key_select_address.sh
```

The script checks the cited lines in the six primitive copies and builds the optimized ZEN_128 and reference ZEN_256 copies with their Makefile flags under Clang and GCC. It requires the address report for Clang only, the ZEN decoder report in every build, and a clean Clang copy with the barrier. It takes about 15 seconds; `NGCC_LONG=1` covers all six copies in about 45 seconds.

## kex-03-19: The embedded BiT signer's κ-bit mask seed lets stored handshake signatures be searched for the long-term key below every level

Severity: Critical
Status: Probable
Layer: Design
Affected: The 18 BiT-backed instances (K2S, S2K and S2S at all three levels), reference and optimized trees; run on the three embedded reference BiT copies with a 12-bit seed
Discovery: Moderate
Exploitation: With 2^64 stored signatures of one credential, an offline search of the κ-bit seed costs about 2^66.5, 2^192.9 and 2^449.5 trials at BiT-128, -256 and -512 (2^50.5, 2^176.9 and 2^433.5 at 2^80), and one hit gives the long-term s0 and lasting impersonation; end to end only with a reduced-width seed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; reduced-width search on the embedded code by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #248](https://github.com/ngcc-dev/ngcc-harness/issues/248)

CreTAKE instantiates its signature credentials with BiT and defers the primitive's details to the BiT specification (§3.2.2, physical p. 14; p. 29). The embedded copies under `Common/primitives/sig/BiT-{128,256,512}` give the same keys, messages and signatures as the BiT submission's reference trees on all ten KAT seeds. A signing call squeezes `seed_y` with `BIT_SEEDBYTES` = 16, 32 or 64 bytes, κ bits (`BiT-128/sign.c:98–105`, `params.h:45`; `BiT-256/sign.c:99–103`, `params.h:46`; `BiT-512/params.h:64`), and expands every mask from it. A call accepted at its first attempt publishes z_{1,0} = y_0 + (−1)^b c with y = ExpandMask(seed_y, 0) (`sign.c:140–145` at BiT-256), and c is public. The attacker stores both candidates z_{1,0} ∓ c of each signature, enumerates seeds and looks up y_0. A hit gives s0 = (z_{1,1} − y_1)/((−1)^b c) from that signature, and the public key completes an equivalent key.

CreTAKE hands out the signatures. The K2S responder signs any first message (`CreTAKE256/CreTAKE-K2S-PLAC256-BiT256/KEX_AlgorithmInstance.c:169`; ZEN `:161`), S2S responders re-sign replayed first messages (`…-S2S-BiT256-eZEN256/…:163`), and S2K and S2S initiators sign every session (`:132`, `:120`), which can be recorded passively. On the embedded copies a share p1 = 0.176, 0.527 and 0.352 of signing calls (2,000 each) was accepted at the first attempt. Q signatures therefore need about 2^κ/(p1·Q) trials: 2^66.5, 2^192.9 and 2^449.5 at Q = 2^64, and 2^50.5, 2^176.9 and 2^433.5 at the 2^80 query budget, each below the level. Theorems 1, 2 and 4 (physical pp. 21, 23 and 26) assume BiT is EUF-CMA, and an equivalent key impersonates its owner in every later session.

With seed_y cut to 12 bits by a link-time wrapper, enumerating all 2^12 seeds against 256 signatures of each embedded copy found exactly the first-attempt signatures (44, 144 and 97). Each gave the key's s0, and the equivalent key's fresh-message signature verified, at all three levels; a full-width control found nothing. The full-size search was not run, hence Probable.

Fix: Derive seed_y with at least κ + 80 bits (for example 2κ) in all six embedded copies.

### Reproducing

```sh
sh kex-03/reproduce_bit_seed_search.sh
NGCC_LONG=1 sh kex-03/reproduce_bit_seed_search.sh
```

The script checks the seed lines in the six embedded trees and the 18 signing instances, compares the three reference copies with the BiT submission's KATs, and runs the measured p1, the 12-bit search with completion and forgery, and the full-width control on each copy (16 bits and 2,048 signatures with `NGCC_LONG=1`). About 35 seconds.

## kex-03-20: With a Z-shaped basis profile the primal attack puts the CreTAKE-512 ZEN keys below 512 bits

Severity: Critical
Status: Lead
Layer: Design
Affected: CreTAKE-K2K-ZEN512, -K2S-ZEN512-BiT512, -S2K-BiT512-ZEN512 and -S2S-BiT512-eZEN512, reference and optimized trees (the embedded `ZEN_512` copies, n = 2048, q = 769)
Discovery: Moderate
Exploitation: Estimated 2^497.1 (ZGSA shape) and 2^508.6 (CN11 simulator) operations to recover any static or ephemeral ZEN-512 key of these instances by primal BDD in the lattice-estimator's MATZOV gate-count model (2^530.5 under its default GSA shape); a passive observer who recovers an S2S-BiT512-eZEN512 ephemeral key computes that session key, and a static key gives lasting impersonation; not executed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #249](https://github.com/ngcc-dev/ngcc-harness/issues/249)

The four CreTAKE-512 ZEN instances include `Common/primitives/kem/ZEN_512` (`primitive_interfaces.h:16–18`; `:16–17` in S2S) and generate their keys with it. K2K generates both static credentials and the ephemeral key with it (`KEX_AlgorithmInstance.c:101, 108, 128`), K2S the initiator's static and ephemeral keys (`:100, 114`), S2K the responder's static key and the ephemeral key (`:107, 126`), and S2S the ephemeral key (`:118`). Both embedded copies equal the ZEN submission's ZEN_512 trees in all 21 source files. Key recovery is an NTRU instance h = g·f^-1 modulo x^2048 + 1 and q = 769, with each coefficient of f and g equal to +1 or −1 with probability 3/32 each (`sample.c:35`, `poly.c:645`). Table 1 (physical p. 16) draws all primitives of an instance from one security category. Table 4 (p. 28) gives ZEN-512 a core-SVP strength of 528 bits and defers the analysis to the ZEN documents.

The lattice-estimator at commit `53da598`, with its block-size cap raised, gives 2^530.5 for primal BDD in the MATZOV model under its default GSA shape. At that optimum the GSA line ends below 1, whereas a reduced basis of this q-ary lattice keeps flat runs at q and at 1. Under the estimator's Z-shape models the attack costs 2^497.1 (ZGSA, block size 1656) and 2^508.6 (CN11 simulator, 1698). In S2S the session key is a KDF of public transcript values and k̃, which the responder encrypts to the ephemeral key sent in m1 (`:159, 167`), so one key recovery per session gives a passive observer the session key. In the other three frameworks a static key recovered once impersonates its owner.

These are estimates: the margins below 512 (3.4 to 14.9 bits) are within the spread of the cost models, and block sizes near 1700 are far beyond any experiment.

Fix: Adopt ZEN-512 parameters whose primal estimate exceeds 512 bits under a Z-shape model in both embedded copies.

### Reproducing

Install Martin Albrecht's [lattice-estimator](https://github.com/malb/lattice-estimator) at commit `53da5982597709ba0fdf94ea37a84d822310fd84`, then run with a Python interpreter that provides `sage.all`:

```sh
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  mamba run -n sage python kex-03/reproduce_zen512_zshape.py
```

The script checks that both embedded ZEN_512 copies equal the ZEN submission's trees, their parameters and sampler, and that exactly the four CreTAKE-512 ZEN instances include them. It raises the estimator's block-size cap in its own process and prints the MATZOV primal BDD cost under GSA (the control, which must stay above 512), ZGSA and CN11. About 15 seconds.

## kex-03-21: The embedded PolarLAC re-encryption loop makes static-key decapsulation time depend on the decrypted message

Severity: High
Status: Probable
Layer: Side-channel
Affected: The ten PolarLAC instance pairs that decapsulate under a long-term key (K2K-PLAC128/256/512/512Star responder and initiator; K2S-PLAC-BiT initiator and S2K-BiT-PLAC responder at all levels), reference and optimized; measured on reference K2K-PLAC128
Discovery: Moderate
Exploitation: Any party sends the K2K responder first messages with chosen c_j and times the reply; one extra draw in the static-key re-encryption added a median 11,600 of about 548,000 cycles; no key recovery run on CreTAKE
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; handshake timing measurement by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #313](https://github.com/ngcc-dev/ngcc-harness/issues/313)

CreTAKE uses PolarLAC as a black box (physical p. 12) and ships its own copies of it. `kem_dec` decrypts (`KEM_AlgorithmInstance.c:205`), derives the coins from `m` (`:207`) and re-encrypts (`:217`). `PKE_Encrypt` draws r and e1 through `sample_screened_poly` (`pke.c:166–167`), which repeats until `spectral_bound` holds (`:30–42`; optimized `:26–35`). The draw count is therefore a function of the decrypted message. The K2K responder decapsulates c_j under its static key before any authentication (`CreTAKE-K2K-PLAC128/KEX_AlgorithmInstance.c:165`). The K2K initiator (`:192`) decapsulates the responder's c_i unauthenticated. The K2S initiator (`:201`) and the S2K responder (`:177`) decapsulate only after verifying a signature.

Against the unmodified K2K-PLAC128 responder, 9 of 200 chosen c_j (4.5%) needed one more draw, and each repeated across two handshakes. Over 1,000 sends each, the slower class added about 11,600 cycles in median and was slower in 71–73% of paired rounds, despite the responder's own randomised encapsulation.

A physical-timing attack on the same loop in the PolarLAC submission recovered a complete PolarLAC-Light key; it was not run here. A recovered key lets the attacker act as its owner. CreTAKE itself makes no constant-time claim.

Fix: Make the re-encryption sampling fixed-work and message-independent in all eight copies.

### Reproducing

```sh
sh kex-03/reproduce_polarlac_rejection_timing.sh
```

The witness builds the reference K2K-PLAC128 pair, finds chosen `c_j` whose static-key decapsulation needs an extra screening draw, and times 1,000 paired pass-2 responses for each class; about 5 seconds. The timings depend on the host.

## kex-03-22: The embedded PolarLAC decoder indexes its LLR table with each decrypted coefficient

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All 13 PolarLAC instance pairs, reference and optimized (eight `poly.c` copies); memcheck run on reference K2K-PLAC128
Discovery: Trivial
Exploitation: Secret-dependent cache addresses in every PolarLAC decryption, including static-key decapsulations that any K2K first message triggers; no cache trace or recovery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #313](https://github.com/ngcc-dev/ngcc-harness/issues/313)

`Decode_m` computes each LLR as `llr_table[centered + RATIO - 1]` after a range reduction that branches on the same value. The lines are `POLARLAC-128/poly.c:327–332`, `-256 :327`, `-512 :369` and `-512-Star :342`; in the optimized tree `:595`, `:565`, `:548` and `:533`. With the responder's static secret marked undefined, memcheck reported a load address and a conditional jump that depend on it, both reached from `kex_generate_pass2_msg_b`; a control run with the secret defined was clean. No cache trace was collected and no recovery was attempted.

Fix: Compute the LLR arithmetically, or read the table by an oblivious scan.

### Reproducing

```sh
sh kex-03/reproduce_polarlac_llr_lookup.sh
```

The witness checks the cited lines in all eight copies and runs the reference K2K-PLAC128 responder under memcheck with the static secret marked undefined, requiring the reported load and branch and a clean control; a few seconds.

## kex-03-23: Failed XOF allocations in the embedded PolarLAC give a wrong long-term key or a silently failed session

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 13 PolarLAC instance pairs with the default SM3 backend, reference and optimized trees by source; run on reference K2K-PLAC128
Discovery: Moderate
Exploitation: If one fixed-size allocation in the contest `pseudoXOF` fails, `kex_init_b` returns 0 with a working long-term key other than the specified one, or a decapsulation gives a wrong key and the parties finish with different session keys; no outsider use shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; handshake runs by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #313](https://github.com/ngcc-dev/ngcc-harness/issues/313)

`PKE_KeyGen` calls `bit_xof` as a bare statement and copies its seeds out of `expanded` (`pke.c:114–116`; optimized `:101`). The samplers decode after an unchecked squeeze (`sample.c:39,58`). `PKE_Encrypt` and `PKE_Decrypt` return `void`, so no status reaches the KEM or KEX layer.

Failing the key-generation squeeze made `kex_init_b` return 0 with a public key that differs from the unfaulted one; the handshake then completed and both parties agreed. The faulted key differed for each DRBG seed, so it is not one fixed key. Failing the decapsulation squeeze instead left the two parties with different session keys, with every call still returning success. The allocations that fail are fixed-size buffers in the contest helper (`auxfunc.c:486,493`), and nobody outside gains a usable key.

Fix: Propagate the `pseudoXOF` status through the samplers, the PKE functions and the KEM and KEX calls.

### Reproducing

```sh
sh kex-03/reproduce_polarlac_xof_status.sh
```

The witness builds the reference K2K-PLAC128 pair with a `malloc` wrapper and fails the key-generation or decapsulation squeeze, with three DRBG seeds each and an unfaulted control; about 3 seconds.

## kex-03-24: The embedded BiT-256 signer's 13-bit mask sampler truncates every `8i+4` lane of `y_2` to 12 bits and overlaps 7 bits with `8i+5`

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: The six CreTAKE-256 BiT-backed instances (`K2S-PLAC256-BiT256`, `K2S-ZEN256-BiT256`, `S2K-BiT256-PLAC256`, `S2K-BiT256-ZEN256`, `S2S-BiT256-ePLAC256` and `S2S-BiT256-eZEN256`), reference and optimized trees (both embedded `Common/primitives/sig/BiT-256/sample.c` copies); wire handshakes run on reference `CreTAKE-K2S-PLAC256-BiT256`
Discovery: Trivial
Exploitation: None demonstrated beyond `kex-03-9` and `kex-03-19`; every BiT-256 handshake signature loses 1,397.89 bits of `y_2` mask entropy, violates BiT's `RejectSample` target-independence premise on 1/8 of `y_2` coordinates (TVD 0.3333 from target; secret-dependent TVD 2.005e-4), and halves the nonzero hint rate on every `8i+4` lane in transmitted messages
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #332](https://github.com/ngcc-dev/ngcc-harness/issues/332)

CreTAKE instantiates its 256-bit signature credentials with its own bundled copies of BiT-256 (§3.2.2, Table 1 and Table 3, physical pp. 14, 16 and 28), and Theorems 1, 2 and 4 (pp. 21, 23 and 26) assume BiT is EUF-CMA. Every one of the six BiT-256 instances in both trees includes `Common/primitives/sig/BiT-256` (`primitive_interfaces.h:40–42`).

Both embedded copies carry the same 13-bit triangular unpacking bug as the standalone BiT-256 submission (`sign-02-7`). In `Reference_Implementation/Common/primitives/sig/BiT-256/sample.c:42–84`, `poly_sample_triangular_13bit` (called for `y_2` at `polyvec.c:174`) starts `a1` at `lo[2] >> 5` instead of `lo[1] >> 5`, dropping bits 13–20 of every 13-byte half-chunk (3,072 XOF bits per signature), truncating `a4 = (lo[7] >> 4) | (lo[8] << 4)` to 12 bits so every `y_2[8i+4]` lies in `[-4095, 4095]` instead of `[-8191, 8191]`, and starting `a5` at `lo[8] >> 1` so `a4` and `a5` share 7 bits (`lo[8]` bits 1–7). The optimized copy (`Optimized_Implementation/Common/primitives/sig/BiT-256/sample.c:445–475`, with `unpack13_shuf` defined inline at `:445–448` and `0x0FFF` lane-4 mask at `:455`) intentionally replicates both defects to remain KAT-identical to the reference copy.

Each BiT-256 handshake signature therefore loses 1,397.89 bits of `y_2` mask entropy, leaves `z_2[8i+4]` at statistical distance 0.3333 from the target `T_{\hat{G}_{8192,58}}`, and leaves `check_reject_sample_z2` secret-dependent (`TVD(|(ec)_j|=0, 58) = 2.005 × 10^-4`). Both embedded BiT-256 copies gave bit-identical sampler outputs over 32,000 blocks (`max|y_2[8i+4]| = 4064`, `0/32,000 ≥ 4096`, `32,000/32,000` modular overlap vs `510/32,000` on lanes 2–3; a contiguous 13-bit control reached `8136` with `7,983 ≥ 4096` and `513/32,000` overlap). Over 500 completed, agreeing handshakes of unmodified reference `CreTAKE-K2S-PLAC256-BiT256`, unpacking the responder's signature from wire message `m2` gave `P(h ≠ 0) = 0.2561`, `P(|h| ≥ 2) = 0.00716` and `E[h^2] = 0.2777` on lane 4 vs `0.4863`, `0.03679` and `0.6211` on the other seven lanes. No new AKE key recovery beyond `kex-03-9` and `kex-03-19` is demonstrated.

Fix: Unpack all eight 13-bit lanes contiguously at bit offsets `13k` (`k = 0..7`) in both embedded `BiT-256/sample.c` copies (updating `a1..a4`, `b1..b4`, inline `unpack13_shuf`, lane shifts, and lane 4's mask to `0x1FFF`), and regenerate affected KATs.

### Reproducing

```sh
sh kex-03/reproduce_bit256_triangular13.sh
```

The script checks both embedded BiT-256 copies and all twelve BiT-256 instance headers by source, tests `poly_sample_triangular_13bit` in both embedded trees against a contiguous control, and runs 500 full handshakes of unmodified reference `CreTAKE-K2S-PLAC256-BiT256` to verify the lane-4 hint distortion directly on wire `m2` signatures. About 8 seconds.

## kex-03-25: Optimized embedded PolarLAC-512 uses Psi_{9/64} and threshold 1521, dropping classical security below 512 bits

Severity: Critical
Status: Lead
Layer: Implementation
Affected: Optimized_Implementation CreTAKE-K2K-PLAC512, CreTAKE-K2S-PLAC512-BiT512, CreTAKE-S2K-BiT512-PLAC512 and CreTAKE-S2S-BiT512-ePLAC512; Reference_Implementation, CreTAKE-K2K-PLAC512Star, the 128- and 256-bit instances, and standalone PolarLAC (kem-30) are not affected
Discovery: Moderate
Exploitation: Under PolarLAC Table 3's own lattice-estimator sparse-secret dual-hybrid call (EspJouKha20, N=2048, q=257), replacing Psi_{11/64} with Psi_{9/64} drops classical key recovery from 2^512.1 (ADPS16 core-SVP) and 2^527.3 (MATZOV refined BKZ) to 2^475.9 and 2^490.6 (2^488.5 and 2^510.5 even under the estimator's m=2048 single-PK cap, with memory 2^422.6–2^463.2), below the 512-bit NGCC classical target; quantum estimates (2^450.5–2^466.8) remain above 256 bits; no lattice reduction was executed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; `llr_table` extension by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; concrete lattice-estimator cost, full KEX handshake verification, and `llr_table` causal-control checks by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #356](https://github.com/ngcc-dev/ngcc-harness/issues/356)
Follow-up source: [GitHub issue #364](https://github.com/ngcc-dev/ngcc-harness/issues/364)

CreTAKE instantiates its four non-Star 512-bit PolarLAC instances (`CreTAKE-K2K-PLAC512`, `CreTAKE-K2S-PLAC512-BiT512`, `CreTAKE-S2K-BiT512-PLAC512` and `CreTAKE-S2S-BiT512-ePLAC512`) from the PolarLAC-512 parameter set (§3.2.1 physical p. 12, §3.2.3 and Table 1 pp. 15–16, §5.2 Table 2 p. 27), and §6.1 (p. 29) states that the portable ISO C reference implementation and the AVX2-optimized implementation follow the same protocol specifications, interfaces, message formats and parameter sets. PolarLAC-512 is specified with `k = 2, n = 1024, q = 257`, ternary secret/error distribution `Psi_{11/64}` (`{-1: 11/128, 0: 106/128, +1: 11/128}`, variance `11/64 = 0.171875`, PolarLAC spec Def. 3 physical p. 6 and §5.5 Table 3 p. 22), spectral bound `T_0 = 43` (`RL_KEM_T = 43^2 = 1849`, §5.4 Table 2 p. 21), and `sk = 6,276` bytes (`4096 + 2116 + 64`, CreTAKE Table 2 p. 27 and PolarLAC Table 3 p. 22).

In `Optimized_Implementation`, all four affected instances include `Common/primitives/kem/POLARLAC-512` (`primitive_interfaces.h:16–18`, `:16–17` in S2S). That embedded copy is an earlier `"POLARLAC-512Light"` snapshot rather than the specified PolarLAC-512 parameter set:

- **Reduced secret/noise distribution `Psi_{9/64}`.** `Optimized_Implementation/Common/primitives/kem/POLARLAC-512/sample.c:72–92` implements `sample_ternary_9_128_avx2` (`nine = _mm256_set1_epi16(9)`, `high = _mm256_set1_epi16(118)`), mapping 7-bit draws `[0..8] → −1`, `[9..118] → 0`, `[119..127] → +1`, i.e., `{-1: 9/128, 0: 110/128, +1: 9/128}` (`Psi_{9/64}`, variance `9/64 = 0.140625`, expected weight `288/2048` instead of `352/2048`). Both the SHAKE path (`sample.c:166`) and the active CreTAKE SM3/pseudoXOF path (`sample.c:228`) call `sample_ternary_9_128_avx2`, and the file header still identifies `"optimized POLARLAC-Light"` (`sample.c:5`; likewise `"POLARLAC-512Light"` in `params.h:5`, `poly.c:5`, `KEM_AlgorithmInstance.c:16`).
- **Reduced spectral threshold and shortened FO rejection seed.** `params.h:18` sets `#define RL_KEM_T 1521` (`39^2`, passed to `fft_within_bound_int16` at `pke.c:23`) instead of `1849` (`43^2`). Additionally, `params.h:46–47` hard-codes `#define KEM_REJECT_SEED_BYTES 32` instead of `PKE_MESSAGE_BYTES` (`64`), shortening `KEM_SK_BYTES` from `6,276` to `6,244` bytes (a 32-byte discrepancy from CreTAKE Table 2 and Reference; the same `32`-byte constant also appears in the other `Optimized_Implementation` `POLARLAC-*` headers).
- **Controls and relation to `kex-03-6`.** `Reference_Implementation/Common/primitives/kem/POLARLAC-512` uses `Psi_{11/64}`, `RL_KEM_T = 1849`, and `KEM_REJECT_SEED_BYTES = PKE_MESSAGE_BYTES` (`64`, `sk = 6,276`); its code matches standalone `kem-30` Reference (`x86/POLARLAC-512`) apart from the line-5 file-description comment, and standalone `kem-30` Optimized (`x86` and `ARM`) likewise uses `Psi_{11/64}` (`sample_ternary_11_128_avx2`), `RL_KEM_T = 1849`, and `KEM_REJECT_SEED_BYTES = 64`. Negative controls `POLARLAC-128` (`Psi_{3/8}`, `900`), `POLARLAC-256` (`Psi_{1/4}`, `1296`) and `POLARLAC-512-Star` (`Psi_{3/8}`, `4096`) in `kex-03` Optimized all match their specified distributions and thresholds. Beyond the cross-tree KAT mismatch noted in `kex-03-6`, `kex-03` Optimized `POLARLAC-512` therefore differs from **both** `kex-03` Reference and standalone `kem-30` Optimized.
- **Empirical PKE, KEX and noise verification.** Exhaustive testing of `sample_ternary_9_128_avx2` over all 128 7-bit inputs confirms exact `[0..8] → −1`, `[9..118] → 0`, `[119..127] → +1` (variance `0.140625`). Over 100 `PKE_KeyGen` keys (recovering `s` via `mq_poly_intt`), Opt gave mean weight `288.19/2048` (`var = 0.140718`) vs Ref `351.21/2048` (`var = 0.171489`). Over 20 completed, agreeing handshakes per instance, all four affected Opt 512 instances executed the `Psi_{9/64}` sampler (`T = 1521`, `KEM_SK_BYTES = 6244`, empirical mean weight `287.64–288.53/2048`, `var = 0.1404–0.1409`), while their four Reference counterparts ran `Psi_{11/64}` (`T = 1849`, `KEM_SK_BYTES = 6276`, `351.82–353.65/2048`, `var = 0.1718–0.1727`). Because `Psi_{9/64}` is sparser, total decryption noise variance drops by ~28% (`Var(h): 142.8`–`144.0 → 103.8`, empirical `143.9 → 103.9`), which under an independent-coordinate noise model lowers rather than raises the predicted DFR; while min-sum polar decoding (`polar.c`) is invariant to the `0.5×` global scale of `poly.c`'s `llr_table`, its peak-cusp shape mismatch independently causes decoder divergence (detailed below).

To measure the security impact under PolarLAC's own methodology (§7.2 physical pp. 34–35, raising `max_beta` to `3000` in Martin Albrecht's `lattice-estimator` commit `53da598`), we first calibrated against all five rows of PolarLAC Table 3 (`20/20` entries reproduced to `0.00` bits at 1-decimal rounding: `LWE.dual_hybrid` MATZOV FFT reproduces `Light`, `128`, `256` and `512*`, while sparse-secret `lwe_dual.dual_hybrid` `EspJouKha20` with `Xs = ND.SparseTernary(h, h, N)`, `Xe = ND.DiscreteGaussian(sqrt(var))`, `m = k·n + l_v = 3072` reproduces `PolarLAC-512` at `512.05 / 482.45 / 527.29 / 499.30` → `512.1 / 482.5 / 527.3 / 499.3`):

| Attack (`N = 2048, q = 257`) | `m` | `Psi_{11/64}` C / Q (ADPS16) | `Psi_{11/64}` C / Q (MATZOV) | `Psi_{9/64}` C / Q (ADPS16) | `Psi_{9/64}` C / Q (MATZOV) | `Psi_{9/64}` mem (C) |
| --- | --- | --- | --- | --- | --- | --- |
| `EspJouKha20` (`lwe_dual.dual_hybrid`) | 3072 | `512.1 / 482.5` | `527.3 / 499.3` | **`475.9`** `/ 450.5` | **`490.6`** `/ 466.8` | `2^422.6` / `2^435.7` |
| `EspJouKha20` (`lwe_dual.dual_hybrid`) | 2048 | `535.6 / 507.6` | `595.4 / 570.5` | **`488.5`** `/ 465.0` | **`510.5`** `/ 487.9` | `2^446.6` / `2^463.2` |
| `MATZOV-FFT` (`LWE.dual_hybrid`) | 3072 | `525.1 / 484.5` | `537.7 / 499.8` | **`511.78`** `/ 472.3` | `524.34 / 487.8` | — |
| `primal_usvp` | 3072 / 2048 | `578.5 / 525.0` | `586.4 / 536.2` | `561.8 / 509.9` | `570.4 / 521.8` | — |
| `primal_bdd` | 3072 / 2048 | `579.3 / 525.8` | `580.3 / 530.0` | `562.6 / 510.7` | `564.3 / 515.7` | — |

In `EspJouKha20`, classical key recovery drops by `36.1` bits (ADPS16: `512.1 → 475.9`, `beta = 1453, zeta = 718, h1 = 45`) and `36.7` bits (MATZOV: `527.3 → 490.6`, `beta = 1450, zeta = 743, h1 = 47`) at `m = 3072`, and remains below 512 bits even under a strict single-public-key sample cap `m = 2048` (`488.5` ADPS16, `510.5` MATZOV). Even `LWE.dual_hybrid` (MATZOV FFT) drops below 512 bits under ADPS16 (`511.78`). Moreover, modeling the actual i.i.d. ternary `Psi_{9/64}` secret as fixed-weight `SparseTernary` (Hypergeometric) is conservative: at the ADPS16 optimum `(zeta = 718, h1 = 45)`, the Binomial tail probability of drawing `h1 = 45` nonzeros in `zeta` coordinates is `+12.88` bits larger than the Hypergeometric split probability (`-35.86` vs `-48.74` in `log_2`), so the estimator overstates the repetition count required for an i.i.d. `Psi_{9/64}` key. Quantum estimates (`2^450.5–2^466.8`) remain well above the 256-bit quantum target. As in `kex-03-20`, these are asymptotic/concrete lattice-estimator costs at block sizes near 1450 rather than an executed attack, so the finding is recorded as a Lead.

Extended on 2026-12-22: `Optimized_Implementation/Common/primitives/kem/POLARLAC-512/poly.c:18` (lookup `:548`) is code-identical to standalone `kem-30`'s `Optimized_Implementation/x86/POLARLAC-512/poly.c` (differing only in the line-5 `"POLARLAC-512Light"` comment) and ships the same wrong `llr_table` (`256/257` entries mismatched, only index `128 = 0` matches; wrapped-Gaussian `σ = 18.4281`, peak `2^52 − 20 = 4503599627370476` vs Reference `:25/:369` `σ = 13.3800`, peak `2^53 − 9 = 9007199254740983`, fit relative error `≤ 2.22 × 10^-16`), linked into all four affected Optimized 512-bit CreTAKE instances (`CreTAKE-K2K-PLAC512`, `CreTAKE-K2S-PLAC512-BiT512`, `CreTAKE-S2K-BiT512-PLAC512`, and `CreTAKE-S2S-BiT512-ePLAC512`). All four Reference and the other three Optimized `POLARLAC-{128,256,512-Star}` `poly.c` files (and all eight `polar.c` arrays) match Reference identically (`0` diffs). Independent of `Psi_{9/64}` and `kex-03-6`, the `1.31%` peak-cusp flattening near `c = ±64` causes live divergence on identical inputs in `PKE_Decrypt` (`141/1,000` uniform `[-125, 125]` vectors with `sk = 0, c1 = 0`) and `CreTAKE-K2K-PLAC512` `twopke_dec` (`114/1,000` uniform `[-125, 125]`, `144/10,000` at `σ = 35` Gaussian with `sk1 = sk2 = 0, c1 = c2 = 0`), dropping to `0` across every check when only `llr_table` is replaced (`Patched-Opt`). An independent-coordinate discrete density-evolution model predicts a DFR shift below `0.001` bits (without establishing the real joint-distribution failure rate), so this table defect on its own is `Low / Confirmed` (mirroring `kem-30-6`) and does not change `kex-03-25`'s `Critical / Lead` rating from `Psi_{9/64}`.

Fix: Replace `Optimized_Implementation/Common/primitives/kem/POLARLAC-512/{sample.c,params.h,poly.c}` with the specified `Psi_{11/64}` sampler (`sample_ternary_11_128_avx2`), `RL_KEM_T = 1849`, `KEM_REJECT_SEED_BYTES = PKE_MESSAGE_BYTES` (`64`), and the Reference `llr_table`, matching `Reference_Implementation` (and standalone `kem-30` once `kem-30-6` is fixed), and regenerate the optimized KATs for the four affected instances.

### Reproducing

```sh
sh kex-03/reproduce_opt_polarlac512_psi9.sh
```

The script verifies the source lines across `kex-03` Optimized, Reference, negative controls and standalone `kem-30` (when present), audits all eight `kex-03` `POLARLAC-*` `poly.c` `llr_table`s (`256/257` diff on Opt `POLARLAC-512`, `0` on the other seven), runs an exhaustive 128-entry LUT test on `sample_ternary_9_128_avx2`, compares Opt vs Ref `PKE_KeyGen` weights and `KEM_SK_BYTES`, runs 20 agreeing handshakes on all four affected Optimized 512 instances and a Reference control, checks differential `PKE_Decrypt` and `CreTAKE-K2K-PLAC512` `twopke_dec` divergence against a `Patched-Opt` (`llr_table`-only) causal control, and verifies the variance, noise-drop and Binomial-vs-Hypergeometric arithmetic; by default it prints the recorded calibrated `lattice-estimator` (`53da598`) figures from the offline Sage run without invoking Sage (about 6 seconds). Set `NGCC_RUN_ESTIMATOR=1` with `LATTICE_ESTIMATOR_PATH` and a Sage Python to recompute `EspJouKha20` live.

## kex-03-26: Unchecked input lengths cause stack-buffer-overflow writes in three optimized ZEN KEX responders

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Optimized_Implementation CreTAKE-K2K-ZEN128 (`pka_len_bytes`), CreTAKE-K2S-ZEN128-BiT128 (`m1_len_bytes`), and CreTAKE-K2S-ZEN256-BiT256 (`m1_len_bytes`); the other 47 Reference and Optimized `KEX_AlgorithmInstance.c` files are not affected by this unchecked stack write
Discovery: Trivial
Exploitation: Deterministic attacker-controlled stack-buffer-overflow WRITE in `kex_generate_pass2_msg_b` via oversized `pka_len_bytes` or unauthenticated `m1_len_bytes`; at shipped `-O3` without ASan, unfortified GCC silently overwrites adjacent stack `pkb` (`rc=1`, `m2_same=1`, `stb_same=0` even with `-fstack-protector-strong`) and smashes the stack canary at `+8192`/`+16384`, while default Clang emits unprotected `memcpy@plt` crashing with `SIGSEGV` at `+8192`; no end-to-end RCE exploit constructed
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #430](https://github.com/ngcc-dev/ngcc-harness/issues/430)

Auditing all 50 `KEX_AlgorithmInstance.c` files (25 Reference and 25 Optimized) shows that **exactly 3** Optimized ZEN files copy caller-supplied `pka_len_bytes` or `m1_len_bytes` into fixed-size stack arrays inside `kex_generate_pass2_msg_b` with no upper-bound check:

- `Optimized_Implementation/CreTAKE128/CreTAKE-K2K-ZEN128/KEX_AlgorithmInstance.c:180,191`: declares `ALIGN32 unsigned char pk_a[PAD32(PKI_LEN)] = {0};` (`PKI_LEN = 615`, `PAD32(615) = 640` bytes) and executes `memcpy(pk_a, pka, pka_len_bytes);` (`:191`). Furthermore, `twokem_enc` at `:195` returns `-2` when `pka_len_bytes != 615`, which `kex_generate_pass2_msg_b` ignores, returning `1` with zeroed `k_i` and `ct_a`.
- `Optimized_Implementation/CreTAKE128/CreTAKE-K2S-ZEN128-BiT128/KEX_AlgorithmInstance.c:127,135`: declares `unsigned char tpk[TPK_LEN];` (`TPK_LEN = 615` bytes) and executes `memcpy(pkb, skb, PKR_LEN);` (`:134`) immediately followed by `memcpy(tpk, m1, m1_len_bytes);` (`:135`).
- `Optimized_Implementation/CreTAKE256/CreTAKE-K2S-ZEN256-BiT256/KEX_AlgorithmInstance.c:127,135`: declares `unsigned char tpk[TPK_LEN];` (`TPK_LEN = 1229` bytes) and executes `memcpy(pkb, skb, PKR_LEN);` (`:134`) immediately followed by `memcpy(tpk, m1, m1_len_bytes);` (`:135`).

All 47 other `KEX_AlgorithmInstance.c` files avoid this write overflow: the other 10 K2S files (6 Reference plus Optimized `K2S-PLAC{128,256,512}` and `K2S-ZEN512`) heap-allocate `tpk = calloc(m1_len_bytes, 1)`, Reference `K2K-ZEN*` and Optimized `K2K-ZEN256` pass `pka` directly, Optimized `K2K-ZEN512` copies fixed `PKI_LEN` (`:175`), and all 50 `kex_derive_ss_b` implementations validate `if (stb_len_bytes != K_LEN) return -1;` before copying.

Under AddressSanitizer (passing validly allocated 32-byte-aligned source buffers so only the stack destination overflows; compiling `ZEN_128/poly.c` without ASan only in the two `ZEN_128` builds so `kex-03-13` does not mask healthy controls, and full ASan on all C files in `K2S-ZEN256-BiT256`), healthy exact-length (`+0`) calls succeed cleanly on all three instances (`rc = 1`, `m2_same = 1`, `stb_same = 1`, zero ASan errors). Increasing the length by `+64` triggers stack WRITE overflows on all three: `WRITE of size 679` overflowing `'pk_a'` (`:180`) at `KEX_AlgorithmInstance.c:191` in `CreTAKE-K2K-ZEN128`, `WRITE of size 679` overflowing `'tpk'` (`:127`) at `:135` in `CreTAKE-K2S-ZEN128-BiT128`, and `WRITE of size 1293` overflowing `'tpk'` (`:127`) at `:135` in `CreTAKE-K2S-ZEN256-BiT256`. The Reference `CreTAKE-K2S-ZEN128-BiT128` control at `+64` under full ASan runs cleanly (`rc = 1`, `m2_same = 1`, `stb_same = 1`).

At the shipped Makefile flags without ASan (`-O3 -march=x86-64 -mavx2 -mtune=native -fomit-frame-pointer -std=c99`), impact extends beyond process termination even under stack canaries:

- **Ubuntu default GCC 15.2** (implicit `-D_FORTIFY_SOURCE=3` emitting `__memcpy_chk`) aborts (`rc = 134`) on oversized lengths across all three instances.
- **Unfortified GCC 15.2** (`-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0`, with `-fstack-protector-strong` active): in both `K2S-ZEN128-BiT128` (`+64` to `+4096`) and `K2S-ZEN256-BiT256` (`+64` to `+8192`), `memcpy(tpk, m1, m1_len_bytes)` silently overwrites neighboring stack variable `pkb` (placed above `tpk` below the stack canary), returning `rc = 1` with identical wire reply (`m2_same = 1`) and an attacker-corrupted responder session key (`stb_same = 0`) without crashing or tripping the canary; at `+8192` (`ZEN128`) and `+16384` (`ZEN256`) it smashes the stack canary (`rc = 134`, `SIGABRT`; or crashes at `ret` with `SIGSEGV` without a stack protector). `K2K-ZEN128` returns `rc = 1`, `m2_same = 0`, `stb_same = 0` at `+64` and smashes the canary at `+8192`.
- **Default `/usr/bin/clang` (`21.1.8`)** at exact shipped `-O3` flags (no `-U_FORTIFY_SOURCE` needed) on `K2S-ZEN128-BiT128` emits unprotected `memcpy@plt` with no stack canary, silently overflowing at smaller sizes and crashing with `SIGSEGV` (`rc = 139`) at `+8192`.

In `K2S-ZEN128-BiT128` and `K2S-ZEN256-BiT256`, `m1` and `m1_len_bytes` arrive directly from an unauthenticated initiator before any signature or key verification, making this a pre-authentication attacker-controlled stack write with demonstrated in-frame cryptographic-state corruption and unprotected return-frame overwrite, hence High. This is distinct from `kex-03-5` (discarded lengths causing OOB reads on truncated messages) and `kex-03-13` (fixed 16-byte `ZEN_128` packing overruns and alignment faults; here all buffers are 32-byte aligned, healthy controls succeed, and `ZEN_256` triggers the overflow inside `KEX_AlgorithmInstance.c` before any ZEN packing runs).

Fix: Reject mismatched lengths before any `memcpy`—require `pka_len_bytes == PKI_LEN` (and check `twokem_enc`'s return code) in `CreTAKE-K2K-ZEN128`, and require `m1_len_bytes == TPK_LEN` in `CreTAKE-K2S-ZEN128-BiT128` and `CreTAKE-K2S-ZEN256-BiT256`, returning `-1` on mismatch.

### Reproducing

```sh
sh kex-03/reproduce_opt_zen_stack_overflow.sh
```

The script audits all 50 `KEX_AlgorithmInstance.c` files, confirms ASan stack-buffer-overflow WRITEs on all three affected Optimized ZEN instances against healthy `+0` and Reference `+64` controls, and verifies both silent `pkb` corruption (`rc=1`, `m2_same=1`, `stb_same=0` under unfortified GCC `-O3 -fstack-protector-strong`) and canary/`SIGSEGV` crashes under GCC and `/usr/bin/clang` shipped `-O3` builds. About 12 seconds.

## kex-03-27: All twelve CreTAKE-S2S initiators invoke CPA-only decryption before signature verification

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 12 `CreTAKE-S2S-*` `KEX_AlgorithmInstance.c` files (6 Reference and 6 Optimized across `ePLAC` and `eZEN` at 128-, 256- and 512-bit levels); all 12 `CreTAKE-K2S-*` files verify before decrypting
Discovery: Trivial
Exploitation: Unauthenticated forged `m2` reaches secret-dependent CPA-only decoders in both `ePLAC` (`Decode_m`, `poly.c:327/332`) and `eZEN` (`SimpleDecoding` `t2[idx]`, `pke.c:186`) prior to `sig_verify`, leaving `sta` unzeroed on `rc = -1`; no black-box IND-CCA/IND-AA oracle, measured side-channel trace, or long-term key recovery is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) in `kex-03/pseudocode.md` (2026-09-21); independently reported with runtime verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #406](https://github.com/ngcc-dev/ngcc-harness/issues/406)

`kex-03-spec.pdf` §3.1.4 Figure 4 (`CreTAKE-S2S`, physical p. 11 / printed p. 10) specifies `Der_init` as regenerating `(\tilde{sk}, \tilde{pk}) := wGen(G(sk_i, \tilde{r}))` (line 2), verifying `if Ver(pk_j, \tilde{pk} || \tilde{c}, \sigma_j) = 0: return \perp` (lines 3–4), and only then invoking `\tilde{k} = wDecaps(\tilde{sk}, \tilde{c})` (line 5). §5.1.4 Theorem 4 (physical p. 26 / printed p. 25) proves black-box IND-AA assuming `wKEM` is IND-CPA and `SIG` is EUF-CMA.

Auditing all 24 `CreTAKE-S2S-*` and `CreTAKE-K2S-*` `KEX_AlgorithmInstance.c` files shows that **12/12 `CreTAKE-S2S-*`** files invert Figure 4 by calling CPA-only `PKE_Decrypt` or `pke_dec` on attacker-controlled `ct_tilde` **before** calling `sig_verify`, and only call `secure_bzero(sta, ...)` after `sig_verify == 0`:

- All 6 `CreTAKE-S2S-BiT*-ePLAC*` (Reference and Optimized, 128/256/512): `PKE_Decrypt` at line `196`, `sig_verify` at line `200`, `secure_bzero(sta, ...)` at line `207`.
- Reference `CreTAKE-S2S-BiT{128,256,512}-eZEN*` and Optimized `CreTAKE-S2S-BiT{256,512}-eZEN*` (5 files): `pke_dec` at line `189`, `sig_verify` at line `193`, `secure_bzero(sta, ...)` at line `200`.
- `Optimized_Implementation/CreTAKE128/CreTAKE-S2S-BiT128-eZEN128/KEX_AlgorithmInstance.c`: `pke_dec` at line `195`, `sig_verify` at line `199`, `secure_bzero(sta, ...)` at line `206`.
- All **12/12 `CreTAKE-K2S-*`** controls call `sig_verify` before `PKE_Decrypt` / `pke_dec`.

Instrumenting `PKE_Decrypt`/`pke_dec` and `sig_verify` via `-Wl,--wrap` and passing a forged `m2` (corrupted `ct_tilde` and corrupted `sig`) into two consecutive `kex_derive_ss_a` calls confirms `rc1 = -1, rc2 = -1, dec_seq = 1, ver_seq = 2, dec_cnt = 2, sta_preserved = 1, ssa_untouched = 1` on Reference `S2S-BiT128-ePLAC128`, Optimized `S2S-BiT128-ePLAC128`, and Reference `S2S-BiT128-eZEN128`. By contrast, Reference `K2S-PLAC128-BiT128` and `K2S-ZEN128-BiT128` controls report `dec_seq = 0, ver_seq = 1, dec_cnt = 0` (decryption is never reached).

Running under Valgrind Memcheck with the initiator's ephemeral state `sta` marked undefined (`VALGRIND_MAKE_MEM_UNDEFINED`) on a forged `m2` confirms that unauthenticated ciphertexts reach secret-dependent CPA decoders in **both** primitive families before `sig_verify` returns `-1`:

- Reference `S2S-BiT128-ePLAC128`: reports secret-dependent `Conditional jump or move depends on uninitialised value(s)` inside `Decode_m (poly.c:327)` (followed by the `:332` `llr_table` lookup) via `PKE_Decrypt (pke.c:233) <- kex_derive_ss_a (KEX_AlgorithmInstance.c:196)`.
- Reference `S2S-BiT128-eZEN128`: reports secret-dependent `Use of uninitialised value of size 8` inside `pke_dec (pke.c:186)` (`t2[idx] = t1[i] & 1` in ZEN `SimpleDecoding`) via `kex_derive_ss_a (KEX_AlgorithmInstance.c:189)`.
- Reference `K2S-PLAC128-BiT128` and `K2S-ZEN128-BiT128` controls: report zero decryption Memcheck events on forged `m2`. (`PKE_KeyGen` / `pke_keygen_derand` executes before `sig_verify` even in Figure 4 line 2, so keygen taint events are inherent to Figure 4 rather than caused by this inversion.)

Both `PKE_Decrypt` and `pke_dec` return `void`, write only to local stack `k_tilde`, and leave `ssa` and `*ssa_len_bytes` unmodified when `sig_verify` fails (`return -1`), so there is no black-box IND-CCA / decryption-failure oracle, no contradiction of Theorem 4's black-box IND-AA claim, and no exposure of the long-term BiT signing key (`tsk` is ephemeral, and `PKE_Decrypt` does not invoke `sample_screened_poly` from `kex-03-21`). However, because `sta` is left unzeroed on `return -1`, a caller that retries `kex_derive_ss_a` after rejection lets an unauthenticated peer feed repeated chosen ciphertexts into the secret-dependent CPA decoder under the same `tsk`; in Optimized `S2S-BiT128-eZEN128`, `pke_dec` also runs `kex-03-13`'s 16-byte stack overrun prior to `sig_verify`. Previously noted qualitatively in `kex-03/pseudocode.md` discrepancy #3 and distinct from `kex-03-22` (which covers PolarLAC's `llr_table` cache lookup itself).

Fix: Move `sig_verify` ahead of `PKE_Decrypt` / `pke_dec` in all 12 `CreTAKE-S2S-*` `KEX_AlgorithmInstance.c` files (matching Figure 4 and `CreTAKE-K2S`), and zeroize ephemeral key material (`tsk`, `k_tilde`, and `sta` on abort) before returning.

### Reproducing

```sh
sh kex-03/reproduce_s2s_decrypt_before_verify.sh
```

The script audits all 12 S2S and 12 K2S `KEX_AlgorithmInstance.c` files, runs `--wrap` call-order and `sta`-persistence checks on forged `m2` across Reference/Optimized S2S and Reference K2S controls, and (when Valgrind and `<valgrind/memcheck.h>` are installed) verifies pre-authentication secret-dependent Memcheck reports in both `ePLAC` (`Decode_m`, `poly.c:327`) and `eZEN` (`pke_dec`, `pke.c:186`) with clean K2S controls. About 7 seconds.

## kex-03-28: Optimized embedded PolarLAC headers hardcode a 32-byte FO rejection seed, breaking SK length interop and halving 512-bit rejection seeds

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 4 `Optimized_Implementation` embedded PolarLAC `params.h` headers (`POLARLAC-128`, `-256`, `-512`, `-512-Star`), shifting SK sizes across 7 Optimized CreTAKE instances (`K2K-PLAC128`, `K2S-PLAC128-BiT128`, `S2K-BiT128-PLAC128`, `K2K-PLAC512`, `K2S-PLAC512-BiT512`, `S2K-BiT512-PLAC512`, `K2K-PLAC512Star`) and shrinking `twokem.c`'s `buf_rej` in both `K2K-PLAC512` and `K2K-PLAC512Star`; `POLARLAC-256` (`PKE_MESSAGE_BYTES = 32`), all 4 Reference embedded headers, and all 20 standalone `kem-30` headers are unaffected
Discovery: Trivial
Exploitation: Cross-tree `kem_dec` rejects Reference/Optimized secret keys with `-3` at 128, 512, and 512-Star (`+16`, `-32`, and `-32` B SK drift), and 512-bit FO implicit-rejection seeds `z` are halved from 512 to 256 bits (offline recovery in `2^256` classical hash calls reduces `FO^not_perp` to `FO^perp` without breaking IND-CCA2 or IND-AA)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #455](https://github.com/ngcc-dev/ngcc-harness/issues/455)

`kex-03-spec.pdf` §5.2 Table 2 (*"Parameter Sets of PolarLAC"*, physical p. 27 / printed p. 26) specifies PolarLAC CCA secret-key sizes of `1570`, `3140`, `6276`, and `6682` bytes for `128`, `256`, `512`, and `512*` (`PKE_SECRET_KEY_BYTES + PKE_PUBLIC_KEY_BYTES + PKE_MESSAGE_BYTES`). Auditing all 28 PolarLAC `params.h` headers across `kex-03` (4 Reference + 4 Optimized) and standalone `kem-30` (20 headers across Reference x86, Optimized x86, and ARM `SM3`/`SHAKE`) shows that all 20 standalone `kem-30` headers and all 4 `kex-03` Reference headers define `#define KEM_REJECT_SEED_BYTES PKE_MESSAGE_BYTES`, whereas all 4 `kex-03` Optimized embedded headers hardcode `#define KEM_REJECT_SEED_BYTES 32`:

- `Optimized_Implementation/Common/primitives/kem/POLARLAC-128/params.h:47` (`MESSAGE_LEN_BYTES = 16`, SK `1586` vs `1570`, `+16` B);
- `Optimized_Implementation/Common/primitives/kem/POLARLAC-256/params.h:46` (`MESSAGE_LEN_BYTES = 32`, SK `3140 == 3140`, `0` B control);
- `Optimized_Implementation/Common/primitives/kem/POLARLAC-512/params.h:46` (`MESSAGE_LEN_BYTES = 64`, SK `6244` vs `6276`, `-32` B);
- `Optimized_Implementation/Common/primitives/kem/POLARLAC-512-Star/params.h:45` (`MESSAGE_LEN_BYTES = 64`, SK `6650` vs `6682`, `-32` B).

(All 8 `kex-03` `POLARLAC-*/KEM_AlgorithmInstance.h` headers—Ref `:43–44`, Opt `:46–47`—also retain stale `"32-byte reject seed"` docstring text.)

Because `KEM_AlgorithmInstance.c` uses `KEM_REJECT_SEED_BYTES` in `derive_reject_key` (`:80`), draws `KEM_REJECT_SEED_BYTES * 8ULL` bits in `kem_keygen` (`:133`), and enforces `if (sk_len_bytes != kem_get_sk_len_bytes() || ...) return -3;` in `kem_dec` (`:191`), the hardcoded `32` shifts `SKI_LEN` and/or `SKR_LEN` across **7 Optimized CreTAKE instances** (`K2K-PLAC128`, `K2S-PLAC128-BiT128`, `S2K-BiT128-PLAC128` by `+16` B; `K2K-PLAC512`, `K2S-PLAC512-BiT512`, `S2K-BiT512-PLAC512`, and `K2K-PLAC512Star` by `-32` B; the `S2S` instances use BiT keys and CPA PKE only). It also shrinks `twokem.c`'s `buf_rej` in **both** 512-bit K2K Optimized instances: `K2K-PLAC512/twokem.c:131,162–164` (`5152` vs Ref `5184` B) and `K2K-PLAC512Star/twokem.c:132,163–165` (`5972` vs Ref `6004` B).

Loading compiled Reference and Optimized shared libraries for all four embedded PolarLAC sets via `dlopen` confirms `self = 1/1` across all four families, `opt_dec(ref_sk) = -3` and `ref_dec(opt_sk) = -3` for `128`, `512`, and `512-Star` (vs `0` on the `256` control), and that flipping `osk[osk_len - 1]` changes the implicit-rejection key on an invalid ciphertext (`opt_rej_tail_live = 1`) in all four sets, confirming exactly 32 bytes (256 bits) of `reject_seed` enter `derive_reject_key`. Full `CreTAKE-K2K-PLAC512Star` KEX builds likewise confirm `sk_len = 6650`, `buf_rej = 5972` in Optimized vs `sk_len = 6682`, `buf_rej = 6004` in Reference (`agree = 1` on both).

On the 512-bit sets (`POLARLAC-512` and `POLARLAC-512-Star`), delivered KEM/KEX outputs (`64`/`128` B), keygen seeds (`64` B), and encapsulation messages (`64` B) remain full 512-bit widths; only the implicit-rejection seed `z` is halved to 256 bits. Given one invalid-ciphertext decapsulation `H(z || c_0)`, offline search recovers `z` in `2^256` classical hash calls (`~2^128` Grover iterations plus oracle circuit cost). Crucially, recovering `z` does **not** break IND-CCA2 of PolarLAC or IND-AA / IND-StAA of CreTAKE: valid challenge ciphertexts are independent of `z`, so knowing `z` only distinguishes rejected ciphertexts, reducing implicit-rejection `FO^{\not\perp}` to explicit-rejection `FO^{\perp}`, which remains IND-CCA2 secure (and `kex-03-11` already breaks `twokem_dec`'s rejection-key contract in `O(1)` time on `K2K-PLAC512` and `K2K-PLAC512Star`). This is distinct from `kex-03-6` (shared-secret KAT mismatch across all 13 PolarLAC pairs) and `kex-03-11` (`pseudoXOF` truncation in `twokem.c`), and extends beyond `kex-03-25`'s passing note, which scoped its fix exclusively to `POLARLAC-512` and explicitly excluded `POLARLAC-128` and `POLARLAC-512-Star`.

Fix: Change `#define KEM_REJECT_SEED_BYTES 32` to `#define KEM_REJECT_SEED_BYTES PKE_MESSAGE_BYTES` in all four `Optimized_Implementation/Common/primitives/kem/POLARLAC-{128,256,512,512-Star}/params.h` headers, update the `"32-byte reject seed"` docstring in all eight `KEM_AlgorithmInstance.h` files, and regenerate affected KATs.

### Reproducing

```sh
sh kex-03/reproduce_opt_polarlac_reject_seed.sh
```

The script audits all 8 `kex-03` PolarLAC `params.h` headers (plus all 20 standalone `kem-30` headers when present), all 8 `KEM_AlgorithmInstance.h` docstrings, and all 13 PolarLAC CreTAKE pairs; builds shared libraries for all 4 Ref/Opt embedded PolarLAC KEMs to test cross-tree `kem_dec` (`-3` vs `0`) and live `reject_seed` tails via `dlopen`; and compares Ref vs Opt `CreTAKE-K2K-PLAC512Star` `sk_len` and `buf_rej`. About 3 seconds.

## kex-03-29: Reference PolarLAC-512-Star inverse NTT wraps int16_t on indices 0..7, breaking K2K-PLAC512Star cross-implementation agreement

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: `Reference_Implementation/Common/primitives/kem/POLARLAC-512-Star/ntt.c` and `CreTAKE-K2K-PLAC512Star` (`pke.c:82`, `twopke.c:41`); `Optimized_Implementation/Common/primitives/kem/POLARLAC-512-Star` dispatches to `INTT_AVX2_Lazy`, which does not wrap indices `0..7`
Discovery: Moderate
Exploitation: Deterministic `+114 mod 769` bias per `mq_poly_intt` call (`+228 mod 769` in `twopke_enc`/`twopke_dec`) causes `0/20` silent cross-implementation key disagreement (`rc_ok = 20/20`) between Reference `CreTAKE-K2K-PLAC512Star` and an exact-INTT peer (`20/20` self-agreement controls); injecting `±114` or `±228` on all 8 affected indices yields `0/1,000` `twopke_dec` failures across all 16 configurations (no self-session failure or DFR break)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #410](https://github.com/ngcc-dev/ngcc-harness/issues/410)

This is the CreTAKE counterpart of `kem-30-7` in CreTAKE's code-identical embedded Reference `POLARLAC-512-Star` copy (`Reference_Implementation/Common/primitives/kem/POLARLAC-512-Star/ntt.c`, differing from standalone `kem-30` only in its line-5 comment). `CreTAKE-K2K-PLAC512Star` (`kex-03-spec.pdf` §3.2.1, §3.2.3, Figure 8, Table 2 physical p. 27 / printed p. 26) instantiates `twopke` over exact ring arithmetic in $R_{769} = \mathbb{Z}_{769}[x]/(x^{1024} + 1)$ with claimed DFR $2^{-328}$ (§3.2.3) / $2^{-545}$ (Table 2).

In `Reference_Implementation/Common/primitives/kem/POLARLAC-512-Star/ntt.c:107–133`, `mq_poly_intt` accumulates 7 butterfly stages (`len = 8..512`, summing 128 canonical `[0, 768]` coefficients produced by `poly_accumulate_ntt_product`) in unreduced `int16_t` (`a[j] = (t + a[j + len]);` at `:119`) before final Montgomery scaling `a[j] = fqmul(a[j], fn[127]);` (`fn[127] = 655`, `:18,130`). Because the mean 128-term sum is `49,152 > 32,767`, indices `0..7` wrap modulo `2^16` on virtually every honest call (exact probability of zero wrap per index `2^-35.81`), subtracting $2^{16} = R$ and adding $(-R \cdot 655 \cdot R^{-1}) \equiv -655 \equiv +114 \pmod{769}$ (`+228 mod 769` on all-`768`, sum `98,304`). In `CreTAKE-K2K-PLAC512Star/twopke.c:41`, `twopke_enc` calls `PKE_Encrypt` twice (`:75–76`), injecting `+114 + 114 = +228 mod 769` into `c3[0..7]`, and `twopke_dec` calls `poly_intt_to_coeff` twice (`:121,128`), subtracting `228 mod 769`, so the bias cancels in `ref<->ref` sessions. `Optimized_Implementation/Common/primitives/kem/POLARLAC-512-Star/ntt.c:41–51` dispatches `mq_poly_intt` to `INTT_AVX2_Lazy`, which reduces intermediate sums and does not wrap `0..7`.

Unit checks on `mq_poly_intt` verify exact `0 / +114 / +228 mod 769` boundary shifts at sums `32767 / 32768..98303 / 98304` and `1600/1600` `+114 mod 769` diffs on indices `0..7` (`0` diffs on `8..1023`) across 200 random canonical vectors. In a 20-trial `CreTAKE-K2K-PLAC512Star` handshake matrix (`--wrap=mq_poly_intt`, shipped `-std=c99 -O2 -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0`), `ref<->ref` and `exact<->exact` each agree `20/20` (`rc_ok = 20/20`), whereas `ref<->exact` and `exact<->ref` agree `0/20` while every KEX call still returns success (`rc_ok = 20/20`, silent disagreement). Optimized `CreTAKE-K2K-PLAC512Star` self-interop agrees `20/20` (`rc_ok = 20/20`, `sk_l = 6650`, see `kex-03-28`).

To test whether a rare single-side non-wrap can cause an honest self-session failure (in contrast to `kex-03-14` and `kex-03-15`, both Medium), we injected `delta ∈ {+114, -114, +228, -228} mod 769` simultaneously into `k ∈ {1, 2, 4, 8}` indices of `0..7` inside `twopke_dec` (`--wrap=Decode_m`) over `1,000` honest `twopke` ciphertexts per configuration (`16,000` decodings total). Every configuration yielded **`0/1,000` decoding failures**: the `[1024, 512]` polar code absorbs the bias completely, leaving no self-session failure, no DFR-target break, and no secret-dependent reaction. Distinct from `kex-03-6` (which recorded cross-tree KAT mismatches across all 13 PolarLAC pairs without isolating a Reference arithmetic defect).

Fix: Accumulate butterfly sums in `int32_t` or reduce `a[j]` modulo `RL_KEM_Q = 769` before `int16_t` overflow in `Reference_Implementation/Common/primitives/kem/POLARLAC-512-Star/ntt.c:119`, and regenerate `CreTAKE-K2K-PLAC512Star` KATs to match exact $R_{769}$ arithmetic.

### Reproducing

```sh
sh kex-03/reproduce_k2k_plac512star_intt_wrap.sh
```

The script checks the cited `ntt.c` and `twopke.c` lines, verifies `mq_poly_intt` boundary and 200-vector `+114 mod 769` wrap diffs, runs the 20-trial `CreTAKE-K2K-PLAC512Star` `ref`/`exact` handshake matrix plus an Optimized self-control, and runs the 16-configuration (`16,000`-trial) `twopke_dec` error-injection DFR control. About 8 seconds.

## kex-03-30: Embedded ZEN `pke_dec` stores decoded bits at secret-selected addresses and key generation indexes `qinv` (scalar and AVX2 `vpgatherdd`)

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All 24 ZEN-backed CreTAKE instances — 12 Reference and 12 Optimized (`CreTAKE-K2K-ZEN{128,256,512}`, `CreTAKE-K2S-ZEN{128,256,512}-BiT{128,256,512}`, `CreTAKE-S2K-BiT{128,256,512}-ZEN{128,256,512}`, and `CreTAKE-S2S-BiT{128,256,512}-eZEN{128,256,512}`) — via all six embedded `Common/primitives/kem/ZEN_{128,256,512}/` trees (`{Reference,Optimized}_Implementation`)
Discovery: Moderate
Exploitation: Secret-selected `t2[idx]` store addresses in `pke_dec` (`128/256/512` Valgrind hits per call under GCC and Clang) and secret-indexed `qinv` lookups during key generation (scalar in Reference `ntt.c`, AVX2 `vpgatherdd` in Optimized `poly.c`); unlike one-shot standalone `kem-41-3`, CreTAKE `K2K`/`S2K`/`S2S` invoke `pke_keygen_derand` twice on every handshake and `K2K`/`K2S`/`S2K` invoke `pke_dec` under static long-term keys (unauthenticated in `K2K` pass 2); no physical timing/cache trace or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; prior standalone ZEN kem-41-3 mechanism credit to Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, and platform-tree/qinv extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #526](https://github.com/ngcc-dev/ngcc-harness/issues/526)

This is the embedded CreTAKE counterpart of standalone ZEN `kem-41-3`, matching CreTAKE's dedicated-ID tracking of bundled primitive defects (`kex-03-13`, `kex-03-15`, `kex-03-18`, `kex-03-20` for ZEN; `kex-03-21`–`23`, `kex-03-29` for PolarLAC). All 12 Reference and 12 Optimized ZEN-backed CreTAKE instances include `Common/primitives/kem/ZEN_{128,256,512}` (`primitive_interfaces.h`), whose six embedded trees are code-identical to standalone `kem-41` (Reference `pke.c` differs only in CRLF line endings; Optimized `pke.c` is byte-identical). This finding is distinct from `kex-03-18` (Clang-only `KEM_AlgorithmInstance.c` validity-bit pointer selection, which excludes GCC and `S2S` and does not cover `qinv`) and `kex-03-27` (`S2S` decrypt-before-verify call order only, which excludes `K2K`/`K2S`/`S2K`, Optimized `pke_dec`, and `qinv`).

Two secret-dependent memory-access sites recur across all six embedded ZEN trees:

1. **`pke_dec` secret-selected store address:** `SimpleDecoding` computes `idx = (i & (-mask)) | ((i + ZEN_N4) & (~(-mask)));` followed by `t2[idx] = t1[i] & 1;` at Reference `pke.c:185–186` (`ZEN_128`, `ZEN_256`), `:184–185` (`ZEN_512`) and Optimized `pke.c:249–250` (all three levels). Because `mask` derives from comparing ciphertext-times-secret-key distances, each store selects between two locations `ZEN_N4` elements apart.
2. **Key generation secret-indexed `qinv` lookup:** Reference `base_inv` indexes `qinv[det]` / `qinv[e]` at `ntt.c:341 / 441 / 440` (attributed in GCC `-O2` DWARF to `:343 / 443 / 442`), while Optimized `poly_baseinv_ntt` issues AVX2 `_mm256_i32gather_epi32(qinv, ...)` gathers at `poly.c:165,169` (`ZEN_128`), `:834,837,1029,1032` (`ZEN_256`), and `:522,525` (`ZEN_512`).

CreTAKE amplifies the exposure relative to standalone `kem-41`: whereas standalone key generation is one-shot, CreTAKE `K2K`, `S2K`, and `S2S` invoke `pke_keygen_derand` (and thus `qinv` / `vpgatherdd`) **twice on every handshake**—once in `kex_generate_pass1_msg_a` (`Init`) and again in `kex_derive_ss_a` (`Der_init`) to regenerate the ephemeral key pair from `G(r, sk_i)` (via `twokem_keygen2_withseed` in `K2K`, directly in `S2K` and `S2S`; `K2S` calls `pke_keygen` once per handshake). Meanwhile, `K2K`, `K2S`, and `S2K` invoke `pke_dec` (via `kem_dec` / `twokem_dec`) under static long-term keys, and in `K2K` pass 2 (`kex_generate_pass2_msg_b`) the responder runs `kem_dec` -> `pke_dec` under static `skb` on an unauthenticated peer ciphertext `ct_j`. (As a minor non-security build note, Optimized `Common/primitives/kem/ZEN_{128,256,512}/Makefile` lists `ntt.c` instead of `ntt.S` in `KEM_LIB_SOURCES` even though only `ntt.S` exists, while `SOURCES` uses `ntt.S`.)

Disassembly (`objdump -d`) at shipped flags (`-O2` Reference; `-O3 -march=x86-64 -mavx2 -fomit-frame-pointer` Optimized) under both GCC 15.2 and Clang 21.1.8 confirms `1` `qinv` load in Reference `base_inv` and `2 / 4 / 2` `vpgatherdd` instructions in Optimized `poly.o` (`ZEN_128 / 256 / 512`). Under Valgrind 3.26.0 Memcheck:

- **Unit `pke_dec` (all 6 trees, GCC & Clang):** untainted controls report `0` errors (`MATCH=1`), while tainting `sk` reports exact `128 / 256 / 512` errors (`MATCH=1`) on all six trees under both compilers: GCC reports `Use of uninitialised value of size 8` at `:186 / :186 / :185` (Ref) and `:250` (Opt), whereas Clang 21.1.8 compiles `t2[idx]` into `Conditional jump or move depends on uninitialised value(s)` at `:185 / :185 / :184` (Ref) and `:249` (Opt).
- **Unit `pke_keygen_derand` (all 6 trees, GCC & Clang):** untainted controls report `0` errors, while tainting `seed` hits `base_inv` (`ntt.c`) in Reference and `poly_baseinv_ntt` / `_mm256_i32gather_epi32` in Optimized under both compilers (the witness seed produces `132 / 134 / 131` total errors, with the witness script asserting `>= 100` plus the `qinv`/gather site; a separate verification-seed audit run observed `133 / 131 / 133` total errors with `2 / 2 / 2` Ref and `2 / 4 / 2` Opt `qinv` contexts).
- **Full public-API `CreTAKE-K2K-ZEN128` (GCC, Reference & Optimized):** the untainted handshake control agrees (`eq=1`) with `0` errors and confirms `kg_calls=2` (`pke_keygen_derand` invoked twice); tainting static responder `skb` in unauthenticated `kex_generate_pass2_msg_b` yields `128` errors at `pke.c:186` (Ref) and `pke.c:250` (Opt); tainting static initiator `ska` in `kex_generate_pass1_msg_a` yields `131` errors on the witness seed (the script asserts `>= 100` plus `kex_generate_pass1_msg_a` and the `base_inv` / `poly_baseinv_ntt` or `_mm256_i32gather_epi32` site).

Rated Low (matching `kem-41-3`): evidence is source, disassembly, and Valgrind Memcheck taint with no measured physical timing/cache trace or key recovery demonstrated, and a local constant-time fix exists.

Fix: Write both `t2[i]` and `t2[i + ZEN_N4]` unconditionally with masked values in all six embedded `pke.c` files (removing secret-selected `t2[idx]`), and replace the scalar `qinv` loads (`ntt.c`) and AVX2 `_mm256_i32gather_epi32` gathers (`poly.c`) with a constant-time modular-inversion addition chain modulo `q = 769` (`a^767 mod 769`).

### Reproducing

```sh
sh kex-03/reproduce_zen_pke_qinv_sidechannel.sh
```

The standalone shell witness audits all 24 ZEN-backed CreTAKE instances (12 Reference + 12 Optimized) and all six embedded `ZEN_{128,256,512}` trees (including parity with standalone `kem-41` when present), checks Reference `base_inv` `qinv` loads (`1/1/1`) and Optimized `poly.o` `vpgatherdd` counts (`2/4/2`) under GCC (and x86-64 Clang when available), runs Valgrind Memcheck on unit `pke_dec` (`0` clean vs exact `128/256/512` tainted errors plus line/message checks) and `pke_keygen_derand` (`0` clean vs `>= 100` tainted errors plus `base_inv` / `poly_baseinv_ntt` or `_mm256_i32gather_epi32` site checks, observing `132/134/131` on the witness seed) across Reference trees (and AVX2 Optimized trees when the host CPU supports AVX2) under GCC (and x86-64 Clang when available), and verifies full public-API `CreTAKE-K2K-ZEN128` under GCC (Reference, plus AVX2 Optimized when supported: `ctrl=0` with `eq=1` and `kg_calls=2`, `pass2_skb=128` at `pke.c:186`/`:250`, and `pass1_ska>=100` hitting `qinv`/gather, observing `131` on the witness seed). The separate verification-seed audit run (`133/131/133` total errors with `2/2/2` Ref and `2/4/2` Opt `qinv` contexts) is not re-executed by this script. It takes about 10 seconds.

## kex-03-31: `KEX_AlgorithmInstance.c` discards `pseudohash(..., seed_kg)` allocation failure across 38 of 50 trees during ephemeral key generation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: 38 of 50 submitted CreTAKE `KEX_AlgorithmInstance.c` trees — all 14 `CreTAKE-K2K-*`, 12 `CreTAKE-S2K-*`, and 12 `CreTAKE-S2S-*` trees across `Reference_Implementation` and `Optimized_Implementation` (`76` call sites total; all 50 trees audited by source, Reference `K2K-PLAC128`, `K2K-ZEN128`, `S2K-BiT128-PLAC128`, and `S2S-BiT128-ePLAC128` executed on x86-64); the 12 `CreTAKE-K2S-*` trees do not derive `seed_kg` and are unaffected
Discovery: Trivial
Exploitation: If one fixed-size allocation inside contest `auxfunc.c:pseudohash` fails while deriving `seed_kg = G(r, sk_i)`, `kex_generate_pass1_msg_a` silently returns 0 with an ephemeral public key generated from uninitialized stack residue, causing silent session-key disagreement (`ssa != ssb` with `rc = (0, 1, 0, 0)`) in `K2K`/`S2K` (even when both `pass1` and `derive_ss_a` fail) or `kex_derive_ss_a` rejection (`-1`) in `S2S`; no public-data key recovery is demonstrated (`Q1 = No` on the reviewed paths)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #607](https://github.com/ngcc-dev/ngcc-harness/issues/607)

In CreTAKE's `K2K`, `S2K`, and `S2S` protocol frameworks, the initiator derives its ephemeral key-generation seed `seed_kg` via `pseudohash(SEED_BYTES * 8, buf, SEED_BYTES + SKI_LEN, seed_kg)` twice per handshake — once in `kex_generate_pass1_msg_a` (`Init`) to build `tpk` for `m1`, and once in `kex_derive_ss_a` (`Der_init`) to regenerate `(tpk, tsk)` from stored `(r, ska)` (`KEX_AlgorithmInstance.c:127, 188` in `CreTAKE-K2K-PLAC128`; `:124, 204` in `CreTAKE-S2K-BiT128-PLAC128`; `:118, 191` in `CreTAKE-S2S-BiT128-ePLAC128`). Auditing all 50 submitted `KEX_AlgorithmInstance.c` files confirms that **all 38 `K2K`, `S2K`, and `S2S` trees (`76` call sites)** discard the `int` return code of contest `auxfunc.c:pseudohash`, whereas all **12 `CreTAKE-K2S-*` trees** make zero `seed_kg` calls and are unaffected.

When either fixed-size internal allocation in `auxfunc.c:pseudohash` fails, `pseudohash` returns `MEMORY_ALLOCATION_FAILED` (`-2`) without writing `seed_kg`, so `twokem_keygen2_withseed`, `PKE_KeyGen`, or `pke_keygen_derand` expands an ephemeral key pair from uninitialized stack bytes. Separating the 50-tree source audit from x86-64 runtime execution across `Reference_Implementation` `CreTAKE-K2K-PLAC128`, `CreTAKE-K2K-ZEN128`, `CreTAKE-S2K-BiT128-PLAC128`, and `CreTAKE-S2S-BiT128-ePLAC128`:
- In `K2K-PLAC128`, `K2K-ZEN128`, and `S2K-BiT128-PLAC128`, failing `pseudohash(..., seed_kg)` in `kex_generate_pass1_msg_a` — or in **both** `kex_generate_pass1_msg_a` and `kex_derive_ss_a` — returns `rc = (0, 1, 0, 0)` with silent session-key mismatch (`ssa != ssb`, `agree = 0`), because `seed_kg` in the two separate stack frames holds distinct stack residue.
- In `S2S-BiT128-ePLAC128`, failing `pseudohash(..., seed_kg)` in `kex_generate_pass1_msg_a` silently returns `r1 = 0` and transmits a stack-seeded `tpk`, after which `kex_derive_ss_a` regenerates the true `tpk` and rejects the responder's signature over `tpk || ct_tilde` (`da = -1`, `agree = 0`).

This is distinct from `kex-03-16` (`derive_session_key` `pseudoXOF` OOM leaving `stb` all-zero, Medium), `kex-03-17` (embedded BiT `pseudoXOF` OOM, Medium), and `kex-03-23` (embedded PolarLAC `symmetric.c` `pseudoXOF` OOM, Low). Because no key recovery from the stack residue using public data was demonstrated (`Q1 = No` on the reviewed paths) and the failing `malloc` is fixed-size inside contest `auxfunc.c`, severity is Low.

Fix: Check `if (pseudohash(SEED_BYTES * 8, ..., seed_kg) != 0)` at both `kex_generate_pass1_msg_a` and `kex_derive_ss_a` across all 38 `K2K`, `S2K`, and `S2S` `KEX_AlgorithmInstance.c` files, zeroize `seed_kg`, `buf`/`buf2`, and `sta`, and return a negative error code.

### Reproducing

```sh
sh kex-03/reproduce_keygen_pseudohash_oom.sh
```

The standalone witness audits all 50 `KEX_AlgorithmInstance.c` files (`38` affected `K2K`/`S2K`/`S2S` trees with `76` unchecked `seed_kg` calls versus `12` unaffected `K2S` trees) by source, then builds and executes Reference `CreTAKE-K2K-PLAC128`, `CreTAKE-K2K-ZEN128`, `CreTAKE-S2K-BiT128-PLAC128`, and `CreTAKE-S2S-BiT128-ePLAC128` on x86-64 under `malloc` fault injection against unfaulted controls.

## kex-03-32: Ten of fourteen `twokem.c` trees discard `pseudoXOF` allocation failure and all fourteen `K2K` wrappers discard `twokem_enc` return codes

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 14 `CreTAKE-K2K-*` trees (`7 Reference_Implementation` + `7 Optimized_Implementation`): 10 of 14 `twokem.c` files (`K2K-PLAC128`, `K2K-ZEN128`, `K2K-PLAC256`, `K2K-ZEN256`, `K2K-ZEN512` in Reference and Optimized, `30` unchecked `pseudoXOF` sites) discard `pseudoXOF` OOM directly, and all 14 of 14 `K2K` `KEX_AlgorithmInstance.c` files discard `twokem_enc`'s return code in `kex_generate_pass2_msg_b` (all 14 audited by source; Reference `K2K-PLAC128`, `K2K-ZEN128`, and `K2K-PLAC512` executed on x86-64)
Discovery: Trivial
Exploitation: If one fixed-size allocation inside contest `auxfunc.c:pseudoXOF` fails in `twokem.c`, `twokem_enc` site 1 encrypts an uninitialized stack plaintext under uninitialized stack coins, `twokem_enc` site 2 and `twokem_dec` site 3 hash uninitialized stack `k_i` into one side's session key (`rc = (0, 1, 0, 0)`, `ssa != ssb`), and even on the 4 `PLAC512`/`PLAC512Star` trees where `twokem_enc` returns `-1`, `kex_generate_pass2_msg_b` ignores `-1` and returns `1` ("finished") with `ssa != ssb`; no public-data key recovery is demonstrated (`Q1 = No` on the reviewed paths)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #624](https://github.com/ngcc-dev/ngcc-harness/issues/624)

CreTAKE's `K2K` combiners (`twokem.c`) invoke contest `auxfunc.c:pseudoXOF` at three sites per instance (`2` in `twokem_enc` and `1` in `twokem_dec`). Auditing all 14 submitted `twokem.c` files and all 14 `K2K` `KEX_AlgorithmInstance.c` files reveals two coupled error-handling omissions:

1. **Unchecked `pseudoXOF` in `10 / 14` `twokem.c` trees (`30` call sites):** Reference and Optimized `CreTAKE-K2K-PLAC128` (`twokem.c:90, 101, 133`), `K2K-ZEN128` (`:88, 100, 132`), `K2K-PLAC256` (`:87, 98, 130`), `K2K-ZEN256` (`:84, 96, 128`), and `K2K-ZEN512` (`:84, 96, 128`) discard `pseudoXOF`'s integer return status at all three sites (`buf2 = m || seed_enc` and `ss = k_i` in `twokem_enc`; `ss = k_i` in `twokem_dec`). The remaining `4 / 14` files (`CreTAKE-K2K-PLAC512` `:107, 155, 164` and `K2K-PLAC512Star` `:108, 156, 165` in Reference and Optimized) check `if (pseudoXOF(...) != 0) return -1;`.
2. **Unchecked `twokem_enc` in `14 / 14` `K2K` `KEX_AlgorithmInstance.c` trees:** Every `K2K` `kex_generate_pass2_msg_b` wrapper invokes `twokem_enc(pka, pka_len_bytes, tpk, TPK_LEN, k_i, &l_ss, ct_i, &l_ct);` (`KEX_AlgorithmInstance.c:159` in `K2K-PLAC128`) without testing its return value, immediately deriving `stb` from `ct_i` and `k_i` and returning `1` ("key exchange is finished").

Separating the 14-tree source audit from x86-64 runtime verification on Reference `CreTAKE-K2K-PLAC128`, `CreTAKE-K2K-ZEN128`, and `CreTAKE-K2K-PLAC512`:
- On `K2K-PLAC128` and `K2K-ZEN128`, failing `pseudoXOF` (`rc = -2`) at `twokem_enc` site 1 (`buf2`) encrypts uninitialized stack `m` under uninitialized stack `seed_enc` (`rc = (0, 1, 0, 0)`, session key diverging from the unfaulted control), while failing `twokem_enc` site 2 or `twokem_dec` site 3 leaves `k_i` unwritten on one side and completes with `rc = (0, 1, 0, 0)` and `ssa != ssb` (`agree = 0`).
- On `K2K-PLAC512`, failing `pseudoXOF` inside `twokem_enc` makes `twokem_enc` properly return `-1`, yet `kex_generate_pass2_msg_b` discards `-1` and returns `1` with `*m2_len_bytes = 0` and uninitialized `k_i` (`da = 0, db = 0, agree = 0`, because `kex_derive_ss_a` also casts `mb_len_bytes` to `(void)` and reads fixed `C_I_LEN` bytes from the caller's `m2` buffer).

Distinct from `kex-03-16`, `kex-03-23`, and `kex-03-31`. Because no recovery of uninitialized private stack residue or session keys from public wire messages was demonstrated (`Q1 = No` on the reviewed paths) and the failing allocations are fixed-size inside contest `auxfunc.c`, severity is Low.

Fix: Check every `pseudoXOF` and `pseudohash` return value in the 10 unchecked `twokem.c` files, and check the return value of `twokem_enc` (as well as `kem_dec`) in `kex_generate_pass2_msg_b` across all 14 `K2K` `KEX_AlgorithmInstance.c` files before deriving `stb`.

### Reproducing

```sh
sh kex-03/reproduce_twokem_xof_enc_oom.sh
```

The standalone witness audits all 14 `twokem.c` files (`10` unchecked with `30` sites vs `4` checked `PLAC512*` files) and all 14 `K2K` `KEX_AlgorithmInstance.c` files (`14/14` unchecked `twokem_enc` calls) by source, then builds and runs Reference `CreTAKE-K2K-PLAC128`, `CreTAKE-K2K-ZEN128`, and `CreTAKE-K2K-PLAC512` on x86-64 under `malloc` fault injection.
