<!-- synchronized report: hash-13/report.md -->
Candidate: JuziHash
Family: Symmetric (sponge and capacity feed-forward)
Archive: [Juzi.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/Juzi.zip) (SHA-256: `487f73e34dac7a06ae6718c4a38bcf757c1555676b107415f7b79b17d8c9cf92`)

## hash-13-1: Long messages reduce JuziHash-1024 second-preimage security below 1024 bits

Severity: Critical
Status: Confirmed
Layer: Design
Affected: JuziHash-1024 specification and implementations
Discovery: Trivial
Exploitation: About 2^970 work for a target of 2^54 blocks; no second preimage has been computed
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-27

The [NGCC hash call](https://www.niccs.org.cn/niccs/Notice/pc/content/content_1975892908773478400.html) requires second-preimage security of at least h bits for an h-bit digest ([Evaluation Criteria](https://www.niccs.org.cn/niccs/Notice/crlRB1ZY.pdf) §1(2)) and message lengths of at least 2^64 − 1 bits, which JuziHash-1024 does not meet for long messages.

JuziHash-1024 injects each 1024-bit block into the rate and feeds the previous 1024-bit capacity forward after the permutation; the digest is the capacity (§5.2; `CryptHash_AlgorithmInstance.c:227-289`). A long target offers many intermediate states. An expandable message can be built from collisions in the 1024-bit capacity projection. If two branch states have equal capacity, one corrective message block cancels their rate difference before the permutation, after which the complete states merge. These components cost about k·2^513; linking to one of 2^k target capacities costs about 2^(1024−k). The specification concedes the resulting long-message effect: a target of 2^k blocks reduces second-preimage cost by about k bits, and valid inputs of up to 2^54 blocks give "a worst-case long-message scale around 2^970 for JuziHash-1024" (§5.5, physical PDF pages 19–20). Its Table 2 nevertheless lists 2^1024 (page 24), to be read only for "ordinary-message or fixed-length" inputs.

### Reproducing

Compare the call requirement with §5.5 (physical PDF pages 19–20) and Table 2 (page 24) of the specification.

## hash-13-2: JuziHash-1024's digest alone determines the digest of a rate-cancelling extension

Severity: Medium
Status: Confirmed
Layer: Design
Affected: JuziHash-1024 specification and Reference and Optimized implementations
Discovery: Moderate
Exploitation: Two permutation calls predict H(pad(M) ‖ R) from H(M), a distinguisher from a random oracle with no hidden bits to guess; no collision, preimage or second preimage, and no extension of a secret-prefix digest
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #245](https://github.com/ngcc-dev/ngcc-harness/issues/245)

JuziHash-1024 XORs each 1024-bit block into the rate words S0, S1, S4, S5, applies P2048 and XORs the old capacity into the new one (f_DM, §3.5.2, physical pp. 11–12). The final length block Len1024(ℓ) goes through the same f_DM (§4.1 and 4.3, pp. 13–14), and the digest is the whole capacity S2‖S3‖S6‖S7 (§4.4). The code matches: `juzi_update_dm` at `CryptHash_AlgorithmInstance.c:241–258`, length block at `:282–283`, capacity output at `:286–289`; optimized `juzi_avx2_update_dm` at `:320–324`. Let R be the hidden rate after hashing M and D = H(M). The message M′ = pad(M) ‖ R is block-aligned: processing pad(M) reproduces R ‖ D, absorbing R cancels the rate, and padding adds only Len1024(|M′|). Hence H(M′) = Cap(f_DM(f_DM(0 ‖ D, 0), Len1024(|M′|))), which involves no hidden bit.

Section 5.4 (pp. 18–19) argues that to process an additional block "the attacker would need the full state H(N), including the hidden rate projection", that "the digest alone is therefore not a valid starting state for another compression call", and that no finalization constant is needed. For the block R, the digest alone is a valid starting state. A distinguisher fixes the prediction with two permutation queries and compares it with M′'s digest; a random oracle matches with probability 2^-1024. JuziHash claims no indifferentiability, and an attacker who knows only H(K ‖ m) cannot form the extension, so Table 2's levels are unaffected. JuziHash-512 is not affected, because its digest lies in the rate while S4, S5 and the capacity stay hidden.

Fix: XOR a fixed non-zero constant into the capacity before P2048 for the length block only, or add a distinct output call. This changes the outputs and KATs.

### Reproducing

```sh
sh hash-13/reproduce_final_block_replay.sh
```

The witness builds the submitted reference and optimized `CryptHash` with their flags. A chain model must reproduce the digest, and on 30 messages the digest of pad(M) ‖ R must equal the prediction from the digest and length alone, while a flipped bit of R and a flipped digest bit must fail. It takes under a second.

## hash-13-3: Section 3.3 applies the MDS layer along one array dimension per round, but the code and Appendix A.3 mix bytes that lie on no such line

Severity: Low
Status: Confirmed
Layer: Design
Affected: JuziHash-512 and JuziHash-1024; specification §3.3 against Appendix A.3, Appendix B and the reference implementation
Discovery: Moderate
Exploitation: An implementation of §3.3's MDS layer computes a different permutation, initial state and digest for every message; no security consequence was identified
Credit: Cryptanalysts001 (ISCAS) <yufei2021@iscas.ac.cn>
Date: 2026-12-12
Original source: [ISCAS's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/4HMJH43IJJK7E3EQRBKCFMWJIKUVBHXE/)
Follow-up source: [Juzi team's reply](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/I2AZZW4Y3MWZ3TSXARZUKOZAPPJ3NCSH/)

Section 3.3 (physical p. 8) treats the state as T[a][b][c][d] and applies the MDS layer of round i "along dimension (3 − i) mod 4", so each mixed 4-byte line varies one index of T. Appendix A.1 (p. 30) fixes T[a][b][c][d] = X_{64a+16b+4c+d}. Appendix A.3 (p. 31) and both reference files instead mix (S0,j, …, S3,j) and (S4,j, …, S7,j) for each offset j (`CryptHash_AlgorithmInstance.c:139–140`, called once per round at `:216`). Those are bytes j, j+32, j+64 and j+96, which vary in a and b at once. The lines of T through byte 0 are {0,1,2,3}, {0,4,8,12}, {0,16,32,48} and {0,64,128,192}, while the code maps X_0 = 1 to bytes 0, 32, 64 and 96 (values 2, 1, 1, 3). No choice of dimension reproduces the code.

Replacing only the MDS call with §3.3's rule, keeping Appendix A.4's byte permutation and everything else, gives initial states that differ from Appendix B.1 and B.2 and a different digest of "abc" at both sizes. Unchanged, the code reproduces both Appendix B states. The team's reply agrees that the main-text description is inconsistent with Appendix A and the implementations.

Fix: Replace the §3.3 dimension schedule with Appendix A.3's fixed (S0..S3), (S4..S7) grouping.

### Reproducing

```sh
sh hash-13/reproduce_mds_dimension.sh
```

The script builds the reference source unchanged and with its MDS call replaced by the §3.3 rule, and compares both with Appendix B. It takes under a second.
