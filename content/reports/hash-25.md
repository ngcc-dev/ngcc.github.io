<!-- synchronized report: hash-25/report.md -->
Candidate: TaiChi
Family: Symmetric (sponge-like hash)
Archive: [TaiChi.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/TaiChi.zip) (SHA-256: `013bdcd9c7fdcce5bfbfaae84f02f20c5c4ae8a88cb742e7da3fddafeef2e7de`)

## hash-25-1: Allocation failure reports success without writing a digest

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference TaiChi-512/768/1024
Discovery: Moderate
Exploitation: Resource-contingent false-success output; not a normal-operation cryptanalytic collision
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

`TaiChi_Hash` returns without writing its output if allocation of the padded-message buffer fails. Its public `CryptHash` wrapper nevertheless returns success. With a 0xa5-initialized output buffer and a bounded address space, two distinct 16-MiB inputs both returned `0` while leaving all 64 output bytes unchanged. A changed-message control hashes to distinct values with available memory, and the ordinary TaiChi-512 KAT passes.

This is a fail-open API defect, not a collision in the successfully executed TaiChi construction. The digest is entirely whatever data the caller left in the output buffer; depending on that data, the failure can masquerade as a valid digest. The hash routine must return an allocation error and the wrapper must propagate it.

### Reproducing

```sh
make -C hash-25 exploit
```

The Linux witness preallocates the input, caps process virtual memory at its current use plus 4 MiB, and checks that two calls leave the same sentinel buffer unchanged while reporting success.

## hash-25-2: The reference TaiChi-1024 leaks its padded message buffer on every call

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TaiChi-1024 reference implementation; TaiChi-512, TaiChi-768 and the optimized implementation are not affected
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running process that hashes repeatedly; no disclosure or corruption
Credit: LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-17
Original source: [LK-PQC-Hunter's CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MXN3J7WZ5SVY7QY5YU2BOABMREACB6L2/)

`TaiChi_Hash` allocates the padded message with `buf = malloc(padded_len)` (`CryptHash_AlgorithmInstance.c:246`). The 512- and 768-bit references free it after copying the digest (`:272`). The 1024-bit reference squeezes twice and returns without freeing it, so every call leaks one block the size of the padded message. With `malloc` and `free` wrapped, 100 calls left 100 live blocks for TaiChi-1024 and none for TaiChi-512 or TaiChi-768.

Fix: free the buffer before returning.

### Reproducing

```sh
sh hash-25/reproduce_leak.sh
```

## hash-25-3: Declared lengths within one rate of 2^64 wrap the padded-buffer size in the reference implementation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TaiChi-512, -768 and -1024 reference implementation; the optimized `op-res` trees do not form the sum, and the `op-per` trees form it but use it only after absorbing every full block of the declared message
Discovery: Trivial
Exploitation: AddressSanitizer reports a memcpy of about 2^61 bytes into a zero-byte or one-rate allocation only when the caller declares a message within one rate of 2^64 bits that it does not supply; such a message cannot be held in memory
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #209](https://github.com/ngcc-dev/ngcc-harness/issues/209)

`TaiChi_Hash` sizes its padded buffer as `(msg_len_bits + 2 + RATE_BITS − 1) / RATE_BITS · RATE_BYTES` in `unsigned long long` without an overflow check (`CryptHash_AlgorithmInstance.c:244`), allocates it (`:246`), and `TaiChi_Padding` copies `msg_len_bits / 8` message bytes into it (`:164`). With rates of 1,408, 1,152 and 896 bits for TaiChi-512, -768 and -1024, the sum wraps for every declared length from 2^64 − RATE_BITS − 1 to 2^64 − 1 bits. The block is then 0 bytes, or one rate (176, 144 or 112 bytes) at 2^64 − 1, and `memcpy` copies about 2^61 bytes into it. One length lower the sum does not wrap and the 2^61-byte allocation fails. The specification hashes any M ∈ {0,1}* (physical p. 7), and the call accepts 2^64 − 1 bits, but such a message cannot be held in memory, so only a caller that declares a length it does not supply reaches this.

Under AddressSanitizer, a 4 KiB buffer declared as 2^64 − RATE_BITS − 1, 2^64 − 8 and 2^64 − 1 bits gave a copy past a zero-size or one-rate block at the cited `memcpy` in all three instances; one length below the range and a 32,768-bit message gave no report. A plain GCC 15 `-O2` build aborts with "buffer overflow detected" under the distribution's default `_FORTIFY_SOURCE` and ends in SIGSEGV without it.

Fix: Return an error when `msg_len_bits > UINT64_MAX − RATE_BITS − 1`, or stream the message as the optimized implementation does.

### Reproducing

```sh
sh hash-25/reproduce_length_wrap.sh
```

The witness builds the three reference instances with AddressSanitizer, and requires the copy past a zero-size block at the first length of the range and at 2^64 − 8, the copy past a one-rate block at 2^64 − 1, and no report one length below the range or for a 32,768-bit message. It takes about 2 seconds.
