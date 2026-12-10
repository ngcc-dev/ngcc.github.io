<!-- synchronized report: hash-16/report.md -->
Candidate: LLH
Family: Symmetric (bitsliced sponge with capacity feed-forward)
Archive: [LLH.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/LLH.zip) (SHA-256: `e79ca6ef17bcf0485ae2462cfe338e904f05551d7a8859271354d469072b3c2d`)

## hash-16-1: The hardware (RTL) implementation discards a short final block, giving immediate collisions in that implementation

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: The submitted Verilog hardware implementation only (Basic, HighPerformance and LowSize RTL), all four word sizes; the LLH algorithm, its specification and the reference and optimized C implementations are not affected
Discovery: Moderate
Exploitation: Immediate collisions in the hardware implementation between messages of equal length that agree on their full blocks; no search required; software digests are correct
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-17

This finding concerns the submitted hardware implementation, not the LLH algorithm: the specification and the C implementations handle these messages correctly. The RTL padder `msg_padder` receives the message as 128-bit bus words and shifts each word into a fixed slot of its buffer (`llh_padding.v:196,210`). A full block of r bits needs r/128 words, which fills the top r bits of the buffer. For the final partial block the padder accepts only as many words as the remaining L mod r bits need, and then keeps the top L mod r bits of the buffer (`:237-239`). Unless every word of the block was supplied, those bits are still zero, and the message bits sit lower in the buffer and are dropped. This does not depend on what the host sends, because the padder stops accepting words.

The affected lengths are those with 0 < L mod r ≤ r − 128: one half, three quarters, five sixths and seven eighths of all residues for the 256-, 512-, 768- and 1024-bit instances. In simulation of each of the three RTL variants at the 256-bit instance, the one-byte messages `00`, `5a` and `ff` all gave the digest `e7d61be6…f1a4`, which is the reference digest of `00`; the reference digest of `5a` is `fd6935ba…`. Any two messages of the same length that agree on their full blocks collide in the same way.

Two further defects appear in the same module. A 251-bit message gives a digest different from the reference, because the partial last byte is placed in the opposite bit order to the specification and the C code. An empty message never raises the completion signal. The permutation datapath itself matched the reference in all core-level cases, as did full blocks.

The host protocol was inferred from the RTL, since the test vectors and design document named in the package's `README.txt` are not in the archive. The reference and optimized C implementations compute these lengths correctly.

### Reproducing

```sh
sh hash-16/reproduce_asic_padder.sh
```

The witness simulates the three RTL variants with Icarus Verilog and compares them with the reference C build. It needs `iverilog` and `vvp`.

## hash-16-2: Misaligned AVX-512 constant loads crash the optimized LLH-1024 on AVX-512 processors

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: LLH-1024 optimized implementation built without `-DLLH_FORCE_AVX2=1` (the source default; the submitted Makefiles set the flag), on a processor with AVX-512F/DQ/BW/VL; the reference implementation and LLH-256, -512 and -768 are not affected
Discovery: Trivial
Exploitation: Valid calls crash: Clang builds on the empty message, GCC builds (from machine code) on messages of 1 to 127 bytes; no memory corruption
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; independently reported earlier by LK-PQC-Hunter (NGCC CryptHash Forum sender), using the LKQ PQC Hunter automated tool; GCC machine-code analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #42](https://github.com/ngcc-dev/ngcc-harness/issues/42)
Follow-up source: [LK-PQC-Hunter's 2026-11-19 CryptHash Forum post](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/MGOOBQXDGA2MMR4TJRHMVCATILK3SUXD/), posted before this entry was filed; [LLH team's 2026-12-10 reply](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/ZUY3EVRNWAI7RFKOAQ4CZWP7YP43OG67/)

`rotl128x4_consts_t` holds `uint64_t counts[8]` and a one-byte mask (`llh_core.c:722–725`), so it is 72 bytes with 8-byte alignment. `ALIGN64` on `SHIFTROWS_AVX512[6]` (`:741`) aligns only the first entry; entries 1 to 5 lie at 8, 16, 24, 32 and 40 modulo 64. `rotl128x4_avx512` loads `rot->counts` with `_mm512_load_si512` (`:865`), which requires 64-byte alignment. GCC and Clang always compile the AVX-512 path (`:26–28`), and `hash_i2` selects it at run time (`:55–75`, `:1691–1699`) unless `LLH_FORCE_AVX2` is set.

A Clang 21 `-O2 -mavx2` build contains 35 `vmovdqa64` loads from `SHIFTROWS_AVX512+0x48` to `+0x168` of a 64-byte-aligned table. An aligned 512-bit load from such an address raises a general-protection fault. GCC 15 uses copied constants for the empty message. For messages of 1 to 127 bytes, however, its out-of-line `avx512_shiftrows_family` helper loads with `vmovdqa64` from the table base plus 72 times the index. The #42 reporters observed SIGSEGV in the Clang build on a Zen 4 processor, and LK-PQC-Hunter in Clang `-O3` and GCC `-O1` UBSan builds. The path was not run here; on AVX2 hosts both builds take the AVX2 path and match the reference.

In a [2026-12-10 reply](https://list.niccs.org.cn/archives/list/crypthashforum@list.niccs.org.cn/message/ZUY3EVRNWAI7RFKOAQ4CZWP7YP43OG67/), the LLH team confirms the misalignment and reports reproducing the fault on an AVX-512 server with Clang 20.1.8 (`-O3 -mavx2`) and GCC 12.3.0 (`-O1 -mavx2 -fsanitize=undefined`). It says its updated implementation declares the struct with `ALIGN64`; the update was not evaluated here.

Fix: Declare the struct with `ALIGN64`, or load with `_mm512_loadu_si512`.

### Reproducing

```sh
sh hash-16/reproduce_avx512_alignment.sh
```

On any x86-64 host the witness checks the table layout and the Clang machine code. On an AVX-512 host it also runs Clang and GCC builds against the reference, with a `-DLLH_FORCE_AVX2=1` build as a control. It takes about a minute.
