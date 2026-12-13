<!-- head-title: ngcc.dev: Independent analysis of Chinese Next Generation Commercial Cryptographic (NGCC) algorithms program candidate algorithms -->
<p class="notice"><strong>News:</strong> We are working with PQC-X on cryptanalysis of NGCC candidates. See PQC-X's related web site, <a href="https://pqaic.org/">pqaic.org</a>.</p>

# ngcc.dev

Independent analysis of Chinese
[Next Generation Commercial Cryptographic (NGCC) algorithms program](https://www.niccs.org.cn/en/)
candidate algorithms.
This site is not affiliated with NICCS.

- [Security](reports/index.md) — security findings
  ([classification policy](report-classification.md)), each linking to the full
  report and its reproduction steps.
- [Performance](performance/index.md) — cycle counts for ICCS-facing
  parameter sets, placeholder-hash shares, relative hash measurements, and
  detailed pages retaining every measured implementation.
- [Side-Channel](constant-time/index.md) — scoped constant-time source-level notes
  for all 119 candidates, including cases without a finding.
- [Harness](https://github.com/ngcc-dev/ngcc-harness) — the build and test tooling
  the reproductions rely on.
- [“Chinese NGCC Algorithms: The First Week of AI Cryptanalysis”](https://eprint.iacr.org/2026/2266) — IACR Cryptology ePrint Archive, Report 2026/2266.
- [“NGCC Round 1: Independent Report on the First Two Months of Public Evaluation in the Next Generation Commercial Cryptographic (NGCC) Algorithms Program”](https://eprint.iacr.org/2026/3132) — IACR Cryptology ePrint Archive, Report 2026/3132, 30 November 2026.
- [NIST Additional Digital Signatures](nist/index.html) — independent security review and [On-Ramp Round 3 findings](nist/on-ramp.html) for NIST's additional post-quantum signature candidates, with self-contained reproducers.

## Citing

To cite the Round 1 technical report:

```bibtex
@misc{cryptoeprint:2026/3132,
  author       = {Saarinen, Markku-Juhani O. and Ding, Jintai},
  title        = {{NGCC} Round 1: Independent Report on the First Two Months of
                  Public Evaluation in the {Next Generation Commercial
                  Cryptographic (NGCC)} Algorithms Program},
  howpublished = {Cryptology {ePrint} Archive, Paper 2026/3132},
  year         = {2026},
  url          = {https://eprint.iacr.org/2026/3132}
}
```

To cite one finding, use its stable `xxx-yy-z` identifier and credit the people
named in that finding's `Credit` field, who are often **not** the maintainer of
this site:

```bibtex
@misc{ngccdev-sign-32-1,
  author       = {Vulnerability Author},
  title        = {{UVW}: Every Signature is Accepted},
  year         = {2026},
  url          = {https://ngcc.dev/reports/sign-32.html},
  note         = {Finding \texttt{sign-32-1}, ngcc.dev. Accessed <!-- date -->}
}
```

The braces around the acronyms stop BibTeX from lowercasing them. Load
`hyperref` or `url` to make the link clickable. For `biblatex`, use `@online`
for a finding and give the access date as `urldate`. The original standard
styles (`plain`, `abbrv`, `alpha`, `unsrt`) ignore the `url` field; with those,
either use a URL-aware style such as `splncs04` or `IEEEtran`, or move the
address into `howpublished = {\url{...}}`.

Findings are added and revised continuously, so please cite the date you read a
page rather than the date prefilled above, and quote the finding identifier so
the reference stays resolvable if a title is reworded.
