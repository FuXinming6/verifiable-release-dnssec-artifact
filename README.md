# Verifiable Release for DNSSEC: code and figure artifact

This repository contains a **partial research artifact** accompanying the journal-extension manuscript on model-aware DNSSEC release validation.

## Contents

- `methods/` and `experiments/`: selected reference implementation and offline/control drivers.
- `figure-reproduction/`: editable Draw.io sources for conceptual figures; scripts, archived inputs, and generated outputs for data figures; and the exact figure PNG assets embedded in the reviewed Word manuscript.
- `SHA256SUMS` and `figure-reproduction/SHA256SUMS`: file integrity manifests for the staged code and figure package.

## Scope and reproducibility

This is not a complete reproduction package for every reported experiment. In particular, live authority publication, full two-host deployment, all archived raw records, and all historical summary-only measurements are not included. The README files in each component describe exact commands and limitations. Do not interpret the selected offline replay or plotted archived observations as new experiments.

The F6/F7 chart source recreates a vector alternative from archived observations; it does not reproduce the current embedded raster pixel-for-pixel. The Figure 1/2 Draw.io files are editable reconstructions and not the production history for the current corrected artwork.

## Environment

The staged code uses Python and `cryptography`; figure scripts also require Matplotlib and, for Figure 4's vector reconstruction, ReportLab. See the component requirement files. Some experiments require separately supplied archived evidence directories.

## Data and secrets

The included figure archives were screened for private-key PEM blocks, obvious secret fields, and RFC1918 addresses. The repository does not include DNSSEC private keys, PINs, TSIG secrets, or credential files. The archived trials are local testbed observations and do not identify public production zones.

## License and citation

No reuse license has been selected yet; all rights are reserved by default. Please cite the associated manuscript and its CCF ChinaNet 2026 accepted predecessor, whose proceedings details were unavailable when this artifact was prepared. Update this section with the final bibliographic records and license once confirmed by the authors.
