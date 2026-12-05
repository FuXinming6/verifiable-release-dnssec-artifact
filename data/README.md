# Curated experimental data

This directory contains the raw data selected for public sharing with the Verifiable Release artifact. It is not the complete archive of every experiment.

- `figure3/`: three raw sampled DNSSEC cache-window records.
- `figure4/`: saved F6/F7 observations used by the data-driven vector reconstruction.
- `figure5/`: three archives of per-trial authority-switch observations used by the Figure 5 classification script.
- `paired-performance/`: 20 paired timing records, environment/metadata, and signed public test zones for the fresh single-host overhead experiment.
- `music-controls/`: three paired fault-control runs with public fixtures, zones, results, and a sanitized report. The original command transcript with machine-local paths is not included.
- `native-zone-replay/evidence/`: public archived signed-zone fixtures for the offline replay controls.
- `audits/`: selected machine-readable audits of the plotted classifications, F6/F7 observations, and scale measurements.

These are testbed observations and synthetic or archived fixtures, not production-domain data. Summary-only historical measurements cannot be reconstructed from the supplied files. The included data were screened for private-key PEM blocks, obvious PIN/password/TSIG secret fields, and RFC1918 addresses; the screening does not replace author review of every file and sharing permission.

Verify the files from this directory with `SHA256SUMS`.
