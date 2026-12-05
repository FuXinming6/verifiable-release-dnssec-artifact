# Figure reproduction bundle for the CN manuscript

This internal bundle contains the current embedded figure images, editable Draw.io reconstructions for Figures 1–2, plotting scripts and inputs for Figures 3 and 5, and archived observations plus a separately data-derived vector alternative for Figure 4.

## Important provenance distinction

- `embedded_figures/` contains the exact five PNG assets extracted from the current Word manuscript (hashes in `SHA256SUMS`). Their presence identifies what is embedded; it does not prove their production history.
- Figures 1–2 are conceptual diagrams. `draw_workflow_recovery_reference.py` and `draw_signer_coverage_reference.py` regenerate editable `.drawio` diagrams. These are clean editable reconstructions; they are not the source history or pixel-identical vector source for the current corrected raster artwork.
- Figures 3 and 5 are data figures. Their scripts consume the included sampled cache JSON files and public-trial evidence archives. Re-running writes PNG/PDF/SVG outputs. Trial results are archival observations, not newly run experiments.
- Figure 4 is an observation diagram. The current embedded image is included, along with the F6/F7 archive and `draw_f6_f7_recovery.py`, which can create a separate vector reconstruction from the archived records. The reconstruction is not pixel-identical to the current embedded image. The older reproduction wrapper and generated alternative PDF are included as provenance records, but the wrapper uses the original project layout and needs adaptation to run from this portable bundle.

## Reproduction environment

Python 3.12.7 and Matplotlib 3.9.2 were used for the latest Figure 3/5 regeneration. Figure 4's direct vector script requires ReportLab; the current bundled execution host did not have ReportLab installed, so that script was not rerun in this pass. The already-generated alternative PDF and audit JSON are included. Figure 1/2 generators use only Python's standard library.

Install dependencies in an isolated environment, then run from the bundle root:

```sh
python -m pip install -r requirements-figures.txt
python lab/source_bundle/paper/figures/draw_workflow_recovery_reference.py
python lab/source_bundle/paper/figures/draw_signer_coverage_reference.py
python lab/source_bundle/paper/figures/plot_ds_cache_recovery.py
python lab/source_bundle/paper/figures/plot_dnskey_cache_switch.py --results-dir lab/experiments/results/figure5_archives --output-dir lab/source_bundle/paper/figures
python lab/source_bundle/paper/figures/draw_f6_f7_recovery.py
```

The Figure 3 and Figure 4 scripts discover the ancestor directory named `lab`, so preserve this directory structure. Figure 5 uses explicit input and output paths.

## Output and limitations

- Draw.io files are editable in diagrams.net.
- The plotting scripts save vector PDF/SVG and 400-dpi PNG outputs.
- Figure 3 uses sampled observations; its intervals are not continuous recovery measurements. Figure 5's groups use locally configured DS trust anchors and repeated trials in one testbed.
- Figure 4's source observations audit five F6 and five F7 runs; they share the experiment setup and are not independent deployment samples.
- This is a figure-reproduction package, not a complete replication package for all manuscript experiments. Review data-sharing permissions, privacy, licenses, citations, and the selected journal's current AI figure policy before public release.
