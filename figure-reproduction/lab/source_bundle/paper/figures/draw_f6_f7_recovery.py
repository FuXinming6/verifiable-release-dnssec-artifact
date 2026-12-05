#!/usr/bin/env python3
"""Draw the F6/F7 vector figure, checking every displayed result against the run."""
import json
import re
from pathlib import Path
from reportlab.pdfgen import canvas
from reportlab.lib import colors

HERE = Path(__file__).resolve().parent
LAB = next(p for p in HERE.parents if p.name == "lab")
SOURCE = LAB / "experiments/results/20261027T131200Z/semantic_f67/knot_fault_semantic_f67_r5_retry01/knot_publication_faults.json"
data = json.loads(SOURCE.read_text(encoding="utf-8"))
old = data["preimage_www_a"]["A"]
new = data["candidate_www_a"]["A"]
assert data["all_expected"] and data["final_environment_zone_hashes_restored"]
assert data["preimage_www_a"] == {"A": old, "B": old}
assert data["candidate_www_a"] == {"A": new, "B": new}
assert data["repetitions_per_fault"] == 5
cases = data["cases"]
for kind in ("F6", "F7"):
    rows = [row for name, row in cases.items() if name.startswith(kind + "_")]
    assert len(rows) == 5
    for row in rows:
        fault_b = old if kind == "F6" else new
        assert row["www_a_answers_at_fault"]["A"]["www_a"] == [new]
        assert row["www_a_answers_at_fault"]["B"]["www_a"] == [fault_b]
        assert row["recovery"]["passed"]
        for side in ("A", "B"):
            assert row["www_a_answers_after_recovery"][side]["www_a"] == [new]
            child = row["recovery"]["live_service"][side]["child"]
            assert child["rcode"] == "NOERROR" and child["ad"]
            match = re.search(r"(?m)^www\.ms\.lab\.test\.\s+\d+\s+IN\s+A\s+(\d+(?:\.\d+){3})\s*$", child["raw"])
            assert match and match.group(1) == old

OUT = HERE / "f6_f7_recovery.pdf"
c = canvas.Canvas(str(OUT), pagesize=(580, 300), pageCompression=1)
c.setTitle("F6 and F7 publication fault recovery")
INK = colors.HexColor("#182d42")
MUTED = colors.HexColor("#516879")
BLUE = colors.HexColor("#245b7a")
TEAL = colors.HexColor("#27756b")
WARM = colors.HexColor("#9b613b")
EDGE = colors.HexColor("#b4c3cd")
LIGHT = colors.HexColor("#f5f8fa")
PALE_BLUE = colors.HexColor("#eaf2f6")
PALE_GREEN = colors.HexColor("#ebf4ef")
PALE_WARM = colors.HexColor("#fbf2ec")


def text(x, y, s, size=9.5, bold=False, color=INK, center=False):
    c.setFont("Helvetica-Bold" if bold else "Helvetica", size)
    c.setFillColor(color)
    (c.drawCentredString if center else c.drawString)(x, y, s)


def box(x, y, w, h, fill=colors.white, border=EDGE):
    c.setFillColor(fill)
    c.setStrokeColor(border)
    c.setLineWidth(0.8)
    c.roundRect(x, y, w, h, 4, fill=1, stroke=1)


def arrow(x1, x2, y):
    c.setStrokeColor(MUTED)
    c.setFillColor(MUTED)
    c.setLineWidth(1.0)
    c.line(x1, y, x2 - 4.5, y)
    p = c.beginPath()
    p.moveTo(x2, y)
    p.lineTo(x2 - 5.5, y + 3)
    p.lineTo(x2 - 5.5, y - 3)
    p.close()
    c.drawPath(p, fill=1, stroke=0)


text(18, 280, "A-RECORD VALUES", 9, True, BLUE)
text(159, 280, f"OLD  {old}", 10, True, MUTED)
text(346, 280, f"NEW  {new}", 10, True, TEAL)
c.setStrokeColor(EDGE)
c.line(18, 268, 562, 268)
cols = [(77, 92, "BEFORE"), (181, 104, "PROCESS EXIT"),
        (297, 105, "RECOVERY"), (414, 148, "AFTER RECOVERY")]
for x, w, heading in cols:
    text(x + w / 2, 249, heading, 9.1, True, BLUE, True)

for y, name, desc in [(149, "F6", "PARTIAL"), (47, "F7", "LOST ACK")]:
    text(18, y + 57, name, 12, True, BLUE)
    text(18, y + 41, desc, 7.9, True, MUTED)
    for (x, w, _), fill in zip(cols, (LIGHT, PALE_WARM, PALE_BLUE, PALE_GREEN)):
        box(x, y, w, 80, fill)
    for first, second in [(169, 181), (285, 297), (402, 414)]:
        arrow(first, second, y + 40)
    text(87, y + 54, "Authority A: OLD", 9.1, True)
    text(87, y + 35, "Authority B: OLD", 9.1, True)
    text(424, y + 63, "Authorities A/B: NEW", 9.2, True, TEAL)
    text(424, y + 47, "Resolvers A/B: OLD", 9.2, True)
    text(424, y + 32, "NOERROR + AD", 9.1)
    text(424, y + 13, "5 / 5 trials recovered", 9.0, True, TEAL)

text(191, 206, "A: NEW   B: OLD", 9.2, True, WARM)
text(191, 188, "A reloaded; B", 9.0)
text(191, 174, "not installed", 9.0)
text(307, 206, "Install B", 9.5, True, BLUE)
text(307, 188, "Reload A and B", 9.0)
text(307, 173, "Persist ACK", 9.0)

text(191, 104, "A: NEW   B: NEW", 9.0, True, WARM)
text(191, 86, "Both loaded; ACK", 9.0)
text(191, 72, "not persisted", 9.0)
text(307, 104, "Match both hashes", 9.1, True, BLUE)
text(307, 86, "Persist ACK", 9.0)
text(307, 71, "No file reinstall", 9.0)

text(18, 28, "Authority values are direct queries; resolver OLD answers were cached.", 9.0, color=MUTED)
text(18, 13, "Each trial restored the preimage after the post-recovery observations.", 9.0, color=MUTED)
c.showPage()
c.save()
print(OUT)
