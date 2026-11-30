# SPDX-License-Identifier: EUPL-1.2
"""Render the lobby-and-homes seam register as two A3 landscape drawing sheets (SVG; PDF and PNG with cairosvg).

Sheet 1: the stack by trust zone, every seam numbered, coloured by phase, styled by status, findings flagged; a grid
frame so every seam and finding can be located, and a title block.
Sheet 2: who does what, step by step, by phase; every finding in plain words with where to look; the seam table.

    python tools/render_lobby_a3.py OUTDIR
"""
from __future__ import annotations

import html
import sys
import textwrap
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from check_lobby_seams import findings, load  # noqa: E402

W, H, M = 420, 297, 6                         # A3 landscape, frame margin (mm)
COLS, ROWS = 8, 6
BW, BH = 64, 15
PAPER, INK, INK2, MUTED, RULE = "#ffffff", "#1b2733", "#3d4a55", "#66737d", "#c5ced5"
FLAG = "#c62828"                              # reserved for findings, always with "!" and a number
PHASE = {1: ("#2a78d6", "Ask: the lobby"), 2: ("#eb6834", "Decide"), 3: ("#1baf7a", "Set up access"),
         4: ("#eda100", "Use and review"), 5: ("#e87ba4", "Change, end, recover"),
         6: ("#008300", "Keep the record")}
ZONE_FILL = {"untrusted": "#f6f6f4", "public": "#fbf8f1", "home": "#f0f4f7", "third_party": "#f3f6f2"}
HEAD = "Bahnschrift, 'DIN Alternate', 'Segoe UI', sans-serif"
BODY = "'Segoe UI', 'Helvetica Neue', Arial, sans-serif"
CHIP_AT: dict[str, str] = {}                  # seam id -> grid cell of its chip on sheet 1 (filled by sheet1)
KIND = [("GAP", "Nothing decides this yet"), ("CONTRADICTION", "Two rules disagree"),
        ("PUBLIC-SURFACE", "Reachable from the internet, and no record says so"),
        ("INBOUND", "Reachable from the internet, and no record says so"),
        ("RETENTION", "Personal data kept where no rule covers it"), ("NO-ACK", "Changes state without a receipt"),
        ("NEGATIVE", "A forbidden path exists")]


def esc(s) -> str:
    return html.escape(str(s), quote=True)


def t(x, y, s, size=2.2, weight="normal", fill=INK, anchor="start", face=BODY, italic=False):
    st = ' font-style="italic"' if italic else ""
    return (f'<text x="{x:.2f}" y="{y:.2f}" font-family="{face}" font-size="{size}" font-weight="{weight}" '
            f'fill="{fill}" text-anchor="{anchor}"{st}>{esc(s)}</text>')


def para(x, y, s, chars, size=1.9, lh=None, **kw):
    lh = lh or size * 1.32
    lines = textwrap.wrap(str(s), chars) or [""]
    return "".join(t(x, y + i * lh, ln, size, **kw) for i, ln in enumerate(lines)), len(lines) * lh


def cell(x, y) -> str:
    cw, rh = (W - 2 * M) / COLS, (H - 2 * M) / ROWS
    c = min(COLS, max(1, int((x - M) // cw) + 1))
    r = min(ROWS, max(1, int((y - M) // rh) + 1))
    return f"{'ABCDEF'[r - 1]}{c}"


def frame(sheet: int, title: str, subject: str, total: int = 3) -> list[str]:
    out = [f'<rect x="{M}" y="{M}" width="{W - 2 * M}" height="{H - 2 * M}" fill="none" stroke="{INK}" '
           f'stroke-width="0.5"/>']
    cw, rh = (W - 2 * M) / COLS, (H - 2 * M) / ROWS
    for c in range(COLS):
        x = M + (c + 0.5) * cw
        out += [t(x, M - 1.6, c + 1, 2.2, face=HEAD, fill=MUTED, anchor="middle"),
                t(x, H - M + 3.4, c + 1, 2.2, face=HEAD, fill=MUTED, anchor="middle")]
        if c:
            out += [f'<line x1="{M + c * cw}" y1="{M}" x2="{M + c * cw}" y2="{M + 2}" stroke="{INK}" stroke-width="0.3"/>',
                    f'<line x1="{M + c * cw}" y1="{H - M - 2}" x2="{M + c * cw}" y2="{H - M}" stroke="{INK}" '
                    f'stroke-width="0.3"/>']
    for r in range(ROWS):
        y = M + (r + 0.5) * rh
        out += [t(M - 3, y + 0.8, "ABCDEF"[r], 2.2, face=HEAD, fill=MUTED, anchor="middle"),
                t(W - M + 3, y + 0.8, "ABCDEF"[r], 2.2, face=HEAD, fill=MUTED, anchor="middle")]
        if r:
            out += [f'<line x1="{M}" y1="{M + r * rh}" x2="{M + 2}" y2="{M + r * rh}" stroke="{INK}" stroke-width="0.3"/>',
                    f'<line x1="{W - M - 2}" y1="{M + r * rh}" x2="{W - M}" y2="{M + r * rh}" stroke="{INK}" '
                    f'stroke-width="0.3"/>']
    # title block, bottom right
    bx, by, bw, bh = W - M - 112, H - M - 30, 112, 30
    out += [f'<rect x="{bx}" y="{by}" width="{bw}" height="{bh}" fill="{PAPER}" stroke="{INK}" stroke-width="0.5"/>',
            f'<line x1="{bx}" y1="{by + 13}" x2="{bx + bw}" y2="{by + 13}" stroke="{INK}" stroke-width="0.3"/>',
            f'<line x1="{bx + 56}" y1="{by + 13}" x2="{bx + 56}" y2="{by + bh}" stroke="{INK}" stroke-width="0.3"/>',
            f'<line x1="{bx}" y1="{by + 21.5}" x2="{bx + bw}" y2="{by + 21.5}" stroke="{INK}" stroke-width="0.3"/>',
            t(bx + 3, by + 6, title, 3.6, "bold", face=HEAD),
            t(bx + 3, by + 10.6, subject, 2.0, fill=INK2)]
    cells = [("Drawing", "Lobby A3"), ("Sheet", f"{sheet} of {total}"), ("Status", "draft, for review"),
             ("Date", "2026-11-28")]
    for i, (k, v) in enumerate(cells):
        cx, cy = bx + 3 + (i % 2) * 56, by + 16.4 + (i // 2) * 8.5
        out += [t(cx, cy, k, 1.6, fill=MUTED), t(cx, cy + 3.4, v, 2.4, "bold", face=HEAD)]
    out.append(t(bx, by - 1.6, "Source: docs/specs/lobby-homes.yaml. Drawn by tools/render_lobby_a3.py, findings "
                 "by tools/check_lobby_seams.py.", 1.55, fill=MUTED))
    return out


def svg(body: str) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}mm" height="{H}mm" viewBox="0 0 {W} {H}">'
            f'<rect width="{W}" height="{H}" fill="{PAPER}"/>{body}</svg>')


def bw(reg, cid):
    return min(BW, reg["zones"][reg["components"][cid]["zone"]]["w"] - 6)


def centre(reg, cid):
    c = reg["components"][cid]
    return c["x"] + bw(reg, cid) / 2, c["y"] + BH / 2


def edge(reg, cid, toward):
    c = reg["components"][cid]
    w = bw(reg, cid)
    cx, cy = c["x"] + w / 2, c["y"] + BH / 2
    dx, dy = toward[0] - cx, toward[1] - cy
    if abs(dx) * BH > abs(dy) * w:
        return cx + (w / 2 if dx > 0 else -w / 2), cy + dy * (w / 2) / max(abs(dx), 1e-6)
    return cx + dx * (BH / 2) / max(abs(dy), 1e-6), cy + (BH / 2 if dy > 0 else -BH / 2)


def finding_index(reg, found):
    """F-numbers in reading order of sheet 2, and which seams each one touches."""
    ids = {s["id"] for s in reg["seams"]}
    step_seams = {st["step"]: st["seams"] for st in reg["lifecycle"]}
    numbered, n = [], 0
    for kind, head in KIND:
        for f in (x for x in found if x["kind"] == kind):
            n += 1
            parts = [p.strip() for p in f["where"].split("/")]
            touched = [p for p in parts if p in ids]
            touched += [i for p in parts for i in step_seams.get(p, [])]
            numbered.append({**f, "n": n, "head": head, "seams": list(dict.fromkeys(touched))})
    return numbered


def sheet1(reg, nf) -> str:
    seam_flags: dict[str, list[int]] = {}
    for f in nf:
        for s in f["seams"]:
            seam_flags.setdefault(s, []).append(f["n"])
    fr = frame(3, "One lobby, several homes", "KeyClerk 0035 and 0036: every seam on one map")
    out = [t(M + 4, M + 8.5, "Where a person's request travels, and every seam it crosses", 5.2, "bold", face=HEAD),
            t(M + 4, M + 13.5, "Read left to right: a person asks in the public lobby, a home pulls the request in, "
              "decides, sets up access at its broker and the systems behind it. The heavy line is one person's main "
              "journey.", 2.2, fill=INK2)]
    for z in reg["zones"].values():
        out.append(f'<rect x="{z["x"]}" y="20" width="{z["w"]}" height="{H - M - 21}" fill="{ZONE_FILL[z["trust"]]}"/>')
        out.append(t(z["x"] + 2, 24.6, z["label"], 2.7, "bold", face=HEAD))
    for z in list(reg["zones"].values())[1:]:      # trust walls between zones
        out.append(f'<line x1="{z["x"] - 2}" y1="20" x2="{z["x"] - 2}" y2="{H - M - 1}" stroke="{INK}" '
                   f'stroke-width="0.6" stroke-dasharray="3 1.2"/>')
    seams = reg["seams"]
    pairs: dict = {}
    for s in seams:
        pairs.setdefault(frozenset((s["from"], s["to"])), []).append(s["id"])
    lines, chips = [], []
    taken = [(c["x"], c["y"], c["x"] + bw(reg, k), c["y"] + BH) for k, c in reg["components"].items()]
    taken.append((W - M - 112, H - M - 34, W - M, H - M))          # title block
    taken.append((11, 192, 57, 289))                                # legend

    def free(r):
        return all(r[2] < q[0] or r[0] > q[2] or r[3] < q[1] or r[1] > q[3] for q in taken)
    for s in seams:
        a, b = centre(reg, s["from"]), centre(reg, s["to"])
        p1, p2 = edge(reg, s["from"], b), edge(reg, s["to"], a)
        grp = pairs[frozenset((s["from"], s["to"]))]
        k = grp.index(s["id"])
        bend = (k - (len(grp) - 1) / 2) * 7.0
        mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
        nx, ny = -(p2[1] - p1[1]), p2[0] - p1[0]
        ln = max((nx * nx + ny * ny) ** 0.5, 1e-6)
        cx, cy = mx + nx / ln * bend, my + ny / ln * bend
        neg = s["status"] == "negative"
        col = "#9aa5ad" if neg else PHASE[s["phase"]][0]
        width = 0.95 if s.get("spine") else 0.42
        dash = {"decided": "", "draft": ' stroke-dasharray="2.2 1.1"', "gap": ' stroke-dasharray="0.5 1"',
                "negative": ' stroke-dasharray="0.8 1.2"'}[s["status"]]
        marker = "" if neg else f' marker-end="url(#a{s["phase"]})"'
        lines.append(f'<path d="M{p1[0]:.1f},{p1[1]:.1f} Q{cx:.1f},{cy:.1f} {p2[0]:.1f},{p2[1]:.1f}" fill="none" '
                     f'stroke="{col}" stroke-width="{width}" stroke-linecap="round"{dash}{marker}/>')
        label = s["id"] + ("?" if s["status"] == "gap" else "")
        cw = 1.45 * len(label) + 2.2
        fl = seam_flags.get(s["id"])
        ftxt = ("!" + ",".join(f"F{n}" for n in fl[:3]) + ("+" if len(fl) > 3 else "")) if fl else ""
        fw = 1.3 * len(ftxt) + 1.6 if fl else 0
        extra = (18 if neg else 0) + fw
        best = None
        for tt in (0.3, 0.38, 0.22, 0.46, 0.5, 0.15, 0.56, 0.62, 0.1, 0.7, 0.78, 0.86):
            lx = (1 - tt) ** 2 * p1[0] + 2 * (1 - tt) * tt * cx + tt ** 2 * p2[0]
            ly = (1 - tt) ** 2 * p1[1] + 2 * (1 - tt) * tt * cy + tt ** 2 * p2[1]
            rect = (lx - cw / 2 - 0.5, ly - (4.6 if fl else 2.2), lx + cw / 2 + extra + 0.8, ly + 2.2)
            if free(rect):
                best = (lx, ly, rect)
                break
        if best is None:
            tt = 0.5
            lx = (1 - tt) ** 2 * p1[0] + 2 * (1 - tt) * tt * cx + tt ** 2 * p2[0]
            ly = (1 - tt) ** 2 * p1[1] + 2 * (1 - tt) * tt * cy + tt ** 2 * p2[1]
            best = (lx, ly, (lx - cw / 2, ly - 2, lx + cw / 2 + extra, ly + 2))
        lx, ly, rect = best
        taken.append(rect)
        CHIP_AT[s["id"]] = cell(lx, ly)
        chips.append(f'<rect x="{lx - cw / 2:.1f}" y="{ly - 1.8:.1f}" width="{cw:.1f}" height="3.6" rx="0.4" '
                     f'fill="{PAPER}" stroke="{col}" stroke-width="{0.6 if s.get("spine") else 0.35}"/>')
        chips.append(t(lx, ly + 0.8, label, 2.1, "bold", INK, "middle", HEAD))
        if neg:
            chips.append(f'<path d="M{lx + cw / 2 + 0.6},{ly - 1.4} l2.4,2.8 M{lx + cw / 2 + 3},{ly - 1.4} l-2.4,2.8" '
                         f'stroke="{INK2}" stroke-width="0.45"/>')
            chips.append(t(lx + cw / 2 + 4, ly + 0.7, "must not exist", 1.7, fill=INK2, italic=True))
        if fl:
            fx = lx + cw / 2 + (16 if neg else 0.8)
            txt = ftxt
            chips.append(f'<rect x="{fx:.1f}" y="{ly - 4.4:.1f}" width="{fw:.1f}" height="3" rx="0.4" fill="{FLAG}"/>')
            chips.append(t(fx + fw / 2, ly - 2.25, txt, 1.75, "bold", "#ffffff", "middle", HEAD))
    out += lines
    for cid, c in reg["components"].items():
        w = bw(reg, cid)
        out.append(f'<rect x="{c["x"]}" y="{c["y"]}" width="{w}" height="{BH}" rx="0.6" fill="{PAPER}" '
                   f'stroke="{INK}" stroke-width="0.4"/>')
        out.append(t(c["x"] + 2, c["y"] + 5, c["label"], 2.6, "bold", face=HEAD))
        sub, _ = para(c["x"] + 2, c["y"] + 8.9, c["sub"], int(w / 0.98), 1.8, fill=MUTED)
        out.append(sub)
        if cid in reg.get("public_endpoints", {}):
            out.append(f'<rect x="{c["x"] + w - 12.5}" y="{c["y"] + 1.6}" width="11" height="3.6" rx="0.4" '
                       f'fill="none" stroke="{INK}" stroke-width="0.35"/>')
            out.append(t(c["x"] + w - 7, c["y"] + 4.3, "public", 1.8, "bold", INK, "middle", HEAD))
    out += chips
    # legend, in the empty part of the right zone
    lx, ly = 10, 190
    out.append(f'<rect x="{lx}" y="{ly}" width="45" height="99" fill="{PAPER}" stroke="{RULE}" stroke-width="0.3"/>')
    out.append(t(lx + 3, ly + 6, "How to read it", 3, "bold", face=HEAD))
    out.append(t(lx + 3, ly + 11, "Colour: the phase of the journey", 1.9, "bold", fill=INK2))
    for i, (n, (col, name)) in enumerate(PHASE.items()):
        y = ly + 15.5 + i * 4.3
        out.append(f'<line x1="{lx + 3}" y1="{y}" x2="{lx + 12}" y2="{y}" stroke="{col}" stroke-width="0.9" '
                   f'stroke-linecap="round"/>')
        out.append(t(lx + 14, y + 0.75, f"{n}  {name}", 2.0))
    y0 = ly + 45
    out.append(t(lx + 3, y0, "Line: how settled it is", 1.9, "bold", fill=INK2))
    for i, (dash, name) in enumerate([("", "decided in a record"), ("2.2 1.1", "draft (0035, 0036)"),
                                      ("0.5 1", "gap: nothing decides it (?)"),
                                      ("0.8 1.2", "must not exist (grey, crossed)")]):
        y = y0 + 4.5 + i * 4.3
        col = "#9aa5ad" if i == 3 else INK2
        d = f' stroke-dasharray="{dash}"' if dash else ""
        out.append(f'<line x1="{lx + 3}" y1="{y}" x2="{lx + 12}" y2="{y}" stroke="{col}" stroke-width="0.6"{d}/>')
        out.append(t(lx + 14, y + 0.75, name, 2.0))
    y1 = y0 + 24
    out += [f'<line x1="{lx + 3}" y1="{y1}" x2="{lx + 12}" y2="{y1}" stroke="{INK2}" stroke-width="1.1" '
            f'stroke-linecap="round"/>', t(lx + 14, y1 + 0.75, "one person's main journey", 2.0),
            f'<rect x="{lx + 3}" y="{y1 + 3}" width="9" height="3" rx="0.4" fill="{FLAG}"/>',
            t(lx + 7.5, y1 + 5.15, "!F3", 1.75, "bold", "#ffffff", "middle", HEAD),
            t(lx + 14, y1 + 5.2, "finding 3, see sheet 2", 2.0),
            t(lx + 3, y1 + 10.5, "Arrows point away from the side", 1.9, fill=INK2),
            t(lx + 3, y1 + 13.2, "that starts the connection.", 1.9, fill=INK2),
            t(lx + 3, y1 + 15.9, "Dashed walls: trust boundaries.", 1.9, fill=INK2)]
    defs = "".join(f'<marker id="a{n}" viewBox="0 0 6 6" refX="5.4" refY="3" markerWidth="3.6" markerHeight="3.6" '
                   f'orient="auto-start-reverse"><path d="M0,0 L6,3 L0,6 z" fill="{col}"/></marker>'
                   for n, (col, _) in PHASE.items())
    return svg(f"<defs>{defs}</defs>" + "".join(out + fr))


def sheet2(reg, nf) -> str:
    comp, by_id = reg["components"], {s["id"]: s for s in reg["seams"]}
    loc = {s["id"]: f"panel {s['phase']}" for s in reg["seams"]}
    fr = frame(2, "One lobby, several homes", "Who does what, what is still open, and every seam")
    out = [t(M + 4, M + 8.5, "Who does what, step by step, and what is still open", 5.2, "bold", face=HEAD),
            t(M + 4, M + 13.5, "Each step lists the seams that carry it (sheet 1 by phase, sheet 3 all at once). A step on a red outline rests on "
              "something nothing decides yet.", 2.2, fill=INK2)]
    # lanes by phase
    lanes = [("requester", "Requester"), ("partner", "Partner organisation"), ("sponsor", "Sponsor"), ("home", "Home")]
    steps = sorted(reg["lifecycle"], key=lambda s: s["phase"])
    x0, top, lane_h, sw = 34, 27, 9.2, 0.0
    cols_by_phase: dict[int, list] = {}
    for st in steps:
        cols_by_phase.setdefault(st["phase"], []).append(st)
    # columns: steps of a phase that share a lane go in separate columns
    layout, col = [], 0
    for ph, sts in cols_by_phase.items():
        start = col
        used: dict[str, int] = {}
        for st in sts:
            c = start + used.get(st["lane"], 0)
            used[st["lane"]] = used.get(st["lane"], 0) + 1
            layout.append((st, c))
        width = max(used.values())
        cols_by_phase[ph] = (start, width)
        col += width
    ncols = col
    sw = (W - M - 4 - x0) / ncols
    for li, (_lane, lname) in enumerate(lanes):
        y = top + li * lane_h
        out.append(f'<rect x="{M + 2}" y="{y}" width="{W - 2 * M - 4}" height="{lane_h}" '
                   f'fill="{"#f6f7f8" if li % 2 == 0 else PAPER}"/>')
        out.append(t(M + 4, y + lane_h / 2 + 0.8, lname, 2.2, "bold", INK2, face=HEAD))
    for ph, (start, width) in cols_by_phase.items():
        col_, name = PHASE[ph]
        x = x0 + start * sw
        out.append(f'<rect x="{x + 0.3}" y="{top - 5.2}" width="{width * sw - 0.6}" height="4.2" fill="{col_}"/>')
        out.append(t(x + 1.4, top - 2.2, f"{ph}  {name}", 2.1, "bold", "#ffffff", face=HEAD))
    for st, c in layout:
        li = [k for k, _ in lanes].index(st["lane"])
        x, y = x0 + c * sw + 0.4, top + li * lane_h + 0.7
        gap = any(by_id[i]["status"] == "gap" for i in st["seams"] if i in by_id)
        out.append(f'<rect x="{x}" y="{y}" width="{sw - 0.8}" height="{lane_h - 1.4}" rx="0.5" fill="{PAPER}" '
                   f'stroke="{FLAG if gap else PHASE[st["phase"]][0]}" stroke-width="{0.6 if gap else 0.4}"/>')
        tx, _ = para(x + 1, y + 2.6, st["step"], int((sw - 2) / 0.92), 1.75, lh=2.1)
        out.append(tx)
        out.append(t(x + 1, y + lane_h - 2.2, " ".join(st["seams"]), 1.6, "bold", INK2, face=HEAD))
    # findings, grouped in plain words
    fy, fx, fw = top + 4 * lane_h + 8, M + 4, 196
    out.append(t(fx, fy, f"What the register implies: {len(nf)} findings", 3.6, "bold", face=HEAD))
    out.append(t(fx, fy + 4.6, "Inferred from the register alone; they change when it does. Where to look: the seams "
                 "and their panel on sheet 1 (sheet 3 for the full map).", 1.9, fill=INK2))
    y, colx, last = fy + 10, fx, None
    for f in nf:
        if f["head"] != last:
            if y > H - M - 14:
                colx, y = colx + fw / 2 + 2, fy + 10
            out.append(t(colx, y, f["head"], 2.5, "bold", face=HEAD))
            y += 3.6
            last = f["head"]
        where = ", ".join(f"{s} ({loc.get(s, '?')})" for s in f["seams"]) or f["where"]
        body, hgt = para(colx + 7, y + 5.0, f["text"], 50, 1.75, lh=2.25)
        if y + hgt + 4 > H - M - 3:
            colx, y = colx + fw / 2 + 2, fy + 10
            body, hgt = para(colx + 7, y + 5.0, f["text"], 50, 1.75, lh=2.25)
        out.append(f'<rect x="{colx}" y="{y - 0.2}" width="6" height="3.2" rx="0.4" fill="{FLAG}"/>')
        out.append(t(colx + 3, y + 2.1, f"F{f['n']}", 1.8, "bold", "#ffffff", "middle", HEAD))
        out.append(t(colx + 7, y + 2.1, "Where: " + where, 1.75, "bold", INK2, face=HEAD))
        out.append(body)
        y += 5.0 + hgt + 1.6
    # seam table, grouped by phase
    tx0, ty = M + 4 + fw + 6, fy
    cols = [("Seam", 9), ("From, to", 42), ("Starts", 11), ("What crosses", 46), ("Rules", 22), ("Status", 10)]
    out.append(t(tx0, ty, "Every seam", 3.6, "bold", face=HEAD))
    out.append(t(tx0, ty + 4.6, "Grouped by phase. Authentication, failure and receipt are in the register.", 1.9,
                 fill=INK2))
    y = ty + 9.5
    x = tx0
    for name, w in cols:
        out.append(t(x, y, name, 1.8, "bold", MUTED, face=HEAD))
        x += w
    y += 1.3
    rh = 2.45
    for ph in sorted(PHASE):
        rows = [s for s in reg["seams"] if s["phase"] == ph]
        out.append(f'<rect x="{tx0}" y="{y + 0.4}" width="1.2" height="{rh * len(rows)}" fill="{PHASE[ph][0]}"/>')
        for s in rows:
            y += rh
            vals = [s["id"], f"{comp[s['from']]['label']}, {comp[s['to']]['label']}", s.get("init", ""), s["data"],
                    s["rules"], s["status"]]
            x = tx0
            for (name, w), v in zip(cols, vals, strict=True):
                v = str(v)
                mx = int(w / 0.8)
                v = v if len(v) <= mx else v[:mx - 1] + "..."
                xx = x + (2 if name == "Seam" else 0)
                face = HEAD if name == "Seam" else BODY
                fill = FLAG if name == "Status" and s["status"] == "gap" else INK
                out.append(t(xx, y, v, 1.55, "bold" if name == "Seam" else "normal", fill, face=face))
                x += w
        y += 0.9
    return svg("".join(out + fr))


def main(argv=None) -> int:
    outdir = Path((argv or sys.argv[1:] or ["."])[0])
    outdir.mkdir(parents=True, exist_ok=True)
    reg = load()
    nf = finding_index(reg, findings(reg))
    paths = []
    from lobby_a3_panels import sheet_panels
    for i, page in enumerate([sheet_panels(reg, nf), sheet2(reg, nf), sheet1(reg, nf)], 1):
        f = outdir / f"lobby-homes-a3-{i}.svg"
        f.write_text(page, encoding="utf-8")
        paths.append(f)
    try:
        import cairosvg
        from pypdf import PdfReader, PdfWriter
    except ImportError:
        print("wrote the SVG sheets (no cairosvg or pypdf: no PDF)")
        return 0
    writer = PdfWriter()
    for f in paths:
        cairosvg.svg2pdf(url=str(f), write_to=str(f.with_suffix(".pdf")))
        cairosvg.svg2png(url=str(f), write_to=str(f.with_suffix(".png")), output_width=4200)
        writer.append(PdfReader(str(f.with_suffix(".pdf"))))
    with open(outdir / "lobby-homes-a3.pdf", "wb") as fh:
        writer.write(fh)
    print(f"wrote {outdir / 'lobby-homes-a3.pdf'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
