# SPDX-License-Identifier: EUPL-1.2
"""The journey in six panels: the same layout six times, each showing only one phase's seams over faint context."""
from __future__ import annotations

from render_lobby_a3 import (FLAG, HEAD, INK, INK2, M, MUTED, PAPER, PHASE, RULE, ZONE_FILL, frame, para,
                       svg, t)

PW, PH = 133, 118                              # panel size
PX = [M + 2, M + 2 + PW + 2.5, M + 2 + 2 * (PW + 2.5)]
PY = [20, 20 + PH + 4]
SY = 92 / 259                                  # vertical scale from the full map to a panel
BW, BH = 18, 5.6
# each zone gets its own column band in a panel (mm from the panel's left edge); home A has two columns
ZCOL = {"people": (2, 22), "public": (24.5, 22), "home_a": (49, 42), "home_b": (93.5, 19), "outside": (114, 18.5)}


def zone_band(zid):
    return ZCOL[zid]


def py(y):
    """Piecewise vertical scale: the busy top of the map (y 30 to 140) gets 55 mm, the sparse rest 37 mm."""
    return (y - 30) * 55 / 110 if y <= 140 else 55 + (y - 140) * 37 / 149


def to_panel(x, y, ox, oy, zone=None):
    if zone is None:
        return ox + 3, oy + 22 + py(y)
    x0, w = ZCOL[zone]
    col = 1 if zone == "home_a" and x >= 200 else 0
    width = w / 2 if zone == "home_a" else w
    return ox + x0 + col * width + (width - BW) / 2, oy + 22 + py(y)


def sheet_panels(reg, nf) -> str:
    comp, seams = reg["components"], reg["seams"]
    flags: dict[str, list[int]] = {}
    for f in nf:
        for s in f["seams"]:
            flags.setdefault(s, []).append(f["n"])
    fr = frame(1, "One lobby, several homes", "KeyClerk 0035 and 0036: the journey in six phases", total=3)
    out = [t(M + 4, M + 8.5, "How a request becomes access, and how access ends, in six steps", 5.2, "bold", face=HEAD),
           t(M + 4, M + 13.5, "The same layout six times; each panel draws only the seams of one phase. Read left to "
             "right, top to bottom. Sheet 3 has every seam on one map.", 2.2, fill=INK2)]
    for ph in range(1, 7):
        ox, oy = PX[(ph - 1) % 3], PY[(ph - 1) // 3]
        col, name = PHASE[ph]
        mine = [s for s in seams if s["phase"] == ph]
        used = {s["from"] for s in mine} | {s["to"] for s in mine}
        out.append(f'<rect x="{ox}" y="{oy}" width="{PW}" height="{PH}" fill="{PAPER}" stroke="{RULE}" stroke-width="0.3"/>')
        out.append(f'<rect x="{ox}" y="{oy}" width="{PW}" height="5.2" fill="{col}"/>')
        out.append(t(ox + 2, oy + 3.8, f"{ph}  {name}", 2.8, "bold", "#ffffff", face=HEAD))
        cap, _ = para(ox + 2, oy + 8.6, reg["panels"][ph], 98, 1.85, lh=2.35, fill=INK2)
        out.append(cap)
        # zones as faint columns
        for zid, z in reg["zones"].items():
            zx, zw = ox + ZCOL[zid][0], ZCOL[zid][1]
            out.append(f'<rect x="{zx:.1f}" y="{oy + 18.5}" width="{zw:.1f}" height="{PH - 20}" '
                       f'fill="{ZONE_FILL[z["trust"]]}"/>')
            zname = {"people": "People", "public": "Lobby", "home_a": "Home A", "home_b": "Home B",
                     "outside": "Third parties"}[zid]
            out.append(t(zx + 0.8, oy + 21, zname, 1.5, "bold", MUTED, face=HEAD))
        # seams
        pts = {}
        for cid, c in comp.items():
            x, y = to_panel(c["x"], c["y"], ox, oy, c["zone"])
            pts[cid] = (x, y)
        pairs: dict = {}
        for s in mine:
            pairs.setdefault(frozenset((s["from"], s["to"])), []).append(s["id"])
        taken = [(x, y, x + BW, y + BH) for cid, (x, y) in pts.items() if cid in used]
        lines, chips = [], []

        def edge(cid, toward, pts=pts):
            x, y = pts[cid]
            cx, cy = x + BW / 2, y + BH / 2
            dx, dy = toward[0] - cx, toward[1] - cy
            if abs(dx) * BH > abs(dy) * BW:
                return cx + (BW / 2 if dx > 0 else -BW / 2), cy + dy * (BW / 2) / max(abs(dx), 1e-6)
            return cx + dx * (BH / 2) / max(abs(dy), 1e-6), cy + (BH / 2 if dy > 0 else -BH / 2)

        for s in mine:
            a = (pts[s["from"]][0] + BW / 2, pts[s["from"]][1] + BH / 2)
            b = (pts[s["to"]][0] + BW / 2, pts[s["to"]][1] + BH / 2)
            p1, p2 = edge(s["from"], b), edge(s["to"], a)
            grp = pairs[frozenset((s["from"], s["to"]))]
            bend = (grp.index(s["id"]) - (len(grp) - 1) / 2) * 4.5
            mx, my = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
            nx, ny = -(p2[1] - p1[1]), p2[0] - p1[0]
            ln = max((nx * nx + ny * ny) ** 0.5, 1e-6)
            cx, cy = mx + nx / ln * bend, my + ny / ln * bend
            neg = s["status"] == "negative"
            c = "#9aa5ad" if neg else col
            dash = {"decided": "", "draft": ' stroke-dasharray="1.8 0.9"', "gap": ' stroke-dasharray="0.45 0.9"',
                    "negative": ' stroke-dasharray="0.7 1"'}[s["status"]]
            wdt = 0.75 if s.get("spine") else 0.4
            mk = "" if neg else f' marker-end="url(#p{ph})"'
            lines.append(f'<path d="M{p1[0]:.1f},{p1[1]:.1f} Q{cx:.1f},{cy:.1f} {p2[0]:.1f},{p2[1]:.1f}" fill="none" '
                         f'stroke="{c}" stroke-width="{wdt}" stroke-linecap="round"{dash}{mk}/>')
            label = s["id"] + ("?" if s["status"] == "gap" else "")
            cw = 1.25 * len(label) + 1.8
            fl = flags.get(s["id"])
            ftxt = ("!" + ",".join(f"F{n}" for n in fl[:2]) + ("+" if len(fl) > 2 else "")) if fl else ""
            fw = 1.1 * len(ftxt) + 1.2 if fl else 0
            spot = None
            for tt in (0.5, 0.4, 0.6, 0.3, 0.7, 0.22, 0.78, 0.15, 0.85):
                lx = (1 - tt) ** 2 * p1[0] + 2 * (1 - tt) * tt * cx + tt ** 2 * p2[0]
                ly = (1 - tt) ** 2 * p1[1] + 2 * (1 - tt) * tt * cy + tt ** 2 * p2[1]
                r = (lx - cw / 2 - 0.3, ly - 1.7, lx + cw / 2 + fw + 0.6 + (10 if neg else 0), ly + 1.7)
                if all(r[2] < q[0] or r[0] > q[2] or r[3] < q[1] or r[1] > q[3] for q in taken):
                    spot = (lx, ly, r)
                    break
            if spot is None:
                lx, ly = (p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2
                spot = (lx, ly, (lx - cw / 2, ly - 1.7, lx + cw / 2 + fw, ly + 1.7))
            lx, ly, r = spot
            taken.append(r)
            chips.append(f'<rect x="{lx - cw / 2:.1f}" y="{ly - 1.5:.1f}" width="{cw:.1f}" height="3" rx="0.3" '
                         f'fill="{PAPER}" stroke="{c}" stroke-width="{0.5 if s.get("spine") else 0.3}"/>')
            chips.append(t(lx, ly + 0.65, label, 1.75, "bold", INK, "middle", HEAD))
            if neg:
                chips.append(t(lx + cw / 2 + 0.6, ly + 0.6, "must not exist", 1.4, fill=INK2, italic=True))
            if fl:
                fx = lx + cw / 2 + 0.5 + (10 if neg else 0)
                chips.append(f'<rect x="{fx:.1f}" y="{ly - 1.3:.1f}" width="{fw:.1f}" height="2.6" rx="0.3" fill="{FLAG}"/>')
                chips.append(t(fx + fw / 2, ly + 0.55, ftxt, 1.45, "bold", "#ffffff", "middle", HEAD))
        out += lines
        for cid, (x, y) in pts.items():
            on = cid in used
            out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{BW}" height="{BH}" rx="0.4" '
                       f'fill="{PAPER if on else "none"}" stroke="{INK if on else "#cfd6db"}" '
                       f'stroke-width="{0.35 if on else 0.2}"/>')
            out.append(t(x + BW / 2, y + BH / 2 + 0.6, comp[cid]["short"], 1.6 if on else 1.45,
                         "bold" if on else "normal", INK if on else "#a9b3ba", "middle", HEAD))
        out += chips
    # legend strip, bottom left
    ly = PY[1] + PH + 5
    out.append(t(M + 4, ly, "How to read it", 2.6, "bold", face=HEAD))
    items = [("", "decided in a record"), ("1.8 0.9", "draft (0035, 0036)"), ("0.45 0.9", "gap: nothing decides it (?)")]
    x = M + 30
    for dash, lab in items:
        d = f' stroke-dasharray="{dash}"' if dash else ""
        out.append(f'<line x1="{x}" y1="{ly - 0.8}" x2="{x + 8}" y2="{ly - 0.8}" stroke="{INK2}" stroke-width="0.5"{d}/>')
        out.append(t(x + 10, ly, lab, 1.9))
        x += 48
    out.append(f'<line x1="{M + 30}" y1="{ly + 4.2}" x2="{M + 38}" y2="{ly + 4.2}" stroke="{INK2}" stroke-width="0.9" '
               f'stroke-linecap="round"/>')
    out.append(t(M + 40, ly + 5, "one person's main journey", 1.9))
    out.append(f'<rect x="{M + 78}" y="{ly + 3}" width="7" height="2.6" rx="0.3" fill="{FLAG}"/>')
    out.append(t(M + 81.5, ly + 4.85, "!F3", 1.45, "bold", "#ffffff", "middle", HEAD))
    out.append(t(M + 88, ly + 5, "finding 3 (sheet 2). Boxes in grey take no part in that phase. Arrows point away "
                 "from the side that starts the connection.", 1.9))
    defs = "".join(f'<marker id="p{n}" viewBox="0 0 6 6" refX="5.4" refY="3" markerWidth="3.4" markerHeight="3.4" '
                   f'orient="auto-start-reverse"><path d="M0,0 L6,3 L0,6 z" fill="{c}"/></marker>'
                   for n, (c, _) in PHASE.items())
    return svg(f"<defs>{defs}</defs>" + "".join(out + fr))
