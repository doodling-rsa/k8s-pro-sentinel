"""Tiny diagram builder that writes .drawio.svg files.

A .drawio.svg is an SVG image (GitHub renders it in the README) that also
carries the draw.io model in its `content` attribute, so draw.io (desktop, web
or the VS Code extension) opens it as an editable diagram. Both views are
generated from the same nodes and edges here, so they always match.

Standard library only. Edges are orthogonal; their bends are written as
draw.io waypoints so draw.io draws them exactly as the SVG does.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from xml.sax.saxutils import escape

FONT = "Helvetica, Arial, sans-serif"
FONT_SIZE = 12
LINE_HEIGHT = 16
CHAR_W = 0.56 * FONT_SIZE  # rough average glyph width, used only to warn about overflow
INK = "#1F2937"
EDGE = "#475569"

# name: (fill, stroke)
PALETTE = {
    "actor": ("#F3F4F6", "#6B7280"),
    "k8s": ("#DBEAFE", "#2563EB"),
    "store": ("#E0F2FE", "#0284C7"),
    "op": ("#E0E7FF", "#4F46E5"),
    "out": ("#DCFCE7", "#16A34A"),
    "cli": ("#FEF3C7", "#D97706"),
    "warn": ("#FEE2E2", "#DC2626"),
    "group": ("#F8FAFC", "#94A3B8"),
    "opgroup": ("#EEF2FF", "#818CF8"),
    "decision": ("#FFF7ED", "#EA580C"),
}


@dataclass
class Node:
    id: str
    lines: list[str]
    x: float
    y: float
    w: float
    h: float
    kind: str = "op"
    shape: str = "box"  # box | pill | diamond | group
    bold_first: bool = True

    def point(self, side: str, frac: float = 0.5) -> tuple[float, float]:
        return {
            "top": (self.x + self.w * frac, self.y),
            "bottom": (self.x + self.w * frac, self.y + self.h),
            "left": (self.x, self.y + self.h * frac),
            "right": (self.x + self.w, self.y + self.h * frac),
        }[side]


@dataclass
class Edge:
    src: str
    dst: str
    src_side: str
    dst_side: str
    label: str = ""
    src_frac: float = 0.5
    dst_frac: float = 0.5
    dashed: bool = False


@dataclass
class Diagram:
    name: str
    width: int
    height: int
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    title: str = ""

    def node(self, *args, **kw) -> Node:
        n = Node(*args, **kw)
        self.nodes.append(n)
        return n

    def edge(self, *args, **kw) -> Edge:
        e = Edge(*args, **kw)
        self.edges.append(e)
        return e

    # ---------- geometry ----------

    def _route(self, e: Edge) -> list[tuple[float, float]]:
        a = self._by_id(e.src)
        b = self._by_id(e.dst)
        p1 = a.point(e.src_side, e.src_frac)
        p2 = b.point(e.dst_side, e.dst_frac)
        vert = {"top", "bottom"}
        if e.src_side in vert and e.dst_side in vert:
            if abs(p1[0] - p2[0]) < 0.5:
                return [p1, p2]
            mid = (p1[1] + p2[1]) / 2
            return [p1, (p1[0], mid), (p2[0], mid), p2]
        if e.src_side not in vert and e.dst_side not in vert:
            if abs(p1[1] - p2[1]) < 0.5:
                return [p1, p2]
            mid = (p1[0] + p2[0]) / 2
            return [p1, (mid, p1[1]), (mid, p2[1]), p2]
        if e.src_side not in vert:
            return [p1, (p2[0], p1[1]), p2]
        return [p1, (p1[0], p2[1]), p2]

    def _by_id(self, id_: str) -> Node:
        for n in self.nodes:
            if n.id == id_:
                return n
        raise KeyError(id_)

    def check(self) -> list[str]:
        problems = []
        for n in self.nodes:
            if n.shape == "group":
                continue
            usable = n.w - (40 if n.shape == "diamond" else 16)
            for i, line in enumerate(n.lines):
                width = len(line) * CHAR_W * (1.08 if i == 0 and n.bold_first else 1)
                if width > usable:
                    problems.append(f"{self.name}/{n.id}: line {line!r} ~{width:.0f}px > {usable:.0f}px")
            if len(n.lines) * LINE_HEIGHT > n.h - 8:
                problems.append(f"{self.name}/{n.id}: {len(n.lines)} lines do not fit height {n.h}")
        return problems

    # ---------- draw.io model ----------

    def _style(self, n: Node) -> str:
        fill, stroke = PALETTE[n.kind]
        common = f"html=1;whiteSpace=wrap;fillColor={fill};strokeColor={stroke};fontColor={INK};fontFamily=Helvetica;fontSize={FONT_SIZE};"
        if n.shape == "group":
            return common + "rounded=1;arcSize=3;dashed=1;verticalAlign=top;align=left;spacingLeft=12;spacingTop=4;fontStyle=1;container=0;"
        if n.shape == "pill":
            return common + "rounded=1;arcSize=50;"
        if n.shape == "diamond":
            return common + "rhombus;"
        return common + "rounded=1;arcSize=10;"

    def _label_html(self, n: Node) -> str:
        if n.shape == "group":
            return escape(n.lines[0])
        parts = []
        for i, line in enumerate(n.lines):
            t = escape(line) if line else "&nbsp;"
            parts.append(f"<b>{t}</b>" if i == 0 and n.bold_first else t)
        return "<br>".join(parts)

    def mxfile(self) -> str:
        mxfile = ET.Element("mxfile", host="k8s-pro-sentinel", type="device")
        diagram = ET.SubElement(mxfile, "diagram", id=self.name, name=self.title or self.name)
        model = ET.SubElement(diagram, "mxGraphModel", dx="0", dy="0", grid="1", gridSize="10",
                              guides="1", tooltips="1", connect="1", arrows="1", fold="1", page="1",
                              pageScale="1", pageWidth=str(self.width), pageHeight=str(self.height),
                              math="0", shadow="0")
        root = ET.SubElement(model, "root")
        ET.SubElement(root, "mxCell", id="0")
        ET.SubElement(root, "mxCell", id="1", parent="0")
        # Groups first so they sit behind everything else.
        for n in sorted(self.nodes, key=lambda n: n.shape != "group"):
            cell = ET.SubElement(root, "mxCell", id=n.id, value=self._label_html(n), style=self._style(n),
                                 vertex="1", parent="1")
            ET.SubElement(cell, "mxGeometry", x=_num(n.x), y=_num(n.y), width=_num(n.w), height=_num(n.h),
                          **{"as": "geometry"})
        for i, e in enumerate(self.edges):
            a, b = self._by_id(e.src), self._by_id(e.dst)
            ex, ey = _rel(a, e.src_side, e.src_frac)
            nx, ny = _rel(b, e.dst_side, e.dst_frac)
            style = (f"edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;html=1;endArrow=block;endFill=1;"
                     f"strokeColor={EDGE};fontColor={INK};fontFamily=Helvetica;fontSize=11;labelBackgroundColor=#FFFFFF;"
                     f"exitX={ex};exitY={ey};exitDx=0;exitDy=0;entryX={nx};entryY={ny};entryDx=0;entryDy=0;")
            if e.dashed:
                style += "dashed=1;"
            cell = ET.SubElement(root, "mxCell", id=f"e{i}", value=escape(e.label), style=style, edge="1",
                                 parent="1", source=e.src, target=e.dst)
            geo = ET.SubElement(cell, "mxGeometry", relative="1", **{"as": "geometry"})
            pts = self._route(e)[1:-1]
            if pts:
                arr = ET.SubElement(geo, "Array", **{"as": "points"})
                for x, y in pts:
                    ET.SubElement(arr, "mxPoint", x=_num(x), y=_num(y))
        return ET.tostring(mxfile, encoding="unicode")

    # ---------- SVG ----------

    def svg(self) -> str:
        out = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" '
            f'viewBox="0 0 {self.width} {self.height}" font-family="{FONT}" font-size="{FONT_SIZE}" '
            f'content="{escape(self.mxfile(), {chr(34): "&quot;"})}">',
            "<defs>",
            f'<marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">'
            f'<path d="M0,0 L10,5 L0,10 z" fill="{EDGE}"/></marker>',
            "</defs>",
            f'<rect x="0" y="0" width="{self.width}" height="{self.height}" rx="12" fill="#FFFFFF"/>',
        ]
        for n in sorted(self.nodes, key=lambda n: n.shape != "group"):
            out.append(self._svg_node(n))
        for e in self.edges:
            out.append(self._svg_edge(e))
        out.append("</svg>")
        return "\n".join(out) + "\n"

    def _svg_node(self, n: Node) -> str:
        fill, stroke = PALETTE[n.kind]
        parts = []
        if n.shape == "group":
            parts.append(f'<rect x="{_num(n.x)}" y="{_num(n.y)}" width="{_num(n.w)}" height="{_num(n.h)}" rx="8" '
                         f'fill="{fill}" stroke="{stroke}" stroke-dasharray="6 4"/>')
            parts.append(f'<text x="{_num(n.x + 12)}" y="{_num(n.y + 20)}" font-weight="700" fill="{INK}">{escape(n.lines[0])}</text>')
            return "\n".join(parts)
        if n.shape == "diamond":
            cx, cy = n.x + n.w / 2, n.y + n.h / 2
            pts = f"{_num(cx)},{_num(n.y)} {_num(n.x + n.w)},{_num(cy)} {_num(cx)},{_num(n.y + n.h)} {_num(n.x)},{_num(cy)}"
            parts.append(f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        else:
            rx = n.h / 2 if n.shape == "pill" else min(10, n.h * 0.1 + 4)
            parts.append(f'<rect x="{_num(n.x)}" y="{_num(n.y)}" width="{_num(n.w)}" height="{_num(n.h)}" rx="{_num(rx)}" '
                         f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>')
        cx = n.x + n.w / 2
        total = len(n.lines) * LINE_HEIGHT
        y0 = n.y + (n.h - total) / 2 + LINE_HEIGHT * 0.78
        for i, line in enumerate(n.lines):
            if not line:
                continue
            weight = ' font-weight="700"' if i == 0 and n.bold_first else ""
            parts.append(f'<text x="{_num(cx)}" y="{_num(y0 + i * LINE_HEIGHT)}" text-anchor="middle" fill="{INK}"{weight}>{escape(line)}</text>')
        return "\n".join(parts)

    def _svg_edge(self, e: Edge) -> str:
        pts = self._route(e)
        d = "M" + " L".join(f"{_num(x)},{_num(y)}" for x, y in pts)
        dash = ' stroke-dasharray="5 4"' if e.dashed else ""
        parts = [f'<path d="{d}" fill="none" stroke="{EDGE}" stroke-width="1.5"{dash} marker-end="url(#arrow)"/>']
        if e.label:
            lx, ly = _midpoint(pts)
            w = len(e.label) * 0.56 * 11 + 10
            parts.append(f'<rect x="{_num(lx - w / 2)}" y="{_num(ly - 9)}" width="{_num(w)}" height="18" rx="3" fill="#FFFFFF"/>')
            parts.append(f'<text x="{_num(lx)}" y="{_num(ly + 4)}" text-anchor="middle" font-size="11" fill="{INK}">{escape(e.label)}</text>')
        return "\n".join(parts)


def _midpoint(pts: list[tuple[float, float]]) -> tuple[float, float]:
    segs = [(pts[i], pts[i + 1]) for i in range(len(pts) - 1)]
    lengths = [abs(b[0] - a[0]) + abs(b[1] - a[1]) for a, b in segs]
    half = sum(lengths) / 2
    for (a, b), length in zip(segs, lengths):
        if half <= length and length > 0:
            t = half / length
            return a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t
        half -= length
    return pts[-1]


def _rel(n: Node, side: str, frac: float) -> tuple[str, str]:
    return {
        "top": (_num(frac), "0"),
        "bottom": (_num(frac), "1"),
        "left": ("0", _num(frac)),
        "right": ("1", _num(frac)),
    }[side]


def _num(v: float) -> str:
    return f"{v:.2f}".rstrip("0").rstrip(".")
