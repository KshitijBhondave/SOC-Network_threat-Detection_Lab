#!/usr/bin/env python3
"""Generate the technical deep dive PDF from Markdown using only the stdlib.

Builds a minimal PDF (A4, FlateDecode-compressed content streams) with the
base-14 fonts Helvetica / Helvetica-Bold / Helvetica-Oblique / Courier.
"""
import re
import sys
import zlib

PAGE_W, PAGE_H = 595.28, 841.89
MARGIN = 56.7
CONTENT_W = PAGE_W - 2 * MARGIN
FOOTER_Y = 32.0

HELV = {}
HELV_BOLD = {}
# advance widths (per 1000 units) for ASCII 32..126
_HELV_W = {
    32: 278, 33: 278, 34: 355, 35: 556, 36: 556, 37: 889, 38: 667, 39: 191,
    40: 333, 41: 333, 42: 389, 43: 584, 44: 278, 45: 333, 46: 278, 47: 278,
    48: 556, 49: 556, 50: 556, 51: 556, 52: 556, 53: 556, 54: 556, 55: 556,
    56: 556, 57: 556, 58: 278, 59: 278, 60: 584, 61: 584, 62: 584, 63: 556,
    64: 1015, 65: 667, 66: 667, 67: 722, 68: 722, 69: 667, 70: 611, 71: 778,
    72: 722, 73: 278, 74: 500, 75: 667, 76: 556, 77: 833, 78: 722, 79: 778,
    80: 667, 81: 778, 82: 722, 83: 667, 84: 611, 85: 722, 86: 667, 87: 944,
    88: 667, 89: 667, 90: 611, 91: 278, 92: 278, 93: 278, 94: 469, 95: 556,
    96: 333, 97: 556, 98: 556, 99: 500, 100: 556, 101: 556, 102: 278, 103: 556,
    104: 556, 105: 222, 106: 222, 107: 500, 108: 222, 109: 833, 110: 556,
    111: 556, 112: 556, 113: 556, 114: 333, 115: 500, 116: 278, 117: 556,
    118: 500, 119: 722, 120: 500, 121: 500, 122: 500, 123: 334, 124: 260,
    125: 334, 126: 584,
}
_HELV_BOLD_W = {
    32: 278, 33: 333, 34: 474, 35: 556, 36: 556, 37: 889, 38: 722, 39: 238,
    40: 333, 41: 333, 42: 389, 43: 584, 44: 278, 45: 333, 46: 278, 47: 278,
    48: 556, 49: 556, 50: 556, 51: 556, 52: 556, 53: 556, 54: 556, 55: 556,
    56: 556, 57: 556, 58: 333, 59: 333, 60: 584, 61: 584, 62: 584, 63: 611,
    64: 975, 65: 722, 66: 722, 67: 722, 68: 722, 69: 667, 70: 611, 71: 778,
    72: 722, 73: 278, 74: 556, 75: 722, 76: 611, 77: 833, 78: 722, 79: 778,
    80: 667, 81: 778, 82: 722, 83: 667, 84: 611, 85: 722, 86: 667, 87: 944,
    88: 667, 89: 667, 90: 611, 91: 333, 92: 278, 93: 333, 94: 584, 95: 556,
    96: 333, 97: 556, 98: 611, 99: 556, 100: 611, 101: 556, 102: 333, 103: 611,
    104: 611, 105: 278, 106: 278, 107: 556, 108: 278, 109: 889, 110: 611,
    111: 611, 112: 611, 113: 611, 114: 389, 115: 556, 116: 333, 117: 611,
    118: 556, 119: 778, 120: 556, 121: 556, 122: 500, 123: 389, 124: 280,
    125: 389, 126: 584,
}
for _c in range(128):
    if _c not in HELV:
        HELV[_c] = _HELV_W.get(_c, 556)
        HELV_BOLD[_c] = _HELV_BOLD_W.get(_c, 556)
COURIER = {_c: 600 for _c in range(128)}


def esc(s):
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


TRANSLIT = {
    "→": "->", "←": "<-", "►": ">", "─": "-", "│": "|", "├": "+",
    "└": "+", "▼": "v", "▲": "^", "—": "-", "–": "-", "≥": ">=", "≤": "<=",
    "•": "-", "’": "'", "‘": "'", "“": '"', "”": '"', "…": "...",
    "·": "*", "±": "+-", "°": " deg", "✓": "[x]", "×": "x", "Δ": "D",
}


def translit(s):
    out = []
    for ch in s:
        if ord(ch) < 128:
            out.append(ch)
        elif ch in TRANSLIT:
            out.append(TRANSLIT[ch])
        else:
            out.append("?")
    return "".join(out)


class Writer:
    def __init__(self):
        self.pages = []          # list of content stream strings
        self.cur = []            # ops for current page
        self.y = PAGE_H - MARGIN
        self.page_no = 0
        self.new_page()

    def new_page(self):
        if self.page_no > 0:
            self.footer()
        self.page_no += 1
        self.pages.append(self.cur)
        self.cur = []
        self.y = PAGE_H - MARGIN

    def ensure(self, h):
        if self.y - h < MARGIN + FOOTER_Y:
            self.new_page()

    def gap(self, pt):
        self.y -= pt

    def footer(self):
        self.cur.append("BT /F1 7.5 Tf 0.5 0.5 0.5 rg %.2f %.2f Td (DNS Tunnel and Port Scan IDS - Technical Deep Dive) Tj ET" % (
            MARGIN, FOOTER_Y))
        self.cur.append("BT /F1 7.5 Tf 0.5 0.5 0.5 rg %.2f %.2f Td (Page %d) Tj ET" % (
            PAGE_W - MARGIN - 30, FOOTER_Y, self.page_no))

    def fill_rect(self, x, y, w, h, rgb):
        self.cur.append("q %s %.2f %.2f %.2f %.2f re f Q" % (rgb, x, y, w, h))

    def rule(self):
        self.y -= 4
        self.cur.append("q 0.55 0.55 0.55 RG 1 w %.2f %.2f m %.2f %.2f l S Q" % (
            MARGIN, self.y, PAGE_W - MARGIN, self.y))
        self.y -= 6

    def text(self, x, runs, size, lh, color=None, rgb=None):
        """runs: list of (text, style) with style in normal/bold/italic/code."""
        if color is None:
            color = rgb or "0.15 0.17 0.20"
        fname = {"normal": "F1", "bold": "F2", "italic": "F4", "code": "F3"}
        op = []
        for t, f in runs:
            op.append("/%s %.2f Tf %s" % (fname[f], size, color))
            op.append("( %s ) Tj" % esc(t))
        self.cur.append("BT " + " ".join(op) + " ET")
        self.y -= lh


def font_for(style):
    return {"normal": "F1", "bold": "F2", "italic": "F4", "code": "F3"}[style]


def width_table(style):
    return {"normal": HELV, "bold": HELV_BOLD, "italic": HELV, "code": COURIER}[style]


def run_width(text, style, size):
    w = width_table(style)
    return sum(w.get(ord(c), 556) for c in text) * size / 1000.0


INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`|_.+?_)")


def parse_inline(s):
    """-> list of (text, style)"""
    runs = []
    for part in INLINE.split(s):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            runs.append((translit(part[2:-2]), "bold"))
        elif part.startswith("`") and part.endswith("`"):
            runs.append((translit(part[1:-1]), "code"))
        elif part.startswith("_") and part.endswith("_"):
            runs.append((translit(part[1:-1]), "italic"))
        else:
            runs.append((translit(part), "normal"))
    return [r for r in runs if r[0]]


def tokenize(runs, size):
    toks = []
    for text, style in runs:
        words = text.split(" ")
        for i, w in enumerate(words):
            if w == "":
                continue
            toks.append((w, style))
            if i < len(words) - 1:
                toks.append((" ", style))
        if text.endswith(" "):
            toks.append((" ", style))
    out = []
    for w, style in toks:
        out.append((w, style, run_width(w, style, size) + (run_width(" ", style, size) if w == " " else 0)))
    return out


def wrap(toks, max_w):
    lines = []
    cur, cur_w = [], 0.0
    for t, style, tw in toks:
        if cur and cur_w + tw > max_w:
            lines.append(cur)
            cur, cur_w = [], 0.0
        if tw > max_w:
            sub = ""
            for ch in t:
                cw = run_width(ch, style, 10)
                if sub and run_width(sub, style, 10) + cw > max_w:
                    lines.append([(sub, style, run_width(sub, style, 10))])
                    sub = ""
                sub += ch
            if sub:
                cur.append((sub, style, run_width(sub, style, 10)))
                cur_w = run_width(sub, style, 10)
            continue
        cur.append((t, style, tw))
        cur_w += tw
    if cur:
        lines.append(cur)
    return [[(t, s) for t, s, _ in ln] for ln in lines]


def draw_runs(w, runs, size, lh, indent=0.0, color=None):
    toks = tokenize(runs, size)
    lines = wrap(toks, CONTENT_W - indent)
    if not lines:
        return
    for ln in lines:
        w.text(MARGIN + indent, ln, size, lh, color=color)


def main():
    md_path = sys.argv[1] if len(sys.argv) > 1 else "docs/TECHNICAL_DEEP_DIVE.md"
    out_path = sys.argv[2] if len(sys.argv) > 2 else "docs/TECHNICAL_DEEP_DIVE.pdf"

    with open(md_path, encoding="utf-8") as fh:
        text = fh.read()
    src_lines = text.splitlines()

    blocks = []
    i = 0
    n = len(src_lines)
    while i < n:
        line = src_lines[i].rstrip()
        s = line.strip()
        if not s:
            i += 1
            continue
        if s.startswith("```"):
            code = []
            i += 1
            while i < n and not src_lines[i].strip().startswith("```"):
                code.append(src_lines[i])
                i += 1
            i += 1
            blocks.append(("code", code))
        elif s.startswith("### "):
            blocks.append(("h3", s[4:]))
            i += 1
        elif s.startswith("## "):
            blocks.append(("h2", s[3:]))
            i += 1
        elif s.startswith("# "):
            blocks.append(("h1", s[2:]))
            i += 1
        elif s.startswith("> "):
            q = [s[2:]]
            i += 1
            while i < n and src_lines[i].strip().startswith("> "):
                q.append(src_lines[i].strip()[2:])
                i += 1
            blocks.append(("quote", " ".join(q)))
        elif s in ("---", "***"):
            blocks.append(("hr", None))
            i += 1
        elif s.startswith("- "):
            items = []
            while i < n and src_lines[i].strip().startswith("- "):
                items.append(src_lines[i].strip()[2:])
                i += 1
            blocks.append(("ul", items))
        elif re.match(r"^\d+\.\s", s):
            items = []
            while i < n and re.match(r"^\d+\.\s", src_lines[i].strip()):
                items.append(re.sub(r"^\d+\.\s", "", src_lines[i].strip()))
                i += 1
            blocks.append(("ol", items))
        else:
            para = [s]
            i += 1
            while i < n and src_lines[i].strip() and not re.match(
                r"^(#|```|>|---|\*|-\s|\d+\.\s)", src_lines[i].strip()):
                para.append(src_lines[i].strip())
                i += 1
            blocks.append(("p", " ".join(para)))

    w = Writer()

    for kind, payload in blocks:
        if kind == "h1":
            w.ensure(40)
            w.gap(8)
            runs = parse_inline(payload)
            w.text(MARGIN, [(translit(payload), "bold")], 20, 28,
                   color="0.05 0.12 0.30")
            w.text(MARGIN, [("Architecture, detection engineering and SOC workflow deep dive", "italic")],
                   10.5, 16, color="0.40 0.42 0.46")
            w.rule()
        elif kind == "h2":
            w.ensure(30)
            w.gap(12)
            w.text(MARGIN, [(translit(payload), "bold")], 13.5, 18,
                   color="0.10 0.22 0.45")
        elif kind == "h3":
            w.ensure(24)
            w.gap(8)
            w.text(MARGIN, parse_inline(payload), 11, 15,
                   color="0.10 0.22 0.45")
        elif kind == "p":
            w.gap(3)
            draw_runs(w, parse_inline(payload), 10, 13.5)
            w.gap(4)
        elif kind in ("ul", "ol"):
            w.gap(2)
            idx = 1
            for item in payload:
                w.ensure(14)
                if kind == "ul":
                    marker = "- "
                else:
                    marker = "%d. " % idx
                    idx += 1
                w.text(MARGIN, [(marker, "bold")], 10, 13.5, color="0.15 0.17 0.20")
                self_y = w.y
                draw_runs(w, parse_inline(item), 10, 13.5, indent=14)
            w.gap(4)
        elif kind == "quote":
            w.gap(3)
            w.fill_rect(MARGIN, w.y - 10, 3, 10, "0.70 0.75 0.82")
            draw_runs(w, [(translit(payload), "italic")], 10, 13.5, indent=14,
                      color="0.30 0.33 0.38")
            w.gap(4)
        elif kind == "code":
            w.gap(4)
            for cline in payload:
                w.ensure(14)
                t = translit(cline)
                if not t:
                    t = " "
                w.fill_rect(MARGIN, w.y - 8, CONTENT_W, 11, "0.93 0.94 0.96")
                draw_runs(w, [(t, "code")], 8.5, 12, indent=8,
                          color="0.20 0.22 0.28")
            w.gap(4)
        elif kind == "hr":
            w.rule()

    w.footer()
    w.pages.append(w.cur)

    # ---- assemble the PDF file ----
    objects = []  # (objnum, dict, stream_bytes_or_None)

    objects.append((1, "<< /Type /Catalog /Pages 2 0 R >>", None))
    kid_refs = "".join("%d 0 R " % (7 + 2 * k) for k in range(len(w.pages)))
    objects.append((2, "<< /Type /Pages /Kids [%s] /Count %d >>" % (kid_refs.strip(), len(w.pages)), None))

    fonts = [
        (3, "/F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"),
        (4, "/F2 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"),
        (5, "/F3 << /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"),
        (6, "/F4 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique /Encoding /WinAnsiEncoding >>"),
    ]
    for num, body in fonts:
        objects.append((num, "<< " + body.split(" /F")[1].strip() + " >>", None))

    stream_no = 7
    for k, content in enumerate(w.pages):
        data = zlib.compress("\n".join(content).encode("latin-1"))
        page_body = ("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] "
                     "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> "
                     "/Contents %d 0 R >>" % (PAGE_W, PAGE_H, stream_no + 1))
        objects.append((7 + 2 * k, page_body, None))
        objects.append((stream_no + 1, "<< /Length %d >>" % len(data), data))
        stream_no += 2

    out = ["%PDF-1.4"]
    offsets = {}
    pos = len(out[0]) + 1
    for num, body, data in objects:
        offsets[num] = pos
        lines = ["%d 0 obj" % num, body]
        if data is not None:
            lines += ["stream", data.decode("latin-1"), "endstream"]
        lines.append("endobj")
        for ln in lines:
            pos += len(ln) + 1
        out.extend(lines)

    xref_pos = pos
    out.append("xref")
    out.append("0 %d" % (len(objects) + 1))
    out.append("0000000000 65535 f ")
    for num, _, _ in objects:
        out.append("%010d 00000 n " % offsets[num])
    out.append("trailer")
    out.append("<< /Size %d /Root 1 0 R >>" % (len(objects) + 1))
    out.append("startxref")
    out.append(str(xref_pos))
    out.append("%%EOF")

    with open(out_path, "wb") as fh:
        fh.write("\n".join(out).encode("latin-1"))
    print("[+] wrote %s (%d pages)" % (out_path, len(w.pages)))


if __name__ == "__main__":
    main()
