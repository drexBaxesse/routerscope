"""PDF audit report with contents, bookmarks, charts and pictures."""
import os
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (Image, LongTable, PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

SEVERITY = {"CRITICAL": "#e6a1a1", "HIGH": "#f4b6a6", "MEDIUM": "#f8d9a0",
            "LOW": "#f6efb0", "INFORMATIONAL": "#dbe8f4"}
WIDTHS = {"Security findings": (2, 3, 2.5, 5, 4), "Module evidence": (2, 2.5, 2, 5),
          "Remediation recommendations": (2, 8, 3),
          "Device inventory": (3, 2, 3, 1.5, 1.5, 2), "CVE applicability and evidence": (2.3, 1.7, 2.3, 2, 5),
          "CVEs ruled out": (2, 2, 3, 6),
          "Device identification": (2, 2, 2.5, 2, 3.5),
          "Access points, repeaters and mesh": (3, 2, 2, 2, 4),
          "Limitations and failed operations": (2, 7)}
MAX_CELL = 1500  # keeps one row from outgrowing a page


class _Report(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        key = getattr(flowable, "bookmark", None)
        if key:
            title = flowable.getPlainText()
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(title, key, 0)
            self.notify("TOCEntry", (0, escape(title), self.page, key))


def _footer(canvas, doc):
    canvas.setFont("Helvetica", 7)
    canvas.drawString(doc.leftMargin, 25, "RouterScope - private: contains your network inventory")
    canvas.drawRightString(doc.pagesize[0] - doc.rightMargin, 25, f"Page {doc.page}")


def _chart(data) -> Drawing:
    height = 18 * len(data) + 30
    drawing, chart = Drawing(450, height), HorizontalBarChart()
    chart.x, chart.y, chart.width, chart.height = 120, 15, 300, height - 25
    chart.data = [[v for _, v in data][::-1]]
    chart.categoryAxis.categoryNames = [k for k, _ in data][::-1]
    chart.categoryAxis.labels.fontSize = 8
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(1, *(v for _, v in data))
    chart.valueAxis.valueStep = max(1, chart.valueAxis.valueMax // 5)
    chart.barLabelFormat, chart.barLabels.dx, chart.barLabels.fontSize = "%d", 8, 8
    chart.bars[0].fillColor = colors.HexColor("#4a7fb5")
    drawing.add(chart)
    return drawing


def write(path: Path, sections: dict[str, list[list[str]]], summary: str, pictures=(),
          reasons: dict[str, str] | None = None, charts: dict | None = None) -> None:
    """Each section is a table whose first row is its header."""
    styles = getSampleStyleSheet()
    styles["Heading2"].keepWithNext = styles["Heading3"].keepWithNext = 1
    cell = styles["BodyText"]
    cell.fontSize, cell.leading, cell.wordWrap = 8, 10, "CJK"
    count = 0

    def heading(title):
        nonlocal count
        count += 1
        paragraph = Paragraph(escape(title), styles["Heading2"])
        paragraph.bookmark = f"s{count}"
        return paragraph

    toc = TableOfContents()
    story = [Paragraph("Network Intelligence Master Report", styles["Title"]),
             Paragraph(f"{datetime.now().astimezone():%Y-%m-%d %H:%M %Z}", styles["Normal"]),
             Spacer(1, 12), toc, PageBreak(), heading("Executive summary"),
             Paragraph(escape(summary), styles["Normal"])]
    for title, data in (charts or {}).items():
        if data:
            story += [Paragraph(escape(title), styles["Heading3"]), _chart(data)]
    for title, picture in pictures:
        if isinstance(picture, Path):
            picture = Image(str(picture))
            picture._restrictSize(450, 560)
        story += [heading(title), picture]
    for title, rows in sections.items():
        story.append(heading(title))
        if len(rows) < 2:
            reason = (reasons or {}).get(title) or "None observed."
            story.append(Paragraph(escape(reason), styles["Normal"]))
            continue
        weights = WIDTHS.get(title)
        widths = [451 * w / sum(weights) for w in weights] if weights else None
        widths = widths or [451 / len(rows[0])] * len(rows[0])
        table = LongTable(
            [[Paragraph(escape(str(v)[:MAX_CELL]), cell) for v in row] for row in rows],
            colWidths=widths, repeatRows=1, splitInRow=1)
        style = [("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                 ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#cfe2f3")),
                 ("VALIGN", (0, 0), (-1, -1), "TOP")]
        style += [("BACKGROUND", (0, i), (0, i), colors.HexColor(SEVERITY[str(r[0])]))
                  for i, r in enumerate(rows) if r and str(r[0]) in SEVERITY]
        table.setStyle(TableStyle(style))
        story.append(table)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))  # private report
    _Report(str(path)).multiBuild(story, onFirstPage=_footer, onLaterPages=_footer)
