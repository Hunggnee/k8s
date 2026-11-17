"""Regressions for readable image reports and complete paginated evidence."""
from collections import Counter
import importlib.util
from pathlib import Path
import re
import unittest

from report_module.generators import report_image as ri


def finding(reference_count=2):
    filename = "image_" + "long_source_name_" * 9 + ".json"
    return {
        "scope": "runtime", "severity": "HIGH", "fixed": "3.0.3",
        "src": "Werkzeug", "cve": "CVE-2024-34069", "cvss3": 7.5,
        "disputed": False, "binaries": ["Werkzeug"], "installed": "3.0.1",
        "title": "Example finding & evidence",
        "raw_refs": [{"file": "/saved/raw/" + filename, "sha256": "a" * 64,
                      "run_id": "saved-scan", "json_pointer": "/Results/0/Vulnerabilities/" + str(i)}
                     for i in range(reference_count)],
    }


def report_document(row, extra_css=""):
    table, _ = ri.detail_table([row], ri.SEVERITY_RANK["HIGH"], 100, "full.csv")
    return ('<!doctype html><html lang="vi"><head><meta charset="utf-8"><style>'
            + ri.CSS + extra_css + '</style></head><body><h1>Image report</h1>'
            + table + '</body></html>')


class ImageReportMarkup(unittest.TestCase):
    def test_advisory_and_every_reference_remain_readable_and_traceable(self):
        row = finding(4)
        table, count = ri.detail_table([row], ri.SEVERITY_RANK["HIGH"], 100, "full.csv")
        self.assertEqual(count, 1)
        self.assertEqual(table.count("<th>"), 7)
        summary = re.search(r'<tr class="finding-summary">(.*?)</tr>', table).group(1)
        self.assertEqual(len(re.findall(r"<td\b", summary)), 7)
        self.assertIn("Example finding &amp; evidence", table)
        self.assertEqual(table.count('class="raw-reference" colspan="7"'), 4)
        for ref in row["raw_refs"]:
            self.assertIn(Path(ref["file"]).name + "#" + ref["json_pointer"], table)
            self.assertIn("SHA-256: " + ref["sha256"], table)
            self.assertIn("scan run_id: " + ref["run_id"], table)

    def test_missing_reference_keeps_explicit_evidence_status(self):
        table, _ = ri.detail_table([finding(0)], ri.SEVERITY_RANK["HIGH"], 100, "full.csv")
        self.assertIn("Chưa có tham chiếu raw", table)
        self.assertIn('class="raw-reference" colspan="7"', table)


@unittest.skipUnless(importlib.util.find_spec("weasyprint"), "WeasyPrint is optional")
class ImageReportRenderedLayout(unittest.TestCase):
    def test_a4_keeps_all_long_references_inside_pages_across_page_breaks(self):
        from weasyprint import HTML
        row = finding(80)
        document = HTML(string=report_document(row)).render()
        self.assertGreater(len(document.pages), 1)
        rendered_references = []
        for page in document.pages:
            area = page._page_box
            for box in area.descendants():
                if box.__class__.__name__ != "TableCellBox":
                    continue
                self.assertGreater(box.width, 0)
                self.assertGreaterEqual(box.position_x, area.content_box_x() - 1)
                self.assertLessEqual(box.position_x + box.border_width(),
                                     area.content_box_x() + area.width + 1)
                if box.element.get("class") != "raw-reference":
                    continue
                self.assertGreater(box.width, area.width * 0.9)
                self.assertGreaterEqual(box.position_y, area.content_box_y() - 1)
                self.assertLessEqual(box.position_y + box.border_height(),
                                     area.content_box_y() + area.height + 1)
                rendered_references.append("".join(b.text for b in box.descendants()
                                                  if b.__class__.__name__ == "TextBox"))
        self.assertEqual(len(rendered_references), len(row["raw_refs"]))
        expected = Counter(Path(ref["file"]).name + "#" + ref["json_pointer"]
                           for ref in row["raw_refs"])
        observed = Counter(text.split(": ", 1)[1].rsplit(" [unverified]", 1)[0] for text in rendered_references)
        self.assertTrue(all("[unverified]" in text for text in rendered_references))
        self.assertEqual(observed, expected)

    def test_wide_screen_keeps_report_centered_and_tables_inside_body(self):
        from weasyprint import HTML
        row = finding(2)
        document = HTML(string=report_document(row, "\n@page { size: 1920px 1400px; margin: 0; }"),
                        media_type="screen").render()
        body = next(box for box in document.pages[0]._page_box.descendants()
                    if box.element_tag == "body")
        self.assertLessEqual(body.border_width(), 1121)
        self.assertGreater(body.border_box_x(), 300)
        for box in body.descendants():
            if box.__class__.__name__ == "TableCellBox":
                self.assertGreater(box.width, 0)
                self.assertGreaterEqual(box.position_x, body.content_box_x() - 1)
                self.assertLessEqual(box.position_x + box.border_width(),
                                     body.content_box_x() + body.width + 1)


if __name__ == "__main__":
    unittest.main()
