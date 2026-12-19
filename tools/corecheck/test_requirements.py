"""Keep the local review traceable to the two owner-supplied v2.0 originals."""
from hashlib import sha256
from pathlib import Path
import re
import unittest
from xml.etree import ElementTree
from zipfile import ZipFile


DOCS = Path(__file__).resolve().parents[2] / "docs"
SPEC = DOCS / "requirements/Platform_Core_TZ_v2.0.docx"
PLAN = DOCS / "planning/Core_Migration_Plan_v2.0.docx"


def paragraphs(path):
    with ZipFile(path) as doc:
        root = ElementTree.fromstring(doc.read("word/document.xml"))
    word = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    return ["".join(t.text or "" for t in p.iter(word + "t")).strip()
            for p in root.iter(word + "p")]


class OriginalRequirements(unittest.TestCase):
    def test_source_versions(self):
        for path, digest in [
            (SPEC, "351ddbfc528facfa1bb6cddff2f5d52dc9eb9a3bbaa93e52578ffce8e3926d94"),
            (PLAN, "8595f56df25b400ad2586ac6cc87b067810741bebd7beedd28b86be04b24beb4"),
        ]:
            with self.subTest(path=path):
                self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)

    def test_matrix_has_one_row_for_every_original_id(self):
        ids = [p[:3] for p in paragraphs(SPEC) if re.match(r"^[A-Z][0-9]{2}\. ", p)]
        self.assertEqual(len(set(ids)), 46)
        matrix = (DOCS / "engineering/REQUIREMENTS_MATRIX.md").read_text()
        rows = [line.split("|")[1:-1] for line in matrix.splitlines() if line.startswith("| ")][2:]
        self.assertCountEqual([row[0].strip() for row in rows], ids)
        for row in rows:
            self.assertEqual(len(row), 4, row)
            self.assertTrue(all(cell.strip() for cell in row), row)

    def test_local_plan_retains_stage_numbers(self):
        stages = [p[:2] for p in paragraphs(PLAN) if re.match(r"^[0-9]{2} — ", p)]
        self.assertEqual(stages, [f"{i:02d}" for i in range(15)])
        local = (DOCS / "core-v2/PLAN.md").read_text()
        self.assertEqual(re.findall(r"^\| \[?(\d{2})\. ", local, re.M), stages)
