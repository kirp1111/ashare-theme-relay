import shutil
import tempfile
import unittest
from pathlib import Path
from prompt_vault import ROOT, verify


class TestPromptVault(unittest.TestCase):
    def test_catalog(self):
        current, blobs = verify()
        self.assertEqual(len(blobs), 2)
        self.assertEqual(len(current), 1)
        self.assertEqual(current, {("RELAY", "4.3.2")})
        self.assertEqual((ROOT / "VERSION").read_text().strip(), "4.3.2")
        versions = {v["version"]: v["prompt_sha256"] for v, _ in blobs}
        self.assertEqual(versions, {
            "2026-12-13": "092a841682c0be7e7113e225b2bb26892afddd4ac617419fecda3a211f9a365c",
            "4.3.2": "17a5876b8107cb4effd83f7a096efec1615784a255faa3f47cdfb800aa57827b",
        })

    def test_reject_plaintext(self):
        with tempfile.TemporaryDirectory() as work:
            tmp = Path(work)
            shutil.copytree(ROOT / "prompts", tmp / "prompts")
            (tmp / "prompts" / "example.txt").write_text("synthetic")
            with self.assertRaisesRegex(ValueError, "plaintext"):
                verify(tmp)

    def test_reject_changed_record(self):
        with tempfile.TemporaryDirectory() as work:
            tmp = Path(work)
            shutil.copytree(ROOT / "prompts", tmp / "prompts")
            f = next((tmp / "prompts").rglob("prompt.enc"))
            f.write_bytes(f.read_bytes() + b"X")
            with self.assertRaisesRegex(ValueError, "Changed ciphertext"):
                verify(tmp)
