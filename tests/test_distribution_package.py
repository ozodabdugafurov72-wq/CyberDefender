from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile
from scripts import build_distribution_package as package

class PackageManifestTests(unittest.TestCase):
    def test_valid_manifest(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "source").mkdir()
            (root / "source" / "one.py").write_text("pass")
            (root / "distribution-files.txt").write_text("source/one.py\n")
            with patch.object(package, "ROOT", root):
                archive = package.build(root / "dist" / "package.zip")
            with ZipFile(archive) as candidate:
                self.assertEqual(candidate.namelist(), ["source/one.py"])
                self.assertEqual(candidate.read("source/one.py"), b"pass")
            self.assertTrue(archive.with_suffix(".zip.sha256").is_file())

    def test_unsafe_or_duplicate_names_rejected_before_output(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src" / "one.py").write_text("pass")
            (root / "src" / "ONE.py").write_text("pass")
            manifests = ["src/one.py\nsrc/one.py", "src/one.py\nsrc/ONE.py",
                         "src/../src/one.py", "src//one.py", "./src/one.py",
                         "src\\one.py", "C:/one.py", "src/one.py\n\n", "src/CON"]
            with patch.object(package, "ROOT", root):
                for manifest in manifests:
                    with self.subTest(manifest=manifest):
                        (root / "distribution-files.txt").write_text(manifest)
                        output = root / "dist" / "package.zip"
                        with self.assertRaises(ValueError):
                            package.build(output)
                        self.assertFalse(output.exists())

    def test_parent_symlink_rejected_even_when_target_is_internal(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            (root / "src" / "one.py").write_text("pass")
            try:
                (root / "alias").symlink_to(root / "src", target_is_directory=True)
            except OSError:
                self.skipTest("symlinks unavailable")
            (root / "distribution-files.txt").write_text("alias/one.py")
            with patch.object(package, "ROOT", root), self.assertRaises(ValueError):
                package.build(root / "package.zip")

if __name__ == "__main__":
    unittest.main()
