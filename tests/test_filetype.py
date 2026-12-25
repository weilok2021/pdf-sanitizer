"""The file-type check: real books pass, disguised programs do not."""

import os
import struct
import tempfile
import tracemalloc
import unittest
import zipfile

from pdf_sanitizer import filetype
from tests import fixtures


class FileTypeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def make(self, name, data):
        path = os.path.join(self.dir.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def make_zip(self, name, entries):
        path = os.path.join(self.dir.name, name)
        with zipfile.ZipFile(path, "w") as zf:
            for entry, data in entries.items():
                zf.writestr(entry, data)
        return path

    # Real books pass.

    def test_pdf_passes(self):
        verdict = filetype.inspect(self.make("book.pdf", fixtures.risky_pdf()))
        self.assertTrue(verdict.ok)
        self.assertEqual(verdict.kind, "pdf")
        self.assertEqual(verdict.warnings, [])

    def test_epub_passes_and_notes_scripts(self):
        path = os.path.join(self.dir.name, "book.epub")
        fixtures.write_epub(path)
        verdict = filetype.inspect(path)
        self.assertTrue(verdict.ok)
        self.assertEqual(verdict.kind, "epub")
        self.assertIn("scripts", verdict.reason)

    @staticmethod
    def mobi(version):
        """A PalmDB header whose first record holds a MOBI header of `version`."""
        record0 = 96
        head = bytearray(b"\0" * 60 + b"BOOKMOBI" + b"\0" * 10 + record0.to_bytes(4, "big"))
        head += b"\0" * (record0 - len(head))
        head += b"\0" * 16 + b"MOBI" + b"\0" * 16 + version.to_bytes(4, "big") + b"\0" * 64
        return bytes(head)

    def test_classic_mobi_passes(self):
        verdict = filetype.inspect(self.make("book.mobi", self.mobi(6)))
        self.assertEqual((verdict.ok, verdict.kind), (True, "mobi"))

    def test_azw3_is_not_supported_yet(self):
        # MuPDF shows only the cover of a KF8 book, so the copy would be empty.
        verdict = filetype.inspect(self.make("book.azw3", self.mobi(8)))
        self.assertFalse(verdict.ok)
        self.assertIn("AZW3", verdict.what)

    def test_fb2_passes(self):
        data = b'\xef\xbb\xbf<?xml version="1.0"?>\n<FictionBook xmlns="x"></FictionBook>'
        verdict = filetype.inspect(self.make("book.fb2", data))
        self.assertEqual((verdict.ok, verdict.kind), (True, "fb2"))

    def test_cbz_passes(self):
        path = self.make_zip("comic.cbz", {"001.jpg": b"x", "002.png": b"y", "ComicInfo.xml": b"<x/>"})
        verdict = filetype.inspect(path)
        self.assertEqual((verdict.ok, verdict.kind), (True, "cbz"))

    def test_wrong_ending_is_a_warning_not_a_rejection(self):
        verdict = filetype.inspect(self.make("book.epub", fixtures.risky_pdf()))
        self.assertTrue(verdict.ok)
        self.assertEqual(verdict.kind, "pdf")
        self.assertTrue(any("'.epub'" in w for w in verdict.warnings))

    # Disguised programs fail.

    def test_windows_program_named_pdf_fails(self):
        verdict = filetype.inspect(self.make("book.pdf", b"MZ\x90\x00" + b"\0" * 200))
        self.assertFalse(verdict.ok)
        self.assertIn("Windows program", verdict.what)
        self.assertTrue(any("pretends to be '.pdf'" in w for w in verdict.warnings))

    def test_double_ending_is_flagged(self):
        verdict = filetype.inspect(self.make("book.pdf.exe", b"MZ" + b"\0" * 200))
        self.assertFalse(verdict.ok)
        self.assertTrue(any("Double ending" in w for w in verdict.warnings))

    def test_padded_name_is_flagged(self):
        verdict = filetype.inspect(self.make("book.pdf          .exe", b"MZ" + b"\0" * 200))
        self.assertTrue(any("pad the name" in w for w in verdict.warnings))

    def test_direction_trick_is_flagged(self):
        # Shows as "bookexe.pdf" in many file managers, but ends in .exe.
        verdict = filetype.inspect(self.make("book‮fdp.exe", b"MZ" + b"\0" * 200))
        self.assertFalse(verdict.ok)
        self.assertTrue(any("direction-control" in w for w in verdict.warnings))

    def test_script_with_a_document_marker_fails_by_its_ending(self):
        # Windows runs these on a double-click, whatever "%PDF-" a comment holds.
        samples = {
            "invoice.cmd": b"REM %PDF-1.7\r\ncalc.exe\r\n",
            "page.hta": b"<!-- %PDF-1.4 --><script>alert(1)</script>",
            "book.hta": b"<!-- <FictionBook> --><script>alert(1)</script>",
            "run.js": b"// %PDF-1.4\nWScript.Echo(1)",
            "x.settingcontent-ms": b"<!-- %PDF-1.4 -->",
            "book.pdf.vbs": b"' %PDF-1.4\n",
            "trailing.cmd. ": b"REM %PDF-1.7\r\n",
        }
        for name, data in samples.items():
            with self.subTest(name=name):
                verdict = filetype.inspect(self.make(name, data))
                self.assertFalse(verdict.ok)
                self.assertIn("runs as a program", verdict.what)

    def test_web_page_with_a_document_marker_fails_by_its_ending(self):
        for name in ("page.html", "page.htm", "page.svg", "page.mht"):
            with self.subTest(name=name):
                verdict = filetype.inspect(self.make(name, b"<!-- %PDF-1.4 --><script>alert(1)</script>"))
                self.assertFalse(verdict.ok)
                self.assertIn("web page", verdict.what)

    def test_other_programs_fail(self):
        samples = {
            "a.pdf": b"\x7fELF" + b"\0" * 60,
            "b.pdf": b"#!/bin/sh\nrm -rf ~\n",
            "c.pdf": b"\x4c\x00\x00\x00\x01\x14\x02\x00" + b"\0" * 60,
            "d.pdf": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 60,
            "e.pdf": b"\xcf\xfa\xed\xfe" + b"\0" * 60,
        }
        for name, data in samples.items():
            with self.subTest(name=name):
                self.assertFalse(filetype.inspect(self.make(name, data)).ok)

    def test_zip_hiding_a_program_fails(self):
        path = self.make_zip("book.zip", {"book.pdf": b"%PDF-1.7", "read me.pdf.lnk": b"x"})
        verdict = filetype.inspect(path)
        self.assertFalse(verdict.ok)
        self.assertIn("read me.pdf.lnk", verdict.reason)

    def test_epub_hiding_a_program_fails(self):
        files = fixtures.risky_epub()
        files["OEBPS/setup.exe"] = "MZ"
        path = os.path.join(self.dir.name, "book.epub")
        fixtures.write_epub(path, files)
        self.assertFalse(filetype.inspect(path).ok)

    def test_library_ms_in_zip_fails(self):
        # CVE-2025-24054: extracting this file type leaked Windows password hashes.
        path = self.make_zip("book.zip", {"book.library-ms": b"<xml/>"})
        self.assertFalse(filetype.inspect(path).ok)

    def test_plain_zip_of_a_book_is_rejected_with_its_contents(self):
        path = self.make_zip("book.zip", {"The Book.pdf": b"%PDF-1.7"})
        verdict = filetype.inspect(path)
        self.assertFalse(verdict.ok)
        self.assertIn("The Book.pdf", verdict.reason)

    def test_archives_and_web_pages_fail(self):
        samples = {
            "a.rar": b"Rar!\x1a\x07\x01\x00" + b"\0" * 20,
            "b.7z": b"7z\xbc\xaf\x27\x1c" + b"\0" * 20,
            "c.html": b"<!DOCTYPE html><html><script>x()</script></html>",
            "d.svg": b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>',
            "e.iso": b"\0" * 0x8001 + b"CD001" + b"\0" * 100,
        }
        for name, data in samples.items():
            with self.subTest(name=name):
                self.assertFalse(filetype.inspect(self.make(name, data)).ok)

    def test_office_files_are_not_supported_yet(self):
        docx = self.make_zip("report.docx", {"[Content_Types].xml": b"<x/>", "word/document.xml": b"<x/>"})
        old_doc = self.make("report.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 60)
        for path in (docx, old_doc):
            with self.subTest(path=os.path.basename(path)):
                verdict = filetype.inspect(path)
                self.assertFalse(verdict.ok)
                self.assertIn("Office files are not supported yet", verdict.reason)
                self.assertNotIn("program", verdict.reason)

    def test_djvu_is_not_supported_yet(self):
        verdict = filetype.inspect(self.make("scan.djvu", b"AT&TFORM\0\0\0\0DJVM"))
        self.assertFalse(verdict.ok)
        self.assertIn("DjVu", verdict.what)

    def test_empty_and_unknown_fail(self):
        self.assertFalse(filetype.inspect(self.make("empty.pdf", b"")).ok)
        self.assertFalse(filetype.inspect(self.make("noise.pdf", b"hello world")).ok)

    def test_zip_with_a_huge_list_of_files_fails_without_using_much_memory(self):
        # The list is read on the host, outside the sandbox's memory limit.
        entry = struct.pack("<4s6H3I5H2I", b"PK\x01\x02", 20, 20, 0, 0, 0, 33, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"a"
        entries = filetype.MAX_ZIP_LIST // len(entry) + 1
        listing = entry * entries
        start = b"PK\x03\x04" + b"\0" * 27
        end64 = struct.pack(
            "<4sQ2H2I4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, entries, entries, len(listing), len(start)
        )
        locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, len(start) + len(listing), 1)
        end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, len(listing), 0xFFFFFFFF, 0)
        path = self.make("book.epub", start + listing + end64 + locator + end)
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        verdict = filetype.inspect(path)
        self.assertFalse(verdict.ok)
        self.assertIn("huge list", verdict.what)
        self.assertLess(tracemalloc.get_traced_memory()[1], 3 * filetype.MAX_ZIP_LIST)

    def test_mimetype_that_unpacks_to_gigabytes_is_not_unpacked(self):
        # A file under 1 KB once used 800 MB here, on the host.
        size = 200 * 1024 * 1024
        for method in (zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
            with self.subTest(method=method):
                path = os.path.join(self.dir.name, "bomb.epub")
                with zipfile.ZipFile(path, "w", method) as zf, zf.open("mimetype", "w") as entry:
                    entry.write(b"application/epub+zip")
                    for _ in range(size // 2**20):
                        entry.write(bytes(2**20))
                with open(path, "rb") as f:
                    data = f.read()
                # Make the file claim that the entry is only 20 bytes long.
                data = data.replace(struct.pack("<I", size + 20), struct.pack("<I", 20))
                path = self.make("bomb.epub", data)
                tracemalloc.start()
                verdict = filetype.inspect(path)
                peak = tracemalloc.get_traced_memory()[1]
                tracemalloc.stop()
                self.assertFalse(verdict.ok)
                self.assertLess(peak, 5 * 1024 * 1024)

    def test_zip_with_a_few_thousand_files_is_still_read(self):
        path = self.make_zip("comic.cbz", {f"page{i:05}.jpg": b"" for i in range(5000)})
        self.assertEqual(filetype.inspect(path).kind, "cbz")

    def test_broken_zip_fails(self):
        verdict = filetype.inspect(self.make("book.epub", b"PK\x03\x04" + b"\xff" * 50))
        self.assertFalse(verdict.ok)


class NameWarningTest(unittest.TestCase):
    def test_normal_names_have_no_warnings(self):
        for name in ("book.pdf", "J. R. R. Tolkien - The Hobbit.epub", "vol.2.azw3", "notes.v1.2.pdf"):
            with self.subTest(name=name):
                self.assertEqual(filetype.name_warnings(name), [])


if __name__ == "__main__":
    unittest.main()
