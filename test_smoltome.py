#!/usr/bin/env python3
"""Smoke/regression tests for smoltome fix loop (TAM Stage 4/5 findings).

Run: python3 -m unittest test_smoltome -v
"""
import io
import json
import os
import sqlite3
import tempfile
import unittest
import zipfile

import smoltome


class ShortReadStream:
    """File-like that returns at most `n` bytes per read (pipes/sockets)."""

    def __init__(self, data, n):
        self._data, self._n, self._i = data, n, 0

    def read(self, size=-1):
        if self._i >= len(self._data):
            return b""
        chunk = self._data[self._i:self._i + self._n]
        self._i += len(chunk)
        return chunk


class BoomStream:
    def __init__(self):
        self.called = False

    def read(self, size=-1):
        if not self.called:
            self.called = True
            return b"y" * 100000
        raise OSError("boom")


def make_epub(path, chapter_text):
    container = (
        '<?xml version="1.0"?>'
        '<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
        '<rootfiles><rootfile full-path="OEBPS/content.opf" '
        'media-type="application/oebps-package+xml"/></rootfiles></container>'
    )
    opf = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<package xmlns="http://www.idpf.org/2007/opf" version="2.0">'
        '<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">'
        '<dc:title>Test Book</dc:title><dc:creator>Tester</dc:creator>'
        '<dc:language>en</dc:language>'
        '<meta name="cover" content="cover-img"/></metadata>'
        '<manifest>'
        '<item id="c1" href="ch1.xhtml" media-type="application/xhtml+xml"/>'
        '<item id="cover-img" href="cover.jpg" media-type="image/jpeg"/>'
        '</manifest>'
        '<spine><itemref idref="c1"/></spine></package>'
    )
    chapter = f"<html><body><h1>Chapter One</h1><p>{chapter_text}</p></body></html>"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("mimetype", "application/epub+zip")
        zf.writestr("META-INF/container.xml", container)
        zf.writestr("OEBPS/content.opf", opf)
        zf.writestr("OEBPS/ch1.xhtml", chapter)
        zf.writestr("OEBPS/cover.jpg", b"\xff\xd8\xff fake jpeg bytes")


class CdcTests(unittest.TestCase):
    def test_short_read_roundtrip(self):
        data = b"x" * 500000
        out = b"".join(smoltome.ContentDefinedChunker().chunk_stream(ShortReadStream(data, 1000)))
        self.assertEqual(out, data)

    def test_read_error_propagates_not_truncates(self):
        with self.assertRaises(OSError):
            b"".join(smoltome.ContentDefinedChunker().chunk_stream(BoomStream()))

    def test_empty_and_small_roundtrip(self):
        for data in (b"", b"a", b"hello world" * 100):
            out = b"".join(smoltome.ContentDefinedChunker().chunk_stream(io.BytesIO(data)))
            self.assertEqual(out, data)


class XssTests(unittest.TestCase):
    def test_snippet_is_escaped_then_highlighted(self):
        out = smoltome._highlight_snippet("<img src=x onerror=alert(1)> secretword world", ["secretword"])
        self.assertNotIn("<img", out)
        self.assertIn("&lt;img", out)
        self.assertIn("<mark>secretword</mark>", out)

    def test_dangerous_schemes_dropped(self):
        self.assertEqual(smoltome._safe_href("javascript:alert(1)"), "")
        self.assertEqual(smoltome._safe_href("data:text/html;base64,x"), "")
        self.assertEqual(smoltome._safe_href("https://example.com/x"), "https://example.com/x")
        self.assertEqual(smoltome._safe_img_src("data:text/html;base64,x"), "")
        self.assertEqual(smoltome._safe_img_src("data:image/png;base64,x"), "data:image/png;base64,x")

    def test_convert_html_strips_javascript_href(self):
        md = smoltome.convert_html('<html><body><p><a href="javascript:alert(1)">click</a></p></body></html>')
        self.assertNotIn("javascript:", md)


class ZipPathTests(unittest.TestCase):
    def test_percent_encoded_and_dotdot_hrefs(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("OEBPS/ch 1.xhtml", "hi")
            zf.writestr("OEBPS/chapters/ch2.xhtml", "hi2")
        buf.seek(0)
        zf = zipfile.ZipFile(buf)
        self.assertEqual(smoltome.resolve_zip_path(zf, "OEBPS", "ch%201.xhtml"), "OEBPS/ch 1.xhtml")
        self.assertEqual(
            smoltome.resolve_zip_path(zf, "OEBPS/sub", "../chapters/ch2.xhtml"),
            "OEBPS/chapters/ch2.xhtml",
        )


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault_path = os.path.join(self.tmp.name, "t.vault")
        self.mgr = smoltome.VaultManager(self.vault_path)

    def tearDown(self):
        try:
            self.mgr.close()
        finally:
            self.tmp.cleanup()

    def test_book_id_unicode(self):
        self.assertEqual(smoltome.sanitise_book_id("日本語の本.epub"), "日本語の本")
        self.assertEqual(smoltome.sanitise_book_id("café.epub"), "café")

    def test_sys_container_not_duplicated_on_resolve(self):
        for i in range(3):
            self.mgr.resolve_path(f"/missing-{i}")
        conn = sqlite3.connect(self.vault_path)
        count = conn.execute("SELECT COUNT(*) FROM collections WHERE name='_ROOT'").fetchone()[0]
        conn.close()
        self.assertLessEqual(count, 1)

    def test_password_fail_closed_on_corrupt_salt(self):
        self.mgr.set_password("hunter2")
        self.assertTrue(self.mgr.check_password("hunter2"))
        self.assertFalse(self.mgr.check_password("wrong"))
        conn = sqlite3.connect(self.vault_path)
        conn.execute("UPDATE vault_properties SET value='zz' WHERE key='salt'")
        conn.commit()
        conn.close()
        self.assertFalse(self.mgr.check_password("hunter2"))  # False, not raise

    def test_manifest_total_size_verified(self):
        smoltome.ensure_folder(self.mgr, "/books")
        smoltome.ensure_folder(self.mgr, "/books/x")
        self.mgr.write_asset("/books/x/test.txt", io.BytesIO(b"hello world"))
        self.assertEqual(smoltome.read_asset_bytes(self.mgr, "/books/x/test.txt"), b"hello world")
        conn = sqlite3.connect(self.vault_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT id, manifest FROM assets ORDER BY id DESC LIMIT 1").fetchone()
        manifest = json.loads(row["manifest"])
        manifest["total_size"] = 999
        conn.execute("UPDATE assets SET manifest=? WHERE id=?", (json.dumps(manifest), row["id"]))
        conn.commit()
        conn.close()
        self.mgr.path_cache.clear()
        self.mgr.manifest_cache.clear()
        with self.assertRaises(ValueError):
            smoltome.read_asset_bytes(self.mgr, "/books/x/test.txt")

    def _seed_chapter(self, book_id, text):
        smoltome._ensure_book_skeleton(self.mgr, book_id)
        smoltome.write_asset_bytes(
            self.mgr, smoltome.book_chapter_path(book_id, "ch.md"),
            text.encode("utf-8"), force=True,
        )

    def test_empty_reindex_clears_stale_tokens(self):
        self._seed_chapter("b1", "alphaunique bravo")
        self.mgr.index_search_content("b1", "ch.md", "alphaunique bravo")
        self.assertTrue(self.mgr.search_content("alphaunique"))
        self.mgr.index_search_content("b1", "ch.md", "123 !!! the and of")
        self.assertEqual(self.mgr.search_content("alphaunique"), [])

    def test_corrupt_positions_do_not_crash_search(self):
        self._seed_chapter("b1", "gammaunique delta")
        self.mgr.index_search_content("b1", "ch.md", "gammaunique delta")
        conn = sqlite3.connect(self.vault_path)
        conn.execute("UPDATE search_tokens SET positions='[]'")
        conn.commit()
        conn.close()
        self.assertEqual(self.mgr.search_content("gammaunique"), [])


class ConvertTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault_path = os.path.join(self.tmp.name, "lib.vault")
        self.epub_path = os.path.join(self.tmp.name, "Test Book.epub")
        self.mgr = smoltome.VaultManager(self.vault_path)

    def tearDown(self):
        try:
            self.mgr.close()
        finally:
            self.tmp.cleanup()

    def chapter_text(self, book_id):
        catalog = smoltome.load_book_catalog(self.mgr, book_id)
        raw = smoltome.read_asset_bytes(
            self.mgr, smoltome.book_chapter_path(book_id, catalog["chapters"][0]["file"])
        )
        return raw.decode("utf-8")

    def test_convert_then_reconvert_replaces_content(self):
        make_epub(self.epub_path, "alphaunique text here")
        entry = smoltome.process_epub(self.epub_path, self.mgr)
        self.assertIn("alphaunique", self.chapter_text(entry["book_id"]))

        make_epub(self.epub_path, "betaunique replaced text")
        entry2 = smoltome.process_epub(self.epub_path, self.mgr)
        self.assertEqual(entry2["book_id"], entry["book_id"])
        text = self.chapter_text(entry["book_id"])
        self.assertIn("betaunique", text)
        self.assertNotIn("alphaunique", text)

        hits = self.mgr.search_content("betaunique")
        self.assertTrue(hits)
        self.assertIn("betaunique", hits[0]["snippet"])


class UploadIdentityTests(unittest.TestCase):
    """Browser uploads arrive under temp paths; identity must follow the
    real filename, not the temp path (re-import replaces, never duplicates)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.mgr = smoltome.VaultManager(os.path.join(self.tmp.name, "lib.vault"))

    def tearDown(self):
        try:
            self.mgr.close()
        finally:
            self.tmp.cleanup()

    def _upload(self, display_name, text, tag):
        path = os.path.join(self.tmp.name, f"tmp-{tag}.epub")
        make_epub(path, text)
        return smoltome.process_epub(path, self.mgr, display_name=display_name)

    def test_reimport_same_name_replaces_same_book(self):
        e1 = self._upload("My Book!.epub", "alphaunique text", "a")
        e2 = self._upload("My Book!.epub", "betaunique text", "b")
        self.assertEqual(e1["book_id"], e2["book_id"])
        catalog = smoltome.load_book_catalog(self.mgr, e1["book_id"])
        raw = smoltome.read_asset_bytes(
            self.mgr, smoltome.book_chapter_path(e1["book_id"], catalog["chapters"][0]["file"]))
        self.assertIn("betaunique", raw.decode("utf-8"))
        self.assertNotIn("alphaunique", raw.decode("utf-8"))

    def test_colliding_display_names_get_distinct_books(self):
        e1 = self._upload("My Book!.epub", "alphaunique text", "a")
        e2 = self._upload("my--book.epub", "gammaunique text", "b")
        self.assertNotEqual(e1["book_id"], e2["book_id"])
        self.assertTrue(e2["book_id"].startswith("my_book"))


if __name__ == "__main__":
    unittest.main()
