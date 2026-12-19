"""Run with python -m unittest discover -s portal -p test_id_photo.py -v"""
import io
import unittest
from types import SimpleNamespace

from PIL import Image

from id_photo import MAX_BYTES, PhotoError, prepare_photo


def upload(raw):
    return SimpleNamespace(filename="portrait.jpg", read=io.BytesIO(raw).read)


class PhotoTests(unittest.TestCase):
    def test_invalid(self):
        for files in ([], [upload(b"fake")], [upload(b"x" * (MAX_BYTES + 1))],
                      [upload(b"a"), upload(b"b")]):
            with self.assertRaises(PhotoError):
                prepare_photo(files)

    def test_portrait(self):
        for fmt in ("JPEG", "PNG"):
            source = io.BytesIO()
            Image.new("RGB", (600, 300), "blue").save(source, fmt)
            jpeg = prepare_photo([upload(source.getvalue())])
            with Image.open(io.BytesIO(jpeg)) as result:
                self.assertEqual(result.size, (400, 500))
                self.assertEqual(result.format, "JPEG")
                self.assertFalse(result.getexif())
