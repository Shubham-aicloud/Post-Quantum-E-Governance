"""Validate an ID upload, then keep only a metadata-free 4:5 portrait."""
from io import BytesIO

from PIL import Image, ImageOps

MAX_BYTES = 2 * 1024 * 1024
MAX_PIXELS = 20_000_000


class PhotoError(ValueError):
    pass


def prepare_photo(files):
    if len(files) != 1 or not files[0].filename:
        raise PhotoError("Select one photograph for your Citizen ID Card.")
    raw = files[0].read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise PhotoError("Choose a photograph no larger than 2 MB.")
    try:
        with Image.open(BytesIO(raw), formats=("JPEG", "PNG")) as image:
            if image.width * image.height > MAX_PIXELS or max(image.size) > 10000:
                raise PhotoError("Use a smaller image, up to 20 megapixels and 10,000 pixels per side.")
            if getattr(image, "is_animated", False):
                raise PhotoError("Choose a still photograph.")
            image.verify()
        with Image.open(BytesIO(raw), formats=("JPEG", "PNG")) as image:
            oriented = ImageOps.exif_transpose(image)
            crop = ImageOps.fit(oriented.convert("RGBA"), (400, 500), Image.Resampling.LANCZOS)
            portrait = Image.new("RGB", crop.size, "white")
            portrait.paste(crop, mask=crop.getchannel("A"))
            output = BytesIO()
            portrait.save(output, "JPEG", quality=90)
            return output.getvalue()
    except PhotoError:
        raise
    except (Image.DecompressionBombError, OSError, SyntaxError, ValueError, EOFError, OverflowError) as exc:
        raise PhotoError("Choose a readable JPG or PNG photograph.") from exc
