"""Validation and sanitisation of uploaded company logos.

Replaces the Phase 1 "logo_url" feature, in which the server downloaded an arbitrary,
user-supplied URL (SSRF: cloud metadata, internal services, ``file://`` reads). Now the
logo is uploaded once and the server never makes outbound requests on behalf of a user.

An uploaded file is treated as hostile:

1. size limit (enforced before decoding);
2. magic-byte allow-list (PNG / JPEG only) - the client-supplied name and Content-Type are
   ignored, so ``shell.php`` renamed to ``logo.png`` is rejected;
3. only the PNG and JPEG decoders are enabled in Pillow (smaller attack surface);
4. pixel-count limit checked from the header before decoding (decompression bombs) and a
   limit on the number of JPEG scans (a small progressive JPEG with tens of thousands of
   scans costs seconds of CPU to decode);
5. the image is fully decoded and **re-encoded** to a fresh PNG - appended payloads
   (PHP/JS polyglots), EXIF/GPS metadata, ICC profiles and text chunks are all dropped.
"""

from __future__ import annotations

from io import BytesIO

from PIL import Image, ImageOps, UnidentifiedImageError

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
JPEG_MAGIC = b"\xff\xd8\xff"
ALLOWED_FORMATS = ("PNG", "JPEG")
MAX_PIXELS = 4_000_000
MAX_OUTPUT_SIZE = (1200, 400)
# Start-of-scan marker. Inside entropy-coded JPEG data every 0xFF byte is stuffed with 0x00,
# so FF DA occurs only as a real marker; normal progressive JPEGs have about 10 scans.
JPEG_SOS_MARKER = b"\xff\xda"
MAX_JPEG_SCANS = 32


class InvalidImageError(ValueError):
    """The upload is not an acceptable image."""


def sanitize_logo(data: bytes, *, max_bytes: int) -> bytes:
    if not data:
        raise InvalidImageError("empty file")
    if len(data) > max_bytes:
        raise InvalidImageError("file too large")
    if not (data.startswith(PNG_MAGIC) or data.startswith(JPEG_MAGIC)):
        raise InvalidImageError("only PNG and JPEG images are accepted")
    if data.startswith(JPEG_MAGIC) and data.count(JPEG_SOS_MARKER) > MAX_JPEG_SCANS:
        raise InvalidImageError("too many JPEG scans")

    try:
        with Image.open(BytesIO(data), formats=ALLOWED_FORMATS) as probe:
            width, height = probe.size
            if width * height > MAX_PIXELS:
                raise InvalidImageError("image dimensions too large")
            probe.verify()

        with Image.open(BytesIO(data), formats=ALLOWED_FORMATS) as source:
            source.load()
            image = ImageOps.exif_transpose(source)
            has_alpha = image.mode in ("RGBA", "LA") or (image.mode == "P" and "transparency" in image.info)
            image = image.convert("RGBA" if has_alpha else "RGB")
            image.thumbnail(MAX_OUTPUT_SIZE)
            output = BytesIO()
            image.save(output, format="PNG", optimize=True)
    except InvalidImageError:
        raise
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError, Image.DecompressionBombError) as exc:
        raise InvalidImageError("file is not a valid image") from exc
    return output.getvalue()
