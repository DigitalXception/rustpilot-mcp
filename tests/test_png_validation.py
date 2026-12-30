"""Offline PNG parser checks using synthetic chunks, scanlines, and pixels."""

import random
import struct
import unittest
import zlib

from rustpilot_mcp.png import MAX_DIMENSION, MAX_PNG_BYTES, InvalidPNG, canonical_png

_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _chunk(kind, body=b""):
    return struct.pack(">I4s", len(body), kind) + body + struct.pack(">I", zlib.crc32(kind + body))


def _png(idat, *, width=1, height=1, color=2, depth=8, interlace=0, before=(), between=(), after=()):
    if isinstance(idat, bytes):
        idat = (idat,)
    header = struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, interlace)
    chunks = [_chunk(b"IHDR", header), *before]
    for index, part in enumerate(idat):
        if index:
            chunks.extend(between)
        chunks.append(_chunk(b"IDAT", part))
    return _SIGNATURE + b"".join((*chunks, *after, _chunk(b"IEND")))


def _parts(raw):
    pos = len(_SIGNATURE)
    chunks = {}
    while pos < len(raw):
        size, kind = struct.unpack_from(">I4s", raw, pos)
        body = raw[pos + 8:pos + 8 + size]
        chunks.setdefault(kind, []).append(body)
        pos += size + 12
    return chunks


class PNGValidationTests(unittest.TestCase):
    def test_all_five_filters_reconstruct_canonical_pixels(self):
        filtered = bytes((0, 10, 20, 30, 1, 15, 10, 10, 2, 5, 5, 5,
                          3, 20, 10, 10, 4, 3, 8, 20))
        expected = bytes((0, 10, 20, 30, 0, 15, 25, 35, 0, 20, 30, 40,
                          0, 30, 40, 50, 0, 33, 48, 70))
        # Three grayscale pixels per row exercise both the left and upper
        # predictors across all five row filters.
        compressed = zlib.compress(filtered)
        source = _png((compressed[:1], compressed[1:4], compressed[4:]), width=3, height=5, color=0,
                      before=(_chunk(b"tEXt", b"Comment\0remove me"),), after=(_chunk(b"tIME", b"remove"),))
        result = canonical_png(source, 3, 5)
        parts = _parts(result)
        self.assertEqual(list(parts), [b"IHDR", b"IDAT", b"IEND"])
        self.assertEqual(zlib.decompress(b"".join(parts[b"IDAT"])), expected)
        self.assertEqual(canonical_png(result, 3, 5), result)

    def test_rgba_sub_filter_uses_full_pixel_stride(self):
        source = _png(zlib.compress(b"\x01\x11\x22\x33\x44\x99\x99\x99\x99"), width=2, color=6)
        result = canonical_png(source, 2, 1)
        self.assertEqual(zlib.decompress(_parts(result)[b"IDAT"][0]), b"\x00\x11\x22\x33\x44\xaa\xbb\xcc\xdd")

    def test_inflater_spans_output_buffers_and_input_chunks(self):
        rng = random.Random(1)
        rows = b"".join(b"\x00" + rng.randbytes(512 * 4) for _ in range(80))
        compressed = zlib.compress(rows)
        self.assertGreater(len(compressed), 128 * 1024)
        source = _png((compressed[:100_000], compressed[100_000:]), width=512, height=80, color=6)
        result = canonical_png(source, 512, 80)
        self.assertEqual(zlib.decompress(_parts(result)[b"IDAT"][0]), rows)

    def test_adam7_pass_geometry(self):
        # For a 2x2 image, just passes 1, 6 and 7 contain pixels.
        scanlines = b"\x00\x01\x00\x02\x01\x03\x01"
        source = _png(zlib.compress(scanlines), width=2, height=2, color=0, interlace=1)
        result = canonical_png(source, 2, 2)
        self.assertEqual(_parts(result)[b"IHDR"][0][-1], 1)
        self.assertEqual(zlib.decompress(_parts(result)[b"IDAT"][0]), b"\x00\x01\x00\x02\x00\x03\x04")

    def test_indexed_palette_and_transparency_preserved_but_padding_zeroed(self):
        palette = b"\x00\x00\x00\xff\xff\xff"
        source = _png(zlib.compress(b"\x00\x7f"), color=3, depth=1,
                      before=(_chunk(b"PLTE", palette), _chunk(b"tRNS", b"\x10")))
        parts = _parts(canonical_png(source, 1, 1))
        self.assertEqual(parts[b"PLTE"], [palette])
        self.assertEqual(parts[b"tRNS"], [b"\x10"])
        self.assertEqual(zlib.decompress(parts[b"IDAT"][0]), b"\x00\x00")

    def test_malformed_idat_with_correct_png_crc(self):
        for data in (b"not a zlib stream", b"\x78\x9c\xff", b"\x1f\x8b\x08\0"):
            with self.subTest(data_kind=data[:2]), self.assertRaises(InvalidPNG):
                canonical_png(_png(data), 1, 1)

    def test_truncated_zlib_and_incomplete_decoded_scanlines(self):
        good = zlib.compress(b"\x00\x30\x60\x90")
        for data in (good[:-1], good[:len(good) // 2], zlib.compress(b"\x00\x01")):
            with self.subTest(size=len(data)), self.assertRaises(InvalidPNG):
                canonical_png(_png(data), 1, 1)

    def test_unconsumed_or_trailing_compressed_data(self):
        good = zlib.compress(b"\x00\x30\x60\x90")
        for stream in (good + b"surplus", good + good, (good, b"x"), (good, good)):
            with self.subTest(kind=type(stream)), self.assertRaises(InvalidPNG):
                canonical_png(_png(stream), 1, 1)

    def test_overflow_after_valid_row_and_compression_bomb(self):
        for pixels in (b"\x00\x00\x00\x00\x00", b"\x00" * (4 * 1024 * 1024)):
            with self.subTest(size=len(pixels)), self.assertRaises(InvalidPNG):
                canonical_png(_png(zlib.compress(pixels)), 1, 1)

    def test_invalid_filter_and_invalid_palette_sample(self):
        with self.assertRaises(InvalidPNG):
            canonical_png(_png(zlib.compress(b"\x05\x00\x00\x00")), 1, 1)
        with self.assertRaises(InvalidPNG):
            canonical_png(_png(zlib.compress(b"\x00\xc0"), color=3, depth=2,
                               before=(_chunk(b"PLTE", b"\x00\x00\x00"),)), 1, 1)

    def test_mismatched_oversized_or_excessive_decode_dimensions(self):
        data = zlib.compress(b"\x00\x00\x00\x00")
        dimensions = [(1, 1, 2, 1), (MAX_DIMENSION + 1, 1, MAX_DIMENSION + 1, 1),
                      (MAX_DIMENSION, MAX_DIMENSION, MAX_DIMENSION, MAX_DIMENSION), (0, 1, 0, 1)]
        for width, height, claimed_w, claimed_h in dimensions:
            with self.subTest(width=width, height=height, claim=(claimed_w, claimed_h)), self.assertRaises(InvalidPNG):
                canonical_png(_png(data, width=width, height=height), claimed_w, claimed_h)
        # Pixel count is within bounds; 16-bit RGBA would inflate past the scanline byte budget.
        with self.assertRaises(InvalidPNG):
            canonical_png(_png(data, width=8192, height=1024, color=6, depth=16), 8192, 1024)

    def test_input_byte_bound_and_invalid_container(self):
        data = zlib.compress(b"\x00\x00\x00\x00")
        normal = _png(data)
        fixtures = (normal + b"trailing", normal[:-1], normal[:29] + b"\xff" + normal[30:],
                    _png((data[:2], data[2:]), between=(_chunk(b"tEXt", b"separator"),)),
                    _png(data, before=(_chunk(b"JUNK"),)), normal.ljust(MAX_PNG_BYTES + 1, b"\0"))
        for ix, source in enumerate(fixtures):
            with self.subTest(ix=ix), self.assertRaises(InvalidPNG):
                canonical_png(source, 1, 1)


if __name__ == "__main__":
    unittest.main()
