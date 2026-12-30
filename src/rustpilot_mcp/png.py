"""Validate a bounded PNG and emit a fresh pixel-only PNG for MCP image output."""

import re
import struct
import zlib
from collections.abc import Iterator

_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_PNG_BYTES = 9 * 1024 * 1024
MAX_DIMENSION = 8192
MAX_PIXELS = 8_388_608
_MAX_INFLATED_BYTES = 32 * 1024 * 1024 + 8192 * 7
_MAX_CHUNKS = 4096
_ZLIB_BLOCK = 64 * 1024
_FORMATS = {0: (1, (1, 2, 4, 8, 16)), 2: (3, (8, 16)), 3: (1, (1, 2, 4, 8)),
            4: (2, (8, 16)), 6: (4, (8, 16))}
_ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
          (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
_CHUNK_NAME = re.compile(rb"[A-Za-z][A-Za-z][A-Z][A-Za-z]")


class InvalidPNG(ValueError):
    """Never retain input data in a diagnostic."""


def _require(ok: bool) -> None:
    if not ok:
        raise InvalidPNG("PNG failed validation.")


def valid_dimensions(width: object, height: object) -> bool:
    return (type(width) is int and type(height) is int and 0 < width <= MAX_DIMENSION
            and 0 < height <= MAX_DIMENSION and width * height <= MAX_PIXELS)


def _chunks(raw: bytes) -> Iterator[tuple[bytes, memoryview]]:
    view = memoryview(raw)
    offset = len(_SIGNATURE)
    for _ in range(_MAX_CHUNKS):
        _require(offset + 12 <= len(raw))
        size, kind = struct.unpack_from(">I4s", raw, offset)
        end = offset + size + 12
        _require(end <= len(raw) and _CHUNK_NAME.fullmatch(kind) is not None)
        _require(zlib.crc32(view[offset + 4:end - 4]) == struct.unpack_from(">I", raw, end - 4)[0])
        if kind == b"IEND":
            _require(size == 0 and end == len(raw))
        yield kind, view[offset + 8:end - 4]
        if kind == b"IEND":
            return
        offset = end
    raise InvalidPNG("PNG exceeded the chunk limit.")


def _image_parts(
    chunks: Iterator[tuple[bytes, memoryview]], color: int, depth: int,
) -> tuple[memoryview | None, memoryview | None, list[memoryview]]:
    palette = transparency = None
    data = []
    started = ended = False
    for kind, part in chunks:
        if kind == b"IDAT":
            _require(not ended and (color != 3 or palette is not None))
            started = True
            if part:
                data.append(part)
            continue
        ended |= started
        if kind == b"PLTE":
            _require(not started and palette is None and transparency is None and color in (2, 3, 6)
                     and 0 < len(part) <= 768 and len(part) % 3 == 0
                     and (color != 3 or len(part) // 3 <= 1 << depth))
            palette = part
        elif kind == b"tRNS":
            _require(not started and transparency is None and color in (0, 2, 3))
            if color == 3:
                _require(palette is not None and 0 < len(part) <= len(palette) // 3)
            else:
                _require(len(part) == (2 if color == 0 else 6)
                         and all(sample < 1 << depth for (sample,) in struct.iter_unpack(">H", part)))
            transparency = part
        elif kind == b"IEND":
            _require(bool(data))
            return palette if color == 3 else None, transparency, data
        else:
            # Drop ancillary data, but reject unknown critical chunks and
            # animation rather than interpreting a frame as a still image.
            _require(97 <= kind[0] <= 122 and kind not in (b"acTL", b"fcTL", b"fdAT"))
    raise InvalidPNG("PNG missing end of image.")


def _passes(width: int, height: int, bits: int, interlace: int) -> list[tuple[int, int, int]]:
    dims = []
    for x, y, dx, dy in _ADAM7 if interlace else ((0, 0, 1, 1),):
        if width > x and height > y:
            columns, rows = (width - x + dx - 1) // dx, (height - y + dy - 1) // dy
            dims.append((columns, rows, (columns * bits + 7) // 8))
    return dims


def _inflate(parts: list[memoryview], expected: int) -> Iterator[bytes]:
    decoder = zlib.decompressobj()
    remaining = expected
    for part in parts:
        for start in range(0, len(part), _ZLIB_BLOCK):
            pending: bytes | memoryview = part[start:start + _ZLIB_BLOCK]
            while pending:
                _require(not decoder.eof)
                block = decoder.decompress(pending, min(_ZLIB_BLOCK, remaining + 1))
                tail = decoder.unconsumed_tail
                _require(not decoder.unused_data and len(block) <= remaining
                         and (bool(block) or len(tail) < len(pending)))
                pending = tail
                remaining -= len(block)
                if block:
                    yield block
    while not decoder.eof:
        # Drain only a bounded amount of internally buffered output. Never
        # use decompressobj.flush(), whose length argument is not a cap.
        block = decoder.decompress(b"", min(_ZLIB_BLOCK, remaining + 1))
        _require(not decoder.unused_data and not decoder.unconsumed_tail and len(block) <= remaining
                 and (bool(block) or decoder.eof))
        remaining -= len(block)
        if block:
            yield block
    _require(remaining == 0)


def _paeth(a: int, b: int, c: int) -> int:
    pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def _unfilter(row: bytearray, previous: bytearray, stride: int, filter_type: int) -> None:
    _require(0 <= filter_type <= 4)
    if filter_type == 1:
        for i in range(stride, len(row)):
            row[i] = (row[i] + row[i - stride]) & 255
    elif filter_type == 2:
        for i, above in enumerate(previous):
            row[i] = (row[i] + above) & 255
    elif filter_type == 3:
        for i, above in enumerate(previous):
            left = row[i - stride] if i >= stride else 0
            row[i] = (row[i] + ((left + above) // 2)) & 255
    elif filter_type == 4:
        for i, above in enumerate(previous):
            left, upper_left = (row[i - stride], previous[i - stride]) if i >= stride else (0, 0)
            row[i] = (row[i] + _paeth(left, above, upper_left)) & 255


def _pixel_rows(parts: list[memoryview], dims: list[tuple[int, int, int]], bits: int,
                palette_size: int | None) -> Iterator[bytes]:
    expected = sum(rows * (stride + 1) for _, rows, stride in dims)
    _require(0 < expected <= _MAX_INFLATED_BYTES)
    stream = _inflate(parts, expected)
    pending = memoryview(b"")
    pixel_stride = (bits + 7) // 8
    for columns, rows, row_size in dims:
        previous = bytearray(row_size)
        padding = (-columns * bits) % 8
        for _ in range(rows):
            scanline = bytearray()
            while len(scanline) < row_size + 1:
                if not pending:
                    pending = memoryview(next(stream, b""))
                    _require(bool(pending))
                take = min(len(pending), row_size + 1 - len(scanline))
                scanline.extend(pending[:take])
                pending = pending[take:]
            row = scanline[1:]
            _unfilter(row, previous, pixel_stride, scanline[0])
            previous = row
            if palette_size is not None and palette_size < 1 << bits:
                if bits == 8:
                    _require(max(row) < palette_size)
                else:
                    mask = (1 << bits) - 1
                    _require(all(((row[column * bits // 8] >> (8 - bits - (column * bits % 8))) & mask) < palette_size
                                 for column in range(columns)))
            scanline[0] = 0  # Canonical output uses only the None filter.
            scanline[1:] = row
            if padding:
                scanline[-1] &= (0xff << padding) & 0xff  # No data in unused sample padding.
            yield bytes(scanline)
    # Advance past the final row to validate checksum, EOF and no surplus.
    _require(not pending and next(stream, None) is None)


def _chunk(kind: bytes, part) -> bytes:
    return (struct.pack(">I4s", len(part), kind) + bytes(part)
            + struct.pack(">I", zlib.crc32(part, zlib.crc32(kind))))


def canonical_png(raw: bytes, width: int, height: int) -> bytes:
    """Verify one complete PNG with the claimed dimensions, then re-encode it."""
    _require(valid_dimensions(width, height) and len(raw) <= MAX_PNG_BYTES and raw.startswith(_SIGNATURE))
    chunks = _chunks(raw)
    kind, header = next(chunks)
    _require(kind == b"IHDR" and len(header) == 13)
    w, h, depth, color, compression, filter_method, interlace = struct.unpack(">IIBBBBB", header)
    channels, depths = _FORMATS.get(color, (0, ()))
    _require((w, h) == (width, height) and depth in depths and compression == filter_method == 0 and interlace in (0, 1))
    palette, transparency, parts = _image_parts(chunks, color, depth)
    bits = channels * depth
    dims = _passes(width, height, bits, interlace)
    compressor = zlib.compressobj()
    encoded = bytearray()
    try:
        for scanline in _pixel_rows(parts, dims, bits, None if palette is None else len(palette) // 3):
            encoded.extend(compressor.compress(scanline))
            _require(len(encoded) <= MAX_PNG_BYTES)
        encoded.extend(compressor.flush())
    except zlib.error:
        raise InvalidPNG("PNG compressed stream failed validation.") from None
    output = [_SIGNATURE, _chunk(b"IHDR", header)]
    if palette is not None:
        output.append(_chunk(b"PLTE", palette))
    if transparency is not None:
        output.append(_chunk(b"tRNS", transparency))
    # Only metadata required to render the validated pixels is reconstructed.
    _require(sum(map(len, output)) + len(encoded) + 24 <= MAX_PNG_BYTES)
    output.extend((_chunk(b"IDAT", encoded), _chunk(b"IEND", b"")))
    return b"".join(output)
