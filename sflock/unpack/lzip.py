import lzma
import os
import struct
import zlib

from sflock.abstracts import File, Unpacker
from sflock.config import MAX_TOTAL_SIZE

_LZIP_MAGIC = b"LZIP"
_HEADER_SIZE = 6
_TRAILER_SIZE = 20
_MIN_DICT_SIZE = 1 << 12
_MAX_DICT_SIZE = 1 << 29
_CHUNK_SIZE = 64 * 1024


def _decompress_lzip(data: bytes, max_size: int = MAX_TOTAL_SIZE) -> bytes:
    """Decompress one or more concatenated lzip v1 members using stdlib lzma."""
    view = memoryview(data)
    pos = 0
    total = len(view)
    out = bytearray()

    while pos < total:
        if total - pos < _HEADER_SIZE + _TRAILER_SIZE:
            raise ValueError("truncated lzip member")

        if view[pos : pos + 4] != _LZIP_MAGIC:
            if pos > 0:
                # Trailing non-lzip data after a valid member is ignored by lzip.
                break
            raise ValueError("invalid lzip magic")

        version = view[pos + 4]
        if version != 1:
            raise ValueError(f"unsupported lzip version: {version}")

        ds = view[pos + 5]
        base = 1 << (ds & 0x1F)
        dict_size = base - (base // 16) * ((ds >> 5) & 0x07)
        if not (_MIN_DICT_SIZE <= dict_size <= _MAX_DICT_SIZE):
            raise ValueError(f"invalid lzip dictionary size: {dict_size}")

        member_start = pos
        pos += _HEADER_SIZE

        decomp = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": dict_size}],
        )

        member_crc = 0
        member_data_size = 0

        while not decomp.eof:
            if pos >= total:
                raise ValueError("unexpected EOF in lzip stream")
            chunk = view[pos : pos + _CHUNK_SIZE]
            pos += len(chunk)

            remaining = max_size - len(out)
            if remaining <= 0:
                raise OverflowError("files_too_large")

            part = decomp.decompress(chunk, max_length=remaining)
            if part:
                out.extend(part)
                member_crc = zlib.crc32(part, member_crc)
                member_data_size += len(part)

            while not decomp.eof and decomp.needs_input is False:
                remaining = max_size - len(out)
                if remaining <= 0:
                    raise OverflowError("files_too_large")
                part = decomp.decompress(b"", max_length=remaining)
                if not part:
                    break
                out.extend(part)
                member_crc = zlib.crc32(part, member_crc)
                member_data_size += len(part)

        # Rewind over any bytes after the LZMA stream end-of-stream marker.
        pos -= len(decomp.unused_data)

        if total - pos < _TRAILER_SIZE:
            raise ValueError("truncated lzip trailer")

        expected_crc, expected_data_size, expected_member_size = struct.unpack_from("<IQQ", view, pos)
        pos += _TRAILER_SIZE

        if (member_crc & 0xFFFFFFFF) != expected_crc:
            raise ValueError("lzip CRC32 mismatch")
        if member_data_size != expected_data_size:
            raise ValueError("lzip data size mismatch")
        if (pos - member_start) != expected_member_size:
            raise ValueError("lzip member size mismatch")

    if not out and total > 0 and pos == 0:
        raise ValueError("empty lzip archive")

    return bytes(out)


class LzipFile(Unpacker):
    name = "lzip"
    exts = b".lz"
    magic = "lzip compressed data, version: 1"

    def supported(self):
        return True

    def unpack(self, password=None, duplicates=None):
        data = self.f.contents
        if not data:
            return []

        try:
            contents = _decompress_lzip(data)
        except OverflowError:
            self.f.error = "files_too_large"
            return []
        except (ValueError, lzma.LZMAError) as e:
            self.f.mode = "failed"
            self.f.error = e
            return []

        filename = self.f.filename
        if not filename and self.f.filepath:
            filename = os.path.basename(self.f.filepath)

        if isinstance(filename, str):
            filename = filename.encode("utf-8", "surrogateescape")

        if filename and filename.lower().endswith(b".tlz"):
            relapath = filename[:-4] + b".tar"
        elif filename and filename.lower().endswith(b".lz"):
            relapath = filename[:-3]
        elif filename:
            relapath = filename + b".out"
        else:
            relapath = b"extracted"

        entries = [File(relapath=relapath, contents=contents, password=password)]
        return self.process(entries, duplicates, password)
