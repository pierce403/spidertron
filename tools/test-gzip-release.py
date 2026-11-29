#!/usr/bin/env python3
"""Unit tests for tools/gzip-release.py deterministic framing and size bounds."""
import gzip
import importlib.util
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gzip_release", ROOT / "tools/gzip-release.py")
gzip_release = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(gzip_release)


def main() -> int:
    sample = b"spidertron-release-payload\n" * 4096
    out1 = io.BytesIO()
    out2 = io.BytesIO()
    gzip_release.compress_stream(io.BytesIO(sample), out1)
    gzip_release.compress_stream(io.BytesIO(sample), out2)
    assert out1.getvalue() == out2.getvalue(), "gzip-release must be byte-for-byte deterministic"
    assert gzip.decompress(out1.getvalue()) == sample, "round-trip decompression mismatch"

    too_big = io.BytesIO(b"A" * 1025)
    try:
        gzip_release.compress_stream(too_big, io.BytesIO(), max_input_bytes=1024)
    except ValueError as err:
        assert "exceeds 1024 bytes" in str(err)
    else:
        raise AssertionError("expected ValueError when input exceeds max_input_bytes")

    print("test-gzip-release: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
