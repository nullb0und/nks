"""Inspect credential canaries in streams and Docker/OCI saved image layers."""

import gzip
import tarfile
from collections.abc import Iterable
from tempfile import SpooledTemporaryFile


def assert_absent(chunks: Iterable[bytes], forbidden: list[bytes]) -> None:
    tail = b""
    overlap = max(map(len, forbidden))
    for chunk in chunks:
        data = tail + chunk
        assert all(secret not in data for secret in forbidden), "Credential reached guest storage"
        tail = data[-overlap:]


def assert_image_absent(chunks: Iterable[bytes], forbidden: list[bytes]) -> None:
    # containerd exports OCI blobs as stored, including gzip-compressed layers.
    # Inspect all layers, including content hidden by a later layer's deletion.
    # Never extract archive paths onto the host filesystem.
    with SpooledTemporaryFile(max_size=8 * 1024 * 1024) as saved:

        def capture() -> Iterable[bytes]:
            for chunk in chunks:
                saved.write(chunk)
                yield chunk

        assert_absent(capture(), forbidden)
        saved.seek(0)
        with tarfile.open(fileobj=saved, mode="r:*") as archive:
            for member in archive:
                if not member.isfile():
                    continue
                stream = archive.extractfile(member)
                assert stream is not None
                with stream:
                    signature = stream.read(4)
                    stream.seek(0)
                    if signature.startswith(b"\x1f\x8b"):
                        with gzip.GzipFile(fileobj=stream) as decoded:
                            assert_absent(iter(lambda: decoded.read(65536), b""), forbidden)
                    elif signature == b"\x28\xb5\x2f\xfd":
                        raise AssertionError("Cannot inspect zstd layer with this scan")
