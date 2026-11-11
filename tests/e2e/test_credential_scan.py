"""A saved image scan must inspect compressed layers and deleted historical content."""

import gzip
import io
import tarfile

import pytest
from e2e.credential_scan import assert_absent, assert_image_absent

SECRET = b"gateway-secret-canary"


def archive(entries: dict[str, bytes]) -> bytes:
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w") as output:
        for name, content in entries.items():
            member = tarfile.TarInfo(name)
            member.size = len(content)
            output.addfile(member, io.BytesIO(content))
    return result.getvalue()


@pytest.mark.parametrize("compressed", [False, True])
def test_deleted_secret_in_parent_layer_is_detected(compressed: bool) -> None:
    layer = archive({"secret": SECRET})
    image = archive(
        {
            "blobs/sha256/parent": gzip.compress(layer) if compressed else layer,
            "blobs/sha256/child": archive({".wh.secret": b""}),
        }
    )
    with pytest.raises(AssertionError, match="Credential reached guest storage"):
        assert_image_absent([image], [SECRET])


def test_safe_image_and_token_across_chunk_boundary() -> None:
    image = archive({"blobs/sha256/layer": gzip.compress(archive({"safe": b"hello"}))})
    assert_image_absent((image[i : i + 7] for i in range(0, len(image), 7)), [SECRET])
    with pytest.raises(AssertionError, match="Credential reached guest storage"):
        assert_absent([SECRET[:5], SECRET[5:]], [SECRET])


def test_unsupported_compression_fails_closed() -> None:
    image = archive({"blobs/sha256/layer": b"\x28\xb5\x2f\xfd"})
    with pytest.raises(AssertionError, match="Cannot inspect zstd"):
        assert_image_absent([image], [SECRET])
