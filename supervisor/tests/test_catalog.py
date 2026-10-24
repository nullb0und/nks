"""The packaged catalog is the validated source of selectable Docker images."""

from pathlib import Path

import pytest
import yaml
from supervisor.catalog import CatalogError, ImageCatalog

REPOSITORY = Path(__file__).resolve().parents[2]
CATALOG_PATH = REPOSITORY / "infra" / "docker" / "catalog.yaml"


def test_catalog_metadata_matches_existing_dockerfiles() -> None:
    catalog = ImageCatalog.load(CATALOG_PATH)
    assert catalog.ids() == ("ubuntu-python", "node", "build-tools")
    for image_id in catalog.ids():
        image = catalog.resolve(image_id)
        dockerfile = REPOSITORY / "infra" / "docker" / image.dockerfile
        source = dockerfile.read_text(encoding="utf-8")
        assert dockerfile.is_file()
        assert "FROM " in source and "@sha256:" in source
        assert image.image.startswith(f"saw/{image_id}:")


@pytest.mark.parametrize(
    "images",
    [
        [
            {
                "id": "invalid/id",
                "name": "X",
                "description": "X",
                "dockerfile": "x/Dockerfile",
                "image": "saw/x:1.0.0",
            }
        ],
        [
            {
                "id": "node",
                "name": "X",
                "description": "X",
                "dockerfile": "../Dockerfile",
                "image": "saw/x:1.0.0",
            }
        ],
        [
            {
                "id": "node",
                "name": "X",
                "description": "X",
                "dockerfile": "x/Dockerfile",
                "image": "saw/x:1.0.0",
            },
            {
                "id": "node",
                "name": "Y",
                "description": "Y",
                "dockerfile": "y/Dockerfile",
                "image": "saw/y:1.0.0",
            },
        ],
    ],
)
def test_catalog_rejects_invalid_metadata(tmp_path: Path, images: list[dict[str, str]]) -> None:
    path = tmp_path / "catalog.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "images": images}), encoding="utf-8")
    with pytest.raises(CatalogError):
        ImageCatalog.load(path)
