"""Load the reviewed image catalog used by supervisor session creation."""

import re
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

import yaml

_IMAGE_ID = re.compile(r"[a-z][a-z0-9-]{0,62}\Z")
_IMAGE_REF = re.compile(r"saw/[a-z][a-z0-9-]{0,62}:[0-9]+\.[0-9]+\.[0-9]+\Z")
_PUBLISHED_REF = re.compile(
    r"ghcr\.io/(?:[a-z0-9][a-z0-9._-]*/)+[a-z0-9][a-z0-9._-]*@sha256:[0-9a-f]{64}\Z"
)


def is_published_image(image: str) -> bool:
    return _PUBLISHED_REF.fullmatch(image) is not None


@dataclass(frozen=True)
class CatalogImage:
    id: str
    name: str
    description: str
    dockerfile: str
    image: str


class CatalogError(ValueError):
    """The image catalog is missing or malformed."""


class ImageCatalog:
    def __init__(self, images: dict[str, CatalogImage]) -> None:
        if not images:
            raise CatalogError("The image catalog must contain at least one image")
        self._images = images

    @classmethod
    def load(cls, path: Path | None = None) -> "ImageCatalog":
        catalog_path = path or _default_catalog_path()
        try:
            content = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as error:
            raise CatalogError("Unable to read the image catalog") from error
        if not isinstance(content, dict) or set(content) != {"version", "images"}:
            raise CatalogError("The image catalog has an invalid top-level structure")
        if content["version"] != 1 or not isinstance(content["images"], list):
            raise CatalogError("The image catalog version or images list is invalid")

        images: dict[str, CatalogImage] = {}
        references: set[str] = set()
        expected = {"id", "name", "description", "dockerfile", "image"}
        for record in content["images"]:
            if not isinstance(record, dict) or set(record) != expected:
                raise CatalogError("An image catalog entry has an invalid structure")
            if not all(isinstance(record[field], str) and record[field] for field in expected):
                raise CatalogError("Image catalog values must be nonempty strings")
            image = CatalogImage(**record)
            if not _IMAGE_ID.fullmatch(image.id) or not (
                _IMAGE_REF.fullmatch(image.image) or is_published_image(image.image)
            ):
                raise CatalogError("An image ID or reviewed image reference is invalid")
            if image.id in images or image.image in references:
                raise CatalogError("Image IDs and local image references must be unique")
            if (
                image.dockerfile.startswith("/")
                or ".." in Path(image.dockerfile).parts
                or not image.dockerfile.endswith("/Dockerfile")
            ):
                raise CatalogError("An image Dockerfile path is invalid")
            images[image.id] = image
            references.add(image.image)
        return cls(images)

    def resolve(self, image_id: str) -> CatalogImage:
        return self._images[image_id]

    def ids(self) -> tuple[str, ...]:
        return tuple(self._images)


def _default_catalog_path() -> Path:
    packaged = files("supervisor").joinpath("_catalog.yaml")
    if packaged.is_file():
        return Path(str(packaged))
    return Path(__file__).resolve().parents[3] / "infra" / "docker" / "catalog.yaml"
