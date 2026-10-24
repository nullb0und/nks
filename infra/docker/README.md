# infra/docker image catalog

This directory contains the three selectable v1 catalog images and their
metadata in [`catalog.yaml`](catalog.yaml):

- `ubuntu-python/` — Ubuntu 24.04 and Python 3.12.
- `node/` — Node.js 22 on Debian Bookworm slim.
- `build-tools/` — general native tooling: GCC/G++, make, Git and pkg-config.

Base images are pinned by digest and Ubuntu packages come from a dated snapshot
with explicit versions. Rebuild all three from the repository root with:

```sh
bash infra/dev/build-catalog.sh
```

The outputs are tagged `saw/<catalog-id>:1.0.0`, matching the metadata. The
smaller `sa-test-*` harness images live in [`../images/`](../images/) and are
built separately with `bash infra/dev/build-images.sh`. Catalog images remain
plain; the supervisor mounts the static runtime separately at session start.
