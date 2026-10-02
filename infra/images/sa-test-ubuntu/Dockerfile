# sa-test-ubuntu — plain Ubuntu 24.04 + Python (glibc), one of the two test
# images for the Docker harness (tests/harness/docker_fixture.py,
# infra/dev/run-hardened.sh, `just test-docker`). Deliberately minimal: the
# sandbox stories inject the runtime; the image only has to match the
# hardened flag set (a passwd entry for uid 10001, plus sleep/ls/sh).
FROM ubuntu:24.04

LABEL org.opencontainers.image.title="sa-test-ubuntu" \
    org.opencontainers.image.description="SA harness test image: Ubuntu 24.04 + Python 3 (glibc)"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 \
    && rm -rf /var/lib/apt/lists/*

# The harness runs everything as the fixed agent uid/gid 10001
# (--user 10001:10001); the passwd entry makes `id` resolve names.
RUN useradd --uid 10001 --user-group --create-home --shell /bin/bash sa

USER 10001:10001
WORKDIR /home/sa
CMD ["/bin/bash"]
