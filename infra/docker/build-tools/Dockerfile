# General native build tools on the same pinned Ubuntu snapshot as ubuntu-python.
FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac

ARG UBUNTU_SNAPSHOT=20260930T235959Z

RUN sed -i \
      -e "s|http://archive.ubuntu.com/ubuntu/|http://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|g" \
      -e "s|http://security.ubuntu.com/ubuntu/|http://snapshot.ubuntu.com/ubuntu/${UBUNTU_SNAPSHOT}/|g" \
      /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::https::Verify-Peer=false update \
    && apt-get -o Acquire::https::Verify-Peer=false install -y --no-install-recommends \
      ca-certificates=20240203 \
      gcc=4:13.2.0-7ubuntu1 \
      g++=4:13.2.0-7ubuntu1 \
      make=4.3-4.1build2 \
      git=1:2.43.0-1ubuntu7.3 \
      pkg-config=1.8.1-2build1 \
    && rm -rf /var/lib/apt/lists/*

LABEL org.opencontainers.image.title="Native build tools" \
      org.opencontainers.image.description="Ubuntu 24.04 with GCC, make, Git and pkg-config"

CMD ["bash"]
