# sa-test-alpine — musl counterpart of sa-test-ubuntu (see its Dockerfile);
# exercises the hardened harness against a non-glibc userland.
FROM alpine:3.22

LABEL org.opencontainers.image.title="sa-test-alpine" \
    org.opencontainers.image.description="SA harness test image: Alpine 3.22 + Python 3 (musl)"

RUN apk add --no-cache ca-certificates python3

# The harness runs everything as the fixed agent uid/gid 10001
# (--user 10001:10001); the passwd entry makes `id` resolve names.
RUN adduser -D -u 10001 sa

USER 10001:10001
WORKDIR /home/sa
CMD ["/bin/sh"]
