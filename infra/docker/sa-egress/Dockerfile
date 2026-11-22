# The build script stages only the egress Python sources and the verified wheel.
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc

LABEL org.opencontainers.image.title="SA egress proxy"

RUN apk add --no-cache python3 \
    && python3 -c 'import sys; assert sys.version_info[:2] == (3, 12), sys.version' \
    && addgroup -S -g 10001 egress \
    && adduser -S -H -D -s /sbin/nologin -u 10001 -G egress egress \
    && mkdir -p /run/sa-egress
WORKDIR /opt/sa-egress
# Extract the locked pure-Python wheel without installing pip or adding a wheel layer.
RUN --mount=type=bind,source=websockets-16.1.1-py3-none-any.whl,target=/tmp/link.whl \
    echo '6abbd3e82c731c8e531714466acd5d87b5e88ac3243465337ba71d68e23ae7e3  /tmp/link.whl' \
        | busybox sha256sum -c \
    && python3 -m zipfile -e /tmp/link.whl /opt/sa-egress
COPY egress/ /opt/sa-egress/egress/
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
HEALTHCHECK --interval=1s --timeout=1s --start-period=2s --retries=3 \
    CMD busybox netstat -lnt | busybox awk -v addr="${SA_EGRESS_BIND_IP}:3128" '$4 == addr && $6 == "LISTEN" {found=1} END {exit !found}'
ENTRYPOINT ["python3", "-m", "egress"]
