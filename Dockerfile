# Build image for mmbeltunnel with the new bee2evp BTLS stack.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PRODUCT_NAME=mmbeltunnel \
    PRODUCT_VERSION=3.0 \
    INSTALL_DIR=/opt/mmbeltunnel \
    OPENSSL_TAG=openssl-3.3.1

RUN apt-get update && apt-get install -y --no-install-recommends \
        git gcc make cmake python3 libconfig-dev dpkg ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

RUN chmod +x buildTunnel.sh build00.sh && ./buildTunnel.sh

CMD ["/bin/bash"]
