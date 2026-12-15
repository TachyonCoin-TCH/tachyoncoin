FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake pkg-config \
        libssl-dev libsodium-dev libsecp256k1-dev \
        nlohmann-json3-dev libcurl4-openssl-dev libleveldb-dev \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
RUN cmake -S . -B /tmp/build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /tmp/build -j --target tachyoncoin-node tachyon-miner tachyoncoin-wallet \
    && install -m 0755 /tmp/build/tachyoncoin-node /tmp/build/tachyon-miner /tmp/build/tachyoncoin-wallet /usr/local/bin/ \
    && rm -rf /tmp/build

EXPOSE 9732 9733
ENTRYPOINT ["tachyoncoin-node"]
