FROM gcr.io/oss-fuzz-base/base-builder:v1
RUN apt-get update && apt-get install -y --no-install-recommends \
      cmake pkg-config libssl-dev libsodium-dev libsecp256k1-dev \
      nlohmann-json3-dev libcurl4-openssl-dev libleveldb-dev libgtest-dev \
    && rm -rf /var/lib/apt/lists/*
COPY . $SRC/tachyoncoin
WORKDIR $SRC/tachyoncoin
COPY .clusterfuzzlite/build.sh $SRC/build.sh
