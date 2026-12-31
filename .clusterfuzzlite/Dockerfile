FROM gcr.io/oss-fuzz-base/base-builder:v1
RUN apt-get update && apt-get install -y --no-install-recommends \
      cmake pkg-config libssl-dev libsodium-dev libsecp256k1-dev \
      nlohmann-json3-dev libcurl4-openssl-dev libleveldb-dev libgtest-dev \
    && rm -rf /var/lib/apt/lists/*
RUN git init -q /opt/leveldb \
    && git -C /opt/leveldb fetch -q --depth 1 https://github.com/google/leveldb.git 99b3c03b3284f5886f9ef9a4ef703d57373e61be \
    && git -C /opt/leveldb checkout -q FETCH_HEAD
COPY . $SRC/tachyoncoin
WORKDIR $SRC/tachyoncoin
COPY .clusterfuzzlite/build.sh $SRC/build.sh
