FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake ninja-build
RUN git clone --depth 1 https://github.com/dyber-pqc/libpqc-dyber libpqc-dyber
WORKDIR libpqc-dyber
RUN cp .clusterfuzzlite/build.sh $SRC/
