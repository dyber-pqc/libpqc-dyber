# ClusterFuzzLite / OSS-Fuzz build image for libpqc-dyber.
# Base image pinned by digest (gcr.io/oss-fuzz-base/base-builder:v1).
FROM gcr.io/oss-fuzz-base/base-builder@sha256:97c95b82b75d46f22d35fcc8f9d1d70e8bd410ba0f234b2575560e5f00749433
RUN apt-get update && apt-get install -y --no-install-recommends cmake ninja-build
COPY . $SRC/libpqc-dyber
WORKDIR $SRC/libpqc-dyber
COPY .clusterfuzzlite/build.sh $SRC/
