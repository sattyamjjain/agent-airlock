# ClusterFuzzLite build image for the Atheris targets in fuzz/ (.github/workflows/cflite.yml).
# The base is pinned by digest; Dependabot's docker updates move it.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:f0a6fbb1425d5b59cbcbb8ac3e0413e072d6a6a320bd81c5233fd2c79287aa8b
COPY . $SRC/agent-airlock
WORKDIR $SRC/agent-airlock
COPY .clusterfuzzlite/build.sh $SRC/
