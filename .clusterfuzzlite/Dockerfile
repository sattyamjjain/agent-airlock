# ClusterFuzzLite build image for the Atheris targets in fuzz/ (.github/workflows/cflite.yml).
# The base is pinned by digest; Dependabot's docker updates move it.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:14e5e4959046013b03dd824d214812310842f5850604970781c59c7bdcb4082a
COPY . $SRC/agent-airlock
WORKDIR $SRC/agent-airlock
COPY .clusterfuzzlite/build.sh $SRC/
