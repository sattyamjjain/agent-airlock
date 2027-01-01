# ClusterFuzzLite build image for the Atheris targets in fuzz/ (.github/workflows/cflite.yml).
# The base is pinned by digest; Dependabot's docker updates move it.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:305dcef4d002898941a92580ab0014cacecf6a6ea368abc9a9707cbf979e1c9d
COPY . $SRC/agent-airlock
WORKDIR $SRC/agent-airlock
COPY .clusterfuzzlite/build.sh $SRC/
