# ClusterFuzzLite build image for the Atheris targets in fuzz/ (.github/workflows/cflite.yml).
# The base is pinned by digest; Dependabot's docker updates move it.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:519fa5a987e08af36052cb26ca80a0e6005b95b8c36acccf858b68a00b24bbd9
COPY . $SRC/agent-airlock
WORKDIR $SRC/agent-airlock
COPY .clusterfuzzlite/build.sh $SRC/
