# One image for every BAP box in the performance test, installed the way a user installs BAP: from PyPI.
ARG BASE=python:3.12-slim
FROM ${BASE}
ARG VERSION
ARG PIP_INDEX_URL=https://pypi.org/simple
# Root is intended: a throwaway test box with no system Python packages to break.
RUN pip install --root-user-action=ignore --no-cache-dir --only-binary=:all: --index-url "$PIP_INDEX_URL" "bap-ltd==$VERSION" "bap-ltd-server==$VERSION" \
 && edge="$(python -c 'import bap, os; print(os.path.join(os.path.dirname(bap.__file__), "bin", "linux-amd64", "bapedge"))')" \
 && chmod +x "$edge" \
 && ln -s "$edge" /usr/local/bin/bapedge-bin
WORKDIR /tmp
