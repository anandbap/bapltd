# One image for every box in the cluster test, built from this checkout (not from published wheels).
# Build context is the repository root.
ARG GO_IMAGE=golang:1.27-alpine
ARG BASE=alpine:3.20

FROM ${GO_IMAGE} AS build
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=$GOPROXY CGO_ENABLED=0 GOTOOLCHAIN=auto
WORKDIR /src
COPY bap-controlplane/ bap-controlplane/
COPY bap-layers/ bap-layers/
COPY bap-gateway/ bap-gateway/
COPY perf/ perf/
RUN go -C bap-controlplane build -trimpath -o /out/bapcontrolplane ./cmd/server \
 && go -C bap-gateway build -trimpath -o /out/bapgateway . \
 && go -C perf/loadgen build -trimpath -o /out/bap-loadtest . \
 && go -C perf/cluster test -c -o /out/cluster.test .

FROM ${BASE}
COPY --from=build /out/ /usr/local/bin/
COPY bap-edge/policy.cedar bap-edge/schema.json /tmp/bap-edge/
WORKDIR /tmp
