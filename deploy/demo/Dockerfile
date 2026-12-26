# The demo's stand-in agent and stand-in AWS. Not part of the gateway image.
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY deploy/demo deploy/demo
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ ./deploy/demo/agent ./deploy/demo/fakeaws \
	&& mkdir -p /out/certs

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS agent
COPY --from=build /out/agent /usr/local/bin/agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/agent"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS fakeaws
COPY --from=build /out/fakeaws /usr/local/bin/fakeaws
COPY --from=build --chown=65532:65532 /out/certs /certs
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/fakeaws", "/certs/fakeaws.pem"]
