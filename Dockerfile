# The gateway image: one static binary, the policies and the tool catalogue.
# The final stage has no shell and no package manager, and runs as uid 65532.
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY schemas schemas
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agentgate ./cmd/agentgate \
	&& mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/agentgate /usr/local/bin/agentgate
# Owned by root, so the gateway itself cannot change its own rules.
COPY policies /usr/share/awsgw/policies
COPY tools /usr/share/awsgw/tools
COPY --from=build --chown=65532:65532 --chmod=700 /out/data /var/lib/awsgw
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/agentgate"]
CMD ["serve", "--http", "--config", "/etc/awsgw/awsgw.yaml"]
