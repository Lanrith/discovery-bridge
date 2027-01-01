FROM docker.io/library/debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG TARGETARCH
COPY dist/${TARGETARCH}/discovery-bridge /usr/bin/discovery-bridge
COPY LICENSE /usr/share/doc/discovery-bridge/copyright
USER 65532:65532
ENTRYPOINT ["/usr/bin/discovery-bridge"]
CMD ["--help"]
