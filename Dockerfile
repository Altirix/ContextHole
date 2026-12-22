FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/contexthole . && mkdir /out/data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/contexthole /contexthole
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV CH_DATA=/data CH_DASH_ADDR=0.0.0.0:9090
VOLUME /data
# The dashboard port (9090) is deliberately not EXPOSEd: reach it over an SSH
# tunnel, never by publishing it. docs/EXPOSE.md explains.
EXPOSE 8080 22 23 443 5432
HEALTHCHECK CMD ["/contexthole", "health"]
ENTRYPOINT ["/contexthole"]
CMD ["serve"]
