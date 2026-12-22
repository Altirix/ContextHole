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
EXPOSE 8080 9090 22 23 443 5432
HEALTHCHECK CMD ["/contexthole", "health"]
ENTRYPOINT ["/contexthole"]
CMD ["serve"]
