FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ip-relay .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /out/ip-relay /usr/local/bin/ip-relay
USER 65532:65532
EXPOSE 18080
ENTRYPOINT ["/usr/local/bin/ip-relay"]
