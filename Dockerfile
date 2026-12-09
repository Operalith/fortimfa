FROM golang:1.26.12-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/fortimfa ./cmd/fortimfa

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata wget && addgroup -S fortimfa && adduser -S -G fortimfa fortimfa
COPY --from=build /out/fortimfa /usr/local/bin/fortimfa
USER fortimfa
EXPOSE 8080 1812/udp
ENTRYPOINT ["/usr/local/bin/fortimfa"]
CMD ["serve"]
