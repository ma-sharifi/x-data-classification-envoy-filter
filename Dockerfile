FROM golang:1.27-alpine AS build
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /filter .

# Alpine rather than scratch, for the "nc" in the health check of compose.yaml.
FROM alpine:3.23
COPY --from=build /filter /filter
USER 1000
ENTRYPOINT ["/filter"]
CMD ["/config/filter.yaml"]
