# golang:1.24.12-alpine3.23 (linux/amd64)
FROM golang@sha256:598dbb5f4658bd66f3ad7bfda86a9af580812b57065d8854add882e64480d986 AS builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY main.go ./
RUN CGO_ENABLED=0 go build -o utls-client .

# alpine:3.23.2 (linux/amd64)
FROM alpine@sha256:865b95f46d98cf867a156fe4a135ad3fe50d2056aa3f25ed31662dff6da4eb62
RUN adduser -D -H appuser
USER appuser
COPY --from=builder /app/utls-client /utls-client
ENTRYPOINT ["/utls-client"]
