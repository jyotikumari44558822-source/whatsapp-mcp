FROM golang:1.24-alpine AS build
RUN apk add --no-cache build-base
WORKDIR /src
COPY whatsapp-bridge/go.mod whatsapp-bridge/go.sum ./
RUN go mod download
COPY whatsapp-bridge/ ./
RUN CGO_ENABLED=1 go build -trimpath -o /out/whatsapp-bridge .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates sqlite-libs libgcc
WORKDIR /app
COPY --from=build /out/whatsapp-bridge /app/whatsapp-bridge
RUN mkdir -p /app/store
VOLUME ["/app/store"]
EXPOSE 8080
CMD ["/app/whatsapp-bridge"]
