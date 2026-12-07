# Stage 1: Build with cgo and libpcap headers enabled
FROM golang:1.27.1-alpine AS build
RUN apk add --no-cache gcc musl-dev libpcap-dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# CGO_ENABLED=1 is required for gopacket/pcap
RUN CGO_ENABLED=1 GOOS=linux go build -o /bin/proxy .

# Stage 2: Minimal runtime image with libpcap and iptables
FROM alpine:latest
RUN apk add --no-cache libpcap iptables tcpdump

COPY --from=build /bin/proxy /bin/proxy
ENTRYPOINT ["/bin/proxy"]
