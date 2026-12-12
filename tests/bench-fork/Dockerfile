FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      iproute2 \
      iputils-ping \
      curl \
      python3 \
      python3-cryptography \
      netcat-openbsd \
      iperf3 \
      iptables \
      procps \
      ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /bench
CMD ["sleep", "infinity"]
