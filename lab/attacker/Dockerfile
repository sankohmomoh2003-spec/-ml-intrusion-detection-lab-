FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap hydra slowhttptest python3 python3-requests curl iproute2 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY scenarios.py /opt/scenarios.py
COPY wordlist.txt /opt/wordlist.txt
CMD ["sleep", "infinity"]
