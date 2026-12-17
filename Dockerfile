FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      nftables conntrack iproute2 tcpdump iputils-ping procps && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir paho-mqtt==2.1.0 pyyaml==6.0.2
WORKDIR /app
ENV PYTHONPATH=/app/src PYTHONUNBUFFERED=1
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
