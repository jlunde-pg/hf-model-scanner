# Build context must contain the Linux amd64 aidcli binary next to this file:
#   cp <extracted>/cisco_aidcli_26.4.31_linux_amd64/aidcli worker/aidcli
# Build with: docker buildx build --platform linux/amd64 ...
FROM debian:stable-slim

ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY aidcli /usr/local/bin/aidcli
RUN chmod 0755 /usr/local/bin/aidcli

# Non-root user; /work is the scratch area for downloads (Fargate ephemeral disk).
RUN useradd -m -u 10001 scanner && mkdir -p /work/tmp && chown -R scanner /work
COPY scan.py gating.py /app/

USER scanner
ENV HOME=/work HF_HOME=/work/hf TMPDIR=/work/tmp HF_HUB_DISABLE_TELEMETRY=1
WORKDIR /work
ENTRYPOINT ["python3", "/app/scan.py"]
