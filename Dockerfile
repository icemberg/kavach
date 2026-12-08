# Kavach image (CPU only, Python 3.12, about 750 MB): the agent, the web console and its 2-minute preview. The neural
# detectors run their ONNX models (models/onnx) on onnxruntime: no TensorFlow, no torch.
# Build: docker build -t ghcr.io/icemberg/kavach:0.8.1 .
FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/icemberg/kavach" \
      org.opencontainers.image.title="Kavach" \
      org.opencontainers.image.description="On-call agent for Kubernetes: finds the cause, asks a person, proves the fix."

# kubectl: the Hubble flow source and the packet counters run `hubble` / a read command in the Cilium agent pod
ARG KUBECTL_VERSION=v1.30.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
 && chmod 0755 /usr/local/bin/kubectl \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
# pinned as in requirements.txt, without the test tools
RUN grep -v -E '^pytest' requirements.txt > /tmp/req.txt \
 && pip install --no-cache-dir -r /tmp/req.txt \
 && rm /tmp/req.txt

COPY kavach/ kavach/
COPY models/ models/
COPY runbooks/ runbooks/
COPY deploy/ deploy/

# no root; the audit log and incident memory go to /data (a volume)
RUN useradd --uid 10001 --create-home kavach && mkdir -p /data && chown kavach /data
# the recorded demo runs (receipts, proof bundles) for the console's Evidence page; Docker copies them into a
# new named volume mounted at /data
COPY --chown=10001 runs/ /data/
USER 10001
# HOME=/tmp: the root filesystem is read-only in the cluster; libraries that write caches use HOME
ENV PYTHONUNBUFFERED=1 KAVACH_DATA=/data HOME=/tmp
ENTRYPOINT ["python", "-m", "kavach", "--config", "/app/deploy/config.json"]
CMD ["live", "--in-cluster", "--mode", "suggest", "--ticks", "0", "--namespaces", "shop"]
