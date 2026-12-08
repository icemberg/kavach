#!/usr/bin/env bash
# Kavach on a local cluster, with one command: a minikube cluster with Cilium + Hubble, the demo shop, and the web
# console (from the Docker image) where you run the scenes and approve each fix.
#
#   ./demo.sh           start, or reuse, everything; prints the console address and a one-time account
#   ./demo.sh stop      stop the console and the cluster (both are kept for the next start)
#   ./demo.sh delete    remove the console, its data and the cluster
#
# Needs: Docker (about 8 GB of memory for Docker), minikube, kubectl. Nothing else: Kavach runs in its image.
# Optional: export SIE_API_KEY=... first, for Superlinked SIE and the LLM investigator (otherwise local stand-ins).
# Windows: run it in Git Bash, or use demo.ps1.
set -euo pipefail
cd "$(dirname "$0")"
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: do not rewrite container paths such as /data/users.json

PROFILE=kavach                                  # minikube profile = kubectl context = Docker network
IMAGE="${KAVACH_IMAGE:-ghcr.io/icemberg/kavach:0.8.1}"
PORT="${KAVACH_PORT:-8765}"
CONSOLE=kavach-console
VOLUME=kavach-data

say() { printf '\n== %s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "Please install $1 first: $2"; exit 1; }; }
need docker "https://docs.docker.com/get-docker/"
need minikube "https://minikube.sigs.k8s.io/docs/start/"
need kubectl "https://kubernetes.io/docs/tasks/tools/"
docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker, then run this again."; exit 1; }

case "${1:-up}" in
  stop)
    docker rm -f "$CONSOLE" >/dev/null 2>&1 || true
    minikube -p "$PROFILE" stop
    exit 0 ;;
  delete)
    docker rm -f "$CONSOLE" >/dev/null 2>&1 || true
    docker volume rm "$VOLUME" >/dev/null 2>&1 || true
    minikube -p "$PROFILE" delete
    exit 0 ;;
  up) ;;
  *) echo "usage: ./demo.sh [up|stop|delete]"; exit 2 ;;
esac

say "1/5 Cluster: minikube '$PROFILE' with Cilium (Hubble on) and metrics-server"
if [ "$(minikube -p "$PROFILE" status --format '{{.APIServer}}' 2>/dev/null || true)" != "Running" ]; then
  minikube start -p "$PROFILE" --driver=docker --cni=cilium --memory=3500mb --cpus=4 --kubernetes-version=v1.30.0
  minikube -p "$PROFILE" addons enable metrics-server
fi
kubectl --context "$PROFILE" -n kube-system rollout status ds/cilium --timeout=300s

say "2/5 Demo shop (namespace shop) and Kavach's RBAC"
kubectl --context "$PROFILE" apply -f deploy/rbac.yaml -f deploy/demo/shop.yaml >/dev/null
kubectl --context "$PROFILE" -n shop wait --for=condition=Available deployment --all --timeout=300s

say "3/5 Kavach image: $IMAGE"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker pull "$IMAGE" 2>/dev/null || { echo "Building it from this folder (about 10 minutes, once)"; docker build -t "$IMAGE" .; }
fi

say "4/5 Access for the console: the cluster's address on the '$PROFILE' Docker network, and an account"
docker volume create "$VOLUME" >/dev/null
api="https://$(minikube -p "$PROFILE" ip):8443"
kubectl config view --flatten --minify --context "$PROFILE" | sed "s#server: https://.*#server: $api#" |
  docker run --rm -i -v "$VOLUME":/data --entrypoint sh "$IMAGE" -c 'umask 077; cat > /data/kubeconfig'
password="$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 20 || true)"
if docker run --rm -v "$VOLUME":/data "$IMAGE" users --file /data/users.json list 2>/dev/null | grep -q "demo"; then
  docker run --rm -i -v "$VOLUME":/data "$IMAGE" users --file /data/users.json password demo --password-stdin \
    <<< "$password" >/dev/null
else
  docker run --rm -i -v "$VOLUME":/data "$IMAGE" users --file /data/users.json add demo --role admin --password-stdin \
    <<< "$password" >/dev/null
fi

say "5/5 Console"
docker rm -f "$CONSOLE" >/dev/null 2>&1 || true
sie=(--sie local)
envs=()
if [ -n "${SIE_API_KEY:-}" ]; then sie=(); envs=(-e SIE_API_KEY); fi   # the key goes from your shell to the container
# The console listens on all addresses inside the container; Docker publishes it on this machine's 127.0.0.1 only.
docker run -d --name "$CONSOLE" --network "$PROFILE" -p "127.0.0.1:$PORT:$PORT" -v "$VOLUME":/data \
  -e KUBECONFIG=/data/kubeconfig "${envs[@]}" "$IMAGE" \
  ui --host 0.0.0.0 --insecure-http --port "$PORT" --no-browser --users /data/users.json "${sie[@]}" >/dev/null
for _ in $(seq 1 90); do
  curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break
  sleep 2
done
curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 || { echo "The console did not start:"; docker logs "$CONSOLE" | tail -20; exit 1; }

cat <<EOF

Kavach is running.
  Console:   http://127.0.0.1:$PORT
  Account:   demo
  Password:  $password      (new at every start; only on this machine)
  SIE:       $([ -n "${SIE_API_KEY:-}" ] && echo "Superlinked SIE (your key)" || echo "local stand-ins (export SIE_API_KEY=... for SIE and the LLM investigator)")

In the console: run a scene (or "Run all"), and approve or reject each fix it asks for.
Logs: docker logs -f $CONSOLE        Stop: ./demo.sh stop        Remove everything: ./demo.sh delete
EOF
