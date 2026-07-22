IMAGE="ghcr.io/zaproxy/zaproxy:stable"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Load WORK_DIR / ZAP_WORK_DIR from .env so the mount always matches what
# zap_scanner uses to resolve project/session paths.
ENV_FILE="${ENV_FILE:-$SCRIPT_DIR/.env}"
if [ -f "$ENV_FILE" ]; then
  set -a; . "$ENV_FILE"; set +a
fi
: "${WORK_DIR:=$HOME/zap}"
: "${ZAP_WORK_DIR:=/zap/wrk}"
mkdir -p "$WORK_DIR"

# ZAP's config + installed add-ons live here, inside the repo, so every start
# uses the exact add-ons already installed (and only changes via update checks).
ADDONS_DIR="$SCRIPT_DIR/zap_home"
mkdir -p "$ADDONS_DIR"

# Check for a newer ZAP image every run; offer to recreate if one is running.
echo "[+] Checking for a newer ZAP image: $IMAGE"
before="$(docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null || echo none)"
docker pull "$IMAGE"
after="$(docker image inspect -f '{{.Id}}' "$IMAGE")"

if [ "$before" != "$after" ]; then
  echo "[+] New ZAP image pulled ($before -> $after)."
  if docker inspect -f '{{.State.Status}}' zap 2>/dev/null | grep -q running; then
    read -p "[?] Recreate the running 'zap' container with the new image now? [y/N] " reply
    if [[ "$reply" =~ ^[Yy]$ ]]; then
      docker rm -f zap
    else
      echo "[+] Skipped recreate; new image will be used next time zap is (re)created."
    fi
  fi
else
  echo "[+] ZAP image already up to date."
fi

# Reuse an existing 'zap' container if we can, else create it fresh.
STATE="$(docker inspect -f '{{.State.Status}}' zap 2>/dev/null || echo missing)"
case "$STATE" in
  running)  echo "[+] zap already running; reusing"; exit 0 ;;
  paused)   echo "[+] unpausing zap";  exec docker unpause zap ;;
  exited|created)  echo "[+] starting existing zap"; exec docker start zap ;;
  missing)  ;;                       # fall through to docker run
  *)        echo "[!] zap in state $STATE; recreating"; docker rm -f zap ;;
esac

docker run -d --name zap \
  -u zap \
  -p 127.0.0.1:9090:8080 \
  -p 127.0.0.1:4444:4444 \
  -v "$ADDONS_DIR:/home/zap/.ZAP/:rw" \
  -v "$WORK_DIR:$ZAP_WORK_DIR/:rw" \
  -e ZAP_WEBSWING_OPTS="-host 0.0.0.0 -port 4444 -config api.key=changeme -config mode=standard -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true" \
  "$IMAGE" \
  zap-webswing.sh
