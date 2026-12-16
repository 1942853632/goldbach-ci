#!/usr/bin/env bash
set -euo pipefail

# Goldbach CI v4 rolling upgrade script
# Usage:
#   sudo bash /opt/goldbach-ci-v4/scripts/update.sh                        # pull main & restart master + workers
#   sudo bash /opt/goldbach-ci-v4/scripts/update.sh --ref 4.0.0-beta.2     # checkout specific release tag & restart
#   sudo bash /opt/goldbach-ci-v4/scripts/update.sh --role master          # master only (<1s)
#   sudo bash /opt/goldbach-ci-v4/scripts/update.sh --role workers         # workers only (graceful drain)
#   sudo bash /opt/goldbach-ci-v4/scripts/update.sh --worker grh-1         # restart one worker after syncing code

REF="main"
ROLE="all"
WORKER_ID=""
UV_INDEX="${UV_INDEX_URL:-https://pypi.tuna.tsinghua.edu.cn/simple}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref)
      REF="${2:?missing --ref value}"
      shift 2
      ;;
    --role)
      ROLE="${2:?missing --role value (all|master|workers)}"
      shift 2
      ;;
    --worker)
      WORKER_ID="${2:?missing --worker value}"
      ROLE="workers"
      shift 2
      ;;
    --index-url)
      UV_INDEX="${2:?missing --index-url value}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--ref <branch-or-tag>] [--role all|master|workers] [--index-url <pypi-url>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$ROLE" != "all" && "$ROLE" != "master" && "$ROLE" != "workers" ]]; then
  echo "[update] ERROR: invalid role '${ROLE}' (expected all, master, or workers)" >&2
  exit 1
fi

if [[ -n "$WORKER_ID" && ! "$WORKER_ID" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]]; then
  echo "[update] ERROR: invalid worker id '${WORKER_ID}'" >&2
  exit 1
fi

if [[ -n "$WORKER_ID" && "$ROLE" != "workers" ]]; then
  echo "[update] ERROR: --worker can only be used with --role workers" >&2
  exit 1
fi

APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$APP_DIR"

# Load optional proxy env (e.g. HTTP_PROXY/HTTPS_PROXY=http://127.0.0.1:3128) for git fetch
if [[ -f /etc/goldbach-ci-v4/master.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source /etc/goldbach-ci-v4/master.env
  set +a
fi

echo "[update] Fetching origin (target ref: ${REF})..."
git fetch origin --tags --force --prune

if git show-ref --verify --quiet "refs/tags/${REF}"; then
  echo "[update] Checking out release tag ${REF}..."
  git checkout --detach "refs/tags/${REF}"
elif git show-ref --verify --quiet "refs/remotes/origin/${REF}"; then
  echo "[update] Fast-forwarding branch ${REF}..."
  git checkout "${REF}"
  git pull --ff-only origin "${REF}"
else
  echo "[update] ERROR: ref '${REF}' not found in origin tags or branches" >&2
  exit 1
fi

echo "[update] Syncing uv environment (direct to mirror ${UV_INDEX})..."
(
  unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy
  uv sync --frozen --index-url "${UV_INDEX}"
)

if [[ "$ROLE" == "all" || "$ROLE" == "master" ]]; then
  if [[ -n "$(systemctl list-unit-files 'goldbach-ci-master.service' --no-legend --no-pager 2>/dev/null || true)" ]]; then
    echo "[update] Checking Master config..."
    .venv/bin/goldbach-ci master check-config --config /etc/goldbach-ci-v4/master.toml
    echo "[update] Restarting Master (<1s, active workers unaffected)..."
    sudo systemctl restart goldbach-ci-master
  fi
fi

if [[ "$ROLE" == "all" || "$ROLE" == "workers" ]]; then
  if [[ -n "$WORKER_ID" ]]; then
    WORKER_UNIT="goldbach-ci-worker@${WORKER_ID}.service"
    if [[ -z "$(systemctl list-units --type=service --all "$WORKER_UNIT" --no-legend --no-pager 2>/dev/null || true)" ]]; then
      echo "[update] ERROR: Worker unit '${WORKER_UNIT}' is not installed" >&2
      exit 1
    fi
    echo "[update] Gracefully restarting Worker ${WORKER_ID} (in-flight job finishes before restart)..."
    sudo systemctl restart "$WORKER_UNIT"
  elif [[ -n "$(systemctl list-units --type=service --all 'goldbach-ci-worker@*' --no-legend --no-pager 2>/dev/null || true)" ]]; then
    echo "[update] Gracefully restarting Workers (in-flight jobs finish before restart)..."
    sudo systemctl restart 'goldbach-ci-worker@*'
  fi
fi

echo "[update] Complete ($(git rev-parse --short HEAD) / ref=${REF})."
