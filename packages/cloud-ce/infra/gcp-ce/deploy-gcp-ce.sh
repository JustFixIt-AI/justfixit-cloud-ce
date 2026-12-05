#!/usr/bin/env bash
# One-command BYO-GCP Cloud Run Free-Tier deploy for JustFixIt Cloud CE.
# Builds packages/cloud-ce/Dockerfile from the repository root and deploys
# strictly into your own GCP_PROJECT (min-instances=0, max-instances=1).
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

GCP_PROJECT="${GCP_PROJECT:-}"
GCP_REGION="${GCP_REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-justfixit-cloud-ce}"
API_KEY_SECRET="${CLOUD_CE_API_KEY_SECRET:-justfixit-cloud-ce-api-key}"
DRY_RUN="${DRY_RUN:-0}"

[ -n "$GCP_PROJECT" ] || die "GCP_PROJECT is required (e.g. GCP_PROJECT=my-gcp-project $0)"
if [[ ! "$GCP_PROJECT" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  die "GCP_PROJECT does not look like a valid Google Cloud project ID: $GCP_PROJECT"
fi
if [[ ! "$SERVICE_NAME" =~ ^[a-z][a-z0-9-]{1,61}[a-z0-9]$ ]]; then
  die "SERVICE_NAME must be a valid Cloud Run service name: $SERVICE_NAME"
fi
if [[ ! "$API_KEY_SECRET" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$ ]]; then
  die "CLOUD_CE_API_KEY_SECRET must be a valid secret identifier: $API_KEY_SECRET"
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
IMAGE_URI="gcr.io/${GCP_PROJECT}/${SERVICE_NAME}:latest"

echo "▸ project  $GCP_PROJECT"
echo "▸ region   $GCP_REGION"
echo "▸ service  $SERVICE_NAME"
echo "▸ image    $IMAGE_URI"
echo "▸ secret   CLOUD_CE_API_KEY=${API_KEY_SECRET}:latest"

if [ "$DRY_RUN" = "1" ]; then
  echo "▸ DRY_RUN=1: validated project/region/service/secret; skipping Cloud Build and Cloud Run deploy"
  exit 0
fi

command -v gcloud >/dev/null 2>&1 || die "gcloud CLI is required"

# Build from repo root so workspace dependencies resolve cleanly against packages/cloud-ce/Dockerfile.
gcloud builds submit "$REPO_ROOT" \
  --project "$GCP_PROJECT" \
  --config <(cat <<YAML
steps:
  - name: 'gcr.io/cloud-builders/docker'
    args: ['build', '-f', 'packages/cloud-ce/Dockerfile', '-t', '${IMAGE_URI}', '.']
images:
  - '${IMAGE_URI}'
YAML
)

gcloud run deploy "$SERVICE_NAME" \
  --project "$GCP_PROJECT" \
  --region "$GCP_REGION" \
  --image "$IMAGE_URI" \
  --min-instances 0 \
  --max-instances 1 \
  --memory 512Mi \
  --cpu 1 \
  --set-secrets "CLOUD_CE_API_KEY=${API_KEY_SECRET}:latest" \
  --allow-unauthenticated
