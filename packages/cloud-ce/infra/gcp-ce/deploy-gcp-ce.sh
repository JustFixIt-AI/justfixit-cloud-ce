#!/usr/bin/env bash
# One-command BYO-GCP Cloud Run Free-Tier deploy for JustFixIt Cloud CE.
# Builds packages/cloud-ce/Dockerfile from the repository root and deploys
# strictly into your own GCP_PROJECT (min-instances=0, max-instances=1).
#
# Required GCP Secret Manager secrets in YOUR project:
#   - CLOUD_CE_API_KEY_SECRET            (default: cloud-ce-api-key; >= 16 chars, high entropy)
#   - CLOUD_CE_CONFIRMATION_SECRET_NAME  (default: cloud-ce-confirmation-secret; >= 32 bytes, high entropy)
#
# Required signed catalog (baked into the image; the server has no other way to load one):
#   - Build it into packages/cloud-ce/catalog/ first, with the private key kept OUTSIDE the repository:
#       node packages/cloud-ce/dist/catalog-cli.js build --source <your fixes> \
#         --out packages/cloud-ce/catalog --private-key <path outside the repo>
#   - CLOUD_CE_CATALOG_PUBLIC_KEY_HEX    (required 64-hex Ed25519 public key matching that catalog)
#   The deploy stops before any build if catalog.json / catalog.json.sig are missing or the key is unset.
#   To change the catalog later, rebuild it and deploy again. Nothing reads a storage bucket.
#
# Optional environment variables:
#   - ALLOW_UNAUTHENTICATED=true         (or pass `--allow-unauthenticated` flag)
#
# Security note:
#   By default this script deploys with `--no-allow-unauthenticated` (Cloud Run IAM
#   `roles/run.invoker` required in addition to Cloud CE's `CLOUD_CE_API_KEY` Bearer auth).
#   Pass `--allow-unauthenticated` or set `ALLOW_UNAUTHENTICATED=true` ONLY if you
#   intentionally want public HTTPS ingress (all `/api/v1/*` routes still enforce
#   `Authorization: Bearer <CLOUD_CE_API_KEY>`, while `/`, `/health`, and signed
#   `/catalog.json*` endpoints become reachable without GCP IAM).
set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

GCP_PROJECT="${GCP_PROJECT:-}"
GCP_REGION="${GCP_REGION:-us-central1}"
SERVICE_NAME="${SERVICE_NAME:-justfixit-cloud-ce}"
API_KEY_SECRET="${CLOUD_CE_API_KEY_SECRET:-cloud-ce-api-key}"
CONFIRMATION_SECRET="${CLOUD_CE_CONFIRMATION_SECRET_NAME:-cloud-ce-confirmation-secret}"
CATALOG_PUBLIC_KEY_HEX="${CLOUD_CE_CATALOG_PUBLIC_KEY_HEX:-}"
ALLOW_UNAUTHENTICATED="${ALLOW_UNAUTHENTICATED:-false}"
DRY_RUN="${DRY_RUN:-0}"

for arg in "$@"; do
  case "$arg" in
    --allow-unauthenticated)
      ALLOW_UNAUTHENTICATED="true"
      ;;
    --no-allow-unauthenticated)
      ALLOW_UNAUTHENTICATED="false"
      ;;
    -h|--help)
      sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      die "Unknown argument: $arg (supported: --allow-unauthenticated, --no-allow-unauthenticated, --help)"
      ;;
  esac
done

[ -n "$GCP_PROJECT" ] || die "GCP_PROJECT is required (e.g. GCP_PROJECT=my-gcp-project $0)"
if [[ ! "$GCP_PROJECT" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
  die "GCP_PROJECT does not look like a valid Google Cloud project ID: $GCP_PROJECT"
fi
if [[ ! "$GCP_REGION" =~ ^[a-z]+-[a-z]+[0-9]+$ ]]; then
  die "GCP_REGION does not look like a valid Google Cloud region: $GCP_REGION"
fi
if [[ ! "$SERVICE_NAME" =~ ^[a-z][a-z0-9-]{1,61}[a-z0-9]$ ]]; then
  die "SERVICE_NAME must be a valid Cloud Run service name: $SERVICE_NAME"
fi
if [[ ! "$API_KEY_SECRET" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$ ]]; then
  die "CLOUD_CE_API_KEY_SECRET must be a valid secret identifier: $API_KEY_SECRET"
fi
if [[ ! "$CONFIRMATION_SECRET" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{1,63}$ ]]; then
  die "CLOUD_CE_CONFIRMATION_SECRET_NAME must be a valid secret identifier: $CONFIRMATION_SECRET"
fi
if [ -n "$CATALOG_PUBLIC_KEY_HEX" ] && [[ ! "$CATALOG_PUBLIC_KEY_HEX" =~ ^[0-9a-fA-F]{64}$ ]]; then
  die "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX must be a 64-character hex Ed25519 public key"
fi

AUTH_FLAG="--no-allow-unauthenticated"
if [ "$ALLOW_UNAUTHENTICATED" = "true" ]; then
  AUTH_FLAG="--allow-unauthenticated"
elif [ "$ALLOW_UNAUTHENTICATED" != "false" ]; then
  die "ALLOW_UNAUTHENTICATED must be 'true' or 'false' (got: $ALLOW_UNAUTHENTICATED)"
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
IMAGE_URI="gcr.io/${GCP_PROJECT}/${SERVICE_NAME}:latest"

# The image is the only way a catalog reaches the service: the Dockerfile copies this
# directory to /data/catalog. Without it the service would start healthy and serve nothing.
CATALOG_SOURCE_DIR="$REPO_ROOT/packages/cloud-ce/catalog"
CATALOG_HELP="Build a signed catalog into packages/cloud-ce/catalog first (keep the private key outside the repository): node packages/cloud-ce/dist/catalog-cli.js build --source <your fixes> --out packages/cloud-ce/catalog --private-key <path outside the repo>"
for required in catalog.json catalog.json.sig; do
  if [ ! -f "$CATALOG_SOURCE_DIR/$required" ] || [ -L "$CATALOG_SOURCE_DIR/$required" ]; then
    die "No signed catalog to deploy: packages/cloud-ce/catalog/$required is missing. $CATALOG_HELP"
  fi
done
if [ ! -d "$CATALOG_SOURCE_DIR/packages" ] || [ -L "$CATALOG_SOURCE_DIR/packages" ]; then
  die "No signed catalog to deploy: packages/cloud-ce/catalog/packages/ is missing. $CATALOG_HELP"
fi
[ -n "$CATALOG_PUBLIC_KEY_HEX" ] || die "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX is required: the 64-hex Ed25519 public key that verifies packages/cloud-ce/catalog/catalog.json.sig (the server refuses a catalog it cannot verify)"

CATALOG_CLI="$REPO_ROOT/packages/cloud-ce/dist/catalog-cli.js"
if [ -f "$CATALOG_CLI" ] && command -v node >/dev/null 2>&1; then
  node "$CATALOG_CLI" verify --catalog "$CATALOG_SOURCE_DIR" --public-key "$CATALOG_PUBLIC_KEY_HEX" >/dev/null \
    || die "packages/cloud-ce/catalog does not verify under CLOUD_CE_CATALOG_PUBLIC_KEY_HEX; the deployed server would refuse to start"
  CATALOG_CHECK="verified locally"
else
  CATALOG_CHECK="present (not verified locally: run pnpm build to enable the check; the server verifies it at startup)"
fi

ENV_VARS="CLOUD_CE_HOST=0.0.0.0,CLOUD_CE_CATALOG_DIR=/data/catalog,CLOUD_CE_CATALOG_PUBLIC_KEY_HEX=${CATALOG_PUBLIC_KEY_HEX}"

SECRETS_ARG="CLOUD_CE_API_KEY=${API_KEY_SECRET}:latest,CLOUD_CE_CONFIRMATION_SECRET=${CONFIRMATION_SECRET}:latest"

echo "▸ project  $GCP_PROJECT"
echo "▸ region   $GCP_REGION"
echo "▸ service  $SERVICE_NAME"
echo "▸ image    $IMAGE_URI"
echo "▸ secrets  $SECRETS_ARG"
echo "▸ env      $ENV_VARS"
echo "▸ catalog  packages/cloud-ce/catalog -> /data/catalog ($CATALOG_CHECK)"
echo "▸ access   $AUTH_FLAG"

if [ "$DRY_RUN" = "1" ]; then
  echo "▸ DRY_RUN=1: validated project/region/service/secrets/env/catalog/access; skipping Cloud Build and Cloud Run deploy"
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
  --set-env-vars "$ENV_VARS" \
  --set-secrets "$SECRETS_ARG" \
  "$AUTH_FLAG"
