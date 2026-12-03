#!/usr/bin/env bash
# ==============================================================================
# Full Live Deployment Script (`deploy_gcp.sh`)
# Deploys:
#   1. Live Model Armor Templates (`block-unsafe-prompts`, `data-loss-prevention`)
#   2. Live Cloud Armor Policy (`agent-denial-of-wallet-policy`) keyed on `x-agent-id`
#   3. Cloud Run Service (`denial-of-wallet-app`) running Live Google ADK + Vertex AI
#   4. Global External Application Load Balancer (`EXTERNAL_MANAGED`) + Serverless NEG
# ==============================================================================
set -euo pipefail

PROJECT_ID="${PROJECT_ID:?Set PROJECT_ID}"
LOCATION="${LOCATION:-us-central1}"
POLICY_NAME="${POLICY_NAME:-agent-denial-of-wallet-policy}"
SERVICE_NAME="${SERVICE_NAME:-denial-of-wallet-app}"

export CLOUDSDK_API_ENDPOINT_OVERRIDES_MODELARMOR="https://modelarmor.${LOCATION}.rep.googleapis.com/"

echo "==> 1. Creating Model Armor templates (${LOCATION})..."
gcloud model-armor templates create block-unsafe-prompts \
  --project="${PROJECT_ID}" \
  --location="${LOCATION}" \
  --pi-and-jailbreak-filter-settings-enforcement=enabled \
  --pi-and-jailbreak-filter-settings-confidence-level=medium-and-above \
  --malicious-uri-filter-settings-enforcement=enabled \
  --rai-settings-filters="filterType=dangerous,confidenceLevel=medium-and-above" \
  --rai-settings-filters="filterType=harassment,confidenceLevel=medium-and-above" \
  --rai-settings-filters="filterType=hate-speech,confidenceLevel=medium-and-above" \
  --rai-settings-filters="filterType=sexually-explicit,confidenceLevel=medium-and-above" \
  --template-metadata-log-sanitize-operations \
  --quiet

gcloud model-armor templates create data-loss-prevention \
  --project="${PROJECT_ID}" \
  --location="${LOCATION}" \
  --basic-config-filter-enforcement=enabled \
  --template-metadata-log-sanitize-operations \
  --quiet

echo "==> 2. Creating Cloud Armor policy (${POLICY_NAME})..."
gcloud compute security-policies create "${POLICY_NAME}" \
  --project="${PROJECT_ID}" \
  --type=CLOUD_ARMOR \
  --global \
  --quiet

gcloud compute security-policies rules create 900 \
  --project="${PROJECT_ID}" \
  --security-policy="${POLICY_NAME}" \
  --expression="request.path.startsWith('/chat') && (!has(request.headers['x-agent-id']) || request.headers['x-agent-id'] == '')" \
  --action=deny-403 \
  --quiet

gcloud compute security-policies rules create 1000 \
  --project="${PROJECT_ID}" \
  --security-policy="${POLICY_NAME}" \
  --expression="request.path.startsWith('/chat')" \
  --action=rate-based-ban \
  --rate-limit-threshold-count=10 --rate-limit-threshold-interval-sec=60 \
  --ban-threshold-count=10 --ban-threshold-interval-sec=60 \
  --ban-duration-sec=60 \
  --conform-action=allow --exceed-action=deny-429 \
  --enforce-on-key=http-header --enforce-on-key-name=x-agent-id \
  --quiet

gcloud compute security-policies rules create 1100 \
  --project="${PROJECT_ID}" \
  --security-policy="${POLICY_NAME}" \
  --expression="request.path.startsWith('/chat')" \
  --action=throttle \
  --rate-limit-threshold-count=5 --rate-limit-threshold-interval-sec=60 \
  --conform-action=allow --exceed-action=deny-429 \
  --enforce-on-key=http-header --enforce-on-key-name=x-agent-id \
  --quiet

echo "==> 3. Deploying Cloud Run service (${SERVICE_NAME})..."
gcloud run deploy "${SERVICE_NAME}" \
  --source=. \
  --region="${LOCATION}" \
  --project="${PROJECT_ID}" \
  --allow-unauthenticated \
  --ingress=internal-and-cloud-load-balancing \
  --min-instances=0 --max-instances=4 \
  --set-env-vars="GCP_PROJECT_ID=${PROJECT_ID},GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_GENAI_USE_VERTEXAI=TRUE,GOOGLE_CLOUD_LOCATION=global,CLOUD_ARMOR_AT_EDGE=true" \
  --quiet

echo "==> 4. Wiring Global External Application Load Balancer + Cloud Armor..."
gcloud compute network-endpoint-groups create "${SERVICE_NAME}-neg" \
  --project="${PROJECT_ID}" \
  --region="${LOCATION}" \
  --network-endpoint-type=serverless \
  --cloud-run-service="${SERVICE_NAME}" \
  --quiet

gcloud compute backend-services create "${SERVICE_NAME}-backend" \
  --project="${PROJECT_ID}" \
  --load-balancing-scheme=EXTERNAL_MANAGED \
  --protocol=HTTP \
  --global --quiet

gcloud compute backend-services add-backend "${SERVICE_NAME}-backend" \
  --project="${PROJECT_ID}" \
  --network-endpoint-group="${SERVICE_NAME}-neg" \
  --network-endpoint-group-region="${LOCATION}" \
  --global --quiet

gcloud compute backend-services update "${SERVICE_NAME}-backend" \
  --project="${PROJECT_ID}" \
  --security-policy="${POLICY_NAME}" \
  --global --quiet

gcloud compute url-maps create "${SERVICE_NAME}-url-map" \
  --project="${PROJECT_ID}" \
  --default-service="${SERVICE_NAME}-backend" \
  --global --quiet

gcloud compute target-http-proxies create "${SERVICE_NAME}-http-proxy" \
  --project="${PROJECT_ID}" \
  --url-map="${SERVICE_NAME}-url-map" \
  --global --quiet

gcloud compute forwarding-rules create "${SERVICE_NAME}-fwd-rule" \
  --project="${PROJECT_ID}" \
  --load-balancing-scheme=EXTERNAL_MANAGED \
  --target-http-proxy="${SERVICE_NAME}-http-proxy" \
  --global-target-http-proxy \
  --ports=80 \
  --global --quiet
