# Small Business & Team Private Repair Hub (`OSS-3` / `ADR-031`)

Run a **private, self-hosted JustFixIt.AI fix hub** for your small business, school, homelab fleet, or MSP — **$0 software license (Apache-2.0)**, zero external data egress, your own Ed25519 signing key, per-technician API keys, canary rollouts, instant revocation, and persistent compliance audit exports.

## 1. Generate Your Company Signing Key (Keep Offline)

```sh
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$HOME/.justfixit-corp-keys"
```

Store `catalog-private.pem` safely (`0600`, **never** commit it or copy it to the server). Only the public key hex (`catalog-public.hex`) goes on your server and endpoints.

## 2. Build & Sign Your Private Fix Catalog (With Canary Rollout & Revocation)

Draft or convert internal fixes with `jfx convert` / `jfx draft` (`@justfixit/jfx-lang`), then sign them into a company catalog:

```sh
# Standard release
node packages/cloud-ce/dist/catalog-cli.js build \
  --source ./my-company-fixes \
  --out ./packages/cloud-ce/catalog \
  --private-key "$HOME/.justfixit-corp-keys/catalog-private.pem" \
  --sequence 1 \
  --expires-in-days 30

# Staged canary rollout + instant revocation of a broken internal version
node packages/cloud-ce/dist/catalog-cli.js build \
  --source ./my-company-fixes \
  --out ./packages/cloud-ce/catalog \
  --private-key "$HOME/.justfixit-corp-keys/catalog-private.pem" \
  --sequence 2 \
  --ring canary \
  --rollout-pct 25 \
  --revoke com.company.old-printer-fix@1.0.0
```

## 3. Start the Hub With Persistent Audit Logging & Per-Technician Keys

```sh
export CLOUD_CE_API_KEY="jfx_$(openssl rand -hex 24)"
export CLOUD_CE_CONFIRMATION_SECRET="$(openssl rand -hex 32)"
export CLOUD_CE_CATALOG_PUBLIC_KEY_HEX="$(cat "$HOME/.justfixit-corp-keys/catalog-public.hex")"

# Optional per-technician keys for actor-attributed audit logs
export CLOUD_CE_API_KEYS_JSON='{"alice":"jfx_alice_replace_with_random_key","bob":"jfx_bob_replace_with_random_key"}'

cd packages/cloud-ce
docker compose up -d
```

State persists across restarts in the `cloud_ce_state` Docker volume (`outcomes.jsonl`, mode `0600`).

## 4. Pin Employee Endpoints via Intune, GPO, Jamf, or Ansible

Generate an HTTPS-only `catalog-policy.json` and ready-to-deploy admin scripts:

```sh
node packages/cloud-ce/dist/catalog-cli.js fleet-policy \
  --url https://fixes.yourcompany.com \
  --public-key "$HOME/.justfixit-corp-keys/catalog-public.hex" \
  --org "Your Company IT" \
  --out-dir ./fleet-policy
```

Outputs:
- `catalog-policy.json` — standard admin-owned policy file
- `install-policy-windows.ps1` — Intune / GPO (`%ProgramData%\JustFixItPolicy\catalog-policy.json`, locked `icacls`)
- `install-policy-macos.sh` — Jamf / MDM (`/Library/Application Support/JustFixItPolicy/catalog-policy.json`, `root:wheel` `0644`)
- `install-policy-linux.sh` — Ansible / MDM (`/etc/justfixit/catalog-policy.json`, `root:root` `0644`)

## 5. Export Audit Logs (JSON or CSV)

```sh
# Filtered JSON audit trail
curl -H "Authorization: Bearer $CLOUD_CE_API_KEY" \
  "http://127.0.0.1:8080/api/v1/audit/outcomes?actor=actor:alice&limit=100"

# Spreadsheet-safe CSV export (formula injection neutralized)
curl -H "Authorization: Bearer $CLOUD_CE_API_KEY" \
  "http://127.0.0.1:8080/api/v1/audit/outcomes?format=csv" -o audit-outcomes.csv
```
