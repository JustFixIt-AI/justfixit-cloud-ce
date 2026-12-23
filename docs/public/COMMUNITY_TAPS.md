# Community Catalog Taps (`OSS-4` / `ADR-032`)

**Community Catalog Taps** work like **Homebrew taps** for JustFixIt.AI: any community group, gaming guild, homelab collective, vendor, or MSP can publish a signed niche JFX 1.0 fix catalog — **without sharing JustFixIt's official signing key**.

## Trust & Safety Rules (Always Enforced)

- **Explicit opt-in only:** Taps are never enabled by default.
- **Own signing key:** Every tap signs with its own Ed25519 key (never JustFixIt's key).
- **Namespace isolation:** Every tap declares allowed reverse-DNS prefixes (e.g., `org.homelab.`). The official `com.justfixit.` prefix is **blocked**, and taps **cannot shadow** official `package_id`s.
- **No silent auto-fix:** Community tap fixes are badged *Not audited by JustFixIt* and always require interactive user approval (`allow_auto_fix: false`).
- **Clean untap:** Each tap has its own isolated cache directory under `<base_dir>/taps/<tap_id>-<hash>`.

## Create & Publish a Community Tap

### 1. Generate a Tap Signing Key (Keep Private Key Offline)

```sh
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$HOME/.my-tap-keys"
```

### 2. Build & Sign Your Tap Catalog

Use reverse-DNS IDs matching your tap's prefix (e.g., `org.homelab.nas-smb-reset`):

```sh
node packages/cloud-ce/dist/catalog-cli.js build \
  --source ./my-tap-fixes \
  --out ./dist-tap \
  --private-key "$HOME/.my-tap-keys/catalog-private.pem" \
  --sequence 1 \
  --expires-in-days 30
```

Host `./dist-tap` on any static HTTPS endpoint (GitHub Pages, Cloudflare R2, S3, Nginx, or `justfixit-cloud-ce`).

### 3. Generate Your `justfixit-tap.json` Descriptor

```sh
node packages/cloud-ce/dist/catalog-cli.js tap-init \
  --tap-id homelab-fixes \
  --name "Homelab Community Fixes" \
  --url https://homelab-fixes.example.org \
  --public-key "$HOME/.my-tap-keys/catalog-public.hex" \
  --namespace org.homelab. \
  --out ./dist-tap/justfixit-tap.json
```

### 4. Verify Tap Signature & Namespace Compliance

```sh
node packages/cloud-ce/dist/catalog-cli.js tap-verify \
  --tap ./dist-tap/justfixit-tap.json \
  --catalog ./dist-tap
```

`tap-verify` checks the Ed25519 signature, every `.jfx` SHA-384 digest, non-expiration, and that **every** package ID stays inside `allowed_namespace_prefixes` (blocking `com.justfixit.`).

> **`tap-verify` is a PUBLISHER SELF-CHECK, not consumer trust verification.** It reads the public key from the `justfixit-tap.json` descriptor that sits beside the catalog, so it only proves the catalog is internally consistent with the key *you* published. A consumer must never treat a passing `tap-verify` as evidence the tap is trustworthy: trust comes solely from the public key an administrator explicitly pins in `catalog-policy.json` after obtaining it out-of-band.

Descriptor validation also rejects `catalog_url` hosts that are loopback, private (RFC 1918), link-local, ULA, CGNAT, or cloud-metadata addresses (including IPv4-mapped IPv6 forms), and namespace prefixes that claim a reserved vendor label (`microsoft`, `mojang`, `google`, `apple`, `oracle`, `adobe`, `mozilla`, `amazon`, `meta`, `nvidia`, `intel`, `amd`, `dell`, `hp`, `lenovo`, `justfixit`).

## Opting In (`catalog-policy.json`)

Administrators can declare up to 8 opt-in taps in `catalog-policy.json`:

```json
{
  "community_taps": [
    {
      "tap_id": "homelab-fixes",
      "display_name": "Homelab Community Fixes",
      "catalog_url": "https://homelab-fixes.example.org",
      "public_key": "<64-hex-ed25519-public-key>",
      "allowed_namespace_prefixes": ["org.homelab."],
      "enabled": true
    }
  ]
}
```

## Roadmap

- **Phase 1 (Current):** Rust tap validation/isolation/anti-shadowing/untap engine + `CatalogPolicyConfig.community_taps` + `tap-init` / `tap-verify` CLI.
- **Phase 2 (Next):** Multi-tap background sync in `SyncService` + desktop **Community Taps** Settings UI & trust badges.
- **Phase 3 (Future):** DNS TXT / `.well-known/justfixit-tap.json` vendor verification proofs, TUF delegations, and curated tap directory.
