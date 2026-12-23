# How-To: Publish or Opt Into Community Catalog Taps (`OSS-4`)

> **TL;DR:** **Community Catalog Taps** work like **Homebrew taps** for JustFixIt.AI. Any community group, gaming guild, homelab collective, vendor, or MSP can publish a signed niche JFX 1.0 fix catalog on any static HTTPS host — **without sharing JustFixIt's official signing key**.

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md). Phase 1 PR: [`justfixit-cloud-ce#23`](https://github.com/JustFixIt-AI/justfixit-cloud-ce/pull/23).*

---

## Trust & Safety Rules (Always Enforced)

- **Explicit opt-in only:** Taps are never enabled by default.
- **Own signing key:** Every tap signs with its own Ed25519 key (never JustFixIt's official key).
- **Namespace isolation & anti-shadowing:** Every tap declares allowed reverse-DNS prefixes (e.g., `org.homelab.`). The official `com.justfixit.` prefix is **blocked**, and taps **cannot shadow** official `package_id`s.
- **No silent auto-fix:** Community tap fixes are badged *Not audited by JustFixIt* and always require interactive user approval (`allow_auto_fix: false`).
- **Bounded & isolated:** Up to `8` taps per device; each tap uses its own isolated cache directory under `<base_dir>/taps/<tap_id>-<hash>` so untapping removes only that tap's data.

---

## Create & Publish a Community Tap

Ensure you have built `justfixit-cloud-ce` (`pnpm install --frozen-lockfile && pnpm build`).

### 1. Generate a Tap Signing Key (Keep Offline)

```sh
node packages/cloud-ce/dist/catalog-cli.js keygen --out-dir "$HOME/.my-tap-keys"
```

Keep `catalog-private.pem` strictly offline (`0600`). Never commit it to Git or upload it to your web host.

### 2. Build & Sign Your Tap Catalog

Use reverse-DNS package IDs matching your tap's namespace prefix (e.g., `org.homelab.nas-smb-reset`):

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

### 4. Verify Signature & Namespace Compliance

```sh
node packages/cloud-ce/dist/catalog-cli.js tap-verify \
  --tap ./dist-tap/justfixit-tap.json \
  --catalog ./dist-tap
```

`tap-verify` checks the Ed25519 catalog signature, every `.jfx` SHA-384 digest, non-expiration, and that **every** package ID stays inside `allowed_namespace_prefixes` (hard-blocking `com.justfixit.`).

> **`tap-verify` is a PUBLISHER SELF-CHECK, not consumer trust verification.** It reads the public key from the `justfixit-tap.json` descriptor that sits beside the catalog, so it only proves the catalog is internally consistent with the key *you* published. A consumer must never treat a passing `tap-verify` as evidence the tap is trustworthy: trust comes solely from the public key an administrator explicitly pins in `catalog-policy.json` after obtaining it out-of-band.

Descriptor validation also rejects `catalog_url` hosts that are loopback, private (RFC 1918), link-local, ULA, CGNAT, or cloud-metadata addresses (including IPv4-mapped IPv6 forms), and namespace prefixes that claim a reserved vendor label (`microsoft`, `mojang`, `google`, `apple`, `oracle`, `adobe`, `mozilla`, `amazon`, `meta`, `nvidia`, `intel`, `amd`, `dell`, `hp`, `lenovo`, `justfixit`).

---

## Opting In (`catalog-policy.json`)

Administrators can declare up to `8` opt-in taps in `catalog-policy.json`:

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

## 3-Phase Roadmap

- **Phase 1 (PR open):** Rust tap validation, isolation, anti-shadowing & clean-untap engine + `CatalogPolicyConfig.community_taps` + `tap-init` / `tap-verify` CLI.
- **Phase 2 (Planned):** Multi-tap background sync in `SyncService` + desktop **Community Taps** Settings UI & visible *"Not audited by JustFixIt"* trust badges.
- **Phase 3 (Planned):** DNS TXT / `.well-known/justfixit-tap.json` vendor verification proofs (Flathub pattern), TUF delegated target roles, and an optional curated tap directory.

## See Also

- [Draft JFX 1.0 Fixes with Your Own LLM](BYO_LLM_FIX_DRAFTING.md) — quickly author fixes for your tap
- [Small Business Private Repair Hub](SMALL_BUSINESS.md) — private fleet-only hub with audit logs & MDM scripts
- [Develop a JFX Package](DEVELOP_JFX.md) — JFX 1.0 format & validation rules

## License

Apache License 2.0 (tooling & docs) · Tap operators choose licenses for their own fix packages (CC BY-SA 4.0 recommended).
