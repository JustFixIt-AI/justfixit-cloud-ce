# @justfixit/signing

> **STATUS (2026-03-29): CLOUD/CI TOOLING — NOT ARCHIVED.**
> The Rust agent has native Ed25519 signature verification (`signatures.rs`),
> but this TS package provides cloud/CI features the Rust agent does NOT have:
> Sigstore keyless signing (OIDC + Fulcio), Rekor transparency logging,
> GCP Cloud KMS platform co-signing, TUF delegated vendor trust, vendor-native
> formats (Authenticode, Apple notarization, GPG), Merkle trees, and revocation.
> No other TS package imports `@justfixit/signing` at runtime (the federation
> package references it in docs but does not import it). When these features are
> needed, they will be called from cloud services or CI pipelines.

Sigstore-based package signing and verification for the justfixit.AI platform.

## Overview

This package provides cryptographic signing and verification for JFX fix packages. It uses [Sigstore](https://sigstore.dev) for keyless signing, meaning package authors authenticate via OIDC (GitHub, Google, Microsoft) and receive ephemeral certificates — no long-lived signing keys to manage.

## Features

- **Keyless signing** via Sigstore (OIDC → Fulcio certificate → sign → Rekor log)
- **Transparency logging** via Rekor (all signing events are publicly auditable)
- **Platform co-signing** via GCP Cloud KMS (second layer of trust after automated review)
- **TUF metadata** for repository-level trust with delegated vendor namespaces
- **Merkle trees** for content integrity verification
- **Vendor-native signatures** — accepts Authenticode (Windows), Apple notarization, GPG alongside Sigstore
- **Revocation checking** via platform lists and timestamp validation

## Usage

### Signing a package (vendor/contributor)

```typescript
import { signPackage } from "@justfixit/signing";

const result = await signPackage(jfxPackage, {
  identityToken: oidcToken, // from GitHub Actions, Google, etc.
});

if (result.success) {
  console.log("Signed! Bundle:", result.bundle);
}
```

### Verifying a package

```typescript
import { verifyPackage } from "@justfixit/signing";

const result = await verifyPackage(jfxPackage, sigstoreBundle);

if (result.valid) {
  console.log(`Verified: signed by ${result.signer}`);
}
```

### TUF delegation (platform admin)

```typescript
import { initTufRepo, addDelegation, verifyDelegation } from "@justfixit/signing";

const repo = initTufRepo(rootConfig);
const updated = addDelegation(repo, {
  vendorId: "microsoft",
  namespace: "com.microsoft",
  delegatedPaths: ["com.microsoft.*"],
  // ...
});

const auth = verifyDelegation(updated, "com.microsoft.office-repair", "microsoft");
// auth.authorized === true
```

### Platform co-signing

```typescript
import { platformCoSign, verifyPlatformCoSignature } from "@justfixit/signing";

// After sandbox testing passes:
const result = await platformCoSign(jfxPackage, kmsConfig);

// Verify on client side:
const valid = await verifyPlatformCoSignature(jfxPackage, result.signature, platformPublicKey);
```

## Architecture

```
Author (OIDC) → Fulcio (ephemeral cert) → Sign → Rekor (transparency log)
                                                    ↓
Platform → Sandbox test → Cloud KMS co-sign → TUF metadata → Repository
                                                    ↓
Agent → Verify Sigstore bundle + Platform co-sign + TUF delegation → Execute
```

## License

Apache-2.0
