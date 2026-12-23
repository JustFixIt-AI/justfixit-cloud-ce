# How-To: Draft JFX 1.0 Fixes with Your Own LLM (`OSS-2` / `jfx draft`)

> **TL;DR:** Use your own local GPU (**Ollama**) or bring-your-own API key (**OpenAI**, **Anthropic**, **Gemini**) to turn a plain-English PC repair problem into an **unsigned, validator-checked JFX 1.0 draft** ready for a community pull request — with zero cloud lock-in and zero maintainer credentials.

*Part of the [OSS Volunteer & Operator Guides](OSS_ECOSYSTEM_GUIDES.md). Implementation PR: [`justfixit-jfx#39`](https://github.com/JustFixIt-AI/justfixit-jfx/pull/39) (`packages/jfx-lang/`).*

---

## What `jfx draft` Does (and Does Not Do)

- **Does:** Builds a strict JFX 1.0 prompt constrained to the 52 typed operations, calls your chosen LLM via built-in `fetch`, strips any forged `signatures` fields, validates with Rust-parity rules, runs a bounded self-repair loop if validation fails, and writes an **unsigned** `.jfx` draft.
- **Does NOT:** Mint official signatures, execute any fix on your machine, or send data to JustFixIt.AI servers. Every accepted community fix still goes through normal fork-safe PR review and maintainer signing.

## Prerequisites

- **Node.js 22+** and **pnpm 10+** (standalone `pnpm@10.34.5+`).
- Built `justfixit-jfx` checkout (or branch `feat/oss-2-byo-llm-draft` until PR `#39` merges):
  ```sh
  git clone https://github.com/JustFixIt-AI/justfixit-jfx.git
  cd justfixit-jfx
  pnpm install --frozen-lockfile
  pnpm build
  ```
- **One model backend** (pick whichever you prefer):
  - **Ollama** running locally (100% offline, free, private)
  - **OpenAI** (`OPENAI_API_KEY`)
  - **Anthropic** (`ANTHROPIC_API_KEY`)
  - **Gemini** (`GEMINI_API_KEY`, sent via `x-goog-api-key` header)
  - **None** — use `--print-prompt` to copy the exact prompt into any web chat or custom model.

---

## Quickstart Recipes

### 1. Local GPU / 100% Offline (Ollama)

```sh
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider ollama \
  --model llama3.1:8b \
  --os windows \
  --symptom "Print Spooler hangs with stuck jobs in the queue" \
  --out ./my-drafts/com.community.print-spooler-reset.jfx
```

### 2. OpenAI / Anthropic / Gemini (Your Own API Key)

Set only the key for the provider you choose — never commit keys to Git:

```sh
# OpenAI
export OPENAI_API_KEY="sk-..."
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider openai \
  --model gpt-4.1-mini \
  --os windows \
  --symptom "DNS cache serves stale internal hostnames after VPN reconnect" \
  --out ./my-drafts/com.community.dns-flush.jfx

# Anthropic
export ANTHROPIC_API_KEY="sk-ant-..."
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider anthropic \
  --model claude-sonnet-4-5 \
  --os macos \
  --symptom "Spotlight indexing stuck at high CPU after OS upgrade" \
  --out ./my-drafts/com.community.spotlight-reset.jfx

# Gemini
export GEMINI_API_KEY="AIza..."
pnpm --filter @justfixit/jfx-lang cli draft \
  --provider gemini \
  --model gemini-2.5-flash \
  --os linux \
  --symptom "systemd-resolved fails to refresh upstream nameservers" \
  --out ./my-drafts/com.community.resolved-refresh.jfx
```

### 3. Prompt-Only Mode (Zero API Setup)

Print the constrained JFX 1.0 drafting prompt and paste it into any local UI or assistant:

```sh
pnpm --filter @justfixit/jfx-lang cli draft \
  --print-prompt \
  --os windows \
  --symptom "Bluetooth adapter disappears after sleep"
```

---

## Built-In Safety Guardrails

| Guardrail | Behavior |
| :--- | :--- |
| **Forged signature stripping** | Any `signatures` array hallucinated by the LLM is stripped before saving — community drafts are always unsigned |
| **SSRF guard** | Custom `--base-url` endpoints reject private/link-local/metadata IPs off-loopback and disallow redirects |
| **Validation + self-repair loop** | Runs `@justfixit/jfx-lang` schema, security policy, and rollback checks; feeds structured validation errors back to the model to repair automatically |
| **Symlink-safe output** | `--out` and `--out-dir` refuse symlink targets so drafts cannot overwrite unintended files |
| **Zero telemetry** | Calls only the provider you explicitly configured |

## Submitting Your Draft as a Community PR

Once `jfx draft` writes a clean unsigned package:

1. **Review every step manually** — verify the `diagnostics`, `prerequisites`, `execution.steps`, `rollback.steps`, and `verification.success_criteria` make sense and won't break a healthy machine.
2. **Dry-run preview (zero changes to your PC):**
   ```sh
   pnpm --filter @justfixit/jfx-lang cli --dry-run ./my-drafts/com.community.print-spooler-reset.jfx
   ```
3. **Place it at the canonical community path:**
   ```text
   fixtures/community/<package_id>/<version>.jfx
   ```
   Ensure `"license": "CC-BY-SA-4.0"`, non-empty restorative `rollback.steps`, no `signatures`, and matching `content_hash`.
4. **Commit with DCO 1.1 sign-off and open a PR:**
   ```sh
   git checkout -b fix/community-print-spooler
   git add fixtures/community/<package_id>/<version>.jfx
   git commit -s -m "feat(community): add <package_id> v<version> JFX draft"
   git push origin fix/community-print-spooler
   ```
5. Fork-safe CI runs static + schema validation (`contents: read` only) and posts a review summary. Maintainers review and co-sign accepted fixes.

## See Also

- [Develop a JFX Package](DEVELOP_JFX.md) — complete language & validation reference
- [Community Catalog Taps](COMMUNITY_TAPS.md) — host your own team/community fixes directly without waiting for upstream review
- [Ephemeral Sandbox PR Test Runners Roadmap](SANDBOX_PR_RUNNERS_ROADMAP.md) — future cross-OS VM testing for community PRs

## License

Apache License 2.0 (CLI/code) · CC BY-SA 4.0 (accepted community JFX fix packages).
