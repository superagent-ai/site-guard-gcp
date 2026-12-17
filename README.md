# Superagent Site Guard for Google Cloud

Service Extensions **Traffic Extension Callout** (`ext_proc` over gRPC) + Terraform module for Google Cloud Global External Application Load Balancers (`EXTERNAL_MANAGED`).

## How it works

- Runs as a tiny stateless Go container on Cloud Run inside **your own GCP project** (no external IAM grants, no Google OAuth).
- Attaches to your existing `EXTERNAL_MANAGED` forwarding rules via `LbTrafficExtension` with `fail_open = true`.
- **Zero URL map edits** and **zero Cloud Armor changes**.
- Polls Superagent's `/api/site-guard/v1/config` every 60s using `SUPERAGENT_SITE_KEY` from Secret Manager.
- Answers decoy hits, `sa_trip` 403 blocks, and shared-IP `sa_pass` JS checks inline via `ImmediateResponse`.
- Uses two `extension_chains`:
  1. `/robots.txt` and `/llms.txt`: `REQUEST_HEADERS`, `RESPONSE_HEADERS`, `RESPONSE_BODY` (appends lures cleanly).
  2. All other paths: `REQUEST_HEADERS` and `RESPONSE_HEADERS` only (no body streaming; verifies unprobed paths against the origin before serving a decoy).

## Quick start (Terraform)

1. Store your Site Guard key from the Superagent dashboard in Secret Manager:

```bash
printf '%s' '<SUPERAGENT_SITE_KEY>' | gcloud secrets create superagent-site-key --data-file=-
```

2. Attach the Terraform module to your `EXTERNAL_MANAGED` global forwarding rule(s):

```hcl
module "site_guard" {
  source = "github.com/superagent-ai/site-guard-gcp//terraform"

  project_id      = var.project_id
  regions         = ["europe-west1"]
  site_key_secret = "superagent-site-key"
  forwarding_rules = [
    google_compute_global_forwarding_rule.https.id,
  ]
}
```

## Container image

Published automatically to GitHub Container Registry for `linux/amd64` and `linux/arm64`:

```text
ghcr.io/superagent-ai/site-guard-gcp:latest
```

## Documentation

See the full setup guide at [superagent.sh/docs/products/site-guard](https://www.superagent.sh/docs/products/site-guard#on-google-cloud).
