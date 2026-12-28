variable "project_id" {
  description = "GCP project ID where the load balancer forwarding rules live."
  type        = string
}

variable "regions" {
  description = "Regions where the Site Guard Cloud Run callout should run (match your primary backend regions)."
  type        = list(string)
  validation {
    condition     = length(var.regions) > 0
    error_message = "At least one region is required."
  }
}

variable "forwarding_rules" {
  description = "Full resource IDs or self_links of EXTERNAL_MANAGED global forwarding rules to protect."
  type        = list(string)
  validation {
    condition     = length(var.forwarding_rules) > 0
    error_message = "At least one forwarding rule is required."
  }
}

variable "site_key_secret" {
  description = "Secret Manager secret ID (name) holding SUPERAGENT_SITE_KEY in project_id."
  type        = string
}

variable "site_key_secret_version" {
  description = "Secret Manager version for SUPERAGENT_SITE_KEY."
  type        = string
  default     = "latest"
}

variable "image" {
  description = "Container image URI for the Superagent Site Guard GCP callout."
  type        = string
  default     = "ghcr.io/superagent-ai/site-guard-gcp:latest"
}

variable "superagent_url" {
  description = "Superagent API base URL."
  type        = string
  default     = "https://www.superagent.sh"
}

variable "name_prefix" {
  description = "Prefix for resources created by this module."
  type        = string
  default     = "superagent-site-guard"
}

variable "min_instance_count" {
  description = "Minimum Cloud Run instances per region (1 recommended to avoid cold starts)."
  type        = number
  default     = 1
}

variable "max_instance_count" {
  description = "Maximum Cloud Run instances per region."
  type        = number
  default     = 10
}

variable "timeout" {
  description = "Service Extensions callout timeout (10ms–10s on GCP)."
  type        = string
  default     = "3s"
}

variable "host_match_cel" {
  description = "Optional CEL host filter (e.g. request.host == 'app.example.com'). Empty matches all hosts on the forwarding rules."
  type        = string
  default     = ""
}

variable "enable_lure_file_append" {
  description = "Add a dedicated chain for /robots.txt and /llms.txt to append lures to origin responses."
  type        = bool
  default     = true
}

variable "enable_interactive_decoy_bodies" {
  description = "Add a dedicated POST-only chain for /mcp and /graphql decoys so the callout can inspect bounded JSON-RPC and GraphQL introspection bodies without streaming request bodies on regular traffic."
  type        = bool
  default     = true
}

variable "forward_attributes" {
  description = "Optional list of Service Extensions attributes to forward (e.g. [\"source.ip\", \"source.client_region\"]). Leave empty for compatibility with older provider versions; X-Forwarded-For is parsed safely on GCP ALBs."
  type        = list(string)
  default     = []
}
