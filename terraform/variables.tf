variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "name_prefix" {
  type    = string
  default = "hf-scanner"
}

variable "snow_instance_url" {
  type        = string
  description = "ServiceNow instance base URL, no trailing slash, e.g. https://<your-instance>.service-now.com"
}

variable "ai_defense_base_url" {
  type        = string
  default     = "https://api.security.cisco.com"
  description = "Cisco AI Defense API host for your region (aidcli only accepts Cisco hosts)."
}

variable "allowed_authors" {
  type        = list(string)
  default     = ["Qwen"]
  description = "HF orgs/users that may be scanned. Empty list allows any author."
}

variable "scan_mode" {
  type        = string
  default     = "repo"
  description = "repo = aidcli downloads and scans the repo URL; files = worker downloads a pinned revision and scans each weight file."
  validation {
    condition     = contains(["repo", "files"], var.scan_mode)
    error_message = "scan_mode must be repo or files."
  }
}

variable "max_model_gb" {
  type    = number
  default = 25
}

variable "ephemeral_storage_gib" {
  type        = number
  default     = 60
  description = "Fargate scratch disk (21-200). Keep it comfortably above max_model_gb."
}

variable "task_cpu" {
  type    = number
  default = 2048
}

variable "task_memory" {
  type    = number
  default = 8192
}

variable "scan_timeout_seconds" {
  type    = number
  default = 5400
}

variable "use_spot" {
  type        = bool
  default     = false
  description = "Fargate Spot is cheaper but an interrupted task strands the request in 'running'."
}

variable "log_retention_days" {
  type    = number
  default = 14
}

variable "launcher_reserved_concurrency" {
  type        = number
  default     = -1
  description = "Set to 2 to cap parallel launches. Leave -1 on new accounts (they cannot reserve concurrency)."
}

variable "vpc_id" {
  type        = string
  default     = null
  description = "Defaults to the default VPC."
}

variable "subnet_ids" {
  type        = list(string)
  default     = []
  description = "PUBLIC subnets (tasks get a public IP so no NAT gateway is needed). Defaults to the default VPC subnets."
}
