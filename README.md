# HF model scan gate

ServiceNow request -> AWS Fargate task runs Cisco `aidcli model-scan` -> verdict written back to ServiceNow -> flow blocks or continues.

```
Flow creates u_hf_model_scan (state=queued)
  -> async Business Rule POSTs to API Gateway /scan -> launcher Lambda (bearer token)
  -> Lambda starts ONE Fargate task (REPO_ID, SCAN_RECORD_ID)
  -> task: size check -> aidcli model-scan -> gating.py -> PATCH ServiceNow record
  -> Flow's Wait For Condition sees state: clean | review | blocked | error
```

Verdict rules (`worker/gating.py`, covered by `worker/tests`):

| Verdict | When |
|---|---|
| `blocked` | any file `is_safe: false`, or any HIGH/CRITICAL finding |
| `review` | scanner errors, a skipped weight file, nothing scanned, or LOW/MEDIUM findings, gated repo, repo over size cap |
| `error` | no parseable scanner output, timeout, any crash (fails closed, never "clean") |
| `clean` | files scanned, no findings, no errors |

Layout: `worker/` (container), `launcher/` (Lambda), `terraform/` (AWS), `servicenow/` (Business Rule).

Order of work: **B1 (ServiceNow user) -> Part A (AWS) -> B2-B5 (rest of ServiceNow) -> Part C (test)**.

---

## Part A: AWS

Prerequisites: AWS CLI logged in to the account you want to use, Docker, Terraform >= 1.5
(`brew tap hashicorp/tap && brew install hashicorp/tap/terraform` on a Mac). Commands work in bash and zsh.

```bash
export AWS_REGION=us-east-1
aws sts get-caller-identity    # confirm this is the right account
```

> **Running from AWS CloudShell?** A1, A2 and A4 work there. CloudShell's region is whatever the console is set
> to, so check `echo $AWS_REGION` matches the region you deploy to. Terraform is not preinstalled; install it first.
> For A3, building on a machine that already has Docker and the aidcli tarball is usually easier: CloudShell's
> home directory is small (about 1GB persistent), and the build needs the 605MB binary plus a ~1GB image.

### A1. Create the four secrets in SSM (values never touch Terraform state)

The values live only in SSM Parameter Store. You type them at a hidden prompt; nothing is written to disk.

```bash
printf "Cisco AI Defense API key: "; read -rs KEY; echo
aws ssm put-parameter --name /hf-scanner/ai-defense-api-key --type SecureString --value "$KEY" --overwrite >/dev/null; unset KEY

aws ssm put-parameter --name /hf-scanner/snow-user --type SecureString --value "hf_scanner_svc" --overwrite >/dev/null

printf "Password for the ServiceNow user hf_scanner_svc: "; read -rs PW; echo
aws ssm put-parameter --name /hf-scanner/snow-password --type SecureString --value "$PW" --overwrite >/dev/null; unset PW

aws ssm put-parameter --name /hf-scanner/launcher-token --type SecureString --value "$(openssl rand -hex 32)" --overwrite >/dev/null
```

You'll paste the launcher token into ServiceNow in step B3. Display it only when you're ready, then clear the screen
(or copy it from the console: Systems Manager > Parameter Store > `/hf-scanner/launcher-token` > Show decrypted value):

```bash
aws ssm get-parameter --name /hf-scanner/launcher-token --with-decryption --query Parameter.Value --output text
```

(Do part B1 first if you haven't created the ServiceNow user yet; you need its password here.)

### A2. Deploy the infrastructure

```bash
cd hf-model-scanner/terraform
terraform init
terraform apply -var 'snow_instance_url=https://<your-instance>.service-now.com'
```

Review the plan before typing `yes`. It creates an ECR repo, ECS cluster, task definition, two log groups,
a security group (no inbound), IAM roles, the launcher Lambda and an API Gateway HTTP API in front of it. Nothing here costs
anything while idle.

### A3. Build and push the scanner image

```bash
cd hf-model-scanner
tar -xzf ~/Downloads/cisco_aidcli_26.4.31_linux_amd64.tar.gz --strip-components=1 \
    -C worker cisco_aidcli_26.4.31_linux_amd64/aidcli

ECR=$(terraform -chdir=terraform output -raw ecr_repository_url)
aws ecr get-login-password | docker login --username AWS --password-stdin "${ECR%%/*}"
docker buildx build --platform linux/amd64 -t "$ECR:latest" --push worker
rm worker/aidcli        # don't leave the 605MB binary in the project
```

### A4. Smoke-test the launcher

```bash
URL=$(terraform -chdir=terraform output -raw launcher_url)
curl -s -o /dev/null -w "%{http_code}\n" -X POST "$URL"      # expect 401
```

---

## Part B: ServiceNow

### B1. Role and integration user
1. **User Administration > Roles > New**: name `u_hf_scanner`.
2. **User Administration > Users > New**: User ID `hf_scanner_svc`, check **Web service access only**, set a strong
   password (this is the one you put in SSM in A1), save, then add role `u_hf_scanner`.

### B2. Table `u_hf_model_scan`
**System Definition > Tables > New**: Label `HF Model Scan`, Name `u_hf_model_scan`. Check **Create access
controls** and set the user role to `u_hf_scanner`. Add columns:

| Name | Type | Notes |
|---|---|---|
| `u_request` | Reference -> Requested Item (`sc_req_item`) | |
| `u_repo_id` | String 255 | |
| `u_revision` | String 64 | |
| `u_state` | Choice | values/labels: `queued`, `running`, `clean`, `review`, `blocked`, `error`; default `queued` |
| `u_max_severity` | String 20 | |
| `u_scan_id` | String 255 | |
| `u_findings` | String, max length **4000** | |
| `u_task_arn` | String 255 | |

### B3. System properties (`sys_properties.list` > New)

| Name | Type | Value |
|---|---|---|
| `hf_scanner.launcher_url` | string | output of `terraform output -raw launcher_url` |
| `hf_scanner.launcher_token` | **password2** | the launcher token from A1 (`aws ssm get-parameter ... launcher-token`) |

### B4. Business Rule
**System Definition > Business Rules > New**: Table `u_hf_model_scan`, When **async**, Insert checked,
Filter condition `State is queued`, Advanced checked, script = `servicenow/business_rule_launch_scan.js`.

### B5. Flow changes (AI Model Request flow)
Insert these actions **after the manager approval and before the governance approval**:

1. **Create Record**: Table `HF Model Scan [u_hf_model_scan]`; `Request` = Requested Item Record;
   `Repo ID` = the `model` variable's **Repo ID** (Data pane: Get Catalog Variables > Requested Item
   Variables > model, expand it and pick Repo ID); `State` = `queued`.
2. **Wait For Condition**: record = the one just created; condition `State` is one of `clean`, `review`,
   `blocked`, `error`. Set a timeout (for example 2 hours) if the action offers one.
3. **If** the record's `State` is `blocked`: **Update Record** on the Requested Item (State = Closed
   Incomplete, comment = the scan record's `Findings`), then **End Flow**.
4. Everything else continues to the governance approval. `review` and `error` need a human to open the
   scan record from the request first. Activate the flow again.

---

## Part C: Test it

Skip the catalog and insert a scan record directly (**System Definition > Scripts - Background**):

```javascript
var gr = new GlideRecord('u_hf_model_scan');
gr.initialize();
gr.u_repo_id = 'Qwen/Qwen3-0.6B';
gr.u_state = 'queued';
gr.insert();
gs.info('scan record ' + gr.getUniqueValue());
```

Watch `u_hf_model_scan.list` (state goes queued -> running -> verdict, `u_task_arn` fills in) and, in a terminal:

```bash
aws logs tail /ecs/hf-scanner --follow
```

First run is slow: Fargate has to pull a ~1GB image, and aidcli unpacks itself.

**Check the raw output on the first run.** `LOG_RAW_OUTPUT=1` prints aidcli's JSON to the log. The parser was
written from the investigation notes, and the top-level wrapper of the real output was never inspected. If the
verdict comes back `error` with "no per-file results", send me that log line and I'll fix the parser.

Then run the real thing through the catalog and confirm the flow waits and moves on.

---

## Troubleshooting

| Symptom | Check |
|---|---|
| `u_state` stays `queued`, `u_task_arn` empty | Business Rule didn't fire or failed. System Logs > Errors; confirm both properties. |
| `error`: "Launcher returned HTTP 401" | token mismatch between SSM and the ServiceNow property |
| `error`: "HTTP 403" from the launcher | repo author not in `allowed_authors` |
| HTTP 429 from the launcher | API Gateway throttle (1 request/s, burst 5); raise it in `aws_apigatewayv2_stage` if needed |
| `running` forever | `aws logs tail /ecs/hf-scanner`; `aws ecs list-tasks --cluster hf-scanner --desired-status STOPPED` |
| Task stops instantly, no log | image missing in ECR (A3) or an SSM parameter name is wrong |
| ServiceNow callback fails (log: "callback failed") | user/password in SSM, user role, ACLs on the table |
| `review`: "Gated repository" | repo needs a licensed HF token; handle manually |

## Cost

Idle cost is the ECR image (~$0.10/GB-month) plus a few cents of logs. No NAT gateway, no load balancer.
Each scan is Fargate time only (a couple of cents per 10 minutes at 2 vCPU / 8GB; check current pricing).
`max_model_gb` and `scan_timeout_seconds` cap the worst case. `use_spot = true` cuts that further, but an
interrupted task leaves the record stuck in `running`.

## Known limits / not yet verified

- aidcli JSON wrapper shape and exit codes (see Part C). Verdicts are computed from the JSON only.
- `scan_mode = "repo"` lets aidcli download the repo itself, so the revision recorded in `u_revision` is the one
  seen at request time. Fine for gating; before adding the JFrog publish step, switch to `scan_mode = "files"`
  so the files you publish are the exact files that were scanned.
- ClamAV is off in aidcli unless installed in the image.
- The launcher uses API Gateway rather than a Lambda Function URL, because many AWS organizations block Function
  URLs with a service control policy. The endpoint is public and protected only by the bearer token, the author
  allow list and a rate limit. Fine for a dev
  instance; for production put it behind API Gateway/WAF or call it through a MID Server.
- To exercise the `blocked` path, add your own HF username to `allowed_authors` and scan a repo containing the
  harmless test pickle from the investigation notes. Never load that file.

## Tear down

```bash
cd terraform && terraform destroy
aws ssm delete-parameters --names /hf-scanner/ai-defense-api-key /hf-scanner/snow-user /hf-scanner/snow-password /hf-scanner/launcher-token
```
