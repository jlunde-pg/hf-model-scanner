"""Lambda behind an API Gateway HTTP API (payload format 2.0). ServiceNow POSTs a scan request; this starts one Fargate task.

Auth: shared bearer token kept in SSM Parameter Store (SecureString).
"""
import base64
import hmac
import json
import os
import re

import boto3

ssm = boto3.client("ssm")
ecs = boto3.client("ecs")

REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
SYS_ID_RE = re.compile(r"^[0-9a-f]{32}$")

_token = None


def _expected_token():
    global _token
    if _token is None:
        resp = ssm.get_parameter(Name=os.environ["TOKEN_PARAM"], WithDecryption=True)
        _token = resp["Parameter"]["Value"]
    return _token


def _reply(code, body):
    return {"statusCode": code, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(body)}


def handler(event, context):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    supplied = headers.get("authorization", "")
    expected = "Bearer " + _expected_token()
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        return _reply(401, {"error": "unauthorized"})

    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    try:
        payload = json.loads(raw)
        repo_id = payload["repo_id"]
        record_id = payload["scan_record_id"]
    except (ValueError, KeyError, TypeError):
        return _reply(400, {"error": "body must be JSON with repo_id and scan_record_id"})

    allowed = [a.strip().lower() for a in os.environ.get("ALLOWED_AUTHORS", "").split(",") if a.strip()]
    if not isinstance(repo_id, str) or not REPO_RE.match(repo_id):
        return _reply(400, {"error": "invalid repo_id"})
    if allowed and repo_id.split("/", 1)[0].lower() not in allowed:
        return _reply(403, {"error": "author not allowed"})
    if not isinstance(record_id, str) or not SYS_ID_RE.match(record_id):
        return _reply(400, {"error": "invalid scan_record_id"})

    provider = "FARGATE_SPOT" if os.environ.get("USE_SPOT") == "true" else "FARGATE"
    resp = ecs.run_task(
        cluster=os.environ["CLUSTER_ARN"],
        taskDefinition=os.environ["TASK_DEFINITION"],
        count=1,
        capacityProviderStrategy=[{"capacityProvider": provider, "weight": 1}],
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": os.environ["SUBNETS"].split(","),
            "securityGroups": [os.environ["SECURITY_GROUP"]],
            "assignPublicIp": "ENABLED",
        }},
        overrides={"containerOverrides": [{
            "name": os.environ["CONTAINER_NAME"],
            "environment": [
                {"name": "REPO_ID", "value": repo_id},
                {"name": "SCAN_RECORD_ID", "value": record_id},
            ],
        }]},
    )
    if resp.get("failures") or not resp.get("tasks"):
        print("run_task failures:", json.dumps(resp.get("failures")))
        return _reply(502, {"error": "could not start scan task"})

    task_arn = resp["tasks"][0]["taskArn"]
    print(f"started {task_arn} for {repo_id} record={record_id}")
    return _reply(202, {"task_arn": task_arn})
