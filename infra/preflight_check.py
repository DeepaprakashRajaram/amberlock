"""Pre-flight checker for AmberLock (local policies + AWS readiness)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from dotenv import load_dotenv

from amberlock.use_cases.schema_registry import default_aws_mcp_tools

load_dotenv()


def check_local() -> bool:
    root = Path(__file__).resolve().parents[1]
    cedar = root / "policies" / "amberlock.cedar"
    schema = root / "policies" / "amberlock.cedarschema.json"
    if not cedar.exists() or not schema.exists():
        print("[FAIL] Missing Cedar policy or schema files.")
        return False
    json.loads(schema.read_text(encoding="utf-8"))
    tools = default_aws_mcp_tools()
    print(f"[LOCAL] Cedar policy & schema valid. {len(tools)} AWS MCP tools registered.")
    return True


def check_aws() -> None:
    ak = os.getenv("AWS_ACCESS_KEY_ID", "").strip()
    sk = os.getenv("AWS_SECRET_ACCESS_KEY", "").strip()
    region = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    if not ak or not sk:
        print("[AWS] No AWS keys in .env yet — local zero-cost mode is ready.")
        return
    import boto3
    from botocore.exceptions import ClientError

    try:
        ident = boto3.client("sts", region_name=region).get_caller_identity()
        acct_masked = f"****{ident['Account'][-4:]}"
        arn = str(ident["Arn"])
        is_learner_lab = any(k in arn.lower() for k in ("voclabs", "labrole", "assumed-role/lab"))
        kind = "AWS Academy Learner Lab (temporary session)" if is_learner_lab else "Standard AWS Account"
        print(f"[AWS] Connected: {kind} | Account: {acct_masked} | Region: {region}")
        if is_learner_lab and not os.getenv("AWS_SESSION_TOKEN", "").strip():
            print("[WARN] Learner Lab usually requires AWS_SESSION_TOKEN in .env.")
    except ClientError as exc:
        print(f"[AWS-FAIL] STS check failed: {exc}")
        return

    # $0 read-only capability probe across the 3 services AmberLock uses
    probes = [
        ("DynamoDB", lambda: boto3.client("dynamodb", region_name=region).list_tables(Limit=1)),
        (
            "Verified Permissions (Cedar)",
            lambda: boto3.client("verifiedpermissions", region_name=region).list_policy_stores(maxResults=1),
        ),
        ("Bedrock Guardrails", lambda: boto3.client("bedrock", region_name=region).list_guardrails(maxResults=1)),
    ]
    for label, fn in probes:
        try:
            fn()
            print(f"  [OK]      {label}: accessible")
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Error")
            print(f"  [BLOCKED] {label}: {code} (fallback to local adapter)")

    print(f"[AWS] Policy Store ID set: {bool(os.getenv('AMBERLOCK_AVP_POLICY_STORE_ID'))}")
    print(f"[AWS] Guardrail ID set: {bool(os.getenv('AMBERLOCK_GUARDRAIL_ID'))}")


if __name__ == "__main__":
    ok = check_local()
    check_aws()
    raise SystemExit(0 if ok else 1)
