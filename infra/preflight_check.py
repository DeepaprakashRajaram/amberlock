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
        print(f"[AWS] Account: {ident['Account']} | ARN: {ident['Arn']}")
    except ClientError as exc:
        print(f"[AWS-FAIL] STS check failed: {exc}")
        return
    print(f"[AWS] Policy Store ID set: {bool(os.getenv('AMBERLOCK_AVP_POLICY_STORE_ID'))}")
    print(f"[AWS] Guardrail ID set: {bool(os.getenv('AMBERLOCK_GUARDRAIL_ID'))}")


if __name__ == "__main__":
    ok = check_local()
    check_aws()
    raise SystemExit(0 if ok else 1)
