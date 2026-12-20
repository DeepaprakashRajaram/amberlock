"""Pure-boto3 AWS bootstrapper for AmberLock (DynamoDB + Verified Permissions + Bedrock Guardrail)."""

from __future__ import annotations

import os
from pathlib import Path

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()

REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
ROOT = Path(__file__).resolve().parents[1]


def ensure_table(ddb, name: str, key_schema: list[dict], attr_defs: list[dict]) -> None:
    try:
        ddb.describe_table(TableName=name)
        print(f"[OK] DynamoDB table exists: {name}")
    except ClientError:
        ddb.create_table(
            TableName=name,
            KeySchema=key_schema,
            AttributeDefinitions=attr_defs,
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.get_waiter("table_exists").wait(TableName=name)
        print(f"[CREATED] DynamoDB table: {name}")


def create_verified_permissions_store(avp) -> str:
    target_desc = "AmberLock zero-trust Cedar policy store"
    # Idempotency check: reuse existing store instead of spawning duplicates
    existing = avp.list_policy_stores(maxResults=50).get("policyStores", [])
    for ps in existing:
        if ps.get("description") == target_desc:
            store_id = ps["policyStoreId"]
            print(f"[OK] Reusing existing Verified Permissions Policy Store: {store_id}")
            return store_id

    store = avp.create_policy_store(
        validationSettings={"mode": "STRICT"},
        description=target_desc,
    )
    store_id = store["policyStoreId"]
    schema_json = (ROOT / "policies" / "amberlock.cedarschema.json").read_text(encoding="utf-8")
    avp.put_schema(policyStoreId=store_id, definition={"cedarJson": schema_json})

    cedar_text = (ROOT / "policies" / "amberlock.cedar").read_text(encoding="utf-8")
    # Split individual permit/forbid statements into AVP static policies
    statements = [
        chunk.strip()
        for chunk in cedar_text.split(";\n")
        if chunk.strip() and not all(line.strip().startswith("//") for line in chunk.splitlines() if line.strip())
    ]
    for idx, stmt in enumerate(statements, start=1):
        policy_body = stmt if stmt.endswith(";") else f"{stmt};"
        avp.create_policy(
            policyStoreId=store_id,
            definition={
                "static": {
                    "description": f"AmberLock policy rule #{idx}",
                    "statement": policy_body,
                }
            },
        )
    print(f"[CREATED] Verified Permissions Policy Store: {store_id} ({len(statements)} rules)")
    return store_id


def create_bedrock_guardrail(bedrock) -> str:
    target_name = "AmberLockRuntimeGuardrail"
    # Idempotency check: reuse existing guardrail instead of creating duplicates
    existing = bedrock.list_guardrails(maxResults=50).get("guardrails", [])
    for g in existing:
        if g.get("name") == target_name:
            gid = g["id"]
            print(f"[OK] Reusing existing Bedrock Guardrail: {gid} (version DRAFT)")
            return gid

    resp = bedrock.create_guardrail(
        name=target_name,
        description="Blocks indirect prompt attacks and redacts AWS credentials/PII on MCP calls",
        contentPolicyConfig={
            "filtersConfig": [
                {"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "outputStrength": "NONE"},
            ]
        },
        sensitiveInformationPolicyConfig={
            "piiEntitiesConfig": [
                {"type": "EMAIL", "action": "ANONYMIZE"},
            ],
            "regexesConfig": [
                {
                    "name": "AwsAccessKeyId",
                    "description": "AWS IAM Access Key ID",
                    "pattern": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
                    "action": "ANONYMIZE",
                }
            ],
        },
        blockedInputMessaging="Blocked by AmberLock Bedrock Guardrail (prompt attack detected).",
        blockedOutputsMessaging="Redacted by AmberLock Bedrock Guardrail.",
    )
    gid = resp["guardrailId"]
    print(f"[CREATED] Bedrock Guardrail: {gid} (version DRAFT)")
    return gid


def ensure_cost_budget(account_id: str, email: str, limit_usd: str = "1.00") -> None:
    """Create a free-tier AWS Budgets alert (first 2 budgets in AWS are $0)."""
    budgets = boto3.client("budgets", region_name="us-east-1")
    budget_name = "AmberLock-Minimal-Spend-Guard"
    try:
        budgets.describe_budget(AccountId=account_id, BudgetName=budget_name)
        print(f"[OK] AWS Budget alert already exists: {budget_name}")
        return
    except ClientError:
        pass

    budgets.create_budget(
        AccountId=account_id,
        Budget={
            "BudgetName": budget_name,
            "BudgetLimit": {"Amount": limit_usd, "Unit": "USD"},
            "TimeUnit": "MONTHLY",
            "BudgetType": "COST",
        },
        NotificationsWithSubscribers=[
            {
                "Notification": {
                    "NotificationType": "ACTUAL",
                    "ComparisonOperator": "GREATER_THAN",
                    "Threshold": 50.0,
                    "ThresholdType": "PERCENTAGE",
                },
                "Subscribers": [{"SubscriptionType": "EMAIL", "Address": email}],
            },
            {
                "Notification": {
                    "NotificationType": "ACTUAL",
                    "ComparisonOperator": "GREATER_THAN",
                    "Threshold": 90.0,
                    "ThresholdType": "PERCENTAGE",
                },
                "Subscribers": [{"SubscriptionType": "EMAIL", "Address": email}],
            },
        ],
    )
    print(f"[CREATED] AWS Budget alert '{budget_name}' at ${limit_usd}/month -> {email}")


def main() -> None:
    ddb = boto3.client("dynamodb", region_name=REGION)
    ensure_table(
        ddb,
        os.getenv("AMBERLOCK_DDB_TOOLS_TABLE", "AmberLock_Tools"),
        [{"AttributeName": "tool_name", "KeyType": "HASH"}],
        [{"AttributeName": "tool_name", "AttributeType": "S"}],
    )
    ensure_table(
        ddb,
        os.getenv("AMBERLOCK_DDB_TAINT_TABLE", "AmberLock_Taint"),
        [{"AttributeName": "session_id", "KeyType": "HASH"}],
        [{"AttributeName": "session_id", "AttributeType": "S"}],
    )
    ensure_table(
        ddb,
        os.getenv("AMBERLOCK_DDB_AUDIT_TABLE", "AmberLock_Audit"),
        [
            {"AttributeName": "session_id", "KeyType": "HASH"},
            {"AttributeName": "seq_id", "KeyType": "RANGE"},
        ],
        [
            {"AttributeName": "session_id", "AttributeType": "S"},
            {"AttributeName": "seq_id", "AttributeType": "N"},
        ],
    )

    store_id = os.getenv("AMBERLOCK_AVP_POLICY_STORE_ID", "").strip()
    if not store_id:
        try:
            avp = boto3.client("verifiedpermissions", region_name=REGION)
            store_id = create_verified_permissions_store(avp)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Error")
            print(f"[SKIPPED] Verified Permissions ({code}) — will use local Cedar evaluator.")
    else:
        print(f"[OK] Using existing Verified Permissions Policy Store: {store_id}")

    guardrail_id = os.getenv("AMBERLOCK_GUARDRAIL_ID", "").strip()
    if not guardrail_id:
        try:
            bedrock = boto3.client("bedrock", region_name=REGION)
            guardrail_id = create_bedrock_guardrail(bedrock)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Error")
            print(f"[SKIPPED] Bedrock Guardrails ({code}) — will use local Guardrail + de-obfuscator.")
    else:
        print(f"[OK] Using existing Bedrock Guardrail: {guardrail_id}")

    budget_email = os.getenv("AMBERLOCK_BUDGET_EMAIL", "").strip()
    budget_limit = os.getenv("AMBERLOCK_BUDGET_LIMIT_USD", "1.00").strip()
    if budget_email:
        try:
            acct_id = boto3.client("sts", region_name=REGION).get_caller_identity()["Account"]
            ensure_cost_budget(acct_id, budget_email, budget_limit)
        except Exception as exc:
            print(f"[WARN] Could not create AWS Budget alert automatically: {exc}")
            print("       (AWS Academy Learner Lab has a built-in spend cap.)")
    else:
        print("[TIP] Set AMBERLOCK_BUDGET_EMAIL in .env to auto-create a free $1.00/mo AWS Budget alert.")

    print("\n--- Add these IDs to .env ---")
    print("AMBERLOCK_MODE=aws")
    if store_id:
        print(f"AMBERLOCK_AVP_POLICY_STORE_ID={store_id}")
    if guardrail_id:
        print(f"AMBERLOCK_GUARDRAIL_ID={guardrail_id}")
    print("\n--- Clean up afterwards to guarantee $0.00 idle cost ---")
    print("python infra/teardown_aws.py")


if __name__ == "__main__":
    main()
