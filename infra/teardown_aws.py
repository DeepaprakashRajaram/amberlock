"""Pure-boto3 teardown script to delete all AmberLock AWS resources ($0.00 idle cost)."""

from __future__ import annotations

import os

import boto3
from botocore.exceptions import ClientError
from dotenv import load_dotenv

load_dotenv()

REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")


def delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
        print(f"[DELETED] DynamoDB table: {name}")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "ResourceNotFoundException":
            print(f"[OK] DynamoDB table already absent: {name}")
        else:
            print(f"[WARN] Could not delete table {name}: {exc}")


def main() -> None:
    ddb = boto3.client("dynamodb", region_name=REGION)
    for table in (
        os.getenv("AMBERLOCK_DDB_TOOLS_TABLE", "AmberLock_Tools"),
        os.getenv("AMBERLOCK_DDB_TAINT_TABLE", "AmberLock_Taint"),
        os.getenv("AMBERLOCK_DDB_AUDIT_TABLE", "AmberLock_Audit"),
    ):
        delete_table(ddb, table)

    store_id = os.getenv("AMBERLOCK_AVP_POLICY_STORE_ID", "").strip()
    if store_id:
        avp = boto3.client("verifiedpermissions", region_name=REGION)
        try:
            avp.delete_policy_store(policyStoreId=store_id)
            print(f"[DELETED] Verified Permissions Policy Store: {store_id}")
        except ClientError as exc:
            print(f"[WARN] Could not delete policy store {store_id}: {exc}")

    guardrail_id = os.getenv("AMBERLOCK_GUARDRAIL_ID", "").strip()
    if guardrail_id:
        bedrock = boto3.client("bedrock", region_name=REGION)
        try:
            bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
            print(f"[DELETED] Bedrock Guardrail: {guardrail_id}")
        except ClientError as exc:
            print(f"[WARN] Could not delete guardrail {guardrail_id}: {exc}")

    print("\n[DONE] Cleanup requested. Keep results/aws_live_proof.json as permanent evidence.")


if __name__ == "__main__":
    main()
