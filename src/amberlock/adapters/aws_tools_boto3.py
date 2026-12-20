"""Opt-in live boto3 AWS service tools adapter for sandboxed AWS accounts."""

from __future__ import annotations

from typing import Any

import boto3

from amberlock.adapters.aws_tools_mock import MockAwsToolsAdapter
from amberlock.ports.aws_tools import ProtectedAwsToolsPort


class LiveBoto3AwsToolsAdapter(ProtectedAwsToolsPort):
    """Routes read calls to real AWS sandbox services when AMBERLOCK_LIVE_AWS_TOOLS=true."""

    def __init__(self, region_name: str = "us-east-1") -> None:
        self._region = region_name
        self._fallback = MockAwsToolsAdapter()

    def invoke(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        if tool_name == "aws_s3_get_object":
            s3 = boto3.client("s3", region_name=self._region)
            resp = s3.get_object(Bucket=str(arguments["bucket"]), Key=str(arguments["key"]))
            return resp["Body"].read(4096).decode("utf-8", errors="replace")
        if tool_name == "aws_secrets_get":
            sm = boto3.client("secretsmanager", region_name=self._region)
            resp = sm.get_secret_value(SecretId=str(arguments["secret_id"]))
            return {"secret_id": arguments["secret_id"], "value": resp.get("SecretString", "")[:512]}
        # Keep external tickets & destructive writes safely mocked unless explicitly wired
        return self._fallback.invoke(tool_name, arguments)
