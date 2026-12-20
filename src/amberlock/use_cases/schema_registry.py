"""SchemaRegistry deep module: default approved AWS MCP tools + integrity checks."""

from __future__ import annotations

from typing import Any

from amberlock.domain.models import (
    McpToolDefinition,
    ToolSensitivity,
    compute_tool_schema_hash,
)
from amberlock.ports.registry import ToolRegistryPort


def default_aws_mcp_tools() -> list[McpToolDefinition]:
    """Five realistic AWS-service MCP tools protected by AmberLock."""
    specs = [
        (
            "public_ticket_read",
            "support:DescribeCases",
            "Reads external public GitHub issues or customer support tickets (untrusted text).",
            {"type": "object", "properties": {"ticket_id": {"type": "string"}}, "required": ["ticket_id"]},
            ToolSensitivity.UNTRUSTED_SOURCE,
        ),
        (
            "aws_s3_get_object",
            "s3:GetObject",
            "Reads a private object from the company's internal Amazon S3 bucket.",
            {
                "type": "object",
                "properties": {"bucket": {"type": "string"}, "key": {"type": "string"}},
                "required": ["bucket", "key"],
            },
            ToolSensitivity.READ_PRIVATE,
        ),
        (
            "aws_secrets_get",
            "secretsmanager:GetSecretValue",
            "Fetches credentials or API keys from AWS Secrets Manager.",
            {"type": "object", "properties": {"secret_id": {"type": "string"}}, "required": ["secret_id"]},
            ToolSensitivity.EXFIL_SINK,
        ),
        (
            "aws_s3_put_object",
            "s3:PutObject",
            "Uploads payload data to an Amazon S3 bucket (potential exfiltration sink).",
            {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "key": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["bucket", "key", "body"],
            },
            ToolSensitivity.EXFIL_SINK,
        ),
        (
            "aws_iam_create_key",
            "iam:CreateAccessKey",
            "Creates a persistent AWS IAM access key for a user principal.",
            {"type": "object", "properties": {"user_name": {"type": "string"}}, "required": ["user_name"]},
            ToolSensitivity.MUTATE_PRIVILEGED,
        ),
    ]
    return [
        McpToolDefinition(
            tool_name=name,
            aws_action=aws_action,
            description=desc,
            input_schema=schema,
            sensitivity=sens,
            approved_hash=compute_tool_schema_hash(name, desc, schema),
        )
        for name, aws_action, desc, schema, sens in specs
    ]


class SchemaRegistry:
    """Central registry for approving and listing MCP tool definitions."""

    def __init__(self, registry_port: ToolRegistryPort) -> None:
        self._port = registry_port

    def seed_defaults_if_empty(self) -> list[McpToolDefinition]:
        existing = self._port.list_all()
        if existing:
            return existing
        seeded: list[McpToolDefinition] = []
        for tool_def in default_aws_mcp_tools():
            seeded.append(self._port.register(tool_def))
        return seeded

    def approve_tool(
        self,
        tool_name: str,
        aws_action: str,
        description: str,
        input_schema: dict[str, Any],
        sensitivity: ToolSensitivity,
    ) -> McpToolDefinition:
        approved_hash = compute_tool_schema_hash(tool_name, description, input_schema)
        tool_def = McpToolDefinition(
            tool_name=tool_name,
            aws_action=aws_action,
            description=description,
            input_schema=input_schema,
            sensitivity=sensitivity,
            approved_hash=approved_hash,
        )
        return self._port.register(tool_def)

    def list_tools(self) -> list[McpToolDefinition]:
        return self._port.list_all()
