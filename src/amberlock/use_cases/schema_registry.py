"""SchemaRegistry deep module: default approved AWS MCP tools + integrity checks."""

from __future__ import annotations

from typing import Any

from amberlock.domain.invariants import has_invisible_unicode, normalize_security_text
from amberlock.domain.models import (
    McpToolDefinition,
    ToolSensitivity,
    compute_tool_schema_hash,
)
from amberlock.ports.guardrail import GuardrailPort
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

    def __init__(
        self,
        registry_port: ToolRegistryPort,
        guardrail: GuardrailPort | None = None,
    ) -> None:
        self._port = registry_port
        self._guardrail = guardrail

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
        import json

        schema_blob = json.dumps(input_schema, ensure_ascii=False)
        # Day-zero poisoning defense: inspect BOTH description AND nested inputSchema before pinning
        if has_invisible_unicode(description) or has_invisible_unicode(schema_blob):
            raise ValueError(
                f"Refused to pin tool '{tool_name}': description or inputSchema contains invisible zero-width Unicode."
            )
        clean_desc = normalize_security_text(description)
        if self._guardrail is not None:
            report = self._guardrail.inspect_text(
                f"{clean_desc}\n{schema_blob}",
                source="TOOL_REGISTER",
            )
            if report.injection_detected:
                raise ValueError(
                    f"Refused to pin tool '{tool_name}' (day-zero MCP-001 poisoning): {', '.join(report.findings)}"
                )
        approved_hash = compute_tool_schema_hash(tool_name, clean_desc, input_schema)
        tool_def = McpToolDefinition(
            tool_name=tool_name,
            aws_action=aws_action,
            description=clean_desc,
            input_schema=input_schema,
            sensitivity=sensitivity,
            approved_hash=approved_hash,
        )
        return self._port.register(tool_def)

    def list_tools(self) -> list[McpToolDefinition]:
        return self._port.list_all()
