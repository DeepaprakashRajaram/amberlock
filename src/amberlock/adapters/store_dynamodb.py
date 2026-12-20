"""Amazon DynamoDB adapters for AmberLock registry, taint latch, and audit trail."""

from __future__ import annotations

import json

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from amberlock.domain.models import (
    AuditRecord,
    DecisionOutcome,
    GateName,
    McpToolDefinition,
    TaintState,
    ToolSensitivity,
)
from amberlock.ports.audit_log import AuditLogPort
from amberlock.ports.registry import ToolRegistryPort
from amberlock.ports.taint_store import SessionTaintPort


class DynamoDBToolRegistry(ToolRegistryPort):
    def __init__(self, table_name: str, region_name: str = "us-east-1") -> None:
        if not table_name.strip():
            raise ValueError("DynamoDB tools table_name cannot be empty")
        self._table = boto3.resource("dynamodb", region_name=region_name).Table(table_name)

    def register(self, definition: McpToolDefinition) -> McpToolDefinition:
        self._table.put_item(
            Item={
                "tool_name": definition.tool_name,
                "aws_action": definition.aws_action,
                "description": definition.description,
                "input_schema": json.dumps(definition.input_schema),
                "sensitivity": definition.sensitivity.value,
                "approved_hash": definition.approved_hash,
                "approved_at_utc": definition.approved_at_utc,
            }
        )
        return definition

    def get(self, tool_name: str) -> McpToolDefinition | None:
        item = self._table.get_item(Key={"tool_name": tool_name}).get("Item")
        if not item:
            return None
        return McpToolDefinition(
            tool_name=str(item["tool_name"]),
            aws_action=str(item["aws_action"]),
            description=str(item["description"]),
            input_schema=json.loads(str(item["input_schema"])),
            sensitivity=ToolSensitivity(str(item["sensitivity"])),
            approved_hash=str(item["approved_hash"]),
            approved_at_utc=str(item["approved_at_utc"]),
        )

    def list_all(self) -> list[McpToolDefinition]:
        items = self._table.scan().get("Items", [])
        return [
            McpToolDefinition(
                tool_name=str(item["tool_name"]),
                aws_action=str(item["aws_action"]),
                description=str(item["description"]),
                input_schema=json.loads(str(item["input_schema"])),
                sensitivity=ToolSensitivity(str(item["sensitivity"])),
                approved_hash=str(item["approved_hash"]),
                approved_at_utc=str(item["approved_at_utc"]),
            )
            for item in items
        ]


class DynamoDBSessionTaintStore(SessionTaintPort):
    def __init__(self, table_name: str, region_name: str = "us-east-1") -> None:
        if not table_name.strip():
            raise ValueError("DynamoDB taint table_name cannot be empty")
        self._table = boto3.resource("dynamodb", region_name=region_name).Table(table_name)

    def get_taint(self, session_id: str) -> TaintState:
        item = self._table.get_item(Key={"session_id": session_id}).get("Item")
        if not item:
            return TaintState.CLEAN
        return TaintState(str(item["taint_state"]))

    def set_taint(self, session_id: str, new_state: TaintState) -> TaintState:
        if new_state == TaintState.CLEAN:
            # Atomic check prevents downgrading a concurrently latched TAINTED session
            try:
                self._table.put_item(
                    Item={"session_id": session_id, "taint_state": TaintState.CLEAN.value},
                    ConditionExpression="attribute_not_exists(taint_state) OR taint_state <> :tainted",
                    ExpressionAttributeValues={":tainted": TaintState.TAINTED_UNTRUSTED.value},
                )
                return TaintState.CLEAN
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                    return TaintState.TAINTED_UNTRUSTED
                raise
        self._table.put_item(Item={"session_id": session_id, "taint_state": TaintState.TAINTED_UNTRUSTED.value})
        return TaintState.TAINTED_UNTRUSTED


class DynamoDBAuditLog(AuditLogPort):
    def __init__(self, table_name: str, region_name: str = "us-east-1") -> None:
        if not table_name.strip():
            raise ValueError("DynamoDB audit table_name cannot be empty")
        self._table = boto3.resource("dynamodb", region_name=region_name).Table(table_name)

    def append(self, record: AuditRecord) -> AuditRecord:
        self._table.put_item(
            Item={
                "session_id": record.session_id,
                "seq_id": record.seq_id,
                "agent_id": record.agent_id,
                "tool_name": record.tool_name,
                "gate": record.gate.value,
                "outcome": record.outcome.value,
                "taint_before": record.taint_before.value,
                "taint_after": record.taint_after.value,
                "reason": record.reason,
                "payload_sha256": record.payload_sha256,
                "timestamp_utc": record.timestamp_utc,
            },
            ConditionExpression="attribute_not_exists(seq_id)",
        )
        return record

    def _to_entity(self, item: dict) -> AuditRecord:
        return AuditRecord(
            session_id=str(item["session_id"]),
            seq_id=int(item["seq_id"]),
            agent_id=str(item["agent_id"]),
            tool_name=str(item["tool_name"]),
            gate=GateName(str(item["gate"])),
            outcome=DecisionOutcome(str(item["outcome"])),
            taint_before=TaintState(str(item["taint_before"])),
            taint_after=TaintState(str(item["taint_after"])),
            reason=str(item["reason"]),
            payload_sha256=str(item["payload_sha256"]),
            timestamp_utc=str(item["timestamp_utc"]),
        )

    def list_by_session(self, session_id: str) -> list[AuditRecord]:
        items = self._table.query(
            KeyConditionExpression=Key("session_id").eq(session_id),
            ScanIndexForward=True,
        ).get("Items", [])
        return [self._to_entity(i) for i in items]

    def list_recent(self, limit: int = 50) -> list[AuditRecord]:
        items = self._table.scan(Limit=limit).get("Items", [])
        records = [self._to_entity(i) for i in items]
        records.sort(key=lambda r: r.timestamp_utc, reverse=True)
        return records[:limit]
