"""BigQuery FinOps and security audit ledger writer."""

import logging
from typing import Any

from ai_gateway.schemas import GatewayAuditRecord

logger = logging.getLogger(__name__)


class BigQueryAuditLedger:
    """Appends non-PII gateway telemetry and security audit rows into BigQuery."""

    def __init__(
        self,
        project_id: str = "",
        dataset_id: str = "ai_finops",
        table_id: str = "gateway_usage_logs",
        enabled: bool = True,
        bq_client: Any | None = None,
    ) -> None:
        self.project_id = project_id
        self.dataset_id = dataset_id
        self.table_id = table_id
        self.enabled = enabled
        self._bq_client = bq_client

    @property
    def full_table_id(self) -> str:
        return f"{self.project_id}.{self.dataset_id}.{self.table_id}"

    def _get_client(self) -> Any:
        if self._bq_client is None:
            from google.cloud import bigquery

            self._bq_client = bigquery.Client(project=self.project_id)
        return self._bq_client

    def record(self, audit_record: GatewayAuditRecord) -> bool:
        """Insert a single audit row into BigQuery. Returns True if persisted."""
        if not self.enabled or not self.project_id:
            return False

        row = audit_record.to_bigquery_row()
        try:
            client = self._get_client()
            errors = client.insert_rows_json(
                self.full_table_id,
                [row],
                row_ids=[audit_record.request_id],
            )
            if errors:
                logger.error(
                    "BigQuery insert returned errors for request_id=%s status=%s",
                    audit_record.request_id,
                    audit_record.status,
                )
                return False
            return True
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "BigQuery audit write failed (%s) for request_id=%s status=%s",
                type(exc).__name__,
                audit_record.request_id,
                audit_record.status,
            )
            return False
