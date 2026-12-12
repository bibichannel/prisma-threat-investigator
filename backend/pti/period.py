"""A tenant and an optional date range, as a SQL filter on the logs table."""
from __future__ import annotations


class Period:
    """SQL filter for one tenant and an optional date range (inclusive days)."""

    def __init__(self, tenant: str, date_from: str | None = None, date_to: str | None = None):
        self.sql, self.params = ["tenant = ?"], [tenant]
        if date_from:
            self.sql.append("CAST(ts AS DATE) >= CAST(? AS DATE)"); self.params.append(date_from)
        if date_to:
            self.sql.append("CAST(ts AS DATE) <= CAST(? AS DATE)"); self.params.append(date_to)
        self.tenant, self.date_from, self.date_to = tenant, date_from, date_to

    @property
    def where(self) -> str:
        return "WHERE " + " AND ".join(self.sql)
