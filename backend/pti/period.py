"""A tenant and an optional date range, as a SQL filter on the logs table."""
from __future__ import annotations

from datetime import date, datetime, timedelta


class InvalidPeriod(ValueError):
    pass


def _day(value: str, name: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError as e:
        raise InvalidPeriod(f"{name} must be a date like 2026-11-01") from e


class Period:
    """SQL filter for one tenant, an optional date range (inclusive days) and an optional Prisma Access location.

    Compares `ts` against timestamps (not CAST(ts AS DATE)) so DuckDB can skip blocks by timestamp."""

    def __init__(self, tenant: str, date_from: str | None = None, date_to: str | None = None,
                 location: str | None = None):
        self.sql, self.params = ["tenant = ?"], [tenant]
        if date_from:
            self.sql.append("ts >= ?"); self.params.append(datetime.combine(_day(date_from, "date_from"), datetime.min.time()))
        if date_to:
            end = datetime.combine(_day(date_to, "date_to") + timedelta(days=1), datetime.min.time())
            self.sql.append("ts < ?"); self.params.append(end)
        if location:
            self.sql.append("prisma_access_location = ?"); self.params.append(location)
        self.tenant, self.date_from, self.date_to, self.location = tenant, date_from, date_to, location

    @property
    def where(self) -> str:
        return "WHERE " + " AND ".join(self.sql)
