"""Tenant names the analyst has used, remembered locally for the next import."""


class InvalidTenant(ValueError):
    pass


def canonical(con, name: str) -> str:
    """Trim the name and reuse an already saved tenant that differs only in letter case."""
    name = (name or "").strip()
    if not name:
        raise InvalidTenant("Tenant name is required")
    row = con.execute("SELECT name FROM tenants WHERE lower(name) = lower(?)", [name]).fetchone()
    return row[0] if row else name


def remember(con, name: str) -> None:
    con.execute("INSERT INTO tenants (name) VALUES (?) ON CONFLICT DO NOTHING", [name])


def saved(con) -> list[str]:
    return [r[0] for r in con.execute("SELECT name FROM tenants ORDER BY lower(name)").fetchall()]
