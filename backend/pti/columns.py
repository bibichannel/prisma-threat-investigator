"""The Strata Logging Service threat-log export schema (36 columns) and its DB names."""
import re

SLS_COLUMNS = [
    "Time Generated", "Severity", "Subtype", "Threat Name Firewall", "Threat ID", "Threat Category",
    "From Zone", "Source Address", "Source User", "To Zone", "Destination Address", "Destination User",
    "Destination Port", "Application", "Direction Of Attack", "File Name", "File Hash", "File Type",
    "URL Domain", "Session ID", "Destination Location", "Source Location", "Prisma Access Location",
    "Packet", "Protocol", "Application Category", "Application Risk", "Application Subcategory",
    "Application Technology", "HTTP Method", "Is Client to Server", "Is Server to Client", "Source Port",
    "Tunneled Application", "Action", "Rule",
]
# Columns the case engine cannot work without.
REQUIRED = ["Time Generated", "Severity", "Threat Name Firewall", "Threat Category", "Source Address",
            "Action", "From Zone"]


def db_name(col: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", col.lower()).strip("_")


DB_COLUMNS = [db_name(c) for c in SLS_COLUMNS]
