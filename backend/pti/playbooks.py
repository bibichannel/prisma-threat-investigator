"""Suggested investigation steps per kind of case (shown in the UI)."""

_BOOKS = {
    "dns-malware": [
        "Identify the real machine behind the user (GlobalProtect/DHCP) and the time of the first query.",
        "Look up the domain on VirusTotal, OTX and URLhaus; check whether it is a third-party script embedded in an internal site.",
        "Run a full EDR scan and find the process that made the DNS query.",
        "If an unknown process is found: isolate the host, reset the user's password, conclude True Positive.",
    ],
    "dns-c2": [
        "Treat the host as compromised: isolate it through EDR immediately.",
        "Find the process querying the C2/DGA domain and collect artefacts.",
        "Reset the user's password and check for unusual sign-ins.",
        "Look for other hosts querying the same domain.",
    ],
    "inline-cloud-exploit": [
        "Review the URL/destination in the evidence: the traffic is outbound, so it is often an internal app or SaaS that was misdetected.",
        "Confirm with the application owner; if legitimate, add a threat ID exception scoped to that destination.",
        "If it cannot be explained: capture a PCAP, run an EDR scan, consider moving the profile from alert to reset-both.",
    ],
    "dns-proxy": [
        "Confirm the VPN extension/application on the host through EDR inventory.",
        "Notify the user and their manager of the policy violation.",
        "Block the proxy-avoidance-and-anonymizers URL category and the matching App-IDs.",
    ],
    "dns-phishing": [
        "Find the email/message that led to the domain on the mail gateway.",
        "Check whether the user entered credentials; if so, reset the password and revoke sessions.",
        "Block the domain and notify other recipients.",
    ],
    "cryptominer": [
        "Identify the host and the mining process through EDR.",
        "Remove the software and check how it was installed (by the user or by infection).",
        "Block the mining pools/domains.",
    ],
}
_FILE = [
    "The file was blocked; check whether the user fetched it again through another channel (USB, desktop chat).",
    "Look up the hash on VirusTotal/MalwareBazaar and sweep all endpoints for it with EDR.",
    "If the file was executed: isolate the host and collect artefacts.",
]
_INBOUND = [
    "Internet traffic was blocked: confirm whether the destination asset needs to be public.",
    "Add the attacking IP to a block EDL if it repeats over several days.",
    "Check the destination service's patch level against the matching CVE.",
]
_DEFAULT = [
    "Review the evidence and the IOC enrichment results.",
    "Check whether it repeats on other users/hosts.",
    "Conclude True/False Positive, record the reason, propose a policy change if needed.",
]


def for_case(*, category: str, inbound: bool, has_file: bool) -> list[str]:
    if inbound:
        return _INBOUND
    if has_file:
        return _FILE
    return _BOOKS.get(category, _DEFAULT)
