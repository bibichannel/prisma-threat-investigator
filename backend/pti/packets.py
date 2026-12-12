"""Decode the packet captures that SLS puts, base64-encoded, in the "Packet" column.

Layout seen in Prisma Access exports: a 36-byte capture header (capture time, in
seconds since the epoch, at offset 16) followed by one Ethernet frame. Only the
layers an analyst reads are decoded: IPv4/IPv6, TCP/UDP, the payload, HTTP request
fields and indicators found in the payload.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import struct
from datetime import datetime, timezone

PAN_HEADER = 36
PAYLOAD_PREVIEW = 2048
ETH_IPV4, ETH_IPV6, ETH_VLAN = 0x0800, 0x86DD, 0x8100
IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")]
SHELL_COMMANDS = ["wget", "curl", "tftp", "chmod +x", "busybox", "/bin/sh", "bash -c", "rm -rf", "nc ",
                  "powershell", "base64 -d", "certutil", "python -c", "perl -e"]
_URL = re.compile(rb"(?:https?|ftp)://[^\s'\"<>;|`]+", re.I)
_IPV4 = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_INTERNAL = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
_REQUEST_LINE = re.compile(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) (\S+) HTTP/1\.[01]\r?\n")


class PacketError(ValueError):
    pass


def frame(packet_b64: str) -> tuple[int | None, bytes]:
    """Return (capture epoch seconds, Ethernet frame) from one "Packet" value."""
    try:
        raw = base64.b64decode("".join(packet_b64.split()), validate=True)
    except (binascii.Error, ValueError) as e:
        raise PacketError(f"not valid base64: {e}") from e
    if len(raw) > PAN_HEADER + 14 and int.from_bytes(raw[PAN_HEADER + 12:PAN_HEADER + 14], "big") in (
            ETH_IPV4, ETH_IPV6, ETH_VLAN):
        epoch = struct.unpack_from("!I", raw, 16)[0]
        return epoch or None, raw[PAN_HEADER:]
    i = raw.find(b"\x08\x00\x45")  # unknown header length: look for an IPv4 Ethernet frame
    if i >= 12:
        return None, raw[i - 12:]
    j = _find_ipv4_header(raw)  # some captures carry another link layer: keep the IP packet
    if j is not None:
        epoch = struct.unpack_from("!I", raw, 16)[0] if len(raw) >= 20 else 0
        return epoch or None, b"\x00" * 12 + b"\x08\x00" + raw[j:]
    raise PacketError("no Ethernet/IP frame found")


def _find_ipv4_header(raw: bytes) -> int | None:
    """Offset of the first plausible IPv4 header: checksum valid, or (when the
    checksum was offloaded) version 4, no options, TOS 0, known protocol, TTL > 0."""
    loose = None
    start = PAN_HEADER if len(raw) > PAN_HEADER + 20 else 0  # skip the capture header itself
    for i in range(start, len(raw) - 19):
        if raw[i] != 0x45 or raw[i + 9] not in IP_PROTOCOLS:
            continue
        words = struct.unpack_from("!10H", raw, i)
        total = sum(words)
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        if total == 0xFFFF:
            return i
        if loose is None and raw[i + 1] == 0 and raw[i + 8] > 0:
            loose = i
    return loose


def decode(packet_b64: str) -> dict:
    try:
        epoch, eth = frame(packet_b64)
        out = _decode_frame(eth)
    except (PacketError, struct.error, ValueError, IndexError) as e:
        return {"error": str(e) or "truncated or malformed frame"}
    out["captured_at"] = datetime.fromtimestamp(epoch, timezone.utc).isoformat() if epoch else None
    return out


def _decode_frame(eth: bytes) -> dict:
    ethertype, off = int.from_bytes(eth[12:14], "big"), 14
    if ethertype == ETH_VLAN:
        ethertype, off = int.from_bytes(eth[16:18], "big"), 18
    if ethertype == ETH_IPV4:
        ihl = (eth[off] & 0x0F) * 4
        total = int.from_bytes(eth[off + 2:off + 4], "big")
        proto, ttl = eth[off + 9], eth[off + 8]
        src, dst = ipaddress.ip_address(eth[off + 12:off + 16]), ipaddress.ip_address(eth[off + 16:off + 20])
        l4, end = off + ihl, min(len(eth), off + total) if total else len(eth)
        ip = {"version": 4, "src": str(src), "dst": str(dst), "ttl": ttl, "protocol": IP_PROTOCOLS.get(proto, str(proto))}
    elif ethertype == ETH_IPV6:
        proto, ttl = eth[off + 6], eth[off + 7]
        src, dst = ipaddress.ip_address(eth[off + 8:off + 24]), ipaddress.ip_address(eth[off + 24:off + 40])
        l4, end = off + 40, len(eth)
        ip = {"version": 6, "src": str(src), "dst": str(dst), "ttl": ttl, "protocol": IP_PROTOCOLS.get(proto, str(proto))}
    else:
        raise PacketError(f"unsupported ethertype 0x{ethertype:04x}")

    transport, payload = {"protocol": ip["protocol"]}, eth[l4:end]
    if proto == 6:
        sport, dport, _seq, _ack, data_off, flags = struct.unpack_from("!HHIIBB", eth, l4)
        transport.update(src_port=sport, dst_port=dport, flags=[n for bit, n in TCP_FLAGS if flags & bit])
        payload = eth[l4 + (data_off >> 4) * 4:end]
    elif proto == 17:
        sport, dport = struct.unpack_from("!HH", eth, l4)
        transport.update(src_port=sport, dst_port=dport)
        payload = eth[l4 + 8:end]

    shown = payload[:PAYLOAD_PREVIEW]
    return {
        "ip": ip,
        "transport": transport,
        "payload_length": len(payload),
        "payload_text": "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in shown),
        "payload_hex": shown.hex(" "),
        "http": _http(payload),
        "iocs": indicators(payload, own_ips={ip["src"], ip["dst"]}),
    }


def _http(payload: bytes) -> dict | None:
    m = _REQUEST_LINE.match(payload)
    if not m:
        return None
    headers = {}
    for line in payload.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        headers[name.strip().lower()] = value.strip().decode("latin-1")
    return {"method": m.group(1).decode(), "path": m.group(2).decode("latin-1"),
            "host": headers.get(b"host"), "user_agent": headers.get(b"user-agent")}


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def routable(text: str | None) -> bool:
    """True for addresses outside private, loopback, link-local and multicast ranges."""
    try:
        ip = ipaddress.ip_address(text)
    except (TypeError, ValueError):
        return False
    if ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip in ipaddress.ip_network("64:ff9b::/96")):
        return False  # IPv4 embedded in IPv6 may hide a private address
    internal = any(ip in ipaddress.ip_network(n) for n in _INTERNAL)
    return not (internal or ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
                or (ip.version == 4 and ip.is_reserved))


def indicators(payload: bytes, own_ips: set[str] = frozenset()) -> list[dict]:
    """URLs, external IPs, hosts and shell commands mentioned inside a payload."""
    seen, out = set(), []

    def add(kind, value):
        if value and (kind, value) not in seen:
            seen.add((kind, value)); out.append({"type": kind, "value": value})

    for m in _URL.finditer(payload):
        url = m.group().decode("latin-1").rstrip(".,)")
        add("url", url)
        host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split(":")[0]
        if _is_ip(host):
            add("ip", host if routable(host) else None)
        else:
            add("domain", host)
    for m in _IPV4.finditer(payload):
        ip = m.group().decode()
        if ip not in own_ips and routable(ip):
            add("ip", ip)
    http = _http(payload)  # the Host header names the target (often the customer's own asset): not an IOC
    if http and http["user_agent"]:
        add("user_agent", http["user_agent"])
    lowered = payload.lower()
    for cmd in SHELL_COMMANDS:
        if cmd.encode() in lowered:
            add("command", cmd.strip())
    return out


def to_pcap(packets_b64: list[str]) -> bytes:
    """Wrap the frames in a classic pcap file (Ethernet link type) for Wireshark."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for p in packets_b64:
        try:
            epoch, eth = frame(p)
        except PacketError:
            continue
        out.append(struct.pack("<IIII", epoch or 0, 0, len(eth), len(eth)) + eth)
    return b"".join(out)


def index_payloads(con) -> int:
    """Store the decoded payload text of every packet not indexed yet, so search can match it."""
    rows = con.execute("""
        SELECT rowid, packet FROM logs WHERE coalesce(packet, '') <> '' AND payload_text IS NULL
    """).fetchall()
    for rowid, packet in rows:
        con.execute("UPDATE logs SET payload_text = ? WHERE rowid = ?", [decode(packet).get("payload_text", ""), rowid])
    return len(rows)
