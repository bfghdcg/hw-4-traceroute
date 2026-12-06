import ipaddress
import re
import socket


def _query_whois_server(server, query, timeout=3.0):
    try:
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall((query + "\r\n").encode("utf-8", errors="ignore"))

            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)

        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _extract_asn(text):
    match = re.search(
        r"(?im)^(?:origin6?|aut-num|originas):\s*(?:AS)?(\d+)\b",
        text,
    )
    if match:
        return f"AS{match.group(1)}"

    fallback = re.search(r"\bAS(\d+)\b", text, flags=re.IGNORECASE)
    if fallback:
        return f"AS{fallback.group(1)}"

    return None


def get_asn(ip, timeout=3.0):
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return "-"
    except ValueError:
        return "-"

    iana_text = _query_whois_server("whois.iana.org", ip, timeout=timeout)
    asn = _extract_asn(iana_text)
    if asn:
        return asn

    refer_match = re.search(r"(?im)^refer:\s*(\S+)", iana_text)
    servers = []
    if refer_match:
        servers.append(refer_match.group(1).strip())

    for fallback_server in ("whois.arin.net", "whois.ripe.net", "whois.apnic.net"):
        if fallback_server not in servers:
            servers.append(fallback_server)

    for server in servers:
        text = _query_whois_server(server, ip, timeout=timeout)
        asn = _extract_asn(text)
        if asn:
            return asn

    return "-"