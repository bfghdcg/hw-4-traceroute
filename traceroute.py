import sys

from parser import parse_arguments
from tracer import run_traceroute
from whois_lookup import get_asn


def _format_hop(hop, show_as, as_cache):
    num = hop["num"]
    ip = hop["ip"]
    time_ms = hop["time_ms"]

    if ip is None:
        if show_as:
            return f"{num} * -"
        return f"{num} *"

    line = f"{num} {ip} {time_ms} ms"

    if show_as:
        if ip not in as_cache:
            as_cache[ip] = get_asn(ip)
        line = f"{line} {as_cache[ip]}"

    return line


def main():
    config = parse_arguments()
    hops = run_traceroute(config)
    as_cache = {}

    for hop in hops:
        print(_format_hop(hop, config["show_as"], as_cache))


if __name__ == "__main__":
    main()