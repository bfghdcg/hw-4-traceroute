import logging
import time

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6DestUnreach, ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.sendrecv import sr1

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
conf.verb = 0


def _build_packet(target, ip_version, protocol, port, ttl):
    if ip_version == 4:
        ip_layer = IP(dst=target, ttl=ttl)
        if protocol == "icmp":
            transport = ICMP(type=8)
        elif protocol == "tcp":
            transport = TCP(dport=port, flags="S")
        else:
            transport = UDP(dport=port)
    else:
        ip_layer = IPv6(dst=target, hlim=ttl)
        if protocol == "icmp":
            transport = ICMPv6EchoRequest()
        elif protocol == "tcp":
            transport = TCP(dport=port, flags="S")
        else:
            transport = UDP(dport=port)

    return ip_layer / transport


def _is_final_reply(reply, target, ip_version, protocol):
    if reply.src == target:
        return True

    if ip_version == 4:
        if protocol == "icmp" and reply.haslayer(ICMP) and reply[ICMP].type == 0:
            return True
        if protocol == "tcp" and reply.haslayer(TCP):
            return True
        if protocol == "udp" and reply.haslayer(ICMP) and reply[ICMP].type == 3:
            return True
    else:
        if protocol == "icmp" and reply.haslayer(ICMPv6EchoReply):
            return True
        if protocol == "tcp" and reply.haslayer(TCP):
            return True
        if protocol == "udp" and reply.haslayer(ICMPv6DestUnreach):
            return True

    return False


def probe_hop(target, ip_version, protocol, port, ttl, timeout):
    packet = _build_packet(target, ip_version, protocol, port, ttl)

    start = time.perf_counter()
    reply = sr1(packet, timeout=timeout, verbose=0)
    elapsed_ms = (time.perf_counter() - start) * 1000

    if reply is None:
        return {"ip": None, "time_ms": None, "reached": False}

    reached = _is_final_reply(reply, target, ip_version, protocol)
    return {
        "ip": reply.src,
        "time_ms": round(elapsed_ms, 1),
        "reached": reached,
    }


def run_traceroute(config):
    hops = []

    for ttl in range(1, config["max_hops"] + 1):
        res = probe_hop(
            target=config["target"],
            ip_version=config["ip_version"],
            protocol=config["protocol"],
            port=config["port"],
            ttl=ttl,
            timeout=config["timeout"],
        )
        hops.append({"num": ttl, **res})

        if res["reached"]:
            break

    return hops