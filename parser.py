import argparse
import ipaddress
import sys


def parse_arguments():
    parser = argparse.ArgumentParser()
    parser.add_argument("ip_address")
    parser.add_argument("protocol", choices=["tcp", "udp", "icmp"])
    parser.add_argument("-t", "--timeout", type=float, default=2.0)
    parser.add_argument("-p", "--port", type=int, default=None)
    parser.add_argument("-n", "--max-hops", type=int, default=30)
    parser.add_argument("-v", "--verbose", action="store_true")

    args = parser.parse_args()

    try:
        ip_obj = ipaddress.ip_address(args.ip_address.strip())
    except ValueError:
        print(f"некорректный IP-адрес '{args.ip_address}'", file=sys.stderr)
        sys.exit(2)

    if args.timeout <= 0:
        print("таймаут (-t) должен быть больше 0", file=sys.stderr)
        sys.exit(2)

    if args.max_hops < 1:
        print("количество запросов (-n) должно быть не меньше 1", file=sys.stderr)
        sys.exit(2)

    if args.port is not None:
        if not (1 <= args.port <= 65535):
            print("порт (-p) должен быть в диапазоне 1..65535", file=sys.stderr)
            sys.exit(2)
    elif args.protocol == "tcp":
        args.port = 80
    elif args.protocol == "udp":
        args.port = 33434

    return {
        "target": str(ip_obj),
        "ip_version": ip_obj.version,
        "protocol": args.protocol,
        "timeout": args.timeout,
        "port": args.port,
        "max_hops": args.max_hops,
        "show_as": args.verbose,
    }