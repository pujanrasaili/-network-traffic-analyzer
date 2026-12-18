import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import (
    IPv6, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting,
    IPv6ExtHdrDestOpt, IPv6ExtHdrFragment
)
from scapy.packet import NoPayload
from colorama import Fore, Style, init
from datetime import datetime
from collections import Counter
import argparse
import sys
from scapy.error import Scapy_Exception
import csv
import os

# Initialize colorama
init(autoreset=True)

LOG_FILE = "logs/traffic_log.csv"
packet_count = 0
total_bytes = 0
protocol_counts = Counter()

def setup_log():
    os.makedirs(os.path.dirname(os.path.abspath(LOG_FILE)), exist_ok=True)
    if not os.path.exists(LOG_FILE) or os.path.getsize(LOG_FILE) == 0:
        with open(LOG_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Time", "Protocol", "Source IP", "Destination IP", "Source Port", "Dest Port", "Size"])

IPV6_EXTENSIONS = (
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment
)


def get_packet_layers(packet):
    layer = packet

    while not isinstance(layer, NoPayload):
        if isinstance(layer, (IP, IPv6)):
            break
        layer = layer.payload
    else:
        return None, None, None

    if isinstance(layer, IP):
        transport = None if layer.frag else layer.payload
        return layer, transport, layer.proto

    header = layer

    while isinstance(header.payload, IPV6_EXTENSIONS):
        header = header.payload

        if isinstance(header, IPv6ExtHdrFragment) and header.offset:
            return layer, None, header.nh

    return layer, header.payload, header.nh


def get_protocol(packet):
    network, _, protocol = get_packet_layers(packet)

    if protocol == 6:
        return "TCP", Fore.GREEN
    if protocol == 17:
        return "UDP", Fore.YELLOW
    if isinstance(network, IP) and protocol == 1:
        return "ICMP", Fore.CYAN
    if isinstance(network, IPv6) and protocol == 58:
        return "ICMPv6", Fore.CYAN

    return "OTHER", Fore.WHITE


def format_endpoint(address, port):
    if port == "-":
        return address

    if ":" in address:
        return f"[{address}]:{port}"

    return f"{address}:{port}"


def process_packet(packet):
    global packet_count, total_bytes

    network, transport, _ = get_packet_layers(packet)

    if network is None:
        return

    packet_count += 1

    protocol, color = get_protocol(packet)
    src_ip = network.src
    dst_ip = network.dst
    size = len(packet)
    total_bytes += size
    protocol_counts[protocol] += 1
    time = datetime.now().strftime("%H:%M:%S")

    src_port = dst_port = "-"

    if isinstance(transport, (TCP, UDP)):
        src_port = transport.sport
        dst_port = transport.dport

    print(
        f"{color}[{time}] {protocol:<6} | "
        f"{format_endpoint(src_ip, src_port)} -> {format_endpoint(dst_ip, dst_port)} | "
        f"Size: {size} bytes"
    )

    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            time, protocol, src_ip, dst_ip,
            src_port, dst_port, size
        ])


def reset_statistics():
    global packet_count, total_bytes

    packet_count = 0
    total_bytes = 0
    protocol_counts.clear()


def print_summary():
    print()
    print(Fore.MAGENTA + "=" * 60)
    print("Capture Summary")
    print(f"Total IP packets: {packet_count}")
    print(f"Total bytes: {total_bytes}")

    for protocol, count in sorted(protocol_counts.items()):
        print(f"{protocol}: {count}")

    print(f"Log file: {LOG_FILE}")
    print(Fore.MAGENTA + "=" * 60)


def start_sniffing(interface=None, count=None, timeout=None):
    reset_statistics()

    try:
        setup_log()
    except OSError as error:
        print(f"Unable to prepare log file: {error}", file=sys.stderr)
        return 1

    print(Fore.MAGENTA + "=" * 60)
    print(Fore.MAGENTA + "   NETWORK TRAFFIC ANALYZER")
    print(Fore.MAGENTA + "   By: Pujan Rasaili | University of Bedfordshire")
    print(Fore.MAGENTA + "=" * 60)
    print("Capturing packets... Press CTRL+C to stop")

    try:
        options = {}
        if interface is not None:
            options["iface"] = interface
        if count is not None:
            options["count"] = count
        if timeout is not None:
            options["timeout"] = timeout
        scapy.sniff(prn=process_packet, store=False, **options)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, RuntimeError, Scapy_Exception) as error:
        print(f"Capture failed: {error}", file=sys.stderr)
        return 1
    finally:
        print_summary()

    return 0


def positive_integer(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("Expected an integer.")

    if number <= 0:
        raise argparse.ArgumentTypeError("Value must be greater than zero.")

    return number


def main(argv=None):
    global LOG_FILE

    parser = argparse.ArgumentParser(
        description="Capture and analyze IPv4 and IPv6 network packets."
    )

    parser.add_argument(
        "--interface", "-i",
        help="Network interface to capture from"
    )
    parser.add_argument(
        "--count", "-c",
        type=positive_integer,
        help="Stop after the specified number of captured packets"
    )
    parser.add_argument(
        "--timeout", "-t",
        type=positive_integer,
        help="Stop capture after the specified number of seconds"
    )
    parser.add_argument(
        "--log-file",
        help="Custom CSV log file path"
    )

    args = parser.parse_args(argv)

    if args.log_file is not None:
        LOG_FILE = args.log_file

    return start_sniffing(
        interface=args.interface,
        count=args.count,
        timeout=args.timeout
    )


if __name__ == "__main__":
    raise SystemExit(main())
