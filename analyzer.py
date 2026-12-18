import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import (
    IPv6, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting,
    IPv6ExtHdrDestOpt, IPv6ExtHdrFragment
)
from scapy.packet import NoPayload
from colorama import Fore, Style, init
from datetime import datetime
import csv
import os

# Initialize colorama
init(autoreset=True)

LOG_FILE = "logs/traffic_log.csv"
packet_count = 0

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


def process_packet(packet):
    global packet_count

    network, transport, _ = get_packet_layers(packet)

    if network is None:
        return

    packet_count += 1

    protocol, color = get_protocol(packet)
    src_ip = network.src
    dst_ip = network.dst
    size = len(packet)
    time = datetime.now().strftime("%H:%M:%S")

    src_port = dst_port = "-"

    if isinstance(transport, (TCP, UDP)):
        src_port = transport.sport
        dst_port = transport.dport

    print(
        f"{color}[{time}] {protocol:<6} | "
        f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} | "
        f"Size: {size} bytes"
    )

    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            time, protocol, src_ip, dst_ip,
            src_port, dst_port, size
        ])


def start_sniffing():
    setup_log()
    print(Fore.MAGENTA + "=" * 60)
    print(Fore.MAGENTA + "   NETWORK TRAFFIC ANALYZER")
    print(Fore.MAGENTA + "   By: Pujan Rasaili | Bedfordshire University")
    print(Fore.MAGENTA + "=" * 60)
    print(Fore.WHITE + "   Capturing packets... Press CTRL+C to stop\n")
    try:
        scapy.sniff(prn=process_packet, store=False)
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}Stopped! Total packets captured: {packet_count}")
        print(Fore.YELLOW + f"Log saved to: {LOG_FILE}")

if __name__ == "__main__":
    start_sniffing()