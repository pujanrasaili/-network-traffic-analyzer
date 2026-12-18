# Network Traffic Analyzer

A Python command-line application for capturing and analyzing network traffic using Scapy.

## Features

- IPv4 and IPv6 packet analysis
- TCP, UDP, ICMP and ICMPv6 detection
- Color-coded terminal output
- CSV logging
- Configurable interface, packet limit and capture duration
- Per-session traffic statistics
- Capture error handling

## Requirements

- Python 3.13
- Scapy 2.7.0
- Colorama 0.4.6
- Npcap for Windows live capture

## Installation

    git clone https://github.com/pujanrasaili/-network-traffic-analyzer.git
    cd ./-network-traffic-analyzer
    python -m pip install -r requirements.txt

## Usage

Start capturing:

    python analyzer.py

Limit captured packets:

    python analyzer.py --count 100

Set capture duration:

    python analyzer.py --timeout 30

Select an interface:

    python analyzer.py --interface "Wi-Fi" --timeout 60

Specify a custom CSV location:

    python analyzer.py --log-file logs/session.csv

Display available options:

    python analyzer.py --help

Press Ctrl+C to stop capturing.

## Output

The default CSV log is stored in logs/traffic_log.csv.

A capture summary displays total analyzed IP packets, packet bytes and protocol counts.

## Automated Testing

    python -B -m unittest discover -v

The project contains 41 unit tests using synthetic packets and mocked capture functions.

GitHub Actions runs automated tests on Windows and Linux.

## Limitations and Privacy

- Non-IP packets are excluded from analysis.
- Not all IPv6 extension and tunneling protocols are supported.
- Packet byte totals do not represent measured link bandwidth.
- Only monitor networks you are authorized to access.
- Keep capture logs outside version control.

## Author

**Pujan Rasaili**

BSc Software Engineering | University of Bedfordshire
