# Secure Network Sniffer (C & Libpcap)
A professional network packet capture tool built in C for Linux.

## Features
- Captures live network traffic.
- Saves output in .pcap format (Wireshark compatible).
- Uses modern pcap_findalldevs API.

## How to Run
1. Install: sudo apt-get install libpcap-dev
2. Compile: gcc NetworkSniffer.c -o sniffer -lpcap
3. Run: sudo ./sniffer
