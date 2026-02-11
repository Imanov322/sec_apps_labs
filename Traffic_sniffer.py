from scapy.all import sniff, TCP, UDP, IP, Ether, Raw, DNS
from datetime import datetime
import re

# Counters for traffic analysis
packet_stats = {
    "total": 0,
    "tcp": 0,
    "udp": 0,
    "other": 0,
    "http": 0,
    "dns": 0
}

captured_packets = []
traffic_log = []

# Regex patterns for sensitive data detection
SENSITIVE_PATTERNS = {
    "password": re.compile(r'(password|passwd|pwd)[=:]\s*\S+', re.IGNORECASE),
    "username": re.compile(r'(username|user|login)[=:]\s*\S+', re.IGNORECASE),
}


def get_tcp_flags(tcp_layer):
    flags = []
    if tcp_layer.flags.S:
        flags.append("SYN")
    if tcp_layer.flags.A:
        flags.append("ACK")
    if tcp_layer.flags.F:
        flags.append("FIN")
    if tcp_layer.flags.R:
        flags.append("RST")
    if tcp_layer.flags.P:
        flags.append("PSH")
    if tcp_layer.flags.U:
        flags.append("URG")
    return flags


def detect_sensitive_data(payload_str):
    findings = []
    for data_type, pattern in SENSITIVE_PATTERNS.items():
        matches = pattern.findall(payload_str)
        if matches:
            findings.append(f"Potential {data_type} detected: {matches}")
    return findings


def extract_http_metadata(payload_str):
    metadata = {}
    headers_to_check = [
        "User-Agent", "Host", "Server", "Cookie"
    ]
    for header in headers_to_check:
        match = re.search(rf'{header}:\s*(.+?)(?:\r\n|\n|$)', payload_str, re.IGNORECASE)
        if match:
            metadata[header] = match.group(1).strip()
    return metadata

# Process each packet
def packet_callback(packet):
    global packet_stats
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    packet_stats["total"] += 1

    log_entry = {"timestamp": timestamp}

    # Ignore non IP packets
    if IP not in packet:
        return

    # Inspect Ethernet headers
    if Ether in packet:
        src_mac = packet[Ether].src
        dst_mac = packet[Ether].dst
        print(f"Ethernet: {src_mac} -> {dst_mac}")
        log_entry["src_mac"] = src_mac
        log_entry["dst_mac"] = dst_mac

    # Inspect IP headers
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        ip_proto = packet[IP].proto
        ttl = packet[IP].ttl
        pkt_len = packet[IP].len

        print(f"IP Header: {src_ip} -> {dst_ip}")
        print(f"  Protocol: {ip_proto} | TTL: {ttl} | Length: {pkt_len} bytes")

        log_entry["src_ip"] = src_ip
        log_entry["dst_ip"] = dst_ip
        log_entry["length"] = pkt_len

        # TCP packet inspection
        if TCP in packet:
            packet_stats["tcp"] += 1
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            seq_num = packet[TCP].seq
            ack_num = packet[TCP].ack

            flags = get_tcp_flags(packet[TCP])

            print(f"TCP Packet: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
            print(f"Flags: {', '.join(flags) if flags else 'None'}")
            print(f"Seq: {seq_num} | Ack: {ack_num}")

            log_entry["protocol"] = "TCP"
            log_entry["src_port"] = src_port
            log_entry["dst_port"] = dst_port
            log_entry["flags"] = flags

            # Check for HTTP traffic
            if src_port == 80 or dst_port == 80:
                packet_stats["http"] += 1
                log_entry["protocol"] = "HTTP"

            # Identifying sensitive data in payload
            if Raw in packet:
                payload = packet[Raw].load.decode(errors="ignore")
                print(f"Payload: {payload[:20]}")

                if "HTTP" in payload or src_port == 80 or dst_port == 80:
                        metadata = extract_http_metadata(payload)
                        if metadata:
                            print(f"HTTP Metadata:")
                            for key, value in metadata.items():
                                print(f"{key}: {value}")
                            log_entry["http_metadata"] = metadata
                # Check for sensitive data
                sensitive_findings = detect_sensitive_data(payload)
                log_entry["sensitive_data"] = sensitive_findings
                for finding in sensitive_findings:
                    print(f"{finding}")
        # UDP packet inspection
        elif UDP in packet:
            packet_stats["udp"] += 1
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            udp_len = packet[UDP].len

            print(f"UDP Packet: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
            print(f"Length: {udp_len}")

            log_entry["protocol"] = "UDP"
            log_entry["src_port"] = src_port
            log_entry["dst_port"] = dst_port

            # Check for DNS traffic
            if DNS in packet:
                packet_stats["dns"] += 1
                log_entry["protocol"] = "DNS"
        else:
            packet_stats["other"] += 1
            log_entry["protocol"] = "OTHER"

    captured_packets.append(packet)
    traffic_log.append(log_entry)


def print_traffic_summary():
    print("\nTRAFFIC ANALYSIS SUMMARY")
    print(f"Total Packets Captured: {packet_stats['total']}")
    print(f"\nProtocol Types:")
    print(f"  TCP:   {packet_stats['tcp']} packets")
    print(f"  UDP:   {packet_stats['udp']} packets")
    print(f"  Other: {packet_stats['other']} packets")
    print(f"\nApplication Protocols:")
    print(f"  HTTP (port 80): {packet_stats['http']} packets")
    print(f"  DNS (port 53):  {packet_stats['dns']} packets")

    print(f"\nSensitive Data: {sum(len(entry.get('sensitive_data', [])) for entry in traffic_log)} occurrences")

if __name__ == "__main__":
    # Capture and analyse TCP packets
    print("Capturing TCP packets")
    sniff(filter="tcp", count=50, prn=packet_callback)

    # Capture and analyse DNS packets
    print("\nCapturing DNS packets")
    sniff(filter="udp port 53", count=50, prn=packet_callback)

    # Capture and analyse HTTP packets
    print("\nCapturing HTTP packets")
    sniff(filter="tcp port 80", count=50, prn=packet_callback)

    # Print the summary
    print_traffic_summary()

    print("\nCapture complete!")
