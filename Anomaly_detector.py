from scapy.all import rdpcap, TCP, UDP, IP

PCAP_PATH = "botnet-capture-20110812-rbot.pcap"

WINDOW_SECONDS = 5
THRESHOLD = 20 

def analyze_pcap_for_flooding(pcap_path: str):
    packets = rdpcap(pcap_path)

    total_tcp = 0
    total_udp = 0

    # Per-source sliding window of packet timestamps
    src_windows = {} 
    alerted = set()   # ensure alert once per IP

    for pkt in packets:
        if IP not in pkt:
            continue

        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst

        # Count TCP/UDP
        if TCP in pkt:
            total_tcp += 1
            proto = "TCP"
        elif UDP in pkt:
            total_udp += 1
            proto = "UDP"
        else:
            continue

        # print(f"[{proto}] {src_ip} -> {dst_ip}")

        # Use packet timestamp from PCAP
        t = float(getattr(pkt, "time", 0))

        # Sliding window update
        if src_ip not in src_windows:
            src_windows[src_ip] = []
        src_windows[src_ip].append(t)

        # Remove timestamps older than 5 seconds from the current packet time
        cutoff = t - WINDOW_SECONDS
        window = src_windows[src_ip]
        while window and window[0] < cutoff:
            window.pop(0)

        # Detection: more than 20 packets in 5 seconds
        if (len(window) > THRESHOLD) and (src_ip not in alerted):
            alerted.add(src_ip)
            print(f"[ALERT] Threshold of {THRESHOLD} exceeded for {src_ip} -> {dst_ip}"
                  f"({len(window)} packets within {WINDOW_SECONDS}s at t={t})")

    # Summary output
    print("\nPCAP TRAFFIC SUMMARY")
    print(f"Total TCP Packets: {total_tcp}")
    print(f"Total UDP Packets: {total_udp}")
    print(f"Suspicious IPs Detected: {len(alerted)}")

    if alerted:
        print("\nSuspicious Source IPs:")
        for ip in sorted(alerted):
            print(f"{ip}")

if __name__ == "__main__":
    analyze_pcap_for_flooding(PCAP_PATH)
