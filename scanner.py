import nmap

HOST = "localhost"
RANGE = "20-1024"


def main():
    try:
        scanner = nmap.PortScanner()
        scanner.scan(HOST, RANGE)
    except nmap.PortScannerError as e:
        msg = str(e).lower()
        if "permission" in msg or "privilege" in msg:
            print("Permission denied. Please run with elevated privileges.")
        print(f"PortScannerError: {e}")
        return
    except nmap.PortScannerTimeout:
        print("Network timeout: scan exceeded the configured host timeout.")
        return

    hosts = scanner.all_hosts()
    if not hosts:
        print("No hosts found. Invalid IP address or hostname.")
        return
    for host in hosts:
        print(f"\nIP Address: {host}")
        print(f"Hostname: {scanner[host].hostname()}")
        print(f"State: {scanner[host].state()}")
        for proto in scanner[host].all_protocols():
            print(f"Protocol: {proto}")
            lport = scanner[host][proto].keys()
            if not lport:
                print("No open ports found.")
                continue
            for port in lport:
                print(f"Port: {port}\tState: {scanner[host][proto][port]['state']}")
                print(f"Service: {scanner[host][proto][port]['name']}")

if __name__ == "__main__":
    main()