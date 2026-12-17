# day-3





import json
from collections import Counter, defaultdict
from datetime import datetime
from scapy.all import rdpcap, IP, TCP, UDP

# ==========================================
# NETWORK INTRUSION DETECTION SYSTEM
# Educational Defensive Security Project
# ==========================================

class NetworkIDS:

    def __init__(self):
        self.alerts = []
        self.packet_count = 0
        self.ip_counter = Counter()
        self.port_counter = Counter()
        self.connection_counter = Counter()
        self.source_ports = defaultdict(set)

        self.suspicious_ports = {
            23, 135, 139, 445, 3389
        }

    # ======================================
    # ALERT GENERATOR
    # ======================================

    def alert(self, category, message, severity="MEDIUM"):

        event = {
            "timestamp": datetime.now().isoformat(),
            "category": category,
            "message": message,
            "severity": severity
        }

        self.alerts.append(event)

        print("\n[!] SECURITY ALERT")
        print("Category:", category)
        print("Severity:", severity)
        print("Message:", message)

    # ======================================
    # PACKET ANALYSIS
    # ======================================

    def analyze_packet(self, packet):

        self.packet_count += 1

        if IP not in packet:
            return

        source = packet[IP].src
        destination = packet[IP].dst

        self.ip_counter[source] += 1

        protocol = "OTHER"
        destination_port = None

        if TCP in packet:

            protocol = "TCP"
            destination_port = packet[TCP].dport

        elif UDP in packet:

            protocol = "UDP"
            destination_port = packet[UDP].dport

        if destination_port is not None:

            self.port_counter[destination_port] += 1

            self.connection_counter[
                (source, destination, destination_port)
            ] += 1

            self.source_ports[source].add(destination_port)

            if destination_port in self.suspicious_ports:

                self.alert(
                    "SUSPICIOUS PORT",
                    f"Traffic involving port {destination_port}",
                    "MEDIUM"
                )

        print(
            f"[PACKET] {source} -> {destination} "
            f"| {protocol}"
        )

    # ======================================
    # TRAFFIC ANALYSIS
    # ======================================

    def analyze_traffic(self):

        print("\nANALYZING NETWORK TRAFFIC...")

        # High packet volume from a single source
        for ip, count in self.ip_counter.items():

            if count > 1000:

                self.alert(
                    "HIGH TRAFFIC VOLUME",
                    f"{ip} generated {count} packets",
                    "HIGH"
                )

        # Repeated connections to the same destination
        for connection, count in self.connection_counter.items():

            if count > 100:

                source, destination, port = connection

                self.alert(
                    "REPEATED CONNECTIONS",
                    f"{source} sent {count} packets "
                    f"to {destination}:{port}",
                    "MEDIUM"
                )

        # Many distinct destination ports in capture
        for ip, ports in self.source_ports.items():

            if len(ports) > 20:

                self.alert(
                    "POSSIBLE PORT SCAN",
                    f"{ip} contacted {len(ports)} "
                    "different destination ports",
                    "HIGH"
                )

    # ======================================
    # NETWORK STATISTICS
    # ======================================

    def statistics(self):

        print("\n" + "=" * 50)
        print("NETWORK TRAFFIC STATISTICS")
        print("=" * 50)

        print("Total packets:", self.packet_count)

        print("\nTop source IP addresses:")

        for ip, count in self.ip_counter.most_common(10):

            print(ip, ":", count, "packets")

        print("\nTop destination ports:")

        for port, count in self.port_counter.most_common(10):

            print(port, ":", count, "packets")

    # ======================================
    # REPORT GENERATOR
    # ======================================

    def generate_report(self):

        report = {
            "project": "Network Intrusion Detection System",
            "generated": datetime.now().isoformat(),
            "total_packets": self.packet_count,
            "unique_source_ips": len(self.ip_counter),
            "alerts": self.alerts,
            "statistics": {
                "source_ips": dict(self.ip_counter),
                "destination_ports": dict(self.port_counter)
            }
        }

        with open("network_ids_report.json", "w") as file:

            json.dump(report, file, indent=4)

        print("\nReport saved:")
        print("network_ids_report.json")

    # ======================================
    # MAIN ANALYSIS FUNCTION
    # ======================================

    def run(self):

        print("=" * 55)
        print("       NETWORK INTRUSION DETECTION SYSTEM")
        print("=" * 55)

        filename = input(
            "\nEnter your authorized PCAP file path: "
        )

        try:

            packets = rdpcap(filename)

            print("\nLoaded packets:", len(packets))

            for packet in packets:

                self.analyze_packet(packet)

            self.analyze_traffic()
            self.statistics()
            self.generate_report()

            print("\nANALYSIS COMPLETED.")

        except FileNotFoundError:

            print("PCAP file not found.")

        except PermissionError:

            print("Permission denied.")

        except Exception as error:

            print("Analysis error:", error)


# ==========================================
# PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":

    detector = NetworkIDS()

    detector.run()
