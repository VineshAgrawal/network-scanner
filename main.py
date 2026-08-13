from scapy.all import ARP, Ether, srp
import socket
import ipaddress
from queue import Queue
import threading
from prettytable import PrettyTable #type: ignore

lock = threading.Lock()
q = Queue()
results = []

def scan(ip):
    ip = str(ip)
    arp = ARP(pdst=ip)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp
    result = srp(packet, timeout=1, verbose=False)[0]
    mac="none"
    if result:
        mac = result[0][1].hwsrc
        try:
            hostname = socket.gethostbyaddr(str(ip))[0]
            # print(f"Hostname: {hostname}")
        except socket.herror:
            hostname = "Unknown"
            # print(f"Hostname for {ip}: Unknown")
        with lock:
            results.append((ip, mac, hostname))   
        # print(f"IP: {result[0][1].psrc}, MAC: {result[0][1].hwsrc}")
    else:
        pass
        # print(f"No response from {ip}")
    
def worker():
    while not q.empty():
        ip = q.get()
        scan(ip)
        q.task_done()


def print_results(results):
    table = PrettyTable(["IP Address", "MAC Address", "Hostname"])
    for ip, mac, host in results:
        table.add_row([ip, mac, host])
    print("\nScan Results:")
    print(table)


def main():
    cidr_input = input("Enter the network in CIDR format: ") 
    network = ipaddress.ip_network(cidr_input, strict=False)
    for ip in list(network.hosts())[:10]: #Scan first 10 only
        q.put(ip)

    threads = []
    num_threads = 10   #limited number of threads
    for _ in range(num_threads):
        t = threading.Thread(target=worker)
        t.start()
        threads.append(t)

    for t in threads:
        t.join()

    print_results(results)

if __name__ == "__main__":
    main()
