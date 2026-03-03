import scapy.all as scapy
import nmap
import socket

REDE = "192.168.0.0/24"  # Ajuste conforme sua rede
PORTAS = "1-1024"

def descobrir_hosts(rede):
    print(f"\n🔎 Escaneando rede {rede}...\n")

    arp = scapy.ARP(pdst=rede)
    ether = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    pacote = ether / arp

    resultado = scapy.srp(pacote, timeout=2, verbose=False)[0]

    hosts = []

    for enviado, recebido in resultado:
        hosts.append({
            "ip": recebido.psrc,
            "mac": recebido.hwsrc
        })

    return hosts


def escanear_portas(ip):
    scanner = nmap.PortScanner()
    scanner.scan(ip, PORTAS)

    portas_abertas = []

    try:
        for proto in scanner[ip].all_protocols():
            portas = scanner[ip][proto].keys()
            for porta in portas:
                if scanner[ip][proto][porta]['state'] == 'open':
                    portas_abertas.append(porta)
    except:
        pass

    return portas_abertas


def main():
    hosts = descobrir_hosts(REDE)

    print("Dispositivos encontrados:\n")

    for host in hosts:
        print(f"IP: {host['ip']} | MAC: {host['mac']}")

        portas = escanear_portas(host['ip'])

        if portas:
            print(f"Portas abertas: {portas}")
        else:
            print("Nenhuma porta aberta encontrada.")

        print("-" * 40)


if __name__ == "__main__":
    main()