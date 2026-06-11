"""Repli sans Nmap : ping sweep + table ARP (Windows / Linux).

Utilisé quand l'exécutable `nmap` est absent, en erreur ou en timeout.
Le ping « réveille » le segment ; la table ARP liste ensuite les MAC vues.
"""

from __future__ import annotations

import platform
import re
import subprocess
import threading
import time
import socket


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def ping_sweep(subnet_base: str) -> None:
    """Envoie un ping par adresse .1–.254 sur le /24 (sous-réseau sans dernier octet)."""
    is_windows = platform.system().lower() == "windows"

    def probe(ip: str) -> None:
        if is_windows:
            subprocess.Popen(
                ["ping", "-n", "1", "-w", "500", ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).wait()
        else:
            subprocess.Popen(
                ["ping", "-c", "1", "-W", "1", ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).wait()

    threads = []
    for i in range(1, 255):
        ip = f"{subnet_base}.{i}"
        t = threading.Thread(target=probe, args=(ip,), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=2)


def read_proc_arp() -> list[dict]:
    results: list[dict] = []
    try:
        with open("/proc/net/arp", "r") as f:
            lines = f.readlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) >= 4:
                ip = parts[0]
                flags = parts[2]
                mac = parts[3]
                if flags != "0x0" and mac not in (
                    "00:00:00:00:00:00",
                    "ff:ff:ff:ff:ff:ff",
                ):
                    results.append(
                        {
                            "ip": ip,
                            "hostname": resolve_hostname(ip),
                            "mac": mac,
                            "status": "up",
                        }
                    )
    except Exception:
        pass
    return results


def is_valid_host(ip: str, mac: str) -> bool:
    """Filtre broadcast, multicast MAC, IP de diffusion et plages non unicast."""
    mac_lower = mac.lower().replace("-", ":")
    if mac_lower in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return False
    try:
        first_byte = int(mac_lower.split(":")[0], 16)
        # Bit de multicast dans l'adresse MAC
        if first_byte & 1:
            return False
    except Exception:
        pass
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        first = int(parts[0])
        last = int(parts[3])
    except ValueError:
        return False
    if last == 255 or ip == "255.255.255.255":
        return False
    if first >= 224:
        return False
    return True


def scan_with_arp() -> list[dict]:
    is_windows = platform.system().lower() == "windows"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        subnet = local_ip.rsplit(".", 1)[0]
    except Exception:
        subnet = "192.168.1"

    ping_sweep(subnet)
    time.sleep(5)
    seen: dict[str, dict] = {}

    if not is_windows:
        try:
            for r in read_proc_arp():
                if is_valid_host(r["ip"], r["mac"]) and r["ip"] not in seen:
                    seen[r["ip"]] = r
        except Exception:
            pass

    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=30)
        for line in proc.stdout.splitlines():
            parts = line.split()
            ip, mac = None, None
            if len(parts) >= 3 and len(parts[0]) > 0 and parts[0][0].isdigit():
                ip, mac = parts[0], parts[1]
            else:
                match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([\w:]+)", line)
                if match:
                    ip, mac = match.group(1), match.group(2)
            if ip and mac and is_valid_host(ip, mac) and ip not in seen:
                seen[ip] = {
                    "ip": ip,
                    "hostname": resolve_hostname(ip),
                    "mac": mac,
                    "status": "up",
                }
    except Exception as e:
        if not seen:
            return [{"ip": "erreur", "hostname": str(e), "mac": "", "status": "error"}]

    return list(seen.values())
