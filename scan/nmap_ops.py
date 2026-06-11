"""Exécution Nmap et parsing des sorties (grepable / XML).

Rôle dans le projet :
    ``run_network_audit`` (scan/__init__.py) appelle surtout ``run_nmap_for_profile``,
    puis ``enrich_dns_snmp_probes`` et ``enrich_rows`` sur les lignes hôte.

Modes de sortie Nmap utilisés :
    - **grepable** (``-oG -``) : hôtes « Up », peu de détail — découverte légère.
    - **XML** (``-oX -``) : ports, services, scripts NSE, OS si ``-O``.

Repli si Nmap absent, timeout ou XML vide :
    découverte grepable puis ``scan.fallback.scan_with_arp`` (table ARP / ping).
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from scan.fallback import scan_with_arp
from scan.profiles import ScanProfile, get_profile


# --- Utilitaires : version Nmap, résolution de nom --------------------------------


def get_nmap_version() -> str:
    """Lit la première ligne de ``nmap --version`` pour l’afficher dans le rapport JSON."""
    try:
        proc = subprocess.run(
            ["nmap", "--version"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        first = (proc.stdout or "").splitlines()[:1]
        if first:
            return first[0].strip()[:200]
    except (FileNotFoundError, subprocess.TimeoutExpired, Exception):
        pass
    return "nmap introuvable"


def _resolve_hostname_best_effort(ip: str, current: str = "") -> str:
    """Retourne un hostname fiable : priorité au nom déjà parsé, sinon reverse DNS."""
    name = (current or "").strip()
    if name and name not in ("()", "(unknown)"):
        return name
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


# --- Parsing des sorties Nmap (texte grepable et XML) ---------------------------


def _parse_grepable(stdout: str) -> list[dict[str, Any]]:
    """Extrait les hôtes « Up » des lignes ``Host: … Status: Up`` (format ``-oG``)."""
    rows: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        if "Host:" in line and "Status: Up" in line:
            match = re.search(r"Host:\s+(\d+\.\d+\.\d+\.\d+)\s+\((.*?)\)", line)
            ip = ""
            hostname = ""
            if match:
                ip = match.group(1)
                hostname = match.group(2).strip()
            else:
                parts = line.split()
                ip = parts[1] if len(parts) > 1 else ""
                hostname = parts[2].strip("()") if len(parts) > 2 else ""
            hostname = _resolve_hostname_best_effort(ip, hostname) if ip else ""
            rows.append(
                {
                    "ip": ip,
                    "hostname": hostname,
                    "mac": "",
                    "status": "up",
                }
            )
    return rows


def _parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """
    Transforme le XML Nmap (-oX) en une liste de dicts « une ligne CSV par hôte ».

    Parcourt ``host``, ports ``open``, scripts (port + hostscript), et ``os/osmatch``.
    Tolère du bruit autour du document XML (logs) en réextrayant le bloc ``nmaprun``.
    """
    rows: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        # Certains environnements préfixent/suffixent la sortie XML avec des logs.
        # On tente alors d'extraire le bloc <nmaprun> ... </nmaprun>.
        start = xml_text.find("<nmaprun")
        end = xml_text.rfind("</nmaprun>")
        if start == -1 or end == -1:
            return []
        try:
            root = ET.fromstring(xml_text[start : end + len("</nmaprun>")])
        except ET.ParseError:
            return []
    for host in root.findall("host"):
        st = host.find("status")
        if st is not None and st.get("state") == "down":
            continue
        ip = ""
        mac = ""
        for addr in host.findall("address"):
            t = addr.get("addrtype")
            if t == "ipv4":
                ip = addr.get("addr", "")
            elif t == "mac":
                mac = addr.get("addr", "")
        hostname = ""
        hn = host.find("hostnames")
        if hn is not None:
            h = hn.find("hostname")
            if h is not None:
                hostname = h.get("name", "")
        if ip:
            hostname = _resolve_hostname_best_effort(ip, hostname)
        open_ports: list[str] = []
        services: list[str] = []
        port_details: list[str] = []
        dns_chunks: list[str] = []
        snmp_chunks: list[str] = []
        ldap_chunks: list[str] = []
        os_detected = ""
        os_el = host.find("os")
        if os_el is not None:
            best = os_el.find("osmatch")
            if best is not None:
                os_detected = (best.get("name") or "")[:200]
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                pid = port.get("portid", "")
                prot = port.get("protocol", "")
                open_ports.append(f"{pid}/{prot}")
                svc = port.find("service")
                if svc is not None:
                    nm = svc.get("name", "") or "unknown"
                    services.append(nm)
                    prod = (svc.get("product") or "").strip()
                    ver = (svc.get("version") or "").strip()
                    extra = " ".join(x for x in (prod, ver) if x).strip()
                    if extra:
                        port_details.append(f"{pid}/{prot} {nm} ({extra})")
                    else:
                        port_details.append(f"{pid}/{prot} {nm}")
                for scr in port.findall("script"):
                    sid = (scr.get("id") or "").lower()
                    out_txt = scr.get("output", "")[:2500]
                    if sid.startswith("dns") or "dns-" in sid:
                        dns_chunks.append(f"[{scr.get('id')}] {out_txt}")
                    elif "snmp" in sid:
                        snmp_chunks.append(f"[{scr.get('id')}] {out_txt}")
                    elif "ldap" in sid:
                        ldap_chunks.append(f"[{scr.get('id')}] {out_txt}")
        hs = host.find("hostscript")
        if hs is not None:
            for scr in hs.findall("script"):
                sid = (scr.get("id") or "").lower()
                out_txt = scr.get("output", "")[:2500]
                if sid.startswith("dns") or "dns-" in sid:
                    dns_chunks.append(f"[{scr.get('id')}] {out_txt}")
                elif "snmp" in sid:
                    snmp_chunks.append(f"[{scr.get('id')}] {out_txt}")
                elif "ldap" in sid:
                    ldap_chunks.append(f"[{scr.get('id')}] {out_txt}")
        rows.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
                "status": "up" if ip else "unknown",
                "open_ports": ";".join(open_ports),
                "services": ";".join(services),
                "scan_ports_services": " | ".join(port_details)[:6000],
                "os_detected": os_detected,
                "dns_nse": " \n".join(dns_chunks)[:6000],
                "snmp_nse": " \n".join(snmp_chunks)[:6000],
                "ldap_nse": " \n".join(ldap_chunks)[:6000],
            }
        )
    return rows


# --- Commandes Nmap : découverte d’hôtes et scan « SOC complet » -----------------


def run_discovery_grepable(subnet: str, profile: ScanProfile) -> list[dict[str, Any]]:
    """
    Découverte d’hôtes sans scan de ports : ``nmap -sn`` + sortie grepable vers stdout.

    Profil ``discovery`` ajoute ``-PE`` (ICMP) et ``-PR`` (ARP). Retourne des lignes
    minimales (ip, hostname, status) via ``_parse_grepable``.
    """
    if profile.id == "discovery":
        args = ["nmap", "-sn", "-PE", "-PR", "-oG", "-", subnet]
    else:
        args = ["nmap", "-sn", "-oG", "-", subnet]
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=300,
    )
    return _parse_grepable(proc.stdout or "")


def run_soc_full_xml(subnet: str, deep: bool = False) -> list[dict[str, Any]]:
    """
    Scan principal sur tout le ``subnet`` : TCP/UDP sur ports fixes, ``-sV``, scripts NSE.

    ``deep=True`` insère ``-O`` (détection OS). Sortie XML lue par ``_parse_nmap_xml``.
    """
    ports = "U:53,123,137,161,500,T:53,80,88,135,139,389,443,445,636,3268,3269,3389,5985,5986"
    scripts = (
        "ldap-rootdse,ldap-search,snmp-sysdescr,snmp-info,dns-nsid,dns-recursion,"
        "nbstat,smb-os-discovery,rdp-ntlm-info"
    )
    cmd = [
        "nmap",
        "-T4",
        "-PE",
        "-PR",
        "-sT",
        "-sU",
        "-sV",
        "--max-retries",
        "1",
        "--host-timeout",
        "45s",
        "--script-timeout",
        "12s",
        "-R",
        "--open",
        "--version-intensity",
        "3",
        "-p",
        ports,
        "--script",
        scripts,
        "-oX",
        "-",
        subnet,
    ]
    if deep:
        # Inséré après les flags déjà listés : -sV reste cohérent avec -O
        cmd.insert(7, "-O")
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=1200,
    )
    out = proc.stdout or ""
    if not out.strip():
        return []
    return _parse_nmap_xml(out)


# --- Qualité des résultats et sondes réseau légères ------------------------------


def _has_actionable_data(host: dict[str, Any]) -> bool:
    """Détermine si une ligne contient des infos utiles au-delà de l'IP."""
    return bool(
        (host.get("open_ports") or "").strip()
        or (host.get("services") or "").strip()
        or (host.get("scan_ports_services") or "").strip()
        or (host.get("ldap_nse") or "").strip()
        or (host.get("snmp_nse") or "").strip()
        or (host.get("dns_nse") or "").strip()
        or (host.get("os_detected") or "").strip()
    )


def _try_tcp_connect(ip: str, port: int, timeout_sec: float = 1.5) -> bool:
    """Teste si ``ip:port`` TCP accepte une connexion (utilisé en repli DNS minimal)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout_sec):
            return True
    except OSError:
        return False


def _has_port_token(text: str, port: str) -> bool:
    """Détecte un port dans une chaîne open_ports/services."""
    t = (text or "").lower()
    p = str(port).strip()
    return f"{p}/tcp" in t or f"{p}/udp" in t or f"{p}" in t


def _run_quick_nmap_probe(ip: str, port: str, script: str, udp: bool = True) -> str:
    """Lance un Nmap très ciblé (un port, quelques scripts) pour enrichir une ligne hôte."""
    mode = "-sU" if udp else "-sT"
    try:
        proc = subprocess.run(
            [
                "nmap",
                "-Pn",
                "-n",
                mode,
                "-p",
                port,
                "--script",
                script,
                "-oN",
                "-",
                ip,
            ],
            capture_output=True,
            text=True,
            timeout=45,
        )
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return out.strip()[:4000]
    except (FileNotFoundError, subprocess.TimeoutExpired, Exception):
        return ""


def _infer_domain_from_row(h: dict[str, Any]) -> str:
    """Extrait un FQDN type lab.soc depuis la sortie LDAP / services Nmap."""
    blob = f"{h.get('ldap_nse', '')} {h.get('scan_ports_services', '')}"
    m = re.search(
        r"Domain:\s*([a-z0-9][a-z0-9.-]*\.[a-z]{2,})",
        blob,
        flags=re.I,
    )
    if m:
        return m.group(1).strip().lower()
    return ""


def _host_likely_domain_controller(h: dict[str, Any]) -> bool:
    """Heuristique : LDAP global catalog + Kerberos/SMB → probable contrôleur de domaine."""
    op = (h.get("open_ports") or "").lower()
    return ("389/tcp" in op or "3268/tcp" in op) and ("88/tcp" in op or "445/tcp" in op)


def _host_has_dns_port(h: dict[str, Any]) -> bool:
    """Indique si la ligne hôte mentionne le service DNS (port 53 ou nom « domain »)."""
    op = (h.get("open_ports") or "").lower()
    sv = (h.get("services") or "").lower()
    return "53/tcp" in op or "53/udp" in op or "domain" in sv


def _host_candidate_snmp(h: dict[str, Any]) -> bool:
    """Cible intéressante pour SNMP (port 161 ou service snmp / DC pour sonde bonus)."""
    op = (h.get("open_ports") or "").lower()
    sv = (h.get("services") or "").lower()
    return (
        "161/udp" in op
        or "161/tcp" in op
        or "snmp" in sv
        or _host_likely_domain_controller(h)
    )


def _nmap_text(cmd: list[str], timeout: int) -> str:
    """Exécute une commande (souvent nmap ou nslookup), fusionne stdout/stderr en texte."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def _dns_nse_weak(txt: str) -> bool:
    """Vrai si la sortie DNS NSE est vide ou trop courte → déclencher une sonde complémentaire."""
    t = (txt or "").strip()
    return not t or len(t) < 60


def _snmp_nse_weak(txt: str) -> bool:
    """Vrai si SNMP NSE n’a pas l’air informatif → tenter snmpget / autres communautés."""
    t = (txt or "").strip().lower()
    if not t or len(t) < 50:
        return True
    return "sysdescr" not in t and "string:" not in t and "snmp-info" not in t


def _probe_dns_nslookup(ip: str, domain: str) -> str:
    """Interroge le SOA du ``domain`` via le résolveur ``ip`` (outil système ``nslookup``)."""
    if not domain:
        return ""
    return _nmap_text(["nslookup", "-type=SOA", domain, ip], 15)


def _probe_snmp_with_communities(ip: str, communities: list[str]) -> str:
    """
    Essaie plusieurs communautés SNMP (Nmap scripts puis ``snmpget`` si disponible).

    S’arrête dès qu’une réponse exploitable (sysDescr, etc.) est obtenue.
    """
    for comm in communities:
        out = _nmap_text(
            [
                "nmap",
                "-Pn",
                "-n",
                "-sU",
                "-p",
                "161",
                "--script",
                "snmp-sysdescr,snmp-info",
                "--script-args",
                f"snmpcommunity={comm}",
                "-oN",
                "-",
                ip,
            ],
            55,
        )
        low = out.lower()
        if out and (
            "sysdescr" in low
            or "description" in low
            or "string:" in low
            or ("161/udp" in low and "open" in low and len(out) > 100)
        ):
            return f"[SNMP Nmap, communauté: {comm}]\n{out[:5500]}"
        out2 = _nmap_text(
            [
                "nmap",
                "-Pn",
                "-n",
                "-sU",
                "-p",
                "161",
                "--script",
                "snmp-sysdescr",
                "--script-args",
                f"community={comm}",
                "-oN",
                "-",
                ip,
            ],
            55,
        )
        low2 = out2.lower()
        if out2 and ("sysdescr" in low2 or "string:" in low2):
            return f"[SNMP Nmap, args community={comm}]\n{out2[:5500]}"

    snmpget = shutil.which("snmpget")
    if snmpget:
        oid = "1.3.6.1.2.1.1.1.0"
        for comm in communities:
            raw = _nmap_text(
                [snmpget, "-v2c", "-c", comm, "-t", "2", "-r", "1", ip, oid],
                12,
            )
            if raw and ("STRING:" in raw or "OCTET STRING" in raw.upper()):
                return f"[SNMP snmpget -v2c -c {comm}]\n{raw[:4000]}"
    return ""


# --- Enrichissement après le gros scan (DNS / SNMP ciblés, budgets) -------------


def enrich_dns_snmp_probes(
    hosts: list[dict[str, Any]],
    probe_domain: str = "",
) -> None:
    """
    Sondes complémentaires quand les scripts NSE intégrés au scan principal sont vides.

    - DNS : nslookup -type=SOA <domaine> <IP_du_serveur> (domaine = config AUDIT_DNS_DOMAIN,
      variable SOC_DNS_PROBE_DOMAIN, ou déduit du LDAP dans la ligne).
    - SNMP : nmap ciblé + snmpget si présent ; communautés via SOC_SNMP_COMMUNITIES
      (défaut : public). Pour un DC sans 161 vu en UDP, une tentative reste faite si le
      poste ressemble à un contrôleur de domaine.
    """
    if not hosts:
        return

    env_dom = (os.environ.get("SOC_DNS_PROBE_DOMAIN") or "").strip()
    domain = (probe_domain or env_dom).strip()
    comms = [
        c.strip()
        for c in (os.environ.get("SOC_SNMP_COMMUNITIES") or "public").split(",")
        if c.strip()
    ]

    ordered = sorted(
        hosts,
        key=lambda h: (
            0 if _host_likely_domain_controller(h) else 1,
            0 if _host_has_dns_port(h) else 1,
            0 if _host_candidate_snmp(h) else 1,
        ),
    )

    dns_budget = 36
    snmp_budget = 36
    dns_used = 0
    snmp_used = 0

    for h in ordered:
        ip = (h.get("ip") or "").strip()
        if not ip or ip == "erreur":
            continue

        dom = domain or _infer_domain_from_row(h)

        if (
            dns_used < dns_budget
            and _host_has_dns_port(h)
            and _dns_nse_weak(h.get("dns_nse") or "")
        ):
            dns_used += 1
            chunk = ""
            if dom:
                chunk = _probe_dns_nslookup(ip, dom)
            if not chunk.strip():
                chunk = _run_quick_nmap_probe(ip, "53", "dns-nsid,dns-recursion", True)
            if chunk.strip():
                h["dns_nse"] = chunk.strip()[:6000]

        if (
            snmp_used < snmp_budget
            and _host_candidate_snmp(h)
            and _snmp_nse_weak(h.get("snmp_nse") or "")
        ):
            snmp_used += 1
            chunk = _probe_snmp_with_communities(ip, comms)
            if chunk.strip():
                h["snmp_nse"] = chunk.strip()[:6000]


# --- Repli « léger » : listes d’hôtes sans scan complet (grepable / ARP) ---------


def enrich_dns_snmp_fallback(hosts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    En mode fallback, tente de récupérer un minimum d'infos DNS/SNMP.
    - priorité: mini scripts nmap ciblés par hôte
    - sinon: test de joignabilité DNS (53/tcp) pour ne pas laisser vide
    """
    if not hosts:
        return hosts

    # Limite pour éviter de rallonger fortement les scans très volumineux.
    max_hosts = 64

    def _prio(h: dict[str, Any]) -> int:
        op = (h.get("open_ports") or "").lower()
        s = 0
        if "53/tcp" in op or "53/udp" in op or ";53" in op:
            s += 4
        if "161/udp" in op or "161/tcp" in op:
            s += 4
        return s

    ordered = sorted(hosts, key=lambda x: -_prio(x))
    done = 0

    for h in ordered:
        if done >= max_hosts:
            break
        ip = (h.get("ip") or "").strip()
        if not ip or ip == "erreur":
            continue
        if h.get("status") not in ("", "up", "unknown"):
            continue
        done += 1

        dns_txt = (h.get("dns_nse") or "").strip()
        snmp_txt = (h.get("snmp_nse") or "").strip()

        if not dns_txt:
            probe_dns = _run_quick_nmap_probe(ip, "53", "dns-nsid,dns-recursion", True)
            if probe_dns and ("53/udp" in probe_dns or "open" in probe_dns.lower()):
                h["dns_nse"] = probe_dns
            else:
                # Fallback minimal si nmap script ne répond pas: test 53/tcp
                if _try_tcp_connect(ip, 53):
                    h["dns_nse"] = (
                        "Fallback: service DNS potentiellement joignable (53/tcp ouvert)."
                    )
                else:
                    h["dns_nse"] = (
                        "Fallback: DNS non confirmé par NSE "
                        "(filtrage, timeout ou récursion désactivée)."
                    )

        if not snmp_txt:
            probe_snmp = _run_quick_nmap_probe(
                ip, "161", "snmp-info,snmp-sysdescr", True
            )
            if probe_snmp and (
                "161/udp" in probe_snmp
                or "snmp-info" in probe_snmp.lower()
                or "open" in probe_snmp.lower()
            ):
                h["snmp_nse"] = probe_snmp
            else:
                h["snmp_nse"] = (
                    "Fallback: SNMP non confirmé par NSE "
                    "(ACL communauté, SNMPv3 only, UDP/161 filtré ou timeout)."
                )

        # Maintient la cohérence des alias de colonnes attendus en UI/CSV.
        if h.get("dns_nse") and not h.get("verif_dns"):
            h["verif_dns"] = h["dns_nse"]
        if h.get("snmp_nse") and not h.get("verif_snmp"):
            h["verif_snmp"] = h["snmp_nse"]
    return hosts


# --- Scan XML sur une liste d’IPs (repli quand le scan /24 est peu fiable) -------


def run_soc_targeted_xml(
    targets: list[str], deep: bool = False
) -> list[dict[str, Any]]:
    """
    Repli ciblé sur hôtes déjà vus en découverte.
    Plus fiable que le scan full subnet si l'environnement est bruyant/restrictif.
    """
    if not targets:
        return []
    ports = "53,88,135,139,389,443,445,636,3268,3269,3389,5985,5986"
    scripts = "ldap-rootdse,ldap-search,smb-os-discovery,rdp-ntlm-info"
    cmd = [
        "nmap",
        "-T4",
        "-sT",
        "-sV",
        "--version-intensity",
        "5",
        "--max-retries",
        "2",
        "--host-timeout",
        "120s",
        "--script-timeout",
        "20s",
        "-R",
        "--open",
        "-p",
        ports,
        "--script",
        scripts,
        "-oX",
        "-",
    ]
    if deep:
        cmd.insert(4, "-O")
    cmd.extend(targets)
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=900,
    )
    out = proc.stdout or ""
    if not out.strip():
        return []
    return _parse_nmap_xml(out)


# --- dns-brute : déduction du domaine et exécution du script NSE -----------------


def _ldap_dn_to_fqdn(dn: str) -> str:
    """Convertit une chaîne du type DC=corp,DC=local en corp.local."""
    dn = (dn or "").strip()
    parts = re.findall(r"DC=([^,\s]+)", dn, flags=re.I)
    if not parts:
        return ""
    return ".".join(parts)


def infer_dns_brute_domain(hosts: list[dict[str, Any]]) -> str:
    """
    Déduit un nom de domaine DNS à partir des résultats Nmap (priorité LDAP RootDSE,
    puis hostname FQDN). Utilisé pour dns-brute sans saisie manuelle.
    """
    ldap_blob = "\n".join((h.get("ldap_nse") or "") for h in hosts)
    for pat in (
        r"defaultNamingContext:\s*([^\r\n|]+)",
        r"rootDomainNamingContext:\s*([^\r\n|]+)",
    ):
        m = re.search(pat, ldap_blob, flags=re.I)
        if m:
            val = m.group(1).strip()
            if "DC=" in val.upper():
                fq = _ldap_dn_to_fqdn(val)
                if fq:
                    return fq.lower()
    for key in ("defaultNamingContext:", "rootDomainNamingContext:"):
        for line in ldap_blob.splitlines():
            ls = re.sub(r"^\|\s*", "", line.strip())
            if not ls.lower().startswith(key.lower()):
                continue
            if ":" not in ls:
                continue
            val = ls.split(":", 1)[1].strip()
            if "DC=" not in val.upper():
                continue
            fq = _ldap_dn_to_fqdn(val)
            if fq:
                return fq.lower()
    for h in hosts:
        hn = (h.get("hostname") or "").strip()
        if not hn or "." not in hn:
            continue
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hn):
            continue
        rest = hn.split(".", 1)
        if len(rest) == 2 and rest[1]:
            return rest[1].lower()
    return ""


def run_dns_brute_on_target(dns_server_ip: str, domain: str) -> str:
    """
    dns-brute sur un résolveur (ex. IP avec 53/udp ouvert).
    Le domaine peut venir de la config ou être déduit du scan (LDAP / hostname).
    """
    domain = (domain or "").strip()
    if not domain:
        return ""
    try:
        proc = subprocess.run(
            [
                "nmap",
                "-Pn",
                "-sU",
                "-p",
                "53",
                "--script",
                "dns-brute",
                "--script-args",
                f"dns-brute.domain={domain}",
                dns_server_ip,
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        txt = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return txt[:12000]
    except (FileNotFoundError, subprocess.TimeoutExpired, Exception) as e:
        return f"dns-brute : erreur ou Nmap absent — {e}"


# --- Point d’entrée : un profil → une liste d’hôtes + libellé de méthode ----------


def run_nmap_for_profile(
    subnet: str,
    profile_id: str,
    dns_brute_domain: str = "",
) -> tuple[list[dict[str, Any]], str, str]:
    """
    Point d’entrée Nmap pour ``run_network_audit`` : **une** liste d’hôtes + métadonnées.

    Retourne ``(hosts, method, dns_brute_text)`` où ``method`` vaut par exemple
    ``nmap_xml``, ``nmap_xml_targeted``, ``nmap_grepable``, ``nmap_grepable_fallback``
    ou ``arp_fallback`` (voir aussi ``enrich_rows`` qui recopie ``scan_method``).

    - **Profil discovery** : uniquement ``run_discovery_grepable`` (+ fallback DNS/SNMP).
    - **Profil SOC complet** : ping → XML sur ``subnet`` → dns-brute si domaine connu ;
      en cas d’échec, scan ciblé sur les IPs vues au ping, puis grepable / ARP.
    """
    profile = get_profile(profile_id)
    dns_brute_out = ""
    try:
        if profile.id in ("soc_full_fast", "soc_full_deep"):
            # Référence pour annoter detection_hotes_ping sur le scan ports
            ping_rows = run_discovery_grepable(subnet, get_profile("discovery"))
            ping_ips = {r["ip"] for r in ping_rows if r.get("ip")}
            hosts = run_soc_full_xml(subnet, deep=(profile.id == "soc_full_deep"))
            method = "nmap_xml"
            # Si le full renvoie des lignes mais sans infos utiles, on retente un scan ciblé.
            if hosts and not any(_has_actionable_data(h) for h in hosts):
                targeted = run_soc_targeted_xml(
                    sorted(ping_ips), deep=(profile.id == "soc_full_deep")
                )
                if targeted:
                    hosts = targeted
                    method = "nmap_xml_targeted"
            for h in hosts:
                ip = h.get("ip", "")
                if ip in ping_ips:
                    h["detection_hotes_ping"] = (
                        "Oui — machine joignable (phase ping Nmap -sn -PE -PR)"
                    )
                else:
                    h["detection_hotes_ping"] = (
                        "Réponse au scan ports uniquement (non listée en phase ping initiale)"
                    )
            effective_domain = (
                dns_brute_domain or ""
            ).strip() or infer_dns_brute_domain(hosts)
            manual = bool((dns_brute_domain or "").strip())
            if hosts and effective_domain:
                dns_candidates = [
                    h["ip"]
                    for h in hosts
                    if "53" in (h.get("open_ports") or "")
                    or "53/udp" in (h.get("open_ports") or "")
                    or "53/tcp" in (h.get("open_ports") or "")
                ]
                target = dns_candidates[0] if dns_candidates else None
                if target:
                    dns_brute_out = run_dns_brute_on_target(target, effective_domain)
                    if not manual:
                        dns_brute_out = (
                            f"Domaine dns-brute (déduit du scan Nmap) : {effective_domain}\n\n"
                            + dns_brute_out
                        )
                else:
                    dns_brute_out = "dns-brute non lancé : aucun port 53 ouvert sur les hôtes scannés."
            if hosts:
                return hosts, method, dns_brute_out
            # XML vide : tentative ciblée sur les hôtes réellement détectés au ping.
            if ping_ips:
                targeted = run_soc_targeted_xml(
                    sorted(ping_ips), deep=(profile.id == "soc_full_deep")
                )
                if targeted:
                    for h in targeted:
                        ip = h.get("ip", "")
                        if ip in ping_ips:
                            h["detection_hotes_ping"] = (
                                "Oui — machine joignable (phase ping Nmap -sn -PE -PR)"
                            )
                        else:
                            h["detection_hotes_ping"] = (
                                "Réponse au scan ports uniquement (non listée en phase ping initiale)"
                            )
                    return targeted, "nmap_xml_targeted", dns_brute_out
            # XML vide : même logique que la doc des profils (2e passe discovery puis ARP)
            hosts_fb = run_discovery_grepable(subnet, get_profile("discovery"))
            merged = hosts_fb if hosts_fb else scan_with_arp()
            merged = enrich_dns_snmp_fallback(merged)
            for h in merged:
                ip = h.get("ip", "")
                if ip in ping_ips:
                    h["detection_hotes_ping"] = (
                        "Oui — machine joignable (phase ping Nmap -sn -PE -PR)"
                    )
                else:
                    h["detection_hotes_ping"] = (
                        "Découverte via repli (ARP / ping) — scan ports indisponible"
                    )
                h.setdefault("scan_ports_services", "")
            return merged, "nmap_grepable_fallback", dns_brute_out
        # discovery / soc_light : uniquement découverte grepable
        hosts = run_discovery_grepable(subnet, profile)
        if hosts:
            hosts = enrich_dns_snmp_fallback(hosts)
            for h in hosts:
                h["detection_hotes_ping"] = (
                    "Oui — découverte Nmap -sn (voir profil soc_light/discovery)"
                )
                h["scan_ports_services"] = ""
            return hosts, "nmap_grepable", ""
    except FileNotFoundError:
        # Binaire nmap introuvable dans le PATH
        h = scan_with_arp()
        h = enrich_dns_snmp_fallback(h)
        return h, "arp_fallback", ""
    except (subprocess.TimeoutExpired, Exception):
        pass
    h = scan_with_arp()
    h = enrich_dns_snmp_fallback(h)
    return h, "arp_fallback", ""


# --- Dernière couche : colonnes CSV / alias pour l’UI ----------------------------


def enrich_rows(
    hosts: list[dict[str, Any]],
    profile: ScanProfile,
    method: str,
) -> list[dict[str, Any]]:
    """
    Duplique chaque ligne hôte en ajoutant champs vides, alias ``verif_*`` et textes par défaut.

    Garantit des colonnes homogènes pour ``csv_from_hosts`` et les exports (XLSX, déchiffrement).
    ``method`` doit correspondre à la valeur retournée par ``run_nmap_for_profile``.
    """
    out: list[dict[str, Any]] = []
    for h in hosts:
        row = dict(h)
        row.setdefault("mac", "")
        row.setdefault("hostname", "")
        row.setdefault("open_ports", "")
        row.setdefault("services", "")
        row.setdefault("scan_ports_services", "")
        row.setdefault("os_detected", "")
        row.setdefault("detection_hotes_ping", "")
        row.setdefault("dns_nse", "")
        row.setdefault("snmp_nse", "")
        row.setdefault("ldap_nse", "")
        row["verif_ldap_ad"] = row.get("ldap_nse", "")
        row["verif_snmp"] = row.get("snmp_nse", "")
        row["verif_dns"] = row.get("dns_nse", "")
        if not row["verif_dns"]:
            dns_hint = _has_port_token(row.get("open_ports", ""), "53") or (
                "domain" in (row.get("services", "").lower())
            )
            row["verif_dns"] = (
                "Service DNS détecté mais sortie NSE vide (filtrage/timeout/politique DNS)."
                if dns_hint
                else "Aucun indice DNS collecté pour cet hôte."
            )
        if not row["verif_snmp"]:
            snmp_hint = _has_port_token(row.get("open_ports", ""), "161") or (
                "snmp" in (row.get("services", "").lower())
            )
            row["verif_snmp"] = (
                "Service SNMP détecté mais sortie NSE vide (ACL communauté/SNMPv3/filtrage)."
                if snmp_hint
                else "Aucun indice SNMP collecté pour cet hôte."
            )
        if not row.get("detection_hotes_ping"):
            if method == "arp_fallback":
                row["detection_hotes_ping"] = (
                    "Découverte via ARP / ping local (Nmap indisponible ou erreur)"
                )
            else:
                row["detection_hotes_ping"] = "—"
        row["scan_profile"] = profile.id
        row["scan_method"] = method
        row["os_scanner"] = platform.system() + " " + platform.release()
        out.append(row)
    return out
