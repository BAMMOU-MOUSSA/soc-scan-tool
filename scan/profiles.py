"""Profils de scan nommés — objectif, risque, durée indicative.

Les libellés (PROFILES) alimentent l'UI et le rapport ; les commandes réelles
(COMMAND_TEMPLATES) doivent rester alignées avec scan/nmap_ops.run_soc_full_xml
et run_discovery_grepable pour éviter des écarts de comportement.
"""

from __future__ import annotations

from dataclasses import dataclass

from scan.local_net import get_local_subnet


def _default_target_example() -> str:
    """Sous-réseau affiché dans l’aide « commande Nmap » de la page Configuration web."""
    try:
        return get_local_subnet()[0]
    except OSError:
        return "192.168.0.0/24"


@dataclass(frozen=True)
class ScanProfile:
    """Métadonnées d’un mode de scan (libellés + aide) ; la logique Nmap est dans nmap_ops."""

    id: str
    title: str
    objective: str
    risk: str
    duration_hint: str
    nmap_summary: str


# Registre des profils exposés à l’UI et au rapport (clé = id stable).
PROFILES: dict[str, ScanProfile] = {
    "discovery": ScanProfile(
        id="discovery",
        title="Découverte (ping + ARP)",
        objective="Lister les hôtes actifs sur le sous-réseau local (ICMP + ARP via Nmap).",
        risk="Faible — pas de scan de ports applicatifs.",
        duration_hint="~1–3 min sur un /24 (selon charge).",
        nmap_summary="-sn -PE -PR (découverte hôtes)",
    ),
    "soc_full_deep": ScanProfile(
        id="soc_full_deep",
        title="SOC complet (deep)",
        objective=(
            "Scan Nmap approfondi (ports, versions, OS, NSE LDAP/SNMP/DNS/SMB/RDP) "
            "et, sur machine jointe au domaine, énumération AD : GPO (détail + liens OU), "
            "comptes utilisateurs (échantillon borné), inventaire OU."
        ),
        risk="Moyen à élevé — plus intrusif/visible ; audit autorisé requis.",
        duration_hint="~18–55 min sur un /24 selon machines et pare-feu.",
        nmap_summary=("-PE -PR -sT -sU -sV -O -R --open + NSE LDAP/SNMP/DNS/SMB/RDP"),
    ),
}


def get_profile(profile_id: str) -> ScanProfile:
    """
    Retourne l’objet ``ScanProfile`` à partir d’une chaîne (config, UI, ligne de commande).

    Normalise la casse ; les anciens noms de profil sont mappés vers ``soc_full_deep``.
    """
    pid = (profile_id or "soc_full_deep").strip().lower()
    if pid in ("soc_full", "soc_full_fast", "soc_light"):
        # Compatibilité : anciens identifiants redirigés vers le mode deep.
        pid = "soc_full_deep"
    if pid in PROFILES:
        return PROFILES[pid]
    return PROFILES["soc_full_deep"]


# Chaînes affichées dans la page Configuration ; doivent refléter nmap_ops (même flags).
# Placeholder {target} : sous-réseau, ex. 192.168.1.0/24.
COMMAND_TEMPLATES: dict[str, str] = {
    "discovery": ('nmap -sn -PE -PR -oG - "{target}"'),
    "soc_full_deep": (
        "nmap -T4 -PE -PR -sT -sU -sV -O --version-intensity 3 --max-retries 1 "
        "--host-timeout 45s --script-timeout 12s -R --open "
        "-p U:53,123,137,161,500,T:53,80,88,135,139,389,443,445,636,3268,3269,3389,5985,5986 "
        "--script ldap-rootdse,ldap-search,snmp-sysdescr,snmp-info,dns-nsid,dns-recursion,nbstat,smb-os-discovery,rdp-ntlm-info "
        '-oX - "{target}"'
    ),
}


def get_profile_help(profile_id: str, target_example: str | None = None) -> dict:
    """
    Construit le dict JSON injecté dans ``config.html`` (panneau d’aide Nmap).

    ``target_example`` : CIDR dans l’exemple de commande ; si absent, déduit via
    ``get_local_subnet`` pour coller au LAN de la machine qui affiche l’UI.
    """
    example = (target_example or "").strip() or _default_target_example()
    p = get_profile(profile_id)
    cmd = COMMAND_TEMPLATES.get(p.id, COMMAND_TEMPLATES["soc_full_deep"]).replace(
        "{target}", example
    )
    notes: list[str] = [
        "Si Nmap n’est pas installé ou échoue, l’outil utilise un repli "
        "(ping / table ARP système) — sans ces commandes Nmap.",
    ]
    recommendation = "Routine légère : discovery pour inventaire rapide."
    if p.id == "soc_full_deep":
        recommendation = (
            "Routine SOC complète : soc_full_deep pour analyses approfondies."
        )
        notes.append(
            "Avant le scan ports : une phase « ping » (-sn -PE -PR) liste les hôtes ; "
            "chaque ligne CSV indique si l’hôte répondait à cette phase."
        )
        notes.append(
            "Si le scan XML ne retourne aucun hôte, un second passage en "
            "découverte « discovery » (-sn -PE -PR) est tenté, puis repli ARP."
        )
        notes.append(
            "dns-brute : le domaine est déduit du scan (LDAP RootDSE / hostname FQDN) ; "
            "AUDIT_DNS_DOMAIN dans config ne sert qu’à forcer un domaine si besoin. "
            "Un hôte avec le port 53 ouvert sert de résolveur cible."
        )
        notes.append(
            "Mode deep : ajoute -O (détection OS/fingerprint), plus riche mais plus lent."
        )
        notes.append(
            "TCP en mode -sT (connect) pour compatibilité Windows sans privilèges élevés ; "
            "un SYN scan (-sS) nécessiterait souvent des droits admin / Npcap."
        )
        notes.append(
            "Sur poste joint au domaine : énumération AD (utilisateurs et GPO) intégrée au "
            "rapport — listes plafonnées (ex. 2000 entrées) pour limiter taille et durée."
        )
    return {
        "id": p.id,
        "title": p.title,
        "objective": p.objective,
        "risk": p.risk,
        "duration_hint": p.duration_hint,
        "nmap_summary": p.nmap_summary,
        "recommendation": recommendation,
        "command": cmd,
        "target_placeholder": example,
        "notes": notes,
    }


def all_profiles_help(target_example: str | None = None) -> dict[str, dict]:
    """Retourne ``{ profile_id: get_profile_help(...) }`` pour le template Flask Configuration."""
    return {pid: get_profile_help(pid, target_example) for pid in PROFILES}
