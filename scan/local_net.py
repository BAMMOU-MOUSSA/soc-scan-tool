"""Utilitaires réseau très légers (sans Nmap).

Utilisé par ``main`` (cible du scan) et ``profiles`` (exemple d’IP dans l’aide web).
"""

import socket


def get_local_subnet() -> tuple[str, str]:
    """
    Devine le sous-réseau /24 de la machine courante.

    Technique : socket UDP « connect » vers 8.8.8.8:80 — aucun paquet utile n’est
    exigé ; ça demande juste au noyau quelle interface / IP serait utilisée.
    Retourne ``(cidr /24, ip_locale)`` ou valeurs de secours si pas de route IP.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        parts = local_ip.rsplit(".", 1)
        return f"{parts[0]}.0/24", local_ip
    except OSError:
        return "192.168.1.0/24", "inconnu"
