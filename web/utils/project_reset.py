"""
Remise à zéro locale : clés, config, binaires dist/, caches PyInstaller, secret Flask.
"""

from __future__ import annotations

import shutil

from web.utils.config_manager import PROJECT_ROOT, write_config
from web.utils.key_manager import delete_keys

DIST_FILES = ("SOC-Scanner.exe", "SOC-Scanner-Linux")
BUILD_DIRS = ("SOC-Scanner", "SOC-Scanner-Linux")


def reset_project() -> list[str]:
    """
    Réinitialise le projet pour un workflow neuf.
    Retourne une liste de messages courts pour le flash utilisateur.
    """
    log: list[str] = []

    n = delete_keys()
    log.append(
        f"Clés RSA supprimées ({n} fichier(s))."
        if n
        else "Aucun fichier de clé à supprimer."
    )

    write_config(
        {
            "PUBLIC_KEY_PEM": "",
            "DESTINATAIRE_EMAIL": "",
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_PORT": 587,
            "SMTP_USER": "",
            "SMTP_PASSWORD": "",
            "DOSSIER_ID": "",
            "NMAP_SCAN_PROFILE": "soc_full_fast",
            "AUDIT_DNS_DOMAIN": "",
        }
    )
    log.append("Fichier config.py remis aux valeurs vides (modèle initial).")

    dist = PROJECT_ROOT / "dist"
    for name in DIST_FILES:
        p = dist / name
        if p.is_file():
            p.unlink()
            log.append(f"Binaire supprimé : dist/{name}")

    for sub in BUILD_DIRS:
        b = PROJECT_ROOT / "build" / sub
        if b.is_dir():
            shutil.rmtree(b, ignore_errors=True)
            log.append(f"Dossier build/{sub}/ supprimé.")

    secret = PROJECT_ROOT / ".soc_scan_secret"
    if secret.is_file():
        secret.unlink()
        log.append(
            "Fichier .soc_scan_secret supprimé (nouveau secret au prochain lancement)."
        )

    return log
