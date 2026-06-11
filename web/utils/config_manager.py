import os
import time
import importlib.util
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent.parent
CONFIG_PATH = PROJECT_ROOT / "config.py"


def read_config() -> dict:
    defaults = {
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
    try:
        module_name = f"config_{int(time.time())}"
        spec = importlib.util.spec_from_file_location(module_name, CONFIG_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for key in defaults:
            if hasattr(mod, key):
                defaults[key] = getattr(mod, key)
    except Exception:
        pass
    return defaults


def write_config(data: dict) -> None:
    """Écrit config.py avec des littéraux Python sûrs (repr) pour éviter l'injection."""
    public_key = (
        data.get("PUBLIC_KEY_PEM", "").strip().replace("\r\n", "\n").replace("\r", "\n")
    )
    if public_key and "-----BEGIN PUBLIC KEY-----" not in public_key:
        public_key = (
            f"-----BEGIN PUBLIC KEY-----\n{public_key}\n-----END PUBLIC KEY-----"
        )

    smtp_port = int(data.get("SMTP_PORT", 587))

    content = f'''"""
Étape 2 — Remplir ce fichier avant de compiler l'exe.
Ces valeurs seront intégrées de façon statique dans l'exe.
"""

# --- Clé publique RSA (copier le contenu de keys/public.pem) ---
PUBLIC_KEY_PEM = {repr(public_key)}

# --- Email de l'auditeur (destinataire du fichier chiffré) ---
DESTINATAIRE_EMAIL = {repr(data.get("DESTINATAIRE_EMAIL", ""))}

# --- Configuration SMTP pour l'envoi (compte expéditeur dédié) ---
SMTP_HOST = {repr(data.get("SMTP_HOST", "smtp.gmail.com"))}
SMTP_PORT = {smtp_port}
SMTP_USER = {repr(data.get("SMTP_USER", ""))}
SMTP_PASSWORD = {repr(data.get("SMTP_PASSWORD", ""))}

# --- Identifiant du dossier d'audit (pour traçabilité) ---
DOSSIER_ID = {repr(data.get("DOSSIER_ID", ""))}

# --- Profil Nmap : discovery | soc_light | soc_full_fast | soc_full_deep ---
NMAP_SCAN_PROFILE = {repr(data.get("NMAP_SCAN_PROFILE", "soc_full_fast"))}

# --- Domaine dns-brute : vide = auto (scan) ; sinon surcharge manuelle ---
AUDIT_DNS_DOMAIN = {repr(data.get("AUDIT_DNS_DOMAIN", ""))}
'''
    tmp_path = str(CONFIG_PATH) + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(content.encode("utf-8"))
    os.replace(tmp_path, CONFIG_PATH)


def get_public_key_content() -> str:
    key_path = PROJECT_ROOT / "keys" / "public.pem"
    if key_path.exists():
        return key_path.read_text(encoding="utf-8").strip()
    return ""
