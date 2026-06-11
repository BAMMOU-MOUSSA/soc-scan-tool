"""
Étape 2 — Copier ce fichier en config.py et remplir avant de compiler l'exe.
Ces valeurs seront intégrées de façon statique dans l'exe.
"""

# --- Clé publique RSA (copier le contenu de keys/public.pem) ---
PUBLIC_KEY_PEM = ""

# --- Email de l'auditeur (destinataire du fichier chiffré) ---
DESTINATAIRE_EMAIL = "auditeur@exemple.com"

# --- Configuration SMTP pour l'envoi (compte expéditeur dédié) ---
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "expediteur@exemple.com"
SMTP_PASSWORD = "mot_de_passe_application"

# --- Identifiant du dossier d'audit (pour traçabilité) ---
DOSSIER_ID = "DOSSIER_001"

# --- Profil Nmap : discovery | soc_full_deep ---
NMAP_SCAN_PROFILE = "soc_full_deep"

# --- Domaine dns-brute : vide = auto (scan) ; sinon surcharge manuelle ---
AUDIT_DNS_DOMAIN = ""
