# soc-scan-tool

Outil SOC de scan réseau : compile un exécutable Windows/Linux, lance le scan, puis produit un résultat chiffré exploitable par l'auditeur.

**Output :** fichier `.enc` (déchiffrable en rapport JSON + export CSV/XLSX).

## Prérequis

- Python 3.10+
- [Nmap](https://nmap.org/) installé et accessible dans le `PATH`

## Installation

```bash
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux / macOS
pip install -r requirements.txt
copy config.example.py config.py   # Windows
# cp config.example.py config.py   # Linux / macOS
```

## Démarrage (interface auditeur)

```bash
python -m web.app
```

Ouvrir http://127.0.0.1:5000 puis suivre le workflow :

1. **Clés RSA** — générer la paire (`keys/` reste local, non versionné)
2. **Configuration** — SMTP, clé publique, profil Nmap, dossier d'audit
3. **Build** — compiler `SOC-Scanner.exe` (Windows) ou `SOC-Scanner-Linux`
4. **Déchiffrement** — importer un fichier `.enc` reçu du client

## Scanner client

L'exécutable compilé :

1. Détecte le sous-réseau local
2. Lance l'audit réseau (Nmap)
3. Chiffre le rapport (AES-256-GCM + RSA-2048)
4. Envoie le résultat par e-mail à l'auditeur (ou sauvegarde un `.enc` en secours)

## Fichiers sensibles (non versionnés)

- `config.py` — SMTP, clé publique, identifiants
- `keys/` — clés RSA (surtout `private.pem`)
- `.soc_scan_secret` — secret de session Flask

## Licence

Projet personnel — BAMMOU MOUSSA.
