"""
Application web Flask (outil SOC côté auditeur / build).

Rôles principaux :
    - **Tableau de bord** : état des clés, config, artefacts de compilation.
    - **Configuration** : écrit ``config.py`` du scanner client + aide profils Nmap.
    - **Clés RSA** : génération / suppression des fichiers dans ``keys/``.
    - **Build** : lance PyInstaller (flux SSE) et téléchargement depuis ``dist/``.
    - **Déchiffrement** : import ``.enc`` + clé PEM pour CSV / rapport JSON.

L’exécution du scan réseau lui-même se fait via ``main.py`` ou l’exe compilé, pas ici.
"""

import base64
import csv
import io
import os
import secrets
import sys
from pathlib import Path

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    Response,
    send_file,
    stream_with_context,
    url_for,
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.utils import secure_filename

sys.path.insert(0, str(Path(__file__).parent.parent))

from web.utils.config_manager import (
    read_config,
    write_config,
    get_public_key_content,
    PROJECT_ROOT,
)
from web.utils.key_manager import delete_keys, generate_keys, keys_status
from web.utils.decrypt_engine import decrypt, DEFAULT_PRIVATE_KEY
from web.utils.xlsx_export import hosts_to_xlsx_bytes
from web.utils.build_runner import (
    build_status,
    delete_build_artifact,
    stream_build,
)
from web.utils.project_reset import reset_project
from scan.profiles import all_profiles_help

# --- Secret de session Flask (cookies signés) -----------------------------------
# Variable d'environnement SOC_SCAN_SECRET_KEY, sinon fichier local hors git.
SECRET_ENV = "SOC_SCAN_SECRET_KEY"
SECRET_FILE = PROJECT_ROOT / ".soc_scan_secret"


def _load_flask_secret() -> str:
    """Charge ou crée la clé secrète utilisée par Flask pour signer la session."""
    env = os.environ.get(SECRET_ENV, "").strip()
    if env:
        return env
    if SECRET_FILE.is_file():
        return SECRET_FILE.read_text(encoding="utf-8").strip()
    key = secrets.token_hex(32)
    SECRET_FILE.write_text(key, encoding="utf-8")
    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return key


# Instance Flask : templates dans web/templates/, assets statiques si configurés.
app = Flask(__name__)
app.secret_key = _load_flask_secret()

# Taille max des requêtes (upload .enc) — surcharger avec SOC_SCAN_MAX_UPLOAD_MB.
_max_upload = int(os.environ.get("SOC_SCAN_MAX_UPLOAD_MB", "16")) * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = _max_upload
app.config["WTF_CSRF_TIME_LIMIT"] = None
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
if os.environ.get("SOC_SCAN_SESSION_SECURE", "").lower() in ("1", "true", "yes"):
    app.config["SESSION_COOKIE_SECURE"] = True

csrf = CSRFProtect(app)


@app.errorhandler(413)
def _request_entity_too_large(_e):
    """Réponse HTTP quand le corps dépasse MAX_CONTENT_LENGTH (upload .enc trop gros)."""
    flash(
        "Requête trop volumineuse (fichiers ou données). "
        "Pour les imports .enc, augmentez SOC_SCAN_MAX_UPLOAD_MB si besoin.",
        "danger",
    )
    return redirect(url_for("dashboard")), 303


KEYS_DIR = PROJECT_ROOT / "keys"
DIST_DIR = PROJECT_ROOT / "dist"
MAX_ENC_FILE_BYTES = _max_upload


@app.after_request
def _security_headers(response):
    """En-têtes HTTP de durcissement appliqués à chaque réponse (X-Frame-Options, etc.)."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    return response


# ── Dashboard ────────────────────────────────────────────────────────────────


@app.route("/")
def dashboard():
    """Page d’accueil : synthèse clés RSA, SMTP/config minimale, statut des builds."""
    ks = keys_status()
    cfg = read_config()
    bs = build_status()

    config_ok = (
        "BEGIN PUBLIC KEY" in cfg.get("PUBLIC_KEY_PEM", "")
        and cfg.get("SMTP_PASSWORD", "") not in ("", "mot_de_passe_application")
        and cfg.get("DESTINATAIRE_EMAIL", "") not in ("", "auditeur@exemple.com")
    )
    keys_ok = ks["public_exists"] and ks["private_exists"]

    return render_template(
        "dashboard.html",
        keys_ok=keys_ok,
        config_ok=config_ok,
        build_win=bs["windows"],
        build_lin=bs["linux"],
        dossier_id=cfg.get("DOSSIER_ID", "—"),
    )


@app.route("/reset-all", methods=["POST"])
def reset_all():
    """Action destructive : efface clés, config, ``dist/``, caches build ; régénère le secret Flask."""
    try:
        lines = reset_project()
        app.secret_key = _load_flask_secret()
        flash(" · ".join(lines), "info")
        flash(
            "Réinitialisation terminée. Vous pouvez enchaîner : clés RSA → configuration → build. "
            "Le dossier venv/ du projet n’est pas supprimé (environnement Python local).",
            "success",
        )
    except Exception as e:
        flash(f"Échec de la réinitialisation : {e}", "danger")
    return redirect(url_for("dashboard"))


# ── Configuration ────────────────────────────────────────────────────────────


@app.route("/configuration", methods=["GET", "POST"])
def configuration():
    """Formulaire SMTP / clé publique / profil Nmap ; GET lit ``config.py``, POST le réécrit."""
    if request.method == "POST":
        data = {
            "PUBLIC_KEY_PEM": request.form.get("PUBLIC_KEY_PEM", "").strip(),
            "DESTINATAIRE_EMAIL": request.form.get("DESTINATAIRE_EMAIL", "").strip(),
            "SMTP_HOST": request.form.get("SMTP_HOST", "smtp.gmail.com").strip(),
            "SMTP_PORT": request.form.get("SMTP_PORT", "587").strip(),
            "SMTP_USER": request.form.get("SMTP_USER", "").strip(),
            "SMTP_PASSWORD": request.form.get("SMTP_PASSWORD", "").strip(),
            "DOSSIER_ID": request.form.get("DOSSIER_ID", "").strip(),
            "NMAP_SCAN_PROFILE": request.form.get(
                "NMAP_SCAN_PROFILE", "soc_full_deep"
            ).strip()
            or "soc_full_deep",
            "AUDIT_DNS_DOMAIN": request.form.get("AUDIT_DNS_DOMAIN", "").strip(),
        }
        if data["NMAP_SCAN_PROFILE"] in ("soc_light", "soc_full", "soc_full_fast"):
            data["NMAP_SCAN_PROFILE"] = "soc_full_deep"
        errors = []
        if not data["PUBLIC_KEY_PEM"]:
            errors.append("La clé publique RSA est requise.")
        if not data["DESTINATAIRE_EMAIL"] or "@" not in data["DESTINATAIRE_EMAIL"]:
            errors.append("Email destinataire invalide.")
        if not data["SMTP_USER"]:
            errors.append("Email SMTP expéditeur requis.")
        if not data["SMTP_PASSWORD"]:
            errors.append("Mot de passe SMTP requis.")
        if not data["DOSSIER_ID"]:
            errors.append("Identifiant de dossier requis.")
        if data["NMAP_SCAN_PROFILE"] not in (
            "discovery",
            "soc_full_deep",
        ):
            errors.append("Profil de scan invalide.")
        try:
            port = int(data["SMTP_PORT"])
            if not (1 <= port <= 65535):
                raise ValueError
            data["SMTP_PORT"] = port
        except ValueError:
            errors.append("Port SMTP invalide (1–65535).")

        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template(
                "config.html", cfg=data, nmap_help=all_profiles_help()
            )

        write_config(data)
        flash("Configuration sauvegardée avec succès.", "success")
        return redirect(url_for("configuration"))

    cfg = read_config()
    return render_template("config.html", cfg=cfg, nmap_help=all_profiles_help())


@app.route("/api/public-key")
def api_public_key():
    """API JSON : contenu PEM de ``keys/public.pem`` (pré-remplissage UI)."""
    return jsonify({"content": get_public_key_content()})


# ── Clés RSA ─────────────────────────────────────────────────────────────────


@app.route("/keys")
def keys_page():
    """Affiche l’état des fichiers ``keys/public.pem`` et ``keys/private.pem``."""
    ks = keys_status()
    return render_template("keys.html", ks=ks)


@app.route("/keys/generate", methods=["POST"])
def keys_generate():
    """Crée une nouvelle paire RSA-2048 dans le dossier ``keys/``."""
    try:
        generate_keys()
        flash("Nouvelle paire de clés RSA-2048 générée avec succès.", "success")
    except Exception as e:
        flash(f"Erreur lors de la génération : {e}", "danger")
    return redirect(url_for("keys_page"))


@app.route("/keys/delete", methods=["POST"])
def keys_delete():
    """Supprime les fichiers de clés du projet (à utiliser avec prudence)."""
    try:
        n = delete_keys()
        if n:
            flash(
                "Les fichiers de clés (publique et privée) ont été supprimés.",
                "success",
            )
        else:
            flash("Aucun fichier de clé à supprimer.", "info")
    except Exception as e:
        flash(f"Erreur lors de la suppression : {e}", "danger")
    return redirect(url_for("keys_page"))


# ── Build ─────────────────────────────────────────────────────────────────────


@app.route("/build")
def build_page():
    """Page de compilation PyInstaller (Windows / Linux) avec lien vers le flux SSE."""
    bs = build_status()
    return render_template("build.html", bs=bs)


@app.route("/build/run")
def build_run():
    """Flux Server-Sent Events : logs en direct de ``stream_build`` (PyInstaller)."""
    os_target = request.args.get("os", "windows")

    def generate():
        yield from stream_build(os_target)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/build/status")
def build_status_api():
    """JSON pour rafraîchir l’état des binaires dans ``dist/`` (dates, chemins)."""
    return jsonify(build_status())


@app.route("/build/download/<os_target>")
def build_download(os_target):
    """Téléchargement attaché de l’exe Windows ou du binaire Linux compilé."""
    files = {
        "windows": ("SOC-Scanner.exe", "SOC-Scanner.exe"),
        "linux": ("SOC-Scanner-Linux", "SOC-Scanner-Linux"),
    }
    if os_target not in files:
        return "Fichier introuvable", 404
    filename, download_name = files[os_target]
    path = DIST_DIR / filename
    if not path.exists():
        return "Fichier non compilé", 404
    return send_file(path, as_attachment=True, download_name=download_name)


@app.route("/build/delete/<os_target>", methods=["POST"])
def build_delete(os_target):
    """Supprime l’artefact compilé pour la cible demandée dans ``dist/``."""
    if os_target not in ("windows", "linux"):
        flash("Cible de suppression invalide.", "danger")
        return redirect(url_for("build_page"))
    try:
        if delete_build_artifact(os_target):
            label = "SOC-Scanner.exe" if os_target == "windows" else "SOC-Scanner-Linux"
            flash(f"{label} a été supprimé du dossier dist/.", "success")
        else:
            flash("Aucun fichier compilé à supprimer pour cette cible.", "info")
    except OSError as e:
        flash(f"Impossible de supprimer le fichier : {e}", "danger")
    return redirect(url_for("build_page"))


# ── Déchiffrement ─────────────────────────────────────────────────────────────


def _allowed_enc_name(filename: str) -> bool:
    """Vérifie que le nom d’upload est sûr (``secure_filename``) et se termine par ``.enc``."""
    if not filename:
        return False
    safe = secure_filename(filename)
    return bool(safe) and safe.lower().endswith(".enc")


def _allowed_pem_upload(raw: bytes) -> bool:
    """Contrôle taille et en-tête d’un fichier PEM de clé privée uploadé."""
    if not raw or len(raw) > 2 * 1024 * 1024:
        return False
    head = raw[:120].decode("utf-8", errors="ignore").strip()
    return "BEGIN" in head and "PRIVATE" in head and "KEY" in head


@app.route("/decrypt", methods=["GET", "POST"])
def decrypt_page():
    """Déchiffre un export ``.enc`` : tableau hôtes, rapport JSON, export CSV / XLSX."""
    hosts = None
    scan_report = None
    filename = None
    csv_data = None
    xlsx_b64 = None
    xlsx_filename = None
    error = None
    private_key_auto = DEFAULT_PRIVATE_KEY.exists()

    if request.method == "POST":
        enc_file = request.files.get("enc_file")
        key_file = request.files.get("key_file")

        if not enc_file or enc_file.filename == "":
            flash("Veuillez sélectionner un fichier .enc.", "danger")
            return render_template("decrypt.html", private_key_auto=private_key_auto)

        if not _allowed_enc_name(enc_file.filename):
            flash("Nom de fichier invalide : utilisez un fichier .enc.", "danger")
            return render_template("decrypt.html", private_key_auto=private_key_auto)

        enc_bytes = enc_file.read()
        if len(enc_bytes) > MAX_ENC_FILE_BYTES:
            flash("Fichier trop volumineux.", "danger")
            return render_template("decrypt.html", private_key_auto=private_key_auto)

        key_bytes = None
        if key_file and key_file.filename not in ("", None):
            key_bytes = key_file.read()
            if not _allowed_pem_upload(key_bytes):
                flash("Fichier de clé privée invalide (attendu : PEM RSA).", "danger")
                return render_template(
                    "decrypt.html", private_key_auto=private_key_auto
                )

        filename = secure_filename(enc_file.filename) or enc_file.filename

        try:
            hosts, scan_report = decrypt(enc_bytes, key_bytes)
            out = io.StringIO()
            if hosts:
                writer = csv.DictWriter(out, fieldnames=hosts[0].keys())
                writer.writeheader()
                writer.writerows(hosts)
            csv_data = out.getvalue()
            if hosts:
                xlsx_filename = (filename or "scan.enc").replace(".enc", ".xlsx")
                if not xlsx_filename.lower().endswith(".xlsx"):
                    xlsx_filename += ".xlsx"
                xlsx_b64 = base64.b64encode(hosts_to_xlsx_bytes(hosts)).decode("ascii")
        except ValueError as e:
            error = str(e)
            flash(str(e), "danger")

    return render_template(
        "decrypt.html",
        hosts=hosts,
        scan_report=scan_report,
        filename=filename,
        csv_data=csv_data,
        xlsx_b64=xlsx_b64,
        xlsx_filename=xlsx_filename,
        error=error,
        private_key_auto=private_key_auto,
    )


if __name__ == "__main__":
    # Lancement direct : ``python web/app.py`` (développement local uniquement).
    _debug = os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true", "yes")
    app.run(debug=_debug, host="127.0.0.1", port=5000, threaded=True)
