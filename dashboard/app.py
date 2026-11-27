"""
HoneyWatch - dashboard/app.py
Dashboard Flask. El HTML consulta /api/stats y /api/attempts cada pocos segundos.

Si defines HW_DASH_USER y HW_DASH_PASS, el panel pide autenticacion basica.
Sin esas variables queda abierto, que es lo comodo en uso local.
"""

import base64
import hmac
import os
import sys

from flask import Flask, Response, jsonify, render_template, request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from honeypot import logger  # noqa: E402


def _auth_configurada():
    return bool(os.environ.get("HW_DASH_USER") and os.environ.get("HW_DASH_PASS"))


def _credencial_valida():
    cabecera = request.headers.get("Authorization", "")
    if not cabecera.startswith("Basic "):
        return False
    try:
        texto = base64.b64decode(cabecera[6:]).decode("utf-8", "replace")
    except Exception:
        return False
    usuario, _, clave = texto.partition(":")
    return (hmac.compare_digest(usuario, os.environ["HW_DASH_USER"])
            and hmac.compare_digest(clave, os.environ["HW_DASH_PASS"]))


def create_app(trap_status=None):
    """trap_status: lista de dicts {service, port, active} que muestra main.py."""
    app = Flask(__name__)
    app.config["TRAP_STATUS"] = trap_status or []

    @app.before_request
    def _exigir_auth():
        if _auth_configurada() and not _credencial_valida():
            return Response("Autenticacion requerida", 401,
                            {"WWW-Authenticate": 'Basic realm="HoneyWatch"'})

    @app.after_request
    def _sin_cache(resp):
        # Los datos cambian cada 2 s: que el navegador no sirva copias viejas
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/attempts")
    def attempts():
        try:
            limit = int(request.args.get("limit", 50))
        except (TypeError, ValueError):
            limit = 50
        limit = max(1, min(limit, 500))   # -1 en SQLite devuelve todo: lo acotamos
        return jsonify(logger.get_recent(limit))

    @app.route("/api/stats")
    def stats():
        try:
            minutes = int(request.args.get("minutes", 30))
        except (TypeError, ValueError):
            minutes = 30
        minutes = max(5, min(minutes, 1440))
        data = logger.get_stats(minutes)
        data["traps"] = app.config["TRAP_STATUS"]
        return jsonify(data)

    @app.route("/api/health")
    def health():
        return jsonify({"ok": True, "traps": len(app.config["TRAP_STATUS"])})

    return app


if __name__ == "__main__":
    # Permite abrir solo el dashboard (sin traps) para revisar datos guardados
    logger.init_db()
    create_app().run(host="127.0.0.1", port=5000, debug=False)