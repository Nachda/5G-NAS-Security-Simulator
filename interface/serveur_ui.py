# ============================================================================
# interface/serveur_ui.py - Serveur web local (HTTPS / TLS 1.3 si certificat present)
# Ne contient AUCUNE cryptographie : il lance les scenarios et diffuse le journal
# d'evenements (Server-Sent Events) que la page 3D rejoue.
# ============================================================================
import json
import mimetypes
import os
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import shutil

from reseau import fusion, scenarios
from reseau.provisioning import reinitialiser_sqn

STATIC = Path(__file__).resolve().parent / "static"


class Etat:
    def __init__(self, cfg):
        self.cfg = cfg
        self.verrou = threading.Lock()
        self.en_cours = False
        self.runs = {}                     # token -> {"dossier": Path, "fini": Event}
        self.dossier_journal = cfg.chemin("DOSSIER_JOURNAL")
        self.dossier_journal.mkdir(parents=True, exist_ok=True)

    def lancer(self, sid, params):
        with self.verrou:
            if self.en_cours:
                return None
            self.en_cours = True
        token = uuid.uuid4().hex[:10]
        dossiers = sorted((p for p in self.dossier_journal.iterdir() if p.is_dir()), key=lambda p: p.stat().st_mtime)
        for vieux in dossiers[:-12]:
            shutil.rmtree(vieux, ignore_errors=True)
            shutil.rmtree(self.cfg.chemin("DOSSIER_SORTIE") / vieux.name, ignore_errors=True)
        dossier = self.dossier_journal / token
        run = {"dossier": dossier, "fini": threading.Event()}
        self.runs[token] = run

        def travail():
            try:
                scenarios.executer(sid, self.cfg, str(dossier), params)
            except Exception as e:   # on le montre dans l'interface plutot que de planter
                from reseau.journal import Journal
                j = Journal(dossier / "sim_erreur.jsonl", "sim", sid)
                j.ecrire("info", niveau="ko", texte="Erreur interne : " + repr(e))
                j.ecrire("fin", bilan={"id": sid, "titre": sid, "attendu": "", "observe": repr(e),
                                       "conforme": False, "sans_protection": False})
                j.fermer()
            finally:
                run["fini"].set()
                self.en_cours = False
        threading.Thread(target=travail, daemon=True).start()
        return token


def creer_handler(etat):
    cfg = etat.cfg

    class H(BaseHTTPRequestHandler):
        server_version = "Sim5G"

        def log_message(self, *a):
            pass

        def _json(self, obj, code=200):
            b = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)

        def _fichier(self, chemin):
            if not chemin.is_file():
                return self._json({"erreur": "introuvable"}, 404)
            b = chemin.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mimetypes.guess_type(str(chemin))[0] or "application/octet-stream")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):
            u = urlparse(self.path)
            p = unquote(u.path)
            if p in ("/", "/index.html"):
                return self._fichier(STATIC / "index.html")
            if p.startswith("/static/"):
                cible = (STATIC / os.path.basename(p)).resolve()
                return self._fichier(cible)
            if p == "/api/info":
                tls = None
                if isinstance(self.connection, ssl.SSLSocket):
                    c = self.connection.cipher()
                    tls = {"version": self.connection.version(), "suite": c[0] if c else ""}
                d = cfg.chemin("DOSSIER_DONNEES")
                return self._json({
                    "tls": tls, "scenarios": scenarios.SCENARIOS,
                    "fichiers": sorted(f.name for f in d.glob("*") if f.is_file()),
                    "config": {"maci_octets": cfg.i("MACI_OCTETS"), "up_integrite": cfg.b("UP_INTEGRITE"),
                               "rsa_bits": cfg.i("RSA_BITS"), "morceau": cfg.i("TAILLE_MORCEAU"),
                               "schema_suci": cfg.s("SCHEMA_SUCI"), "aka": cfg.s("AKA"),
                               "mcc": cfg.s("MCC"), "mnc": cfg.s("MNC")}})
            if p == "/api/stream":
                return self._stream(parse_qs(u.query).get("token", [""])[0])
            if p.startswith("/api/donnees/"):
                return self._fichier(cfg.chemin("DOSSIER_DONNEES") / os.path.basename(p))
            if p.startswith("/api/sortie/"):
                parts = p.split("/")
                if len(parts) == 6:      # /api/sortie/<token>/<NN>/<fichier>
                    return self._fichier(cfg.chemin("DOSSIER_SORTIE") / os.path.basename(parts[3]) / os.path.basename(parts[4])
                                         / os.path.basename(parts[5]))
            return self._json({"erreur": "introuvable"}, 404)

        def do_POST(self):
            u = urlparse(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            corps = self.rfile.read(n) if n else b""
            if u.path == "/api/run":
                try:
                    req = json.loads(corps or b"{}")
                    sid = req["scenario"]
                    assert any(s["id"] == sid for s in scenarios.SCENARIOS)
                except Exception:
                    return self._json({"erreur": "requête invalide"}, 400)
                token = etat.lancer(sid, req.get("params") or {})
                if token is None:
                    return self._json({"erreur": "un scénario est déjà en cours"}, 409)
                return self._json({"token": token})
            if u.path == "/api/reset":
                reinitialiser_sqn(cfg)
                return self._json({"ok": True})
            if u.path == "/api/upload":
                nom = os.path.basename(parse_qs(u.query).get("nom", ["fichier.bin"])[0])
                if not nom or len(corps) > 200_000:
                    return self._json({"erreur": "fichier trop gros (max 200 Ko)"}, 400)
                (cfg.chemin("DOSSIER_DONNEES") / nom).write_bytes(corps)
                return self._json({"ok": True, "nom": nom})
            return self._json({"erreur": "introuvable"}, 404)

        def _stream(self, token):
            run = etat.runs.get(token)
            if run is None:
                return self._json({"erreur": "token"}, 400)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            fu = fusion.Fusion(str(run["dossier"]), 0.3)
            t_debut = time.time()
            try:
                while True:
                    fini = run["fini"].is_set()
                    for ev in fu.nouveaux(tout=fini):
                        self.wfile.write(b"data: " + json.dumps(ev, ensure_ascii=False).encode("utf-8") + b"\n\n")
                    if fini:
                        self.wfile.write(b'data: {"kind": "termine", "ent": "sim"}\n\n')
                        self.wfile.flush()
                        return
                    self.wfile.flush()
                    time.sleep(0.08)
                    if time.time() - t_debut > 300:
                        return
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                return

    return H


class ServeurTLS(ThreadingHTTPServer):
    daemon_threads = True
    ctx = None

    def handle_error(self, request, client_address):
        pass   # handshakes refuses (ex. client TLS 1.2) : normal, on ne pollue pas la console

    def get_request(self):
        sock, addr = super().get_request()
        if self.ctx is not None:
            # handshake dans le thread du client (un navigateur qui pre-connecte ne bloque pas le serveur)
            sock = self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr


def demarrer(cfg, bloquant=True, afficher=print):
    etat = Etat(cfg)
    srv = ServeurTLS((cfg.s("UI_HOST"), cfg.i("UI_PORT")), creer_handler(etat))
    cert, cle = cfg.chemin("DOSSIER_CERTS") / "ui.pem", cfg.chemin("DOSSIER_CERTS") / "ui.key"
    https = cfg.b("UI_HTTPS") and cert.is_file() and cle.is_file()
    if https:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3        # TLS 1.2 et moins refuses
        ctx.load_cert_chain(str(cert), str(cle))
        srv.ctx = ctx
    elif cfg.b("UI_HTTPS"):
        afficher("[ui] Pas de certificat : interface servie en HTTP (lancez `python lancer.py setup`).")
    url = f"{'https' if https else 'http'}://{cfg.s('UI_HOST')}:{srv.server_address[1]}/"
    afficher(f"[ui] Interface : {url}" + ("  (TLS 1.3 ; certificat signé par la PKI du projet : accepter l'avertissement du navigateur)" if https else ""))
    if bloquant:
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    else:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, url
