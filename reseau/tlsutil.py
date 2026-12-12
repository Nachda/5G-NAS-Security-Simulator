# ============================================================================
# reseau/tlsutil.py - TLS 1.3 mutuel (interfaces N2, N3 et SBI) et petit client/serveur HTTP/1.1
#
# Rappel : sur le vrai reseau, N2 et N3 sont protegees par IPsec (TS 33.501 9.2) et la SBI par
# TLS 1.3 avec authentification mutuelle (TS 33.501 13.1). Ce projet utilise TLS 1.3 mutuel
# pour les trois (IPsec n'existe pas dans la bibliotheque standard). TLS 1.2 est refuse.
# Les certificats sont ceux de la PKI maison (crypto/x509.py, signatures RSA ecrites a la main).
# ============================================================================
import http.client
import json
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def ctx_serveur(certs, nom, tls12_seulement=False):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    v = ssl.TLSVersion.TLSv1_2 if tls12_seulement else ssl.TLSVersion.TLSv1_3   # TLS 1.2 : scenario S11
    c.minimum_version = c.maximum_version = v
    c.load_cert_chain(f"{certs}/{nom}.pem", f"{certs}/{nom}.key")
    c.load_verify_locations(f"{certs}/ca.pem")
    c.verify_mode = ssl.CERT_REQUIRED          # authentification mutuelle
    return c


def ctx_client(certs, nom, min_version=ssl.TLSVersion.TLSv1_3):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version = min_version
    c.maximum_version = ssl.TLSVersion.TLSv1_3
    c.load_cert_chain(f"{certs}/{nom}.pem", f"{certs}/{nom}.key")
    c.load_verify_locations(f"{certs}/ca.pem")
    c.check_hostname = False                   # les entites se reconnaissent par leur certificat (CN)
    return c


def cn_pair(sslsock):
    try:
        for rdn in sslsock.getpeercert()["subject"]:
            for k, v in rdn:
                if k == "commonName":
                    return v
    except (AttributeError, KeyError, ValueError):
        pass
    return "?"


def info_tls(sslsock, duree_ms=None):
    return {"version": sslsock.version(), "suite": sslsock.cipher()[0], "pair": cn_pair(sslsock),
            "duree_ms": None if duree_ms is None else round(duree_ms, 2)}


def connecter_tls(adresse, ctx, timeout=10):
    """Retourne (socket_tls, info). Mesure la duree de la poignee de main."""
    import socket
    t0 = time.perf_counter()
    brut = socket.create_connection(adresse, timeout=timeout)
    s = ctx.wrap_socket(brut, server_hostname="localhost")
    return s, info_tls(s, (time.perf_counter() - t0) * 1000)


# ---------------------------------------------------------------- HTTP/1.1 + JSON sur TLS
def appel_sbi(adresse, ctx, methode, chemin, corps=None, timeout=10):
    """Requete SBI (client). Retourne (statut, objet JSON ou None, info_tls, duree_ms)."""
    t0 = time.perf_counter()
    cx = http.client.HTTPSConnection(adresse[0], adresse[1], context=ctx, timeout=timeout)
    data = json.dumps(corps).encode() if corps is not None else None
    cx.request(methode, chemin, body=data, headers={"Content-Type": "application/json",
                                                    "Accept": "application/json"})
    cx.sock  # force la connexion
    rep = cx.getresponse()
    brut = rep.read()
    info = info_tls(cx.sock)
    cx.close()
    obj = json.loads(brut) if brut else None
    return rep.status, obj, info, (time.perf_counter() - t0) * 1000


def serveur_sbi(adresse, ctx, gestionnaire):
    """gestionnaire(methode, chemin, corps_json, info_pair) -> (statut, objet). Retourne le serveur."""
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _traiter(self):
            n = int(self.headers.get("Content-Length") or 0)
            corps = json.loads(self.rfile.read(n)) if n else None
            try:
                info = {"version": self.connection.version(), "suite": self.connection.cipher()[0],
                        "pair": cn_pair(self.connection)}
            except (AttributeError, ssl.SSLError):
                info = {}
            statut, obj = gestionnaire(self.command, self.path, corps, info)
            data = json.dumps(obj).encode() if obj is not None else b""
            self.send_response(statut)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = _traiter

    class S(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            pass

    srv = S(adresse, H, bind_and_activate=False)
    srv.allow_reuse_address = True
    srv.server_bind()
    srv.server_activate()
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    return srv
