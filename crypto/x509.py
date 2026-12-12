# ============================================================================
# crypto/x509.py - PKI minimale du projet : certificats X.509 v3 signes par le RSA ecrit a la main
#
# Les certificats servent au TLS 1.3 de l'interface N2 (gNB <-> AMF), des interfaces SBI du coeur
# (AMF <-> AUSF <-> UDM) et de l'interface web. Encodage DER fait a la main (ITU-T X.690),
# signature RSASSA-PKCS1-v1_5 / SHA-256 (RFC 8017) avec crypto/rsa.py.
# Aucune dependance externe : fonctionne sans la commande openssl (Windows compris).
# ============================================================================
import base64
import datetime
import hashlib
import secrets
from pathlib import Path

from . import rsa

OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_CN, OID_O = "2.5.4.3", "2.5.4.10"
OID_SKI, OID_KU, OID_SAN, OID_BC, OID_AKI, OID_EKU = (
    "2.5.29.14", "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.35", "2.5.29.37")
OID_SERVER_AUTH, OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"


# --- DER ---------------------------------------------------------------------
def _long(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, contenu):
    return bytes([tag]) + _long(len(contenu)) + contenu


def _int(n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big")
    return _tlv(0x02, b)


def _oid(s):
    p = [int(x) for x in s.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, out)


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _set(*parts):
    return _tlv(0x31, b"".join(parts))


def _utf8(s):
    return _tlv(0x0C, s.encode())


def _bits(b, inutilises=0):
    return _tlv(0x03, bytes([inutilises]) + b)


def _octets(b):
    return _tlv(0x04, b)


def _bool(v):
    return _tlv(0x01, b"\xff" if v else b"\x00")


def _temps(dt):
    return _tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())


def _nom(cn, org="Projet 5G Crypto"):
    return _seq(_set(_seq(_oid(OID_O), _utf8(org))), _set(_seq(_oid(OID_CN), _utf8(cn))))


def _extension(oid, valeur, critique=False):
    return _seq(_oid(oid), *( [_bool(True)] if critique else [] ), _octets(valeur))


def _cle_publique_der(n, e):
    return _seq(_int(n), _int(e))


def _spki(n, e):
    return _seq(_seq(_oid(OID_RSA), _tlv(0x05, b"")), _bits(_cle_publique_der(n, e)))


def _identifiant_cle(n, e):
    return hashlib.sha1(_cle_publique_der(n, e)).digest()


# --- PEM ---------------------------------------------------------------------
def _pem(etiquette, der):
    b64 = base64.b64encode(der).decode()
    lignes = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN {etiquette}-----\n{lignes}\n-----END {etiquette}-----\n"


def cle_privee_pem(cle):
    """RSAPrivateKey PKCS#1 (RFC 8017, A.1.2)."""
    der = _seq(_int(0), _int(cle["n"]), _int(cle["e"]), _int(cle["d"]), _int(cle["p"]), _int(cle["q"]),
               _int(cle["dp"]), _int(cle["dq"]), _int(cle["qinv"]))
    return _pem("RSA PRIVATE KEY", der)


def charger_cle_pem(chemin):
    """Relit une cle privee PKCS#1 ecrite par cle_privee_pem (pour signer les certificats)."""
    texte = Path(chemin).read_text()
    der = base64.b64decode("".join(l for l in texte.splitlines() if not l.startswith("-----")))

    def lire(buf, i):          # -> (tag, debut_contenu, fin)
        tag, l = buf[i], buf[i + 1]
        i += 2
        if l & 0x80:
            k = l & 0x7F
            l = int.from_bytes(buf[i:i + k], "big")
            i += k
        return tag, i, i + l
    _, i, _ = lire(der, 0)
    vals = []
    for _ in range(9):
        _, d, f = lire(der, i)
        vals.append(int.from_bytes(der[d:f], "big"))
        i = f
    _, n, e, d, p, q, dp, dq, qinv = vals
    return {"n": n, "e": e, "d": d, "p": p, "q": q, "dp": dp, "dq": dq, "qinv": qinv}


# --- Certificats -------------------------------------------------------------
def creer_certificat(cn, cle, emetteur_cn, cle_emetteur, ac=False, jours=365, ski_emetteur=None):
    """Retourne le certificat au format PEM. `cle_emetteur` signe ; ac=True pour une autorite."""
    maintenant = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    ski = _identifiant_cle(cle["n"], cle["e"])
    aki = ski_emetteur or _identifiant_cle(cle_emetteur["n"], cle_emetteur["e"])
    exts = [
        _extension(OID_BC, _seq(*([_bool(True)] if ac else [])), critique=True),
        _extension(OID_KU, _bits(b"\x06", 1) if ac else _bits(b"\xa0", 5), critique=True),  # certSign+cRLSign | digitalSignature+keyEncipherment
        _extension(OID_SKI, _octets(ski)),
        _extension(OID_AKI, _seq(_tlv(0x80, aki))),
    ]
    if not ac:
        exts.append(_extension(OID_EKU, _seq(_oid(OID_SERVER_AUTH), _oid(OID_CLIENT_AUTH))))
        exts.append(_extension(OID_SAN, _seq(_tlv(0x82, b"localhost"), _tlv(0x87, bytes([127, 0, 0, 1])))))
    tbs = _seq(
        _tlv(0xA0, _int(2)),                                   # version 3
        _int(int.from_bytes(secrets.token_bytes(15), "big") | (1 << 120)),
        _seq(_oid(OID_SHA256_RSA), _tlv(0x05, b"")),
        _nom(emetteur_cn), 
        _seq(_temps(maintenant - datetime.timedelta(days=1)), _temps(maintenant + datetime.timedelta(days=jours))),
        _nom(cn), _spki(cle["n"], cle["e"]),
        _tlv(0xA3, _seq(*exts)),
    )
    signature = rsa.rsa_signer_sha256(tbs, cle_emetteur)
    return _pem("CERTIFICATE", _seq(tbs, _seq(_oid(OID_SHA256_RSA), _tlv(0x05, b"")), _bits(signature)))


def creer_pki(dossier, entites, bits=2048, afficher=None):
    """Cree l'autorite `ca` puis un certificat par entite (ex. gnb, amf, ausf, udm, ui).
    Ecrit dossier/ca.pem et dossier/<entite>.pem + <entite>.key. Ne regenere pas l'existant."""
    d = Path(dossier)
    d.mkdir(parents=True, exist_ok=True)
    log = afficher or (lambda *_: None)
    if not (d / "ca.pem").exists() or not (d / "ca.key").exists():
        log(f"  generation de l'autorite de certification (RSA-{bits})")
        ca = rsa.generer_cle_complete(bits)
        (d / "ca.key").write_text(cle_privee_pem(ca))
        (d / "ca.pem").write_text(creer_certificat("CA Reseau 5G (test)", ca, "CA Reseau 5G (test)", ca, ac=True, jours=825))
    ca = charger_cle_pem(d / "ca.key")
    for nom in entites:
        if (d / f"{nom}.pem").exists() and (d / f"{nom}.key").exists():
            continue
        log(f"  certificat de {nom} (RSA-{bits})")
        cle = rsa.generer_cle_complete(bits)
        (d / f"{nom}.key").write_text(cle_privee_pem(cle))
        (d / f"{nom}.pem").write_text(creer_certificat(nom, cle, "CA Reseau 5G (test)", ca))
