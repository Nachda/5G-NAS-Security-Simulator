# ============================================================================
# reseau/provisioning.py - "Usine" : PKI, USIM, base d'abonnes (UDM), cles du reseau nominal,
# donnees d'essai. Execute par `python lancer.py setup`.
#   certs/       autorite + certificats X.509 des entites (gnb, amf, ausf, udm, ui)
#   config/usim.json       ce que contient la carte SIM : K, OPc, SUPI, cle publique du reseau
#   config/udm.json        base d'abonnes de l'UDM (K, OPc, SQN) et cles PRIVEES du reseau nominal
# ============================================================================
import json
import secrets
import struct
import time
import zlib

from crypto import ecies, milenage, rsa, x509

ENTITES_TLS = ["gnb", "amf", "ausf", "udm", "ui"]


def _ecrire(chemin, obj):
    chemin.parent.mkdir(parents=True, exist_ok=True)
    chemin.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def creer_pki(cfg, afficher=print):
    d = cfg.chemin("DOSSIER_CERTS")
    if all((d / f"{n}.pem").exists() for n in ["ca"] + ENTITES_TLS):
        return
    afficher(f"[setup] PKI : certificats X.509 signés par RSA-{cfg.i('PKI_BITS')} (RSA écrit à la main)...")
    t0 = time.perf_counter()
    x509.creer_pki(d, ENTITES_TLS, cfg.i("PKI_BITS"), lambda m: afficher("[setup] " + m))
    afficher(f"[setup] PKI prête en {time.perf_counter() - t0:.0f} s")


def creer_config(cfg, force=False, afficher=print):
    dc = cfg.chemin("DOSSIER_CONFIG")
    f_usim, f_udm = dc / "usim.json", dc / "udm.json"
    if not force and f_usim.exists() and f_udm.exists():
        return
    bits = cfg.i("RSA_BITS")
    afficher(f"[setup] Clés du réseau nominal : RSA-{bits}, ECIES profil A (X25519) et B (P-256)...")
    t0 = time.perf_counter()
    rsa_cle = rsa.generer_cle_complete(bits)
    priv_a, pub_a = ecies.generer_paire_reseau("A")
    priv_b, pub_b = ecies.generer_paire_reseau("B")
    afficher(f"[setup] Clés générées en {time.perf_counter() - t0:.1f} s")
    supi, k, op = cfg.s("UE_SUPI"), secrets.token_bytes(16), secrets.token_bytes(16)
    opc = milenage.calculer_opc(k, op)
    _ecrire(f_udm, {
        "abonnes": {supi: {"k": k.hex(), "opc": opc.hex(), "sqn": 0}},
        "cles_reseau": {"12": {"id": 1, "d": str(rsa_cle["d"]), "n": str(rsa_cle["n"])},
                        "1": {"id": 1, "priv": priv_a.hex()}, "2": {"id": 1, "priv": priv_b.hex()}}})
    _ecrire(f_usim, {
        "supi": supi, "k": k.hex(), "opc": opc.hex(), "sqn_ue": 0, "mcc": cfg.s("MCC"), "mnc": cfg.s("MNC"),
        "cles_publiques": {"12": {"id": 1, "e": str(rsa_cle["e"]), "n": str(rsa_cle["n"])},
                           "1": {"id": 1, "pub": pub_a.hex()}, "2": {"id": 1, "pub": pub_b.hex()}}})
    afficher(f"[setup] USIM et base d'abonnés créées (SUPI fictif {supi}, MCC {cfg.s('MCC')} / MNC {cfg.s('MNC')})")


def reinitialiser_sqn(cfg):
    dc = cfg.chemin("DOSSIER_CONFIG")
    u = json.loads((dc / "usim.json").read_text())
    u["sqn_ue"] = 0
    _ecrire(dc / "usim.json", u)
    b = json.loads((dc / "udm.json").read_text())
    for v in b["abonnes"].values():
        v["sqn"] = 0
    _ecrire(dc / "udm.json", b)


def _png(largeur, hauteur, pixel):
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    brut = b"".join(b"\x00" + b"".join(bytes(pixel(x, y)) for x in range(largeur)) for y in range(hauteur))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", largeur, hauteur, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(brut, 9)) + chunk(b"IEND", b""))


def creer_donnees(cfg):
    d = cfg.chemin("DOSSIER_DONNEES")
    d.mkdir(parents=True, exist_ok=True)
    txt = d / "message.txt"
    if not txt.exists():
        txt.write_text("Bonjour gNodeB, ici l'UE 001010000000001. Ce texte a voyagé chiffré sur le canal radio "
                       "(128-NEA2) ; un espion n'y voit que des octets.\n", encoding="utf-8")
    img = d / "image_antenne.png"
    if not img.exists():
        def pix(x, y):                      # antenne relais stylisee + ondes
            fond = (232 - y // 3, 238 - y // 4, 242)
            if 29 <= x <= 34 and 20 <= y <= 56 or (y > 52 and 18 <= x <= 45):
                return (20, 33, 61)
            dx, dy = x - 32, y - 18
            r2 = dx * dx + dy * dy
            for r in (8, 14, 20):
                if (r - 1) ** 2 <= r2 <= (r + 1) ** 2 and dy < 4:
                    return (15, 139, 141)
            return fond
        img.write_bytes(_png(64, 64, pix))


def preparer(cfg, afficher=print):
    creer_pki(cfg, afficher)
    creer_config(cfg, afficher=afficher)
    creer_donnees(cfg)
