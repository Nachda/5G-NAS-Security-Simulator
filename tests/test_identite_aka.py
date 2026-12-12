"""Tests : SUCI/SIDF (4 schemas) et 5G-AKA (milenage et simple)."""
import os, sys, secrets
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from crypto import rsa, ecies, kdf
from protocole import identite as I
from protocole.aka import Aka, CAUSE_MAC, CAUSE_SYNCH

SUPI, MCC, MNC = "001010000000001", "001", "01"


def test_suci():
    cle = rsa.generer_cle_complete(1024)
    cles = {12: (cle["d"], cle["n"])}
    pubs = {12: (cle["e"], cle["n"])}
    for prof, sch in (("A", 1), ("B", 2)):
        priv, pub = ecies.generer_paire_reseau(prof)
        cles[sch], pubs[sch] = priv, pub
    pubs[0] = None
    for sch in (0, 1, 2, 12):
        ident = I.construire_suci(SUPI, MCC, MNC, sch, pubs[sch])
        a = I.analyser_suci(ident)
        assert (a["mcc"], a["mnc"], a["schema"]) == (MCC, MNC, sch)
        assert I.deconcealer(ident, cles) == SUPI, sch
        if sch:
            assert SUPI[5:].encode() not in ident
            bad = bytearray(ident); bad[-1] ^= 1
            try:
                I.deconcealer(bytes(bad), cles)
                raise AssertionError("SUCI altere accepte")
            except I.SuciInvalide:
                pass
    print("suci ok")


def test_aka():
    k, opc = secrets.token_bytes(16), secrets.token_bytes(16)
    sn = kdf.nom_reseau_service(MCC, MNC)
    for mode in ("milenage", "simple"):
        a = Aka(k, opc, mode)
        sqn = (100).to_bytes(6, "big")
        v = a.vecteur_he(sqn, sn)
        r = a.verifier_autn(v["rand"], v["autn"], (50).to_bytes(6, "big"), sn)
        assert r["ok"] and r["res_star"] == v["xres_star"] and r["kausf"] == v["kausf"]
        bad = bytearray(v["autn"]); bad[10] ^= 1
        assert a.verifier_autn(v["rand"], bytes(bad), (50).to_bytes(6, "big"), sn)["cause"] == CAUSE_MAC
        r = a.verifier_autn(v["rand"], v["autn"], (200).to_bytes(6, "big"), sn)
        assert r["cause"] == CAUSE_SYNCH
        assert a.resynchroniser(v["rand"], r["auts"]) == (200).to_bytes(6, "big")
        assert a.resynchroniser(v["rand"], bytes(14)) is None
    print("aka ok")


if __name__ == "__main__":
    test_suci(); test_aka()
