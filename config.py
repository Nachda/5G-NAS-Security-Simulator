# ============================================================================
# config.py - Lecture du fichier .env (format CLE=valeur, # = commentaire).
# Les variables d'environnement l'emportent sur le fichier. Aucun secret ici.
# ============================================================================
import os
from pathlib import Path

RACINE = Path(__file__).resolve().parent

DEFAUTS = {
    "UI_HOST": "127.0.0.1",
    "UI_PORT": "8443",
    "UI_HTTPS": "1",
    "MCC": "001",
    "MNC": "01",
    "UE_SUPI": "001010000000001",
    "SCHEMA_SUCI": "rsa",          # rsa (projet) | ecies-a | ecies-b | null
    "AKA": "milenage",             # milenage (norme) | simple (formules du cahier)
    "PKI_BITS": "2048",            # taille des cles RSA des certificats (>= 2048 exige par OpenSSL)
    "RSA_BITS": "2048",            # cle RSA du schema SUCI
    "MACI_OCTETS": "4",
    "UP_INTEGRITE": "0",
    "ALGOS_NULS": "1",
    "TAILLE_MORCEAU": "512",
    "TIMEOUT_S": "6",
    "DOSSIER_JOURNAL": "journal",
    "DOSSIER_SORTIE": "sortie",
    "DOSSIER_DONNEES": "donnees",
    "DOSSIER_CONFIG": "config",
    "DOSSIER_CERTS": "certs",
}


class Config(dict):
    def s(self, k):
        return self[k]

    def i(self, k):
        return int(self[k])

    def b(self, k):
        return str(self[k]).strip().lower() in ("1", "true", "oui", "yes", "on")

    def chemin(self, k):
        p = Path(self[k])
        return p if p.is_absolute() else RACINE / p


def charger(chemin_env=None, **surcharges):
    cfg = Config(DEFAUTS)
    fichier = Path(chemin_env) if chemin_env else RACINE / ".env"
    if fichier.is_file():
        for ligne in fichier.read_text(encoding="utf-8").splitlines():
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#") or "=" not in ligne:
                continue
            k, v = ligne.split("=", 1)
            cfg[k.strip()] = v.split(" #")[0].strip().strip('"')
    for k in DEFAUTS:
        if k in os.environ:
            cfg[k] = os.environ[k]
    for k, v in surcharges.items():
        cfg[k] = str(v)
    return cfg
