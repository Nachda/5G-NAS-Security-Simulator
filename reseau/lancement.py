# ============================================================================
# reseau/lancement.py - Demarre les programmes d'UN attachement (un processus par entite),
# attend la fin de l'UE, arrete proprement les autres et rend les journaux fusionnes.
#   udm, ausf, core (AMF + UPF), tap (N2/N3), gnb | faux_gnb, canal, puis ue
# ============================================================================
import json
import os
import socket
import subprocess
import sys
import time

from protocole.verif import Protections
from . import base, fusion

PROGRAMMES = ["udm", "ausf", "core", "tap", "gnb", "canal"]


def ports_libres(noms):
    socks, res = [], {}
    for n in noms:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        res[n] = s.getsockname()[1]
    for s in socks:
        s.close()
    return res


class Resultat:
    def __init__(self, bilan, evenements, dossier):
        self.ue, self.ev, self.dossier = bilan, evenements, dossier

    def q(self, kind=None, **filtres):
        return [e for e in self.ev if (kind is None or e["kind"] == kind) and all(e.get(k) == v for k, v in filtres.items())]


def attacher(cfg, dossier_parent, label, prot=None, regles=None, faux_gnb=False, ue=None, gnb=None, core=None,
             donnees=None, schema=None, capture_ecrire=None, capture_lire=None, afficher=None, graine=12345):
    """Un attachement complet : retourne un Resultat."""
    prot = prot or Protections()
    n = len([d for d in os.listdir(dossier_parent) if os.path.isdir(os.path.join(dossier_parent, d))]) if os.path.isdir(dossier_parent) else 0
    dossier = os.path.join(dossier_parent, f"{n + 1:02d}")
    os.makedirs(dossier, exist_ok=True)
    ports = ports_libres(["uu_canal", "uu_gnb", "n2_tap", "n2_amf", "n3_tap", "n3_upf", "sbi_ausf", "sbi_udm"])
    conf = {"run": label, "dossier": dossier, "racine": str(base.RACINE), "config": cfg.s("DOSSIER_CONFIG"),
            "certs": cfg.s("DOSSIER_CERTS"), "ports": ports, "prot": prot.vers_dict(),
            "mcc": cfg.s("MCC"), "mnc": cfg.s("MNC"), "schema": schema or cfg.s("SCHEMA_SUCI"), "aka": cfg.s("AKA"),
            "maci": cfg.i("MACI_OCTETS"), "up_integrite": bool(prot.up_integrite or cfg.b("UP_INTEGRITE")),
            "algos_nuls": cfg.b("ALGOS_NULS"), "taille_morceau": cfg.i("TAILLE_MORCEAU"), "timeout": cfg.i("TIMEOUT_S"),
            "regles": regles or [], "graine": graine, "ue": ue or {}, "gnb": gnb or {}, "core": core or {},
            "donnees": donnees or [], "sortie": os.path.join(str(base.RACINE), cfg.s("DOSSIER_SORTIE"), os.path.basename(dossier_parent), f"{n + 1:02d}"),
            "capture_ecrire": capture_ecrire, "capture_lire": capture_lire}
    chemin_conf = os.path.join(dossier, "conf.json")
    with open(chemin_conf, "w", encoding="utf-8") as f:
        json.dump(conf, f)
    progs = [("faux_gnb" if (p == "gnb" and faux_gnb) else p) for p in PROGRAMMES]
    procs = {}
    env = dict(os.environ, PYTHONPATH=str(base.RACINE), PYTHONIOENCODING="utf-8")
    t0 = time.perf_counter()

    def lancer(nom):
        err = open(os.path.join(dossier, nom + ".err"), "w")
        return subprocess.Popen([sys.executable, "-m", "reseau." + nom, chemin_conf], cwd=str(base.RACINE),
                                stdout=err, stderr=err, env=env)

    def attendre(noms):
        limite = time.time() + 20
        while time.time() < limite and not all(os.path.exists(os.path.join(dossier, f"pret_{a}")) for a in noms):
            time.sleep(0.03)

    nom_pret = lambda p: "amf" if p == "core" else p            # noqa: E731
    fond = [p for p in progs if p not in ("gnb", "faux_gnb")]    # d'abord le reseau cible, puis le gNB
    for p in fond:
        procs[p] = lancer(p)
    attendre([nom_pret(p) for p in fond])
    gnb_nom = "faux_gnb" if faux_gnb else "gnb"
    procs[gnb_nom] = lancer(gnb_nom)
    attendre([gnb_nom])
    t_pret = time.perf_counter()
    procs["ue"] = lancer("ue")
    try:
        procs["ue"].wait(timeout=cfg.i("TIMEOUT_S") * 5 + 10)
    except subprocess.TimeoutExpired:
        procs["ue"].kill()
    time.sleep(0.35)                       # laisse les autres entites finir de journaliser
    open(os.path.join(dossier, "stop"), "w").close()
    for nom, pr in procs.items():
        try:
            pr.wait(timeout=4)
        except subprocess.TimeoutExpired:
            pr.kill()
    try:
        with open(os.path.join(dossier, "ue_bilan.json"), encoding="utf-8") as f:
            bilan = json.load(f)
    except OSError:
        bilan = {"attache": False, "raison": "l'UE n'a pas terminé", "ack": None}
    ev = fusion.lire_tout(dossier)
    ev.append({"ts": time.time() * 1000, "ent": "sim", "n": 0, "run": label, "kind": "mesure",
               "nom": "Durée de l'attachement", "valeur": round((time.perf_counter() - t_pret) * 1000, 1), "unite": "ms"})
    ev.append({"ts": time.time() * 1000, "ent": "sim", "n": 0, "run": label, "kind": "mesure",
               "nom": "Démarrage des programmes", "valeur": round((t_pret - t0) * 1000, 1), "unite": "ms"})
    return Resultat(bilan, ev, dossier)
