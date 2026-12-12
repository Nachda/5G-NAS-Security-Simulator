#!/usr/bin/env python3
# ============================================================================
# lancer.py - Point d'entree unique
#   python lancer.py setup          PKI, cles, USIM, donnees d'essai
#   python lancer.py ui             interface web 3D (ouvre le navigateur)
#   python lancer.py demo [ID]      un scenario en console (S0, S1 ... S13)
#   python lancer.py tests          tests automatises
#   python lancer.py bench          mesures de performance (CSV + graphiques dans bench/resultats)
#   python lancer.py reset          remet les numeros de sequence (SQN) a zero
#   python -m reseau.<entite> conf.json   lancer UNE entite dans son terminal (voir README)
# ============================================================================
import os
import sys
import unittest
import webbrowser

import config
from reseau import provisioning

RACINE = os.path.dirname(os.path.abspath(__file__))


def main(argv):
    os.chdir(RACINE)
    cmd = argv[1] if len(argv) > 1 else "ui"
    cfg = config.charger()
    if cmd == "setup":
        provisioning.preparer(cfg)
        print("[setup] Terminé.")
    elif cmd == "ui":
        provisioning.preparer(cfg)
        from interface import serveur_ui
        srv, url = serveur_ui.demarrer(cfg, bloquant=False)
        try:
            webbrowser.open(url)
        except Exception:
            pass
        print("Ctrl+C pour arrêter.")
        try:
            import time
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    elif cmd == "demo":
        provisioning.preparer(cfg)
        import shutil
        import time
        from reseau import fusion, scenarios
        sid = argv[2].upper() if len(argv) > 2 else "S0"
        d = cfg.chemin("DOSSIER_JOURNAL") / ("demo_" + sid)
        shutil.rmtree(d, ignore_errors=True)
        b = scenarios.executer(sid, cfg, str(d), {})
        for e in fusion.lire_tout(str(d)):
            if e["kind"] in ("tx", "rx", "wire", "info", "espion", "etape", "tls"):
                nom = e.get("nom") or e.get("texte") or ""
                print(f"{e['kind']:<6}{e['ent']:<9}{e.get('liaison') or '':<4}{str(nom)[:46]:<48}{e.get('verdict') or ''} {e.get('raison') or ''}")
        print("\nATTENDU :", b["attendu"], "\nOBSERVÉ :", b["observe"], "\nCONFORME:", b["conforme"])
    elif cmd == "tests":
        suite = unittest.defaultTestLoader.discover("tests", top_level_dir=".")
        sys.exit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)
    elif cmd == "bench":
        provisioning.preparer(cfg)
        from bench import mesures
        mesures.main(cfg)
    elif cmd == "reset":
        provisioning.reinitialiser_sqn(cfg)
        print("SQN remis à zéro.")
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv)
