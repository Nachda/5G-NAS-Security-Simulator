# ============================================================================
# reseau/journal.py - Journal d'evenements : un fichier JSONL par entite
#
# Chaque programme (UE, canal, gNB, AMF, AUSF, UDM...) ecrit SON fichier ; l'interface les
# fusionne par horodatage (reseau/fusion.py). AUCUN secret n'est journalise : les cles
# n'apparaissent que par une empreinte de 8 caracteres hexadecimaux. Schema : docs/JOURNAL.md
# ============================================================================
import json
import os
import threading
import time


class Journal:
    def __init__(self, fichier, ent, run=""):
        self.ent, self.run = ent, run
        self._n = 0
        self._verrou = threading.Lock()
        os.makedirs(os.path.dirname(str(fichier)) or ".", exist_ok=True)
        self._f = open(fichier, "a", encoding="utf-8", buffering=1)

    def ecrire(self, kind, **champs):
        with self._verrou:
            self._n += 1
            ev = {"ts": round(time.time() * 1000, 2), "ent": self.ent, "n": self._n, "run": self.run,
                  "kind": kind, **champs}
            self._f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        return ev

    def fermer(self):
        try:
            self._f.close()
        except OSError:
            pass


def apercu(donnees, max_octets=48):
    """Apercu d'une donnee claire pour le journal (hex + texte si imprimable)."""
    donnees = bytes(donnees)
    out = {"clair_hex": donnees[:max_octets].hex(), "clair_len": len(donnees)}
    try:
        txt = donnees[:max_octets].decode("utf-8")
        if txt and all(c.isprintable() for c in txt):
            out["clair_txt"] = txt
    except UnicodeDecodeError:
        pass
    return out
