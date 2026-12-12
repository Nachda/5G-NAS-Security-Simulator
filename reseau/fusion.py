# ============================================================================
# reseau/fusion.py - Fusion des journaux des entites en un seul flux ordonne par horodatage
# Les programmes tournent en parallele : un evenement ecrit plus tard peut porter un
# horodatage plus ancien. On retient donc les evenements recents (`delai` s) avant de les rendre.
# ============================================================================
import glob
import json
import os
import time


class Fusion:
    def __init__(self, dossier, delai=0.25):
        self.dossier, self.delai = dossier, delai
        self._pos = {}          # fichier -> offset lu
        self._tampon = []

    def _lire(self):
        for f in glob.glob(os.path.join(self.dossier, "**", "*.jsonl"), recursive=True):
            pos = self._pos.get(f, 0)
            with open(f, "rb") as fh:
                fh.seek(pos)
                data = fh.read()
            fin = data.rfind(b"\n")
            if fin < 0:
                continue
            self._pos[f] = pos + fin + 1
            for ligne in data[:fin].split(b"\n"):
                if ligne.strip():
                    try:
                        self._tampon.append(json.loads(ligne))
                    except ValueError:
                        pass

    def _cle(self, e):
        return (e["ts"], e["ent"], e["n"])

    def nouveaux(self, tout=False):
        """Evenements prets, tries. tout=True : vide le tampon (fin de scenario)."""
        self._lire()
        limite = time.time() * 1000 - self.delai * 1000
        self._tampon.sort(key=self._cle)
        if tout:
            pret, self._tampon = self._tampon, []
        else:
            k = 0
            while k < len(self._tampon) and self._tampon[k]["ts"] <= limite:
                k += 1
            pret, self._tampon = self._tampon[:k], self._tampon[k:]
        return pret


def lire_tout(dossier):
    f = Fusion(dossier, 0)
    return f.nouveaux(tout=True)
