# ============================================================================
# protocole/verif.py - Interrupteurs de protection et comparaisons sures
#
# Chaque protection peut etre desactivee pour montrer ce qu'elle empeche (scenarios S1-S13).
# En fonctionnement normal tout est actif.
# ============================================================================
import hmac
from dataclasses import dataclass, fields


@dataclass
class Protections:
    suci: bool = True          # identite chiffree (sinon schema nul : SUPI en clair)
    aka_check: bool = True     # l'UE verifie MAC_A de l'AUTN (authentification du reseau)
    sqn_check: bool = True     # l'UE verifie la fraicheur du SQN
    mac_check: bool = True     # verification des MAC-I (NAS et PDCP)
    count_check: bool = True   # controle anti-rejeu du COUNT
    caps_check: bool = True    # l'UE compare les capacites repetees du Security Mode Command
    n2_tls: bool = True        # TLS 1.3 sur l'interface N2 (gNB <-> AMF)
    up_integrite: bool = False # integrite du plan usager (option de la norme, desactivee par defaut)

    @classmethod
    def depuis_dict(cls, d):
        noms = {f.name for f in fields(cls)}
        return cls(**{k: bool(v) for k, v in (d or {}).items() if k in noms})

    def vers_dict(self):
        return {f.name: getattr(self, f.name) for f in fields(self)}


def egal_cst(a, b):
    """Comparaison en temps constant (menace T11)."""
    return hmac.compare_digest(bytes(a), bytes(b))
