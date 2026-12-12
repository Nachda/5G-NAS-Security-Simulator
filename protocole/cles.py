# ============================================================================
# protocole/cles.py - Hierarchie de cles de la 5G (TS 33.501 figure 6.2.1-1)
#
#   K --(AKA)--> CK||IK --> K_AUSF --> K_SEAF --> K_AMF --+--> K_NASint, K_NASenc
#                                                         +--> K_gNB --> K_RRCint, K_RRCenc,
#                                                                         K_UPenc (K_UPint)
# Les noms et les derivations sont ceux de la norme (crypto/kdf.py). Dans les journaux,
# une cle n'apparait que par son empreinte de 8 caracteres hexadecimaux.
# ============================================================================
from dataclasses import dataclass, field

from crypto import kdf


@dataclass
class ClesNAS:
    k_amf: bytes
    alg_int: int
    alg_enc: int
    k_int: bytes = b""
    k_enc: bytes = b""

    def __post_init__(self):
        self.k_int = kdf.derive_cle_algo(self.k_amf, kdf.ALGO_NAS_INT, self.alg_int)
        self.k_enc = kdf.derive_cle_algo(self.k_amf, kdf.ALGO_NAS_ENC, self.alg_enc)


@dataclass
class ClesAS:
    k_gnb: bytes
    alg_int: int
    alg_enc: int
    k_rrc_int: bytes = b""
    k_rrc_enc: bytes = b""
    k_up_enc: bytes = b""
    k_up_int: bytes = b""

    def __post_init__(self):
        self.k_rrc_int = kdf.derive_cle_algo(self.k_gnb, kdf.ALGO_RRC_INT, self.alg_int)
        self.k_rrc_enc = kdf.derive_cle_algo(self.k_gnb, kdf.ALGO_RRC_ENC, self.alg_enc)
        self.k_up_enc = kdf.derive_cle_algo(self.k_gnb, kdf.ALGO_UP_ENC, self.alg_enc)
        self.k_up_int = kdf.derive_cle_algo(self.k_gnb, kdf.ALGO_UP_INT, self.alg_int)


def descriptif(nom, cle, derive_de="", detail=""):
    """Evenement de journal pour une cle : empreinte seulement."""
    return {"k": "cle", "nom": nom, "emp": kdf.empreinte(cle), "de": derive_de, "detail": detail}
