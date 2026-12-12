# ============================================================================
# protocole/tlv.py - Codage Tag-Longueur-Valeur utilise par RRC et NGAP (version allegee)
#
# Les vraies interfaces RRC et NGAP sont codees en ASN.1 PER (norme TS 38.331 / 38.413) ;
# ce projet garde les NOMS, les IDENTIFIANTS et l'ORDRE des messages de la norme mais code
# les champs en TLV, lisible et sans bibliotheque externe. Voir docs/CONFORMITE.md.
# ============================================================================
import struct


def encoder(champs, taille_tag=1):
    """champs : liste (ou dict) de (tag:int, valeur:bytes) -> octets."""
    out = bytearray()
    items = champs.items() if isinstance(champs, dict) else champs
    for tag, val in items:
        out += tag.to_bytes(taille_tag, "big") + struct.pack(">H", len(val)) + bytes(val)
    return bytes(out)


def decoder(donnees, taille_tag=1):
    """octets -> dict {tag: valeur}. Leve ValueError si le codage est incoherent."""
    res, i = {}, 0
    while i < len(donnees):
        if i + taille_tag + 2 > len(donnees):
            raise ValueError("TLV tronque")
        tag = int.from_bytes(donnees[i:i + taille_tag], "big")
        (n,) = struct.unpack(">H", donnees[i + taille_tag:i + taille_tag + 2])
        i += taille_tag + 2
        if i + n > len(donnees):
            raise ValueError("TLV : longueur depasse le message")
        res[tag] = donnees[i:i + n]
        i += n
    return res
