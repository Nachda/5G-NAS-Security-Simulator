# ============================================================================
# protocole/gtpu.py - GTP-U sur l'interface N3 gNB <-> UPF (TS 29.281), en-tete de 8 octets
#   flags(0x30 : version 1, PT=1) | type (0xFF = G-PDU) | longueur (2) | TEID (4) | charge utile
# ============================================================================
import struct

G_PDU = 0xFF


def encapsuler(teid, charge):
    return struct.pack(">BBHI", 0x30, G_PDU, len(charge), teid) + charge


def decapsuler(octets_):
    if len(octets_) < 8 or octets_[0] != 0x30 or octets_[1] != G_PDU:
        raise ValueError("GTP-U invalide")
    _, _, n, teid = struct.unpack(">BBHI", octets_[:8])
    if n != len(octets_) - 8:
        raise ValueError("GTP-U : longueur incoherente")
    return teid, octets_[8:]
