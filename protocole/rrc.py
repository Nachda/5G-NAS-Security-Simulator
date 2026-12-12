# ============================================================================
# protocole/rrc.py - Messages RRC (TS 38.331), noms reels, champs codes en TLV
#
# SRB0 (sans PDCP, sans securite) : RRCSetupRequest, RRCSetup
# SRB1 (PDCP)                     : tous les autres ; le NAS y voyage dans
#   dedicatedNAS-Message (RRCSetupComplete, ULInformationTransfer, DLInformationTransfer)
#   ou dans dedicatedNAS-MessageList (RRCReconfiguration).
# ============================================================================
from . import tlv

SETUP_REQUEST, SETUP, SETUP_COMPLETE = 1, 2, 3
SECURITY_MODE_COMMAND, SECURITY_MODE_COMPLETE = 4, 5
RECONFIGURATION, RECONFIGURATION_COMPLETE = 6, 7
DL_INFO_TRANSFER, UL_INFO_TRANSFER = 8, 9
MEASUREMENT_REPORT, RELEASE = 10, 11

NOMS = {1: "RRCSetupRequest", 2: "RRCSetup", 3: "RRCSetupComplete", 4: "SecurityModeCommand",
        5: "SecurityModeComplete", 6: "RRCReconfiguration", 7: "RRCReconfigurationComplete",
        8: "DLInformationTransfer", 9: "ULInformationTransfer", 10: "MeasurementReport", 11: "RRCRelease"}

# etiquettes des champs
UE_IDENTITY, CAUSE, TRANSACTION, SRB1_CFG, PLMN, NAS, CIPHER, INTEGRITY, MEAS, MEAS_CFG, DRB_ADD = range(1, 12)
NOMS_CHAMPS = {UE_IDENTITY: "ue-Identity", CAUSE: "establishmentCause", TRANSACTION: "rrc-TransactionIdentifier",
               SRB1_CFG: "srb-ToAddModList", PLMN: "selectedPLMN-Identity", NAS: "dedicatedNAS-Message",
               CIPHER: "cipheringAlgorithm", INTEGRITY: "integrityProtAlgorithm", MEAS: "measResults",
               MEAS_CFG: "measConfig", DRB_ADD: "drb-ToAddModList"}
CAUSE_MO_SIGNALLING = 3


def construire(type_, **kw):
    ch = []
    for nom, tag in (("ue_identity", UE_IDENTITY), ("cause", CAUSE), ("transaction", TRANSACTION),
                     ("srb1", SRB1_CFG), ("plmn", PLMN), ("nas", NAS), ("cipher", CIPHER),
                     ("integrity", INTEGRITY), ("meas", MEAS), ("meas_cfg", MEAS_CFG), ("drb", DRB_ADD)):
        if nom in kw:
            v = kw[nom]
            ch.append((tag, bytes([v]) if isinstance(v, int) else bytes(v)))
    return bytes([type_]) + tlv.encoder(ch)


def analyser(donnees):
    """-> (type, {nom_champ: valeur}). Leve ValueError."""
    if not donnees or donnees[0] not in NOMS:
        raise ValueError("RRC : type inconnu")
    return donnees[0], tlv.decoder(donnees[1:])


def champ_int(champs, tag, defaut=None):
    return champs[tag][0] if tag in champs and champs[tag] else defaut
