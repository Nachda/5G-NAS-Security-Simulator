# ============================================================================
# protocole/ngap.py - NGAP sur l'interface N2 gNB <-> AMF (TS 38.413), version allegee
#
# Trame : [longueur(2) | code de procedure(1) | contenu] (voir format.py)
# contenu : type de PDU (0 initiatingMessage, 1 successfulOutcome, 2 unsuccessfulOutcome)
#           puis les IE en TLV (identifiants d'IE de la norme sur 2 octets).
# Codes de procedure et identifiants d'IE : valeurs de TS 38.413.
# ============================================================================
from . import tlv

NG_SETUP, DL_NAS_TRANSPORT, UL_NAS_TRANSPORT = 21, 4, 46
INITIAL_UE_MESSAGE, INITIAL_CONTEXT_SETUP, UE_CONTEXT_RELEASE = 15, 14, 41
ERROR_INDICATION = 9
INITIATING, SUCCESS, FAILURE = 0, 1, 2

NOMS_PROC = {21: "NGSetup", 4: "DownlinkNASTransport", 46: "UplinkNASTransport", 15: "InitialUEMessage",
             14: "InitialContextSetup", 41: "UEContextRelease", 9: "ErrorIndication"}
SUFFIXE = {INITIATING: "Request", SUCCESS: "Response", FAILURE: "Failure"}

IE_AMF_NAME, IE_AMF_UE_ID, IE_CAUSE, IE_RAN_NODE_NAME, IE_NAS_PDU = 1, 10, 15, 82, 38
IE_RAN_UE_ID, IE_RRC_CAUSE, IE_SECURITY_KEY, IE_UE_SEC_CAP, IE_USER_LOC = 85, 90, 94, 119, 121
IE_GLOBAL_RAN_ID, IE_SUPPORTED_TA, IE_GUAMI, IE_PLMN_SUPPORT = 27, 102, 28, 80
NOMS_IE = {1: "AMFName", 10: "AMF-UE-NGAP-ID", 15: "Cause", 82: "RANNodeName", 38: "NAS-PDU",
           85: "RAN-UE-NGAP-ID", 90: "RRCEstablishmentCause", 94: "SecurityKey", 119: "UESecurityCapabilities",
           121: "UserLocationInformation", 27: "GlobalRANNodeID", 102: "SupportedTAList", 28: "GUAMI",
           80: "PLMNSupportList"}


def nom_message(code, pdu_type):
    base = NOMS_PROC.get(code, "NGAP %d" % code)
    if code in (4, 46, 15, 41) and pdu_type == INITIATING:
        return base
    return base + SUFFIXE.get(pdu_type, "")


def encoder(pdu_type, ies):
    return bytes([pdu_type]) + tlv.encoder(ies, 2)


def decoder(contenu):
    if not contenu:
        raise ValueError("NGAP vide")
    return contenu[0], tlv.decoder(contenu[1:], 2)


def entier(v):
    return int.from_bytes(v, "big")


def octets(n, taille=4):
    return n.to_bytes(taille, "big")
