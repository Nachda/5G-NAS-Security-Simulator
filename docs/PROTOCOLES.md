# Protocoles mis en œuvre

## Identité : SUCI (TS 33.501 annexe C, TS 23.003)
Format : type | MCC-MNC | routage | schéma | id de clé | sortie. Schémas : 0 nul, 1 ECIES profil A (X25519), 2 ECIES profil B (P-256), **12 RSA PKCS#1 v1.5** (schéma privé du projet, par défaut). RSA : bourrage aléatoire, donc deux SUCI du même abonné diffèrent. Un SUCI invalide ou un abonné inconnu produisent la même réponse (Registration Reject cause 3, octets `7e004403`).

## 5G-AKA (TS 33.501 §6.1.3.2)
1. UE → AMF : Registration Request (SUCI, capacités de sécurité).
2. AMF → AUSF (N12) → UDM (N13) : l'UDM désanonymise, choisit le SQN et calcule MILENAGE (f1…f5) : RAND, XRES, CK, IK, AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC-A.
3. L'AUSF calcule XRES\* et K_AUSF ; l'AMF reçoit RAND, AUTN, HXRES\*.
4. UE : vérifie MAC-A, puis SQN ; répond RES\*. Échec MAC : cause 20. SQN trop ancien : cause 21 avec AUTS (resynchronisation, MAC-S vérifié par l'UDM).
5. AMF : vérifie HRES\* = HXRES\* ; l'AUSF vérifie RES\* = XRES\*.

Option `AKA=simple` pour les formules simplifiées du cahier des charges.

## Dérivation de clés (TS 33.220 B.2.0, HMAC-SHA-256)
`K_AUSF` (CK‖IK) → `K_SEAF` → `K_AMF` (SUPI, ABBA 0000) → `K_NASint`, `K_NASenc` ; `K_gNB` (K_AMF, COUNT NAS montant, accès 3GPP) → `K_RRCint`, `K_RRCenc`, `K_UPenc` (et `K_UPint`, utilisée seulement si l'intégrité du plan usager est activée).

## NAS (TS 24.501)
En-tête : discriminateur 0x7E, type de sécurité (0 clair, 1 intégrité, 2 intégrité + chiffrement, 3 et 4 contexte neuf), MAC (4 octets), numéro de séquence (1 octet), message. COUNT = HFN 16 bits ‖ SN 8 bits, BEARER 1. Chiffrement 128-NEA2 puis MAC 128-NIA2 sur le message chiffré. Le Security Mode Command répète les capacités de l'UE (anti-rétrogradation).

## RRC et PDCP (TS 38.331, 38.323)
RRCSetupRequest/Setup/SetupComplete, Information Transfer (porteur du NAS), SecurityModeCommand/Complete, Reconfiguration, Measurement Report, Release. PDCP : en-tête 2 octets (SN 12 bits), MAC-I 4 octets calculé sur en-tête + données, puis chiffrement de (données ‖ MAC-I). SRB avant la sécurité AS : MAC-I à zéro. DRB : intégrité optionnelle (désactivée par défaut ; voir S13).

## NGAP (N2), GTP-U (N3), SBI (N12/N13)
NGAP : codes de procédure et identifiants d'IE réels (NGSetup, InitialUEMessage, Downlink/UplinkNASTransport, InitialContextSetup avec K_gNB, ErrorIndication), codage TLV. GTP-U : en-tête 8 octets, TEID montant 0x101 et descendant 0x201. SBI : HTTP/1.1 + JSON (`Nausf_UEAuthentication`, `Nudm_UEAuthentication`). Les trois sont portés par **TLS 1.3 mutuel** (voir `docs/CONFORMITE.md` pour IPsec).
