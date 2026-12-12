# Conformité : cahier des charges et normes

## Couverture du cahier des charges

| Exigence | Où |
|---|---|
| AES-128/192/256, CBC, CMAC, RSA écrits à la main | `crypto/` (code d'origine conservé dans `originaux/`) |
| Programmes séparés UE, gNB, cœur, canal | `reseau/*.py`, un processus chacun |
| TLS 1.3 gNB ↔ cœur | N2, N3, N12, N13, authentification mutuelle |
| Scénarios S1 à S12 + S0 et bonus S13 | `reseau/scenarios.py`, `tests/test_attaques.py` |
| Indicateurs (partie 10) | `bench/mesures.py` : CPU/mémoire par programme, durée des étapes, coût du SUCI, poignée de main TLS, MAC-I selon la taille, débit, surcoût, taux de détection, rejet selon le BER |
| Tests par niveau | `tests/test_crypto.py` (primitives), `test_normes.py` (vecteurs officiels), `test_protocole.py` (NAS, PDCP, TLS), `test_attaques.py` (scénarios) |
| Tableau de bord | `interface/` |

## Validations contre des références
- AES : vecteurs FIPS-197 ; CMAC : RFC 4493 ; X25519 : RFC 7748 ; MILENAGE : jeu 1 de TS 35.208.
- NIA2 / NEA2 recoupés avec la bibliothèque `cryptography` (AES-CMAC, AES-CTR), si elle est installée.
- Certificats vérifiés par `openssl verify`.

## Écarts assumés
1. **NGAP et RRC ne sont pas codés en ASN.1 PER** : TLV maison avec les vrais noms, codes de procédure et identifiants d'IE.
2. **SBI en HTTP/1.1 + JSON**, pas HTTP/2 comme la norme (TS 29.500).
3. **N2 et N3 protégés par TLS 1.3**, pas IPsec (TS 33.501 §9.4 recommande IPsec/IKEv2).
4. Cadrage NAS et PDCP écrit d'après les spécifications, **sans vecteurs de test 3GPP officiels** pour NIA2/NEA2 (recoupement avec `cryptography` seulement).
5. Ordre MAC puis chiffrement en PDCP (conforme), chiffrement puis MAC en NAS (choix du projet).
6. K_gNB dérivée avec le COUNT NAS montant à 0.
7. UPF minimale : pas de SMF ni de session PDU ; les fichiers sont portés par des trames applicatives dans GTP-U, pas des paquets IP.
8. SUCI RSA PKCS#1 v1.5 par défaut : schéma privé du projet (la norme prévoit ECIES, disponible en option).
9. Un Registration Reject en clair est accepté par l'UE (faiblesse réelle).
10. Les clients SBI n'exigent pas le nom d'hôte du certificat : le pair est identifié par le CN.
11. RSA, AES et la KDF sont écrits d'après l'énoncé, sans protection contre les canaux auxiliaires.
