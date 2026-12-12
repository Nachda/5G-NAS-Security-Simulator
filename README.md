# Sécurité 5G de bout en bout : UE, gNodeB et cœur de réseau

Simulateur de la sécurité 5G où **chaque entité est un programme séparé** (UE, canal radio, gNodeB, AMF/UPF, AUSF, UDM) et où la cryptographie est **écrite à la main, sans bibliothèque** : AES-128/192/256, AES-CBC, AES-CTR, AES-CMAC, RSA, MILENAGE, X25519, P-256, ECIES, certificats X.509 et KDF 3GPP. Seuls SHA-256 / HMAC (modules `hashlib` et `hmac` de la bibliothèque standard) et TLS 1.3 (module `ssl`) ne sont pas réécrits.

Projet de validation du module Cryptographie (ENSA Tétouan, GSTR). Il suit les procédures réelles du 3GPP (TS 33.501, 33.220, 35.206, 24.501, 38.331, 38.323, 29.500) autant qu'un projet pédagogique le permet ; les écarts sont listés honnêtement dans [`docs/CONFORMITE.md`](docs/CONFORMITE.md).

## Ce que le projet montre

```
 UE ──Uu (radio, RRC + PDCP NIA2/NEA2)──▶ canal ──▶ gNB ──N2 (NGAP, TLS 1.3)──▶ AMF ──N12 (HTTP/JSON, TLS 1.3)──▶ AUSF ──N13──▶ UDM
                  attaquant ici                    └────N3 (GTP-U, TLS 1.3)──▶ UPF            point d'écoute N2/N3 ▲
```

| Couche | Protection réelle mise en œuvre |
|---|---|
| Identité | **SUCI** : RSA PKCS#1 v1.5 (schéma du projet) ou ECIES profils A (X25519) et B (P-256), désanonymisé par la SIDF dans l'UDM |
| Authentification | **5G-AKA** avec MILENAGE (validé sur TS 35.208), AUTN, RES\*, HXRES\*, resynchronisation AUTS |
| Clés | Hiérarchie TS 33.501 : K → CK‖IK → K_AUSF → K_SEAF → K_AMF → K_NASint/enc ; K_gNB → K_RRCint/enc, K_UPenc (KDF TS 33.220, HMAC-SHA-256) |
| NAS (UE ↔ AMF) | 128-NIA2 (AES-CMAC) + 128-NEA2 (AES-CTR), COUNT, fenêtre anti-rejeu |
| Radio (UE ↔ gNB) | PDCP : MAC-I puis chiffrement, SN 12 bits, COUNT ; intégrité du plan usager optionnelle |
| N2, N3 (gNB ↔ cœur) | TLS 1.3 **mutuel** (certificats signés par une PKI du projet) ; TLS 1.2 refusé |
| N12, N13 (cœur) | HTTP/1.1 + JSON sur TLS 1.3 mutuel |

Un tableau de bord 3D (navigateur) rejoue le journal d'événements : on voit chaque message voyager, ce que lit un espion, les clés dérivées de chaque côté et les rejets.

## Démarrage rapide

```bash
pip install -r requirements.txt
python lancer.py setup      # PKI, clés, USIM, données d'essai (une seule fois)
python lancer.py ui         # tableau de bord : https://127.0.0.1:8443/
```

Le navigateur affiche un avertissement de certificat (PKI du projet) : acceptez-le. Python 3.10+.

Autres commandes :

```bash
python lancer.py demo S3    # un scénario en console
python lancer.py tests      # tests automatisés
python lancer.py bench      # mesures de performance (CSV + graphiques dans bench/resultats/)
python lancer.py reset      # remet les numéros de séquence (SQN) à zéro
```

### Lancer chaque entité dans son propre terminal

Chaque programme lit un fichier de configuration (`conf.json`) et tourne indépendamment. Le plus simple : lancer un scénario (`python lancer.py demo S0`) puis réutiliser le dossier `journal/demo_S0/01/conf.json` :

```bash
python -m reseau.udm  journal/demo_S0/01/conf.json
python -m reseau.ausf journal/demo_S0/01/conf.json
python -m reseau.core journal/demo_S0/01/conf.json   # AMF + UPF
python -m reseau.tap  journal/demo_S0/01/conf.json   # point d'écoute N2/N3
python -m reseau.gnb  journal/demo_S0/01/conf.json
python -m reseau.canal journal/demo_S0/01/conf.json  # radio
python -m reseau.ue   journal/demo_S0/01/conf.json   # en dernier
```

Les ports et les fichiers `pret_<entité>` sont décrits dans [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Scénarios

| | Scénario | Attaquant | Protection testée | Résultat attendu |
|---|---|---|---|---|
| S0 | Attachement normal | aucun | toutes | attachement réussi, fichiers identiques |
| S1 | IMSI catcher | espion passif | SUCI | SUPI lisible en clair, illisible avec SUCI, différent à chaque envoi |
| S2 | Écoute N2/N3 | espion passif | TLS 1.3 | sans TLS tout est lisible (dont K_gNB) ; avec TLS rien |
| S3 | gNB malveillant modifie le NAS | gNB compromis | NIA2 sur le NAS | MAC-I invalide, rejet par l'AMF |
| S4 | Modification d'un RRC | actif | NIA2 (PDCP) | rejet par le gNB |
| S5 | Rejeu d'un message | actif | COUNT | copie rejetée |
| S6 | Rejeu d'un ancien Authentication Request | actif | SQN | rejet par l'UE |
| S7 | Rétrogradation d'algorithme | actif | capacités rappelées dans le SMC | l'UE détecte et abandonne |
| S8 | Faux gNB / faux réseau | faux réseau | MAC-A (AKA mutuelle) | rejet par l'UE |
| S9 | UE usurpée sans K | faux téléphone | RES\* | rejet par le cœur |
| S10 | Erreurs binaires | bruit | NIA2 | rejet suivant 1 − (1 − p)^(8n) |
| S11 | Cœur en TLS 1.2 seulement | réseau mal configuré | version minimale TLS 1.3 | connexion refusée |
| S12 | SUCI mal formé | actif | réponse d'erreur uniforme | réponses identiques octet pour octet |
| S13 | Malléabilité de CTR (bonus) | actif | intégrité du plan usager | modification invisible sans intégrité, rejetée avec |

Dans le tableau de bord, chaque scénario avec une protection propose un interrupteur : en la désactivant, l'attaque réussit, ce qui montre à quoi sert la protection.

## Arborescence

```
crypto/      AES, CMAC, NIA2/NEA2, RSA, KDF 3GPP, MILENAGE, X25519, P-256, ECIES, X.509 (écrits à la main)
protocole/   SUCI, 5G-AKA, hiérarchie de clés, NAS, PDCP, RRC, NGAP, GTP-U, COUNT
reseau/      un module par programme (ue, canal, gnb, tap, core, ausf, udm), journal, PKI, orchestration, scénarios
interface/   serveur HTTPS (TLS 1.3) + tableau de bord 3D (Three.js)
bench/       mesures de performance et de sécurité (CSV + graphiques)
tests/       tests unitaires, protocole, normes, attaques
docs/        architecture, protocoles, sécurité, conformité, format du journal
originaux/   fichiers de départ fournis pour le module
```

## Tests

`python lancer.py tests` exécute : vecteurs officiels (AES FIPS-197, CMAC RFC 4493, MILENAGE TS 35.208, X25519 RFC 7748), recoupement NIA2/NEA2 avec la bibliothèque `cryptography` (facultatif), tests de protocole (NAS, PDCP, TLS 1.3 mutuel, certificats vérifiés avec `openssl`), puis les 14 scénarios avec et sans protection.

## Avertissement

Projet pédagogique : ne pas l'utiliser pour protéger de vraies données. Le code cryptographique écrit à la main n'est pas résistant aux attaques par canaux auxiliaires (temps d'exécution), et plusieurs écarts à la norme sont assumés (voir `docs/CONFORMITE.md`).

Licence MIT.
