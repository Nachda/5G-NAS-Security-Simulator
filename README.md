# 5G-NAS-Security-Simulator

Simulateur de la sécurité d'un réseau 5G, de bout en bout : un téléphone (UE), une station de base (gNodeB) et un cœur de réseau (AMF, AUSF, UDM, UPF). Chaque élément est un **programme séparé**, et la cryptographie est **écrite à la main, sans bibliothèque**.

## Présentation du projet

Projet technique GSTR3 (5ᵉ année), « Génie des Systèmes de Télécommunications et Réseaux », ENSA Tétouan, 2026-2027.
Encadré par Pr. Samir El Adib.

Le projet reproduit ce qui protège réellement une connexion 5G : l'abonné cache son identité, le téléphone et le réseau s'authentifient mutuellement, des clés sont dérivées pour chaque usage, et chaque lien est protégé. Il suit les procédures du 3GPP (TS 33.501, 33.220, 35.206, 24.501, 38.331, 38.323, 29.500) autant qu'un simulateur le permet ; les écarts assumés sont listés dans [`docs/CONFORMITE.md`](docs/CONFORMITE.md).

Le cahier des charges complet est dans [`docs/`](docs/Cahier_des_charges_5G-NAS-Security-Simulator.pdf).

## Ce que le projet montre

Un téléphone qui se connecte à un réseau mobile échange des messages avec plusieurs équipements, sur plusieurs liens. Chaque lien a sa propre protection :

![Entités du projet et protections de chaque lien](docs/architecture.png)

| Lien | Entre | Protocole | Protection |
|---|---|---|---|
| Uu (radio) | téléphone et station de base | RRC et PDCP | intégrité (128-NIA2) et chiffrement (128-NEA2) |
| N1 (logique) | téléphone et AMF | NAS, qui traverse la station de base | protection de bout en bout : la station de base ne peut ni lire ni modifier le NAS |
| N2 | station de base et AMF | NGAP | TLS 1.3 avec certificats des deux côtés |
| N3 | station de base et UPF | GTP-U (données) | TLS 1.3 mutuel |
| N12, N13 | AMF, AUSF, UDM | HTTP et JSON | TLS 1.3 mutuel |

Le déroulement d'une connexion (« attachement »), avec ce qui protège chaque étape :

| Étape | Ce qui se passe | Mécanisme |
|---|---|---|
| Identité | Le téléphone envoie son identité chiffrée avec la clé publique du réseau, pour qu'un espion sur la radio ne la voie pas | SUCI (RSA ou ECIES) |
| Authentification | Le réseau et le téléphone prouvent chacun qu'ils connaissent la clé secrète K, sans jamais l'envoyer | 5G-AKA avec MILENAGE |
| Clés | Les deux côtés calculent les mêmes clés, une par usage (NAS, radio, données) | dérivation 3GPP (HMAC-SHA-256) |
| Signalisation | Les messages sont chiffrés et signés, avec un compteur contre le rejeu | NAS et PDCP, NIA2 et NEA2 |
| Transport | Les liens entre équipements sont chiffrés et authentifiés | TLS 1.3 mutuel |

Les clés dérivées de K, et qui les connaît :

![Hiérarchie des clés](docs/hierarchie_cles.png)

Treize scénarios d'attaque (écoute, modification, rejeu, faux réseau, etc.) montrent à quoi sert chaque protection : dans le tableau de bord, on peut la désactiver et voir l'attaque réussir. Voir la section Scénarios.

## Démarrage rapide

```bash
pip install -r requirements.txt
python lancer.py setup      # PKI, clés, USIM, données d'essai (une seule fois)
python lancer.py ui         # tableau de bord : https://127.0.0.1:8443/
```

Le navigateur affiche un avertissement de certificat (PKI du projet) : acceptez-le. Python 3.10 ou plus.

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
