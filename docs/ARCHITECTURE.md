# Architecture

## Programmes

Chaque entité est un processus Python indépendant (`python -m reseau.<nom> conf.json`). Ils ne partagent aucune mémoire : tout passe par des sockets, comme dans un vrai réseau.

| Programme | Rôle | Écoute / se connecte |
|---|---|---|
| `ue` | téléphone : USIM (SUPI, K), SUCI, 5G-AKA côté UE, NAS, RRC, PDCP | se connecte au canal (Uu) |
| `canal` | radio hostile : relaie les trames UE ↔ gNB, espionne et applique des attaques (flip, rejeu, suppression, bruit, remplacement) | écoute côté UE, se connecte au gNB |
| `gnb` / `faux_gnb` | station de base (RRC, PDCP, relais NAS ↔ NGAP, GTP-U) / faux réseau pour S8 | écoute côté radio, se connecte à N2 et N3 via `tap` |
| `tap` | proxy d'écoute sur N2 et N3 (voit des octets TLS, ou du clair si TLS est désactivé) | écoute côté gNB, se connecte à l'AMF / l'UPF |
| `core` | AMF (NGAP, NAS, SBI client vers l'AUSF) et UPF (GTP-U) | écoute N2 et N3 |
| `ausf` | authentification : vérifie RES\*, dérive K_AUSF et K_SEAF | serveur SBI (N12), client de l'UDM |
| `udm` | base d'abonnés, SIDF (désanonymisation du SUCI), vecteurs d'authentification, resynchronisation | serveur SBI (N13) |
| `sim` (orchestrateur) | `reseau/lancement.py` : démarre tout dans l'ordre, attend la fin de l'UE, arrête, fusionne les journaux | |

## Démarrage d'un attachement

1. L'orchestrateur alloue des ports libres et écrit `conf.json` dans `journal/<exécution>/<NN>/`.
2. Il lance d'abord le côté réseau (`udm`, `ausf`, `core`, `tap`, `canal`) ; chaque programme crée le fichier `pret_<nom>` **après** avoir ouvert son port d'écoute.
3. Il lance le gNB (qui établit N2 en TLS 1.3 mutuel : NGSetup), puis l'UE (qui lance l'attachement).
4. À la fin du bilan de l'UE, il crée le fichier `stop` : chaque programme se ferme et écrit ses mesures CPU/mémoire.

## Journal et interface

Chaque programme écrit un fichier JSONL (`docs/JOURNAL.md`). `reseau/fusion.py` les fusionne par horodatage ; le serveur web (`interface/serveur_ui.py`) pousse le flux en SSE. Le navigateur ne fait aucun calcul cryptographique : il met en scène ce que les programmes ont écrit. Aucun secret n'est journalisé, seulement des empreintes de 8 caractères hexadécimaux.

Le serveur de l'interface est lui-même servi en HTTPS (TLS 1.3, certificat signé par la PKI du projet).

## PKI

`python lancer.py setup` crée une autorité (clé RSA 2048 bits) et les certificats X.509 du gNB, de l'AMF, de l'AUSF, de l'UDM et de l'interface, générés et signés par le code `crypto/x509.py` (DER écrit à la main, signature RSA PKCS#1 v1.5 SHA-256). Les tests vérifient ces certificats avec `openssl verify`. Les liens N2, N3, N12 et N13 utilisent l'authentification TLS mutuelle : chaque pair présente un certificat et le CN identifie l'entité.

## Provisionnement

- `config/usim.json` : SUPI, K, OPc, SQN de l'UE.
- `config/udm.json` : base des abonnés (K, OPc, SQN) et clés du réseau pour le SUCI (RSA, ECIES A et B).
- `donnees/` : texte et image d'essai envoyés par l'UE.

`python lancer.py reset` remet les SQN à zéro.
