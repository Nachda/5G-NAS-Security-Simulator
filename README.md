# 5G NAS Security Simulator (Preliminary Version)

## 📌 À propos du projet
Ce projet est un simulateur pédagogique de sécurité pour les réseaux mobiles 5G. Il a pour objectif de reproduire, sur une machine locale, la chaîne de protection de la signalisation entre un Équipement Utilisateur (UE), une station de base (gNodeB) et, à terme, le cœur de réseau (Core Network).

Ce projet est développé dans le cadre du module de Cryptographie de 4ème année (GSTR - Télécommunications, Réseaux, Data Science) à l'ENSA Tétouan.

> ⚠️ **Statut actuel : Version préliminaire (Work in Progress)**
> La version actuellement disponible sur ce dépôt implémente **uniquement la communication sécurisée entre l'UE et le gNodeB**. 
> La version complète (intégrant le cœur de réseau, le chiffrement de l'identité SUCI et TLS 1.3) est en cours de finalisation et sera publiée prochainement.

## 🎯 Objectifs et Fonctionnalités

### Ce qui est déjà implémenté (Version actuelle)
- Algorithmes cryptographiques écrits "from scratch" (sans bibliothèques externes) : AES (128/192/256), AES-CTR, AES-CMAC et RSA.
- Communication sécurisée basique entre l'UE et le gNodeB via des sockets TCP locaux.
- Validation des algorithmes sur les vecteurs de test officiels (FIPS 197, RFC 4493).

### Ce qui arrive dans la prochaine version (Conforme au Cahier des Charges)
- **Cœur de réseau** : Intégration des entités AMF, AUSF et UDM (en Python).
- **Identité protégée** : Implémentation du SUCI (Subscription Concealed Identifier) via RSA.
- **Authentification** : AKA simplifiée basée sur HMAC-SHA-256.
- **Hiérarchie de clés** : Dérivation de K_AMF, K_NASint, K_NASenc, K_gNB, etc.
- **Sécurité de bout en bout** : 128-NIA2 (intégrité, AES-CMAC) et 128-NEA2 (confidentialité, AES-CTR) avec gestion de COUNT, BEARER et DIRECTION.
- **Transport** : Protection du lien gNodeB - Cœur par TLS 1.3.
- **Résilience** : Simulations d'attaques (IMSI catcher, rejeu, modification, downgrade d'algorithme).

## 🏗️ Architecture
- `network/` : Gestion des sockets et des communications entre les entités.
- `crypto/` : Implémentations pures de AES, RSA, CMAC et CTR.
- `attacks/` : Scripts pour simuler les attaques réseau.
- `tests/` : Tests unitaires et validation sur vecteurs.
- `dashboard/` : (À venir) Interface web locale de visualisation.

## 📚 Documentation
Le cadrage complet, les choix techniques et le rapport de conception sont disponibles dans le fichier `[Cahier des charges et rapport de conception.pdf](./Cahier%20des%20charges%20et%20rapport%20de%20conception.pdf)`.

## 🚀 Installation et Utilisation
```bash
# Cloner le dépôt
git clone https://github.com/VOTRE_NOM_UTILISATEUR/5g-nas-security-simulator.git
cd 5g-nas-security-simulator

# Créer un environnement virtuel
python -m venv .venv
source .venv/bin/activate  # Sur Windows : .venv\Scripts\activate

# Installer les dépendances
pip install -r requirements.txt

# Lancer les tests (exemple)
pytest tests/
