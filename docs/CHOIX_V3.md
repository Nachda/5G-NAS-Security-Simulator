# Décisions d'intégration — V3

## Base retenue

La V3 conserve l'architecture UE ↔ gNodeB de la V2 : authentification mutuelle RSA-PSS, accord de clé ECDH P-256, dérivation HKDF-SHA-256, clés directionnelles, chiffrement AES-CBC et contrôle AES-CMAC. Le 5G Core, l'UDM et les échanges NAS UE↔Core restent hors du scénario principal.

Le fichier `dashboard/static/js/network3d.js` est la version corrigée du cadrage, fournie après la capture d'écran de la V2. Elle est intégrée à la V3, puis étendue avec des vues caméra ciblées.

## Apports retenus de l'autre projet

- Diffusion d'événements au navigateur par Server-Sent Events (SSE), adaptée au moteur d'événements de notre canal.
- Lecture contrôlable du flux : pause, reprise et pas suivant.
- Inspection des métadonnées de transport du dernier événement.
- Vues caméra globale, UE et gNodeB.
- Inspiration pour une future visualisation plus riche des paquets, des couches et des octets.

## Éléments non importés

Le projet tiers n'est pas copié en bloc. Ses modules de cœur simplifié, son AKA/HMAC alternatif, son provisioning USIM, ses clés privées, ses fichiers `.env`, journaux de simulation, certificats et sa pile réseau ne sont pas intégrés. Cela évite de réintroduire le Core et de mélanger deux architectures d'authentification.

## Limites affichées

- TLS 1.3 n'est pas implémenté dans la V3.
- La pause et le pas-à-pas pilotent la lecture visuelle des événements dans le navigateur ; le thread de simulation continue en arrière-plan.
- Les constructions restent pédagogiques et ne sont pas présentées comme une implémentation certifiée de 5G-AKA, 128-NEA2, 128-NIA2, NAS ou PDCP conformes aux spécifications 3GPP.


## Corrections de cohérence des événements et métriques

- Les événements locaux utilisent une portée explicite « Traitement local · UE » ou « Traitement local · gNodeB » et ne portent pas de taille de transport.
- Les étapes de dérivation des clés sont bilatérales (« UE ↔ gNodeB »), sans flèche unidirectionnelle.
- Les transmissions réelles portent une direction explicite ; le rejeu crée une nouvelle enveloppe envoyée par « Attaquant » au gNodeB.
- Le scénario de modification rejette le paquet altéré, puis transmet un nouveau paquet intact.
- Le compteur de réception accepte les compteurs strictement croissants pour tolérer un paquet perdu ou rejeté, tout en refusant tout compteur déjà consommé.
- La perte réseau est calculée comme paquets abandonnés par le canal / paquets émis. Le taux de rejet de sécurité est calculé comme rejets de sécurité / paquets reçus. Ces deux indicateurs ne sont pas interchangeables.
