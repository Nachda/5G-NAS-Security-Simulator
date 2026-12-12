# Modèle de menaces

| Attaquant | Capacités | Où |
|---|---|---|
| A1 espion passif | lit tous les octets d'un lien | radio Uu, points d'écoute N2/N3 |
| A2 attaquant actif | lit, modifie, rejoue, supprime, injecte, imite un réseau ou un téléphone, sans connaître aucune clé | radio |
| A3 gNB compromis | contrôle total du gNB, connaît K_gNB et ses dérivées, pas K_AMF | gNB |

| Menace | Protection | Scénario |
|---|---|---|
| T1 identification de l'abonné (IMSI catcher) | SUCI (RSA / ECIES) | S1 |
| T2 écoute du lien gNB-cœur | TLS 1.3 mutuel sur N2 et N3 | S2 |
| T3 modification du NAS par le gNB | 128-NIA2 avec K_NASint inconnue du gNB | S3 |
| T4 modification radio | MAC-I PDCP | S4 |
| T5 rejeu radio | COUNT strictement croissant | S5 |
| T6 rejeu d'un défi d'authentification | SQN, AUTS | S6 |
| T7 rétrogradation d'algorithme | capacités répétées dans le SMC, protégé par MAC-I | S7 |
| T8 faux réseau | MAC-A dans l'AUTN | S8 |
| T9 faux téléphone | RES\* | S9 |
| T10 erreurs de transmission | MAC-I : les trames corrompues sont rejetées | S10 |
| T11 cœur ou gNB mal configuré (TLS ancien) | version minimale TLS 1.3 | S11 |
| T12 oracle d'erreur sur le SUCI | réponse uniforme | S12 |
| T13 malléabilité de CTR sans intégrité | intégrité du plan usager (optionnelle) | S13 |

Choses non couvertes : déni de service, canaux auxiliaires (temps de calcul), compromission de l'AMF ou de l'UDM, gestion des abonnements multiples, mobilité (handover). Un Registration Reject non protégé est accepté par l'UE (faiblesse réelle de la norme, utilisée pour le déni de service par faux réseau).
