# Format du journal d'événements

Chaque programme écrit un fichier JSONL (`journal/<run>/<NN>/<entité>.jsonl`, un dossier `NN` par attachement) ;
`reseau/fusion.py` les fusionne par horodatage. L'interface web **ne lit que ce flux** (SSE `/api/stream`),
elle ne contient aucune cryptographie. Aucun secret n'est journalisé : une clé n'apparaît que par une empreinte
de 8 caractères hexadécimaux.

Champs communs : `ts` (ms, epoch), `ent`, `n` (numéro dans l'entité), `run` (libellé de l'attachement), `kind`.

| `ent` | rôle | | `ent` | rôle |
|---|---|---|---|---|
| `ue` | téléphone | | `amf` | AMF (N2, NAS, appelle l'AUSF) |
| `canal` | radio hostile (espion + attaques) | | `ausf`, `udm` | fonctions SBI |
| `gnb` / `faux_gnb` | station de base / faux réseau (S8) | | `upf` | plan usager (N3) |
| `tap` | espion sur le lien gNB–cœur (N2, N3) | | `sim` | orchestrateur (scénario, bilan) |

## Liaisons (`liaison`)
`Uu` radio UE–gNB · `N2` gNB–AMF (NGAP) · `N3` gNB–UPF (GTP-U) · `N12` AMF–AUSF · `N13` AUSF–UDM.

## Types d'événements (`kind`)
- **tx** émission : `liaison, nom, sens` (`UL`/`DL` sur Uu ; `gnb->amf`, `amf->gnb`, `gnb->upf`, `upf->gnb`), `pile` (liste de couches, ex. `["RRC","PDCP"]`, `["NGAP","TLS 1.3"]`), `taille`, `h` (empreinte de la trame : relie émission / canal / réception), `pdu_hex`, `info` (protection : `integrite, chiffrement, nia, nea, count, bearer, mac, champs:[[nom, octets]…], dur_mac_ms, dur_enc_ms`), `interne` (message NAS transporté : `{couche, nom, info}`), `clair_hex/clair_txt/clair_len`, `origine:"attaquant"` pour le faux gNB.
- **rx** réception : `liaison, nom, verdict` (`ok` | `rejet` | `relai`), `raison`, `note`, `h`, `mac_recu, mac_calc, count, dernier_count, dur_mac_ms, dur_enc_ms`, `interne:true` si le message est un NAS lu à l'intérieur d'une trame déjà annoncée (pas de `h`).
- **wire** passage sur un lien surveillé. `ent:"canal"` (Uu) : `sens, lcid, rang, h_in, taille, wire_hex, actions:[{type, detail}], sorties:[{h, hex, copie}]` (`sorties` vide = trame supprimée ; `h` de sortie différent de `h_in` = modifiée ; plusieurs sorties = rejeu). `ent:"tap"` (N2/N3) : `liaison, sens, octets, wire_hex, tls, lisible`.
- **espion** ce qu'un espion lit : `liaison, texte, lisible, ident_hex` (+ `k_gnb_emp` si K_gNB lue sur N2).
- **tls** poignée de main TLS : `liaison` (N2/N3), `ok`, `version`, `suite`, `pair`, `duree_ms`, `raison` si refus.
- **sbi** requête/réponse HTTP/1.1+JSON sur TLS 1.3 mutuel : `sens` (`req`/`rep`), `liaison` (N12/N13), `de`, `vers`, `methode, chemin, statut, corps`, `tls`.
- **etape** `n` (1 à 14), `nom` : 1 connexion radio, 2 demande d'enregistrement, 3 SUCI déchiffré, 4 vecteur d'authentification, 5 défi envoyé, 6 l'UE vérifie, 7 réponse de l'UE, 8 réponse confirmée, 9 mode sécurisé NAS, 10 K_gNB remise, 11 mode sécurisé radio, 12 reconfiguration, 13 enregistrement accepté, 14 données.
- **cle** `nom, fp, de, note` (empreinte seulement).
- **info** `niveau` (`ok`/`ko`/`attaque`), `texte`.
- **mesure** `nom, valeur, unite`.
- **fichier** `role` (`envoi`/`reception`), `nom, taille, sha256, chunks, complet, manquants, texte`.
- **proc** `cpu_s, rss_mo, duree_s` (par processus, à l'arrêt).
- **sim** : `scenario` (`id, titre, desactive, protections`), `fin` (`bilan:{id, titre, attendu, observe, conforme, sans_protection}`), puis `{"kind":"termine"}` ajouté par le serveur.

## Ordre d'une procédure d'attachement (scénario S0)
RRCSetupRequest ▸ RRCSetup ▸ RRCSetupComplete(Registration Request) ▸ InitialUEMessage ▸ [AMF→AUSF→UDM] ▸
DownlinkNASTransport(Authentication Request) ▸ DLInformationTransfer ▸ ULInformationTransfer(Authentication Response) ▸ UplinkNASTransport ▸
[HRES*, AUSF] ▸ Security Mode Command (NAS) ▸ Security Mode Complete ▸ InitialContextSetupRequest(K_gNB + Registration Accept) ▸
SecurityModeCommand (RRC) ▸ SecurityModeComplete ▸ RRCReconfiguration(Registration Accept) ▸ … ▸ données DRB ▸ GTP-U sur N3 ▸ accusé.
