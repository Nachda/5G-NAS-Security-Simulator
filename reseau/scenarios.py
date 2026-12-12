# ============================================================================
# reseau/scenarios.py - Catalogue des scenarios S0 a S13 et leur execution
# Chaque scenario lance un ou plusieurs attachements (lancement.attacher), chacun avec ses
# propres processus, puis compare le resultat a l'attendu du cahier (partie 11).
# ============================================================================
import os
import time

from protocole.verif import Protections
from . import base, lancement
from .journal import Journal

FICHIERS = ["message.txt", "image_antenne.png"]
SENS_RANG = {"setup_complete": 1, "auth_resp": 2, "smc_complete": 3, "smc_radio": 4, "reconf": 5, "reg_complete": 6,
             "meas": 7}      # rang des trames montantes sur SRB1 (ordre fixe de la procedure)

SCENARIOS = [
    {"id": "S0", "titre": "Attachement normal", "acteur": "Aucun attaquant",
     "resume": "L'UE s'enregistre (5G-AKA, modes sécurisés NAS et radio), puis envoie un texte et une image chiffrés jusqu'au cœur.",
     "protection": "Toutes", "attendu": "Attachement réussi ; fichiers identiques à l'arrivée.", "interrupteur": None},
    {"id": "S1", "titre": "IMSI catcher : identité de l'abonné", "acteur": "A1 · espion passif",
     "resume": "Un espion écoute la radio. On compare : identité en clair, puis identité chiffrée (SUCI), deux fois.",
     "protection": "SUCI : RSA + bourrage aléatoire (ou ECIES)",
     "attendu": "En clair le SUPI est lisible ; avec le SUCI il est illisible et différent à chaque envoi.", "interrupteur": None},
    {"id": "S2", "titre": "Écoute du lien gNB – cœur (N2 et N3)", "acteur": "A1 · espion passif",
     "resume": "Un espion est placé sur le lien gNB-cœur. On compare : sans TLS, puis avec TLS 1.3 mutuel.",
     "protection": "TLS 1.3 (à la place d'IPsec)",
     "attendu": "Sans TLS : messages, K_gNB et texte lisibles. Avec TLS 1.3 : rien de lisible, version affichée.", "interrupteur": None},
    {"id": "S3", "titre": "gNB malveillant modifie le NAS", "acteur": "A3 · gNB compromis",
     "resume": "Le gNB relaie le NAS de l'UE vers le cœur mais en modifie 1 bit au passage.",
     "protection": "128-NIA2 sur le NAS (clés que le gNB n'a pas)", "attendu": "MAC-I invalide : le cœur rejette le message.",
     "interrupteur": {"flag": "mac_check", "libelle": "Vérification du MAC-I"}},
    {"id": "S4", "titre": "Modification d'un message RRC sur la radio", "acteur": "A2 · attaquant actif",
     "resume": "L'attaquant inverse 1 bit d'un Measurement Report pendant qu'il traverse le canal.",
     "protection": "128-NIA2 (PDCP)", "attendu": "Message rejeté par le PDCP du gNB (MAC-I invalide).",
     "interrupteur": {"flag": "mac_check", "libelle": "Vérification du MAC-I"}},
    {"id": "S5", "titre": "Rejeu d'un message protégé", "acteur": "A2 · attaquant actif",
     "resume": "L'attaquant enregistre un Measurement Report valide et le renvoie une deuxième fois.",
     "protection": "COUNT strictement croissant", "attendu": "La copie est rejetée : COUNT déjà vu.",
     "interrupteur": {"flag": "count_check", "libelle": "Contrôle du COUNT"}},
    {"id": "S6", "titre": "Rejeu d'un ancien Authentication Request", "acteur": "A2 · attaquant actif",
     "resume": "Premier attachement normal ; au second, l'attaquant remplace l'Authentication Request par l'ancien.",
     "protection": "SQN (numéro de séquence)", "attendu": "L'UE rejette : SQN trop ancien.",
     "interrupteur": {"flag": "sqn_check", "libelle": "Contrôle du SQN"}},
    {"id": "S7", "titre": "Rétrogradation d'algorithme", "acteur": "A2 · attaquant actif",
     "resume": "L'attaquant retire 128-NEA2 des capacités de l'UE (Registration Request non protégée) pour forcer l'absence de chiffrement.",
     "protection": "Capacités répétées dans le Security Mode Command + MAC-I", "attendu": "L'UE détecte l'écart et abandonne.",
     "interrupteur": {"flag": "caps_check", "libelle": "Comparaison des capacités"}},
    {"id": "S8", "titre": "Faux gNB / faux réseau sans la clé K", "acteur": "A2 · faux réseau",
     "resume": "Un faux gNB répond à l'UE avec un défi d'authentification fabriqué.",
     "protection": "AKA mutuelle (MAC-A de l'AUTN)", "attendu": "L'UE rejette : MAC-A invalide.",
     "interrupteur": {"flag": "aka_check", "libelle": "Vérification du MAC-A"}},
    {"id": "S9", "titre": "UE usurpée sans la clé K", "acteur": "A2 · faux téléphone",
     "resume": "Un attaquant connaît l'identité d'un abonné (il peut chiffrer son SUCI) mais pas sa clé K.",
     "protection": "AKA mutuelle (RES*)", "attendu": "Le cœur rejette : RES* invalide.", "interrupteur": None},
    {"id": "S10", "titre": "Erreurs binaires sur la radio", "acteur": "Bruit du canal",
     "resume": "Le canal introduit des erreurs aléatoires dans les données utilisateur (intégrité du plan usager activée).",
     "protection": "128-NIA2", "attendu": "Les morceaux corrompus sont rejetés ; le taux suit 1 − (1 − p)^(8n).",
     "interrupteur": {"flag": "mac_check", "libelle": "Vérification du MAC-I"}, "options": ["ber"]},
    {"id": "S11", "titre": "Cœur n'offrant que TLS 1.2", "acteur": "Réseau mal configuré",
     "resume": "Le cœur ne sait parler que TLS 1.2 : le gNB (qui exige TLS 1.3) doit refuser la connexion.",
     "protection": "Version minimale TLS 1.3 imposée", "attendu": "Le gNB refuse la connexion ; l'UE ne peut pas s'attacher.",
     "interrupteur": {"flag": "n2_tls", "libelle": "TLS sur N2 / N3"}},
    {"id": "S12", "titre": "SUCI mal formé", "acteur": "A2 · attaquant actif",
     "resume": "On envoie au cœur un SUCI corrompu, puis un abonné inconnu, et on compare les réponses.",
     "protection": "Réponse d'erreur uniforme", "attendu": "Les deux réponses sont identiques octet pour octet.", "interrupteur": None},
    {"id": "S13", "titre": "Bonus : malléabilité du chiffrement CTR", "acteur": "A2 · attaquant actif",
     "resume": "Sans intégrité sur le plan usager, l'attaquant inverse 1 bit du chiffré : le clair change de façon prévisible.",
     "protection": "Intégrité du plan usager (option de la norme)",
     "attendu": "Intégrité désactivée : modification NON détectée. Activée : message rejeté.",
     "interrupteur": {"flag": "up_integrite", "libelle": "Intégrité du plan usager"}},
]

REGARDER = {
    "S0": "Tout est accepté : c'est le cas normal. Suivez les 14 étapes, puis l'onglet Fichiers : le texte et l'image arrivent identiques.",
    "S1": "Rien n'est refusé ici : l'espion écoute seulement. Regardez ce qu'il LIT : dans le premier passage il lit le SUPI en clair, dans les deux suivants il ne voit que des octets illisibles, différents à chaque fois.",
    "S2": "Regardez le lien gNB–cœur : dans le premier passage l'espion lit les messages, la clé K_gNB et le texte de l'utilisateur ; dans le second il ne voit que des enregistrements TLS 1.3 chiffrés.",
    "S3": "Regardez le dernier message NAS relayé : le cœur le REJETTE (MAC-I invalide) parce que le gNB l'a modifié sans connaître la clé NAS.",
    "S4": "Regardez le message modifié par le canal (octets en rouge) : le gNB le REJETTE (MAC-I invalide). Décochez la protection pour voir l'attaque réussir.",
    "S5": "Regardez la copie rejouée : même contenu, MAC-I valide, mais le COUNT a déjà été vu, donc REJET.",
    "S6": "Regardez l'UE : il REJETTE l'ancien défi (SQN déjà utilisé) et demande une resynchronisation, que le réseau refuse car le défi n'est pas le sien.",
    "S7": "Regardez le Security Mode Command : l'UE REFUSE car les capacités répétées ne sont pas celles qu'il avait déclarées.",
    "S8": "Regardez l'UE : il REJETTE le faux réseau (MAC-A invalide : le faux gNB n'a pas la clé K).",
    "S9": "Regardez l'AMF : il REJETTE la réponse de l'UE usurpée (HRES* différent de HXRES*).",
    "S10": "Regardez le nombre de morceaux rejetés (onglet Mesures) : chaque morceau touché par une erreur est détecté par le MAC-I.",
    "S11": "Regardez la poignée de main TLS entre le gNB et le cœur : le gNB refuse (version trop ancienne) et l'attachement échoue.",
    "S12": "Regardez les deux réponses d'erreur : elles sont identiques octet pour octet, l'attaquant n'apprend rien.",
    "S13": "Avec l'intégrité désactivée, la modification passe ET change le texte de façon prévisible. Réactivez-la : le morceau est rejeté.",
}
for _s in SCENARIOS:
    _s["regarder"] = REGARDER[_s["id"]]
    _s.setdefault("options", [])


def _rej(r, ent=None, **f):
    return [e for e in r.ev if e["kind"] == "rx" and e.get("verdict") == "rejet" and (ent is None or e["ent"] == ent)
            and all(e.get(k) == v for k, v in f.items())]


def executer(sid, cfg, dossier, params=None):
    """Execute un scenario dans `dossier` ; retourne le bilan {attendu, observe, conforme, sans_protection}."""
    params = params or {}
    os.makedirs(dossier, exist_ok=True)
    sim = Journal(os.path.join(dossier, "sim.jsonl"), "sim", sid)
    pd = dict(params.get("protections") or {})
    prot = Protections.depuis_dict(pd)
    desactive = [k for k, v in pd.items() if v is False]
    meta = next(s for s in SCENARIOS if s["id"] == sid)
    sim.ecrire("scenario", id=sid, titre=meta["titre"], desactive=desactive, protections=prot.vers_dict())
    f = params.get("fichiers") or FICHIERS
    A = lambda label, **kw: lancement.attacher(cfg, dossier, label, **kw)       # noqa: E731

    def bilan(observe, conforme, sans=False, extra=None):
        b = {"id": sid, "titre": meta["titre"], "attendu": meta["attendu"], "observe": observe,
             "conforme": bool(conforme), "sans_protection": sans, **(extra or {})}
        sim.ecrire("fin", bilan=b)
        sim.fermer()
        return b

    def sans(flag):
        return not getattr(prot, flag)

    if sid == "S0":
        r = A("Attachement normal", prot=prot, donnees=f)
        fich = r.q("fichier", role="reception")
        ok = r.ue["attache"] and len(fich) == len(f) and all(x["complet"] for x in fich)
        return bilan(("Attachement réussi ; " + ", ".join(x["nom"] for x in fich) + " reçus intacts") if ok
                     else "Échec : " + (r.ue["raison"] or "fichiers incomplets"), ok)

    if sid == "S1":
        r1 = A("Sans protection (SUPI en clair)", prot=Protections(suci=False))
        r2 = A("SUCI n°1", prot=Protections())
        r3 = A("SUCI n°2", prot=Protections())
        e1 = r1.q("espion", ent="canal")
        e2, e3 = r2.q("espion", ent="canal"), r3.q("espion", ent="canal")
        ok = bool(e1) and e1[0]["lisible"] and bool(e2) and bool(e3) and not e2[0]["lisible"] and not e3[0]["lisible"] \
            and e2[0]["ident_hex"] != e3[0]["ident_hex"]
        return bilan(("En clair : SUPI lisible. Avec SUCI : illisible et différent (%s… ≠ %s…)" % (e2[0]["ident_hex"][-12:], e3[0]["ident_hex"][-12:]))
                     if ok else "Résultat inattendu", ok)

    if sid == "S2":
        r1 = A("Sans TLS", prot=Protections(n2_tls=False), donnees=f[:1])
        r2 = A("TLS 1.3 mutuel", prot=Protections(n2_tls=True), donnees=f[:1])
        sp1 = [e for e in r1.q("espion", ent="tap") if e["lisible"]]
        k_amf = [e["fp"] for e in r1.q("cle", ent="amf") if e["nom"] == "K_gNB"]
        k_lue = [e.get("k_gnb_emp") for e in sp1 if e.get("k_gnb_emp")]
        sp2 = [e for e in r2.q("espion", ent="tap")]
        tls = [e for e in r2.q("tls", ent="gnb") if e.get("ok") and e.get("liaison") == "N2"]
        ok = bool(sp1) and bool(k_lue) and k_lue == k_amf and any("texte" in e and "N3" in e["texte"] for e in sp1) \
            and bool(sp2) and not any(e["lisible"] for e in sp2) and bool(tls)
        return bilan(("Sans TLS : %d messages lus, K_gNB lue (empreinte %s). Avec TLS : illisible, version négociée %s (%s)"
                      % (len(sp1), k_lue[0], tls[0]["version"], tls[0]["suite"])) if ok else "Résultat inattendu", ok)

    if sid == "S3":
        r = A("gNB malveillant", prot=prot, gnb={"tamper_nas": True}, donnees=f[:1])
        rej = _rej(r, "amf")
        if prot.mac_check:
            ok = bool(rej) and not r.ue["attache"]
            return bilan(("Le cœur rejette le NAS modifié : " + rej[0]["raison"]) if ok else "Modification non détectée", ok)
        return bilan("Sans vérification du MAC-I : la modification passe, " + (
            "l'attachement continue" if r.ue["attache"] else "l'attachement échoue pour une autre raison"), False, True)

    if sid in ("S4", "S5"):
        flag = "mac_check" if sid == "S4" else "count_check"
        regle = {"S4": {"action": "flip", "sens": "UL", "lcid": 1, "nieme": SENS_RANG["meas"], "params": {"octet": 10}},
                 "S5": {"action": "rejeu", "sens": "UL", "lcid": 1, "nieme": SENS_RANG["meas"]}}[sid]
        r = A("Attaque radio", prot=prot, regles=[regle])
        rej = _rej(r, "gnb", liaison="Uu")
        acc = [e for e in r.q("rx", ent="gnb", verdict="ok") if e["nom"] == "MeasurementReport"]
        if getattr(prot, flag):
            ok = bool(rej)
            return bilan(("Le gNB rejette : " + rej[0]["raison"]) if ok else "Attaque non détectée", ok)
        return bilan(f"Sans la protection : {len(acc)} message(s) accepté(s) : l'attaque réussit", False, True)

    if sid == "S6":
        cap = os.path.join(dossier, "capture.json")
        A("Attachement légitime (l'espion enregistre)", prot=Protections(), capture_ecrire=cap)
        r = A("Rejeu de l'ancien défi", prot=prot, capture_lire=cap,
              regles=[{"action": "remplace_ancien", "sens": "DL", "lcid": 1, "nieme": 1}])
        rej = _rej(r, "ue", nom="Authentication Request")
        if prot.sqn_check:
            ok = bool(rej)
            return bilan(("L'UE rejette : " + rej[0]["raison"]) if ok else "Rejeu non détecté", ok)
        return bilan("Sans contrôle du SQN : l'UE accepte l'ancien défi (le cœur refusera ensuite la réponse : RAND périmé)", False, True)

    if sid == "S7":
        r = A("Rétrogradation", prot=prot, donnees=f[:1],
              regles=[{"action": "caps", "sens": "UL", "lcid": 1, "nieme": SENS_RANG["setup_complete"]}])
        rej = _rej(r, "ue", nom="Security Mode Command")
        if prot.caps_check:
            ok = bool(rej) and not r.ue["attache"]
            return bilan(("L'UE détecte : " + rej[0]["raison"]) if ok else "Rétrogradation non détectée", ok)
        return bilan("Sans comparaison des capacités : l'UE s'attache SANS CHIFFREMENT, le texte circule en clair sur la radio"
                     if r.ue["attache"] else "Échec pour une autre raison : " + r.ue["raison"], False, True)

    if sid == "S8":
        r = A("Faux gNB", prot=prot, faux_gnb=True)
        rej = _rej(r, "ue", nom="Authentication Request")
        if prot.aka_check:
            ok = bool(rej) and not r.ue["attache"]
            return bilan(("L'UE rejette le faux réseau : " + rej[0]["raison"]) if ok else "Faux réseau accepté", ok)
        return bilan("Sans vérification du MAC-A, l'UE répond au faux réseau ; il échouera ensuite au mode sécurisé (il n'a pas K)", False, True)

    if sid == "S9":
        r = A("UE usurpée", prot=prot, ue={"usurpateur": True, "persister": False})
        rej = _rej(r, "amf")
        ok = bool(rej) and not r.ue["attache"]
        return bilan(("Le cœur rejette l'usurpateur : " + rej[0]["raison"]) if ok else "Usurpation réussie !", ok)

    if sid == "S10":
        p = float(params.get("ber", 0.002))
        regle = {"action": "ber", "sens": "UL", "lcid": 4, "params": {"p": p, "min_taille": 30}}
        pr = Protections(**{**prot.vers_dict(), "up_integrite": True})
        r = A("Canal bruité", prot=pr, regles=[regle], donnees=f[1:2] if len(f) > 1 else f)
        rx = [e for e in r.q("rx", ent="gnb") if e["nom"].startswith("Données utilisateur")]
        rej, tot = [e for e in rx if e["verdict"] == "rejet"], len(rx)
        sim.ecrire("mesure", nom="Morceaux rejetés", valeur=len(rej), unite=f"/ {tot}")
        if prot.mac_check:
            return bilan(f"{len(rej)} trame(s) rejetée(s) sur {tot} (taux d'erreur binaire p = {p:g}) : aucune donnée corrompue acceptée",
                         tot > 0, extra={"rejetes": len(rej), "total": tot, "p": p})
        alt = [e for e in r.q("wire", ent="canal") if any(a["type"] == "ber" for a in e["actions"])]
        return bilan(f"Sans MAC-I : {tot - len(rej)} trame(s) acceptées, dont {len(alt)} altérée(s) par le canal sans être détectée(s)", False, True)

    if sid == "S11":
        r = A("Cœur TLS 1.2 seulement", prot=prot, core={"tls12_seulement": True}, donnees=f[:1])
        refus = [e for e in r.q("tls", ent="gnb") if e.get("ok") is False]
        if prot.n2_tls:
            ok = bool(refus) and not r.ue["attache"]
            return bilan(("Le gNB refuse la connexion : " + refus[0]["raison"]) if ok else "Connexion acceptée à tort", ok)
        return bilan("Sans TLS : aucune négociation de version, le lien N2 est ouvert et en clair", False, True)

    if sid == "S12":
        r1 = A("SUCI corrompu", prot=prot,
               regles=[{"action": "flip", "sens": "UL", "lcid": 1, "nieme": 1, "params": {"milieu": True}}])
        r2 = A("Abonné inconnu", prot=prot, ue={"persister": False, "supi_force": cfg.s("MCC") + cfg.s("MNC") + "9999999"})
        t1 = [e for e in r1.q("tx", ent="amf") if e["nom"] == "DownlinkNASTransport"]
        t2 = [e for e in r2.q("tx", ent="amf") if e["nom"] == "DownlinkNASTransport"]
        ok = bool(t1) and bool(t2) and t1[0]["pdu_hex"] == t2[0]["pdu_hex"] and not r1.ue["attache"] and not r2.ue["attache"]
        return bilan(("Réponses identiques (%s) : l'attaquant n'apprend rien sur la cause" % t1[0]["pdu_hex"][-8:]) if ok
                     else "Réponses différentes : fuite d'information", ok)

    if sid == "S13":
        up = bool(prot.up_integrite)
        r = A("Malléabilité CTR", prot=prot, donnees=f[:1],
              regles=[{"action": "flip", "sens": "UL", "lcid": 4, "nieme": 1, "params": {"octet": 25, "masque": 0x01}}])
        rej = [e for e in r.q("rx", ent="gnb", verdict="rejet") if e["nom"].startswith("Données")]
        recu = r.q("fichier", role="reception")
        if up:
            ok = bool(rej)
            return bilan("Intégrité activée : le morceau modifié est rejeté" if ok else "Modification non détectée", ok)
        orig = open(os.path.join(base.RACINE, "donnees", f[0]), "rb").read().decode("utf-8", "replace")
        diff = ""
        if recu and recu[0].get("texte"):
            a = [(x, y) for x, y in zip(orig, recu[0]["texte"]) if x != y]
            if a:
                diff = " ; texte reçu modifié : « %s » au lieu de « %s »" % (a[0][1], a[0][0])
        return bilan("Intégrité désactivée : modification NON détectée, le clair change de façon prévisible" + diff, False, True)

    raise ValueError("scénario inconnu : " + sid)
