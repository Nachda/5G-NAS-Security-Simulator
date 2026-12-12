# ============================================================================
# bench/mesures.py - Indicateurs de performance et de securite (cahier des charges, partie 10)
#
#   python lancer.py bench
#
# Produit dans bench/resultats/ :
#   attachements.csv   duree de chaque etape, CPU et memoire par programme (N attachements reels)
#   suci.csv           cout de la dissimulation / desanonymisation du SUCI par schema
#   mac_taille.csv     temps de NIA2 / NEA2 et debit PDCP selon la taille du message
#   detection.csv      taux de detection d'un bit modifie ; rejet selon le BER vs formule theorique
#   surcout.csv        octets ajoutes par couche de protection
#   *.png              graphiques (si matplotlib est installe)
# ============================================================================
import csv
import os
import random
import statistics
import time

from crypto import ecies, rsa
from protocole import identite
from protocole.pdcp import PDCP
from protocole.verif import Protections
from reseau import fusion, lancement

SORTIE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resultats")
N_ATTACH = int(os.environ.get("BENCH_ATTACHEMENTS", "8"))
N_DETECT = int(os.environ.get("BENCH_DETECTION", "1500"))


def _csv(nom, entetes, lignes):
    os.makedirs(SORTIE, exist_ok=True)
    with open(os.path.join(SORTIE, nom), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(entetes)
        w.writerows(lignes)
    print(f"  -> bench/resultats/{nom}")


def _med(x):
    return round(statistics.median(x), 3) if x else ""


# --- 1. attachements complets (processus reels) --------------------------------------------
def bench_attachements(cfg):
    print(f"[1/5] {N_ATTACH} attachements complets (7 programmes chacun)...")
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="bench_")
    etapes, procs, mes = {}, {}, {}
    ok = 0
    for i in range(N_ATTACH):
        r = lancement.attacher(cfg, tmp, f"bench {i + 1}", donnees=["message.txt"])
        ok += bool(r.ue.get("attache"))
        ev = sorted([e for e in r.ev if e.get("ent") != "sim"], key=lambda e: e["ts"])
        if not ev:
            continue
        t_ue = min((e["ts"] for e in ev if e["ent"] == "ue"), default=ev[0]["ts"])
        vus = {}
        for e in ev:
            if e["kind"] == "etape" and e["n"] not in vus:
                vus[e["n"]] = e["ts"]
                etapes.setdefault(e["n"], []).append(e["ts"] - t_ue)
            elif e["kind"] == "proc" and e.get("cpu_s") is not None:
                procs.setdefault(e["ent"], []).append((e["cpu_s"], e["rss_mo"]))
            elif e["kind"] == "mesure":
                mes.setdefault(e["nom"], []).append((e["valeur"], e["unite"]))
    print(f"      {ok}/{N_ATTACH} attachements reussis")
    lignes = [("etape", str(n), "temps depuis le debut (ms)", _med(v)) for n, v in sorted(etapes.items())]
    lignes += [("programme", p, "CPU (s) / memoire (Mo)", f"{_med([a for a, _ in v])} / {_med([b for _, b in v])}") for p, v in sorted(procs.items())]
    lignes += [("mesure", k, v[0][1], _med([a for a, _ in v])) for k, v in sorted(mes.items())]
    _csv("attachements.csv", ["type", "nom", "grandeur", "mediane"], lignes)
    shutil.rmtree(tmp, ignore_errors=True)
    return etapes


# --- 2. SUCI ---------------------------------------------------------------------------------
def bench_suci(cfg):
    print("[2/5] Cout du SUCI par schema...")
    supi, mcc, mnc = "001010000000001", "001", "01"
    cle_rsa = rsa.generer_cle_complete(cfg.i("RSA_BITS"))
    schemas = [("12 RSA PKCS#1 v1.5", identite.SCHEMA_RSA, (cle_rsa["e"], cle_rsa["n"]),
                {identite.SCHEMA_RSA: (cle_rsa["d"], cle_rsa["n"])})]
    for nom, s, p in (("1 ECIES profil A (X25519)", identite.SCHEMA_A, "A"), ("2 ECIES profil B (P-256)", identite.SCHEMA_B, "B")):
        priv, pub = ecies.generer_paire_reseau(p)
        schemas.append((nom, s, pub, {s: priv}))
    lignes = []
    for nom, s, pub, priv in schemas:
        n = 20 if s == identite.SCHEMA_RSA else 10
        tc, td = [], []
        for _ in range(n):
            t = time.perf_counter(); suci = identite.construire_suci(supi, mcc, mnc, s, pub); tc.append((time.perf_counter() - t) * 1000)
            t = time.perf_counter(); identite.deconcealer(suci, priv); td.append((time.perf_counter() - t) * 1000)
        lignes.append((nom, len(suci), _med(tc), _med(td)))
    _csv("suci.csv", ["schema", "taille SUCI (octets)", "dissimulation UE (ms)", "desanonymisation UDM (ms)"], lignes)
    return lignes


# --- 3. NIA2 / NEA2 selon la taille -----------------------------------------------------------
def _paire(drb=False, integrite=True):
    cle = os.urandom(16)
    u, g = PDCP("ue", 1, "ue", drb=drb), PDCP("gnb", 1, "gnb", drb=drb)
    for p in (u, g):
        p.configurer(cle, os.urandom(16) if False else cle[::-1], 2, 2)
        p.activer(int_tx=integrite, int_rx=integrite, enc_tx=True, enc_rx=True)
    return u, g


def bench_taille():
    print("[3/5] Temps de protection selon la taille...")
    lignes = []
    for taille in (16, 64, 256, 1024, 4096):
        u, g = _paire()
        donnees = os.urandom(taille)
        reps = max(5, 4000 // taille)
        tm, te, tt = [], [], []
        for _ in range(reps):
            t = time.perf_counter(); pdu, info = u.emettre(donnees); dt = time.perf_counter() - t
            tm.append(info["dur_mac_ms"]); te.append(info["dur_enc_ms"]); tt.append(dt)
            g.recevoir(pdu)
        debit = taille * 8 / statistics.median(tt) / 1e6
        lignes.append((taille, _med(tm), _med(te), round(debit, 3)))
    _csv("mac_taille.csv", ["taille (octets)", "MAC-I NIA2 (ms)", "chiffrement NEA2 (ms)", "debit PDCP emission (Mbit/s)"], lignes)
    return lignes


# --- 4. detection et BER ---------------------------------------------------------------------
def bench_detection():
    print(f"[4/5] Detection ({N_DETECT} essais) et rejet selon le BER...")
    rnd = random.Random(7)
    u, g = _paire()
    det = 0
    for _ in range(N_DETECT):
        pdu, _ = u.emettre(os.urandom(64))
        b = bytearray(pdu)
        b[rnd.randrange(2, len(b))] ^= 1 << rnd.randrange(8)       # un bit modifie (hors en-tete)
        det += not g.recevoir(bytes(b))[0]
        g.rx = type(g.rx)(12)                                      # evite de melanger anti-rejeu et MAC
    _csv("detection.csv", ["essais", "modifications detectees", "taux de detection"], [(N_DETECT, det, round(det / N_DETECT, 4))])
    lignes = []
    for p in (0.0005, 0.001, 0.002, 0.005, 0.01):
        for taille in (64, 256, 1024):
            rej, essais = 0, 600
            for _ in range(essais):
                u2, g2 = _paire()
                pdu, _ = u2.emettre(os.urandom(taille))
                b = bytearray(pdu)
                for i in range(len(b) * 8):
                    if rnd.random() < p:
                        b[i // 8] ^= 1 << (i % 8)
                if bytes(b) != pdu:
                    rej += not g2.recevoir(bytes(b))[0]
            n = len(pdu)
            lignes.append((p, taille, round(rej / essais, 4), round(1 - (1 - p) ** (8 * n), 4)))
    _csv("rejet_ber.csv", ["BER", "taille donnees (octets)", "rejet mesure", "rejet theorique 1-(1-p)^(8n)"], lignes)
    return det / N_DETECT, lignes


# --- 5. surcout -------------------------------------------------------------------------------
def bench_surcout():
    print("[5/5] Surcout des protections...")
    lignes = []
    for libelle, integ, chiff, drb in (("DRB chiffre seul", False, True, True), ("DRB chiffre + integrite", True, True, True), ("SRB chiffre + integrite", True, True, False)):
        u, _ = _paire(drb=drb, integrite=integ)
        u.activer(enc_tx=chiff)
        pdu, _ = u.emettre(bytes(100))
        lignes.append((libelle, 100, len(pdu), len(pdu) - 100, round(100 * (len(pdu) - 100) / 100, 1)))
    lignes.append(("N2 / N3 : en-tete d'enregistrement TLS 1.3", 100, 100 + 22, 22, 22.0))
    _csv("surcout.csv", ["cas", "donnees (octets)", "paquet (octets)", "surcout (octets)", "surcout (%)"], lignes)
    return lignes


def graphiques(etapes, suci, taille, rejet):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("  (matplotlib absent : graphiques non generes ; pip install matplotlib)")
        return
    os.makedirs(SORTIE, exist_ok=True)
    fig, ax = plt.subplots(figsize=(8, 3.6))
    ns = sorted(etapes)
    ax.bar([str(n) for n in ns], [statistics.median(etapes[n]) for n in ns], color="#0f8b8d")
    ax.set_xlabel("etape de l'attachement"); ax.set_ylabel("temps depuis le debut (ms)"); ax.set_title("Duree cumulee des etapes (mediane)")
    fig.tight_layout(); fig.savefig(os.path.join(SORTIE, "etapes.png"), dpi=130); plt.close(fig)
    fig, ax = plt.subplots(figsize=(6, 3.6))
    ax.bar([s[0].split(" ", 1)[0] + " " + s[0].split(" ", 1)[1][:10] for s in suci], [s[2] for s in suci], label="UE : dissimulation", color="#0f8b8d")
    ax.bar([s[0].split(" ", 1)[0] + " " + s[0].split(" ", 1)[1][:10] for s in suci], [s[3] for s in suci], bottom=[s[2] for s in suci], label="UDM : desanonymisation", color="#e09f1f")
    ax.set_ylabel("ms"); ax.set_title("Cout du SUCI"); ax.legend(); fig.tight_layout(); fig.savefig(os.path.join(SORTIE, "suci.png"), dpi=130); plt.close(fig)
    fig, ax = plt.subplots(figsize=(6, 3.6))
    ax.loglog([t[0] for t in taille], [t[1] for t in taille], "o-", label="MAC-I (NIA2)")
    ax.loglog([t[0] for t in taille], [t[2] for t in taille], "s-", label="chiffrement (NEA2)")
    ax.set_xlabel("taille (octets)"); ax.set_ylabel("ms"); ax.set_title("Temps de protection selon la taille"); ax.legend(); ax.grid(True, which="both", alpha=.3)
    fig.tight_layout(); fig.savefig(os.path.join(SORTIE, "taille.png"), dpi=130); plt.close(fig)
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for taille_d in sorted({r[1] for r in rejet}):
        sel = [r for r in rejet if r[1] == taille_d]
        l, = ax.plot([r[0] for r in sel], [r[2] for r in sel], "o", label=f"mesure {taille_d} o")
        ax.plot([r[0] for r in sel], [r[3] for r in sel], "-", color=l.get_color(), alpha=.6)
    ax.set_xscale("log"); ax.set_xlabel("taux d'erreur binaire"); ax.set_ylabel("trames rejetees"); ax.set_title("Rejet : mesure (points) et 1-(1-p)^(8n) (traits)")
    ax.legend(fontsize=7); fig.tight_layout(); fig.savefig(os.path.join(SORTIE, "rejet_ber.png"), dpi=130); plt.close(fig)
    print("  -> bench/resultats/*.png")


def main(cfg):
    etapes = bench_attachements(cfg)
    suci = bench_suci(cfg)
    taille = bench_taille()
    taux, rejet = bench_detection()
    bench_surcout()
    graphiques(etapes, suci, taille, rejet)
    print(f"\nTaux de detection d'un bit modifie : {taux:.2%}")
