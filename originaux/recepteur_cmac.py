# ============================================================================
# recepteur_cmac.py - Verification du MAC + dechiffrement (cote recepteur)
# ============================================================================
#
# Ce script realise l'inverse de emetteur_cmac.py :
#   1. Lit les 5 fichiers recus (headers, metadata, message.enc, mac.bin)
#   2. Dechiffre la cle AES avec la cle privee RSA
#   3. Derive K_enc et K_mac
#   4. Recalcule le MAC sur (headers || metadata || message.enc)
#   5. Compare avec le MAC recu
#   6. Si OK -> dechiffre le message et sauvegarde
#      Si KO -> rejette (message altere, metadata altere, ou mauvaise cle)
#
# CORRECTION : metadata.txt est maintenant INCLUS dans le MAC.
# Le recepteur lit les bytes BRUTS de metadata.txt (pas re-generes),
# et les utilise tels quels dans le MAC. Si un attaquant modifie
# metadata.txt, le MAC echoue et le message est rejete.
#
# USAGE :
#   python recepteur_cmac.py
#
# DEPENDANCES :
#   - aes_cbc_variants.py (decrypt_data)
#   - rsa_utils.py (rsa_dechiffrer, charger_cle_privee)
#   - aes_cmac.py (kdf, aes_cmac)
# ============================================================================

import os
import secrets
import time
import psutil
import hashlib

from aes_cbc_variants import decrypt_data
from rsa_utils import rsa_dechiffrer, charger_cle_privee
from aes_cmac import kdf, aes_cmac


# ----------------------------------------------------------------------------
# Constantes
# ----------------------------------------------------------------------------
DOSSIER_RECU = "recu_cmac"
DOSSIER_CLES = "cles"
NOM_FICHIERS = {
    "headers": "headers.txt",
    "message": "message.enc",
    "mac": "mac.bin",
    "cle_aes": "cle_aes.enc",
    "metadata": "metadata.txt",
}


# ----------------------------------------------------------------------------
# Helpers d'affichage
# ----------------------------------------------------------------------------
def titre(texte):
    print()
    print("=" * 70)
    print(f" {texte}")
    print("=" * 70)


def sous_titre(texte):
    print()
    print(f"--- {texte} ---")


def taille_lisible(n):
    if n < 1024:
        return f"{n} octets"
    if n < 1024 * 1024:
        return f"{n / 1024:.2f} Ko ({n} octets)"
    return f"{n / (1024 * 1024):.2f} Mo ({n} octets)"


def hash_sha256(data):
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------------
# Saisie utilisateur
# ----------------------------------------------------------------------------
def demander_dossier_recu():
    defaut = DOSSIER_RECU
    while True:
        dossier = input(
            f"Dossier contenant les fichiers recus [{defaut}] : "
        ).strip().strip('"') or defaut
        if os.path.isdir(dossier):
            return dossier
        print(f"[KO] Dossier introuvable : {dossier}")


def demander_cle_privee():
    defaut = os.path.join(DOSSIER_CLES, "privee.key")
    while True:
        chemin = input(
            f"Chemin de ta cle privee RSA [{defaut}] : "
        ).strip().strip('"') or defaut
        if os.path.isfile(chemin):
            return chemin
        print(f"[KO] Cle introuvable : {chemin}")


def demander_simulation_alteration():
    print()
    print("Voulez-vous simuler une ALTERATION ?")
    print("  (Utile pour verifier que le MAC rejette bien un message modifie)")
    print("   n = aucune alteration (cas normal)")
    print("   m = alterer message.enc (attaque sur le message chiffre)")
    print("   t = alterer metadata.txt (attaque sur les metadonnees)")
    rep = input("Simuler une alteration ? (n/m/t) [n] : ").strip().lower()
    if rep not in ("n", "m", "t"):
        rep = "n"
    return rep


# ----------------------------------------------------------------------------
# Coeur du scenario
# ----------------------------------------------------------------------------
def verifier_et_dechiffrer(dossier_recu, chemin_prive, mode_alteration="n"):
    # --- 1. Lecture des fichiers recus ---
    titre("ETAPE 1 : LECTURE DES FICHIERS RECUS")
    chemins = {
        "headers": os.path.join(dossier_recu, NOM_FICHIERS["headers"]),
        "message": os.path.join(dossier_recu, NOM_FICHIERS["message"]),
        "mac": os.path.join(dossier_recu, NOM_FICHIERS["mac"]),
        "cle_aes": os.path.join(dossier_recu, NOM_FICHIERS["cle_aes"]),
        "metadata": os.path.join(dossier_recu, NOM_FICHIERS["metadata"]),
    }
    for nom, chemin in chemins.items():
        if not os.path.isfile(chemin):
            print(f"[KO] Fichier manquant : {chemin}")
            return

    with open(chemins["headers"], "rb") as f:
        headers_bytes = f.read()
    with open(chemins["message"], "rb") as f:
        message_chiffre = f.read()
    with open(chemins["mac"], "rb") as f:
        mac_recu = f.read()
    with open(chemins["cle_aes"], "rb") as f:
        cle_aes_chiffree = f.read()
    # CORRECTION : on lit metadata.txt en bytes BRUTS (pas re-generes)
    with open(chemins["metadata"], "rb") as f:
        metadata_bytes = f.read()

    print(f" headers.txt    : {taille_lisible(len(headers_bytes))}")
    print(f" metadata.txt   : {taille_lisible(len(metadata_bytes))}")
    print(f" message.enc    : {taille_lisible(len(message_chiffre))}")
    print(f" mac.bin        : {taille_lisible(len(mac_recu))}")
    print(f" cle_aes.enc    : {taille_lisible(len(cle_aes_chiffree))}")

    # --- 2. Dechiffrement de la cle AES avec RSA ---
    sous_titre("ETAPE 2 : DECHIFFREMENT DE LA CLE AES (RSA)")
    cle_privee = charger_cle_privee(chemin_prive)
    d, n = cle_privee
    print(f" Cle privee     : {os.path.abspath(chemin_prive)}")
    print(f"   n = {str(n)[:40]}... ({n.bit_length()} bits)")

    t0 = time.perf_counter()
    try:
        cle_aes = rsa_dechiffrer(cle_aes_chiffree, cle_privee)
    except Exception as e:
        print(f"[KO] Echec du dechiffrement RSA : {e}")
        print("     (Mauvaise cle privee, ou fichier corrompu)")
        return
    t1 = time.perf_counter()
    duree_rsa = t1 - t0
    taille_aes = len(cle_aes)
    variante = {16: "AES-128", 24: "AES-192", 32: "AES-256"}.get(
        taille_aes, f"AES-{taille_aes * 8}"
    )
    print(f" Cle AES retrouvee : {cle_aes.hex()}")
    print(f" Taille            : {taille_aes} octets ({variante})")
    print(f" Temps             : {duree_rsa * 1000:.3f} ms")

    # --- 3. Derivation K_enc / K_mac ---
    sous_titre("ETAPE 3 : DERIVATION DES CLES (KDF)")
    K_enc = kdf(cle_aes, "encryption", taille_aes)
    K_mac = kdf(cle_aes, "authentication", 16)
    print(f" K_enc : {K_enc.hex()}")
    print(f" K_mac : {K_mac.hex()}")

    # --- 4. Simulation d'alteration (optionnelle) ---
    message_chiffre_pour_mac = message_chiffre
    metadata_pour_mac = metadata_bytes

    if mode_alteration == "m":
        sous_titre("ETAPE 4 : SIMULATION D'ALTERATION DU MESSAGE")
        print(" On flippe 1 bit dans message.enc pour simuler une attaque.")
        altere = bytearray(message_chiffre)
        altere[0] ^= 0x01
        message_chiffre_pour_mac = bytes(altere)
        print(f" 1er octet avant : {message_chiffre[0]:02x}")
        print(f" 1er octet apres : {altere[0]:02x}")

    elif mode_alteration == "t":
        sous_titre("ETAPE 4 : SIMULATION D'ALTERATION DES METADATA")
        print(" On modifie le nom_original dans metadata.txt (attaque).")
        print(f" Avant : {metadata_bytes.decode('utf-8', errors='replace').strip()}")
        # On remplace le nom par un nom malveillant
        metadata_pour_mac = metadata_bytes.replace(b"nom_original=", b"nom_original=EVIL_")
        print(f" Apres : {metadata_pour_mac.decode('utf-8', errors='replace').strip()}")

    else:
        sous_titre("ETAPE 4 : AUCUNE ALTERATION")
        print(" (Le message et les metadata sont utilises tels quels)")

    # --- 5. Recalcul du MAC ---
    sous_titre("ETAPE 5 : RECALCUL DU MAC")
    # CORRECTION : metadata est inclus dans les donnees authentifiees
    message_a_mac = headers_bytes + metadata_pour_mac + message_chiffre_pour_mac
    t0 = time.perf_counter()
    mac_calcule = aes_cmac(message_a_mac, K_mac)
    t1 = time.perf_counter()
    duree_mac = t1 - t0
    print(f" Donnees MAC    : headers + metadata + ciphertext")
    print(f" Taille totale  : {taille_lisible(len(message_a_mac))}")
    print(f" MAC recu       : {mac_recu.hex()}")
    print(f" MAC recalcule  : {mac_calcule.hex()}")
    print(f" Temps          : {duree_mac * 1000:.3f} ms")

    # --- 6. Comparaison ---
    sous_titre("ETAPE 6 : COMPARAISON DES MAC")
    if secrets.compare_digest(mac_calcule, mac_recu):
        print(" [OK] Les MAC correspondent -> message AUTHENTIQUE")
        authentifie = True
    else:
        print(" [KO] Les MAC DIFFERENT -> message REJETE")
        print("      (Le message a ete modifie, metadata altere, ou cle AES incorrecte)")
        authentifie = False

    if not authentifie:
        titre("RESULTAT - REJET")
        print(" Le message recu est rejete.")
        print(" Aucun dechiffrement n'a ete effectue.")
        return

    # --- 7. Dechiffrement du message ---
    sous_titre("ETAPE 7 : DECHIFFREMENT AES-CBC")
    t0 = time.perf_counter()
    try:
        message = decrypt_data(message_chiffre, K_enc)
    except Exception as e:
        print(f"[KO] Echec du dechiffrement AES : {e}")
        return
    t1 = time.perf_counter()
    duree_aes = t1 - t0
    print(f" Algorithme     : {variante}-CBC")
    print(f" Taille chiffre : {taille_lisible(len(message_chiffre))}")
    print(f" Taille clair   : {taille_lisible(len(message))}")
    print(f" Temps          : {duree_aes * 1000:.3f} ms")

    # --- 8. Recuperation du nom original (maintenant authentifie) ---
    nom_original = "message_decrypt.bin"
    meta_dict = dict(l.strip().split("=", 1) for l in metadata_bytes.decode("utf-8").splitlines() if "=" in l)
    if "nom_original" in meta_dict:
        base, ext = os.path.splitext(meta_dict["nom_original"])
        nom_original = base + "_decrypt" + ext

    chemin_sortie = os.path.join(dossier_recu, nom_original)
    with open(chemin_sortie, "wb") as f:
        f.write(message)

    # --- 9. Resume et metriques ---
    titre("RESUME - RECEPTEUR")
    print(f" Authentification : OK (MAC valide)")
    print(f" Message original : {os.path.abspath(chemin_sortie)}")
    print(f" Taille           : {taille_lisible(len(message))}")
    print(f" SHA-256          : {hash_sha256(message)}")
    print()
    print(f" Temps RSA        : {duree_rsa * 1000:.3f} ms")
    print(f" Temps CMAC       : {duree_mac * 1000:.3f} ms")
    print(f" Temps AES        : {duree_aes * 1000:.3f} ms")
    print(f" Temps total      : {(duree_rsa + duree_mac + duree_aes) * 1000:.3f} ms")

    # Apercu texte si possible
    try:
        texte = message.decode("utf-8")
        if all(c.isprintable() or c in "\n\r\t" for c in texte):
            print()
            print(" Apercu du message dechiffre :")
            extrait = texte[:300]
            for ligne in extrait.splitlines():
                print(f"   {ligne}")
            if len(texte) > 300:
                print("   [...suite dans le fichier]")
    except UnicodeDecodeError:
        pass


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def main():
    titre("RECEPTEUR - Verification du MAC + dechiffrement")

    dossier_recu = demander_dossier_recu()
    chemin_prive = demander_cle_privee()
    mode = demander_simulation_alteration()

    process = psutil.Process()
    process.cpu_percent(interval=None)
    mem_before = process.memory_info().rss
    cpu_t0 = time.process_time()
    t0 = time.perf_counter()

    verifier_et_dechiffrer(dossier_recu, chemin_prive, mode)

    t1 = time.perf_counter()
    cpu_total = time.process_time() - cpu_t0
    mem_after = process.memory_info().rss
    mem_mo = (mem_after - mem_before) / (1024 * 1024)

    titre("METRIQUES GLOBALES")
    print(f" Temps reel     : {(t1 - t0) * 1000:.3f} ms")
    print(f" Temps CPU      : {cpu_total * 1000:.3f} ms")
    print(f" RAM delta      : {mem_mo:+.3f} Mo")
    print(f" RSS processus  : {mem_after / (1024 * 1024):.1f} Mo")


if __name__ == "__main__":
    main()