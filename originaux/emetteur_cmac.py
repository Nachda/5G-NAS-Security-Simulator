# ============================================================================
# emetteur_cmac.py - Chiffrement + authentification (cote emetteur)
# ============================================================================
#
# Ce script realise le scenario "Encrypt-then-MAC" :
#   1. Genere une cle AES aleatoire (16/24/32 octets)
#   2. Derive K_enc (pour AES-CBC) et K_mac (pour AES-CMAC)
#   3. Chiffre le message avec K_enc
#   4. Construit les headers (metadonnees) + metadata.txt
#   5. Calcule le MAC sur (headers || metadata || message_chiffre)
#   6. Chiffre la cle AES avec RSA (cle publique du destinataire)
#   7. Sauvegarde 5 fichiers dans a_envoyer_cmac/
#
# CORRECTION : metadata.txt est maintenant INCLUS dans le MAC.
# Sans cette correction, un attaquant pourrait modifier nom_original
# ou taille_aes sans que le MAC ne le detecte.
#
# USAGE :
#   python emetteur_cmac.py
#
# DEPENDANCES :
#   - aes_cbc_variants.py (encrypt_data)
#   - rsa_utils.py (rsa_chiffrer, charger_cle_publique)
#   - aes_cmac.py (kdf, aes_cmac)
# ============================================================================

import os
import time
import psutil
import hashlib
from datetime import datetime

from aes_cbc_variants import encrypt_data
from rsa_utils import rsa_chiffrer, charger_cle_publique
from aes_cmac import kdf, aes_cmac


# ----------------------------------------------------------------------------
# Constantes
# ----------------------------------------------------------------------------
DOSSIER_ENVOI = "a_envoyer_cmac"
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
def demander_fichier():
    while True:
        chemin = input("Chemin du fichier a envoyer : ").strip().strip('"')
        if os.path.isfile(chemin):
            return chemin
        print(f"[KO] Fichier introuvable : {chemin}")


def demander_taille_aes():
    print()
    print("Taille de la cle AES (choix de securite) :")
    print("  1. AES-128 (16 octets) - rapide, minimum acceptable")
    print("  2. AES-192 (24 octets) - bon compromis")
    print("  3. AES-256 (32 octets) - standard recommande")
    choix = input("Ton choix (1, 2 ou 3) [3] : ").strip() or "3"
    return {"1": 16, "2": 24, "3": 32}.get(choix, 32)


def demander_cle_publique():
    defaut = os.path.join(DOSSIER_CLES, "publique.key")
    while True:
        chemin = input(
            f"Chemin de la cle publique du destinataire [{defaut}] : "
        ).strip().strip('"') or defaut
        if os.path.isfile(chemin):
            return chemin
        print(f"[KO] Cle introuvable : {chemin}")


# ----------------------------------------------------------------------------
# Coeur du scenario
# ----------------------------------------------------------------------------
def chiffrer_et_authentifier(chemin_fichier, taille_aes, chemin_pub):
    # --- 1. Lecture du fichier ---
    with open(chemin_fichier, "rb") as f:
        message = f.read()

    nom_original = os.path.basename(chemin_fichier)

    titre("ETAPE 1 : LECTURE DU FICHIER")
    print(f" Fichier        : {os.path.abspath(chemin_fichier)}")
    print(f" Taille         : {taille_lisible(len(message))}")
    print(f" SHA-256        : {hash_sha256(message)}")

    # --- 2. Generation de la cle AES ---
    sous_titre("ETAPE 2 : GENERATION DE LA CLE AES")
    cle_aes = os.urandom(taille_aes)
    variante = {16: "AES-128", 24: "AES-192", 32: "AES-256"}[taille_aes]
    print(f" Taille         : {taille_aes} octets ({variante})")
    print(f" Cle (hex)      : {cle_aes.hex()}")
    print(" (Cette cle est generee aleatoirement, jamais tapee par l'utilisateur)")

    # --- 3. Derivation K_enc / K_mac ---
    sous_titre("ETAPE 3 : DERIVATION DES CLES (KDF)")
    K_enc = kdf(cle_aes, "encryption", taille_aes)
    K_mac = kdf(cle_aes, "authentication", 16)
    print(f" K_enc (chiffrement)     : {K_enc.hex()}")
    print(f" K_mac (authentification) : {K_mac.hex()}")
    print(" (2 cles independantes : une fuite de l'une ne compromet pas l'autre)")

    # --- 4. Chiffrement du message ---
    sous_titre("ETAPE 4 : CHIFFREMENT AES-CBC")
    t0 = time.perf_counter()
    message_chiffre = encrypt_data(message, K_enc)
    t1 = time.perf_counter()
    duree_aes = t1 - t0
    print(f" Algorithme     : {variante}-CBC")
    print(f" Taille clair   : {taille_lisible(len(message))}")
    print(f" Taille chiffre : {taille_lisible(len(message_chiffre))}")
    print(f" Temps          : {duree_aes * 1000:.3f} ms")

    # --- 5. Construction des headers ET du metadata ---
    sous_titre("ETAPE 5 : CONSTRUCTION DES HEADERS + METADATA")
    timestamp = datetime.now().isoformat(timespec="seconds")
    lignes_headers = [
        "version=1",
        f"algo={variante}-CBC+CMAC",
        f"timestamp={timestamp}",
        f"nom_original={nom_original}",
        f"taille_aes={taille_aes}",
    ]
    headers_bytes = ("\n".join(lignes_headers) + "\n").encode("utf-8")

    # CORRECTION : metadata_bytes est construit AVANT le MAC et inclus dedans
    metadata_bytes = (
        f"nom_original={nom_original}\n"
        f"taille_aes={taille_aes}\n"
    ).encode("utf-8")

    print(" Contenu de headers.txt :")
    for l in lignes_headers:
        print(f"   {l}")
    print(" Contenu de metadata.txt :")
    for l in metadata_bytes.decode("utf-8").splitlines():
        print(f"   {l}")

    # --- 6. Calcul du MAC ---
    sous_titre("ETAPE 6 : CALCUL DU MAC (AES-CMAC)")
    # CORRECTION : metadata est inclus dans les donnees authentifiees
    message_a_mac = headers_bytes + metadata_bytes + message_chiffre
    t0 = time.perf_counter()
    mac_complet = aes_cmac(message_a_mac, K_mac)
    t1 = time.perf_counter()
    duree_mac = t1 - t0
    print(f" Donnees MAC    : headers ({len(headers_bytes)} o) + metadata ({len(metadata_bytes)} o) + ciphertext ({len(message_chiffre)} o)")
    print(f" Taille totale  : {taille_lisible(len(message_a_mac))}")
    print(f" MAC (128 bits) : {mac_complet.hex()}")
    print(f" Temps          : {duree_mac * 1000:.3f} ms")
    print(" (On garde les 128 bits. En 128-EIA2, on tronque a 32 bits)")

    # --- 7. Chiffrement de la cle AES avec RSA ---
    sous_titre("ETAPE 7 : CHIFFREMENT DE LA CLE AES (RSA)")
    cle_publique = charger_cle_publique(chemin_pub)
    e, n = cle_publique
    print(f" Cle publique   : {os.path.abspath(chemin_pub)}")
    print(f"   e = {e}")
    print(f"   n = {str(n)[:40]}... ({n.bit_length()} bits)")

    t0 = time.perf_counter()
    cle_aes_chiffree = rsa_chiffrer(cle_aes, cle_publique)
    t1 = time.perf_counter()
    duree_rsa = t1 - t0
    print(f" Taille cle RSA chiffree : {len(cle_aes_chiffree)} octets")
    print(f" Temps          : {duree_rsa * 1000:.3f} ms")

    # --- 8. Ecriture des fichiers ---
    sous_titre("ETAPE 8 : ECRITURE DES FICHIERS")
    os.makedirs(DOSSIER_ENVOI, exist_ok=True)
    chemins = {
        "headers": os.path.join(DOSSIER_ENVOI, NOM_FICHIERS["headers"]),
        "message": os.path.join(DOSSIER_ENVOI, NOM_FICHIERS["message"]),
        "mac": os.path.join(DOSSIER_ENVOI, NOM_FICHIERS["mac"]),
        "cle_aes": os.path.join(DOSSIER_ENVOI, NOM_FICHIERS["cle_aes"]),
        "metadata": os.path.join(DOSSIER_ENVOI, NOM_FICHIERS["metadata"]),
    }
    with open(chemins["headers"], "wb") as f:
        f.write(headers_bytes)
    with open(chemins["message"], "wb") as f:
        f.write(message_chiffre)
    with open(chemins["mac"], "wb") as f:
        f.write(mac_complet)
    with open(chemins["cle_aes"], "wb") as f:
        f.write(cle_aes_chiffree)
    # CORRECTION : on ecrit exactement les bytes utilises dans le MAC
    with open(chemins["metadata"], "wb") as f:
        f.write(metadata_bytes)

    for nom, chemin in chemins.items():
        taille = os.path.getsize(chemin)
        print(f" {os.path.basename(chemin):<15} : {taille_lisible(taille)}")

    # --- 9. Resume et metriques ---
    titre("RESUME - EMETTEUR")
    print(f" Message original   : {taille_lisible(len(message))}")
    print(f" Message chiffre    : {taille_lisible(len(message_chiffre))}")
    print(f" MAC (128 bits)     : {mac_complet.hex()}")
    print(f" Cle AES chiffree   : {taille_lisible(len(cle_aes_chiffree))}")
    print(f" Dossier de sortie  : {os.path.abspath(DOSSIER_ENVOI)}")
    print()
    print(f" Temps AES          : {duree_aes * 1000:.3f} ms")
    print(f" Temps CMAC         : {duree_mac * 1000:.3f} ms")
    print(f" Temps RSA          : {duree_rsa * 1000:.3f} ms")
    print(f" Temps total        : {(duree_aes + duree_mac + duree_rsa) * 1000:.3f} ms")
    print()
    print(" Prochaine etape :")
    print(f"   1. Copier les 5 fichiers de '{DOSSIER_ENVOI}/' vers 'recu_cmac/'")
    print(f"   2. Lancer 'python recepteur_cmac.py'")


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def main():
    titre("EMETTEUR - Chiffrement + authentification (AES-CBC + CMAC + RSA)")

    chemin_fichier = demander_fichier()
    taille_aes = demander_taille_aes()
    chemin_pub = demander_cle_publique()

    process = psutil.Process()
    process.cpu_percent(interval=None)
    mem_before = process.memory_info().rss
    cpu_t0 = time.process_time()
    t0 = time.perf_counter()

    chiffrer_et_authentifier(chemin_fichier, taille_aes, chemin_pub)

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