# ============================================================================
# aes_cmac.py - Implementation pedagogique de AES-CMAC (RFC 4493)
# ============================================================================
#
# Ce fichier implemente l'algorithme AES-CMAC avec tracage detaille.
#
# USAGE :
#   1. Execution directe (menu interactif) :
#         python aes_cmac.py
#   2. Import par d'autres scripts :
#         from aes_cmac import aes_cmac, verifier_cmac, kdf
#
# DEPENDANCE :
#   - aes_cbc_variants.py  (pour encrypt_block et key_expansion)
#
# REFERENCES :
#   - RFC 4493 : "The AES-CMAC Algorithm"
#   - NIST SP 800-38B : "Recommendation for Block Cipher Modes of Operation"
#   - 3GPP TS 33.401 : 128-EIA2 / 128-NIA2 (reseau mobile)
#
# NOTES :
#   - hashlib.sha256 (KDF) est utilise car le professeur n'a interdit
#     les bibliotheques QUE pour RSA. hashlib fait partie de la stdlib.
#   - verifier_cmac supporte les MAC tronques (ex: 32 bits en 128-EIA2).
# ============================================================================

import os
import secrets
import hashlib

from aes_cbc_variants import encrypt_block, key_expansion


# ----------------------------------------------------------------------------
# CONSTANTE
# ----------------------------------------------------------------------------
# Polynome de reduction pour le decalage a gauche (RFC 4493) :
#   Rb = 0x00000000000000000000000000000087
# Attention : 0x87 appartient a GF(2^128) (corps de CMAC),
#             different de 0x1b qui appartient a GF(2^8) (corps d'AES).
RB = bytes.fromhex("00000000000000000000000000000087")


# ============================================================================
# 1. KDF - Derivation de cles
# ============================================================================
def kdf(master_key, label, length=16):
    """
    Derive une cle a partir d'une cle maitre et d'un label.

    Formule : sous_cle = SHA-256(master_key || label)[:length]

    Args:
        master_key : bytes (cle maitre, ex: cle_aes de 16/24/32 octets)
        label      : str  ("encryption" ou "authentication")
        length     : int  (16, 24 ou 32 pour AES-128/192/256)

    Returns:
        bytes (length octets)

    Pourquoi un KDF ?
        On ne doit JAMAIS utiliser la meme cle pour deux usages
        (chiffrement et authentification). Sinon, une fuite de l'un
        compromet l'autre. Le KDF permet d'obtenir deux cles
        independantes a partir d'une seule cle maitre.

    Note : hashlib.sha256 est utilise. Il fait partie de la bibliotheque
    standard Python (pas une bibliotheque crypto externe). Le professeur
    n'a interdit les bibliotheques que pour RSA.
    """
    return hashlib.sha256(master_key + label.encode("utf-8")).digest()[:length]


# ============================================================================
# 2. Helpers bit a bit
# ============================================================================
def xor_bytes(a, b):
    """XOR octet par octet entre deux bytes de meme longueur."""
    return bytes(x ^ y for x, y in zip(a, b))


def shift_left(bloc):
    """
    Decale un bloc de 16 octets d'UN bit vers la gauche.
    Le bit de poids fort (MSB) est perdu (il sera traite par XOR 0x87).
    """
    resultat = bytearray(16)
    carry = 0
    for i in range(15, -1, -1):
        octet = bloc[i]
        resultat[i] = ((octet << 1) | carry) & 0xFF
        carry = (octet >> 7) & 1
    return bytes(resultat)


def get_msb(bloc):
    """Retourne le bit de poids fort (MSB) d'un bloc : 0 ou 1."""
    return bloc[0] >> 7


# ============================================================================
# 3. Generation des sous-cles K1 et K2 (RFC 4493, section 2.3)
# ============================================================================
def _generer_sous_cles(rk, verbose=False):
    """Version interne : recoit deja les round_keys (evite de recalculer)."""
    # --- Etape A : L = AES-128(K, 0^128) ---
    L = bytes(encrypt_block([0] * 16, rk, 10))

    if verbose:
        print(" Etape A : L = AES-128(K, 0^128)")
        print(f"   Entree 0^128 : {'00' * 16}")
        print(f"   L (hex)      : {L.hex()}")
        print()

    # --- Etape B : K1 = derive de L ---
    msb_L = get_msb(L)
    L_shift = shift_left(L)

    if msb_L == 0:
        K1 = L_shift
    else:
        K1 = xor_bytes(L_shift, RB)

    if verbose:
        op = "shift_left seul (MSB=0)" if msb_L == 0 else "shift_left + XOR 0x87 (MSB=1)"
        print(f" Etape B : K1 = {op}")
        print(f"   MSB(L)       : {msb_L}")
        print(f"   L << 1       : {L_shift.hex()}")
        if msb_L == 1:
            print(f"   XOR 0x87     : {K1.hex()}")
        print(f"   K1 (final)   : {K1.hex()}")
        print()

    # --- Etape C : K2 = derive de K1 ---
    msb_K1 = get_msb(K1)
    K1_shift = shift_left(K1)

    if msb_K1 == 0:
        K2 = K1_shift
    else:
        K2 = xor_bytes(K1_shift, RB)

    if verbose:
        op = "shift_left seul (MSB=0)" if msb_K1 == 0 else "shift_left + XOR 0x87 (MSB=1)"
        print(f" Etape C : K2 = {op}")
        print(f"   MSB(K1)      : {msb_K1}")
        print(f"   K1 << 1      : {K1_shift.hex()}")
        if msb_K1 == 1:
            print(f"   XOR 0x87     : {K2.hex()}")
        print(f"   K2 (final)   : {K2.hex()}")

    return K1, K2


def generer_sous_cles(key, verbose=False):
    """
    Genere les sous-cles K1 et K2 a partir de la cle maitre.
    La cle doit faire 16 octets (AES-128, standard RFC 4493).
    """
    if len(key) != 16:
        raise ValueError(f"La cle CMAC doit faire 16 octets (recu {len(key)})")
    rk = key_expansion(key, 4, 10)
    return _generer_sous_cles(rk, verbose=verbose)


# ============================================================================
# 4. Padding ISO/IEC 9797-1 (methode 2, dit "10*")
# ============================================================================
def padding_10_etoiles(bloc, verbose=False):
    """
    Padding "10*" : ajoute 0x80 puis des 0x00 jusqu'a 16 octets.
    Le nom vient de la notation binaire : 1 suivi de 0 (le * = repetition).
    """
    resultat = bloc + b"\x80"
    while len(resultat) < 16:
        resultat += b"\x00"

    if verbose:
        print(f"   Padding 10* : {len(bloc)} octet(s) -> 16 octets")
        print(f"     Entree  : {bloc.hex() if bloc else '(vide)'}")
        print(f"     Sortie  : {resultat.hex()}")

    return resultat


# ============================================================================
# 5. Calcul du CMAC (coeur de l'algorithme)
# ============================================================================
def aes_cmac(message, key, verbose=False):
    """
    Calcule le CMAC d'un message (bytes) avec une cle de 16 octets (AES-128).

    Args:
        message : bytes (peut etre vide)
        key     : bytes (16 octets = 128 bits)
        verbose : bool (True = affiche les etapes intermediaires)

    Returns:
        bytes (16 octets = 128 bits) = le CMAC
    """
    if len(key) != 16:
        raise ValueError(f"La cle CMAC doit faire 16 octets (recu {len(key)})")

    rk = key_expansion(key, 4, 10)

    if verbose:
        print()
        print(" " + "=" * 66)
        print(" CALCUL DU CMAC")
        print(" " + "=" * 66)
        print(f" Cle (K)      : {key.hex()}")
        print(f" Message      : {message.hex() if message else '(vide)'}")
        print(f" Taille       : {len(message)} octet(s)")
        print()

    K1, K2 = _generer_sous_cles(rk, verbose=verbose)

    # --- Decoupage + traitement du dernier bloc ---
    if len(message) == 0:
        n = 1
        dernier_complet = False
        dernier_bloc = b""
    elif len(message) % 16 == 0:
        n = len(message) // 16
        dernier_complet = True
        dernier_bloc = message[-16:]
    else:
        n = (len(message) + 15) // 16
        dernier_complet = False
        dernier_bloc = message[(n - 1) * 16:]

    if verbose:
        print()
        print(f" Etape 2 : decoupage")
        print(f"   Nombre de blocs : {n}")
        print(f"   Dernier bloc    : {'complet (16 octets)' if dernier_complet else 'incomplet'}")
        print()

    if dernier_complet:
        M_last = xor_bytes(dernier_bloc, K1)
        if verbose:
            print(f"   Cas : dernier bloc COMPLET -> XOR K1")
            print(f"     dernier bloc : {dernier_bloc.hex()}")
            print(f"     K1           : {K1.hex()}")
            print(f"     M_last       : {M_last.hex()}")
        nb_blocs_complets = n - 1
    else:
        padded = padding_10_etoiles(dernier_bloc, verbose=verbose)
        M_last = xor_bytes(padded, K2)
        if verbose:
            print(f"   Cas : dernier bloc INCOMPLET -> padding 10* puis XOR K2")
            print(f"     K2           : {K2.hex()}")
            print(f"     M_last       : {M_last.hex()}")
        nb_blocs_complets = n - 1

    # --- CBC-MAC ---
    if verbose:
        print()
        print(f" Etape 3 : CBC-MAC")
        print(f"   On traite {nb_blocs_complets} bloc(s) complet(s) puis le dernier")

    X = bytes(16)  # 0^128

    for i in range(nb_blocs_complets):
        bloc = message[i * 16:(i + 1) * 16]
        Y = xor_bytes(X, bloc)
        X = bytes(encrypt_block(list(Y), rk, 10))
        if verbose:
            print()
            print(f"   --- Bloc {i + 1} ---")
            print(f"     M{i + 1}       : {bloc.hex()}")
            print(f"     Y{i + 1} = X XOR M{i + 1} : {Y.hex()}")
            print(f"     X{i + 1} = AES-128(K, Y{i + 1}) : {X.hex()}")

    Y_last = xor_bytes(X, M_last)
    T = bytes(encrypt_block(list(Y_last), rk, 10))

    if verbose:
        print()
        print(f"   --- Bloc final ---")
        print(f"     M_last       : {M_last.hex()}")
        print(f"     Y_last = X{nb_blocs_complets} XOR M_last : {Y_last.hex()}")
        print(f"     T = AES-128(K, Y_last) : {T.hex()}")
        print()
        print(" " + "=" * 66)
        print(f" CMAC (128 bits) : {T.hex()}")
        print(" " + "=" * 66)

    return T


# ============================================================================
# 6. Verification (compare en temps constant, supporte les MAC tronques)
# ============================================================================
def verifier_cmac(message, key, mac_recu):
    """
    Verifie qu'un MAC recu correspond bien au message.

    IMPORTANT : on utilise secrets.compare_digest (au lieu de ==)
    pour eviter les attaques par analyse temporelle (timing attacks).
    Si on utilisait ==, la comparaison s'arrete au premier octet
    different, ce qui fuite un peu d'information.

    CORRECTION : on tronque mac_calcule a len(mac_recu) pour supporter
    les MAC tronques (ex: 32 bits = 4 octets en 128-EIA2).
    Sans cette troncature, la comparaison echouerait toujours si on
    decide de tronquer le MAC a l'emission.

    Args:
        message   : bytes (donnees authentifiees)
        key       : bytes (16 octets = cle CMAC)
        mac_recu  : bytes (MAC recu, taille quelconque <= 16)

    Returns:
        True si le MAC est valide, False sinon.
    """
    mac_calcule = aes_cmac(message, key, verbose=False)[:len(mac_recu)]
    return secrets.compare_digest(mac_calcule, mac_recu)


# ============================================================================
# 7. Demos interactives
# ============================================================================
def demo_sous_cles():
    print()
    print("=" * 70)
    print(" DEMO 1 : Generation des sous-cles K1 et K2 (RFC 4493)")
    print("=" * 70)
    print()
    print(" On part de la cle de test du RFC 4493 (Appendix A) :")
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    print(f"   K = {key.hex()}")
    print()

    K1, K2 = generer_sous_cles(key, verbose=True)

    print()
    print(" " + "-" * 66)
    print(" Verification avec RFC 4493 (Appendix A) :")
    print(f"   K1 attendu : fbeed618357133667c85e08f7236a8de")
    print(f"   K1 obtenu  : {K1.hex()}")
    print(f"   {'[OK]' if K1.hex() == 'fbeed618357133667c85e08f7236a8de' else '[KO]'}")
    print()
    print(f"   K2 attendu : f7ddac306ae266ccf90bc11ee46d513b")
    print(f"   K2 obtenu  : {K2.hex()}")
    print(f"   {'[OK]' if K2.hex() == 'f7ddac306ae266ccf90bc11ee46d513b' else '[KO]'}")


def demo_cmac_court():
    print()
    print("=" * 70)
    print(" DEMO 2 : CMAC sur un message de 16 octets (bloc complet)")
    print("=" * 70)

    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    message = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")

    T = aes_cmac(message, key, verbose=True)

    print()
    print(" Resultat RFC 4493 attendu : 070a16b46b4d4144f79bdd9dd04a287c")
    print(f" Resultat obtenu           : {T.hex()}")
    if T.hex() == "070a16b46b4d4144f79bdd9dd04a287c":
        print(" [OK] Conforme au RFC 4493")
    else:
        print(" [KO] Non conforme")


def demo_cmac_long():
    print()
    print("=" * 70)
    print(" DEMO 3 : CMAC sur un message de 40 octets (blocs + incomplet)")
    print("=" * 70)
    print()
    print(" Le message fait 40 octets = 2 blocs complets (32) + 8 octets")
    print(" -> le dernier bloc sera padde avec 10*")

    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    message = bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411"
    )

    T = aes_cmac(message, key, verbose=True)

    print()
    print(" Resultat RFC 4493 attendu : dfa66747de9ae63030ca32611497c827")
    print(f" Resultat obtenu           : {T.hex()}")
    if T.hex() == "dfa66747de9ae63030ca32611497c827":
        print(" [OK] Conforme au RFC 4493")
    else:
        print(" [KO] Non conforme")


def demo_tests_rfc():
    print()
    print("=" * 70)
    print(" DEMO 4 : Les 4 vecteurs de test RFC 4493 (Appendix A)")
    print("=" * 70)

    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

    vecteurs = [
        ("Message vide (0 octet)", b"",
         "bb1d6929e95937287fa37d129b756746"),
        ("Message 16 octets",
         bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
         "070a16b46b4d4144f79bdd9dd04a287c"),
        ("Message 40 octets",
         bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                       "ae2d8a571e03ac9c9eb76fac45af8e51"
                       "30c81c46a35ce411"),
         "dfa66747de9ae63030ca32611497c827"),
        ("Message 64 octets",
         bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"
                       "ae2d8a571e03ac9c9eb76fac45af8e51"
                       "30c81c46a35ce411e5fbc1191a0a52ef"
                       "f69f2445df4f9b17ad2b417be66c3710"),
         "51f0bebf7e3b9d92fc49741779363cfe"),
    ]

    tous_ok = True
    for i, (nom, msg, attendu) in enumerate(vecteurs, 1):
        T = aes_cmac(msg, key)
        ok = T.hex() == attendu
        tous_ok = tous_ok and ok
        print()
        print(f" Test {i} : {nom}")
        print(f"   Message : {msg.hex() if msg else '(vide)'}")
        print(f"   Attendu : {attendu}")
        print(f"   Obtenu  : {T.hex()}")
        print(f"   {'[OK]' if ok else '[KO]'}")

    print()
    print(" " + "=" * 66)
    if tous_ok:
        print(" SUCCES : les 4 vecteurs RFC 4493 sont valides !")
    else:
        print(" ECHEC : au moins un vecteur est invalide.")
    print(" " + "=" * 66)


def demo_kdf():
    print()
    print("=" * 70)
    print(" DEMO 5 : Derivation de cles (KDF)")
    print("=" * 70)
    print()
    print(" Contexte : la cle AES (16/24/32 octets) a ete transmise via RSA.")
    print(" On en derive 2 cles separees : une pour AES-CBC, une pour AES-CMAC.")
    print()

    cle_aes = os.urandom(16)
    print(f" Cle maitre (cle_aes) : {cle_aes.hex()}")
    print(f" Taille              : {len(cle_aes)} octets")
    print()

    K_enc = kdf(cle_aes, "encryption", 16)
    K_mac = kdf(cle_aes, "authentication", 16)

    print(f" K_enc = KDF(cle_aes, \"encryption\")     : {K_enc.hex()}")
    print(f" K_mac = KDF(cle_aes, \"authentication\") : {K_mac.hex()}")
    print()
    print(" Observations :")
    print("   - Les deux cles sont DIFFERENTES (isolation des usages)")
    print("   - Emetteur et recepteur calculent les MEMES K_enc et K_mac")
    print("   - Le label (\"encryption\" / \"authentication\") garantit")
    print("     qu'aucune fuite de l'une ne compromet l'autre")


def demo_verification():
    print()
    print("=" * 70)
    print(" DEMO 6 : Verification du CMAC (bon vs altere, et MAC tronque)")
    print("=" * 70)

    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    message = b"Bonjour, ceci est un message a authentifier."

    print()
    print(f" Message : {message!r}")
    print(f" Taille  : {len(message)} octets")
    print()

    mac = aes_cmac(message, key)
    print(f" MAC calcule (128 bits) : {mac.hex()}")
    print()

    # Test 1 : bon MAC complet
    print(" Test 1 : verification avec le BON MAC complet (128 bits)")
    if verifier_cmac(message, key, mac):
        print("   -> ACCEPTE (message authentique)")
    else:
        print("   -> REJETE (probleme : devrait etre accepte)")
    print()

    # Test 2 : MAC tronque a 32 bits (comme 128-EIA2)
    mac_tronque = mac[:4]
    print(" Test 2 : verification avec un MAC TRONQUE a 32 bits (128-EIA2)")
    print(f"   MAC tronque : {mac_tronque.hex()}")
    if verifier_cmac(message, key, mac_tronque):
        print("   -> ACCEPTE (la troncature est bien supportee)")
    else:
        print("   -> REJETE (probleme : la troncature devrait etre supportee)")
    print()

    # Test 3 : MAC altere
    mac_altere = bytes([mac[0] ^ 0x01]) + mac[1:]
    print(" Test 3 : verification avec un MAC altere (1 bit flippe)")
    print(f"   MAC altere : {mac_altere.hex()}")
    if verifier_cmac(message, key, mac_altere):
        print("   -> ACCEPTE (PROBLEME : devrait etre rejete)")
    else:
        print("   -> REJETE (normal : le MAC ne correspond plus)")
    print()

    # Test 4 : message altere
    message_altere = message + b" (modifie)"
    print(" Test 4 : verification avec un MESSAGE altere")
    print(f"   Message altere : {message_altere!r}")
    if verifier_cmac(message_altere, key, mac):
        print("   -> ACCEPTE (PROBLEME : devrait etre rejete)")
    else:
        print("   -> REJETE (normal : le message a change)")


# ============================================================================
# 8. Menu principal
# ============================================================================
def afficher_entete():
    print()
    print("=" * 70)
    print(" AES-CMAC - Implementation pedagogique (RFC 4493)")
    print("=" * 70)
    print()
    print(" Ce fichier peut etre :")
    print("   1. Execute directement : python aes_cmac.py")
    print("   2. Importe par : emetteur_cmac.py / recepteur_cmac.py")
    print()
    print(" Dependance : aes_cbc_variants.py (doit etre dans le meme dossier)")


def menu():
    print()
    print("=" * 70)
    print(" MENU")
    print("=" * 70)
    print("  1. Generer les sous-cles K1 et K2 (RFC 4493)")
    print("  2. Calcul detaille du CMAC (message 16 octets)")
    print("  3. Calcul detaille du CMAC (message 40 octets)")
    print("  4. Lancer les 4 tests RFC 4493")
    print("  5. Montrer la derivation de cles (KDF)")
    print("  6. Montrer la verification (bon MAC, tronque, altere)")
    print("  7. Tout lancer dans l'ordre")
    print("  0. Quitter")
    return input("\n Ton choix : ").strip()


def main():
    afficher_entete()

    while True:
        choix = menu()

        if choix == "1":
            demo_sous_cles()
        elif choix == "2":
            demo_cmac_court()
        elif choix == "3":
            demo_cmac_long()
        elif choix == "4":
            demo_tests_rfc()
        elif choix == "5":
            demo_kdf()
        elif choix == "6":
            demo_verification()
        elif choix == "7":
            demo_sous_cles()
            demo_cmac_court()
            demo_cmac_long()
            demo_tests_rfc()
            demo_kdf()
            demo_verification()
        elif choix == "0":
            print("\n A bientot !\n")
            return
        else:
            print("\n [KO] Choix invalide.")


# ============================================================================
# Point d'entree
# ============================================================================
if __name__ == "__main__":
    main()