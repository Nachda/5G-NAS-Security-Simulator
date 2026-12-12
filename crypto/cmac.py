# ============================================================================
# crypto/cmac.py - AES-CMAC (RFC 4493) ecrit a la main
# Reprise de aes_cmac.py (sections 2 a 6 inchangees). Le KDF d'origine
# (SHA-256 simple) est remplace par crypto/kdf.py (HMAC-SHA-256).
# ============================================================================

import secrets

from .aes import encrypt_block, key_expansion

# ----------------------------------------------------------------------------
# CONSTANTE
# ----------------------------------------------------------------------------
# Polynome de reduction pour le decalage a gauche (RFC 4493) :
#   Rb = 0x00000000000000000000000000000087
# Attention : 0x87 appartient a GF(2^128) (corps de CMAC),
#             different de 0x1b qui appartient a GF(2^8) (corps d'AES).
RB = bytes.fromhex("00000000000000000000000000000087")


# ============================================================================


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
