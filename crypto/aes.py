# ============================================================
# crypto/aes.py - AES 128/192/256 ecrit a la main (FIPS 197)
# Modes : CBC (code d'origine, conserve) et CTR (ajoute pour 128-NEA2)
# Reprise de aes_cbc_variants.py : sections 1 a 6 inchangees.
# ATTENTION : code pedagogique, PAS pour de vraies donnees.
# ============================================================

import os
# ============================================================
# 1. S-Box (Figure 7 du FIPS 197)
# ============================================================
S_BOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

# ============================================================
# 1.b S-Box INVERSE (Figure 14 du FIPS 197)
# ============================================================
INV_S_BOX = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
]

# ============================================================
# 2. Utilitaires
# ============================================================
def xtime(a):
    """Multiplication par {02} dans GF(2^8)."""
    a <<= 1
    if a & 0x100:
        a ^= 0x1b
    return a & 0xff

def gmul(a, b):
    """Multiplication generale dans GF(2^8) : a x b."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi:
            a ^= 0x1b
        b >>= 1
    return p

def aes_params(key):
    """Retourne (Nk, Nr) selon la longueur de la cle (16, 24 ou 32 octets)."""
    n = len(key)
    if n == 16:
        return 4, 10      # AES-128
    elif n == 24:
        return 6, 12      # AES-192
    elif n == 32:
        return 8, 14      # AES-256
    else:
        raise ValueError(f"Longueur de cle invalide : {n} octets (attendu 16, 24 ou 32)")

# ============================================================
# 3. KEY EXPANSION (parametree)
# ============================================================
def key_expansion(key, Nk, Nr):
    """Genere Nr+1 round keys (chacune = 16 octets)."""
    RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,
            0x6c,0xd8,0xab,0x4d]

    total_words = 4 * (Nr + 1)

    w = [list(key[4*i : 4*i+4]) for i in range(Nk)]

    for i in range(Nk, total_words):
        temp = w[i-1].copy()
        if i % Nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [S_BOX[b] for b in temp]
            temp[0] ^= RCON[i//Nk - 1]
        elif Nk == 8 and i % Nk == 4:
            temp = [S_BOX[b] for b in temp]
        w.append([w[i-Nk][j] ^ temp[j] for j in range(4)])

    round_keys = []
    for r in range(Nr + 1):
        rk = []
        for j in range(4):
            rk.extend(w[4*r + j])
        round_keys.append(rk)
    return round_keys

# ============================================================
# 4. CHIFFREMENT D'UN BLOC
# ============================================================
def encrypt_block(block, round_keys, Nr):
    state = list(block)
    state = [s ^ k for s, k in zip(state, round_keys[0])]

    for rnd in range(1, Nr):
        state = [S_BOX[b] for b in state]
        matrice = [[state[row + 4*col] for col in range(4)] for row in range(4)]
        for r in range(1, 4):
            matrice[r] = matrice[r][r:] + matrice[r][:r]
        state = [matrice[row][col] for col in range(4) for row in range(4)]
        matrice = [[state[row + 4*col] for col in range(4)] for row in range(4)]
        for c in range(4):
            s0, s1, s2, s3 = matrice[0][c], matrice[1][c], matrice[2][c], matrice[3][c]
            matrice[0][c] = xtime(s0) ^ (xtime(s1) ^ s1) ^ s2 ^ s3
            matrice[1][c] = s0 ^ xtime(s1) ^ (xtime(s2) ^ s2) ^ s3
            matrice[2][c] = s0 ^ s1 ^ xtime(s2) ^ (xtime(s3) ^ s3)
            matrice[3][c] = (xtime(s0) ^ s0) ^ s1 ^ s2 ^ xtime(s3)
        state = [matrice[row][col] for col in range(4) for row in range(4)]
        state = [s ^ k for s, k in zip(state, round_keys[rnd])]

    state = [S_BOX[b] for b in state]
    matrice = [[state[row + 4*col] for col in range(4)] for row in range(4)]
    for r in range(1, 4):
        matrice[r] = matrice[r][r:] + matrice[r][:r]
    state = [matrice[row][col] for col in range(4) for row in range(4)]
    state = [s ^ k for s, k in zip(state, round_keys[Nr])]
    return state

# ============================================================
# 4.b DECHIFFREMENT D'UN BLOC
# ============================================================
def decrypt_block(block, round_keys, Nr):
    state = list(block)
    state = [s ^ k for s, k in zip(state, round_keys[Nr])]

    for rnd in range(Nr-1, 0, -1):
        matrice = [[state[row + 4*col] for col in range(4)] for row in range(4)]
        for r in range(1, 4):
            matrice[r] = matrice[r][-r:] + matrice[r][:-r]
        state = [matrice[row][col] for col in range(4) for row in range(4)]
        state = [INV_S_BOX[b] for b in state]
        state = [s ^ k for s, k in zip(state, round_keys[rnd])]
        matrice = [[state[row + 4*col] for col in range(4)] for row in range(4)]
        for c in range(4):
            s0, s1, s2, s3 = matrice[0][c], matrice[1][c], matrice[2][c], matrice[3][c]
            matrice[0][c] = gmul(s0,0x0e) ^ gmul(s1,0x0b) ^ gmul(s2,0x0d) ^ gmul(s3,0x09)
            matrice[1][c] = gmul(s0,0x09) ^ gmul(s1,0x0e) ^ gmul(s2,0x0b) ^ gmul(s3,0x0d)
            matrice[2][c] = gmul(s0,0x0d) ^ gmul(s1,0x09) ^ gmul(s2,0x0e) ^ gmul(s3,0x0b)
            matrice[3][c] = gmul(s0,0x0b) ^ gmul(s1,0x0d) ^ gmul(s2,0x09) ^ gmul(s3,0x0e)
        state = [matrice[row][col] for col in range(4) for row in range(4)]

    matrice = [[state[row + 4*col] for col in range(4)] for row in range(4)]
    for r in range(1, 4):
        matrice[r] = matrice[r][-r:] + matrice[r][:-r]
    state = [matrice[row][col] for col in range(4) for row in range(4)]
    state = [INV_S_BOX[b] for b in state]
    state = [s ^ k for s, k in zip(state, round_keys[0])]
    return state

# ============================================================
# 5. PADDING PKCS#7
# ============================================================
def pad_pkcs7(data):
    manque = 16 - (len(data) % 16)
    return data + bytes([manque] * manque)

def unpad_pkcs7(data):
    if len(data) == 0:
        return data
    n = data[-1]
    return data[:-n]

# ============================================================
# 6. CHIFFREMENT / DECHIFFREMENT CBC
# ============================================================
def encrypt_data(data, key):
    Nk, Nr = aes_params(key)
    round_keys = key_expansion(list(key), Nk, Nr)
    padded = pad_pkcs7(data)
    iv = os.urandom(16)
    resultat = bytearray(iv)
    precedent = list(iv)
    for i in range(0, len(padded), 16):
        bloc = padded[i:i+16]
        bloc_xor = [bloc[j] ^ precedent[j] for j in range(16)]
        chiffre = encrypt_block(bloc_xor, round_keys, Nr)
        resultat.extend(chiffre)
        precedent = chiffre
    return bytes(resultat)

def decrypt_data(data, key):
    Nk, Nr = aes_params(key)
    round_keys = key_expansion(list(key), Nk, Nr)
    iv = data[:16]
    ciphertext = data[16:]
    resultat = bytearray()
    precedent = list(iv)
    for i in range(0, len(ciphertext), 16):
        bloc = ciphertext[i:i+16]
        dechiffre = decrypt_block(bloc, round_keys, Nr)
        bloc_clair = [dechiffre[j] ^ precedent[j] for j in range(16)]
        resultat.extend(bloc_clair)
        precedent = list(bloc)
    return unpad_pkcs7(bytes(resultat))


# ============================================================
# 7. MODE CTR (ajoute pour 128-NEA2)
# ============================================================
def ctr_xcrypt(data, key, bloc_compteur):
    """
    Chiffre OU dechiffre `data` en AES-CTR (l'operation est symetrique).
    bloc_compteur : 16 octets (bloc initial). Incremente comme un entier
    de 128 bits (big-endian) a chaque bloc de 16 octets.
    Pas de padding : la sortie a exactement la taille de l'entree.
    ATTENTION : ne jamais reutiliser (cle, compteur) : le XOR de deux
    messages fuiterait.
    """
    if len(bloc_compteur) != 16:
        raise ValueError("Le bloc compteur doit faire 16 octets")
    Nk, Nr = aes_params(key)
    round_keys = key_expansion(list(key), Nk, Nr)
    ctr = int.from_bytes(bloc_compteur, "big")
    sortie = bytearray()
    for i in range(0, len(data), 16):
        flux = encrypt_block(list(ctr.to_bytes(16, "big")), round_keys, Nr)
        morceau = data[i:i + 16]
        sortie.extend(b ^ k for b, k in zip(morceau, flux))
        ctr = (ctr + 1) % (1 << 128)
    return bytes(sortie)
