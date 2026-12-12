# ============================================================
# AES (128 / 192 / 256) en mode CBC
# Chiffrement / Dechiffrement de texte, fichier .txt ou image
# Metriques : temps reel, temps CPU, memoire + pourcentages
# ============================================================

import getpass
import time
import os
import psutil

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
# 7. TESTS FIPS 197
# ============================================================
def test_fips():
    print("=" * 60)
    print(" TESTS FIPS 197 (Appendix C)")
    print("=" * 60)

    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")

    tests = [
        ("AES-128", "000102030405060708090a0b0c0d0e0f",
                    "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("AES-192", "000102030405060708090a0b0c0d0e0f1011121314151617",
                    "dda97ca4864cdfe06eaf70a0ec0d7191"),
        ("AES-256", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                    "8ea2b7ca516745bfeafc49904b496089"),
    ]

    all_ok = True
    for nom, key_hex, ct_hex_attendu in tests:
        key = bytes.fromhex(key_hex)
        Nk, Nr = aes_params(key)
        rk = key_expansion(list(key), Nk, Nr)

        t0 = time.perf_counter()
        ct = encrypt_block(list(plaintext), rk, Nr)
        t1 = time.perf_counter()
        duree_enc = t1 - t0

        t0 = time.perf_counter()
        pt = decrypt_block(ct, rk, Nr)
        t1 = time.perf_counter()
        duree_dec = t1 - t0

        ct_hex = bytes(ct).hex()
        ok_enc = (ct_hex == ct_hex_attendu)
        ok_dec = (bytes(pt) == plaintext)

        print()
        print(f"--- {nom} (Nk={Nk}, Nr={Nr}) ---")
        print(f"  Cle        : {key_hex}")
        print(f"  Ciphertext : {ct_hex}")
        print(f"  Attendu    : {ct_hex_attendu}")
        print(f"  {'[OK] Chiffrement' if ok_enc else '[KO] Chiffrement'}")
        print(f"  {'[OK] Dechiffrement' if ok_dec else '[KO] Dechiffrement'}")
        print(f"  [T] Enc : {duree_enc*1000:.4f} ms | Dec : {duree_dec*1000:.4f} ms")

        if not (ok_enc and ok_dec):
            all_ok = False

    print()
    if all_ok:
        print("[SUCCES] Les 3 variantes AES sont conformes au FIPS 197 !")
    else:
        print("[ECHEC] Au moins une variante ne correspond pas.")

# ============================================================
# 8. INTERFACE UTILISATEUR
# ============================================================
def demander_cle():
    print()
    while True:
        cle_str = getpass.getpass("Entre la cle (16, 24 ou 32 caracteres) : ")
        if len(cle_str) in (16, 24, 32):
            break
        print(f"[KO] Erreur : la cle fait {len(cle_str)} caracteres.")
        print("   Il faut 16, 24 ou 32 caracteres. Reessaie.\n")

    key = cle_str.encode("utf-8")
    variante = {16: "AES-128", 24: "AES-192", 32: "AES-256"}[len(key)]
    print(f"[OK] Cle acceptee ({len(key)} octets) -> detection automatique : {variante}")
    return key, variante

def afficher_resultat(mode, variante, chemin_entree, chemin_sortie,
                      taille_entree, taille_sortie, resultat,
                      duree, cpu_total, mem_utilisee_mo, mem_after):
    """Affiche un bloc RESULTAT clair et complet, pour chiffrement ET dechiffrement."""
    ram_totale = psutil.virtual_memory().total
    ram_pct    = (mem_utilisee_mo * 1024 * 1024) / ram_totale * 100
    rss_pct    = (mem_after / ram_totale) * 100
    cpu_pct    = (cpu_total / duree) * 100 if duree > 0 else 0

    label = "CHIFFREMENT" if mode == "enc" else "DECHIFFREMENT"

    print()
    print("=" * 60)
    print(f" RESULTAT - {label} ({variante})")
    print("=" * 60)
    print(f"  Entree         : {chemin_entree}")
    print(f"  -> taille     : {taille_entree} octets")
    print(f"  Sortie         : {chemin_sortie}")
    print(f"  -> taille     : {taille_sortie} octets")

    if mode == "enc":
        print(f"  IV (16 oct.)   : {resultat[:16].hex()}")

    print()
    print(f"  Temps reel     : {duree*1000:.3f} ms")
    print(f"  Temps CPU      : {cpu_total*1000:.3f} ms ({cpu_pct:.1f} % d'un coeur)")
    print(f"  Memoire delta  : {mem_utilisee_mo:+.3f} Mo ({ram_pct:.6f} % de la RAM)")
    print(f"  RSS processus  : {mem_after/(1024*1024):.1f} Mo ({rss_pct:.4f} % de la RAM)")
    print("=" * 60)

def main():
    print("=" * 60)
    print(" AES (128/192/256) en mode CBC - Chiffrement / Dechiffrement")
    print("=" * 60)
    print()

    print("Que veux-tu faire ?")
    print("  1. Chiffrer un texte tape au clavier")
    print("  2. Chiffrer un fichier .txt")
    print("  3. Chiffrer une image (.png / .jpg / .bmp)")
    print("  4. Dechiffrer un fichier .enc")
    print("  5. Lancer les tests FIPS 197 (AES-128, 192, 256)")
    choix = input("Ton choix (1, 2, 3, 4 ou 5) : ").strip()

    if choix == "5":
        test_fips()
        return

    type_fichier = "texte"
    chemin_entree = "(clavier)"

    if choix == "1":
        texte = input("Entre ton texte : ")
        data = texte.encode("utf-8")
        nom_sortie = "texte_chiffre.bin"
        mode = "enc"

    elif choix == "2":
        chemin = input("Chemin du fichier .txt : ").strip().strip('"')
        chemin_entree = os.path.abspath(chemin)
        with open(chemin, "rb") as f:
            data = f.read()
        nom_sortie = chemin + ".enc"
        mode = "enc"

    elif choix == "3":
        chemin = input("Chemin de l'image : ").strip().strip('"')
        chemin_entree = os.path.abspath(chemin)
        with open(chemin, "rb") as f:
            data = f.read()
        nom_sortie = chemin + ".enc"
        mode = "enc"
        type_fichier = "image"

    elif choix == "4":
        chemin = input("Chemin du fichier .enc : ").strip().strip('"')
        chemin_entree = os.path.abspath(chemin)
        with open(chemin, "rb") as f:
            data = f.read()

        if chemin.lower().endswith((".png.enc", ".jpg.enc", ".jpeg.enc",
                                     ".bmp.enc", ".gif.enc")):
            base = chemin.rsplit(".", 2)[0]
            ext  = chemin.rsplit(".", 2)[1]
            nom_sortie = f"{base}_decrypted.{ext}"
            type_fichier = "image"
        else:
            nom_sortie = chemin + ".dec"
            type_fichier = "texte"
        mode = "dec"

    else:
        print("Choix invalide.")
        return

    # --- Cle ---
    key, variante = demander_cle()

    # --- Metriques AVANT ---
    print()
    process = psutil.Process()
    process.cpu_percent(interval=None)
    mem_before = process.memory_info().rss
    cpu_t0 = time.process_time()

    # --- Traitement ---
    if mode == "enc":
        print("Chiffrement en cours...")
        t0 = time.perf_counter()
        resultat = encrypt_data(data, key)
        t1 = time.perf_counter()
        duree = t1 - t0
    else:
        print("Dechiffrement en cours...")
        t0 = time.perf_counter()
        resultat = decrypt_data(data, key)
        t1 = time.perf_counter()
        duree = t1 - t0

    # --- Metriques APRES ---
    cpu_total = time.process_time() - cpu_t0
    mem_after = process.memory_info().rss
    mem_utilisee_mo = (mem_after - mem_before) / (1024 * 1024)

    # --- Sauvegarde ---
    with open(nom_sortie, "wb") as f:
        f.write(resultat)

    chemin_sortie = os.path.abspath(nom_sortie)

    # --- Affichage : bloc RESULTAT commun aux 2 modes ---
    afficher_resultat(
        mode, variante,
        chemin_entree, chemin_sortie,
        len(data), len(resultat), resultat,
        duree, cpu_total, mem_utilisee_mo, mem_after
    )

    # --- Apercu du contenu ---
    print()
    if mode == "enc":
        print("Apercu du ciphertext (hex) :")
        print("  " + resultat[:32].hex() + ("..." if len(resultat) > 32 else ""))
    else:
        if type_fichier == "image":
            print(f"[OK] Image restauree. Ouvre-la : {chemin_sortie}")
        else:
            try:
                texte_clair = resultat.decode("utf-8")
                print("Contenu dechiffre :")
                print("  " + texte_clair)
            except UnicodeDecodeError:
                print("Apercu du plaintext (hex) :")
                print("  " + resultat[:32].hex() + ("..." if len(resultat) > 32 else ""))

# ============================================================
# LANCEMENT
# ============================================================
if __name__ == "__main__":
    main()