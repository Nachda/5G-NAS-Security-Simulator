# ============================================================
# rsa_utils.py - Briques RSA "from scratch"
# Aucune bibliotheque crypto (secrets = aleatoire seulement)
# ATTENTION : code pedagogique, PAS pour de vraies donnees
# ============================================================

import secrets

# ------------------------------------------------------------
# 1. Briques mathematiques de base
# ------------------------------------------------------------
def pgcd(a, b):
    """PGCD par l'algorithme d'Euclide."""
    while b:
        a, b = b, a % b
    return a


def exp_mod(base, exp, mod):
    """Exponentiation modulaire rapide : base^exp mod mod (square-and-multiply)."""
    resultat = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            resultat = (resultat * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return resultat


def euclide_etendu(a, b):
    """Retourne (g, x, y) tel que a*x + b*y = g = pgcd(a, b)."""
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q = a // b
        a, b = b, a - q * b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def inverse_mod(e, phi):
    """Inverse modulaire : d tel que (e*d) mod phi = 1."""
    g, x, _ = euclide_etendu(e, phi)
    if g != 1:
        raise ValueError("e et phi(n) ne sont pas premiers entre eux")
    return x % phi


# ------------------------------------------------------------
# 2. Test de primalite (Miller-Rabin)
# ------------------------------------------------------------
PETITS_PREMIERS = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]


def miller_rabin(n, k=40):
    """
    Test probabiliste de primalite.
    k = nombre de tours (k=40 -> probabilite d'erreur < 4^-40, negligeable).
    """
    if n < 2:
        return False
    for p in PETITS_PREMIERS:
        if n == p:
            return True
        if n % p == 0:
            return False

    # Decomposer n-1 = 2^s * d avec d impair
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(k):
        a = 2 + secrets.randbelow(n - 3)
        x = exp_mod(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def generer_premier(bits):
    """Genere un nombre premier de `bits` bits."""
    while True:
        c = secrets.randbits(bits)
        c |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if miller_rabin(c):
            return c


# ------------------------------------------------------------
# 3. Generation de la paire RSA
# ------------------------------------------------------------
def generer_cles_rsa(bits=1024):
    """
    Genere une paire RSA.
    Retourne (cle_publique, cle_privee) :
        cle_publique = (e, n)
        cle_privee   = (d, n)
    """
    e = 65537
    while True:
        p = generer_premier(bits // 2)
        q = generer_premier(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if pgcd(e, phi) == 1:
            break
    n = p * q
    d = inverse_mod(e, phi)
    return (e, n), (d, n)


# ------------------------------------------------------------
# 4. Padding PKCS#1 v1.5 (pedagogique)
# ------------------------------------------------------------
def taille_octets(n):
    """Taille en octets du module n."""
    return (n.bit_length() + 7) // 8


def pad_rsa(message, k):
    """
    Padding PKCS#1 v1.5 :
        00 || 02 || PS (non nul, aleatoire) || 00 || MESSAGE
    """
    if len(message) > k - 11:
        raise ValueError(
            f"Message trop long : {len(message)} octets (max {k-11})"
        )
    ps = bytes(secrets.randbelow(255) + 1 for _ in range(k - 3 - len(message)))
    return b"\x00\x02" + ps + b"\x00" + message


def unpad_rsa(em):
    """Retire le padding PKCS#1 v1.5."""
    if len(em) < 11 or em[0] != 0 or em[1] != 2:
        raise ValueError("Padding RSA invalide")
    sep = em.index(b"\x00", 2)
    return em[sep + 1:]


# ------------------------------------------------------------
# 5. Chiffrement / dechiffrement RSA
# ------------------------------------------------------------
def rsa_chiffrer(message, cle_publique):
    """Chiffre `message` (bytes) avec la cle publique (e, n)."""
    e, n = cle_publique
    k = taille_octets(n)
    m = int.from_bytes(pad_rsa(message, k), "big")
    c = exp_mod(m, e, n)
    return c.to_bytes(k, "big")


def rsa_dechiffrer(chiffre, cle_privee):
    """Dechiffre `chiffre` (bytes) avec la cle privee (d, n)."""
    d, n = cle_privee
    k = taille_octets(n)
    c = int.from_bytes(chiffre, "big")
    m = exp_mod(c, d, n)
    return unpad_rsa(m.to_bytes(k, "big"))


# ------------------------------------------------------------
# 6. Sauvegarde / lecture des cles (format texte simple)
# ------------------------------------------------------------
def sauver_cle_publique(chemin, cle_publique):
    e, n = cle_publique
    with open(chemin, "w") as f:
        f.write(f"e={e}\nn={n}\n")


def charger_cle_publique(chemin):
    with open(chemin) as f:
        lignes = dict(l.strip().split("=", 1) for l in f if "=" in l)
    return (int(lignes["e"]), int(lignes["n"]))


def sauver_cle_privee(chemin, cle_privee):
    d, n = cle_privee
    with open(chemin, "w") as f:
        f.write(f"d={d}\nn={n}\n")


def charger_cle_privee(chemin):
    with open(chemin) as f:
        lignes = dict(l.strip().split("=", 1) for l in f if "=" in l)
    return (int(lignes["d"]), int(lignes["n"]))