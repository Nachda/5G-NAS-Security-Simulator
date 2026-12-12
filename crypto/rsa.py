# ============================================================
# crypto/rsa.py - Briques RSA "from scratch" (reprise de rsa_utils.py)
# Modifs : crible de petits premiers (keygen ~10x plus rapide),
#          controle de la longueur du bourrage PS (>= 8 octets).
# Ajouts (projet 5G) : cle complete avec facteurs p, q (pour les certificats X.509),
#          signature / verification PKCS#1 v1.5 + SHA-256 (RFC 8017, 8.2).
# Aucune bibliotheque crypto (secrets = aleatoire seulement ; hashlib pour SHA-256)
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
def _petits_premiers(limite=2000):
    crible = bytearray([1]) * (limite + 1)
    crible[0:2] = b"\x00\x00"
    for i in range(2, int(limite ** 0.5) + 1):
        if crible[i]:
            crible[i * i::i] = bytearray(len(crible[i * i::i]))
    return [i for i, v in enumerate(crible) if v]


PETITS_PREMIERS = _petits_premiers()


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
    if sep < 10:   # PS doit faire au moins 8 octets
        raise ValueError("Padding RSA invalide")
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

# ============================================================
# 8. Cle complete (n, e, d, p, q) et signature PKCS#1 v1.5
#    Sert a signer les certificats X.509 de la PKI du projet (TLS 1.3).
# ============================================================
def generer_cle_complete(bits=2048):
    """Comme generer_cles_rsa, mais garde les facteurs (necessaires au format PKCS#1)."""
    e = 65537
    while True:
        p = generer_premier(bits // 2)
        q = generer_premier(bits // 2)
        if p == q:
            continue
        if p < q:
            p, q = q, p
        phi = (p - 1) * (q - 1)
        if pgcd(e, phi) == 1:
            break
    n = p * q
    d = inverse_mod(e, phi)
    return {"n": n, "e": e, "d": d, "p": p, "q": q,
            "dp": d % (p - 1), "dq": d % (q - 1), "qinv": inverse_mod(q, p)}


def exp_mod_crt(c, cle):
    """c^d mod n par le theoreme des restes chinois (environ 3 fois plus rapide)."""
    m1 = exp_mod(c % cle["p"], cle["dp"], cle["p"])
    m2 = exp_mod(c % cle["q"], cle["dq"], cle["q"])
    h = (cle["qinv"] * (m1 - m2)) % cle["p"]
    return m2 + h * cle["q"]


# Prefixe ASN.1 DER de DigestInfo pour SHA-256 (RFC 8017, note 1 de 9.2)
_DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def _emsa_pkcs1_v15(message, k):
    import hashlib
    t = _DIGESTINFO_SHA256 + hashlib.sha256(message).digest()
    if k < len(t) + 11:
        raise ValueError("Module RSA trop court")
    return b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def rsa_signer_sha256(message, cle):
    """Signature RSASSA-PKCS1-v1_5 / SHA-256 avec une cle complete (dict)."""
    k = taille_octets(cle["n"])
    em = int.from_bytes(_emsa_pkcs1_v15(message, k), "big")
    return exp_mod_crt(em, cle).to_bytes(k, "big")


def rsa_verifier_sha256(message, signature, cle_publique):
    """Verifie une signature RSASSA-PKCS1-v1_5 / SHA-256 (cle publique (e, n))."""
    e, n = cle_publique
    k = taille_octets(n)
    if len(signature) != k:
        return False
    em = exp_mod(int.from_bytes(signature, "big"), e, n).to_bytes(k, "big")
    attendu = _emsa_pkcs1_v15(message, k)
    r = 0
    for a, b in zip(em, attendu):      # comparaison sans sortie anticipee
        r |= a ^ b
    return r == 0
