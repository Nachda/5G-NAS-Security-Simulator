# ============================================================================
# protocole/count.py - COUNT et fenetre de reception (NAS : SQN 8 bits, PDCP : SN 12 bits)
#
# COUNT = HFN || SN. Seuls les SN bits de poids faible voyagent dans le message ; le
# recepteur estime le HFN (TS 38.323 5.2.2 / TS 24.501 4.4.3.1) puis verifie le MAC avec
# ce COUNT estime. Un COUNT deja vu est un rejeu (menace T4).
# ============================================================================


class FenetreCount:
    def __init__(self, bits_sn):
        self.bits = bits_sn
        self.dernier = -1          # plus grand COUNT accepte

    def estimer(self, sn):
        m = 1 << self.bits
        if self.dernier < 0:
            return sn
        hfn, sn_der = self.dernier >> self.bits, self.dernier & (m - 1)
        if sn < sn_der and sn_der - sn >= m // 2:
            hfn += 1                      # le SN a fait le tour
        elif sn > sn_der and sn - sn_der > m // 2 and hfn > 0:
            hfn -= 1                      # retardataire du cycle precedent
        return (hfn << self.bits) | sn

    def deja_vu(self, count):
        return count <= self.dernier

    def accepter(self, count):
        self.dernier = max(self.dernier, count)


class CompteurEmission:
    def __init__(self, bits_sn):
        self.bits = bits_sn
        self.count = 0

    def suivant(self):
        c = self.count
        self.count += 1
        return c, c & ((1 << self.bits) - 1)
