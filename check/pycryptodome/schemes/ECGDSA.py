import math
import sys
sys.path.append('../') # to import common.*
from common.ECC import EC
from common.hash import HF, get_hash
from Crypto.Random.random import randrange
from Crypto.Util.number import bytes_to_long, long_to_bytes
from fastecdsa.curve import Curve
from fastecdsa.point import Point
from collections import namedtuple

class ECGDSA_Error(Exception):
    def __init__(self, msg):
        self.msg = msg

##
## EC-GDSA Key Generation
##   - The signing key is d in [1..q-1]
##   - The verification key P = d * G
##
def ECGDSA_Keygen(curve):
    d = randrange(1, curve.q)
    P = pow(d, -1, curve.q) * curve.G
    return d, P

##
## EC-GDSA Signature algorithm
##
def ECGDSA_Sign(msg, d, curve, H, k = 0):

    # Get curve parameters
    G = curve.G
    p = curve.p
    q = curve.q
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    z = H(msg).digest()
    if gamma > beta_:
        z = z[:beta_ // 8]
    z = bytes_to_long(z)

    while True:
        if k == 0:
            k = randrange(1, q)

        Pi = k * G
        r = Pi.x % q
        if r == 0:
            continue

        s = d * (k * r - z) % q
        if s == 0:
            continue
        return (r, s), k

##
## EC-GDSA Verification Algorithm
##
def ECGDSA_Verify(sig, msg, Q, curve, H):

    # Unpack signature
    r, s = sig

    # Get curve parameters
    q = curve.q
    p = curve.p
    G = curve.G
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    # validate Q, r, s (Q should be validated in constructor of Point already but double check)
    if not curve.is_point_on_curve((Q.x, Q.y)):
        raise ECGDSA_Error('Invalid public key, point is not on curve {}'.format(curve.name))
    elif r >= q or r < 1:
        raise ECGDSA_Error('Invalid Signature: r is not a positive integer smaller than the curve order')
    elif s >= q or s < 1:
        raise ECGDSA_Error('Invalid Signature: s is not a positive integer smaller than the curve order')

    z = H(msg).digest()
    if gamma > beta_:
        z = z[:beta_ // 8]
    z = bytes_to_long(z)

    u1 = (z * pow(r, -1, q)) % q
    u2 = (s * pow(r, -1, q)) % q
    Pi = u1 * G + u2 * Q
    if Pi._is_identity():
        raise ECGDSA_Error('Invalid Signature: The intermediate point is the point at infinity.')
    v = Pi.x % q
    return (v == r)


def ECGDSA_check():

    Test = namedtuple('Test', ['h', 'p', 'a', 'b', 'xG', 'yG', 'q', 'x', 'xP', 'yP', 'm', 'r', 's', 'k'])

    TestList = {
        "iso14883_1": Test(
            h  = "sha256",
            p  = 0xC302F41D932A36CDA7A3463093D18DB78FCE476DE1A86297,
            a  = 0x6A91174076B1E0E19C39C031FE8685C1CAE040E5C69A28EF,
            b  = 0x469A28EF7C28CCA3DC721D044F4496BCCA7EF4146FBF25C9,
            xG = 0xC0A0647EAAB6A48753B033C56CB0F0900A2F5C4853375FD6,
            yG = 0x14B690866ABD5BB88B5F4828C1490002E6773FA2FA299B8F,
            q  = 0xC302F41D932A36CDA7A3462F9E9E916B5BE8F1029AC4ACC1,
            x  = 0x40F95B49A3B1BF55311A56DFD3B5061EE1DF643984D41E35,
            xP = 0x754A8F6C30D28AE9A63443C97DEC844A15F797D0B78FEE03,
            yP = 0x63EC81B46A9F3833025037DFE7DCDDE7AF20C5E7C6733C35,
            m  = b"brainpoolP192r1",
            r  = 0xA00B0AA25DB6AB5C21B86300D9BC99F56E9DD1B7F1DC4774,
            s  = 0x634635EF813247D720245C9409FB20A267C560C88EB2B07B,
            k  = 0x5A96626096288CC469F1704EC05F44D1EC18BD32CEB02D5B
        ),
        "iso14883_2": Test(
            h  = "sha224",
            p  = 0xD7C134AA264366862A18302575D1D787B09F075797DA89F57EC8C0FF,
            a  = 0x68A5E62CA9CE6C1C299803A6C1530B514E182AD8B0042A59CAD29F43,
            b  = 0x2580F63CCFE44138870713B1A92369E33E2135D266DBB372386C400B,
            xG = 0xD9029AD2C7E5CF4340823B2A87DC68C9E4CE3174C1E6EFDEE12C07D,
            yG = 0x58AA56F772C0726F24C6B89E4ECDAC24354B9E99CAA3F6D3761402CD,
            q  = 0xD7C134AA264366862A18302575D0FB98D116BC4B6DDEBCA3A5A7939F,
            x  = 0x7E75BC2CD573B38AED0977AD611763DD57FB29B220883344B81DF037,
            xP = 0x8B29B268866CEDCDA528F443CAE7B07BF82BDC591A4BA29AC5E7BA4E,
            yP = 0xCD7746C14DEEA220EA1BF164C203C46E60AF6699CE6E1448076B5807,
            m  = b"brainpoolP224r1",
            r  = 0x60FBB2B15F055CD1D482ED6DC5069C8F624A3405B67D11B3B65E0234,
            s  = 0x5A050F05AF0B106BA3F14696E6162CA46FBABD2C144419DBB5BFBDC0,
            k  = 0x5B604F2C35ED0401FCA31E880CB55C2A7456E71A5CBAA8DF2FC03CA9
        ),
        "iso14883_3": Test(
            h  = "sha256",
            p  = 0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
            a  = 0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9,
            b  = 0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6,
            xG = 0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262,
            yG = 0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997,
            q  = 0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
            x  = 0x52B929B40297437B98973A2C437E8F03A231EB61E0CD38FDAD802F00D55A13A3,
            xP = 0x90A53E95D88397AC76C7C128297134D94BB52866AD6474C13690A5E16848AC0D,
            yP = 0x0C31F00F0B3EAC60A92A19AD96E9BA313A43E100D4D68FFF2B8F1D8CD6790714,
            m  = b"brainpoolP256r1",
            r  = 0x829349E3B6E1F3E515EB9581BE0F958DCCAAA6B68D83BA7701DD7A0867E44EA7,
            s  = 0x3DC2F103296A793E50DC2266657470A40D2C9EA1CA797DEA610042B7730BBDCE,
            k  = 0x0E6421272DDAB9C207B119BDD10C03861005752EEABB3AC97513041ADE6286D9
        ),
    }

    # Test from ISO standard
    def test(L):
        res = True
        for name, test in L.items():
            print("[-] ECGDSA - Testing: {}".format(name), file = sys.stderr)

            # Get Hash Function
            hfun = test.h
            def H(x):
                h = get_hash(hfun)
                h.update(x)
                return h

            # Curve parameters
            p, a, b, xG, yG, q = test.p, test.a, test.b, test.xG, test.yG, test.q
            C  = Curve("", p, a, b, q, xG, yG)
            G = Point(xG, yG, curve = C)

            # Public point
            x, xP, yP = test.x, test.xP, test.yP
            P = Point(xP, yP, curve = C)
            assert pow(x, -1, C.q) * G == P

            # Message and signature
            msg = test.m
            sig = (test.r, test.s)
            k = test.k

            sig2, _ = ECGDSA_Sign(msg, x, C, H, k = k)
            assert sig == sig2

            # Verify
            res &= ECGDSA_Verify(sig, msg, P, C, H)

        return res

    # Test from this package
    def testRandom():
        import os

        res = True
        for name, C in EC.items():
            for hfun in HF:
                print("[-] ECGDSA - Testing: (curve = {}, hash = {})".format(name, hfun), file = sys.stderr)

                def H(x):
                    h = get_hash(hfun)
                    h.update(x)
                    return h

                d, P = ECGDSA_Keygen(C)
                msg = os.urandom(32)
                sig, _ = ECGDSA_Sign(msg, d, C, H)
                res &= ECGDSA_Verify(sig, msg, P, C, H)

        return res

    assert test(TestList)
    assert testRandom()
    return True

if __name__ == "__main__":
    ECGDSA_check()

