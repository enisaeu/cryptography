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

class ECKCDSA_Error(Exception):
    def __init__(self, msg):
        self.msg = msg

##
## EC-KCDSA Key Generation
##   - The signing key is d in [1..q-1]
##   - The verification key P = (d^-1 mod q) * G
##   - A byte string containing (parts of) the public key coordinates
##
def ECKCDSA_Keygen(curve, H):
    d = randrange(1, curve.q)
    P  = pow(d, -1, curve.q) * curve.G
    alpha = 8 * math.ceil(curve.p.bit_length() / 8)
    gamma = 8 * H(b"").block_size
    z = long_to_bytes(P.x, alpha // 8) + long_to_bytes(P.y, alpha // 8)
    diff = (gamma // 8) - len(z)
    if diff > 0:
        z += b"\x00" * diff
    else:
        z = z[:gamma // 8]

    return d, P, z

##
## EC-KCDSA Signature algorithm
##
def ECKCDSA_Sign(msg, d, z, curve, H, k = 0):

    # Get curve parameters
    G = curve.G
    p = curve.p
    q = curve.q
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    l = H(b"").block_size
    gamma = 8 * H(b"").digest_size

    e = H(z + msg).digest()
    if gamma > beta:
        e = long_to_bytes(bytes_to_long(e) % 2**beta_, beta_ // 8)

    while True:
        if k == 0:
            k = randrange(1, q)

        Pi = k * G
        R = H(long_to_bytes(Pi.x, alpha // 8)).digest()
        if gamma > beta:
            R = long_to_bytes(bytes_to_long(R) % 2**beta_, beta_ // 8)
        
        r = bytes_to_long(R)
        V = bytes_to_long(bytes([a ^ b for a, b, in zip(R, e)]))
        s = d * (k - V) % q
        if s == 0:
            continue
        return (r, s), k

##
## EC-KCDSA Verification Algorithm
##
def ECKCDSA_Verify(sig, msg, z, Q, curve, H):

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
    l = H(b"").block_size
    gamma = 8 * H(b"").digest_size

    # validate Q, r, s (Q should be validated in constructor of Point already but double check)
    if not curve.is_point_on_curve((Q.x, Q.y)):
        raise ECKCDSA_Error('Invalid public key, point is not on curve {}'.format(curve.name))
    elif gamma <= beta and (r >= 2**gamma or r < 0):
        raise ECKCDSA_Error('Invalid Signature: r is not a {}-bit string'.format(gamma))
    elif gamma > beta and (r >= 2**beta_ or r < 0):
        raise ECKCDSA_Error('Invalid Signature: r is not a {}-bit string'.format(beta_))
    elif s >= curve.q or s < 1:
        raise ECKCDSA_Error('Invalid Signature: s is not a positive integer smaller than the curve order')

    e = H(z + msg).digest()
    if gamma > beta:
        e = long_to_bytes(bytes_to_long(e) % 2**beta_, beta_ // 8)

    R = long_to_bytes(r, gamma // 8)
    if gamma > beta:
        R = long_to_bytes(bytes_to_long(R) % 2**beta_, beta_ // 8)

    w = bytes_to_long(bytes([ a ^ b for a, b in zip(e, R) ]))
    Q = w * G + s * Q
    c = long_to_bytes(Q.x, alpha // 8)
    v = bytes_to_long(H(c).digest())
    if gamma > beta:
        v = v % 2**beta_
    return (v == r)


def ECKCDSA_check():

    Test = namedtuple('Test', ['h', 'p', 'a', 'b', 'xG', 'yG', 'q', 'x', 'xP', 'yP', 'm', 'r', 's', 'k'])

    TestList = {
        "iso14883_1": Test(
            h  = "sha224",
            p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001,
            a  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE,
            b  = 0xB4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4,
            xG = 0xB70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21,
            yG = 0xBD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34,
            q  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D,
            x  = 0x562A6F64E162FFCB51CD4707774AE36681B6CEF205FE5D43912956A2,
            xP = 0xB574169E4FCEF1AF3429D8BB5481FF7DFA978690492E1098B80A5579,
            yP = 0x1576819BD9F0B68519EE844AFE88CCFB2AD574A56472D9541461AE7E,
            m  = b"This is a sample message for EC-KCDSA implementation validation.",
            r  = 0xEEA58C91E0CDCEB5799B00D2412D928FDD23122A1C2BDF43C2F8DAFA,
            s  = 0xAEBAB53C7A44A8B22F35FDB9DE265F23B89F65A69A8B7BD4061911A6,
            k  = 0x76A0AFC18646D1B620A079FB223865A7BCB447F3C03A35D878EA4CDA
        ),
        "iso14883_2": Test(
            h  = "sha256",
            p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
            a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
            b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            xG = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            yG = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
            q  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
            x  = 0x9051A275AA4D98439EDDED13FA1C6CBBCCE775D8CC9433DEE69C59848B3594DF,
            xP = 0x148EDDD3734FD5F15987579F516089A8C9FEF4AB76B59D7B8A01CDC56C4EDFDF,
            yP = 0xA4E2E42CB4372A6F2F3F71A149481549F68D2963539C853E46B94696569E8D61,
            m  = b"This is a sample message for EC-KCDSA implementation validation.",
            r  = 0x0EDDF680601266EE1DA83E55A6D9445FC781DAEB14C765E7E5D0CDBAF1F14A68,
            s  = 0x9B333457661C7CF741BDDBC0835553DFBB37EE74F53DB699E0A17780C7B6F1D0,
            k  = 0x71B88F398916DA9C90F555F1B5732B7DC636B49C638150BAC11BF05CFE16596A
        ),
        "iso14883_3": Test(
            h  = "sha256",
            p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001,
            a  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFE,
            b  = 0xB4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4,
            xG = 0xB70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21,
            yG = 0xBD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34,
            q  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D,
            x  = 0x61585827449DBC0EC161B2CF8575C9DF149F41DD0289BE4FF110773D,
            xP = 0xCFA3A0C1F4A0903E84F314B070FB3EFA531DB6D386739E012609557C,
            yP = 0xFDB53330B727A7B3D40E332B59AF060C957D908D18862159F92B26B3,
            m  = b"This is a sample message for EC-KCDSA implementation validation.",
            r  = 0x64B49E977E6534F877CB68A3806F6A989311CEAA8A64A0558077C04B,
            s  = 0xAFF23D40B177951151BE32F6561B1B739E3E8F822CC52D4CB3909A93,
            k  = 0xEEC79D8D4648DF3A832A66E3775537E000CC9B957E1319C5DB9DD4F7
        ),
    }


    # Test from ISO standard
    def test(L):
        res = True
        for name, test in L.items():
            print("[-] ECKCDSA - Testing: {}".format(name), file = sys.stderr)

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

            # Hash function parameters
            l = H(b"").block_size
            alpha = C.p.bit_length() // 8

            # Public point
            x, xP, yP = test.x, test.xP, test.yP
            P = Point(xP, yP, curve = C)

            z = long_to_bytes(xP, alpha) + long_to_bytes(yP, alpha)
            if l > len(z): z += b"\x00" * (l - len(z))
            else:          z = z[:l]
            assert pow(x, -1, C.q) * G == P

            # Message and signature
            msg = test.m
            sig = (test.r, test.s)
            k = test.k

            sig2, _ = ECKCDSA_Sign(msg, x, z, C, H, k = k)
            assert sig == sig2

            # Verify
            res &= ECKCDSA_Verify(sig, msg, z, P, C, H)

        return res


    # Test from this package
    def testRandom():
        import os

        res = True
        for name, C in EC.items():
            for hfun in HF:
                print("[-] ECKCDSA - Testing: (curve = {}, hash = {})".format(name, hfun), file = sys.stderr)

                def H(x):
                    h = get_hash(hfun)
                    h.update(x)
                    return h

                d, P, z = ECKCDSA_Keygen(C, H)
                msg = os.urandom(32)
                sig, _ = ECKCDSA_Sign(msg, d, z, C, H)
                res &= ECKCDSA_Verify(sig, msg, z, P, C, H)

        return res

    assert test(TestList)
    assert testRandom()
    return True

if __name__ == "__main__":
    ECKCDSA_check()
