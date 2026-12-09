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

class ECSDSA_Error(Exception):
    def __init__(self, msg):
        self.msg = msg

##
## EC-SDSA Key Generation
##   - The signing key is d in [1..q-1]
##   - The verification key P = d * G
##
def ECSDSA_Keygen(curve):
    d = randrange(1, curve.q)
    P = d * curve.G
    return d, P

##
## EC-SDSA Signature algorithm
##
def ECSDSA_Sign(msg, d, curve, H, k = 0, optimized = False):

    # Get curve parameters
    G = curve.G
    p = curve.p
    q = curve.q
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    while True:
        if k == 0:
            k = randrange(1, q)

        Pi = k * G
        if optimized:
            R = H(long_to_bytes(Pi.x, alpha // 8) + msg).digest()
        else:
            R = H(long_to_bytes(Pi.x, alpha // 8) + long_to_bytes(Pi.y, alpha // 8) + msg).digest()

        r = bytes_to_long(R) % q
        if r == 0:
            continue

        s = (k + d * r) % q
        if s == 0:
            continue
        return (r, s), k

##
## EC-SDSA Verification Algorithm
##
def ECSDSA_Verify(sig, msg, Q, curve, H, optimized = False):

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
        raise ECSDSA_Error('Invalid public key, point is not on curve {}'.format(curve.name))
    elif r >= q or r < 1:
        raise ECSDSA_Error('Invalid Signature: r is not a positive integer smaller than the curve order')
    elif s >= q or s < 1:
        raise ECSDSA_Error('Invalid Signature: s is not a positive integer smaller than the curve order')

    Pi = s * G - r * Q
    if Pi._is_identity():
        raise ECSDSA_Error('Invalid Signature: The intermediate point is the point at infinity.')

    if optimized:
        R = H(long_to_bytes(Pi.x, alpha // 8) + msg).digest()
    else:
        R = H(long_to_bytes(Pi.x, alpha // 8) + long_to_bytes(Pi.y, alpha // 8) + msg).digest()

    v = bytes_to_long(R) % q
    return (v == r)


def ECSDSA_check():


    Test = namedtuple('Test', ['h', 'p', 'a', 'b', 'xG', 'yG', 'q', 'x', 'xP', 'yP', 'm', 'r', 's', 'k', 'opt'])

    TestList = {
        "iso14883_1": Test(
            h  = "sha256",
            p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
            a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
            b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            xG = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            yG = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
            q  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
            x  = 0x5202A3D8ACAF6909D12C9A774CD886F9FBA61137FFD3E8E76AED363FB47AC492,
            xP = 0x09B58B88323C52D1080AA525C89E8E12C6F40FCB014640FA88081ED9E9352DE7,
            yP = 0x5CCBBD189538516238B0B0B28ACB5F0B5E27217C3A9872421219DE0AEEBF1080,
            m  = b"abc",
            r  = 0x5A79A0AA9B241E381A594B220554D096A5F09FA628AD9A33C3CE4393ADE1DEF7,
            s  = 0x5C0EB78B67A513C3E53B2619F96855E291D5141C7CD0915E1D04B347457C9601,
            k  = 0xDE7E0E5E663F24183414B7C72F24546B81E9E5F410BEBF26F3CA5FA82F5192C8,
            opt= False
        ),
        "iso14883_2": Test(
            h  = "sha256",
            p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
            a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
            b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            xG = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            yG = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
            q  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
            x  = 0x5202A3D8ACAF6909D12C9A774CD886F9FBA61137FFD3E8E76AED363FB47AC492,
            xP = 0x09B58B88323C52D1080AA525C89E8E12C6F40FCB014640FA88081ED9E9352DE7,
            yP = 0x5CCBBD189538516238B0B0B28ACB5F0B5E27217C3A9872421219DE0AEEBF1080,
            m  = b"abc",
            r  = 0xD7FB8135D8EA45E8FB3C9059F146E2630EF4BD51C4006A92EDB4C8B0849963FB,
            s  = 0xB46D1525379E02E232D97928265B7254EA2ED97813454388C1A08F62DCCD70B3,
            k  = 0xDE7E0E5E663F24183414B7C72F24546B81E9E5F410BEBF26F3CA5FA82F5192C8,
            opt= True
        ),
        "iso14883_3": Test(
            h  = "sha384",
            p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
            a  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
            b  = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
            xG = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
            yG = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
            q  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
            x  = 0x7E4914FE4B617089F9FE80AD913D5530EEC4F30BCA1AD66E7B5AEACF29D2F567D9A8F4A4552A1A1AF3E0B6D0A49DFCC8,
            xP = 0x16C000E592FADA352CB15605DA2AF63967B23F9E9D36F3240374D357BB3B7D04CB76382C707B18FE104B632EE1860C36,
            yP = 0x0CBB8CF865CFB286B0009342CA2799EF2BE3D040806BF23788DEE3F82E0C20067DCD474F202B4C342C4F36BF6B84E197,
            m  = b"abc",
            r  = 0xF907553BB5C7DE029A2A567078DFF9B803EC64960D75BA73A85590ACC0AC4479AC52E51D5691FCB069DC5CD24E0BCEC7,
            s  = 0x0B9D66D5DE70FAA8B35634A37B33C2C460B8DC0BD4C8745BB84DC15CA8570B079258F977DA8B4061F3DA6EBD7C429A89,
            k  = 0x8A29E772357BBA6F5C9EA765D5082B9BC7A74C33E9D94D49FB2C9D3B523A82169682ECF16F1D06269042F3AF044B4DE8,
            opt=False
        ),
        "iso14883_4": Test(
            h  = "sha384",
            p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
            a  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
            b  = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
            xG = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
            yG = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
            q  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
            x  = 0x7E4914FE4B617089F9FE80AD913D5530EEC4F30BCA1AD66E7B5AEACF29D2F567D9A8F4A4552A1A1AF3E0B6D0A49DFCC8,
            xP = 0x16C000E592FADA352CB15605DA2AF63967B23F9E9D36F3240374D357BB3B7D04CB76382C707B18FE104B632EE1860C36,
            yP = 0x0CBB8CF865CFB286B0009342CA2799EF2BE3D040806BF23788DEE3F82E0C20067DCD474F202B4C342C4F36BF6B84E197,
            m  = b"abc",
            r  = 0x27D2F5B962A3ACF6390A4718EA540DA79612A60EAA15BEBB00B9E1665783F7C791CCAC422CEE815A9C5DA3678AC8D1F0,
            s  = 0x22CC89CEB9E6BE8415CC14B399BC66E6F3A21E5BA38E09A6DE8DE670A145C0E474D5CC88BE8878F0123CC66225A1BA12,
            k  = 0x8A29E772357BBA6F5C9EA765D5082B9BC7A74C33E9D94D49FB2C9D3B523A82169682ECF16F1D06269042F3AF044B4DE8,
            opt=True
        ),
    }

    # Test from ISO standard
    def test(L):
        res = True
        for name, test in L.items():
            print("[-] ECSDSA - Testing: {}".format(name), file = sys.stderr)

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
            assert x * G == P

            # Message and signature
            msg = test.m
            sig = (test.r, test.s)
            opt = test.opt
            k = test.k

            sig2, _ = ECSDSA_Sign(msg, x, C, H, k = k, optimized = opt)
            assert sig == sig2

            # Verify
            res &= ECSDSA_Verify(sig, msg, P, C, H, optimized = opt)

        return res

    # Test from this package
    def testRandom():
        import os

        res = True
        for name, C in EC.items():
            for hfun in HF:
                print("[-] ECSDSA - Testing: (curve = {}, hash = {})".format(name, hfun), file = sys.stderr)

                def H(x):
                    h = get_hash(hfun)
                    h.update(x)
                    return h

                d, P = ECSDSA_Keygen(C)
                msg = os.urandom(32)
                sig, _ = ECSDSA_Sign(msg, d, C, H)
                res &= ECSDSA_Verify(sig, msg, P, C, H)

        return res

    assert test(TestList)
    assert testRandom()
    return True

if __name__ == "__main__":
    ECSDSA_check()

