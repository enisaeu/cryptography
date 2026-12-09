import math
import sys
sys.path.append('../') # to import common.*
from common.hash import HF, get_hash
from common.MODP import Group, Groups
from Crypto.Random.random import randrange
from Crypto.Util.number import bytes_to_long, long_to_bytes
from collections import namedtuple


class KCDSA_Error(Exception):
    def __init__(self, msg):
        self.msg = msg

##
## KCDSA Key Generation
##   - The signing key is x in [1..q - 1]
##   - The verification key y = g^x (mod p)
##   - A byte string containing (parts of) the public value
##
def KCDSA_Keygen(G, H):
    x = randrange(1, G.q)
    y = pow(G.g, pow(x, -1, G.q), G.p)

    alpha = 8 * math.ceil(G.p.bit_length() / 8)
    gamma = 8 * H(b"").block_size
    z = long_to_bytes(y % 2**gamma, gamma // 8)
    diff = (gamma // 8) - len(z)
    if diff > 0:
        z += b"\x00" * diff
    else:
        z = z[:gamma // 8]

    return x, y, z


##
## KCDSA Signature algorithm
##
def KCDSA_Sign(msg, x, z, G, H, k = 0):

    # Group parameters: (p, q, g)
    p = G.p
    q = G.q
    g = G.g
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    e = H(z + msg).digest()
    if gamma > beta:
        e = long_to_bytes(bytes_to_long(e) % 2**beta_, beta_ // 8)

    while True:
        if k == 0:
            k = randrange(1, q)

        pi = pow(g, k, p)
        R = H(long_to_bytes(pi, alpha // 8)).digest()
        if gamma > beta:
            R = long_to_bytes(bytes_to_long(R) % 2**beta_, beta_ // 8)

        r = bytes_to_long(R)
        v = bytes_to_long(bytes([a ^ b for a, b, in zip(R, e)]))

        s = x * (k - v) % q
        if s == 0:
            continue
        return (r, s), k


##
## KCDSA Verification Algorithm
##
def KCDSA_Verify(sig, msg, z, y, G, H):

    # Unpack signature
    r, s = sig

    # Group parameters: (p, q, g)
    p = G.p
    q = G.q
    g = G.g
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    # validate r, s
    if gamma <= beta and (r >= 2**gamma or r < 0):
        raise KCDSA_Error('Invalid Signature: r is not a {}-bit string'.format(gamma))
    elif gamma > beta and (r >= 2**beta_ or r < 0):
        raise KCDSA_Error('Invalid Signature: r is not a {}-bit string'.format(beta_))

    elif s >= q or s < 1:
        raise KCDSA_Error('Invalid Signature: s is not a positive integer smaller than the group order')

    e = H(z + msg).digest()
    if gamma > beta:
        e = long_to_bytes(bytes_to_long(e) % 2**beta_, beta_ // 8)

    R = long_to_bytes(r, gamma // 8)
    if gamma > beta:
        R = long_to_bytes(bytes_to_long(R) % 2**beta_, beta_ // 8)

    w = bytes_to_long(bytes([ a ^ b for a, b in zip(e, R) ]))
    u = pow(g, w, p) * pow(y, s, p) % p
    c = long_to_bytes(u, alpha // 8)
    v = bytes_to_long(H(c).digest())
    if gamma > beta:
        v = v % 2**beta_
    return (v == r)

def KCDSA_check():

    Test = namedtuple('Test', ['h', 'p', 'q', 'g', 'x', 'y', 'm', 'r', 's', 'k'])

    TestList = {
        "iso14883_1": Test(
            h = "sha224",
            p = 0x8da8c1b5c95d11be46661df58c9f803eb729b800dd92751b3a4f10c6a5448e9f3bc0e916f042e399b34af9bee582ccfc3ff5000cff23569494351cfea5529ea347dcf43f302f5894380709ea2e1c416b51a5cdfc7593b18b7e3788d51b9cc9ae828b4f8fb06e0e9057f7fa0f93bb0397031fe7d50a6828da0c1160a0e66d4e5d2a18ad17a811e70b14f4f4311a0282603233444f98763c5a1e829c764cf36adb56980bd4c54bbe297e7902284292d75ca3600ff459310b09291cbefbc721528a13403b8b93b711c303a2182b6e6397e083380bf2886af3b9afcc9f5055d8b7136c0ebd08c5cf0b38888cd11572787f6df384c97c91b58c31dee5655ecbf3fa53,
            q = 0x864f18841ec103cdfd1be7fee54650f22a3bb997537f32cc79a51f53,
            g = 0x0e9be1f87a414d167a9a5a968b079e4ad385a3573edb21aa67a6f61c0d00c14a7a225044b6e9eb0368c1eb57b24b45cd854fd93c1b2dfb0a3ea302d2367e4ec72f6e7ee8ea7f8002f7704e990b954f25bada8da62baeb6f06953c0c85104ad03f36618f76c62f4ecf348018369850a5617c999dbe68ba17d5bc7255674ef483922c6a3f99d3c3c6f358896c4e63c605ee7db16fcbd9be354e281f7fe7813d05427ed1912b5c7653a167b94349147eeaf85cc9ce2e81661f321512d5d2c0580b03d1704eef2317f45185c8258387e7ec979c04707ef5462412784afe41a7b45c83b9cbe48f9127cb4400be9e96ac5de17f2c9dea35e3734e79b64673f85681c4e,
            x = 0x2f1991c1af4018728a5a431b9b5459dfb16f6d256797fe570ec6bc65,
            y = 0x04ede5c67ea29297a8cacb6bde6f4666aea27d103dd1e9e9582f76a2f22b8b1b32230bc58f06b768f8102b49fa1cae5e189214947f6239b6c6ce7c9bc2d230e89a40bee2c33a8861fd4f7d35b788fe95b2d5885d8c8faea81c90be4cee2784e33577a71d3b7f085d71e9a1d47815c73fa087acaab9fcb5655ac9570e6852be7c9c0aecea8bd9aa75a44fc3147f733e906adb0fd76d613561b1db364bbdc9afd3ce8f5f17e3e712034a9993508059fa52441fa90ddfe9a0f2a0b9192fe2220c081bd0c0f0e07cb5f1ee4ff40523591f178a4fc7cb5065f6a38216e9a099c205b29b8746d865e1af6d903e5a138004910b70eb5b84eed9760ea60578bf08852898,
            m = b"This is a test message for KCDSA usage!",
            r = 0xedb76a2d39f3d7fa16d082594118b0cf8ba57692cf3baaec6f6dd951,
            s = 0x5260a2df2e923de877b130ac8b5e8b1763973b88d5d4627adfbacf52,
            k = 0x49561994fd2bad5e410ca1c15c3fd3f12e70263f2820ad5c566ded80
        ),
        "iso14883_2": Test(
            h = "sha256",
            p = 0xcbaeace3677e98adb2e49c002b8b0f434143b466515839bf813b097d2d1ee6815008c27a3415bc22316098745e5844f33ecc8887c16dfb1cfb77dc4c3f3571cceefd42918f6c48c3702ab6ef0919b7e8402fc89b35d09a0e5040e3091ee4674be891933c1007e017edd408187e4114b6be5548d78db58b848475a42262d7eb795f08d1611055efea8a6aeb20eb0f1c22f002a2e8195bcbba830b84613531bdd9ec71e5a97a9dccc65d6117b85d0ca66c3fdaa3476e97adcd05a1f4902bd04b92f400c42ba0c9940a326004433b6d300128bf930f484eaa6302cd7a319ee5e561a12a3625594020c240dba3bebd8a47515841f198ebe432182639616f6a7f9bd7434f05348f7f1db3115a9feeba984a2b73784334de7737ee3704535fca2f4904cb4ad58f172f2648e1d62d058539ac783d032d1833d2b9aad96982c9692e0ddbb661550883ed66f7aa8bce8ff0663a0adda226c7bd0e06dfc72594a387c676a3ca06a30062be1d85f23e3e02c4d65e061b619b04e83a318ec55eca069eb85603,
            q = 0xc2a8caf48718007966f2ec134eaba3cbb07f31a8f2667acb5d9b872fa760a401,
            g = 0x17a1c167af836cc85149be4363f1bb4f0010848fc9b678b4e026f1f387133749a4b1bba4c23252a4c86f31e21e8acacb4e33ad89b7c3d79a5409268bfba82b45814e43520c09d631613fa35db9caf18f791c2729a4b014bc79a85a90cd541037119eccde0778863ffcb9c25931fcd33a6706e5fe1f495bb8bcb3d0eec9b6d5a9373127a2121e37d98a840330258dbfcee7e06f815b69c16c5d17289c4cc37e719b856298d4e1574e4f4f8515baf9a850d11dda0955bc30fa5b16792d673a3b1f41512fc3eb89452d51509f974d878b482d2ad2ed32be19056f5745042bff804fb7482796612b746fe8d70a838cc6f496dd0ffc3d95c1e0b198184d73523656a06431bc525c2bc1619729e8c088f6df915645e060922a4af3edd63047c7b6077c667c07d88eb00f4cfe59d32e5f545012c566516b7874fb3daed5140331f29528b30fc8b8a9371c2818017b0953a84ffc9fbff84b64bf0238aa7e2af2ecadc15a1c06dadcf1f2e7b1240a5e645a6469c9b002215d9a91c2a4ed2fb547a942d777,
            x = 0x7c28569a94b46fa745c8d306ad7dc18996ce046eebe043838391c232078db05a,
            y = 0x2574e10e806f1c4258f7cf8fa4a6cf2beb177dbe60e4ec17df21dcdba72073f65565506da3df98d5a6c8eee61b6b5d88b98c47c2b2f6fc6f504fa4fbc7f411e23eaa3b187a353daed41533a9558ab9320a154caecc544e430008889a2c899373ec75a24cff26247cf297d293747ecc05b3483647a87bcbb8d450009209f5e449a00a659b637ce139cf6487aca70f9c00cb670c7f3b95bfd7cf236a0a6f3c93be8d9cf591c9d306869415b1aa97264b904167850a4794c780be4527dffeb67be6e66786c5cce0378ccb49920d855558f4dac4c42f92dd229b483b2257db0ce35dc737f9801a261a02bdf718c2fd4d69c52e0d9712b42c4897bae7c684d3d35bc5726ce8992696b044d722afba78efa858c4d10f1972112ce8ffd3979249bf14e49d8e0d9acb1b0a9ca90d05511803845d7c670bcf1b066497a7743b08a219e764ea0a3a2a617661c16a372fe058b547a28b626ecf442222e18eef487cc101dbfb715bc33ab85928ecf0bd4dea30f250a6a5c8617883ea0f873e7a465198c4644b,
            m = b"This is a test message for KCDSA usage!",
            r = 0x547a990207dedd6dff9789c47879acd960d792514bd91c51dec2a24f904c03f1,
            s = 0x1668797b26641e7294aa68d38562eae3caa842d0f446949c4268ae3d0392434f,
            k = 0x83f3008fcebae57ec7a64a3af7ee6ee19cc197a6d5eba3a5b3ef79b2f8f3dd53
        ),
        "iso14883_3": Test(
            h = "sha256",
            p = 0x8DA8C1B5C95D11BE46661DF58C9F803EB729B800DD92751B3A4F10C6A5448E9F3BC0E916F042E399B34AF9BEE582CCFC3FF5000CFF23569494351CFEA5529EA347DCF43F302F5894380709EA2E1C416B51A5CDFC7593B18B7E3788D51B9CC9AE828B4F8FB06E0E9057F7FA0F93BB0397031FE7D50A6828DA0C1160A0E66D4E5D2A18AD17A811E70B14F4F4311A0282603233444F98763C5A1E829C764CF36ADB56980BD4C54BBE297E7902284292D75CA3600FF459310B09291CBEFBC721528A13403B8B93B711C303A2182B6E6397E083380BF2886AF3B9AFCC9F5055D8B7136C0EBD08C5CF0B38888CD11572787F6DF384C97C91B58C31DEE5655ECBF3FA53,
            q = 0x864F18841EC103CDFD1BE7FEE54650F22A3BB997537F32CC79A51F53,
            g = 0x0E9BE1F87A414D167A9A5A968B079E4AD385A3573EDB21AA67A6F61C0D00C14A7A225044B6E9EB0368C1EB57B24B45CD854FD93C1B2DFB0A3EA302D2367E4EC72F6E7EE8EA7F8002F7704E990B954F25BADA8DA62BAEB6F06953C0C85104AD03F36618F76C62F4ECF348018369850A5617C999DBE68BA17D5BC7255674EF483922C6A3F99D3C3C6F358896C4E63C605EE7DB16FCBD9BE354E281F7FE7813D05427ED1912B5C7653A167B94349147EEAF85CC9CE2E81661F321512D5D2C0580B03D1704EEF2317F45185C8258387E7EC979C04707EF5462412784AFE41A7B45C83B9CBE48F9127CB4400BE9E96AC5DE17F2C9DEA35E3734E79B64673F85681C4E,
            x = 0x2F1991C1AF4018728A5A431B9B5459DFB16F6D256797FE570EC6BC65,
            y = 0x04EDE5C67EA29297A8CACB6BDE6F4666AEA27D103DD1E9E9582F76A2F22B8B1B32230BC58F06B768F8102B49FA1CAE5E189214947F6239B6C6CE7C9BC2D230E89A40BEE2C33A8861FD4F7D35B788FE95B2D5885D8C8FAEA81C90BE4CEE2784E33577A71D3B7F085D71E9A1D47815C73FA087ACAAB9FCB5655AC9570E6852BE7C9C0AECEA8BD9AA75A44FC3147F733E906ADB0FD76D613561B1DB364BBDC9AFD3CE8F5F17E3E712034A9993508059FA52441FA90DDFE9A0F2A0B9192FE2220C081BD0C0F0E07CB5F1EE4FF40523591F178A4FC7CB5065F6A38216E9A099C205B29B8746D865E1AF6D903E5A138004910B70EB5B84EED9760EA60578BF08852898,
            m = b"This is a test message for KCDSA usage!",
            r = 0xc1d25741522f5483326860532d912e04a45b1807700b464136b8715c,
            s = 0x0afaea639294282286b0f9e19ec1bc13bfa29b545747f2620da3afc1,
            k = 0x49561994fd2bad5e410ca1c15c3fd3f12e70263f2820ad5c566ded80
        ),
        "iso14883_4": Test(
            h = "sha256",
            p = 0xC3159A30CDBCC00CE2A990439634F7D3FB16FEB12C5799322C14F8B8A0D9B98E35F724BFE14C4AFC475D78F93A83F8FB4636A5DEF357BD6FB0C6245CAC4EF29C8F7DA5E9B39F3158F4FD27C84088BCBB6286D96429C90E82B7F31BF3E76E93C68A3163CFB82370E275159D6608F82601013476D550B386CA347363886DF337D7A54DB7E98CC2DF0D828C31EBC62F3BC23F070C899648E2762B26FFEDA9D88FFBF684C5704937FEDC03F60C105B69542ED40F910B4C66FC091F5E1C1247628ABCE989B74AB0EF6F1A14E2567FC083991E1C8462420BB8FBF9B3F67B66B02DE0420A18D49A6D4896D0D1DDDBED24EE16118090221F9FE9A1E12194E0D2B3C61C13,
            q = 0xBB6A5C40316BD80E78246E92AC9BF881A9EB0CB96C7212EB1E46AE0D,
            g = 0x487844C0B67465B718F04DBD453342B749076EE1F4226F181DB282E1C51B0F290DAE9601AC73ED1F1B25ADADD50BFB421E8A09FA07689A93E5FB52A5F8012956B90641F845C4B7E445CAFE2E3284775BDD70BCE40EF3274E52CBC3D5738DA7A861BC46C0A9693AA87E0AAE62BD371FA014FFC69F3625D5A1FBAAAC80D81C78A59BADEAE5FDFEA922EBC330A137E7699A2790E86BDB270C2135EAB4E0BCD28B7713A8B2411534C63F2EDF4E005902F6CC1A155C29F3EAE17F88ACB5C670F5CF19A5A54E876692AB8208C4A9EF75A29E74F08F92AC1A38592D46A2557C3A18C06ED6529B40BC5ECFF9715329A2C01B4245874250ED515537EE7458F8986FF920BC,
            x = 0xB55D61EC0114E020EFC4C9BB5F2F3D2E38409E17D39541746D94FF7C,
            y = 0x0712496FCF76CE988BE97AC09F0DBBE62D58707A767D608A3301115D479CC8714CE3A10BEB15255246C2623EFE50BFD25A83C355551574E6E3560E7BD1CD5E7E8E1269A4A6F1976C84E8FE8E32E55AEDD548FCEDCC92A6E4E1BF2D1F2AA30C0C0A991C29B2595029F903B634189AA70CFC42953193016C1F7BB6276DF3EBFAE7C060B987D89088A0558FC13227B86F7A57DDE3071CC022E039BE4B683858D782F52AA73049D508EF994A5039CAB5FAF289BDAC0775EFBB51EB4D5FF999B71D59C4D833B5D069202A968F3AC35FA77BAFBDD9C0960752C5DAF783929DE2DAD916F1159E75A345445D63C5B422E0BCD2BAD9379D1443892ED5D12F82853D51A705,
            m = b"This is a test message for KCDSA usage!",
            r = 0x53F7318E64B61CCC8367AC085119A1CBBB25510FE1BEC124C29989E0,
            s = 0xB750F7251585204C236E4204884166A26C6CF08BD281167A5EFADD52,
            k = 0xA5C22F64DDE156933AD15BCB928D6A3B5ACF0D7A2302615CE74CCAD6
        ),
    }

    # Test from ISO standard
    def test(L):
        res = True
        for name, test in L.items():
            print("[-] KCDSA - Testing: {}".format(name), file = sys.stderr)
            # Hash function
            hfun = test.h

            # Group parameters
            p, q, g = test.p, test.q, test.g
            G = Group(p = p, q = q, g = g)

            def H(x):
                h = get_hash(hfun)
                h.update(x)
                return h

            # Hash function parameters
            l = H(b"").block_size
            alpha = G.p.bit_length() // 8
            gamma = 8 * H(b"").block_size


            # Get public/private key
            x, y = test.x, test.y
            assert pow(g, pow(x, -1, q), p) == y

            z = long_to_bytes(y % 2**gamma, gamma // 8)
            diff = (gamma // 8) - len(z)
            if diff > 0: z += b"\x00" * diff
            else:        z = z[:gamma // 8]

            # Resign the test to compare the signatures (with given randomness k)
            m, k = test.m, test.k
            sig2, _ = KCDSA_Sign(m, x, z, G, H, k = k)

            # Expected signature stored
            sig = (test.r, test.s)
            assert sig == sig2

            res &= KCDSA_Verify(sig, m, z, y, G, H)

        return res

    # Test from this package
    def testRandom():
        import os

        res = True
        for name, G in Groups.items():
            for hfun in HF:
                print("[-] KCDSA - Testing: (group = {}, hash = {})".format(name, hfun), file = sys.stderr)

                def H(x):
                    h = get_hash(hfun)
                    h.update(x)
                    return h

                for _ in range(4):
                    x, y, z = KCDSA_Keygen(G, H)
                    m = os.urandom(32)
                    sig, _ = KCDSA_Sign(m, x, z, G, H)
                    res &= KCDSA_Verify(sig, m, z, y, G, H)

        return res

    assert test(TestList)
    assert testRandom()
    return True

if __name__ == "__main__":
    KCDSA_check()
