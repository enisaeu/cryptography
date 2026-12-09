import struct
import math
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES, DES3, DES
from Crypto.Hash import HMAC
from Crypto.Util.strxor import strxor

###################################################################################################
### NIST DRBG implementations from: https://github.com/blubber/python-drbg/ 
###################################################################################################

# Ciphers support by the CTR_DRBG mechanism
CIPHERS = ['tdea', 'aes128', 'aes192', 'aes256'] 

# Maximum length for entropy input, nonces, personaliation strings and additional input. (in bytes).
MAX_ENTROPY_LENGTH = 2**21

# Number of generate calls before a reseed is required.
RESEED_INTERVAL = 2**24

class Error (Exception):
    pass

class ReseedRequired (Exception):
    pass

def bytepad(b, L):
    ''' Pad `b` to length `L` by prepending \x00's '''
    if len(b) < L:
        delta = L - len(b)
        b = (b"\x00" * delta) + b
    return b


###############################################################
### DRBG Base Class
###############################################################
class DRBG (object):
    def __init__ (self):
        self._initialized = False

    def init(self, entropy, data=None):
        if self._initialized:
            raise RuntimeError('DRBG already initialized.')

        if not isinstance(entropy, (bytes, bytearray)):
            raise TypeError(('Expected bytes or bytearray for entropy got {}').format(type(entropy.__name__)))

        if data is not None and not isinstance(data, (bytes, bytearray)):
            raise TypeError(('Expected bytes or bytearray for data got {} ').format(type(data).__name__))

        self.reseed_counter = 1
        self._initialized = True

    def generate(self, count, data=None):
        if not 0 < count < self.max_request_size:
            raise ValueError('Count out of range.')

        if data is not None and not isinstance(data, (bytes, bytearray)):
            raise TypeError('Expected bytes or bytearray for data.')

        if data is not None and len(data) > MAX_ENTROPY_LENGTH:
            raise ValueError('Too much data.')

        if self.reseed_counter > RESEED_INTERVAL:
            raise ReseedRequired()

        out = self._generate(count, data)
        self.reseed_counter += 1
        return out

    def reseed(self, entropy, data=None):
        if not isinstance(entropy, (bytes, bytearray)):
            raise TypeError(('Expected bytes or bytearray for entropy got {}').format(type(entropy.__name__)))

        if data is not None and not isinstance(data, (bytes, bytearray)):
            raise TypeError(('Expected bytes or bytearray for data got {}').format(type(data).__name__))

        self._reseed(entropy, data)
        self.reseed_counter = 1

    def _generate(self, count, data):
        raise NotImplementedError()

    def _reseed(self, entropy, data=None):
        raise NotImplementedError()

###############################################################
### CTR_DRBG
###############################################################
class CTRDRBG (DRBG):
    def __init__(self, cipher, keylen, entropy = b"", data = b"", nonce = b"", use_df = False):
        super(CTRDRBG, self).__init__()

        self.cipher = cipher

        if self.cipher == AES:
            self.keylen = keylen
            self.outlen = 128
            self.is_aes = True
            if use_df:
                self.df = self._create_df()
            else:
                self.df = None
            self.nonce  = nonce

        elif self.cipher == DES3:
            self.keylen = keylen
            self.outlen = 64
            self.is_aes = False
            if use_df:
                self.df = self._create_df()
            else:
                self.df = None
            self.nonce  = nonce

        self.max_request_size = 2**13   # bytes or 2**16 bits
        self.seedlen = (self.outlen + self.keylen) // 8

        if entropy:
            self.init(entropy, data)

    def init(self, entropy, data = b""):
        # if len(entropy) != self.seedlen:
        #     if self.df:
        #         entropy = self.df(entropy + self.nonce + data, self.seedlen)
        #     else:
        #         raise ValueError('Entropy should be exactly {} bytes long'.format(self.seedlen))

        super(CTRDRBG, self).init(entropy, data)

        if self.df:
            seed_material = entropy + self.nonce + data
            seed_material = self.df(seed_material, self.seedlen)
        elif data:
            if len(data) > self.seedlen:
                raise ValueError('Only {} bytes of data supported.'.format(self.seedlen))

            delta = len(entropy) - len(data)
            if delta > 0:
                data += b"\x00" * delta

            seed_material = strxor(entropy, data)
        else:
            seed_material = entropy

        Key = b"\x00" * (self.keylen // 8)
        V = b"\x00" * (self.outlen // 8)
        self.__key, self.__V = self.__update(seed_material, Key, V)

    def _generate(self, count, data = b""):
        if data and len(data) > self.seedlen:
            raise ValueError('Too much data.')

        if data:
            if self.df:
                data = self.df(data, self.seedlen)
            else:
                data += b"\x00" * (self.seedlen - len(data))
            self.__key, self.__V = self.__update(data, self.__key, self.__V)

        temp = b""
        K, V = self.__key, self.__V

        while len(temp) < count:
            V = long_to_bytes((bytes_to_long(V) + 1) % 2**self.outlen, self.outlen // 8)
            temp += self.cipher.new(self.__prepare_key(K), self.cipher.MODE_ECB).encrypt(V)

        self.__key, self.__V = self.__update(data or b"", K, V)
        return temp[:count]

    def _reseed(self, entropy, data = b""):
        if data and len(data) > self.seedlen:
            raise ValueError('Too much data.')

        if self.df:
            seed_material = self.df(entropy + data, self.seedlen)
        elif data:
            seed_material = strxor(entropy, bytepad(data, self.seedlen))
        else:
            seed_material = entropy

        self.__key, self.__V = self.__update(seed_material, self.__key, self.__V)

    def __update(self, provided_data, Key, V):

        try:
            cipher = self.cipher.new(self.__prepare_key(Key), self.cipher.MODE_ECB)
        except:
            # Some keys in the NIST KATs degenerate to simple DES
            # Pycryptodome prevents these by raising an exception.
            # We catch it here to redefine the cipher as simple DES
            cipher = DES.new(self.__prepare_key(Key, des = True), DES.MODE_ECB)

        temp = b""
        while len(temp) < self.seedlen:
            V = long_to_bytes((bytes_to_long(V) + 1) % 2**self.outlen, self.outlen // 8)
            temp += cipher.encrypt(V)

        temp = strxor(temp[:self.seedlen], bytepad(provided_data, self.seedlen))
        Key = temp[:self.keylen // 8]
        V = temp[-self.outlen // 8:]

        return Key, V

    def __prepare_key (self, K, des = False):
        ''' Add parity bits if 3DES is used. '''
        if self.is_aes:
            return K

        new_K = bytearray()
        long_K = bytes_to_long(K)

        while long_K > 0:
            new_K.append((long_K & 0x7f) << 1)
            long_K >>= 7

        new_K.reverse()
        new_K = bytepad(bytes(new_K), 192 // 8)

        if des: # Truncate to 64 bits if we want a simple DES key
            new_K = new_K[:8]
        return new_K

    def _create_df(self):

        def BCC(key, data):
            assert len(data) % (self.outlen // 8) == 0

            bytelen = self.outlen // 8
            chaining_value = b"\x00" * bytelen
            cipher = self.cipher.new(self.__prepare_key(key), self.cipher.MODE_ECB)

            for i in range(0, len(data), bytelen):
                input_block = strxor(chaining_value, data[i:i+bytelen])
                chaining_value = cipher.encrypt(input_block)

            return chaining_value

        def df(input_string, N):
            L = len(input_string)
            bytelen = self.outlen // 8

            S  = struct.pack(">I", L)
            S += struct.pack(">I", N)
            S += input_string
            S += b"\x80"

            if len(S) % bytelen:
                S += b"\x00" * (bytelen - (len(S) % bytelen))

            K = bytes(range(0, 32))[:self.keylen // 8]

            temp, i = b"", 0
            while len(temp) < (self.keylen + self.outlen) // 8:
                IV = struct.pack(">I", i) + (b"\x00" * (bytelen - 4))
                plaintext = IV + S
                temp = temp + BCC(K, plaintext)
                i += 1

            K = temp[:self.keylen // 8]
            X = temp[self.keylen // 8:][:bytelen]

            cipher = self.cipher.new(self.__prepare_key(K), self.cipher.MODE_ECB)
            temp = b""
            while len(temp) < N:
                X = cipher.encrypt(X)
                temp += X

            return temp[:N]

        return df


###############################################################
### Hash_DRBG
###############################################################
class HashDRBG (DRBG):
    def __init__(self, H, entropy = b"", nonce = b"", data = b""):
        super(HashDRBG, self).__init__()

        self.digest = H
        self.max_request_size = 2**16

        self.outlen = 8 * len(H(b""))
        self.seedlen = 888 if self.outlen > 256 else 440
        self.security_strength = self.outlen // 2

        if entropy:
            self.init(entropy, nonce, data)

    def init(self, entropy, nonce, data):
        super(HashDRBG, self).init(entropy, data)

        data = data or b""
        self.__V = self.__df(entropy + nonce + data, self.seedlen)
        self.__C = self.__df(b"\x00" + self.__V, self.seedlen)

    def _reseed(self, entropy, data = b""):
        data = data or b""
        self.__V = self.__df(b"\x01" + self.__V + entropy + data, self.seedlen)
        self.__C = self.__df(b"\x00" + self.__V, self.seedlen)

    def _generate(self, count, data = b""):
        count_bits = 8 * count

        def hashgen(req, V):
            m = int(math.ceil(count_bits / float(self.outlen)))
            data = V
            w = b""
            for i in range(m):
                w += self.digest(bytepad(data, self.seedlen // 8))
                data = long_to_bytes((bytes_to_long(data) + 1) % 2**self.seedlen)

            return w[:count]

        if data:
            w = self.digest(b'\x02' + self.__V + data)
            V = long_to_bytes((bytes_to_long(self.__V) + bytes_to_long(w)) % 2**self.seedlen)

            if len(V) < self.seedlen // 8:
                delta = self.seedlen // 8 - len(V)
                V = (b"\x00" * delta) + V
        else:
            V = self.__V

        out = hashgen(count_bits, V)
        H = self.digest(b'\x03' + V)
        V = long_to_bytes((bytes_to_long(V) +
                       bytes_to_long(H) +
                       bytes_to_long(self.__C) +
                       self.reseed_counter
            ) % 2**self.seedlen)

        if len(V) < self.seedlen // 8:
            delta = self.seedlen // 8 - len(V)
            V = (b"\x00" * delta) + V

        self.__V = V
        return out

    def __df(self, input_string, output_bitlen):
        output = b""
        iterations = int(math.ceil(output_bitlen / float(self.outlen)))

        for counter in range(iterations):
            data = long_to_bytes(output_bitlen, 4)
            output += self.digest(bytearray([(counter + 1) % 255]) + data + input_string)

        return output[:(output_bitlen + 4) // 8]


###############################################################
### HMAC_DRBG
###############################################################

class HMACDRBG (DRBG):
    def __init__(self, H, entropy = b"", nonce = b"", data = b""):
        super(HMACDRBG, self).__init__()

        self.digest = H
        self.max_request_size = 2**16

        self.outlen = 8 * len(H.new(b"").digest())
        self.seedlen = 888 if self.outlen > 256 else 440
        self.security_strength = self.outlen // 2

        if entropy:
            self.init(entropy, nonce, data)

    def init(self, entropy, nonce, data):
        super(HMACDRBG, self).init(entropy, data)

        outlen = self.outlen // 8
        self.__key, self.__V = self.__update(b"\x00" * outlen, b"\x01" * outlen, entropy, nonce, data)

    def _generate(self, count, data = b""):
        if data:
            K, V = self.__update(self.__key, self.__V, data)
        else:
            K, V = self.__key, self.__V

        out = b""
        while len(out) < count:
            V = self._mac(K, V)
            out += V

        self.__key, self.__V = self.__update(K, V, data)
        return out[:count]

    def __update(self, K, V, *data):
        data = [ _ for _ in data if _ ]

        K = self._mac(K, V, b"\x00", *data)
        V = self._mac(K, V)

        if data:
            K = self._mac(K, V, b"\x01", *data)
            V = self._mac(K, V)

        return K, V

    def reseed(self, entropy_input, additional_input = b""):
        self.__key, self.__V = self.__update(self.__key, self.__V, entropy_input, additional_input)

    def _mac(self, K, V, *Vs):
        value = V + b"".join(v for v in Vs if v)
        mac = HMAC.new(K, value, digestmod = self.digest)
        return mac.digest()
