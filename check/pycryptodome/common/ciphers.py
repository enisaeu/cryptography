from Crypto.Cipher import DES3
from Crypto.Util.number import bytes_to_long, long_to_bytes

def DES_add_parity_bits(key):
	k = bytes_to_long(key)
	L = []
	while k:
		L += [k % 128]
		k //= 128
	k = 0
	for b in L[::-1]:
		k = 256*k + 2*b
	key = long_to_bytes(k, 8 * len(key) // 7)
	return DES3.adjust_key_parity(key)
