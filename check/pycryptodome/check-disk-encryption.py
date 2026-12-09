import sys
import json
import os.path
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Util.Padding import pad

# Zero padding: adds 1+ \x00 to reach a multiple of bSzize bytes
def zpad(s, bSize):
	return s + b"\x00" * (bSize - (len(s) % bSize))

class XTS_AES:
	def __init__(self, key, tweak):
		ks = len(key) // 2
		assert ks in [16, 32], "Error: wrong key size."
		self.aes = AES.new(key[:ks], AES.MODE_ECB)
		self.tweak = AES.new(key[ks:], AES.MODE_ECB).encrypt(tweak)

	def encrypt(self, plaintext):
		return self._process_data(plaintext, self.aes.encrypt, True)

	def decrypt(self, ciphertext):
		return self._process_data(ciphertext, self.aes.decrypt, False)

	def _process_data(self, data, encryptor, is_last_tweaks_in_order):
		tweak = self.tweak[:]

		blocks = [ data[i:i + 16] for i in range(0, len(data), 16) ]
		if len(blocks[-1]) == 16:
			blocks.append(b'')

		for i in range(0, len(blocks) - 2):
			blocks[i] = self._process_block(blocks[i], tweak, encryptor)
			tweak = self._calculate_next_tweak(tweak)

		partial_length = len(blocks[-1])
		if partial_length == 0: # multiple of block size
			blocks[-2] = self._process_block(blocks[-2], tweak, encryptor)

		else: # not multiple of block size
			if is_last_tweaks_in_order: # in-order
				first_tweak = tweak
				second_tweak = self._calculate_next_tweak(tweak)
			else: # reverse-order
				second_tweak = tweak
				first_tweak = self._calculate_next_tweak(tweak)

			cc = self._process_block(blocks[-2], first_tweak, encryptor)
			pp = blocks[-1] + cc[partial_length:]
			blocks[-1] = cc[:partial_length]
			blocks[-2] = self._process_block(pp, second_tweak, encryptor)

		return b''.join(blocks)

	def _process_block(self, block, tweak, encryptor):
		new_block = bytes([ x ^ y for  x, y in zip(block, tweak) ])
		new_block = encryptor(new_block)
		new_block = bytes([ x ^ y for  x, y in zip(new_block, tweak) ])
		return new_block

	def _calculate_next_tweak(self, tweak):
		next_tweak = bytearray()

		carry_in = 0
		carry_out = 0

		for j in range(0, 16):
			carry_out = (tweak[j] >> 7) & 1
			next_tweak.append(((tweak[j] << 1) + carry_in) & 0xFF)
			carry_in = carry_out

		if carry_out:
			next_tweak[0] ^= 0x87

		return next_tweak


def _flatten(dic):
	ld = {}
	ld.update(dic['inputs'])
	if isinstance(dic['outputs'], dict):
		ld.update(dic['outputs'])
	else:
		ld['outputs'] = dic['outputs']
	ld.update(dic['debug_information'])
	return ld

def T(data, length = 97):
	if len(data) > length: return data[:length] + '...'
	else:                  return data

################################################################################
### Symmetric Encryption
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	mode = t[0]
	if mode not in ['xts', 'cbc_essiv']:
		print("[!] Bad mode: {} ({}).".format(mode, fn))
		return

	if mode == "xts":
		cipher = t[1]
		if cipher not in ['aes128', 'aes256']:
			print("[!] Bad cipher: {} ({}).".format(cipher, fn))
			return

	elif mode == "cbc_essiv":
		hf = t[1]
		if hf not in ['sha256']:
			print("[!] Bad hash function: {} ({}).".format(hf, fn))
			return

		cipher = t[2]
		if cipher not in ['aes128', 'aes192', 'aes256']:
			print("[!] Bad cipher: {} ({}).".format(cipher, fn))
			return

	# load file content
	with open(filename) as f:
		cont = json.load(f)
	  
	# Display
	print("[{}]".format(fn).center(120, "-"))

	# for every test
	for t in cont:

		# flatten dic
		dic = _flatten(cont[t])

		# read test inputs/outputs
		key        = bytes.fromhex(dic["key"])
		ciphertext = bytes.fromhex(dic["ciphertext"])
		plaintext  = bytes.fromhex(dic["plaintext"])

		if mode == "xts":

			# Tweak parameter for XTS
			tweak = bytes.fromhex(dic["tweak"])

			# construct the cipher
			E = XTS_AES(key, tweak)

		elif mode == "cbc_essiv":

			# IV parameter for CBC-ESSIV (Sector number)
			iv = bytes.fromhex(dic["iv"])

			# Encrypt the IV for CBC-ESSIV
			E =  AES.new( SHA256.new(key).digest(), AES.MODE_ECB)
			essiv = E.encrypt(zpad(iv, 16))

			# Construct the cipher
			E = AES.new(key, AES.MODE_CBC, iv = essiv)

		# Decrypt the ciphertext
		dec = E.decrypt(ciphertext)

		res = (dec == plaintext)

		# display result
		print('[{:<8s}] {:<100s} {:>8s}'.format(t, T(dic['test_description']), 'OK' if res else 'FAILED'))

################################################################################
### Main
################################################################################
if __name__ == "__main__":
	if len(sys.argv) > 1:
		for file in sys.argv[1:]:
			check_file(file)
	else:
		print("Usage: {} file1.json file2.json...".format(sys.argv[0]))
