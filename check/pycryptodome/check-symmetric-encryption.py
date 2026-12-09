import os
import sys
import json

from Crypto.Cipher import AES, DES3
from Crypto.Util import Counter
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Util.Padding import pad, unpad

# Custom dependencies
from common.hash import HF, get_hash
from common.utils import flatten, LogFilename, LogTestResult
from common.ciphers import DES_add_parity_bits
from schemes.CBC_CS import CBC_CS

def _getCipher(cipher, mode, key, iv = b""):

	# Instantiate the block cipher
	if "aes" in cipher:
		c = AES
	elif "3des" in cipher:
		c = DES3

		## Add the parity bits to the key (required for DES3 implementation in PyCryptodome)
		key = DES_add_parity_bits(key)

	bSize = c.block_size

	# Instantiate the mode with that block cipher
	if mode == "cbc":
		enc = c.new(key, c.MODE_CBC, iv = iv)
	elif mode == "ctr":
		ctr = Counter.new(8 * bSize, initial_value = bytes_to_long(iv))
		enc = c.new(key, c.MODE_CTR, counter = ctr)
	elif mode == "ofb":
		enc = c.new(key, c.MODE_OFB, iv = iv)
	elif mode == "cfb":
		enc = c.new(key, c.MODE_CFB, iv = iv)
	elif mode == "cbc_cs":
		enc = CBC_CS(c, key, iv)
		# if "aes" in cipher:    enc = CBC_CS(c, key, iv)
		# elif "3des" in cipher: enc = CBC_CS(DES3, key, iv)

	return enc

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
	if mode not in ['cbc', 'cbc_cs', 'ctr', 'ofb', 'cfb']:
		print("[!] Bad mode: {} ({}).".format(mode, fn))
		return

	padding = t[1]
	if padding not in ['iso7816', 'pkcs7', 'no_padding']:
		print("[!] Bad padding type: {} ({}).".format(padding, fn))
		return

	tt = t[2].split('_')
	if tt[0] not in ['correct', 'incorrect']:
		print("[!] Bad correctness flag.")
		return

	correctness = (tt[0] == 'correct')
	typ = tt[1]
	if typ not in ['ciphertext']:
		print("[!] Bad result type.")
		return

	cipher = t[3]
	if cipher not in ['3des112', '3des168', 'aes128', 'aes192', 'aes256']:
		print("[!] Bad cipher: {} ({}).".format(cipher, fn))
		return
	# load file content
	with open(filename) as f:
		cont = json.load(f)
	  
	# Display
	LogFilename(fn)

	# for every test
	for t in cont:

		# flatten dic
		dic = flatten(cont[t])

		# read test inputs/outputs
		iv         = bytes.fromhex(dic["iv"])
		key        = bytes.fromhex(dic["key"])
		ciphertext = bytes.fromhex(dic["ciphertext"])

		# construct the cipher
		E = _getCipher(cipher, mode, key, iv = iv)

		# Decrypt the ciphertext
		dec = E.decrypt(ciphertext)

		if padding == "no_padding":
			res  = (dec.hex() == dic["plaintext"]) 
			res &= (dec.hex() == cont[t]["debug_information"]["decrypted_blocks"])
		else:

			if correctness:
				try:
					pp = unpad(dec, E.block_size, style = padding)
					res  = (pp.hex() == dic["plaintext"])
					res &= (dec.hex() == cont[t]["debug_information"]["decrypted_blocks"])
				except ValueError:
					res = False
			else:
				res = (dec.hex() == cont[t]["debug_information"]["decrypted_blocks"])

		# display result
		LogTestResult(t, dic['test_description'], res)

################################################################################
### Main
################################################################################
if __name__ == "__main__":
	if len(sys.argv) > 1:
		for file in sys.argv[1:]:
			check_file(file)
	else:
		print("Usage: {} file1.json file2.json...".format(sys.argv[0]))
