import os.path
import sys
import json
from Crypto.Hash import HMAC, CMAC
from Crypto.Cipher import AES, DES3

# Custom dependencies
from common.hash import HF, get_hash
from common.ciphers import DES_add_parity_bits
from common.utils import flatten, LogFilename, LogTestResult

def _getCMAC(cipher, key):

	# Instantiate the block cipher
	if "aes" in cipher:
		c = AES
	elif "3des" in cipher:
		c = DES3

		## Add the parity bits to the key (required for DES3 implementation in PyCryptodome)
		key = DES_add_parity_bits(key)

	return CMAC.new(key, ciphermod = c)

################################################################################
### HMAC
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	#########
	scheme = t[0]
	if scheme not in ['hmac', 'cmac', 'gmac', 'cbc_mac']:
		print("[!] Bad scheme: {} ({}).".format(scheme, fn))
		return

	#########
	tt = t[1].split('_')
	if tt[0] not in ['correct', 'incorrect']:
		print("[!] Bad correctness flag.")
		return

	correctness = (tt[0] == 'correct')
	typ = tt[1]
	if typ not in ['tag']:
		print("[!] Bad result type.")
		return

	#########
	if scheme == 'hmac':
		hf = t[2]
		if hf not in ["sha1"] + HF: # HMAC-SHA1 is okay
			print("[!] Bad hash functions: {} ({}).".format(hf, fn))
			return
		H = get_hash(hf, new = False)

	elif scheme in ['cmac', 'cbc_mac']:
		cipher = t[2]
		if cipher not in ["aes128", "aes192", "aes256", "3des112", "3des168"]:
			print("[!] Bad cipher: {} ({}).".format(cipher, fn))
			return

	elif scheme == 'gmac':
		cipher = t[2]
		if cipher not in ["aes128", "aes192", "aes256"]:
			print("[!] Bad cipher: {} ({}).".format(cipher, fn))
			return

	#########
	# load file content
	with open(filename) as f:
		cont = json.load(f)
	  
	# Display
	LogFilename(fn)

	# for every test
	for t in cont:

		# flatten dic
		dic = flatten(cont[t])

		# Read HMAC inputs
		message = bytes.fromhex(dic['message'])
		key = bytes.fromhex(dic['key'])

		##
		## HMAC
		##
		if scheme == "hmac":
			MAC = HMAC.new(key, digestmod = H)
			MAC.update(message)

			if "sha3_" in hf:
				# Hack to compute the tag as SHA3 functions
				# do not have the copy() function
				# Not a problem here, since we do not continue MACing
				tag = MAC._outer.update(MAC._inner.digest()).hexdigest()
			else:
				tag = MAC.hexdigest() # We'd like to simply do this.

			del MAC

		##
		## CMAC
		##
		elif scheme == "cmac":
			MAC = _getCMAC(cipher, key)
			MAC.update(message)
			tag = MAC.hexdigest()
			del MAC

		##
		## CBC_MAC
		##
		elif scheme == "cbc_mac":
			if "aes" in cipher:
				E = AES
			else:
				E = DES3
				key = DES_add_parity_bits(key)

			b = E.block_size
			MAC	= E.new(key, E.MODE_CBC, iv = b"\x00" * b)
			tag = MAC.encrypt(message)[-b:]
			tag = tag.hex()
			del MAC


		##
		## GMAC
		##
		elif scheme == "gmac":
			iv = bytes.fromhex(dic['iv'])
			MAC = AES.new(key, AES.MODE_GCM, nonce = iv)
			MAC.update(message)
			_, tag = MAC.encrypt_and_digest(b"") # GCM with empty plaintext is GMAC
			tag = tag.hex()
			del MAC

		# get excepted output
		expected_tag = dic['tag']

		if correctness:
			res = (tag == expected_tag)
		else:
			res = (tag != expected_tag)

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
