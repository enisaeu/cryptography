from Crypto.Hash import SHA1, SHA224, SHA256, SHA384, SHA512, SHA3_224, SHA3_256, SHA3_384, SHA3_512

##
## Agreed cryptographic hash functions.
## Warning: SHA1 is not in the list.
## SHA3-224 is not an ACM.
##
HF = [
	"sha224",
	"sha256",
	"sha384",
	"sha512",
	"sha512_224",
	"sha512_256",
	# "sha3_224",
	"sha3_256",
	"sha3_384",
	"sha3_512",
]

_sha3_mod = {
	# '224': SHA3_224,
	'256': SHA3_256,
	'384': SHA3_384,
	'512': SHA3_512
}

def get_hash(hfun, new = True):
	t = hfun.split('_')
	if len(t) == 2: param = t[1]
	else:           param = None

	if   t[0] == 'sha1':    hobj = SHA1.new()
	elif t[0] == 'sha224':  hobj = SHA224.new()
	elif t[0] == 'sha256':  hobj = SHA256.new()
	elif t[0] == 'sha384':  hobj = SHA384.new()
	elif t[0] == 'sha512':
		if param is None:   hobj = SHA512.new()
		else:               hobj = SHA512.new(truncate = param)
	elif t[0] == 'sha3':
		if   param is None:            raise ValueError('SHA3 output size not provided')
		elif param not in _sha3_mod:   raise ValueError('Invalid SHA3 output size ({})'.format(param))
		else:
			hobj = _sha3_mod[param]
			if new: hobj = hobj.new() # No ".new()" need needed for HMAC in PyCryptodome??

			# Add the block size required for HMAC-SHA3* (defined in the FIPS 202)
			# if   param == "224": hobj.block_size = 144
			elif param == "256": hobj.block_size = 136
			elif param == "384": hobj.block_size = 104
			elif param == "512": hobj.block_size =  72

	return hobj
