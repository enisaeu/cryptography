from Crypto.PublicKey.RSA import RsaKey, construct
from Crypto.Math.Numbers import Integer

def get_rsa_key(dic):
	#flatten dictionary
	if 'private_key' not in dic:
		raise Exception('Missing private key')
	if 'public_key' not in dic:
		raise Exception('Missing public key')
	if dic['private_key']['n'] != dic['public_key']['n']:
		raise Exception('Inconsistent modulus')
	n = int(dic['public_key']['n'], 16)
	p = int(dic['private_key']['p'], 16)
	q = int(dic['private_key']['q'], 16)
	if p * q != n:
		raise Exception('Inconsistent factors')
	lcm = Integer(p - 1).lcm(q - 1)
	e = int(dic['public_key']['e'], 16)
	d = int(dic['private_key']['d'], 16)
	if e * d % int(lcm) != 1:
		raise ValueError('Invalid RSA condition')
	dp = int(dic['private_key']['dp'], 16)
	if d % (p - 1) != dp:
		raise ValueError('Inconsistent dp')
	dq = int(dic['private_key']['dq'], 16)
	if d % (q - 1) != dq:
		raise ValueError('Inconsistent dp')
	qinv = int(dic['private_key']['qinv'], 16)
	if pow(q, -1, p) != qinv:
		raise ValueError('Inconsistent qinv')
	#TODO key size consistency check
	return construct((n, e, d, p, q))
