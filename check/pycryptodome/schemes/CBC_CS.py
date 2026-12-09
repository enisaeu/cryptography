class CBC_CS(object):
	def __init__(self, cipher, key, iv):
		self.cipher = cipher
		self.b = cipher.block_size
		self.key = key
		self.iv = iv

	def encrypt(self, p):
		l = len(p)
		d = self.b - (l % self.b)
		if d < self.b:
			p += b"\x00" * d ## Pad with zeros (if partial block)
		c = self.cipher.new(self.key, self.cipher.MODE_CBC, iv = self.iv).encrypt(p)
		c, c1, c2 = c[:-2*self.b], c[-2*self.b:-self.b], c[-self.b:]
		c = c + c2 + c1 # CS3
		c = c[:l]
		return c

	def decrypt(self, c):
		l = len(c)
		last = l % self.b
		if last == 0: last = self.b
		d = self.b - last
		c, c1c2 = c[:-(self.b + last)], c[-(self.b + last):]
		c1, c2 = c1c2[:self.b], c1c2[self.b:]
		tmp = self.cipher.new(self.key, self.cipher.MODE_ECB).decrypt(c1) # CS3
		if d: c2 = c2 + tmp[-d:]
		c = c + c2 + c1
		p = self.cipher.new(self.key, self.cipher.MODE_CBC, iv = self.iv).decrypt(c)
		p = p[:l]
		return p
