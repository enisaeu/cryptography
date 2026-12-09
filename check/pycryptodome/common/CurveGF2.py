from fastecdsa.curve import Curve
from fastecdsa.point import Point

##
## Class to represent an elliptic curve over GF(p^k) with p=2
## of equation y^2 + xy = x^3 + a*x^2 + b over K (Short Weierstrass curves)
## Info: http://hyperelliptic.org/EFD/g12o/auto-shortw.html
##
class CurveGF2(Curve):
	def __init__(self, K, name, a, b, q):
		# y^2 + xy = x^3 + a*x^2 + b over K
		self.K = K
		self.a = a
		self.b = b
		self.q = q
		self.name = name

	def is_point_on_curve(self, point: (int, int)) -> bool:
		x, y, = point
		left = self.K.Multiply(y, y) ^ self.K.Multiply(x, y)
		right = self.K.Multiply(x, self.K.Multiply(x, x)) ^  self.K.Multiply(self.a, self.K.Multiply(x, x)) ^ self.b
		return left == right

##
## Point of a CurveGF2, with its specific group law
## Info: http://hyperelliptic.org/EFD/g12o/auto-shortw.html
##
class PointGF2(Point):
	def __init__(self, K, x: int, y: int, curve):
		self.K = K
		self.x = x
		self.y = y
		self.curve = curve

	def __add__(self, other):
		x1, y1 = self.x, self.y
		x2, y2 = other.x, other.y
		if x1 == 0 and y1 == 0: return other
		if x2 == 0 and y2 == 0: return self
		if x1 == x2 and y1 == y2:
			return self.__double()

		sx = x1 ^ x2
		sy = y1 ^ y2
		d = self.K.Divide(sy, sx)
		x3 = self.K.Multiply(d, d) ^ d ^ sx ^ self.curve.a
		y3 = self.K.Multiply(self.K.Multiply(d, d), d) ^ self.K.Multiply(x2 ^ self.curve.a ^ 1, d) ^ sx ^self.curve.a ^ y1
		return PointGF2(self.K, x3, y3, self.curve)

	def __double(self):
		x1, y1 = self.x, self.y
		d = self.K.Divide(y1, x1)
		x1d = x1 ^ d
		x3 = self.K.Multiply(x1d, x1d) ^ x1d ^ self.curve.a
		y3 = self.K.Multiply(self.K.Multiply(x1d, x1d), x1d) ^ self.K.Multiply(x1 ^ self.curve.a ^ 1, x1d) ^ self.curve.a ^ y1
		return PointGF2(self.K, x3, y3, self.curve)
	
	def __neg__(self):
		x1, y1 = self.x, self.y
		if x1 == 0 and y1 == 0: return self
		return PointGF2(self.K, x1, x1 + y1, self.curve)

	def __sub__(self, other):
		return self + (-other)
	
	def __mul__(self, scalar: int):
		if scalar == 0:
			return PointGF2(self.K, 0, 0, self.curve)
		Q = PointGF2(self.K, 0, 0, self.curve)
		N = self
		while scalar:
			if scalar % 2 == 1:
				Q = Q + N
			N = N + N
			scalar = scalar // 2
		return Q
