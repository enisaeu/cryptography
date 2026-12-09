def FormatTest(test_no):
	return "test {:04d}".format(test_no)

def T(data, length = 96):
	if len(data) > length: return data[:length] + '...'
	else:                  return data

def LogFilename(fn):
	print("[{}]".format(fn).center(120, "-"))

def LogTestResult(name, desc, result):
	print('[{:>9s}] {:<99s} {:>8s}'.format(name, T(desc), 'OK' if result else 'FAILED'))

def flatten(dic, extra = []):
	ld = {}
	ld.update(dic['inputs'])
	if isinstance(dic['outputs'], dict):
		ld.update(dic['outputs'])
	else:
		ld['outputs'] = dic['outputs']
	ld.update(dic['debug_information'])
	for item in extra:
		if item in dic:
			ld[item] = dic[item]
	return ld
