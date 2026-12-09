#include <botan/globals.h>
#include <botan/hex.h>
#include <iostream>
#include <sstream>
#include <iomanip>

namespace Botan {
	static bool test_debug_flag_previous = false;
	static bool test_debug_flag_current = false;

	void BOTAN_TEST_API g_test_debug_flag_set() {
		test_debug_flag_previous = test_debug_flag_current;
		test_debug_flag_current = true;
	}

	void BOTAN_TEST_API g_test_debug_flag_clear() {
		test_debug_flag_previous = test_debug_flag_current;
		test_debug_flag_current = false;
	}

	void BOTAN_TEST_API g_test_debug_flag_revert() {
		test_debug_flag_current = test_debug_flag_previous;
	}

	bool BOTAN_TEST_API g_test_debug_flag() {
		return test_debug_flag_current;
	}

	void g_test_debug(const std::string& s)
	{
		if (test_debug_flag_current) {
			std::cout << s << std::endl;
		}
	}

	void g_test_debug(const std::string& k, const std::string& v)
	{
		if (test_debug_flag_current) {
			std::cout << k << ": " << v << std::endl;
		}
	}

	void g_test_debug(const std::string& k, const std::vector<uint8_t>& v)
	{
		g_test_debug(k, hex_encode(v));
	}

	void g_test_debug(const std::string& k, size_t v)
	{
		g_test_debug(k, std::to_string(v));
	}

	void g_test_debug(const std::string& k, const secure_vector<uint8_t>& v)
	{
		g_test_debug(k, hex_encode(v));
	}

	void g_test_debug(const std::string& k, const BigInt& v)
	{
		g_test_debug(k, BigInt::encode(v));
	}

	void g_test_debug(const std::string& k, bool v)
	{
		const std::string& vs = v ? "true" : "false";
		g_test_debug(k, vs);
	}

	void g_test_debug(const std::string& k, const uint8_t v[], size_t length)
	{
		std::stringstream ss;
		ss << std::hex << std::setfill('0');
		for (size_t i = 0; i < length; ++i) {
			ss << std::setw(2) << static_cast<unsigned>(v[i]);
		}
		g_test_debug(k, ss.str());
	}
}
