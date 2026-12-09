#ifndef BOTAN_GLOBALS_H_
#define BOTAN_GLOBALS_H_

#include <vector>
#include <string>
#include <botan/build.h>
#include <botan/secmem.h>
#include <botan/bigint.h>

namespace Botan {

	/**
	* Test debug flag to true
	*/
	extern void BOTAN_TEST_API g_test_debug_flag_set();

	/**
	* Test debug flag to false
	*/
	extern void BOTAN_TEST_API g_test_debug_flag_clear();

	/**
	* Revert test debug flag to its previous status
	*/
	extern void BOTAN_TEST_API g_test_debug_flag_revert();

	/**
	* Getter for the test debug flag status
	*/
	extern bool BOTAN_TEST_API g_test_debug_flag();

	/**
	* Check global test debug flag, and print input data if flag is active (true).
	* @param s the data to be printed
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& s);

	/**
	* Check global test debug flag, and print input data (key: value) if flag is active (true).
	* @param k key identifying the data
	* @param v value of the data identified by key
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& k, const std::string& v);

	/**
	* Check global test debug flag, and print input data (key: value) if flag is active (true).
	* @param k key identifying the data
	* @param v value of the data identified by key
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& k, const std::vector<uint8_t>& v);

	/**
	* Check global test debug flag, and print input data (key: value) if flag is active (true).
	* @param k key identifying the data
	* @param v value of the data identified by key
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& k, size_t v);

	/**
	* Check global test debug flag, and print input data (key: value) if flag is active (true).
	* @param k key identifying the data
	* @param v value of the data identified by key
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& k, const secure_vector<uint8_t>& v);

	/**
	* Check global test debug flag, and print input data (key: value) if flag is active (true).
	* @param k key identifying the data
	* @param v value of the data identified by key
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& k, const BigInt& v);

	/**
	* Check global test debug flag, and print input data (key: value) if flag is active (true).
	* @param k key identifying the data
	* @param v value of the data identified by key
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& k, bool v);

	/**
	* Check global test debug flag, and print input data (key: value) if flag is active (true).
	* @param k key identifying the data
	* @param v value of the data identified by key
	* @param length is the length of the value in bytes
	*/
	extern void BOTAN_TEST_API g_test_debug(const std::string& k, const uint8_t v[], size_t length);

}

#endif