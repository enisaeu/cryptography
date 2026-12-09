/*
* CTR_DRBG (SP800-90A)
* (C) 2023 jtsec (equipo desarrollo Botan-CCN)
* Based on Hash_DRBG (C) 2021 dc_CiberSec
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/ctr_drbg.h>
#include <algorithm>
#include <botan/block_cipher.h>
#include <botan/bigint.h>
#include <botan/hex.h>
#include <iostream>

#if defined(BOTAN_HAS_PROCESSOR_RNG)
   #include <botan/processor_rng.h>
#endif

#if defined(BOTAN_HAS_SYSTEM_RNG)
   #include <botan/system_rng.h>
#endif

//#define CTR_DRBG_DEBUG

#ifdef CTR_DRBG_DEBUG
#define DBGPRINTF printf
#define DBGOUT std::cout
#else
void DBGPRINTF(...) {}
#include <sstream>
static std::stringstream none;
#define DBGOUT none
#endif


namespace Botan {
   // security strength of the ctr function
   // AES-128: 128 bits
   // AES-192: 192 bits,
   // AES-256: 256 bits

   static size_t ctr_drbg_security_strength(size_t ctr_key_length) {
      if(ctr_key_length == 16) {
         return 128;
      } else if(ctr_key_length == 24) {
         return 192;
      } else {
         return 256;
      }
   }

   /**
    * seed length for CTR_DRBG (see NIST SP 800-90A Rev 1)
    * AES-128: 256 bits,
    * AES-192: 320 bits,
    * AES-256: 384 bits,
    */
   static uint32_t ctr_drbg_seedlen(size_t ctr_key_length) {
      if(ctr_key_length == 16) {
         return 256;
      } else if(ctr_key_length == 24) {
         return 320;
      } else {
         return 384;
      }
   }


   static void check_limits(size_t reseed_interval,
                     size_t max_number_of_bytes_per_request){
      // SP800-90A permits up to 2^48, but it is not usable on 32 bit
      // platforms, so we only allow up to 2^24, which is still reasonably high
      if(reseed_interval == 0 || reseed_interval > static_cast<size_t>(1) << 24) {
         throw Invalid_Argument("Invalid value for reseed_interval");
      }
      // SP 800-90A Rev 1 permits 2^19 bits for max_number_of_bytes_per_request, which is 65536 (64*1024)
      if(max_number_of_bytes_per_request == 0 || max_number_of_bytes_per_request > 64 * 1024) {
         throw Invalid_Argument("Invalid value for max_number_of_bytes_per_request");
      }
   }

CTR_DRBG::CTR_DRBG(std::unique_ptr<StreamCipher> ctr,
                     uint8_t personalization_string[],
                     size_t personalization_string_len,
                     size_t reseed_interval,
                     size_t max_number_of_bytes_per_request) :
      m_ctr(std::move(ctr)),
      m_reseed_interval(reseed_interval),
      m_max_number_of_bytes_per_request(max_number_of_bytes_per_request),
      m_security_strength(ctr_drbg_security_strength(m_ctr->maximum_keylength()))
      {
      BOTAN_ASSERT_NONNULL(m_ctr);
      check_limits(reseed_interval, max_number_of_bytes_per_request);
      if( personalization_string_len != 0){
         m_personalization_string = secure_vector<uint8_t>(&personalization_string[0], &personalization_string[personalization_string_len]);
      }
}

CTR_DRBG::CTR_DRBG(std::string& ctr,
                     uint8_t personalization_string[],
                     size_t personalization_string_len,
                     size_t reseed_interval,
                     size_t max_number_of_bytes_per_request) :
      m_ctr(StreamCipher::create_or_throw(ctr)),
      m_reseed_interval(reseed_interval),
      m_max_number_of_bytes_per_request(max_number_of_bytes_per_request),
      m_security_strength(ctr_drbg_security_strength(m_ctr->maximum_keylength()))
      {
      check_limits(reseed_interval, max_number_of_bytes_per_request);
      if( personalization_string_len != 0){
         m_personalization_string = secure_vector<uint8_t>(&personalization_string[0], &personalization_string[personalization_string_len]);
      }
}


/**
 * NIST SP800-90A Rev 1 Section 9
 * Get_entropy_input: A function used to obtain entropy input. The function call is:
 * (status, entropy_input) = Get_entropy_input (min_entropy, min_ length, max_
 * length, prediction_resistance_request),
 * which requests a string of bits (entropy_input) with at least min_entropy bits of entropy. The
 * length for the string shall be equal to or greater than min_length bits, and less than or equal
 * to max_length bits. The prediction_resistance_request parameter indicates whether or not
 * prediction resistance is to be provided during the request (i.e., whether fresh entropy is
 * required). A status code is returned from the function
 */
secure_vector<uint8_t> CTR_DRBG::get_entropy_input(size_t bytes_of_entropy){
   std::unique_ptr<Botan::RandomNumberGenerator> rng_provider;
#if defined(BOTAN_HAS_PROCESSOR_RNG)
   // Let's use the default Processor_RNG input.
   if(Botan::Processor_RNG::available())
      rng_provider = std::unique_ptr<Botan::RandomNumberGenerator>(new Botan::Processor_RNG);
   else
   #if defined(BOTAN_HAS_SYSTEM_RNG)
      {
         // Processor_RNG was unavailable, lets fall back to System_RNG
         rng_provider = std::unique_ptr<Botan::RandomNumberGenerator>(new Botan::System_RNG);
      }
   #else
      {
         // Procesor_RNG was unavailable, and no alternative is available! Abort.
         throw Invalid_Argument("Processor_RNG unavailable! Aborting.");
      }
   #endif
   // END Processor_RNG
#else
#if defined(BOTAN_HAS_SYSTEM_RNG)
   // Let's use the alternative System_RNG input
   rng_provider = std::unique_ptr<Botan::RandomNumberGenerator>(new Botan::System_RNG);
   // END System_RNG
#else
   #error Either Processor_RNG or System_RNG is required as an entropy input.
#endif
#endif
   secure_vector<uint8_t> entropy_vector = rng_provider->random_vec(bytes_of_entropy);
   return entropy_vector;
}

/**
 * NIST SP800-90A Rev 1 section 10.3.2 - Derivation Function Using a Block Cipher Algorithm (block_cipher_df)
*/
secure_vector<uint8_t> CTR_DRBG::block_cipher_df (secure_vector<uint8_t> input_string, uint32_t no_of_bits_to_return){
   //uint8_t* no_of_bits_to_return_array = (uint8_t*)&no_of_bits_to_return;
   
   DBGPRINTF("\n##########################################################\n");
   DBGPRINTF("BLOCK_CIPHER_DF FUNCTION\n");
   const size_t keylen = m_ctr->maximum_keylength();
   DBGPRINTF("keylen: %zu\n", keylen);

   // 1. If (number_of_bits_to_return > max_number_of_bits), then return an ERROR_FLAG and a Null string
   if (no_of_bits_to_return > 512) {
      throw Invalid_Argument("Invalid number of bits to return");
   }
   DBGPRINTF("BLOCK_CIPHER_DF Step 1 Done\n");

   // 2. L = len(input_string)/8
   size_t L = input_string.size();
   //size_t L = 4;
   DBGPRINTF("L: %zu\n", L);
   DBGPRINTF("BLOCK_CIPHER_DF Step 2 Done\n");

   // 3. N = no_of_bits_to_return/8
   size_t N = no_of_bits_to_return / 8;
   //size_t N = 4;
   DBGPRINTF("N: %zu\n", N);
   DBGPRINTF("BLOCK_CIPHER_DF Step 3 Done\n");

   // 4. S = L || N || input_string || 0x80
   secure_vector<uint8_t> S;
   secure_vector<uint8_t> L_vector;
   L_vector.push_back(L);
   size_t L_remainder = L_vector.size() % 4;
   if (L_remainder != 0){
      L_vector.insert(L_vector.begin(), 4 - L_remainder, 0);
   }
   secure_vector<uint8_t> N_vector;
   N_vector.push_back(N);
   size_t N_remainder = N_vector.size() % 4;
   if (N_remainder != 0){
      N_vector.insert(N_vector.begin(), 4 - N_remainder, 0);
   }
   DBGOUT << std::endl << "L :" << hex_encode(L_vector.data(), L_vector.size(), false) << std::endl;
   DBGOUT << std::endl << "N :" << hex_encode(N_vector.data(), N_vector.size(), false) << std::endl;
   //secure_vector<uint8_t> padding_byte = secure_vector<uint8_t>("0x80");
   //secure_vector<uint8_t> padding_zero = secure_vector<uint8_t>(0x00);

   S.insert(S.end(), L_vector.begin(), L_vector.end());
   DBGOUT << std::endl << "S = L :" << hex_encode(S.data(), S.size(), false) << std::endl;
   DBGPRINTF("S Size: %zu\n", S.size());
   S.insert(S.end(), N_vector.begin(), N_vector.end());
   DBGOUT << std::endl << "S = L || N :" << hex_encode(S.data(), S.size(), false) << std::endl;
   DBGPRINTF("S Size: %zu\n", S.size());
   S.insert(S.end(), input_string.begin(), input_string.end());
   DBGOUT << std::endl << "S = L || N || input_string :" << hex_encode(S.data(), S.size(), false) << std::endl;
   DBGPRINTF("S Size: %zu\n", S.size());
   S.push_back(0x80);
   DBGOUT << std::endl << "S = L || N || input_string || 0x80 :" << hex_encode(S.data(), S.size(), false) << std::endl;
   DBGPRINTF("S Size: %zu\n", S.size());
   DBGPRINTF("BLOCK_CIPHER_DF Step 4 Done\n");

   // 5. While (len (S) mod outlen) ≠ 0, do S = S || 0x00
   DBGPRINTF("\nm_block_size: %zu\n", m_block_size);
   while (S.size() % m_block_size != 0) {
      S.push_back(0x00);
   }
   DBGOUT << std::endl << "S = S || 0x00 :" << hex_encode(S.data(), S.size(), false) << std::endl;
   DBGPRINTF("S Size: %zu\n", S.size());
   DBGPRINTF("BLOCK_CIPHER_DF Step 5 Done\n");

   // 6. temp = the Null string
   secure_vector<uint8_t> temp;
   DBGPRINTF("BLOCK_CIPHER_DF Step 6 Done\n");
   
   // 7. i = 0
   size_t i = 0;
   DBGPRINTF("BLOCK_CIPHER_DF Step 7 Done\n");

   // 8. K = leftmost (0x00010203...1D1E1F, keylen)
   std::vector<uint8_t> hex_string = hex_decode("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
   secure_vector<uint8_t> K;
   K.insert(K.end(), hex_string.begin(), hex_string.begin() + keylen);
   DBGOUT << std::endl << "K : " << hex_encode(K.data(), K.size(), false) << std::endl;
   DBGPRINTF("BLOCK_CIPHER_DF Step 8 Done\n");

   // 9. While len (temp) < keylen + outlen, do
   secure_vector<uint8_t> IV;
   DBGOUT << std::endl << "IV : " << hex_encode(IV.data(), IV.size(), false) << std::endl;
   while (temp.size() < keylen + m_block_size) {
      secure_vector<uint8_t> i_vec = secure_vector<uint8_t>(i);
      DBGPRINTF("\ntemp Size: %zu\n", temp.size());
      DBGPRINTF("keylen + m_block_size: %zu\n", keylen + m_block_size);
      DBGPRINTF("\ni: %zu\n", i);
      // 9.1 IV = i || 0^(outlen - len (i))
      IV.clear();
      IV.push_back(i);
      size_t IV_remainder = IV.size() % 4;
      if (IV_remainder != 0){
         IV.insert(IV.begin(), 4 - IV_remainder, 0);
      }
      DBGOUT << std::endl << "IV = i : " << hex_encode(IV.data(), IV.size(), false) << std::endl;
      while (IV.size() < m_block_size) {
         IV.push_back(0x00);
      }
      DBGOUT << std::endl << "IV = i || 0^(outlen - len (i) : " << hex_encode(IV.data(), IV.size(), false) << std::endl;
      DBGPRINTF("IV Size: %zu\n", IV.size());

      // 9.2 temp = temp || BCC (K, (IV || S))
      secure_vector<uint8_t> data = IV;
      data.insert(data.end(), S.begin(), S.end());
      DBGOUT << std::endl << "K :" << hex_encode(K.data(), K.size(), false) << std::endl;
      DBGOUT << std::endl << "data = IV || S : " << hex_encode(data.data(), data.size(), false) << std::endl;
      DBGPRINTF("data Size: %zu\n", data.size());
      secure_vector<uint8_t> BCC_result = BCC(K, data);
      DBGOUT << std::endl << "BCC_result : " << hex_encode(BCC_result.data(), BCC_result.size(), false) << std::endl;
      temp.insert(temp.end(), BCC_result.begin(), BCC_result.end());
      DBGOUT << std::endl << "temp : " << hex_encode(temp.data(), temp.size(), false) << std::endl;
      DBGPRINTF("temp Size: %zu\n", temp.size());

      // 9.3 i = i+1
      i++;
   }
   DBGPRINTF("BLOCK_CIPHER_DF Step 9 Done\n");
   
   // 10. K = leftmost(temp, keylen)
   K.clear();
   K.insert(K.end(), temp.begin(), temp.begin() + keylen);
   DBGOUT << std::endl << "K : " << hex_encode(K.data(), K.size(), false) << std::endl;
   DBGPRINTF("K Size: %zu\n", K.size());
   DBGPRINTF("BLOCK_CIPHER_DF Step 10 Done\n");
   
   // 11. X = select (temp, keylen+1, keylen+outlen) // WARNING!
   secure_vector<uint8_t> X;
   X.insert(X.end(), temp.begin() + keylen, temp.begin() + keylen + m_block_size);
   DBGOUT << std::endl << "X : " << hex_encode(X.data(), X.size(), false) << std::endl;
   DBGPRINTF("BLOCK_CIPHER_DF Step 11 Done\n");

   // 12. temp = the Null string
   temp.clear();
   DBGPRINTF("BLOCK_CIPHER_DF Step 12 Done\n");

   // 13. While len (temp) < number_of_bits_to_return, do
   while (temp.size() < no_of_bits_to_return / 8) {
      DBGPRINTF("\ntemp Size: %zu\n", temp.size());
      DBGPRINTF("no_of_bytes_to_return: %u\n", no_of_bits_to_return / 8);
      // 13.1 X = Block_Encrypt(K, X);
      auto cipher = Botan::BlockCipher::create("AES-" + std::to_string(keylen*8));
      cipher->set_key(K);
      DBGOUT << std::endl << "K: " << hex_encode(K.data(), K.size(), false) << std::endl;
      DBGOUT << std::endl << "X: " << hex_encode(X.data(), X.size(), false) << std::endl;
      DBGPRINTF("X Size: %zu\n", X.size());
      size_t remainder = X.size() % 16;
      if (remainder != 0){
         X.insert(X.begin(), 16 - remainder, 0);
      }
      DBGOUT << std::endl << "X padded: " << hex_encode(X.data(), X.size(), false) << std::endl;
      DBGPRINTF("X padded Size: %zu\n", X.size());
      cipher->encrypt(X);
      DBGOUT << std::endl << "X ciphered: " << hex_encode(X.data(), X.size(), false) << std::endl;
      DBGPRINTF("BLOCK_CIPHER_DF Step 13.1 Done\n");
      // 13.2 temp = temp || X
      temp.insert(temp.end(), X.begin(), X.end());
      cipher->clear();
      DBGOUT << std::endl << "temp: " << hex_encode(temp.data(), temp.size(), false) << std::endl;
      DBGPRINTF("BLOCK_CIPHER_DF Step 13.2 Done\n");
   }
   DBGPRINTF("BLOCK_CIPHER_DF Step 13 Done\n");

   // 14. requested_bits = leftmost (temp, number_of_bits_to_return)
   secure_vector<uint8_t> requested_bits;
   requested_bits.insert( requested_bits.end(), temp.begin(), temp.begin() + no_of_bits_to_return / 8);
   DBGPRINTF("BLOCK_CIPHER_DF Step 14 Done\n");

   // 15. Return (SUCCESS, requested_bits)
   DBGOUT << std::endl << "requested_bits: " << hex_encode(requested_bits.data(), requested_bits.size(), false) << std::endl;
   DBGPRINTF("BLOCK_CIPHER_DF Step 15 Done\n");
   DBGPRINTF("\n##########################################################\n");
   return requested_bits;
}

/**
 * NIST SP800-90A Rev 1 section 10.3.3 - BCC Function
*/
secure_vector<uint8_t> CTR_DRBG::BCC (secure_vector<uint8_t> key, secure_vector<uint8_t> data){
   DBGPRINTF("\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
   DBGPRINTF("BCC FUNCTION\n");
   const size_t keylen = m_ctr->maximum_keylength();
   secure_vector<uint8_t> input_block;

   // 1. chaining_value = 0^outlen
   secure_vector<uint8_t> chaining_value(m_block_size, 0);
   DBGOUT << std::endl << "chaining_value :" << hex_encode(chaining_value.data(), chaining_value.size(), false) << std::endl;
   DBGPRINTF("chaining_value Size: %zu\n", chaining_value.size());
   DBGPRINTF("BCC Step 1 Done\n");

   // 2. n = len(data)/outlen
   size_t n = data.size() / m_block_size;
   DBGPRINTF("n: %zu\n", n);
   DBGPRINTF("BCC Step 2 Done\n");

   // 3. Starting with the leftmost bits of data, split data into n blocks of outlen bits each, forming block1 to blockn
   std::vector<Botan::secure_vector<uint8_t>> blocks(n);
   for (size_t i = 0; i < n; ++i) {
      blocks[i] = secure_vector<uint8_t>(data.begin() + i*m_block_size, data.begin() + (i+1)*m_block_size);
      //DBGOUT << std::endl << "blocks[" << i << "] : " << hex_encode(blocks[i].data(), blocks[i].size(), false) << std::endl;
   }
   //DBGPRINTF("BCC Step 3 Done\n");

   // 4. For i = 1 to n do 
   DBGOUT << std::endl << "Key: " << hex_encode(key.data(), key.size(), false) << std::endl;
   //DBGOUT << std::endl << "chaining_value original: " << hex_encode(chaining_value.data(), chaining_value.size(), false) << std::endl;
   auto cipher = Botan::BlockCipher::create("AES-" + std::to_string(keylen*8));
   cipher->set_key(key);
   for (size_t i = 0; i < n; i++){
      // 4.1 input_block = chaining_value ⊕ blocki
      input_block = chaining_value;
      xor_buf(input_block.data(), blocks[i].data(), blocks[i].size());
      //xor_buf(blocks[i].data(), chaining_value.data(), chaining_value.size());
      DBGOUT << std::endl << "block[" << i << "]: " << hex_encode(blocks[i].data(), blocks[i].size(), false) << std::endl;
      DBGOUT << std::endl << "input_block[" << i << "]: " << hex_encode(input_block.data(), input_block.size(), false) << std::endl;
      // 4.2 chaining_value = Block_Encrypt (Key, input_block)
      //auto cipher = Botan::BlockCipher::create("AES-" + std::to_string(keylen*8));
      //cipher->set_key(key);
      //DBGOUT << std::endl << "Key: " << hex_encode(key.data(), key.size(), false) << std::endl;
      //chaining_value = blocks[i];
      cipher->encrypt(input_block);
      DBGOUT << "output_block ciphered[" << i << "]: " << hex_encode(input_block.data(), input_block.size(), false) << std::endl;
      chaining_value = input_block;
      //cipher->clear();
   }
   DBGPRINTF("BCC Step 4 Done\n");

   // 5. output_block = chaining_value
   secure_vector<uint8_t> output_block = chaining_value;
   DBGOUT << std::endl << "output_block: " << hex_encode(output_block.data(), output_block.size(), false) << std::endl;
   DBGPRINTF("BCC Step 5 Done\n");

   // 6. Return (output_block)
   DBGPRINTF("BCC Step 6 Done\n");
   DBGPRINTF("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n");
   return output_block;
}


/*
 * CTR_DRBG intantiation
 * AKA instantiate, CTR_DRBG_Intantiate_algorithm / CTR_DRBG Instantiate Process
 * See NIST SP800-90A Rev 1 section 10.2.1.3.1 and 10.2.1.3.2
 */
void CTR_DRBG::CTR_DRBG_instantiate(secure_vector<uint8_t> entropy_input,
                           secure_vector<uint8_t> personalization_string,
                           secure_vector<uint8_t> nonce,
                           bool df) {
   secure_vector<uint8_t> seed_material;
   const size_t seedlen = ctr_drbg_seedlen(m_ctr->maximum_keylength())/8;
   const size_t no_of_bits_to_return = ctr_drbg_seedlen(m_ctr->maximum_keylength());

   //10.2.1.3.1 Instantiation When a Derivation Function is Not Used
   if (df == false){
      DBGPRINTF("CTR_DRBG_INSTANTIATE FUNCTION NO DF\n");
      // 1. temp = len (personalization_string)
      size_t temp = personalization_string.size();
      DBGPRINTF("temp: %zu\n", temp);
      DBGPRINTF("Instantiate no DF Step 1 Done\n");

      // 2. If (temp < seedlen), then personalization_string = personalization_string || 0^(seedlen-temp)
      DBGPRINTF("seedlen: %zu\n", seedlen);
      if (temp < seedlen){
         personalization_string.resize(seedlen, 0);
         DBGOUT << std::endl << "personalization_string: " << hex_encode(personalization_string.data(), personalization_string.size(), false) << std::endl;
      }
      DBGPRINTF("Instantiate no DF Step 2 Done\n");

      // 3. seed_material = entropy_input ⊕ personalization_string
      //secure_vector<uint8_t> seed_material = entropy_input;
      seed_material = entropy_input;
      DBGOUT << std::endl << "seed_material: " << hex_encode(entropy_input.data(), entropy_input.size(), false) << std::endl;
      xor_buf(seed_material.data(), personalization_string.data(), seed_material.size());
      DBGPRINTF("Instantiate no DF Step 3 Done\n");
   }
   //10.2.1.3.2 Instantiation When a Derivation Function is Used
   else{
      DBGPRINTF("CTR_DRBG_INSTANTIATE FUNCTION WITH DF\n");
      if (nonce.size() == 0) {
      /*
       * SP800-90A Rev 1 8.6.7 states that
       * "the entropy for the entropy input is equal to or greater than (3/2 security_strength bits)"
       * By doing for the double, we are compliant, and we do not deal with the hassle of calculating 3/2.
       */
         nonce = get_entropy_input(m_security_strength*2);
         DBGPRINTF("Empty nonce has been provided!");
      }else if (nonce.size()*8 < m_security_strength/2){
         throw Invalid_Argument("CTR_DRBG critical entropy_input error! (entropy_input size (" + std::to_string(entropy_input.size()*8) +
                                 ") < security_strength(" + std::to_string(m_security_strength/2) + ")).");
      }
      // The entropy_input is ok, we can proceed.
      // 1. seed_material = entropy_input || nonce || personalization_string
      // seed_material = entropy_input
      seed_material.insert(seed_material.end(), entropy_input.begin(), entropy_input.end());
      DBGOUT << std::endl << "entropy_input: " << hex_encode(seed_material.data(), seed_material.size(), false) << std::endl;
      DBGPRINTF("entropy_input Size: %zu\n", seed_material.size());
      // seed_material = entropy_input || nonce
      DBGOUT << std::endl << "nonce: " << hex_encode(nonce.data(), nonce.size(), false) << std::endl;
      DBGPRINTF("nonce Size: %zu\n", nonce.size());
      seed_material.insert(seed_material.end(), nonce.begin(), nonce.end());
      DBGOUT << std::endl << "seed_material = entropy_input || nonce: " << hex_encode(seed_material.data(), seed_material.size(), false) << std::endl;
      DBGPRINTF("seed_material Size: %zu\n", seed_material.size());
      // seed_material = entropy_input || nonce || personalization_string
      DBGOUT << std::endl << "personalization_string: " << hex_encode(personalization_string.data(), personalization_string.size(), false) << std::endl;
      DBGPRINTF("personalization_string Size: %zu\n", personalization_string.size());
      seed_material.insert(seed_material.end(), personalization_string.begin(), personalization_string.end());
      DBGOUT << std::endl << "seed_material = entropy_input || nonce || personalization_string: " << hex_encode(seed_material.data(), seed_material.size(), false) << std::endl;
      DBGPRINTF("seed_material Size: %zu\n", seed_material.size());
      DBGPRINTF("Instantiate Step 1 Done\n");

      // 2. seed_material = df (seed_material, seedlen).
      DBGPRINTF("\nseedlen: %zu\n", seedlen);
      DBGPRINTF("no_of_bits_to_return: %zu\n", no_of_bits_to_return);
      seed_material = block_cipher_df(seed_material, no_of_bits_to_return);
      DBGOUT << std::endl << "seed_material: " << hex_encode(seed_material.data(), seed_material.size(), false) << std::endl;
      DBGPRINTF("seed_material Size: %zu\n", seed_material.size());
      DBGPRINTF("Instantiate Step 2 Done\n");
   }

   // 4. Key = 0^keylen
   secure_vector<uint8_t> Key;
   Key.resize(m_ctr->maximum_keylength(), 0);
   DBGOUT << std::endl << "Key: " << hex_encode(Key.data(), Key.size(), false) << std::endl;
   DBGPRINTF("Key Size(): %zu\n", Key.size());
   DBGPRINTF("Instantiate Step 4 Done\n");

   // 5. V = 0^blocklen
   secure_vector<uint8_t> V;
   V.resize(m_block_size, 0);
   DBGOUT << std::endl << "V: " << hex_encode(V.data(), V.size(), false) << std::endl;
   DBGPRINTF("V Size: %zu\n", V.size());
   DBGPRINTF("Instantiate Step 5 Done\n");

   // 6. (Key, V) = CTR_DRBG_Update (seed_material, Key, V)
   DBGPRINTF("CTR_DRBG_update Function\n");
   CTR_DRBG_update(seed_material, Key, V);
   DBGPRINTF("Instantiate Step 6 Done\n");

   // 7. reseed_counter = 1
   m_reseed_counter = 1;
   DBGPRINTF("\nm_reseed_counter: %zu\n", m_reseed_counter);
   DBGPRINTF("Instantiate Step 7 Done\n");

   //return (m_V, m_K, m_reseed_counter);
   DBGPRINTF("\nInstantiate FINAL VARIABLES\n");
   DBGOUT << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
   DBGPRINTF("m_K Size: %zu\n", m_K.size());
   DBGOUT << "m_V: " << hex_encode(m_V.data(), m_V.size(), false) << std::endl;
   DBGPRINTF("m_V Size: %zu\n", m_V.size());
   DBGPRINTF("m_reseed_counter: %zu\n", m_reseed_counter);
}

/*
 * CTR_DRBG Update
 * AKA instantiate, CTR_DRBG_Update / CTR_DRBG Update Process
 * See NIST SP800-90A Rev 1 section 10.2.1.2
 */
void CTR_DRBG::CTR_DRBG_update(secure_vector<uint8_t> seed_material,
                     secure_vector<uint8_t> Key, secure_vector<uint8_t> V){
   DBGPRINTF("\n+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++\n");
   DBGPRINTF("CTR_DRBG_UPDATE FUNCTION\n");
   const size_t keylen = m_ctr->maximum_keylength();
   const size_t seedlen = ctr_drbg_seedlen(keylen);
   DBGPRINTF("keylen: %zu\n", keylen);
   DBGPRINTF("seedlen: %zu\n", seedlen);
   
   // 1. temp = the Null string
   secure_vector<uint8_t> temp;
   secure_vector<uint8_t> inc;
   BigInt V_bi = BigInt::decode(V);
   DBGOUT << "V: " << hex_encode(V.data(), V.size(), false) << std::endl;
   DBGOUT << "V_bi: " << V_bi << std::endl;
   DBGPRINTF("temp Size: %zu\n", temp.size());
   DBGPRINTF("seedlen: %zu\n", seedlen);
   DBGPRINTF("CTR_DRBG_update Step 1 Done\n");

   // 2. While (len (temp) < seedlen) do
   //while (temp.size() < seedlen){
      while (temp.size() < seedlen){
      // 2.1 If ctr_len < blocklen 
      if (m_ctr_size < m_block_size){ //Same that m_counter()
         DBGPRINTF("m_ctr_size < m_block_size");
         //size_t bytes_to_take = m_block_size - m_ctr_size;
         // 2.1.1 inc = (rightmost (V, ctr_len) + 1) mod 2^ctr_len
         // Rightmost ctr_len bytes from V
         secure_vector<uint8_t> V_rightmost(V.end() - m_ctr_size, V.end());
         // Convert to BigInt for mathematical operations
         BigInt V_rightmost_bi = BigInt::decode(V_rightmost);

         // Increment by 1 and take modulus
         V_rightmost_bi = (V_rightmost_bi + 1) % BigInt::power_of_2(m_ctr_size * 8);

         // Convert the result back into byte vector
         std::vector<uint8_t> aux = BigInt::encode(V_rightmost_bi);
         // Copy the contents of the temporary vector into inc
         inc.assign(aux.begin(), aux.end());
         // Ensure inc is of size ctr_len (BigInt::encode can omit leading zeros)
         inc.resize(m_ctr_size, 0);
         //inc = BigInt::encode(V_rightmost_bi);

         // Ensure inc is of size ctr_len (BigInt::encode can omit leading zeros)
         inc.resize(m_ctr_size, 0);

         // 2.1.2  V = leftmost (V, blocklen-ctr_len) || inc
         // Create a new vector containing the leftmost (blocklen-ctr_len) bytes of V
         secure_vector<uint8_t> V_leftmost(V.begin(), V.begin() + ( m_block_size - m_ctr_size));

         // Append inc to V_leftmost
         V_leftmost.insert(V_leftmost.end(), inc.begin(), inc.end());
         V.clear();
         V.insert(V.end(), V_leftmost.begin(), V_leftmost.end());

      } // Else V = (V+1) mod 2^blocklen
      else {
         // Just add 1 to V and then mod by 2^blocklen
         //DBGOUT << "\nV_bi Before: " << V_bi << std::endl;
         V_bi = (V_bi + 1) % BigInt::power_of_2(m_block_size*8);
         //DBGOUT << "V_bi After: " << V_bi << std::endl;
         std::vector<uint8_t> V_vec = BigInt::encode(V_bi);
         V.clear();
         V.insert(V.end(), V_vec.begin(), V_vec.end());
         //DBGOUT << "V: " << hex_encode(V.data(), V.size(), false) << std::endl;
      }

      //secure_vector<uint8_t> V = BigInt::encode(V_bi);

      // 2.2 output_block = Block_Encrypt (Key, V)
      auto cipher = Botan::BlockCipher::create("AES-" + std::to_string(keylen*8));
      cipher->set_key(Key);
      //DBGOUT << std::endl << "Key: " << hex_encode(Key.data(), Key.size(), false) << std::endl;
      secure_vector<uint8_t> output_block = V;
      output_block.insert(output_block.begin(), m_block_size - V.size(), 0);
      //DBGOUT << std::endl << "output_block = V: " << hex_encode(output_block.data(), output_block.size(), false) << std::endl;
      cipher->encrypt(output_block);
      //DBGOUT << std::endl << "output_block ciphered: " << hex_encode(output_block.data(), output_block.size(), false) << std::endl;
      // 2.3 temp = temp || output_block
      temp.insert(temp.end(), output_block.begin(), output_block.end());
      cipher->clear();
      //DBGOUT << std::endl << "temp: " << hex_encode(temp.data(), temp.size(), false) << std::endl;
   }
   DBGPRINTF("CTR_DRBG_update Step 2 Done\n");

   // 3. temp = leftmost (temp, seedlen)
   temp.resize(seedlen/8);
   DBGOUT << std::endl << "temp.resize(seedlen): " << hex_encode(temp.data(), temp.size(), false) << std::endl;
   DBGPRINTF("temp Size: %zu\n", temp.size());
   DBGPRINTF("CTR_DRBG_update Step 3 Done\n");

   // 4. temp = temp ⊕ provided_data
   xor_buf(temp.data(), seed_material.data(), temp.size());
   DBGOUT << std::endl << "temp = temp⊕provided_data: " << hex_encode(temp.data(), temp.size(), false) << std::endl;
   DBGPRINTF("temp Size: %zu\n", temp.size());
   DBGPRINTF("CTR_DRBG_update Step 4 Done\n");

   // 5. Key = leftmost (temp, keylen)
   // 6. V = rightmost (temp, blocklen)
   // 7. Return (Key, V)
   m_K.assign(temp.begin(), temp.begin() + keylen);
   m_V.assign(temp.begin() + keylen, temp.end());
   DBGPRINTF("CTR_DRBG_update Steps 5, 6 & 7 Done\n");
   DBGPRINTF("+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++\n\n");
}



/*
 * Calculate new V, C (with the optional additional input), and increase reseed counter.
 * AKA: reseed, CTR_DRBG_Reseed_algorithm with NO DF / CTR_DRBG Reseed Process with NO DF
 * See NIST SP800-90A Rev 1 sections 10.2.1.4.1
 */

void CTR_DRBG::CTR_DRBG_reseed_no_df(const uint8_t additional_input[], const size_t additional_input_len, 
                                    const uint8_t entropy_input[], const size_t entropy_input_len){
   
   DBGPRINTF("\nXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n");
   DBGPRINTF("CTR_DRBG_RESEED_NO_DF FUNCTION\n");
   secure_vector<uint8_t> sec_additional_input = secure_vector<uint8_t>();
   secure_vector<uint8_t> sec_entropy_input = secure_vector<uint8_t>();
   secure_vector<uint8_t> seed_material;
   const size_t seedlen = ctr_drbg_seedlen(m_ctr->maximum_keylength())/8;
   DBGPRINTF("seedlen: %zu\n", seedlen);

   // SP800-90A Rev 1 permits up to seedlen for max_additional_input_length.
   if (additional_input_len > ctr_drbg_seedlen(m_ctr->maximum_keylength())){
      throw Invalid_Argument("additional_input is too large ( > seedlen)");
   }else if (additional_input_len != 0){
      sec_additional_input = secure_vector<uint8_t>(&additional_input[0], &additional_input[additional_input_len]);
   }

   // If an specific entropy_input has been defines
   // set that value, instead of feeding out of the true RNG
   if (entropy_input_len > seedlen){
      throw Invalid_Argument("entropy_input is too large ( > seedlen)");
   }else if (entropy_input_len != 0){
      sec_entropy_input = secure_vector<uint8_t>( &entropy_input[0], &entropy_input[entropy_input_len]);
   }else{
      sec_entropy_input = get_entropy_input((m_security_strength/8)*3);
   }

   // 1. temp = len (additional_input)
   size_t temp = additional_input_len;
   DBGPRINTF("temp: %zu\n", temp);
   DBGPRINTF("CTR_DRBG_reseed_no_df Step 1 Done\n");

   // 2. If (temp < seedlen), then additional_input = additional_input || 0seedlen - temp
   if (temp < seedlen){
      sec_additional_input.resize(seedlen, 0);
   }
   DBGOUT << std::endl << "AddInput: " << hex_encode(sec_additional_input.data(), sec_additional_input.size(), false) << std::endl;
   DBGPRINTF("CTR_DRBG_reseed_no_df Step 2 Done\n");
   
   // 3. seed_material = entropy_input ⊕ additional_input
   for (size_t i = 0; i < sec_entropy_input.size(); i++) {
      seed_material.push_back(sec_entropy_input[i] ^ sec_additional_input[i]); 
   }
   DBGOUT << std::endl << "seed_material: " << hex_encode(seed_material.data(), seed_material.size(), false) << std::endl;
   DBGPRINTF("CTR_DRBG_reseed_no_df Step 3 Done\n");

   // 4. (Key, V) = CTR_DRBG_Update (seed_material, Key, V)
   CTR_DRBG_update(seed_material, m_K, m_V);
   DBGPRINTF("CTR_DRBG_reseed_no_df Step 4 Done\n");

   // 5. reseed_counter = 1
   m_reseed_counter = 1;

   // 6. Return (V, Key, reseed_counter)
   DBGPRINTF("CTR_DRBG_reseed_no_df Steps 5 & 6 Done");
   DBGPRINTF("\nInstantiate no DF FINAL VARIABLES\n");
   DBGOUT << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
   DBGPRINTF("m_K Size: %zu\n", m_K.size());
   DBGOUT << "m_V: " << hex_encode(m_V.data(), m_V.size(), false) << std::endl;
   DBGPRINTF("m_V Size: %zu\n", m_V.size());
   DBGPRINTF("m_reseed_counter: %zu\n", m_reseed_counter);
   DBGPRINTF("\nXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\n");
}

/*
 * Calculate new V, C (with the optional additional input), and increase reseed counter.
 * AKA: reseed, CTR_DRBG_Reseed_algorithm with DF / CTR_DRBG Reseed Process with DF
 * See NIST SP800-90A Rev 1 sections 10.2.1.4.2
 */

void CTR_DRBG::CTR_DRBG_reseed_with_df(const uint8_t additional_input[], const size_t additional_input_len,
                              const uint8_t entropy_input[], const size_t entropy_input_len){

   DBGPRINTF("\nYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY\n");
   DBGPRINTF("CTR_DRBG_RESEED_WITH_DF FUNCTION\n");
   secure_vector<uint8_t> sec_additional_input = secure_vector<uint8_t>();
   secure_vector<uint8_t> sec_entropy_input = secure_vector<uint8_t>();
   secure_vector<uint8_t> seed_material;
   const size_t seedlen = ctr_drbg_seedlen(m_ctr->maximum_keylength())/8;
   DBGPRINTF("seedlen: %zu\n", seedlen);

   // SP800-90A Rev 1 permits up to seedlen for max_additional_input_length.
   if (additional_input_len > ctr_drbg_seedlen(m_ctr->maximum_keylength())){
      throw Invalid_Argument("additional_input is too large ( > seedlen)");
   }else if (additional_input_len != 0){
      sec_additional_input = secure_vector<uint8_t>(&additional_input[0], &additional_input[additional_input_len]);
   }

   // If an specific entropy_input has been defines
   // set that value, instead of feeding out of the true RNG
   if (entropy_input_len > seedlen){
      throw Invalid_Argument("entropy_input is too large ( > seedlen)");
   }else if (entropy_input_len != 0){
      sec_entropy_input = secure_vector<uint8_t>( &entropy_input[0], &entropy_input[entropy_input_len]);
   }else{
      sec_entropy_input = get_entropy_input((m_security_strength/8)*3);
   }

   // 1. seed_material = entropy_input || additional_input
   seed_material = sec_entropy_input;
   seed_material.insert(seed_material.end(), sec_additional_input.begin(), sec_additional_input.end());
   DBGOUT << std::endl << "seed_material: " << hex_encode(seed_material.data(), seed_material.size(), false) << std::endl;
   DBGPRINTF("seed_material Size: %zu\n", seed_material.size());
   DBGPRINTF("CTR_DRBG_reseed_with_df Step 1 Done\n");


   // 2. seed_material = df (seed_material, seedlen)
   seed_material = block_cipher_df(seed_material, seedlen*8);
   DBGOUT << std::endl << "seed_material: " << hex_encode(seed_material.data(), seed_material.size(), false) << std::endl;
   DBGPRINTF("seed_material Size: %zu\n", seed_material.size());
   DBGPRINTF("CTR_DRBG_reseed_with_df Step 2 Done\n");
   
   // 3. (Key, V) = CTR_DRBG_Update (seed_material, Key, V)
   CTR_DRBG_update(seed_material, m_K, m_V);
   DBGPRINTF("CTR_DRBG_reseed_with_df Step 3 Done\n");

   // 5. reseed_counter = 1
   m_reseed_counter = 1;

   // 6. Return (V, Key, reseed_counter)
   DBGPRINTF("CTR_DRBG_reseed_with_df Steps 5 & 6 Done");
   DBGPRINTF("\nInstantiate no DF FINAL VARIABLES\n");
   DBGOUT << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
   DBGPRINTF("m_K Size: %zu\n", m_K.size());
   DBGOUT << "m_V: " << hex_encode(m_V.data(), m_V.size(), false) << std::endl;
   DBGPRINTF("m_V Size: %zu\n", m_V.size());
   DBGPRINTF("m_reseed_counter: %zu\n", m_reseed_counter);
   DBGPRINTF("\nYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY\n");

}


/*
 * CTR_DRBG Generation
 * AKA: generate, CTR_DRBG_Generate_algorithm with NO DF / CTR_DRBG_Generate Process with NO DF
 * See NIST SP800-90A Rev 1 section 10.2.1.5.1
 */
void CTR_DRBG::CTR_DRBG_generate_no_df(uint8_t output[], size_t requested_number_of_bits,
                              const uint8_t additional_input[],
                              const size_t additional_input_len,
                              const bool prediction_resistance,
                              const uint8_t EntropyInputPR[],
                              const size_t EntropyInputPR_len){
   DBGPRINTF("\n**********************************************************\n");
   DBGPRINTF("CTR_DRBG_GENERATE_NO_DF FUNCTION\n");
   secure_vector<uint8_t> sec_additional_input = secure_vector<uint8_t>(&additional_input[0], &additional_input[additional_input_len]);
   //const size_t blocklen = m_block_size;
   const size_t keylen = m_ctr->maximum_keylength();
   const size_t seedlen = ctr_drbg_seedlen(m_ctr->maximum_keylength())/8;
   DBGPRINTF("keylen: %zu\n", keylen);
   DBGPRINTF("seedlen: %zu\n", seedlen);

   if ( requested_number_of_bits > m_max_number_of_bytes_per_request*8){
      throw Invalid_Argument("CTR_DRBG_generate error! Too many bits requested");
   }

   // SP800-90A Rev 1 permits up to seedlen for max_additional_input_length.
   if (additional_input_len > ctr_drbg_seedlen(m_ctr->maximum_keylength())){
      throw Invalid_Argument("additional_input is too large ( > seedlen)");
   }

   // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required
   if (m_reseed_counter > m_reseed_interval || prediction_resistance) {
      DBGPRINTF("Reseed Required\n");
      if (EntropyInputPR_len != 0){
         CTR_DRBG_reseed_no_df(additional_input, additional_input_len, EntropyInputPR, EntropyInputPR_len);
      }else{
         CTR_DRBG_reseed_no_df(additional_input, additional_input_len);
      }
   }
   DBGPRINTF("\nCTR_DRBG_generate_no_df Step 1 Done\n");

   // 2. If (additional_input ≠ Null), then
   if (additional_input_len != 0 && !prediction_resistance){
      // 2.1 temp = len (additional_input)
      size_t temp = additional_input_len;
      DBGPRINTF("CTR_DRBG_generate_no_df Step 2.1 Done\n");
      // 2.2 If (temp < seedlen), then additional_input = additional_input || 0^seedlen - temp
      if (temp < seedlen){
         sec_additional_input.resize(seedlen, 0);
      }
      DBGPRINTF("CTR_DRBG_generate_no_df Step 2.2 Done\n");
      // 2.3 (Key, V) = CTR_DRBG_Update (additional_input, Key, V)
      CTR_DRBG_update(sec_additional_input, m_K, m_V);
      DBGPRINTF("CTR_DRBG_generate_no_df Step 2.3 Done\n");
   }// Else additional_input = 0^seedlen
   else{
      sec_additional_input.clear();
      sec_additional_input.resize(seedlen, 0);
      DBGOUT << std::endl << "AddInput: " << hex_encode(sec_additional_input.data(), sec_additional_input.size(), false) << std::endl;
   }
   DBGPRINTF("CTR_DRBG_generate_no_df Step 2 Done\n");

   // 3. temp = Null
   secure_vector<uint8_t> temp;
   secure_vector<uint8_t> inc;
   BigInt V_bi = BigInt::decode(m_V);
   DBGOUT << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
   DBGOUT << "m_V: " << hex_encode(m_V.data(), m_V.size(), false) << std::endl;
   DBGOUT << "V_bi: " << V_bi << std::endl;
   DBGPRINTF("temp Size: %zu\n", temp.size());
   DBGPRINTF("requested_number_of_bytes: %zu\n", requested_number_of_bits/8);
   DBGPRINTF("CTR_DRBG_generate_no_df Step 3 Done\n");

   // 4. While (len (temp) < requested_number_of_bits) do
   while (temp.size() < requested_number_of_bits/8){
      // 4.1 If ctr_len < blocklen
      if (m_ctr_size < m_block_size){
         // 4.1.1 inc = (rightmost (V, ctr_len) + 1) mod 2^ctr_len
         // Rightmost ctr_len bytes from V
         secure_vector<uint8_t> V_rightmost(m_V.end() - m_ctr_size, m_V.end());
         // Convert to BigInt for mathematical operations
         BigInt V_rightmost_bi = BigInt::decode(V_rightmost);

         // Increment by 1 and take modulus
         V_rightmost_bi = (V_rightmost_bi + 1) % BigInt::power_of_2(m_ctr_size * 8);

         // Convert the result back into byte vector
         std::vector<uint8_t> aux = BigInt::encode(V_rightmost_bi);
         // Copy the contents of the temporary vector into inc
         inc.assign(aux.begin(), aux.end());
         // Ensure inc is of size ctr_len (BigInt::encode can omit leading zeros)
         inc.resize(m_ctr_size, 0);
         //inc = BigInt::encode(V_rightmost_bi);

         // Ensure inc is of size ctr_len (BigInt::encode can omit leading zeros)
         inc.resize(m_ctr_size, 0);

         // 4.1.2 V = leftmost (V, blocklen-ctr_len) || inc
         // Create a new vector containing the leftmost (blocklen-ctr_len) bytes of V
         secure_vector<uint8_t> V_leftmost(m_V.begin(), m_V.begin() + ( m_block_size - m_ctr_size));

         // Append inc to V_leftmost
         V_leftmost.insert(V_leftmost.end(), inc.begin(), inc.end());
         m_V.clear();
         m_V.insert(m_V.end(), V_leftmost.begin(), V_leftmost.end());
         

      }// Else V = (V+1) mod 2blocklen
      else {
         // Just add 1 to V and then mod by 2^blocklen
         //DBGOUT << "\nV_bi Before: " << V_bi << std::endl;
         V_bi = (V_bi + 1) % BigInt::power_of_2(m_block_size*8);
         //DBGOUT << "V_bi After: " << V_bi << std::endl;
         std::vector<uint8_t> V_vec = BigInt::encode(V_bi);
         m_V.clear();
         m_V.insert(m_V.end(), V_vec.begin(), V_vec.end());
         //DBGOUT << "V: " << hex_encode(V.data(), V.size(), false) << std::endl;
      }

      //m_V = BigInt::encode(V_bi);

      // 4.2 output_block = Block_Encrypt (Key, V)
      auto cipher = Botan::BlockCipher::create("AES-" + std::to_string(keylen*8));
      cipher->set_key(m_K);
      //DBGOUT << std::endl << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
      secure_vector<uint8_t> output_block = m_V;
      output_block.insert(output_block.begin(), m_block_size - m_V.size(), 0);
      //DBGOUT << std::endl << "output_block = m_V: " << hex_encode(output_block.data(), output_block.size(), false) << std::endl;
      cipher->encrypt(output_block);
      //DBGOUT << std::endl << "output_block ciphered: " << hex_encode(output_block.data(), output_block.size(), false) << std::endl;
      // 4.3 temp = temp || output_block
      temp.insert(temp.end(), output_block.begin(), output_block.end());
      cipher->clear();
      //DBGOUT << std::endl << "temp: " << hex_encode(temp.data(), temp.size(), false) << std::endl;
   }
   DBGPRINTF("CTR_DRBG_generate_no_df Step 4 Done\n");

   // 5. returned_bits = leftmost (temp, requested_number_of_bits)
   copy_mem(output, temp.data(), requested_number_of_bits/8);
   secure_vector<uint8_t> sec_output(output, output + requested_number_of_bits/8);
   DBGOUT << std::endl << "output: " << hex_encode(sec_output.data(), sec_output.size(), false) << std::endl;
   DBGPRINTF("CTR_DRBG_generate_no_df Step 5 Done\n");

   // 6.	 (Key, V) = CTR_DRBG_Update (additional_input, Key, V)
   CTR_DRBG_update(sec_additional_input, m_K, m_V);
   DBGPRINTF("CTR_DRBG_generate_no_df Step 6 Done\n");

   // 7. reseed_counter += 1
   m_reseed_counter += 1;
   //DBGPRINTF("\nm_reseed_counter: %zu\n", m_reseed_counter);
   //DBGPRINTF("CTR_DRBG_update Step 7 Done\n");

   // 8. Return (SUCCESS, returned_bits, Key, V, reseed_counter)
   DBGPRINTF("CTR_DRBG_generate_no_df Steps 7 & 8 Done");
   DBGPRINTF("\nInstantiate no DF FINAL VARIABLES\n");
   DBGOUT << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
   DBGPRINTF("m_K Size: %zu\n", m_K.size());
   DBGOUT << "m_V: " << hex_encode(m_V.data(), m_V.size(), false) << std::endl;
   DBGPRINTF("m_V Size: %zu\n", m_V.size());
   DBGPRINTF("m_reseed_counter: %zu\n", m_reseed_counter);

   DBGPRINTF("\n**********************************************************\n");
}


/*
 * CTR_DRBG Generation
 * AKA: generate, CTR_DRBG_Generate_algorithm with DF / CTR_DRBG_Generate Process with DF
 * See NIST SP800-90A Rev 1 section 10.2.1.5.2
 */
void CTR_DRBG::CTR_DRBG_generate_with_df(uint8_t output[], size_t requested_number_of_bits,
                              const uint8_t additional_input[],
                              const size_t additional_input_len,
                              const bool prediction_resistance,
                              const uint8_t EntropyInputPR[],
                              const size_t EntropyInputPR_len){

   DBGPRINTF("\n8888888888888888888888888888888888888888888888888888888888\n");
   DBGPRINTF("CTR_DRBG_GENERATE_WITH_DF FUNCTION\n");

   secure_vector<uint8_t> sec_additional_input = secure_vector<uint8_t>(&additional_input[0], &additional_input[additional_input_len]);
   //const size_t blocklen = m_block_size;
   const size_t keylen = m_ctr->maximum_keylength();
   const size_t seedlen = ctr_drbg_seedlen(m_ctr->maximum_keylength());
   DBGPRINTF("keylen: %zu\n", keylen);
   DBGPRINTF("seedlen: %zu\n", seedlen);

   if ( requested_number_of_bits > m_max_number_of_bytes_per_request*8){
      throw Invalid_Argument("CTR_DRBG_generate error! Too many bits requested");
   }

   // SP800-90A Rev 1 permits up to seedlen for max_additional_input_length.
   if (additional_input_len > ctr_drbg_seedlen(m_ctr->maximum_keylength())){
      throw Invalid_Argument("additional_input is too large ( > seedlen)");
   }

   // 1. If reseed_counter > reseed_interval, then return an indication that a reseed is required
   if (m_reseed_counter > m_reseed_interval || prediction_resistance) {
      DBGPRINTF("Reseed Required\n");
      if (EntropyInputPR_len != 0){
         CTR_DRBG_reseed_with_df(additional_input, additional_input_len, EntropyInputPR, EntropyInputPR_len);
      }else{
         CTR_DRBG_reseed_with_df(additional_input, additional_input_len);
      }
   }
   DBGPRINTF("CTR_DRBG_generate_with_df Step 1 Done\n");

   // 2. If (additional_input ≠ Null), then
   if (additional_input_len != 0 && !prediction_resistance){
      // 2.1 additional_input = block_cipher_df (additional_input, seedlen)
      sec_additional_input = block_cipher_df(sec_additional_input, seedlen);
      
      DBGPRINTF("CTR_DRBG_generate_with_df Step 2.1 Done\n");
      // 2.2 (Key, V) = CTR_DRBG_Update (additional_input, Key, V).
      CTR_DRBG_update(sec_additional_input, m_K, m_V);
      DBGPRINTF("CTR_DRBG_generate_with_df Step 2.2 Done\n");
   }// Else additional_input = 0^seedlen
   else{
      sec_additional_input.clear();
      sec_additional_input.resize(seedlen, 0);
      DBGOUT << std::endl << "AddInput: " << hex_encode(sec_additional_input.data(), sec_additional_input.size(), false) << std::endl;
   }
   DBGPRINTF("CTR_DRBG_generate_with_df Step 2 Done\n");

   // 3. temp = Null
   secure_vector<uint8_t> temp;
   secure_vector<uint8_t> inc;
   BigInt V_bi = BigInt::decode(m_V);
   DBGOUT << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
   DBGOUT << "m_V: " << hex_encode(m_V.data(), m_V.size(), false) << std::endl;
   DBGOUT << "V_bi: " << V_bi << std::endl;
   DBGPRINTF("temp Size: %zu\n", temp.size());
   DBGPRINTF("requested_number_of_bytes: %zu\n", requested_number_of_bits/8);
   DBGPRINTF("CTR_DRBG_generate_with_df Step 3 Done\n");
   

   // 4. While (len (temp) < requested_number_of_bits) do
   while (temp.size() < requested_number_of_bits/8){
      // 4.1 If ctr_len < blocklen
      if (m_ctr_size < m_block_size){
         // 4.1.1 inc = (rightmost (V, ctr_len) + 1) mod 2^ctr_len
         // Rightmost ctr_len bytes from V
         secure_vector<uint8_t> V_rightmost(m_V.end() - m_ctr_size, m_V.end());
         // Convert to BigInt for mathematical operations
         BigInt V_rightmost_bi = BigInt::decode(V_rightmost);

         // Increment by 1 and take modulus
         V_rightmost_bi = (V_rightmost_bi + 1) % BigInt::power_of_2(m_ctr_size * 8);

         // Convert the result back into byte vector
         std::vector<uint8_t> aux = BigInt::encode(V_rightmost_bi);
         // Copy the contents of the temporary vector into inc
         inc.assign(aux.begin(), aux.end());
         // Ensure inc is of size ctr_len (BigInt::encode can omit leading zeros)
         inc.resize(m_ctr_size, 0);
         //inc = BigInt::encode(V_rightmost_bi);

         // Ensure inc is of size ctr_len (BigInt::encode can omit leading zeros)
         inc.resize(m_ctr_size, 0);

         // 4.1.2 V = leftmost (V, blocklen-ctr_len) || inc
         // Create a new vector containing the leftmost (blocklen-ctr_len) bytes of V
         secure_vector<uint8_t> V_leftmost(m_V.begin(), m_V.begin() + ( m_block_size - m_ctr_size));

         // Append inc to V_leftmost
         V_leftmost.insert(V_leftmost.end(), inc.begin(), inc.end());
         m_V.clear();
         m_V.insert(m_V.end(), V_leftmost.begin(), V_leftmost.end());
         

      }// Else V = (V+1) mod 2blocklen
      else {
         // Just add 1 to V and then mod by 2^blocklen
         //DBGOUT << "\nV_bi Before: " << V_bi << std::endl;
         V_bi = (V_bi + 1) % BigInt::power_of_2(m_block_size*8);
         //DBGOUT << "V_bi After: " << V_bi << std::endl;
         std::vector<uint8_t> V_vec = BigInt::encode(V_bi);
         m_V.clear();
         m_V.insert(m_V.end(), V_vec.begin(), V_vec.end());
         //DBGOUT << "V: " << hex_encode(V.data(), V.size(), false) << std::endl;
      }

      //m_V = BigInt::encode(V_bi);

      // 4.2 output_block = Block_Encrypt (Key, V)
      auto cipher = Botan::BlockCipher::create("AES-" + std::to_string(keylen*8));
      cipher->set_key(m_K);
      //DBGOUT << std::endl << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
      secure_vector<uint8_t> output_block = m_V;
      output_block.insert(output_block.begin(), m_block_size - m_V.size(), 0);
      //DBGOUT << std::endl << "output_block = m_V: " << hex_encode(output_block.data(), output_block.size(), false) << std::endl;
      cipher->encrypt(output_block);
      //DBGOUT << std::endl << "output_block ciphered: " << hex_encode(output_block.data(), output_block.size(), false) << std::endl;
      // 4.3 temp = temp || output_block
      temp.insert(temp.end(), output_block.begin(), output_block.end());
      cipher->clear();
      //DBGOUT << std::endl << "temp: " << hex_encode(temp.data(), temp.size(), false) << std::endl;
   }
   DBGPRINTF("CTR_DRBG_generate_with_df Step 4 Done\n");

   // 5. returned_bits = leftmost (temp, requested_number_of_bits)
   copy_mem(output, temp.data(), requested_number_of_bits/8);
   secure_vector<uint8_t> sec_output(output, output + requested_number_of_bits/8);
   DBGOUT << std::endl << "output: " << hex_encode(sec_output.data(), sec_output.size(), false) << std::endl;
   DBGPRINTF("CTR_DRBG_generate_no_df Step 5 Done\n");

   // 6.	 (Key, V) = CTR_DRBG_Update (additional_input, Key, V)
   CTR_DRBG_update(sec_additional_input, m_K, m_V);
   DBGPRINTF("CTR_DRBG_generate_with_df Step 6 Done\n");

   // 7. reseed_counter += 1
   m_reseed_counter += 1;

   // 8. Return (SUCCESS, returned_bits, Key, V, reseed_counter)
   DBGPRINTF("CTR_DRBG_generate_with_df Steps 7 & 8 Done");
   DBGPRINTF("\nInstantiate no DF FINAL VARIABLES\n");
   DBGOUT << "m_K: " << hex_encode(m_K.data(), m_K.size(), false) << std::endl;
   DBGPRINTF("m_K Size: %zu\n", m_K.size());
   DBGOUT << "m_V: " << hex_encode(m_V.data(), m_V.size(), false) << std::endl;
   DBGPRINTF("m_V Size: %zu\n", m_V.size());
   DBGPRINTF("m_reseed_counter: %zu\n", m_reseed_counter);

   DBGPRINTF("\n8888888888888888888888888888888888888888888888888888888888\n");
}

void CTR_DRBG::fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> input) {
    if (!(output.size() && input.size()))
        return;

    // Put input
    CTR_DRBG_reseed_no_df(NULL, 0, input.data(), input.size_bytes());
    // Get output
    randomize(output.data(), output.size_bytes());
}

}
