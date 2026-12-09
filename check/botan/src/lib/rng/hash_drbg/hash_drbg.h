/*
* Hash_DRBG (SP800-90A Rev 1)
* (C) 2021 dC_CiberSec (equipo desarollo Botan-CCN) <botan-ccn@dccibersec.com>
* Based on HMAC_DRBG (C) 2014,2015,2016 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_HMAC_HASH_H_
#define BOTAN_HMAC_HASH_H_

#include <botan/stateful_rng.h>
#include <botan/secmem.h>
#include <botan/hash.h>


namespace Botan {

class Entropy_Sources;

/**
* Hash_DRBG from NIST SP800-90A Rev 1
*/
class BOTAN_PUBLIC_API(3_CCN,0) Hash_DRBG final : public RandomNumberGenerator
   {
   public:


      explicit Hash_DRBG(std::unique_ptr<HashFunction> hash,
                         std::span<uint8_t> personalization_string = {},
                         size_t reseed_interval = BOTAN_RNG_DEFAULT_RESEED_INTERVAL,
                         size_t max_number_of_bytes_per_request = 64 * 1024);

      explicit Hash_DRBG(const std::string& hash,
                         std::span<uint8_t> personalization_string = {},
                         size_t reseed_interval = BOTAN_RNG_DEFAULT_RESEED_INTERVAL,
                         size_t max_number_of_bytes_per_request = 64 * 1024);

      size_t security_level() const;

      size_t max_number_of_bytes_per_request() const
         { return m_max_number_of_bytes_per_request; }

      // Botan::RandomNumberGenerator compatibility layer
      //void randomize(uint8_t output[], size_t length);
      bool accepts_input() const override { return false; }
      std::string name() const override;
      void clear() override { /* not possible */ }
      bool is_seeded() const override { return true; }

      void Hash_DRBG_instantiate(secure_vector<uint8_t> entropy_input,
                                 secure_vector<uint8_t> personalization_string,
                                 secure_vector<uint8_t> nonce);

      void Hash_DRBG_generate(std::span<uint8_t> output, size_t requested_number_of_bits,
                              std::span<const uint8_t> additional_input = {},
                              const bool prediction_resistance = true,
                              std::span<const uint8_t> EntropyInputPR = {});

      // Do not use! For testing and internal usage only.
      void Hash_DRBG_reseed(std::span<const uint8_t> additional_input = {},
                            std::span<const uint8_t> entropy_input = {});

   private:
      void update(const uint8_t input[], size_t input_len);

      void clear_state();

      secure_vector<uint8_t> hashgen(size_t requested_no_of_bits);

      secure_vector<uint8_t> hash_df (secure_vector<uint8_t> input_string, uint32_t no_of_bits_to_return);

      secure_vector<uint8_t> get_entropy_input (size_t bytes_of_entropy);

      void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> input) override final;

      std::unique_ptr<HashFunction> m_hash;
      secure_vector<uint8_t> m_V;
      secure_vector<uint8_t> m_C;
      secure_vector<uint8_t> m_personalization_string;
      const size_t m_reseed_interval;
      size_t m_max_number_of_bytes_per_request;
      size_t m_security_strength;
      size_t m_reseed_counter;
   };

}

#endif
