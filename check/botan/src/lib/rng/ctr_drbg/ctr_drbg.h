/*
* CTR_DRBG (SP800-90A)
* (C) 2023 jtsec (equipo desarrollo Botan-CCN)
* Based on Hash_DRBG (C) 2021 dc_CiberSec
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#ifndef BOTAN_CTR_DRBG_H_
#define BOTAN_CTR_DRBG_H_

#include <botan/stateful_rng.h>
#include <botan/secmem.h>
#include <botan/stream_cipher.h> //antes era ctr.h

namespace Botan {

class Entropy_Sources;

/**
* CTR_DRBG from NIST SP800-90A
*/
class BOTAN_PUBLIC_API(3_CCN,0) CTR_DRBG final : public RandomNumberGenerator
   {
   public:


      explicit CTR_DRBG(std::unique_ptr<StreamCipher> ctr,
                        uint8_t personalization_string[] = {},
                        size_t personalization_string_len = 0,
                        size_t reseed_interval = BOTAN_RNG_DEFAULT_RESEED_INTERVAL,
                        size_t max_number_of_bytes_per_request = 64 * 1024);
                     
      explicit CTR_DRBG(std::string& ctr,
                        uint8_t personalization_string[] = {},
                        size_t personalization_string_len = 0,
                        size_t reseed_interval = BOTAN_RNG_DEFAULT_RESEED_INTERVAL,
                        size_t max_number_of_bytes_per_request = 64 * 1024);


      inline size_t security_level() const { return m_security_strength; }
      inline size_t max_number_of_bytes_per_request() const
         { return m_max_number_of_bytes_per_request; }

      // Botan::RandomNumberGenerator compatibility layer
      inline void randomize(uint8_t output[], size_t length) {
          CTR_DRBG_generate_no_df(output, length);
      }
      inline bool accepts_input() const override { return false; }
      inline std::string name() const override {
          return "CTR_DRBG(" + m_ctr->name() + ")";
      }
      inline void clear() override { /* not possible */ }
      inline bool is_seeded() const override { return true; }
      void fill_bytes_with_input(std::span<uint8_t> output, std::span<const uint8_t> input) override;



      void CTR_DRBG_instantiate(secure_vector<uint8_t> entropy_input,
                                 secure_vector<uint8_t> personalization_string,
                                 secure_vector<uint8_t> nonce,
                                 bool df);

      void CTR_DRBG_update(secure_vector<uint8_t> provided_data,
                           secure_vector<uint8_t> key,
                           secure_vector<uint8_t> V);

      // Do not use! For testing and internal usage only
      void CTR_DRBG_reseed_no_df(const uint8_t additional_input[] = {},
                           const size_t additional_input_len = 0,
                           const uint8_t entropy_input[] = {},
                           const size_t entropy_input_len = 0);
                           
      // Do not use! For testing and internal usage only
      void CTR_DRBG_reseed_with_df(const uint8_t additional_input[] = {},
                           const size_t additional_input_len = 0,
                           const uint8_t entropy_input[] = {},
                           const size_t entropy_input_len = 0);

      void CTR_DRBG_generate_no_df(uint8_t output[], size_t requested_number_of_bits,
                              const uint8_t additional_input[] = {},
                              const size_t additional_input_len = 0,
                              const bool prediction_resistance = true,
                              const uint8_t EntropyInputPR[] = {},
                              const size_t EntropyInputPR_len = 0);

      void CTR_DRBG_generate_with_df(uint8_t output[], size_t requested_number_of_bits,
                              const uint8_t additional_input[] = {},
                              const size_t additional_input_len = 0,
                              const bool prediction_resistance = true,
                              const uint8_t EntropyInputPR[] = {},
                              const size_t EntropyInputPR_len = 0);


   private:
      secure_vector<uint8_t> block_cipher_df(secure_vector<uint8_t> input_string, uint32_t no_of_bits_to_return);
      secure_vector<uint8_t> BCC(secure_vector<uint8_t> key, secure_vector<uint8_t> data);
      secure_vector<uint8_t> get_entropy_input (size_t bytes_of_entropy);

      std::unique_ptr<StreamCipher> m_ctr;
      secure_vector<uint8_t> m_V;
      secure_vector<uint8_t> m_C;
      secure_vector<uint8_t> m_K;
      secure_vector<uint8_t> m_personalization_string;
      const size_t m_block_size = 16;
      const size_t m_ctr_size = 16;
      const size_t m_reseed_interval;
      const size_t m_max_number_of_bytes_per_request;
      const size_t m_security_strength;
      size_t m_reseed_counter;
   };

}

#endif
