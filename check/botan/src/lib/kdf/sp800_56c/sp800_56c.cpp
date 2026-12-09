/*
* KDF defined in NIST SP 800-56c
* (C) 2016 Kai Michaelis
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/sp800_56c.h>

#include <botan/internal/fmt.h>
#include <botan/internal/loadstor.h>
#include <botan/exceptn.h>

namespace Botan {

std::string SP800_56C::name() const {
   return fmt("SP800-56C({})", m_prf->name());
}

std::unique_ptr<KDF> SP800_56C::new_object() const {
   return std::make_unique<SP800_56C>(m_prf->new_object(), m_exp->new_object());
}

void SP800_56C::kdf(uint8_t key[],
                    size_t key_len,
                    const uint8_t secret[],
                    size_t secret_len,
                    const uint8_t salt[],
                    size_t salt_len,
                    const uint8_t label[],
                    size_t label_len) const {
   // Randomness Extraction
   secure_vector<uint8_t> k_dk;

   m_prf->set_key(salt, salt_len);
   m_prf->update(secret, secret_len);
   m_prf->final(k_dk);

   // Key Expansion
   m_exp->kdf(key, key_len, k_dk.data(), k_dk.size(), nullptr, 0, label, label_len);
   }

//Added for SP800 56C usage only.

std::string DO_NOT_USE_SP800_108_Feedback_FOR_SP800_56C::name() const
{
    return fmt("SP800-108-Feedback({})", m_prf->name());
}

std::unique_ptr<KDF> DO_NOT_USE_SP800_108_Feedback_FOR_SP800_56C::new_object() const
{
    return std::make_unique<DO_NOT_USE_SP800_108_Feedback_FOR_SP800_56C>(m_prf->new_object());
}

void DO_NOT_USE_SP800_108_Feedback_FOR_SP800_56C::kdf(uint8_t key[], size_t key_len,
                               const uint8_t secret[], size_t secret_len,
                               const uint8_t salt[], size_t salt_len,
                               const uint8_t label[], size_t label_len) const
   {
   const uint32_t length = static_cast<uint32_t>(key_len * 8);
   const std::size_t prf_len =  m_prf->output_length();
   const std::size_t iv_len = (salt_len >= prf_len ? prf_len : 0);
   const uint8_t delim = 0;

   uint8_t *p = key;
   uint32_t counter = 1;
   uint8_t be_len[4] = { 0 };
   secure_vector< uint8_t > prev(salt, salt + iv_len);
   secure_vector< uint8_t > ctx(salt + iv_len, salt + salt_len);

   store_be(length, be_len);
   m_prf->set_key(secret, secret_len);

   while(p < key + key_len && counter != 0)
      {
      const std::size_t to_copy = std::min< std::size_t >(key + key_len - p, prf_len);
      uint8_t be_cnt[4] = { 0 };

      store_be(counter, be_cnt);

      m_prf->update(prev);
      m_prf->update(be_cnt,4);
      m_prf->update(label,label_len);
      m_prf->update(delim);
      m_prf->update(ctx);
      m_prf->update(be_len,4);
      m_prf->final(prev);

      copy_mem(p, prev.data(), to_copy);
      p += to_copy;

      ++counter;

      if(counter == 0)
         throw Invalid_Argument("Can't process more than 4GB");
      }

   }
}  // namespace Botan


