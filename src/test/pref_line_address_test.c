#include <assert.h>
#include <stdint.h>

#include "../prefetcher/pref_line_address.h"

int main(void) {
  const unsigned shift = 6;
  const uint64_t mask = pref_line_physical_mask(shift);
  const uint64_t core_one = UINT64_C(1) << (58 - shift);
  uint64_t result;

  /* The original crash crossed bit 36 while processing a core-0 address. */
  uint64_t line = (UINT64_C(1) << 36) - 115;
  assert(pref_line_add_offset(line, shift, 118, &result));
  assert(result == (UINT64_C(1) << 36) + 3);
  assert(pref_line_core(result, shift) == 0);

  assert(!pref_line_add_offset(mask, shift, 1, &result));
  assert(!pref_line_add_offset(core_one, shift, -1, &result));
  assert(!pref_line_add_offset(core_one, shift, INT64_MIN, &result));
  assert(pref_line_add_offset(core_one + mask, shift, -1, &result));
  assert(result == core_one + mask - 1);
  assert(pref_line_core(result, shift) == 1);
  return 0;
}
