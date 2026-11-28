#ifndef PREF_LINE_ADDRESS_H
#define PREF_LINE_ADDRESS_H

#include <stdint.h>

/* Scarab reserves address bits 63:58 for the core ID. */
static inline uint64_t pref_line_physical_mask(unsigned line_shift) {
  return (UINT64_C(1) << (58 - line_shift)) - 1;
}

static inline uint64_t pref_line_core(uint64_t line, unsigned line_shift) {
  return line >> (58 - line_shift);
}

static inline int pref_line_add_offset(uint64_t line, unsigned line_shift, int64_t offset, uint64_t* result) {
  uint64_t mask = pref_line_physical_mask(line_shift);
  uint64_t physical = line & mask;
  uint64_t magnitude = offset < 0 ? (uint64_t)(-(offset + 1)) + 1 : (uint64_t)offset;
  if ((offset < 0 && magnitude > physical) || (offset >= 0 && magnitude > mask - physical))
    return 0;
  *result = (line & ~mask) | (offset < 0 ? physical - magnitude : physical + magnitude);
  return 1;
}

#endif
