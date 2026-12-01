#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "globals/assert.h"
#include "globals/global_defs.h"
#include "globals/global_types.h"
#include "globals/global_vars.h"
#include "core.param.h"
#include "memory/memory.h"
#include "memory/memory.param.h"
#include "prefetcher/pref.param.h"
#include "prefetcher/pref_common.h"
#include "prefetcher/pref_line_address.h"
#include "prefetcher/pref_coverage_ip.h"
#include "dcache_stage.h"

#define L1_STRIDE_ENTRIES 256
#define L1_SMS_AGT_ENTRIES 64
#define L1_SMS_PHT_ENTRIES 512
static uint8_t l1_stride[L1_STRIDE_ENTRIES][15];
static uint8_t l1_sms_agt[L1_SMS_AGT_ENTRIES][8];
static uint8_t l1_sms_pht[L1_SMS_PHT_ENTRIES][6];
static HWP_Info* coverage_hwp_info;

static uint64_t coverage_get_bits(const uint8_t* data, uns offset, uns width) {
  uint64_t value = 0;
  for (uns bit = 0; bit < width; bit++) {
    if (data[(offset + bit) >> 3] & (uint8_t)(1U << ((offset + bit) & 7)))
      value |= UINT64_C(1) << bit;
  }
  return value;
}

static void coverage_set_bits(uint8_t* data, uns offset, uns width, uint64_t value) {
  for (uns bit = 0; bit < width; bit++) {
    uint8_t mask = (uint8_t)(1U << ((offset + bit) & 7));
    if (value & (UINT64_C(1) << bit))
      data[(offset + bit) >> 3] |= mask;
    else
      data[(offset + bit) >> 3] &= (uint8_t)~mask;
  }
}

static uint64_t coverage_hash(uint64_t value) {
  value ^= value >> 30;
  value *= UINT64_C(0xbf58476d1ce4e5b9);
  value ^= value >> 27;
  value *= UINT64_C(0x94d049bb133111eb);
  return value ^ (value >> 31);
}

static uint16_t coverage_pc_tag(Addr pc) {
  return (uint16_t)(coverage_hash(pc) & 0xffff);
}

static uint64_t coverage_line_key(Addr address, uns line_shift) {
  return address >> line_shift;
}

static int64_t coverage_signed_delta(const uint8_t* data, uns offset) {
  int64_t delta = (int64_t)coverage_get_bits(data, offset, 14);
  if (delta & (INT64_C(1) << 13))
    delta -= INT64_C(1) << 14;
  return delta;
}

static Flag coverage_queue_line(uint64_t line_key) {
  uns8 proc_id = (uns8)pref_line_core(line_key, LOG2(DCACHE_LINE_SIZE));
  return line_key && pref_addto_dl0req_queue(proc_id, line_key, coverage_hwp_info->id);
}

static void coverage_stride_issue(uint64_t current, const uint8_t* entry, uns confidence) {
  int64_t stride = coverage_signed_delta(entry, 81);
  uns degree = (uns)coverage_get_bits(entry, 97, 2) + 1;
  uint64_t page_lines = 4096 / DCACHE_LINE_SIZE;
  uint64_t mask = pref_line_physical_mask(LOG2(DCACHE_LINE_SIZE));
  uint64_t current_physical = current & mask;
  uint64_t current_page = current_physical / page_lines;
  for (uns distance = 1; distance <= degree; distance++) {
    uint64_t candidate;
    if (!pref_line_add_offset(current, LOG2(DCACHE_LINE_SIZE), (int64_t)distance * stride, &candidate))
      continue;
    if (confidence < 2 && ((candidate & mask) / page_lines) != current_page)
      continue;
    coverage_queue_line(candidate);
  }
}

static uns coverage_stride_access(uint64_t line, Addr pc) {
  uns index = (uns)((pc >> 2) & 0xff);
  uint16_t tag = coverage_pc_tag(pc);
  uint8_t* entry = l1_stride[index];
  if (!coverage_get_bits(entry, 0, 1) || coverage_get_bits(entry, 1, 16) != tag) {
    memset(entry, 0, sizeof(l1_stride[0]));
    coverage_set_bits(entry, 0, 1, 1);
    coverage_set_bits(entry, 1, 16, tag);
    coverage_set_bits(entry, 17, 64, line);
    coverage_set_bits(entry, 95, 2, 0);
    coverage_set_bits(entry, 97, 2, 1);
    coverage_set_bits(entry, 99, 16, cycle_count & 0xffff);
    return 0;
  }

  uint64_t previous_line = coverage_get_bits(entry, 17, 64);
  uint64_t mask = pref_line_physical_mask(LOG2(DCACHE_LINE_SIZE));
  Flag same_core = pref_line_core(line, LOG2(DCACHE_LINE_SIZE)) ==
                   pref_line_core(previous_line, LOG2(DCACHE_LINE_SIZE));
  int64_t delta = same_core ? (int64_t)(line & mask) - (int64_t)(previous_line & mask) : 0;
  int64_t stride = coverage_signed_delta(entry, 81);
  uns confidence = same_core ? (uns)coverage_get_bits(entry, 95, 2) : 0;
  if (delta && delta >= -4096 && delta <= 4096) {
    if (delta == stride) {
      if (confidence < 3)
        confidence++;
    } else {
      stride = delta;
      confidence = 1;
    }
    coverage_set_bits(entry, 81, 14, (uint64_t)stride & 0x3fff);
    coverage_set_bits(entry, 97, 2, confidence >= 3 ? 3 : 1);
  }
  coverage_set_bits(entry, 95, 2, confidence);
  coverage_set_bits(entry, 17, 64, line);
  coverage_set_bits(entry, 99, 16, cycle_count & 0xffff);
  if (confidence)
    coverage_stride_issue(line, entry, confidence);
  return confidence;
}

static void coverage_sms_update(uint64_t line, Addr pc, Flag miss) {
  uint64_t region = line >> 4;
  uns offset = (uns)(line & 0xf);
  uint16_t pc_tag = coverage_pc_tag(pc);
  uns pht_index = (uns)(coverage_hash((uint64_t)pc ^ offset) & (L1_SMS_PHT_ENTRIES - 1));
  uns agt_index = (uns)(coverage_hash(region) & (L1_SMS_AGT_ENTRIES - 1));
  uint8_t* agt = l1_sms_agt[agt_index];
  uint64_t region_tag = coverage_hash(region) & 0x3fffff;
  Flag match = coverage_get_bits(agt, 0, 1) && coverage_get_bits(agt, 1, 22) == region_tag;
  uint16_t current_footprint = match ? (uint16_t)coverage_get_bits(agt, 48, 16) : 0;
  uint16_t anchor_pc_tag = match ? (uint16_t)coverage_get_bits(agt, 23, 16) : pc_tag;
  uns anchor_pht_index = match ? (uns)coverage_get_bits(agt, 39, 9) : pht_index;

  uint8_t* pht = l1_sms_pht[pht_index];
  if (!match && coverage_get_bits(agt, 0, 1)) {
    uns old_pht_index = (uns)coverage_get_bits(agt, 39, 9);
    uint16_t old_pc_tag = (uint16_t)coverage_get_bits(agt, 23, 16);
    uint16_t old_footprint = (uint16_t)coverage_get_bits(agt, 48, 16);
    uint8_t* old_pht = l1_sms_pht[old_pht_index];
    if (!coverage_get_bits(old_pht, 0, 1) || coverage_get_bits(old_pht, 1, 16) != old_pc_tag) {
      memset(old_pht, 0, 6);
      coverage_set_bits(old_pht, 0, 1, 1);
      coverage_set_bits(old_pht, 1, 16, old_pc_tag);
    }
    coverage_set_bits(old_pht, 17, 16, coverage_get_bits(old_pht, 17, 16) | old_footprint);
  }

  if (miss && coverage_get_bits(pht, 0, 1) && coverage_get_bits(pht, 1, 16) == pc_tag) {
    uint16_t learned = (uint16_t)coverage_get_bits(pht, 17, 16);
    uint16_t candidates = learned & (uint16_t)~current_footprint;
    for (uns bit = 0, issued = 0; bit < 16 && issued < 4; bit++) {
      if (!(candidates & (uint16_t)(1U << bit)) || bit == offset)
        continue;
      uint64_t candidate = (line & ~UINT64_C(0xf)) | bit;
      if (coverage_queue_line(candidate))
        issued++;
    }
  }

  current_footprint |= (uint16_t)(1U << offset);
  memset(agt, 0, 8);
  coverage_set_bits(agt, 0, 1, 1);
  coverage_set_bits(agt, 1, 22, region_tag);
  coverage_set_bits(agt, 23, 16, anchor_pc_tag);
  coverage_set_bits(agt, 39, 9, anchor_pht_index);
  coverage_set_bits(agt, 48, 16, current_footprint);

  if (!coverage_get_bits(pht, 0, 1) || coverage_get_bits(pht, 1, 16) != pc_tag) {
    memset(pht, 0, 6);
    coverage_set_bits(pht, 0, 1, 1);
    coverage_set_bits(pht, 1, 16, pc_tag);
  }
  coverage_set_bits(pht, 17, 16, coverage_get_bits(pht, 17, 16) | current_footprint);
}

static void coverage_access(Addr address, Addr pc, Flag miss) {
  uint64_t line = coverage_line_key(address, LOG2(DCACHE_LINE_SIZE));
  uns confidence = coverage_stride_access(line, pc);
  if (miss && !confidence) {
    uint64_t next_line;
    if (pref_line_add_offset(line, LOG2(DCACHE_LINE_SIZE), 1, &next_line))
      coverage_queue_line(next_line);
  }
  coverage_sms_update(line, pc, miss);
}

void pref_coverage_ip_init(HWP* hwp) {
  if (!PREF_COVERAGE_IP_ON || !pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_DCACHE))
    return;
  hwp->hwp_info->enabled = TRUE;
  coverage_hwp_info = hwp->hwp_info;
}

void pref_coverage_ip_dl0_miss(Addr line_addr, Addr loadPC) {
  coverage_access(line_addr, loadPC, TRUE);
}

void pref_coverage_ip_dl0_hit(Addr line_addr, Addr loadPC) {
  coverage_access(line_addr, loadPC, FALSE);
}

void pref_coverage_ip_dl0_pref_hit(Addr line_addr, Addr loadPC) {
  coverage_access(line_addr, loadPC, FALSE);
}

Flag pref_coverage_ip_dl0_cache_fill(Mem_Req* req) {
  return dcache_fill_line(req);
}

size_t pref_coverage_ip_table_bytes(void) {
  return sizeof(l1_stride) + sizeof(l1_sms_agt) + sizeof(l1_sms_pht);
}
