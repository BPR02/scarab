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
#include "prefetcher/pref_timely_ip.h"
#include "dcache_stage.h"

#define L1_STRIDE_ENTRIES 256
#define L1_SMS_AGT_ENTRIES 64
#define L1_SMS_PHT_ENTRIES 512
#define L1_PHYS_LINE_BITS 36
#define L1_LINE_MASK ((UINT64_C(1) << L1_PHYS_LINE_BITS) - 1)
#define L1_PROC_SHIFT L1_PHYS_LINE_BITS
#define L1_KEY_MASK ((UINT64_C(1) << 42) - 1)

static uint8_t l1_stride[L1_STRIDE_ENTRIES][12];
static uint8_t l1_sms_agt[L1_SMS_AGT_ENTRIES][8];
static uint8_t l1_sms_pht[L1_SMS_PHT_ENTRIES][6];
static HWP_Info* timely_hwp_info;

static uint64_t timely_get_bits(const uint8_t* data, uns offset, uns width) {
  uint64_t value = 0;
  for (uns bit = 0; bit < width; bit++) {
    if (data[(offset + bit) >> 3] & (uint8_t)(1U << ((offset + bit) & 7)))
      value |= UINT64_C(1) << bit;
  }
  return value;
}

static void timely_set_bits(uint8_t* data, uns offset, uns width, uint64_t value) {
  for (uns bit = 0; bit < width; bit++) {
    uint8_t mask = (uint8_t)(1U << ((offset + bit) & 7));
    if (value & (UINT64_C(1) << bit))
      data[(offset + bit) >> 3] |= mask;
    else
      data[(offset + bit) >> 3] &= (uint8_t)~mask;
  }
}

static uint64_t timely_hash(uint64_t value) {
  value ^= value >> 30;
  value *= UINT64_C(0xbf58476d1ce4e5b9);
  value ^= value >> 27;
  value *= UINT64_C(0x94d049bb133111eb);
  return value ^ (value >> 31);
}

static uint16_t timely_pc_tag(Addr pc) {
  return (uint16_t)(timely_hash(pc) & 0xffff);
}

static uint64_t timely_line_key(Addr address, uns line_shift) {
  uns proc_id = (uns)get_proc_id_from_cmp_addr(address);
  uint64_t physical_line = (address >> line_shift) & L1_LINE_MASK;
  return (((uint64_t)proc_id << L1_PROC_SHIFT) | physical_line) & L1_KEY_MASK;
}

static Addr timely_line_index(uint64_t key, uns line_shift) {
  Addr proc_id = (Addr)(key >> L1_PROC_SHIFT);
  Addr physical_line = key & L1_LINE_MASK;
  return (proc_id << (58 - line_shift)) | physical_line;
}

static int64_t timely_signed_delta(const uint8_t* data, uns offset) {
  int64_t delta = (int64_t)timely_get_bits(data, offset, 14);
  if (delta & (INT64_C(1) << 13))
    delta -= INT64_C(1) << 14;
  return delta;
}

static Flag timely_queue_line(uint64_t line_key) {
  Addr line_index = timely_line_index(line_key, LOG2(DCACHE_LINE_SIZE));
  uns8 proc_id = (uns8)(line_key >> L1_PROC_SHIFT);
  return line_index && pref_addto_dl0req_queue(proc_id, line_index, timely_hwp_info->id);
}

static void timely_stride_issue(uint64_t current, const uint8_t* entry, uns confidence) {
  int64_t stride = timely_signed_delta(entry, 59);
  uns degree = (uns)timely_get_bits(entry, 75, 2) + 1;
  uint64_t page_lines = 4096 / DCACHE_LINE_SIZE;
  uint64_t current_physical = current & L1_LINE_MASK;
  uint64_t current_page = current_physical / page_lines;
  for (uns distance = 1; distance <= degree; distance++) {
    int64_t candidate_signed = (int64_t)current + (int64_t)distance * stride;
    if (candidate_signed < 0 || (uint64_t)candidate_signed > L1_KEY_MASK)
      continue;
    uint64_t candidate = (uint64_t)candidate_signed;
    if (confidence < 2 && ((candidate & L1_LINE_MASK) / page_lines) != current_page)
      continue;
    timely_queue_line(candidate);
  }
}

static uns timely_stride_access(uint64_t line, Addr pc) {
  uns index = (uns)((pc >> 2) & 0xff);
  uint16_t tag = timely_pc_tag(pc);
  uint8_t* entry = l1_stride[index];
  if (!timely_get_bits(entry, 0, 1) || timely_get_bits(entry, 1, 16) != tag) {
    memset(entry, 0, 12);
    timely_set_bits(entry, 0, 1, 1);
    timely_set_bits(entry, 1, 16, tag);
    timely_set_bits(entry, 17, 42, line);
    timely_set_bits(entry, 73, 2, 0);
    timely_set_bits(entry, 75, 2, 1);
    timely_set_bits(entry, 77, 16, cycle_count & 0xffff);
    return 0;
  }

  uint64_t previous_line = timely_get_bits(entry, 17, 42);
  int64_t delta = (int64_t)line - (int64_t)previous_line;
  int64_t stride = timely_signed_delta(entry, 59);
  uns confidence = (uns)timely_get_bits(entry, 73, 2);
  if (delta && delta >= -4096 && delta <= 4096) {
    if (delta == stride) {
      if (confidence < 3)
        confidence++;
    } else {
      stride = delta;
      confidence = 1;
    }
    timely_set_bits(entry, 59, 14, (uint64_t)stride & 0x3fff);
    timely_set_bits(entry, 73, 2, confidence);
    timely_set_bits(entry, 75, 2, confidence >= 3 ? 3 : 1);
  }
  timely_set_bits(entry, 17, 42, line);
  timely_set_bits(entry, 77, 16, cycle_count & 0xffff);
  if (confidence)
    timely_stride_issue(line, entry, confidence);
  return confidence;
}

static void timely_sms_update(uint64_t line, Addr pc, Flag miss) {
  uint64_t region = line >> 4;
  uns offset = (uns)(line & 0xf);
  uint16_t pc_tag = timely_pc_tag(pc);
  uns pht_index = (uns)(timely_hash((uint64_t)pc ^ offset) & (L1_SMS_PHT_ENTRIES - 1));
  uns agt_index = (uns)(timely_hash(region) & (L1_SMS_AGT_ENTRIES - 1));
  uint8_t* agt = l1_sms_agt[agt_index];
  uint64_t region_tag = timely_hash(region) & 0x3fffff;
  Flag match = timely_get_bits(agt, 0, 1) && timely_get_bits(agt, 1, 22) == region_tag;
  uint16_t current_footprint = match ? (uint16_t)timely_get_bits(agt, 48, 16) : 0;
  uint16_t anchor_pc_tag = match ? (uint16_t)timely_get_bits(agt, 23, 16) : pc_tag;
  uns anchor_pht_index = match ? (uns)timely_get_bits(agt, 39, 9) : pht_index;

  uint8_t* pht = l1_sms_pht[pht_index];
  if (!match && timely_get_bits(agt, 0, 1)) {
    uns old_pht_index = (uns)timely_get_bits(agt, 39, 9);
    uint16_t old_pc_tag = (uint16_t)timely_get_bits(agt, 23, 16);
    uint16_t old_footprint = (uint16_t)timely_get_bits(agt, 48, 16);
    uint8_t* old_pht = l1_sms_pht[old_pht_index];
    if (!timely_get_bits(old_pht, 0, 1) || timely_get_bits(old_pht, 1, 16) != old_pc_tag) {
      memset(old_pht, 0, 6);
      timely_set_bits(old_pht, 0, 1, 1);
      timely_set_bits(old_pht, 1, 16, old_pc_tag);
    }
    timely_set_bits(old_pht, 17, 16, timely_get_bits(old_pht, 17, 16) | old_footprint);
  }

  if (miss && timely_get_bits(pht, 0, 1) && timely_get_bits(pht, 1, 16) == pc_tag) {
    uint16_t learned = (uint16_t)timely_get_bits(pht, 17, 16);
    uint16_t candidates = learned & (uint16_t)~current_footprint;
    for (uns bit = 0, issued = 0; bit < 16 && issued < 4; bit++) {
      if (!(candidates & (uint16_t)(1U << bit)) || bit == offset)
        continue;
      uint64_t candidate = (line & ~UINT64_C(0xf)) | bit;
      if (timely_queue_line(candidate))
        issued++;
    }
  }

  current_footprint |= (uint16_t)(1U << offset);
  memset(agt, 0, 8);
  timely_set_bits(agt, 0, 1, 1);
  timely_set_bits(agt, 1, 22, region_tag);
  timely_set_bits(agt, 23, 16, anchor_pc_tag);
  timely_set_bits(agt, 39, 9, anchor_pht_index);
  timely_set_bits(agt, 48, 16, current_footprint);

  if (!timely_get_bits(pht, 0, 1) || timely_get_bits(pht, 1, 16) != pc_tag) {
    memset(pht, 0, 6);
    timely_set_bits(pht, 0, 1, 1);
    timely_set_bits(pht, 1, 16, pc_tag);
  }
  timely_set_bits(pht, 17, 16, timely_get_bits(pht, 17, 16) | current_footprint);
}

static void timely_access(Addr address, Addr pc, Flag miss) {
  uint64_t line = timely_line_key(address, LOG2(DCACHE_LINE_SIZE));
  uns confidence = timely_stride_access(line, pc);
  if (miss && !confidence) {
    uint64_t next_line = line + 1;
    if (next_line <= L1_KEY_MASK)
      timely_queue_line(next_line);
  }
  timely_sms_update(line, pc, miss);
}

void pref_timely_ip_init(HWP* hwp) {
  if (!PREF_TIMELY_IP_ON || !pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_DCACHE))
    return;
  hwp->hwp_info->enabled = TRUE;
  timely_hwp_info = hwp->hwp_info;
}

void pref_timely_ip_dl0_miss(Addr line_addr, Addr loadPC) {
  timely_access(line_addr, loadPC, TRUE);
}

void pref_timely_ip_dl0_hit(Addr line_addr, Addr loadPC) {
  timely_access(line_addr, loadPC, FALSE);
}

void pref_timely_ip_dl0_pref_hit(Addr line_addr, Addr loadPC) {
  timely_access(line_addr, loadPC, FALSE);
}

Flag pref_timely_ip_dl0_cache_fill(Mem_Req* req) {
  return dcache_fill_line(req);
}

size_t pref_timely_ip_table_bytes(void) {
  return sizeof(l1_stride) + sizeof(l1_sms_agt) + sizeof(l1_sms_pht);
}
