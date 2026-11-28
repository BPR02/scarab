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
#include "prefetcher/pref_mlc_hybrid.h"

#define HYBRID_KEY_BITS 64
#define HYBRID_DELINQ_SIZE 12
#define HYBRID_DELINQ_LRU 87
#define HYBRID_MARKOV_SIZE 11
#define HYBRID_MARKOV_CONF 80
#define HYBRID_MARKOV_LRU 82
#define HYBRID_BOP_RR_ENTRIES 256
#define HYBRID_BOP_OFFSETS 46
#define HYBRID_DELINQ_SETS 64
#define HYBRID_DELINQ_WAYS 4
#define HYBRID_MARKOV_SETS 4096
#define HYBRID_MARKOV_WAYS 4
#define HYBRID_PPF_TRACK_ENTRIES 4096
#define HYBRID_SMS_AGT_ENTRIES 256
#define HYBRID_SMS_PHT_ENTRIES 4096

static uint8_t mlc_bop_rr[HYBRID_BOP_RR_ENTRIES][3];
static uint8_t mlc_bop_scores[HYBRID_BOP_OFFSETS][2] = {
    {1, 0},    {2, 0},    {3, 0},    {4, 0},    {5, 0},    {6, 0},    {8, 0},    {9, 0},    {10, 0},   {12, 0},
    {15, 0},   {16, 0},   {18, 0},   {20, 0},   {24, 0},   {25, 0},   {27, 0},   {30, 0},   {32, 0},   {36, 0},
    {40, 0},   {45, 0},   {48, 0},   {50, 0},   {54, 0},   {60, 0},   {64, 0},   {0xff, 0}, {0xfe, 0}, {0xfd, 0},
    {0xfc, 0}, {0xfb, 0}, {0xfa, 0}, {0xf8, 0}, {0xf7, 0}, {0xf6, 0}, {0xf4, 0}, {0xf1, 0}, {0xf0, 0}, {0xee, 0},
    {0xec, 0}, {0xe8, 0}, {0xe7, 0}, {0xe5, 0}, {0xe2, 0}, {0xe0, 0}};
static uint8_t mlc_bop_state[3];
static uint8_t mlc_delinq_pc[HYBRID_DELINQ_SETS * HYBRID_DELINQ_WAYS][HYBRID_DELINQ_SIZE];
static uint8_t mlc_markov[HYBRID_MARKOV_SETS * HYBRID_MARKOV_WAYS][HYBRID_MARKOV_SIZE];
static uint8_t mlc_ppf_weights[4][1024];
static uint8_t mlc_ppf_trk[HYBRID_PPF_TRACK_ENTRIES][5];
static uint8_t mlc_sms_agt[HYBRID_SMS_AGT_ENTRIES][10];
static uint8_t mlc_sms_pht[HYBRID_SMS_PHT_ENTRIES][6];
static HWP_Info* hybrid_hwp_info;

static void hybrid_speculative_issue(uint64_t candidate_line, Addr pc, int8_t offset, uns8 proc_id);
static void hybrid_issue_raw(uint64_t candidate_line, uns8 proc_id);

static uint64_t hybrid_get_bits(const uint8_t* data, uns offset, uns width) {
  uint64_t value = 0;
  for (uns bit = 0; bit < width; bit++) {
    if (data[(offset + bit) >> 3] & (uint8_t)(1U << ((offset + bit) & 7)))
      value |= UINT64_C(1) << bit;
  }
  return value;
}

static void hybrid_set_bits(uint8_t* data, uns offset, uns width, uint64_t value) {
  for (uns bit = 0; bit < width; bit++) {
    uint8_t mask = (uint8_t)(1U << ((offset + bit) & 7));
    if (value & (UINT64_C(1) << bit))
      data[(offset + bit) >> 3] |= mask;
    else
      data[(offset + bit) >> 3] &= (uint8_t)~mask;
  }
}

static uint64_t hybrid_hash(uint64_t value) {
  value ^= value >> 30;
  value *= UINT64_C(0xbf58476d1ce4e5b9);
  value ^= value >> 27;
  value *= UINT64_C(0x94d049bb133111eb);
  return value ^ (value >> 31);
}

static uint64_t hybrid_line_key(Addr address) {
  return address >> LOG2(MLC_LINE_SIZE);
}

static Addr hybrid_line_address(uint64_t key) {
  return key << LOG2(MLC_LINE_SIZE);
}

static Addr hybrid_queue_line_index(uint64_t key) {
  return hybrid_line_address(key) >> LOG2(DCACHE_LINE_SIZE);
}

static int hybrid_bop_offset(uns index) {
  uint8_t code = (uint8_t)hybrid_get_bits(mlc_bop_scores[index], 0, 8);
  return (code & 0x80) ? (int)code - 256 : code;
}

static uint8_t hybrid_score(uns index) {
  return (uint8_t)hybrid_get_bits(mlc_bop_scores[index], 8, 6);
}

static void hybrid_set_score(uns index, uint8_t score) {
  hybrid_set_bits(mlc_bop_scores[index], 8, 6, score);
}

static int hybrid_bop_best_offset(void) {
  uint8_t code = (uint8_t)hybrid_get_bits(mlc_bop_state, 0, 8);
  return (code & 0x80) ? (int)code - 256 : code;
}

static void hybrid_bop_set_best_offset(int offset) {
  hybrid_set_bits(mlc_bop_state, 0, 8, (uint8_t)offset);
}

static Flag hybrid_bop_rr_contains(uint64_t line) {
  uint8_t* entry = mlc_bop_rr[line & 0xff];
  return hybrid_get_bits(entry, 0, 1) && hybrid_get_bits(entry, 1, 23) == ((line >> 8) & 0x7fffff);
}

static void hybrid_bop_rr_insert(uint64_t line) {
  uint8_t* entry = mlc_bop_rr[line & 0xff];
  hybrid_set_bits(entry, 0, 1, 1);
  hybrid_set_bits(entry, 1, 23, (line >> 8) & 0x7fffff);
}

static void hybrid_bop_reset_scores(void) {
  for (uns i = 0; i < HYBRID_BOP_OFFSETS; i++)
    hybrid_set_score(i, 0);
  hybrid_set_bits(mlc_bop_state, 8, 8, 0);
}

static void hybrid_bop_process(uint64_t line, Addr pc, uns8 proc_id) {
  uns phase = (uns)hybrid_get_bits(mlc_bop_state, 16, 6);
  int candidate_offset = hybrid_bop_offset(phase);
  uint64_t previous_line;
  Flag update_best = FALSE;
  Flag reset_scores = FALSE;

  if (pref_line_add_offset(line, LOG2(MLC_LINE_SIZE), -candidate_offset, &previous_line) &&
      hybrid_bop_rr_contains(previous_line)) {
    uint8_t score = hybrid_score(phase);
    if (score < 31) {
      score++;
      hybrid_set_score(phase, score);
    }
    if (score == 31)
      update_best = TRUE;
  }

  phase++;
  if (phase == HYBRID_BOP_OFFSETS) {
    phase = 0;
    uint8_t rounds = (uint8_t)hybrid_get_bits(mlc_bop_state, 8, 8);
    if (rounds < 100)
      rounds++;
    hybrid_set_bits(mlc_bop_state, 8, 8, rounds);
    if (rounds >= 100)
      update_best = TRUE;
  }
  hybrid_set_bits(mlc_bop_state, 16, 6, phase);

  if (update_best) {
    uns best_idx = 0;
    uint8_t max_score = 0;
    for (uns i = 0; i < HYBRID_BOP_OFFSETS; i++) {
      uint8_t score = hybrid_score(i);
      if (score > max_score) {
        max_score = score;
        best_idx = i;
      }
    }
    hybrid_bop_set_best_offset(max_score >= 2 ? hybrid_bop_offset(best_idx) : 0);
    reset_scores = TRUE;
  }

  int best_offset = hybrid_bop_best_offset();
  uint64_t rr_line;
  if (pref_line_add_offset(line, LOG2(MLC_LINE_SIZE), -best_offset, &rr_line))
    hybrid_bop_rr_insert(rr_line);

  uns selected[2] = {HYBRID_BOP_OFFSETS, HYBRID_BOP_OFFSETS};
  for (uns rank = 0; rank < 2; rank++) {
    uint8_t top_score = 2;
    for (uns i = 0; i < HYBRID_BOP_OFFSETS; i++) {
      uint8_t score = hybrid_score(i);
      if (score > top_score && (rank == 0 || i != selected[0])) {
        top_score = score;
        selected[rank] = i;
      }
    }
  }
  if (selected[0] < HYBRID_BOP_OFFSETS) {
    for (uns rank = 0; rank < 2; rank++) {
      if (selected[rank] >= HYBRID_BOP_OFFSETS)
        continue;
      int offset = hybrid_bop_offset(selected[rank]);
      uint64_t predicted_line;
      if (pref_line_add_offset(line, LOG2(MLC_LINE_SIZE), offset, &predicted_line))
        hybrid_issue_raw(predicted_line, proc_id);
    }
  } else if (best_offset) {
    uint64_t predicted_line;
    if (pref_line_add_offset(line, LOG2(MLC_LINE_SIZE), best_offset, &predicted_line))
      hybrid_issue_raw(predicted_line, proc_id);
  }
  if (reset_scores)
    hybrid_bop_reset_scores();
  (void)pc;
}

static void hybrid_lru_touch(uint8_t* table, uns set_base, uns ways, uns selected, uns entry_size, uns lru_offset) {
  uint8_t* selected_entry = table + set_base + selected * entry_size;
  uint8_t old_rank = (uint8_t)hybrid_get_bits(selected_entry, lru_offset, 2);
  for (uns way = 0; way < ways; way++) {
    if (way == selected)
      continue;
    uint8_t* entry = table + set_base + way * entry_size;
    uint8_t rank = (uint8_t)hybrid_get_bits(entry, lru_offset, 2);
    if (rank > old_rank)
      hybrid_set_bits(entry, lru_offset, 2, rank - 1);
  }
  hybrid_set_bits(selected_entry, lru_offset, 2, 3);
}

static uns hybrid_find_delinq_pc(Addr pc, Flag insert, uint64_t line_key) {
  uint64_t hash = hybrid_hash(pc);
  uns set = (uns)(hash & (HYBRID_DELINQ_SETS - 1));
  uint16_t tag = (uint16_t)((hash >> 6) & 0xffff);
  uns set_base = set * HYBRID_DELINQ_WAYS * HYBRID_DELINQ_SIZE;
  uns victim = 0;
  uint8_t oldest = 3;

  for (uns way = 0; way < HYBRID_DELINQ_WAYS; way++) {
    uint8_t* entry = mlc_delinq_pc[set * HYBRID_DELINQ_WAYS + way];
    if (hybrid_get_bits(entry, 0, 1) && hybrid_get_bits(entry, 1, 16) == tag) {
      hybrid_lru_touch(&mlc_delinq_pc[0][0], set_base, HYBRID_DELINQ_WAYS, way, HYBRID_DELINQ_SIZE,
                       HYBRID_DELINQ_LRU);
      return set * HYBRID_DELINQ_WAYS + way;
    }
    if (!hybrid_get_bits(entry, 0, 1))
      victim = way;
    else if (hybrid_get_bits(entry, HYBRID_DELINQ_LRU, 2) <= oldest) {
      oldest = (uint8_t)hybrid_get_bits(entry, HYBRID_DELINQ_LRU, 2);
      victim = way;
    }
  }
  if (!insert)
    return HYBRID_DELINQ_SETS * HYBRID_DELINQ_WAYS;

  uint8_t* entry = mlc_delinq_pc[set * HYBRID_DELINQ_WAYS + victim];
  memset(entry, 0, HYBRID_DELINQ_SIZE);
  hybrid_set_bits(entry, 0, 1, 1);
  hybrid_set_bits(entry, 1, 16, tag);
  hybrid_set_bits(entry, 17, 6, 1);
  hybrid_set_bits(entry, 23, HYBRID_KEY_BITS, line_key);
  hybrid_lru_touch(&mlc_delinq_pc[0][0], set_base, HYBRID_DELINQ_WAYS, victim, HYBRID_DELINQ_SIZE,
                   HYBRID_DELINQ_LRU);
  return set * HYBRID_DELINQ_WAYS + victim;
}

static uns hybrid_markov_set(uint64_t trigger_line, uint16_t* tag) {
  uint64_t hash = hybrid_hash(trigger_line);
  *tag = (uint16_t)((hash >> 12) & 0x7fff);
  return (uns)(hash & (HYBRID_MARKOV_SETS - 1));
}

static void hybrid_markov_train(uint64_t prev_line, uint64_t curr_line) {
  uint16_t tag;
  uns set = hybrid_markov_set(prev_line, &tag);
  uns victim = 0;
  uint8_t oldest = 3;
  for (uns way = 0; way < HYBRID_MARKOV_WAYS; way++) {
    uint8_t* entry = mlc_markov[set * HYBRID_MARKOV_WAYS + way];
    if (hybrid_get_bits(entry, 0, 1) && hybrid_get_bits(entry, 1, 15) == tag) {
      uint64_t predicted = hybrid_get_bits(entry, 16, HYBRID_KEY_BITS);
      uint8_t confidence = (uint8_t)hybrid_get_bits(entry, HYBRID_MARKOV_CONF, 2);
      if (predicted == curr_line) {
        if (confidence < 3)
          hybrid_set_bits(entry, HYBRID_MARKOV_CONF, 2, confidence + 1);
      } else if (confidence) {
        confidence--;
        hybrid_set_bits(entry, HYBRID_MARKOV_CONF, 2, confidence);
        if (!confidence)
          hybrid_set_bits(entry, 16, HYBRID_KEY_BITS, curr_line);
      }
      hybrid_lru_touch(&mlc_markov[0][0], set * HYBRID_MARKOV_WAYS * HYBRID_MARKOV_SIZE, HYBRID_MARKOV_WAYS,
                       way, HYBRID_MARKOV_SIZE, HYBRID_MARKOV_LRU);
      return;
    }
    if (!hybrid_get_bits(entry, 0, 1))
      victim = way;
    else if (hybrid_get_bits(entry, HYBRID_MARKOV_LRU, 2) <= oldest) {
      oldest = (uint8_t)hybrid_get_bits(entry, HYBRID_MARKOV_LRU, 2);
      victim = way;
    }
  }

  uint8_t* entry = mlc_markov[set * HYBRID_MARKOV_WAYS + victim];
  memset(entry, 0, HYBRID_MARKOV_SIZE);
  hybrid_set_bits(entry, 0, 1, 1);
  hybrid_set_bits(entry, 1, 15, tag);
  hybrid_set_bits(entry, 16, HYBRID_KEY_BITS, curr_line);
  hybrid_set_bits(entry, HYBRID_MARKOV_CONF, 2, 1);
  hybrid_lru_touch(&mlc_markov[0][0], set * HYBRID_MARKOV_WAYS * HYBRID_MARKOV_SIZE, HYBRID_MARKOV_WAYS,
                   victim, HYBRID_MARKOV_SIZE, HYBRID_MARKOV_LRU);
}

static Flag hybrid_markov_lookup(uint64_t trigger_line, uint64_t* predicted_line, uns min_confidence) {
  uint16_t tag;
  uns set = hybrid_markov_set(trigger_line, &tag);
  for (uns way = 0; way < HYBRID_MARKOV_WAYS; way++) {
    uint8_t* entry = mlc_markov[set * HYBRID_MARKOV_WAYS + way];
    if (hybrid_get_bits(entry, 0, 1) && hybrid_get_bits(entry, 1, 15) == tag &&
        hybrid_get_bits(entry, HYBRID_MARKOV_CONF, 2) >= min_confidence) {
      *predicted_line = hybrid_get_bits(entry, 16, HYBRID_KEY_BITS);
      hybrid_lru_touch(&mlc_markov[0][0], set * HYBRID_MARKOV_WAYS * HYBRID_MARKOV_SIZE, HYBRID_MARKOV_WAYS,
                       way, HYBRID_MARKOV_SIZE, HYBRID_MARKOV_LRU);
      return TRUE;
    }
  }
  return FALSE;
}

static uint64_t hybrid_pc_hash(Addr pc) {
  return hybrid_hash(pc) & 0xfff;
}

static int8_t hybrid_weight(uns table, uns index) {
  uint8_t packed = mlc_ppf_weights[table][index >> 1];
  uint8_t nibble = (index & 1) ? packed >> 4 : packed & 0xf;
  return (int8_t)((nibble & 8) ? (int)nibble - 16 : nibble);
}

static void hybrid_set_weight(uns table, uns index, int8_t value) {
  uint8_t* packed = &mlc_ppf_weights[table][index >> 1];
  uint8_t nibble = (uint8_t)value & 0xf;
  if (index & 1)
    *packed = (uint8_t)((*packed & 0x0f) | (nibble << 4));
  else
    *packed = (uint8_t)((*packed & 0xf0) | nibble);
}

static void hybrid_ppf_features(uint64_t line, uint64_t pc_hash, uint8_t offset, uint8_t src, uns indices[4]) {
  indices[0] = (uns)(hybrid_hash(pc_hash ^ offset) & 0x7ff);
  indices[1] = (uns)(hybrid_hash(pc_hash ^ (line & 0x3f)) & 0x7ff);
  indices[2] = (uns)(hybrid_hash(((uint64_t)src << 10) ^ offset) & 0x7ff);
  indices[3] = (uns)(hybrid_hash((line >> 6) & 0xfff) & 0x7ff);
}

static void hybrid_ppf_adjust(const uint8_t* entry, uns index, int adjustment) {
  uint64_t line = ((uint64_t)hybrid_get_bits(entry, 2, 16) << 12) | (uint64_t)index;
  uint64_t pc_hash = hybrid_get_bits(entry, 18, 12);
  uint8_t offset = (uint8_t)hybrid_get_bits(entry, 30, 6);
  uint8_t src = (uint8_t)hybrid_get_bits(entry, 36, 1);
  uns indices[4];
  hybrid_ppf_features(line, pc_hash, offset, src, indices);
  for (uns i = 0; i < 4; i++) {
    int weight = hybrid_weight(i, indices[i]);
    if (adjustment > 0 && weight < 7)
      weight++;
    else if (adjustment < 0 && weight > -8)
      weight--;
    hybrid_set_weight(i, indices[i], (int8_t)weight);
  }
}

static void hybrid_ppf_record(uint64_t line, uint64_t pc_hash, int8_t offset, uint8_t src, Flag issued) {
  uns index = (uns)(line & 0xfff);
  uint8_t* entry = mlc_ppf_trk[index];
  uint16_t tag = (uint16_t)((line >> 12) & 0xffff);
  if (hybrid_get_bits(entry, 0, 1)) {
    uint64_t old_tag = hybrid_get_bits(entry, 2, 16);
    Flag old_issued = hybrid_get_bits(entry, 1, 1);
    if (old_tag == tag && old_issued)
      return;
    if (old_tag != tag && old_issued)
      hybrid_ppf_adjust(entry, index, -1);
  }
  memset(entry, 0, 5);
  hybrid_set_bits(entry, 0, 1, 1);
  hybrid_set_bits(entry, 1, 1, issued);
  hybrid_set_bits(entry, 2, 16, tag);
  hybrid_set_bits(entry, 18, 12, pc_hash);
  hybrid_set_bits(entry, 30, 6, (uint8_t)offset & 0x3f);
  hybrid_set_bits(entry, 36, 1, src);
}

static int hybrid_ppf_sum(uint64_t line, uint64_t pc_hash, int8_t offset, uint8_t src) {
  uns indices[4];
  hybrid_ppf_features(line, pc_hash, (uint8_t)offset & 0x3f, src, indices);
  int sum = 0;
  for (uns i = 0; i < 4; i++)
    sum += hybrid_weight(i, indices[i]);
  return sum;
}

static void hybrid_ppf_demand_miss(uint64_t line) {
  uns index = (uns)(line & 0xfff);
  uint8_t* entry = mlc_ppf_trk[index];
  if (hybrid_get_bits(entry, 0, 1) && hybrid_get_bits(entry, 2, 16) == ((line >> 12) & 0xffff) &&
      !hybrid_get_bits(entry, 1, 1)) {
    hybrid_ppf_adjust(entry, index, 1);
    memset(entry, 0, 5);
  }
}

static void hybrid_ppf_demand_hit(uint64_t line) {
  uns index = (uns)(line & 0xfff);
  uint8_t* entry = mlc_ppf_trk[index];
  if (hybrid_get_bits(entry, 0, 1) && hybrid_get_bits(entry, 2, 16) == ((line >> 12) & 0xffff) &&
      hybrid_get_bits(entry, 1, 1)) {
    hybrid_ppf_adjust(entry, index, 1);
    memset(entry, 0, 5);
  }
}

static void hybrid_ppf_evict(uint64_t line) {
  uns index = (uns)(line & 0xfff);
  uint8_t* entry = mlc_ppf_trk[index];
  if (hybrid_get_bits(entry, 0, 1) && hybrid_get_bits(entry, 2, 16) == ((line >> 12) & 0xffff) &&
      hybrid_get_bits(entry, 1, 1)) {
    hybrid_ppf_adjust(entry, index, -1);
    memset(entry, 0, 5);
  }
}

static void hybrid_issue_raw(uint64_t candidate_line, uns8 proc_id) {
  if (pref_line_core(candidate_line, LOG2(MLC_LINE_SIZE)) != proc_id)
    return;
  Addr line_index = hybrid_queue_line_index(candidate_line);
  if (line_index)
    pref_addto_umlc_req_queue(proc_id, line_index, hybrid_hwp_info->id);
}

static void hybrid_speculative_issue(uint64_t candidate_line, Addr pc, int8_t offset, uns8 proc_id) {
  uint64_t pc_hash = hybrid_pc_hash(pc);
  Flag issue = hybrid_ppf_sum(candidate_line, pc_hash, offset, 1) >= -3;
  hybrid_ppf_record(candidate_line, pc_hash, offset, 1, issue);
  if (issue)
    hybrid_issue_raw(candidate_line, proc_id);
}

static void hybrid_sms_process(uint64_t line, Addr pc, uns8 proc_id, Flag trigger) {
  uint64_t region = line >> 5;
  uns offset = (uns)(line & 0x1f);
  uint16_t pc_tag = (uint16_t)hybrid_hash(pc);
  uint16_t pht_tag = pc_tag & 0x7ff;
  uint64_t region_tag = hybrid_hash(region) & 0xffffff;
  uns pht_index = (uns)(hybrid_hash((uint64_t)pc ^ offset) & (HYBRID_SMS_PHT_ENTRIES - 1));
  uns agt_index = (uns)(hybrid_hash(region) & (HYBRID_SMS_AGT_ENTRIES - 1));
  uint8_t* agt = mlc_sms_agt[agt_index];
  Flag match = hybrid_get_bits(agt, 0, 1) && hybrid_get_bits(agt, 1, 24) == region_tag;
  uint32_t footprint = match ? (uint32_t)hybrid_get_bits(agt, 48, 32) : 0;
  uint16_t anchor_pht_tag = match ? (uint16_t)hybrid_get_bits(agt, 25, 11) : pht_tag;
  uns anchor_pht_index = match ? (uns)hybrid_get_bits(agt, 36, 12) : pht_index;
  uint8_t* pht = mlc_sms_pht[pht_index];
  if (!match && hybrid_get_bits(agt, 0, 1)) {
    uns old_pht_index = (uns)hybrid_get_bits(agt, 36, 12);
    uint16_t old_pht_tag = (uint16_t)hybrid_get_bits(agt, 25, 11);
    uint32_t old_footprint = (uint32_t)hybrid_get_bits(agt, 48, 32);
    uint8_t* old_pht = mlc_sms_pht[old_pht_index];
    if (!hybrid_get_bits(old_pht, 0, 1) || hybrid_get_bits(old_pht, 1, 11) != old_pht_tag) {
      memset(old_pht, 0, 6);
      hybrid_set_bits(old_pht, 0, 1, 1);
      hybrid_set_bits(old_pht, 1, 11, old_pht_tag);
    }
    hybrid_set_bits(old_pht, 12, 32, hybrid_get_bits(old_pht, 12, 32) | old_footprint);
  }

  if (trigger && hybrid_get_bits(pht, 0, 1) && hybrid_get_bits(pht, 1, 11) == pht_tag) {
    uint32_t learned = (uint32_t)hybrid_get_bits(pht, 12, 32);
    uint32_t candidates = learned & ~footprint;
    for (uns bit = 0, issued = 0; bit < 32 && issued < 4; bit++) {
      if (!(candidates & (UINT32_C(1) << bit)) || bit == offset)
        continue;
      uint64_t candidate = (line & ~UINT64_C(0x1f)) | bit;
      hybrid_speculative_issue(candidate, pc, 0x3f, proc_id);
      issued++;
    }
  }

  footprint |= UINT32_C(1) << offset;
  memset(agt, 0, 10);
  hybrid_set_bits(agt, 0, 1, 1);
  hybrid_set_bits(agt, 1, 24, region_tag);
  hybrid_set_bits(agt, 25, 11, anchor_pht_tag);
  hybrid_set_bits(agt, 36, 12, anchor_pht_index);
  hybrid_set_bits(agt, 48, 32, footprint);

  if (!hybrid_get_bits(pht, 0, 1) || hybrid_get_bits(pht, 1, 11) != pht_tag) {
    memset(pht, 0, 6);
    hybrid_set_bits(pht, 0, 1, 1);
    hybrid_set_bits(pht, 1, 11, pht_tag);
  }
  hybrid_set_bits(pht, 12, 32, hybrid_get_bits(pht, 12, 32) | footprint);
}

static void hybrid_markov_process(uint64_t line, Addr pc, uns8 proc_id) {
  uns entry_idx = hybrid_find_delinq_pc(pc, TRUE, line);
  uint8_t* pc_entry = mlc_delinq_pc[entry_idx];
  uint8_t miss_count = (uint8_t)hybrid_get_bits(pc_entry, 17, 6);
  if (miss_count < 63)
    miss_count++;
  hybrid_set_bits(pc_entry, 17, 6, miss_count);

  if (miss_count >= 2) {
    uint64_t prev_line = hybrid_get_bits(pc_entry, 23, HYBRID_KEY_BITS);
    if (prev_line != line && pref_line_core(prev_line, LOG2(MLC_LINE_SIZE)) == proc_id)
      hybrid_markov_train(prev_line, line);
    hybrid_set_bits(pc_entry, 23, HYBRID_KEY_BITS, line);
    uint64_t predicted_line;
    if (hybrid_markov_lookup(line, &predicted_line, 1) && predicted_line != line &&
        pref_line_core(predicted_line, LOG2(MLC_LINE_SIZE)) == proc_id) {
      hybrid_speculative_issue(predicted_line, pc, (int8_t)((predicted_line - line) & 0x3f), proc_id);
      uint64_t chained_line;
      if (hybrid_markov_lookup(predicted_line, &chained_line, 2) && chained_line != predicted_line &&
          chained_line != line && pref_line_core(chained_line, LOG2(MLC_LINE_SIZE)) == proc_id)
        hybrid_speculative_issue(chained_line, pc, (int8_t)((chained_line - predicted_line) & 0x3f), proc_id);
    }
  } else {
    hybrid_set_bits(pc_entry, 23, HYBRID_KEY_BITS, line);
  }
}

void pref_mlc_hybrid_init(HWP* hwp) {
  if (!PREF_MLC_HYBRID_ON || !pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_UMLC))
    return;
  hwp->hwp_info->enabled = TRUE;
  hybrid_hwp_info = hwp->hwp_info;
}

void pref_mlc_hybrid_umlc_miss(uns8 proc_id, Addr line_addr, Addr loadPC, uns32 global_hist) {
  uint64_t line = hybrid_line_key(line_addr);
  hybrid_ppf_demand_miss(line);

  hybrid_sms_process(line, loadPC, proc_id, TRUE);
  hybrid_bop_process(line, loadPC, proc_id);
  if (!hybrid_bop_best_offset())
    hybrid_markov_process(line, loadPC, proc_id);
  (void)global_hist;
}

void pref_mlc_hybrid_umlc_hit(uns8 proc_id, Addr line_addr, Addr loadPC, uns32 global_hist) {
  hybrid_sms_process(hybrid_line_key(line_addr), loadPC, proc_id, FALSE);
  (void)global_hist;
}

void pref_mlc_hybrid_umlc_pref_hit(uns8 proc_id, Addr line_addr, Addr loadPC, uns32 global_hist) {
  uint64_t line = hybrid_line_key(line_addr);
  hybrid_ppf_demand_hit(line);
  hybrid_sms_process(line, loadPC, proc_id, FALSE);
  hybrid_bop_process(line, loadPC, proc_id);
  (void)global_hist;
}

void pref_mlc_hybrid_umlc_cache_fill(uns8 proc_id, Addr fill_addr, Flag prefetch, Addr evicted_addr,
                                     uns32 metadata) {
  if (evicted_addr)
    hybrid_ppf_evict(hybrid_line_key(evicted_addr));
  (void)proc_id;
  (void)fill_addr;
  (void)prefetch;
  (void)metadata;
}

size_t pref_mlc_hybrid_table_bytes(void) {
  return sizeof(mlc_bop_rr) + sizeof(mlc_bop_scores) + sizeof(mlc_bop_state) + sizeof(mlc_delinq_pc) +
         sizeof(mlc_markov) + sizeof(mlc_ppf_weights) + sizeof(mlc_ppf_trk) + sizeof(mlc_sms_agt) +
         sizeof(mlc_sms_pht);
}
