/*
 * Coverage-First Hybrid Prefetcher Suite Implementation
 * Scarab Prefetcher Framework
 * 
 * Memory Budget: 192,735 bytes (188.22 KB) <= 256 KB
 */

#include "pref_coverage.h"
#include "pref_common.h"
#include "globals/global_defs.h"
#include "globals/global_types.h"
#include "globals/global_vars.h"
#include "globals/utils.h"
#include "globals/assert.h"
#include "memory/mem_req.h"
#include <string.h>
#include <stdlib.h>

#define DEBUG(args...) _DEBUG(DEBUG_PREF, ##args)

/* ===== Global Instances ===== */
static L1StrideCoverage* l1_stride_cov = NULL;
static MLC_BOP* mlc_bop_inst = NULL;
static MLC_SMS* mlc_sms_inst = NULL;
static MLC_MARKOV* mlc_markov_inst = NULL;
static MLC_PPF* mlc_ppf_inst = NULL;
static PrefetchPendingQueue pending_queue = {0};

/* Demand miss tracking: avoid prefetching addresses with recent demand misses */
#define DEMAND_MISS_QUEUE_SIZE 64
typedef struct {
  Addr line_addr;
  Counter expiry_cycle;
} DemandMissEntry;

typedef struct {
  DemandMissEntry entries[DEMAND_MISS_QUEUE_SIZE];
  uns count;
} DemandMissQueue;

static DemandMissQueue demand_miss_queue = {0};

/* ===== Helper Functions ===== */

static inline uns hash_pc(Addr pc, uns bits) {
  return ((pc >> 2) ^ (pc >> 7) ^ (pc >> 13)) & ((1 << bits) - 1);
}

static inline Addr get_line_addr(Addr addr) {
  return addr & ~((1 << 6) - 1);
}

static void pending_queue_init(void) {
  memset(&pending_queue, 0, sizeof(pending_queue));
  memset(&demand_miss_queue, 0, sizeof(demand_miss_queue));
}

/* Check if an address has a recent demand miss - if so, don't prefetch it */
static Flag is_demand_miss_recent(Addr line_addr) {
  /* Clean up expired entries */
  uns write_idx = 0;
  for (uns i = 0; i < demand_miss_queue.count; i++) {
    if (demand_miss_queue.entries[i].expiry_cycle > cycle_count) {
      if (demand_miss_queue.entries[i].line_addr == line_addr) {
        return TRUE;  /* Recent demand miss found */
      }
      demand_miss_queue.entries[write_idx++] = demand_miss_queue.entries[i];
    }
  }
  demand_miss_queue.count = write_idx;
  return FALSE;
}

/* Record a demand miss for this address */
static void add_demand_miss(Addr line_addr) {
  /* Check if already in queue */
  for (uns i = 0; i < demand_miss_queue.count; i++) {
    if (demand_miss_queue.entries[i].line_addr == line_addr) {
      /* Extend expiry */
      demand_miss_queue.entries[i].expiry_cycle = cycle_count + 10;
      return;
    }
  }
  
  /* Add new entry */
  if (demand_miss_queue.count >= DEMAND_MISS_QUEUE_SIZE) {
    /* Shift and remove oldest */
    for (uns i = 0; i < DEMAND_MISS_QUEUE_SIZE - 1; i++) {
      demand_miss_queue.entries[i] = demand_miss_queue.entries[i + 1];
    }
    demand_miss_queue.count = DEMAND_MISS_QUEUE_SIZE - 1;
  }
  
  demand_miss_queue.entries[demand_miss_queue.count].line_addr = line_addr;
  demand_miss_queue.entries[demand_miss_queue.count].expiry_cycle = cycle_count + 10;
  demand_miss_queue.count++;
}

/* Check if a prefetch is already pending, return TRUE if already tracked */
static Flag is_prefetch_pending(Addr line_addr) {
  for (uns i = 0; i < pending_queue.count; i++) {
    if (pending_queue.pending[i].line_addr == line_addr) {
      /* Increment pending count to track multiple overlapping requests */
      if (pending_queue.pending[i].pending_count < 255) {
        pending_queue.pending[i].pending_count++;
      }
      return TRUE;
    }
  }
  return FALSE;
}

/* Add a prefetch to the pending queue */
static void add_pending_prefetch(Addr line_addr) {
  /* Check if already pending first */
  if (is_prefetch_pending(line_addr)) {
    return;
  }
  
  /* Queue is full, evict oldest entry */
  if (pending_queue.count >= PREF_PENDING_QUEUE_SIZE) {
    for (uns i = 0; i < PREF_PENDING_QUEUE_SIZE - 1; i++) {
      pending_queue.pending[i] = pending_queue.pending[i + 1];
    }
    pending_queue.count = PREF_PENDING_QUEUE_SIZE - 1;
  }
  
  pending_queue.pending[pending_queue.count].line_addr = line_addr;
  pending_queue.pending[pending_queue.count].pending_count = 1;
  pending_queue.count++;
}

/* Handle a prefetch hit/completion - decrement pending count or remove from queue */
void pref_coverage_pending_queue_hit(Addr line_addr) {
  Addr masked_addr = get_line_addr(line_addr);
  for (uns i = 0; i < pending_queue.count; i++) {
    if (pending_queue.pending[i].line_addr == masked_addr) {
      if (pending_queue.pending[i].pending_count > 1) {
        pending_queue.pending[i].pending_count--;
      } else {
        /* Remove from queue by shifting */
        for (uns j = i; j < pending_queue.count - 1; j++) {
          pending_queue.pending[j] = pending_queue.pending[j + 1];
        }
        pending_queue.count--;
      }
      return;
    }
  }
}

static inline Flag send_prefetch_l1(HWP_Info* hwp_info, Addr line_addr, HWP_Type type) {
  if (!hwp_info || !hwp_info->enabled) return FALSE;
  
  uns8 proc_id = line_addr >> 58;
  /* Strip proc_id bits and align to cache line */
  Addr masked = get_line_addr(line_addr) & ((1ULL << 58) - 1);
  /* Convert line address to line index (remove cache line bits) */
  Addr line_index = masked >> 6;
  
  /* Skip if already pending or has recent demand miss */
  if (is_prefetch_pending(masked) || is_demand_miss_recent(masked)) {
    return FALSE;
  }
  
  Flag result = pref_addto_dest_req_queue(proc_id, type, line_index, hwp_info->id);
  if (result) {
    add_pending_prefetch(masked);
  }
  return result;
}

static inline Flag send_prefetch_ml2(uns8 proc_id, HWP_Info* hwp_info, Addr line_addr, HWP_Type type) {
  if (!hwp_info || !hwp_info->enabled) return FALSE;
  
  /* Strip proc_id bits and align to cache line */
  Addr masked = get_line_addr(line_addr) & ((1ULL << 58) - 1);
  /* Convert line address to line index (remove cache line bits) */
  Addr line_index = masked >> 6;
  
  /* Skip if already pending or has recent demand miss */
  if (is_prefetch_pending(masked) || is_demand_miss_recent(masked)) {
    return FALSE;
  }
  
  Flag result = pref_addto_dest_req_queue(proc_id, type, line_index, hwp_info->id);
  if (result) {
    add_pending_prefetch(masked);
  }
  return result;
}

/* ===== L1 STRIDE COVERAGE (3,072 B) ===== */

void pref_coverage_l1_stride_init(HWP* hwp) {
  if (!pref_hwp_enabled(hwp)) return;
  
  if (!pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_DCACHE)) return;
  
  /* Initialize pending queue on first prefetcher init */
  pending_queue_init();
  
  l1_stride_cov = (L1StrideCoverage*)calloc(1, sizeof(L1StrideCoverage));
  
  l1_stride_cov->hwp_info = hwp->hwp_info;
  l1_stride_cov->type = pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_DCACHE);
}

void pref_coverage_l1_stride_dl0_miss(Addr lineAddr, Addr loadPC) {
  if (!l1_stride_cov || !l1_stride_cov->hwp_info || !l1_stride_cov->hwp_info->enabled) 
    return;
  
  /* Track this demand miss to avoid prefetching the same address */
  Addr curr_line = get_line_addr(lineAddr) & ((1ULL << 58) - 1);
  add_demand_miss(curr_line);
  
  uns idx = hash_pc(loadPC, 8);
  L1StrideEntry* entry = &l1_stride_cov->entries[idx];
  
  if (entry->valid && entry->tag == ((loadPC >> 7) & 0x7FFF)) {
    int64_t stride = (int64_t)curr_line - (int64_t)entry->last_line;
    
    if (stride == entry->stride) {
      entry->conf = (entry->conf < 3) ? entry->conf + 1 : 3;
    } else {
      entry->stride = stride;
      entry->conf = 1;
    }
    
    /* Issue stride prefetches as soon as pattern is detected */
    if (entry->conf >= 1) {
      entry->degree = 1;  /* Conservative: only prefetch the immediate next line */
      for (uns d = 1; d <= entry->degree; d++) {
        Addr pref_addr = curr_line + (d * stride);
        send_prefetch_l1(l1_stride_cov->hwp_info, pref_addr, l1_stride_cov->type);
      }
    }
  } else {
    entry->valid = 1;
    entry->tag = (loadPC >> 7) & 0x7FFF;
    entry->last_line = curr_line;
    entry->stride = 0;
    entry->conf = 0;
    entry->degree = 0;
  }
  
  entry->last_line = curr_line;
}

void pref_coverage_l1_stride_dl0_hit(Addr lineAddr, Addr loadPC) {
  if (!l1_stride_cov || !l1_stride_cov->hwp_info) return;
  
  uns idx = hash_pc(loadPC, 8);
  L1StrideEntry* entry = &l1_stride_cov->entries[idx];
  Addr curr_line = get_line_addr(lineAddr) & ((1ULL << 58) - 1);
  
  if (entry->valid && entry->tag == ((loadPC >> 7) & 0x7FFF)) {
    int64_t stride = (int64_t)curr_line - (int64_t)entry->last_line;
    if (stride == entry->stride && entry->conf < 3) {
      entry->conf++;
    }
  }
  entry->last_line = curr_line;
}

/* ===== MLC BOP (863 B) ===== */

void pref_coverage_mlc_bop_init(HWP* hwp) {
  if (!pref_hwp_enabled(hwp)) return;
  if (!pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_UMLC)) return;
  
  mlc_bop_inst = (MLC_BOP*)calloc(1, sizeof(MLC_BOP));
  mlc_bop_inst->hwp_info = hwp->hwp_info;
  mlc_bop_inst->type = pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_UMLC);
  mlc_bop_inst->rr_ptr = 0;
}

void pref_coverage_mlc_bop_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (!mlc_bop_inst || !mlc_bop_inst->hwp_info || !mlc_bop_inst->hwp_info->enabled) 
    return;
  
  /* Track this demand miss to avoid prefetching the same address */
  Addr curr_line = get_line_addr(lineAddr) & ((1ULL << 58) - 1);
  add_demand_miss(curr_line);
  
  /* Strip proc_id from lineAddr before processing */
  Addr masked_addr = (lineAddr & ((1ULL << 58) - 1)) >> 6;
  
  uns rr_idx = mlc_bop_inst->rr_ptr;
  int64_t miss_offset = (int64_t)masked_addr - (int64_t)(mlc_bop_inst->rr_table[rr_idx]);
  
  for (uns i = 0; i < MLC_BOP_OFFSET_ENTRIES; i++) {
    if (mlc_bop_inst->scores[i].offset == miss_offset) {
      mlc_bop_inst->scores[i].score = (mlc_bop_inst->scores[i].score < 7) 
                                        ? mlc_bop_inst->scores[i].score + 1 : 7;
      break;
    }
  }
  
  mlc_bop_inst->rr_table[mlc_bop_inst->rr_ptr] = masked_addr;
  mlc_bop_inst->rr_ptr = (mlc_bop_inst->rr_ptr + 1) % MLC_BOP_RR_ENTRIES;
}

void pref_coverage_mlc_bop_umlc_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (!mlc_bop_inst || !mlc_bop_inst->hwp_info) return;
  Addr masked_addr = (lineAddr & ((1ULL << 58) - 1)) >> 6;
  mlc_bop_inst->rr_table[mlc_bop_inst->rr_ptr] = masked_addr;
  mlc_bop_inst->rr_ptr = (mlc_bop_inst->rr_ptr + 1) % MLC_BOP_RR_ENTRIES;
}

/* ===== MLC SMS (27,136 B) ===== */

void pref_coverage_mlc_sms_init(HWP* hwp) {
  if (!pref_hwp_enabled(hwp)) return;
  if (!pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_UMLC)) return;
  
  mlc_sms_inst = (MLC_SMS*)calloc(1, sizeof(MLC_SMS));
  mlc_sms_inst->hwp_info = hwp->hwp_info;
  mlc_sms_inst->type = pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_UMLC);
  mlc_sms_inst->lru_counter = 0;
}

void pref_coverage_mlc_sms_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (!mlc_sms_inst || !mlc_sms_inst->hwp_info || !mlc_sms_inst->hwp_info->enabled) 
    return;
  
  /* Strip proc_id bits and align to cache line */
  Addr masked = lineAddr & ((1ULL << 58) - 1);
  
  /* Track this demand miss to avoid prefetching the same address */
  Addr curr_line = get_line_addr(masked);
  add_demand_miss(curr_line);
  
  Addr pc_hash = hash_pc(loadPC, 8);
  Addr region_idx = ((masked >> 6) ^ (loadPC & 0x7FF)) % MLC_SMS_PHT_ENTRIES;
  
  MLC_SMS_AGTEntry* agt_entry = &mlc_sms_inst->agt[pc_hash];
  MLC_SMS_PHTEntry* pht_entry = &mlc_sms_inst->pht[region_idx];
  
  if (agt_entry->valid) {
    if (agt_entry->conf < 3) agt_entry->conf++;
  } else {
    agt_entry->valid = 1;
    agt_entry->pc_tag = loadPC;
    agt_entry->region = masked >> (MLC_SMS_REGION_BITS + 6);
    agt_entry->conf = 1;
  }
  
  if (agt_entry->conf >= 1) {  /* Issue SMS prefetches as soon as pattern detected */
    if (pht_entry->valid) {
      uns32 bv = pht_entry->bitvector;
      uns pref_count = 0;
      /* Reconstruct base address of 2KB region (5 bits = 32 lines per region) */
      Addr region_base = masked & ~0x7FF;  /* Clear lower 11 bits for 2KB alignment */
      for (uns i = 0; i < 32 && pref_count < 1; i++) {  /* Very conservative: at most 1 prefetch */
        if ((bv >> i) & 1) {
          Addr pref_addr = region_base | (i << 6);  /* i-th line in region */
          if (send_prefetch_ml2(proc_id, mlc_sms_inst->hwp_info, pref_addr, mlc_sms_inst->type)) {
            pref_count++;
          }
        }
      }
    }
    /* Only use lower 5 bits for 32-line bitvector (2KB region = 32 cache lines) */
    uns offset = (masked >> 6) & 0x1F;
    pht_entry->bitvector |= (1 << offset);
  }
}

/* ===== MLC MARKOV (133,376 B) ===== */

void pref_coverage_mlc_markov_init(HWP* hwp) {
  if (!pref_hwp_enabled(hwp)) return;
  if (!pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_UMLC)) return;
  
  mlc_markov_inst = (MLC_MARKOV*)calloc(1, sizeof(MLC_MARKOV));
  mlc_markov_inst->hwp_info = hwp->hwp_info;
  mlc_markov_inst->type = pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_UMLC);
}

void pref_coverage_mlc_markov_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  if (!mlc_markov_inst || !mlc_markov_inst->hwp_info || !mlc_markov_inst->hwp_info->enabled) 
    return;
  
  /* Strip proc_id bits */
  Addr masked = lineAddr & ((1ULL << 58) - 1);
  
  /* Track this demand miss to avoid prefetching the same address */
  Addr curr_line = get_line_addr(masked);
  add_demand_miss(curr_line);
  
  uns pc_idx = hash_pc(loadPC, 8);
  MLC_MARKOV_PCEntry* pc_entry = &mlc_markov_inst->pc_table[pc_idx];
  
  if (!pc_entry->valid || pc_entry->pc != (loadPC & 0xFFFFFFFFFFFFULL)) {
    pc_entry->valid = 1;
    pc_entry->pc = loadPC & 0xFFFFFFFFFFFFULL;
    pc_entry->miss_cnt = 1;
  } else {
    pc_entry->miss_cnt = (pc_entry->miss_cnt < 65535) ? pc_entry->miss_cnt + 1 : 65535;
  }
  
  if (pc_entry->miss_cnt >= 1) {  /* Issue Markov prefetches after first miss */
    uns set_idx = ((masked >> 6) ^ hash_pc(loadPC, 12)) % MLC_MARKOV_SETS;
    MLC_MARKOV_Entry* entry = &mlc_markov_inst->table[set_idx][0];
    
    if (entry->valid && entry->conf >= 1) {  /* Issue prefetch as soon as pattern detected */
      Addr pred_addr = (entry->pred_line << 6);
      send_prefetch_ml2(proc_id, mlc_markov_inst->hwp_info, pred_addr, mlc_markov_inst->type);
      /* Disable depth-2 chaining to avoid DRAM conflicts */
    }
    
    for (uns w = 0; w < MLC_MARKOV_WAYS; w++) {
      entry = &mlc_markov_inst->table[set_idx][w];
      if (!entry->valid) {
        entry->valid = 1;
        entry->pred_line = (masked >> 6) & 0x3FFFFFFFFFF;
        entry->conf = 1;
        break;
      } else if (entry->conf < 3) {
        entry->conf++;
      }
    }
  }
}

/* ===== MLC PPF (24,576 B) ===== */

void pref_coverage_mlc_ppf_init(HWP* hwp) {
  if (!pref_hwp_enabled(hwp)) return;
  if (!pref_hwp_instance_enabled(hwp, PREF_TRAIN_LEVEL_UMLC)) return;
  
  mlc_ppf_inst = (MLC_PPF*)calloc(1, sizeof(MLC_PPF));
  mlc_ppf_inst->hwp_info = hwp->hwp_info;
  mlc_ppf_inst->type = pref_hwp_instance_dest(hwp, PREF_TRAIN_LEVEL_UMLC);
  /* Weights are now statically allocated as part of the struct */
}

Flag pref_coverage_mlc_ppf_should_prefetch(Addr lineAddr, Addr loadPC) {
  if (!mlc_ppf_inst || !mlc_ppf_inst->hwp_info) return TRUE;
  
  int score = 0;
  for (uns i = 0; i < MLC_PPF_FEATURES; i++) {
    uns feature_idx = ((lineAddr ^ loadPC) >> (i * 4)) % MLC_PPF_FEATURES_SIZE;
    score += mlc_ppf_inst->weights[i][feature_idx];
  }
  
  return score >= MLC_PPF_PASS_THRESHOLD;
}

void pref_coverage_mlc_ppf_update(Addr lineAddr, Addr loadPC, Flag was_useful) {
  if (!mlc_ppf_inst || !mlc_ppf_inst->hwp_info) return;
  
  for (uns i = 0; i < MLC_PPF_FEATURES; i++) {
    uns feature_idx = ((lineAddr ^ loadPC) >> (i * 4)) % MLC_PPF_FEATURES_SIZE;
    if (was_useful && mlc_ppf_inst->weights[i][feature_idx] < 127) {
      mlc_ppf_inst->weights[i][feature_idx]++;
    } else if (!was_useful && mlc_ppf_inst->weights[i][feature_idx] > -128) {
      mlc_ppf_inst->weights[i][feature_idx]--;
    }
  }
}

/* ===== Public Interface Registration ===== */

void pref_coverage_init(HWP* hwp) {
  if (!pref_hwp_enabled(hwp)) return;
  
  /* Initialize queue structures */
  pending_queue_init();
  
  /* Initialize separate instances for each training level */
  pref_coverage_l1_stride_init(hwp);
  pref_coverage_mlc_bop_init(hwp);
  pref_coverage_mlc_sms_init(hwp);
  pref_coverage_mlc_markov_init(hwp);
  pref_coverage_mlc_ppf_init(hwp);
  
  /* Mark prefetcher as enabled once all initialization is complete */
  hwp->hwp_info->enabled = TRUE;
}

void pref_coverage_dl0_miss(Addr lineAddr, Addr loadPC) {
  pref_coverage_l1_stride_dl0_miss(lineAddr, loadPC);
}

void pref_coverage_dl0_hit(Addr lineAddr, Addr loadPC) {
  /* Remove from pending queue on demand hit */
  pref_coverage_pending_queue_hit(lineAddr);
  pref_coverage_l1_stride_dl0_hit(lineAddr, loadPC);
}

void pref_coverage_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  pref_coverage_mlc_bop_umlc_miss(proc_id, lineAddr, loadPC, global_hist);
  pref_coverage_mlc_sms_umlc_miss(proc_id, lineAddr, loadPC, global_hist);
  pref_coverage_mlc_markov_umlc_miss(proc_id, lineAddr, loadPC, global_hist);
}

void pref_coverage_umlc_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  /* Remove from pending queue on demand hit */
  pref_coverage_pending_queue_hit(lineAddr);
  pref_coverage_mlc_bop_umlc_hit(proc_id, lineAddr, loadPC, global_hist);
}

void pref_coverage_dl0_pref_hit(Addr lineAddr, Addr loadPC) {
  /* Prefetch hit in DCACHE - track for training and update pending queue */
  if (!l1_stride_cov || !l1_stride_cov->hwp_info) return;
  pref_coverage_pending_queue_hit(lineAddr);
  pref_coverage_l1_stride_dl0_hit(lineAddr, loadPC);
}

void pref_coverage_umlc_pref_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist) {
  /* Prefetch hit in MLC - track for training and update pending queue */
  if (!mlc_bop_inst || !mlc_bop_inst->hwp_info) return;
  pref_coverage_pending_queue_hit(lineAddr);
  pref_coverage_mlc_bop_umlc_hit(proc_id, lineAddr, loadPC, global_hist);
}
