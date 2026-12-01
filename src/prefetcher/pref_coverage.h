/*
 * Coverage-First Hybrid Prefetcher Suite for Scarab
 * 
 * DCACHE (L1D) Component: 6,784 bytes
 * - L1_STRIDE_COV: Multi-stream stride detector (3,072 B)
 * - L1_NEXTLINE: Next-line fallback (inlined)
 * - L1_IMP/L1_SMS: Indirect memory or spatial fallback (3,712 B)
 *
 * MLC (L2) Component: 185,951 bytes
 * - MLC_BOP: Multi-offset best-offset (863 B)
 * - MLC_SMS: Spatial memory streaming (27,136 B)
 * - MLC_MARKOV: Relaxed PC-filtered Markov (133,376 B)
 * - MLC_PPF: Soft perceptron filter (24,576 B)
 *
 * Total: 192,735 bytes (188.22 KB) <= 256 KB ✓
 * 
 * Key Design Principles:
 * 1. Coverage > Accuracy: Issue late prefetch rather than miss
 * 2. Minimal timeliness gating: conf >= 1 means immediate issue
 * 3. No oracle state, no zero-cycle fills
 * 4. All metadata tracked in src/prefetcher/ structures only
 */

#ifndef __PREF_COVERAGE_H__
#define __PREF_COVERAGE_H__

#include "globals/global_defs.h"
#include "pref_common.h"

/* ===== Duplicate Tracking (Shared Across All Prefetchers) ===== */
#define PREF_PENDING_QUEUE_SIZE 128

typedef struct {
  Addr line_addr;
  uns8 pending_count;  /* Track multiple pending requests for the same line */
} PendingPrefetch;

typedef struct {
  PendingPrefetch pending[PREF_PENDING_QUEUE_SIZE];
  uns16 count;
} PrefetchPendingQueue;

/* ===== DCACHE Component (6,784 B) ===== */

#define L1_STRIDE_TABLE_ENTRIES 256

typedef struct {
  uns64 tag : 15;
  uns64 last_line : 42;
  int16 stride;
  uns conf : 2;
  uns degree : 2;
  uns valid : 1;
} L1StrideEntry;

typedef struct {
  HWP_Info* hwp_info;
  L1StrideEntry entries[L1_STRIDE_TABLE_ENTRIES];
  HWP_Type type;
} L1StrideCoverage;

/* ===== L1 Stride Coverage Function Prototypes ===== */
void pref_coverage_l1_stride_init(HWP* hwp);
void pref_coverage_l1_stride_dl0_miss(Addr lineAddr, Addr loadPC);
void pref_coverage_l1_stride_dl0_hit(Addr lineAddr, Addr loadPC);

/* ===== Pending Queue Management ===== */
void pref_coverage_pending_queue_hit(Addr line_addr);

/* ===== MLC Component (185,951 B) ===== */

#define MLC_BOP_RR_ENTRIES 256
#define MLC_BOP_OFFSET_ENTRIES 46
#define MLC_BOP_RR_ENTRY_SIZE_BYTES 3
#define MLC_BOP_TOTAL_BYTES 863

typedef struct {
  uns16 offset;
  uns8 score;
} MLC_BOP_ScoreEntry;

typedef struct {
  HWP_Info* hwp_info;
  uns8 rr_table[MLC_BOP_RR_ENTRIES];
  MLC_BOP_ScoreEntry scores[MLC_BOP_OFFSET_ENTRIES];
  uns8 rr_ptr;
  HWP_Type type;
} MLC_BOP;

/* ===== MLC BOP Function Prototypes ===== */
void pref_coverage_mlc_bop_init(HWP* hwp);
void pref_coverage_mlc_bop_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_coverage_mlc_bop_umlc_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);

/* MLC SMS: 27,136 B = 2,560 (AGT) + 24,576 (PHT) */
#define MLC_SMS_AGT_ENTRIES 256
#define MLC_SMS_PHT_ENTRIES 4096
#define MLC_SMS_AGT_ENTRY_SIZE_BYTES 10
#define MLC_SMS_PHT_ENTRY_SIZE_BYTES 6
#define MLC_SMS_REGION_BITS 11
#define MLC_SMS_REGION_SIZE (1 << (MLC_SMS_REGION_BITS + 6))

typedef struct {
  Addr pc_tag;
  Addr region;
  uns conf : 2;
  uns16 lru : 14;
  uns valid : 1;
} MLC_SMS_AGTEntry;

typedef struct {
  uns32 bitvector;
  uns valid : 1;
} MLC_SMS_PHTEntry;

typedef struct {
  HWP_Info* hwp_info;
  MLC_SMS_AGTEntry agt[MLC_SMS_AGT_ENTRIES];
  MLC_SMS_PHTEntry pht[MLC_SMS_PHT_ENTRIES];
  uns64 lru_counter;
  HWP_Type type;
} MLC_SMS;

/* ===== MLC SMS Function Prototypes ===== */
void pref_coverage_mlc_sms_init(HWP* hwp);
void pref_coverage_mlc_sms_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);

/* MLC MARKOV: 133,376 B = 2,304 (DELINQ_PC) + 131,072 (MARKOV) */
#define MLC_MARKOV_PC_ENTRIES 256
#define MLC_MARKOV_SETS 4096
#define MLC_MARKOV_WAYS 4
#define MLC_MARKOV_PC_ENTRY_SIZE_BYTES 9

typedef struct {
  Addr pc;
  uns16 miss_cnt;
  uns valid : 1;
} MLC_MARKOV_PCEntry;

typedef struct {
  Addr pred_line : 42;
  uns conf : 2;
  uns valid : 1;
} MLC_MARKOV_Entry;

typedef struct {
  HWP_Info* hwp_info;
  MLC_MARKOV_PCEntry pc_table[MLC_MARKOV_PC_ENTRIES];
  MLC_MARKOV_Entry table[MLC_MARKOV_SETS][MLC_MARKOV_WAYS];
  HWP_Type type;
} MLC_MARKOV;

/* ===== MLC Markov Function Prototypes ===== */
void pref_coverage_mlc_markov_init(HWP* hwp);
void pref_coverage_mlc_markov_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);

/* MLC PPF: 24,576 B = 4,096 (WEIGHTS) + 20,480 (TRK) */
#define MLC_PPF_FEATURES 4
#define MLC_PPF_FEATURES_SIZE 2048
#define MLC_PPF_TRK_ENTRIES 4096
#define MLC_PPF_WEIGHT_SIZE_BYTES 4
#define MLC_PPF_TRK_SIZE_BYTES 5
#define MLC_PPF_PASS_THRESHOLD -4

typedef struct {
  int8 weights[MLC_PPF_FEATURES];
} MLC_PPF_FeatureWeights;

typedef struct {
  Addr pc;
  Addr addr;
  uns valid : 1;
} MLC_PPF_TrkEntry;

typedef struct {
  HWP_Info* hwp_info;
  int8 weights[MLC_PPF_FEATURES][MLC_PPF_FEATURES_SIZE];
  MLC_PPF_TrkEntry tracking[MLC_PPF_TRK_ENTRIES];
  HWP_Type type;
} MLC_PPF;

/* ===== MLC PPF Function Prototypes ===== */
void pref_coverage_mlc_ppf_init(HWP* hwp);
Flag pref_coverage_mlc_ppf_should_prefetch(Addr lineAddr, Addr loadPC);
void pref_coverage_mlc_ppf_update(Addr lineAddr, Addr loadPC, Flag was_useful);

/* ===== Public Interface Function Prototypes ===== */
void pref_coverage_init(HWP* hwp);
void pref_coverage_dl0_miss(Addr lineAddr, Addr loadPC);
void pref_coverage_dl0_hit(Addr lineAddr, Addr loadPC);
void pref_coverage_dl0_pref_hit(Addr lineAddr, Addr loadPC);
void pref_coverage_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_coverage_umlc_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_coverage_umlc_pref_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);

#endif /* __PREF_COVERAGE_H__ */
