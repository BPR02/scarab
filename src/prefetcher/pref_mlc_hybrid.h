#ifndef __PREF_MLC_HYBRID_H__
#define __PREF_MLC_HYBRID_H__

#include <stddef.h>

#include "pref_common.h"

void pref_mlc_hybrid_init(HWP* hwp);
void pref_mlc_hybrid_umlc_miss(uns8 proc_id, Addr line_addr, Addr loadPC, uns32 global_hist);
void pref_mlc_hybrid_umlc_hit(uns8 proc_id, Addr line_addr, Addr loadPC, uns32 global_hist);
void pref_mlc_hybrid_umlc_pref_hit(uns8 proc_id, Addr line_addr, Addr loadPC, uns32 global_hist);
void pref_mlc_hybrid_umlc_cache_fill(uns8 proc_id, Addr fill_addr, Flag prefetch, Addr evicted_addr, uns32 metadata);
size_t pref_mlc_hybrid_table_bytes(void);

#endif
