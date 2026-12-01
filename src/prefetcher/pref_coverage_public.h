/*
 * Coverage-First Hybrid Prefetcher Suite Header
 * Public interface for registration with Scarab prefetcher framework
 */

#ifndef __PREF_COVERAGE_PUBLIC_H__
#define __PREF_COVERAGE_PUBLIC_H__

#include "pref_common.h"

void pref_coverage_init(HWP* hwp);
void pref_coverage_dl0_miss(Addr lineAddr, Addr loadPC);
void pref_coverage_dl0_hit(Addr lineAddr, Addr loadPC);
void pref_coverage_dl0_pref_hit(Addr lineAddr, Addr loadPC);
void pref_coverage_umlc_miss(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_coverage_umlc_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);
void pref_coverage_umlc_pref_hit(uns8 proc_id, Addr lineAddr, Addr loadPC, uns32 global_hist);

#endif /* __PREF_COVERAGE_PUBLIC_H__ */
