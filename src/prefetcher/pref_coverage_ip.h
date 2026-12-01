#ifndef __PREF_COVERAGE_IP_H__
#define __PREF_COVERAGE_IP_H__

#include <stddef.h>

#include "pref_common.h"

void pref_coverage_ip_init(HWP* hwp);
void pref_coverage_ip_dl0_miss(Addr line_addr, Addr loadPC);
void pref_coverage_ip_dl0_hit(Addr line_addr, Addr loadPC);
void pref_coverage_ip_dl0_pref_hit(Addr line_addr, Addr loadPC);
Flag pref_coverage_ip_dl0_cache_fill(Mem_Req* req);
size_t pref_coverage_ip_table_bytes(void);

#endif
