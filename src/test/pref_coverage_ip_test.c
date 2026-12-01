/* From src/: gcc -std=gnu11 -I. test/pref_coverage_ip_test.c
   prefetcher/pref_coverage_ip.c -o /tmp/pref_coverage_ip_test
   && /tmp/pref_coverage_ip_test */
#include <assert.h>
#include <stdint.h>

#include "globals/global_defs.h"
#include "globals/global_types.h"
#include "globals/global_vars.h"
#include "memory/memory.param.h"
#include "prefetcher/pref.param.h"
#include "prefetcher/pref_coverage_ip.h"
#include "dcache_stage.h"

Flag PREF_COVERAGE_IP_ON = TRUE;
uns DCACHE_LINE_SIZE = 64;
Counter cycle_count;

static Flag instance_enabled = TRUE;
static unsigned request_count;
static Addr last_line;
static uns8 last_core;
static uns8 last_id;

Flag pref_hwp_instance_enabled(const HWP* hwp, Pref_Train_Level level) {
  (void)hwp;
  assert(level == PREF_TRAIN_LEVEL_DCACHE);
  return instance_enabled;
}

Flag pref_addto_dl0req_queue(uns8 core, Addr line, uns8 id) {
  request_count++;
  last_core = core;
  last_line = line;
  last_id = id;
  return TRUE;
}

Flag dcache_fill_line(Mem_Req* req) {
  (void)req;
  return TRUE;
}

int main(void) {
  HWP_Info coverage_info = {.id = 2};
  HWP coverage = {.hwp_info = &coverage_info};

  PREF_COVERAGE_IP_ON = FALSE;
  pref_coverage_ip_init(&coverage);
  assert(!coverage_info.enabled);
  PREF_COVERAGE_IP_ON = TRUE;
  instance_enabled = FALSE;
  pref_coverage_ip_init(&coverage);
  assert(!coverage_info.enabled);
  instance_enabled = TRUE;
  pref_coverage_ip_init(&coverage);
  assert(coverage_info.enabled);

  pref_coverage_ip_dl0_miss(0x1040, 0x100);
  assert(request_count == 1 && last_id == 2 && last_line == 0x42);

  const Addr high_line = (UINT64_C(1) << 36) + 32;
  pref_coverage_ip_dl0_miss(high_line << 6, 0x200);
  assert(request_count == 2 && last_id == 2 && last_core == 0 && last_line == high_line + 1);

  const Addr core_one_last_line = ((UINT64_C(2) << 58) - 64);
  unsigned before = request_count;
  pref_coverage_ip_dl0_miss(core_one_last_line, 0x300);
  assert(request_count == before);
  return 0;
}
