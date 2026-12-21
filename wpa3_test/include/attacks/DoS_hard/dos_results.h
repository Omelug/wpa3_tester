#pragma once
#include "config/RunStatus.h"

namespace wpa3_tester::dos_results {

// merge to result AP authentication ACK-failure metrics for a DoS_hard run
// in attack window only
//   ack_fail_count    = "did not acknowledge authentication response"
//   auth_event_count  = "start SAE authentication (RX commit" + "SAE authentication (RX confirm"
//   ack_fail_share    = ack_fail_count / auth_event_count (0..1, clamped; 0 if no events)
void add_ack_fail_stats(const RunStatus &rs);
}
