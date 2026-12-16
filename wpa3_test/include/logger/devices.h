#pragma once
#include "config/Actor_Config/ActorPtr.h"
namespace wpa3_tester::report {
// return true if a new actor was created
// return false if an identical hw config already existed.
bool add_device(const ActorPtr &actor);
}
