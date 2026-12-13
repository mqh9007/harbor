// SPDX-License-Identifier: AGPL-3.0-only
#include <cstdlib>

#include "common/logging.h"
#include "core/hle/service/sockets/bsd.h"

int main() {
    if (!std::getenv("HARBOR_RELAY_CHECK_FILE")) {
        return 2;
    }
    Common::Log::Initialize();
    Common::Log::Start();
    const bool ok = Service::Sockets::BSD_USA::RunSelfCheck();
    Common::Log::Stop();
    return ok ? 0 : 1;
}
