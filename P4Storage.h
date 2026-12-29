#pragma once

#include <stdint.h>

namespace hexwallet {

// Set during Arduino startup, before the first default NVS initialization.
enum class P4StorageStatus : uint8_t {
  Unchecked, FlashRead, Capacity, PartitionTable, BootSlot, Nvs, Ready
};

P4StorageStatus p4_storage_status();
const char *p4_storage_message();

}  // namespace hexwallet
