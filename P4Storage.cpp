#include "WalletConfig.h"

#if HEXWALLET_BOARD == HEXWALLET_BOARD_ESP32P4_EINK &&                         \
    defined(CONFIG_IDF_TARGET_ESP32P4)
#include "P4Storage.h"
#include <atomic>
#include <esp_flash.h>
#include <esp_ota_ops.h>
#include <nvs_flash.h>
#include <string.h>

#if HEXWALLET_FLASH_MIB != 8 && HEXWALLET_FLASH_MIB != 32
#error "Build Board 7 with tools/build_p4_board.ps1 and the fitted NOR capacity"
#endif

namespace hexwallet {
namespace {
constexpr uint32_t kCapacity = HEXWALLET_FLASH_MIB * 1024U * 1024U;
constexpr uint32_t kAssets = HEXWALLET_FLASH_MIB == 8 ? 0x7d0000 : 0x800000;
struct Region {
  const char *label;
  uint8_t type, subtype;
  uint32_t start, size;
};
constexpr Region kRegions[] = {
    {"nvs", 1, 0x02, 0x009000, 0x005000},
    {"otadata", 1, 0x00, 0x00e000, 0x002000},
    {"app0", 0, 0x10, 0x010000, 0x3c0000},
    {"spiffs", 1, 0x82, 0x3d0000, 0x020000},
    {"nvs_keys", 1, 0x04, 0x400000, 0x001000},
    {"app1", 0, 0x11, 0x410000, 0x3c0000},
    {"assets", 1, 0x83, kAssets,
     HEXWALLET_FLASH_MIB == 8 ? 0x20000U : 0x1800000U},
};
std::atomic<P4StorageStatus> status{P4StorageStatus::Unchecked};

P4StorageStatus check_flash() {
  uint32_t physical = 0, mapped = 0, id = 0;
  auto *chip = esp_flash_default_chip;

  if (!chip || esp_flash_read_id(chip, &id) != ESP_OK || (id >> 16) == 0 ||
      (id >> 16) >= 0xff ||
      esp_flash_get_physical_size(chip, &physical) != ESP_OK ||
      esp_flash_get_size(chip, &mapped) != ESP_OK)
    return P4StorageStatus::FlashRead;
  if (physical != kCapacity || mapped != kCapacity)
    return P4StorageStatus::Capacity;

  auto it = esp_partition_find(ESP_PARTITION_TYPE_ANY,
                               ESP_PARTITION_SUBTYPE_ANY, nullptr);
  for (const auto &region : kRegions) {
    if (!it)
      return P4StorageStatus::PartitionTable;
    const auto *p = esp_partition_get(it);
    if (!p || p->flash_chip != chip || p->type != region.type ||
        p->subtype != region.subtype || p->address != region.start ||
        p->size != region.size || p->readonly ||
        strcmp(p->label, region.label) != 0) {
      esp_partition_iterator_release(it);
      return P4StorageStatus::PartitionTable;
    }
    it = esp_partition_next(it);
  }
  if (it) {
    esp_partition_iterator_release(it);
    return P4StorageStatus::PartitionTable;
  }
  const auto *running = esp_ota_get_running_partition();
  if (!running || running->flash_chip != chip ||
      running->type != ESP_PARTITION_TYPE_APP || running->size != 0x3c0000 ||
      running->readonly ||
      !((running->address == 0x10000 && running->subtype == 0x10) ||
        (running->address == 0x410000 && running->subtype == 0x11)))
    return P4StorageStatus::BootSlot;
  return P4StorageStatus::Ready;
}
} // namespace

P4StorageStatus p4_storage_status() { return status.load(); }

const char *p4_storage_message() {
  switch (p4_storage_status()) {
  case P4StorageStatus::Ready:
    return "NOR capacity, layout, boot slot and NVS verified";
  case P4StorageStatus::FlashRead:
    return "NOR identification or size read failed";
  case P4StorageStatus::Capacity:
    return "NOR capacity differs from firmware or image header";
  case P4StorageStatus::PartitionTable:
    return "unexpected P4 partition table";
  case P4StorageStatus::BootSlot:
    return "unexpected P4 boot slot";
  case P4StorageStatus::Nvs:
    return "NVS initialization failed, automatic erase suppressed";
  default:
    return "NVS startup hook missing";
  }
}

extern "C" esp_err_t __real_nvs_flash_init();
extern "C" esp_err_t __wrap_nvs_flash_init() {
  const auto checked = check_flash();
  if (checked != P4StorageStatus::Ready) {
    status.store(checked);
    return ESP_ERR_INVALID_STATE;
  }
  const esp_err_t result = __real_nvs_flash_init();
  status.store(result == ESP_OK ? P4StorageStatus::Ready
                                : P4StorageStatus::Nvs);
  if (result == ESP_ERR_NVS_NO_FREE_PAGES ||
      result == ESP_ERR_NVS_NEW_VERSION_FOUND)
    return ESP_ERR_INVALID_STATE;
  return result;
}
} // namespace hexwallet
#endif
