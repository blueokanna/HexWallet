#undef NDEBUG
#include <cassert>
#include "esp_ota_ops.h"
#include "nvs_flash.h"
#include "P4Storage.h"

using namespace hexwallet;
static esp_flash_t chip;
esp_flash_t *esp_flash_default_chip = &chip;
static uint32_t id = 0xef4017, physical = HEXWALLET_FLASH_MIB << 20, mapped = physical;
static int calls = 0, nvs_result = ESP_OK;
static bool iterating = false;
static esp_partition_t parts[] = {
    {&chip,"nvs",1,2,0x9000,0x5000}, {&chip,"otadata",1,0,0xe000,0x2000},
    {&chip,"app0",0,16,0x10000,0x3c0000}, {&chip,"spiffs",1,0x82,0x3d0000,0x20000},
    {&chip,"nvs_keys",1,4,0x400000,0x1000}, {&chip,"app1",0,17,0x410000,0x3c0000},
#if HEXWALLET_FLASH_MIB == 8
    {&chip,"assets",1,0x83,0x7d0000,0x20000},
#else
    {&chip,"assets",1,0x83,0x800000,0x1800000},
#endif
    {&chip,"nvs",1,2,0x9000,0x5000}};
static unsigned count = 7;
static const esp_partition_t *running = &parts[2];
esp_err_t esp_flash_read_id(esp_flash_t *, uint32_t *value) { *value = id; return ESP_OK; }
esp_err_t esp_flash_get_physical_size(esp_flash_t *, uint32_t *value) { *value = physical; return ESP_OK; }
esp_err_t esp_flash_get_size(esp_flash_t *, uint32_t *value) { *value = mapped; return ESP_OK; }
esp_partition_iterator_t esp_partition_find(int type, int sub, const char *label) {
  assert(!iterating && type == 255 && sub == 255 && !label);
  iterating = true;
  return parts;
}
const esp_partition_t *esp_partition_get(esp_partition_iterator_t it) { return it; }
void esp_partition_iterator_release(esp_partition_iterator_t it) {
  assert(iterating && it);
  iterating = false;
}
esp_partition_iterator_t esp_partition_next(esp_partition_iterator_t it) {
  if (it + 1 != parts + count) return it + 1;
  esp_partition_iterator_release(it);
  return nullptr;
}
const esp_partition_t *esp_ota_get_running_partition() { return running; }
extern "C" esp_err_t __real_nvs_flash_init() { ++calls; return nvs_result; }
extern "C" esp_err_t __wrap_nvs_flash_init();

int main() {
  assert(p4_storage_status() == P4StorageStatus::Unchecked);
  auto rejected = [](P4StorageStatus expected) {
    assert(__wrap_nvs_flash_init() == ESP_ERR_INVALID_STATE);
    assert(!iterating && !calls && p4_storage_status() == expected);
  };
  const uint32_t bad_ids[] = {0, 0x00007f, 0xffffff, 0xff4017};
  for (uint32_t value : bad_ids) {
    id = value;
    rejected(P4StorageStatus::FlashRead);
  }
  id = HEXWALLET_FLASH_MIB == 8 ? 0xef4017 : 0xef4019;
  mapped /= 2;
  rejected(P4StorageStatus::Capacity);
  mapped *= 2;
  physical *= 2;
  rejected(P4StorageStatus::Capacity);
  physical /= 2;
  for (auto &p : parts) {
    if (&p == &parts[7]) break;
    p.address ^= 0x1000;
    rejected(P4StorageStatus::PartitionTable);
    p.address ^= 0x1000;
  }
  count = 6;
  rejected(P4StorageStatus::PartitionTable);
  count = 8;
  rejected(P4StorageStatus::PartitionTable);
  count = 7;
  running = nullptr;
  rejected(P4StorageStatus::BootSlot);
  running = &parts[0];
  rejected(P4StorageStatus::BootSlot);
  auto truncated = parts[2];
  truncated.size /= 2;
  running = &truncated;
  rejected(P4StorageStatus::BootSlot);
  running = &parts[2];
  assert(__wrap_nvs_flash_init() == ESP_OK && calls == 1);
  running = &parts[5];
  assert(__wrap_nvs_flash_init() == ESP_OK && calls == 2 && p4_storage_status() == P4StorageStatus::Ready);
  nvs_result = ESP_ERR_NVS_NO_FREE_PAGES;
  assert(__wrap_nvs_flash_init() == ESP_ERR_INVALID_STATE && p4_storage_status() == P4StorageStatus::Nvs);
  nvs_result = ESP_ERR_NVS_NEW_VERSION_FOUND;
  assert(__wrap_nvs_flash_init() == ESP_ERR_INVALID_STATE && p4_storage_status() == P4StorageStatus::Nvs);
  nvs_result = ESP_FAIL;
  assert(__wrap_nvs_flash_init() == ESP_FAIL && p4_storage_status() == P4StorageStatus::Nvs);
}
