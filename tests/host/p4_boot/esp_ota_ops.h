#pragma once
#include "esp_flash.h"

enum { ESP_PARTITION_TYPE_APP = 0, ESP_PARTITION_TYPE_ANY = 255, ESP_PARTITION_SUBTYPE_ANY = 255 };
struct esp_partition_t {
  esp_flash_t *flash_chip;
  const char *label;
  uint8_t type, subtype;
  uint32_t address, size;
  bool readonly = false;
};
using esp_partition_iterator_t = const esp_partition_t *;
esp_partition_iterator_t esp_partition_find(int, int, const char *);
const esp_partition_t *esp_partition_get(esp_partition_iterator_t);
esp_partition_iterator_t esp_partition_next(esp_partition_iterator_t);
void esp_partition_iterator_release(esp_partition_iterator_t);
const esp_partition_t *esp_ota_get_running_partition();
