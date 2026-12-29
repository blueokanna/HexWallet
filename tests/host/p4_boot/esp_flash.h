#pragma once
#include <stdint.h>

using esp_err_t = int;
enum { ESP_OK, ESP_FAIL, ESP_ERR_INVALID_STATE };
struct esp_flash_t {};
extern esp_flash_t *esp_flash_default_chip;
esp_err_t esp_flash_read_id(esp_flash_t *, uint32_t *);
esp_err_t esp_flash_get_physical_size(esp_flash_t *, uint32_t *);
esp_err_t esp_flash_get_size(esp_flash_t *, uint32_t *);
