#include "driver/gpio.h"
#include "esp_log.h"

static const char *TAG = "PA_EN";
#define PA_gpio   GPIO_NUM_21

// 强制让这两个函数以 C 语言的符号表导出，确保 application.cc 能无缝链接
void init_PA_gpio(void)
{
    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << PA_gpio), 
        .mode = GPIO_MODE_OUTPUT,              
        .pull_up_en = GPIO_PULLUP_DISABLE,     
        .pull_down_en = GPIO_PULLDOWN_DISABLE, 
        .intr_type = GPIO_INTR_DISABLE         
    };
    
    ESP_ERROR_CHECK(gpio_config(&io_conf));

    // 默认低电平保持静音
    ESP_ERROR_CHECK(gpio_set_level(PA_gpio, 0));

    ESP_LOGI(TAG, "GPIO 21 (PA_EN) 初始化完成，默认低电平保持静音");
}

void PA_gpio_pull(bool enable)
{
    ESP_ERROR_CHECK(gpio_set_level(PA_gpio, enable));
}