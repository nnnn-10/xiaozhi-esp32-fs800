#include "dual_network_board.h"
#include "application.h"
#include "display.h"
#include "assets/lang_config.h"
#include "settings.h"
#include <esp_log.h>

static const char *TAG = "DualNetworkBoard";

DualNetworkBoard::DualNetworkBoard(gpio_num_t ml307_tx_pin, gpio_num_t ml307_rx_pin, gpio_num_t ml307_dtr_pin, int32_t default_net_type,
                                   gpio_num_t fs800_tx_pin, gpio_num_t fs800_rx_pin, gpio_num_t fs800_power_pin) 
    : Board(), 
      ml307_tx_pin_(ml307_tx_pin), 
      ml307_rx_pin_(ml307_rx_pin), 
      ml307_dtr_pin_(ml307_dtr_pin),
      fs800_tx_pin_(fs800_tx_pin),
      fs800_rx_pin_(fs800_rx_pin),
      fs800_power_pin_(fs800_power_pin) {
    
    // 从Settings加载网络类型
    network_type_ = LoadNetworkTypeFromSettings(default_net_type);
    
    // 只初始化当前网络类型对应的板卡
    InitializeCurrentBoard();
}

NetworkType DualNetworkBoard::LoadNetworkTypeFromSettings(int32_t default_net_type) {
    Settings settings("network", true);
    int network_type = settings.GetInt("type", default_net_type); // 0=WiFi, 1=ML307, 2=FS800
    if (network_type == 2) return NetworkType::FS800;
    if (network_type == 1) return NetworkType::ML307;
    return NetworkType::WIFI;
}

void DualNetworkBoard::SaveNetworkTypeToSettings(NetworkType type) {
    Settings settings("network", true);
    int network_type;
    switch (type) {
        case NetworkType::FS800: network_type = 2; break;
        case NetworkType::ML307: network_type = 1; break;
        default:                network_type = 0; break;
    }
    settings.SetInt("type", network_type);
}

void DualNetworkBoard::InitializeCurrentBoard() {
    if (network_type_ == NetworkType::ML307) {
        ESP_LOGI(TAG, "Initialize ML307 board");
        current_board_ = std::make_unique<Ml307Board>(ml307_tx_pin_, ml307_rx_pin_, ml307_dtr_pin_);
    } else if (network_type_ == NetworkType::FS800) {
        ESP_LOGI(TAG, "Initialize FS800 board (TX=%d, RX=%d)",
                 fs800_tx_pin_, fs800_rx_pin_);
        current_board_ = std::make_unique<Fs800Board>(fs800_tx_pin_, fs800_rx_pin_, fs800_power_pin_, 57600);
    } else {
        ESP_LOGI(TAG, "Initialize WiFi board");
        current_board_ = std::make_unique<WifiBoard>();
    }
}

void DualNetworkBoard::SwitchNetworkType() {
    auto display = GetDisplay();
    // Cycle: WiFi → ML307 → FS800 → WiFi
    // Skip ML307 if its pins are not configured
    switch (network_type_) {
        case NetworkType::WIFI:
            if (ml307_tx_pin_ != GPIO_NUM_NC) {
                SaveNetworkTypeToSettings(NetworkType::ML307);
                display->ShowNotification(Lang::Strings::SWITCH_TO_4G_NETWORK);
            } else {
                SaveNetworkTypeToSettings(NetworkType::FS800);
                display->ShowNotification("Switch to FS800");
            }
            break;
        case NetworkType::ML307:
            SaveNetworkTypeToSettings(NetworkType::FS800);
            display->ShowNotification("Switch to FS800");
            break;
        case NetworkType::FS800:
            SaveNetworkTypeToSettings(NetworkType::WIFI);
            display->ShowNotification(Lang::Strings::SWITCH_TO_WIFI_NETWORK);
            break;
    }
    vTaskDelay(pdMS_TO_TICKS(1000));
    auto& app = Application::GetInstance();
    app.Reboot();
}

 
std::string DualNetworkBoard::GetBoardType() {
    return current_board_->GetBoardType();
}

void DualNetworkBoard::StartNetwork() {
    auto display = Board::GetInstance().GetDisplay();
    
    if (network_type_ == NetworkType::WIFI) {
        display->SetStatus(Lang::Strings::CONNECTING);
    } else {
        display->SetStatus(Lang::Strings::DETECTING_MODULE);
    }
    current_board_->StartNetwork();
}

void DualNetworkBoard::SetNetworkEventCallback(NetworkEventCallback callback) {
    // Forward the callback to the current board
    current_board_->SetNetworkEventCallback(std::move(callback));
}

NetworkInterface* DualNetworkBoard::GetNetwork() {
    return current_board_->GetNetwork();
}

const char* DualNetworkBoard::GetNetworkStateIcon() {
    return current_board_->GetNetworkStateIcon();
}

void DualNetworkBoard::SetPowerSaveLevel(PowerSaveLevel level) {
    current_board_->SetPowerSaveLevel(level);
}

std::string DualNetworkBoard::GetBoardJson() {   
    return current_board_->GetBoardJson();
}

std::string DualNetworkBoard::GetDeviceStatusJson() {
    return current_board_->GetDeviceStatusJson();
}
