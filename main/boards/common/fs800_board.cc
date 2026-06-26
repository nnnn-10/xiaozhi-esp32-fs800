#include "fs800_board.h"
#include "display.h"
#include "application.h"
#include "settings.h"

#include <esp_log.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#include <esp_random.h>
#include <font_awesome.h>

#include <mbedtls/ssl.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/debug.h>

#include <cstring>
#include <sstream>
#include <mutex>

static const char* TAG = "Fs800Board";

// AT command timeouts (ms)
static constexpr int AT_CMD_TIMEOUT = 3000;
static constexpr int FS800_BOOT_TIMEOUT = 15000;

// UART configuration
static constexpr int UART_TX_BUF_SIZE = 2048;
static constexpr int UART_RX_BUF_SIZE = 4096;
static constexpr int UART_QUEUE_SIZE = 16;

// Max AT command retries
static constexpr int AT_MAX_RETRIES = 3;

//=============================================================================
// Fs800Tcp
//=============================================================================

Fs800Tcp::Fs800Tcp(uart_port_t uart_num, Fs800Network* network)
    : uart_num_(uart_num), network_(network) {
}

Fs800Tcp::~Fs800Tcp() {
    if (network_->active_tcp_ == this) {
        network_->active_tcp_ = nullptr;
    }
}

bool Fs800Tcp::Connect(const std::string& host, int port) {
    ESP_LOGI(TAG, "Fs800Tcp::Connect to %s:%d (FS800 pre-configured)", host.c_str(), port);
    connected_ = true;
    last_error_ = 0;
    return true;
}

void Fs800Tcp::Disconnect() {
    ESP_LOGI(TAG, "Fs800Tcp::Disconnect");
    connected_ = false;
    if (disconnect_callback_) {
        disconnect_callback_();
    }
}

int Fs800Tcp::Send(const std::string& data) {
    if (!connected_) {
        ESP_LOGW(TAG, "Fs800Tcp::Send - not connected");
        last_error_ = -1;
        return -1;
    }

    int sent = uart_write_bytes(uart_num_, data.data(), data.size());
    if (sent < 0) {
        ESP_LOGE(TAG, "Fs800Tcp::Send - uart write error: %d", sent);
        last_error_ = sent;
    }
    return sent;
}

int Fs800Tcp::GetLastError() {
    return last_error_;
}

void Fs800Tcp::OnUartData(const uint8_t* data, size_t len) {
    if (!connected_ || !stream_callback_) return;
    std::string str(reinterpret_cast<const char*>(data), len);
    stream_callback_(str);
}

//=============================================================================
// Fs800Ssl - Software TLS over FS800 TCP tunnel
//=============================================================================

Fs800Ssl::Fs800Ssl(std::unique_ptr<Fs800Tcp> tcp, uart_port_t uart_num)
    : tcp_(std::move(tcp)), uart_num_(uart_num)
{
    ring_buf_ = new uint8_t[RING_SIZE];
    data_sem_ = xSemaphoreCreateBinary();
}

Fs800Ssl::~Fs800Ssl() {
    Disconnect();
    delete[] ring_buf_;
    if (data_sem_) vSemaphoreDelete(data_sem_);
}

int Fs800Ssl::BioSend(void* ctx, const unsigned char* buf, size_t len) {
    auto* self = static_cast<Fs800Ssl*>(ctx);
    int ret = self->tcp_->Send(std::string(reinterpret_cast<const char*>(buf), len));
    return (ret < 0) ? ret : (int)len;
}

int Fs800Ssl::BioRecv(void* ctx, unsigned char* buf, size_t len) {
    auto* self = static_cast<Fs800Ssl*>(ctx);

    // Wait for data in ring buffer
    if (self->ring_read_ == self->ring_write_) {
        for (int i = 0; i < 100; i++) {
            if (xSemaphoreTake(self->data_sem_, pdMS_TO_TICKS(10)) == pdTRUE) {
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(10));
            if (self->ring_read_ != self->ring_write_) break;
        }
        if (self->ring_read_ == self->ring_write_) {
            return MBEDTLS_ERR_SSL_WANT_READ;
        }
    }

    size_t to_copy;
    {
        portENTER_CRITICAL(&self->ring_lock_);
        size_t rd = self->ring_read_;
        size_t wr = self->ring_write_;

        size_t available;
        if (wr >= rd) {
            available = wr - rd;
        } else {
            available = RING_SIZE - rd;
        }

        to_copy = (len < available) ? len : available;
        std::memcpy(buf, self->ring_buf_ + rd, to_copy);
        self->ring_read_ = (rd + to_copy) % RING_SIZE;
        portEXIT_CRITICAL(&self->ring_lock_);
    }

    return (int)to_copy;
}

void Fs800Ssl::OnTcpData(const std::string& data) {
    // Debug: log first data during handshake
    if (!debug_logged_) {
        char hex[65];
        size_t dump_len = data.size() < 32 ? data.size() : 32;
        for (size_t j = 0; j < dump_len; j++) {
            snprintf(hex + j * 2, 3, "%02X", (uint8_t)data[j]);
        }
        ESP_LOGI(TAG, "FS800 raw data (first %d bytes): %s", (int)dump_len, hex);
        debug_logged_ = true;
    }

    // FS@ status line filter. FS800 injects ASCII lines
    // (FS@CSQ:19, FS@TCP CONNECTED, FS@TCP DISCONNECT, etc.)
    // into the UART stream at ANY position — not just the start.
    //
    // Strategy: scan every byte. When "FS@" is found, verify if
    // the following bytes (up to \n) are all printable ASCII.
    // If yes → strip. If no → it's coincidental TLS binary,
    // pass through.
    //
    // Cross-chunk safety: if a chunk ends with "FS@" (no \n),
    // save it. Next call prepends it.

    std::string work;
    if (pending_fs_) {
        work = pending_buf_ + data;
        pending_fs_ = false;
        pending_buf_.clear();
    } else {
        work = data;
    }

    const char* p = work.c_str();
    size_t len = work.size();
    std::string clean;
    clean.reserve(len);

    for (size_t i = 0; i < len; ) {
        // Look for "FS@" at current position
        if (i + 2 < len && p[i] == 'F' && p[i+1] == 'S' && p[i+2] == '@') {
            const char* nl = (const char*)memchr(p + i, '\n', len - i);
            if (!nl) {
                // No \n in this chunk. Save from FS@ onward for next call.
                pending_fs_ = true;
                pending_buf_ = std::string(p + i, len - i);
                break;
            }
            // Verify: bytes between FS@ and \n are all printable ASCII
            bool is_fs_line = true;
            for (const char* c = p + i + 3; c < nl; c++) {
                if ((uint8_t)*c < 0x20 && *c != '\r') {
                    is_fs_line = false;
                    break;
                }
            }
            if (is_fs_line) {
                std::string line(p + i, nl - (p + i));
                if (line.find("DISCONNECT") != std::string::npos) {
                    ESP_LOGW(TAG, "FS800 TCP DISCONNECT: %s", line.c_str());
                } else if (line.find("CSQ:") != std::string::npos) {
                    ESP_LOGI(TAG, "FS800 %s", line.c_str());
                }
                i = nl - p + 1;  // skip past \n
                continue;
            }
        }
        // Keep this byte
        clean += p[i++];
    }

    // Write clean data to ring buffer (with spinlock for multi-core safety)
    if (!clean.empty()) {
        portENTER_CRITICAL(&ring_lock_);
        for (char c : clean) {
            size_t next = (ring_write_ + 1) % RING_SIZE;
            if (next == ring_read_) ring_read_ = (ring_read_ + 1) % RING_SIZE;
            ring_buf_[ring_write_] = (uint8_t)c;
            ring_write_ = next;
        }
        portEXIT_CRITICAL(&ring_lock_);
        xSemaphoreGive(data_sem_);
    }
}

void Fs800Ssl::RecvTaskEntry(void* arg) {
    auto* self = static_cast<Fs800Ssl*>(arg);
    self->RecvTask();
}

void Fs800Ssl::RecvTask() {
    uint8_t buf[4096];
    TickType_t last_ping = xTaskGetTickCount();

    while (handshake_done_ && ssl_ctx_ != nullptr) {
        auto* ssl = static_cast<mbedtls_ssl_context*>(ssl_ctx_);
        int ret = mbedtls_ssl_read(ssl, buf, sizeof(buf));
        if (ret > 0 && stream_callback_) {
            stream_callback_(std::string(reinterpret_cast<char*>(buf), ret));
            last_ping = xTaskGetTickCount();  // data flowing → reset keepalive
        } else if (ret == 0) {
            break;
        } else if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
                   ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (ret != MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                ESP_LOGE(TAG, "SSL read error: -0x%x (ring: read=%u write=%u)",
                         -ret, (unsigned)ring_read_, (unsigned)ring_write_);
                char dump[257] = {};
                size_t start = (ring_read_ >= 128) ? (ring_read_ - 128) : (RING_SIZE + ring_read_ - 128);
                for (size_t j = 0; j < 128 && j < RING_SIZE; j++) {
                    snprintf(dump + j * 2, 3, "%02X", ring_buf_[(start + j) % RING_SIZE]);
                }
                ESP_LOGE(TAG, "Ring tail: %s", dump);
            }
            break;
        }

        // WebSocket Ping keepalive every 20s.
        // API LB idle timeout ≈ 65s. 20s ensures 3 pings per window.
        if (xTaskGetTickCount() - last_ping > pdMS_TO_TICKS(20000)) {
            // WebSocket Ping frame: FIN + opcode 0x9 + mask + len 0
            // Mask key MUST be random (RFC 6455 §5.3). All-zero = illegal.
            uint32_t r = esp_random();
            uint8_t ping[] = {
                0x89, 0x80, 0x00,                          // header
                (uint8_t)(r >> 24), (uint8_t)(r >> 16),    // mask key [0..3]
                (uint8_t)(r >> 8),  (uint8_t)(r)
            };
            int wret = mbedtls_ssl_write(ssl, ping, sizeof(ping));
            if (wret > 0) {
                ESP_LOGI(TAG, "WS Ping sent, keepalive OK");
            } else {
                ESP_LOGE(TAG, "Ping SSL write: -0x%x", -wret);
                break;
            }
            last_ping = xTaskGetTickCount();
        }
        vTaskDelay(pdMS_TO_TICKS(1));
    }

    handshake_done_ = false;
    if (disconnect_callback_) {
        disconnect_callback_();
    }
    vTaskDelete(NULL);
}

bool Fs800Ssl::Connect(const std::string& host, int port) {
    ESP_LOGI(TAG, "Fs800Ssl::Connect to %s:%d (TLS)", host.c_str(), port);

    // Step 1: Set up underlying TCP (no-op for pre-configured FS800)
    tcp_->Connect(host, port);

    // Set up TCP data forwarding to our SSL buffer
    tcp_->OnStream([this](const std::string& data) {
        OnTcpData(data);
    });

    // Step 2: Initialize mbedtls
    ring_read_ = ring_write_ = 0;
    auto* entropy = new mbedtls_entropy_context;
    auto* drbg = new mbedtls_ctr_drbg_context;
    auto* cacert = new mbedtls_x509_crt;
    auto* conf = new mbedtls_ssl_config;
    auto* ssl = new mbedtls_ssl_context;

    entropy_ = entropy;
    drbg_ = drbg;
    cacert_ = cacert;
    ssl_conf_ = conf;
    ssl_ctx_ = ssl;

    mbedtls_entropy_init(entropy);
    mbedtls_ctr_drbg_init(drbg);
    mbedtls_x509_crt_init(cacert);
    mbedtls_ssl_init(ssl);
    mbedtls_ssl_config_init(conf);

    int ret = mbedtls_ctr_drbg_seed(drbg, mbedtls_entropy_func, entropy, NULL, 0);
    if (ret != 0) {
        ESP_LOGE(TAG, "mbedtls_ctr_drbg_seed failed: -0x%x", -ret);
        last_error_ = ret;
        return false;
    }

    ret = mbedtls_ssl_config_defaults(conf,
        MBEDTLS_SSL_IS_CLIENT,
        MBEDTLS_SSL_TRANSPORT_STREAM,
        MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) {
        ESP_LOGE(TAG, "mbedtls_ssl_config_defaults failed: -0x%x", -ret);
        last_error_ = ret;
        return false;
    }

    // Accept any server certificate (FS800 can't validate certs properly)
    mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
    mbedtls_ssl_conf_ca_chain(conf, cacert, NULL);
    mbedtls_ssl_conf_rng(conf, mbedtls_ctr_drbg_random, drbg);

    ret = mbedtls_ssl_setup(ssl, conf);
    if (ret != 0) {
        ESP_LOGE(TAG, "mbedtls_ssl_setup failed: -0x%x", -ret);
        last_error_ = ret;
        return false;
    }

    mbedtls_ssl_set_bio(ssl, this, BioSend, BioRecv, NULL);
    mbedtls_ssl_set_hostname(ssl, host.c_str());

    // Step 3: Flush stale UART data before starting TLS handshake.
    // FS800 may still be sending status text from previous connection.
    debug_logged_ = false;
    pending_fs_ = false;
    pending_buf_.clear();
    ring_read_ = ring_write_ = 0;
    {
        uint8_t drain[256];
        vTaskDelay(pdMS_TO_TICKS(100));
        while (uart_read_bytes(uart_num_, drain, sizeof(drain), pdMS_TO_TICKS(100)) > 0) {
            // Flushed
        }
    }

    // Step 4: TLS handshake
    ESP_LOGI(TAG, "Starting TLS handshake...");
    while ((ret = mbedtls_ssl_handshake(ssl)) != 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
            ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            char errbuf[128];
            mbedtls_strerror(ret, errbuf, sizeof(errbuf));
            ESP_LOGE(TAG, "TLS handshake failed: -0x%x (%s)", -ret, errbuf);
            last_error_ = ret;
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(1)); // Yield to feed WDT
    }

    ESP_LOGI(TAG, "TLS handshake successful");

    // Step 4: Start receive task for decrypted data
    handshake_done_ = true;
    connected_ = true;
    xTaskCreate(RecvTaskEntry, "fs800_ssl_rx", 10240, this, 5, &recv_task_);

    return true;
}

void Fs800Ssl::Disconnect() {
    handshake_done_ = false;
    connected_ = false;

    // Unblock RecvTask
    xSemaphoreGive(data_sem_);

    // Give RecvTask time to exit
    for (int i = 0; i < 20; i++) {
        if (recv_task_ == nullptr) break;
        xSemaphoreGive(data_sem_);
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    recv_task_ = nullptr;

    if (ssl_ctx_) {
        auto* ssl = static_cast<mbedtls_ssl_context*>(ssl_ctx_);
        mbedtls_ssl_close_notify(ssl);
        mbedtls_ssl_free(ssl);
        delete ssl;
        ssl_ctx_ = nullptr;
    }
    if (ssl_conf_) {
        auto* conf = static_cast<mbedtls_ssl_config*>(ssl_conf_);
        mbedtls_ssl_config_free(conf);
        delete conf;
        ssl_conf_ = nullptr;
    }
    if (cacert_) {
        auto* cacert = static_cast<mbedtls_x509_crt*>(cacert_);
        mbedtls_x509_crt_free(cacert);
        delete cacert;
        cacert_ = nullptr;
    }
    if (drbg_) {
        auto* drbg = static_cast<mbedtls_ctr_drbg_context*>(drbg_);
        mbedtls_ctr_drbg_free(drbg);
        delete drbg;
        drbg_ = nullptr;
    }
    if (entropy_) {
        auto* entropy = static_cast<mbedtls_entropy_context*>(entropy_);
        mbedtls_entropy_free(entropy);
        delete entropy;
        entropy_ = nullptr;
    }

    if (tcp_) {
        tcp_->Disconnect();
        tcp_.reset();
    }
}

int Fs800Ssl::Send(const std::string& data) {
    if (!connected_) {
        ESP_LOGW(TAG, "Fs800Ssl::Send - not connected");
        last_error_ = -1;
        return -1;
    }

    auto* ssl = static_cast<mbedtls_ssl_context*>(ssl_ctx_);
    int ret = mbedtls_ssl_write(ssl,
        reinterpret_cast<const unsigned char*>(data.data()),
        data.size());
    if (ret <= 0) {
        if (ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
            ESP_LOGE(TAG, "SSL write error: -0x%x", -ret);
        }
        last_error_ = ret;
    }
    return ret;
}

int Fs800Ssl::GetLastError() {
    return last_error_;
}

//=============================================================================
// Fs800Network
//=============================================================================

Fs800Network::Fs800Network(uart_port_t uart_num)
    : uart_num_(uart_num) {
}

Fs800Network::~Fs800Network() {
    Shutdown();
}

void Fs800Network::OnUartData(const uint8_t* data, size_t len) {
    if (active_tcp_ != nullptr) {
        active_tcp_->OnUartData(data, len);
    }
}

void Fs800Network::RxTaskEntry(void* arg) {
    auto* self = static_cast<Fs800Network*>(arg);
    self->RxTask();
}

void Fs800Network::RxTask() {
    ESP_LOGI(TAG, "Fs800Network RX task started");
    constexpr size_t buf_size = 2048;
    uint8_t* buf = new uint8_t[buf_size];

    while (running_) {
        int len = uart_read_bytes(uart_num_, buf, buf_size, pdMS_TO_TICKS(100));
        if (len > 0) {
            OnUartData(buf, len);
        }
    }

    delete[] buf;
    ESP_LOGI(TAG, "Fs800Network RX task stopped");
    vTaskDelete(NULL);
}

void Fs800Network::StartUartRxTask() {
    if (rx_task_ != nullptr) return;
    running_ = true;
    xTaskCreate(RxTaskEntry, "fs800_rx", 4096, this, 5, &rx_task_);
}

void Fs800Network::StopUartRxTask() {
    running_ = false;
    if (rx_task_ != nullptr) {
        vTaskDelay(pdMS_TO_TICKS(200));
        rx_task_ = nullptr;
    }
}

void Fs800Network::Shutdown() {
    StopUartRxTask();
    active_tcp_ = nullptr;
}

std::unique_ptr<Http> Fs800Network::CreateHttp(int connect_id) {
    // Not supported in FS800 NET mode
    return nullptr;
}

std::unique_ptr<Tcp> Fs800Network::CreateTcp(int connect_id) {
    if (active_tcp_ != nullptr) {
        ESP_LOGW(TAG, "CreateTcp: already have an active TCP connection");
    }
    auto tcp = std::make_unique<Fs800Tcp>(uart_num_, this);
    active_tcp_ = tcp.get();
    return tcp;
}

std::unique_ptr<Tcp> Fs800Network::CreateSsl(int connect_id) {
    // Software TLS over FS800 plain TCP tunnel
    auto tcp = std::make_unique<Fs800Tcp>(uart_num_, this);
    active_tcp_ = tcp.get();
    return std::make_unique<Fs800Ssl>(std::move(tcp), uart_num_);
}

std::unique_ptr<Udp> Fs800Network::CreateUdp(int connect_id) {
    return nullptr;
}

std::unique_ptr<Mqtt> Fs800Network::CreateMqtt(int connect_id) {
    return nullptr;
}

std::unique_ptr<WebSocket> Fs800Network::CreateWebSocket(int connect_id) {
    // Use the standard WebSocket class with our Fs800Tcp transport
    return std::make_unique<WebSocket>(this, connect_id);
}

//=============================================================================
// Fs800Board
//=============================================================================

Fs800Board::Fs800Board(gpio_num_t tx_pin, gpio_num_t rx_pin,
                       gpio_num_t power_pin, int baud_rate)
    : tx_pin_(tx_pin)
    , rx_pin_(rx_pin)
    , power_pin_(power_pin)
    , baud_rate_(baud_rate)
    , network_(std::make_unique<Fs800Network>(UART_NUM_1)) {
}

Fs800Board::~Fs800Board() {
    if (network_) {
        network_->Shutdown();
    }
}

std::string Fs800Board::GetBoardType() {
    return "fs800";
}

void Fs800Board::SetNetworkEventCallback(NetworkEventCallback callback) {
    network_event_callback_ = std::move(callback);
}

void Fs800Board::OnNetworkEvent(NetworkEvent event, const std::string& data) {
    switch (event) {
        case NetworkEvent::ModemDetecting:
            ESP_LOGI(TAG, "Detecting FS800...");
            break;
        case NetworkEvent::Connecting:
            ESP_LOGI(TAG, "Configuring FS800 NET mode...");
            break;
        case NetworkEvent::Connected:
            ESP_LOGI(TAG, "FS800 connected");
            break;
        case NetworkEvent::Disconnected:
            ESP_LOGW(TAG, "FS800 disconnected");
            break;
        case NetworkEvent::ModemErrorInitFailed:
            ESP_LOGE(TAG, "FS800 init failed");
            break;
        case NetworkEvent::ModemErrorTimeout:
            ESP_LOGE(TAG, "FS800 timeout");
            break;
        default:
            break;
    }

    if (network_event_callback_) {
        network_event_callback_(event, data);
    }
}

void Fs800Board::UartInit(uart_port_t uart_num, int baud) {
    uart_config_t uart_config = {
        .baud_rate = baud,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .rx_flow_ctrl_thresh = 0,
        .source_clk = UART_SCLK_DEFAULT,
    };

    ESP_ERROR_CHECK(uart_driver_install(uart_num,
        UART_RX_BUF_SIZE, UART_TX_BUF_SIZE,
        UART_QUEUE_SIZE, NULL, 0));

    ESP_ERROR_CHECK(uart_param_config(uart_num, &uart_config));
    ESP_ERROR_CHECK(uart_set_pin(uart_num, tx_pin_, rx_pin_,
        UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));
}

void Fs800Board::UartSendAt(const std::string& cmd) {
    std::string full_cmd = cmd + "\r\n";
    ESP_LOGI(TAG, "TX: %s", cmd.c_str());
    uart_write_bytes(UART_NUM_1, full_cmd.data(), full_cmd.size());
}

void Fs800Board::UartFlush() {
    // Drain any pending RX data
    uint8_t buf[256];
    while (uart_read_bytes(UART_NUM_1, buf, sizeof(buf), pdMS_TO_TICKS(100)) > 0) {
        // discard
    }
}

bool Fs800Board::UartWaitResponse(const std::string& expected, int timeout_ms) {
    char buf[512] = {};
    std::string accumulated;
    int64_t start = esp_timer_get_time();
    int64_t timeout_us = timeout_ms * 1000;

    while ((esp_timer_get_time() - start) < timeout_us) {
        int len = uart_read_bytes(UART_NUM_1, (uint8_t*)buf, sizeof(buf) - 1,
                                   pdMS_TO_TICKS(200));
        if (len > 0) {
            buf[len] = '\0';
            accumulated += buf;
            ESP_LOGD(TAG, "RX: %d bytes (total %d)", len, (int)accumulated.size());

            if (accumulated.find(expected) != std::string::npos) {
                ESP_LOGI(TAG, "Found expected response: %s", expected);
                return true;
            }
        }
    }

    ESP_LOGW(TAG, "Timeout waiting for: %s (got: %s)",
             expected.c_str(), accumulated.c_str());
    return false;
}

bool Fs800Board::ConfigureFs800(const std::string& host, int port) {
    ESP_LOGI(TAG, "ConfigureFs800: %s:%d", host.c_str(), port);
    OnNetworkEvent(NetworkEvent::Connecting);

    // Step 1: Test AT communication
    for (int i = 0; i < AT_MAX_RETRIES; i++) {
        UartFlush();
        UartSendAt("AT");
        if (UartWaitResponse("OK", AT_CMD_TIMEOUT)) {
            ESP_LOGI(TAG, "FS800 AT communication OK");
            break;
        }
        if (i == AT_MAX_RETRIES - 1) {
            ESP_LOGE(TAG, "FS800 not responding to AT");
            OnNetworkEvent(NetworkEvent::ModemErrorInitFailed);
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }

    // Step 2: Query module info
    UartFlush();
    UartSendAt("AT+VER");
    UartWaitResponse("OK", AT_CMD_TIMEOUT);
    vTaskDelay(pdMS_TO_TICKS(500));

    // Step 3: Set APN (empty = auto-detect from SIM)
    UartFlush();
    UartSendAt("AT+APN=");
    if (!UartWaitResponse("OK", AT_CMD_TIMEOUT)) {
        ESP_LOGW(TAG, "Failed to set APN (may use default)");
    }
    vTaskDelay(pdMS_TO_TICKS(500));

    // Step 4: Disable echo for transparent mode
    UartFlush();
    UartSendAt("AT+E=OFF");
    UartWaitResponse("OK", AT_CMD_TIMEOUT);
    vTaskDelay(pdMS_TO_TICKS(200));

    // Step 5: Set work mode to NET (TCP transparent) - YunDTU uses channel 1
    UartFlush();
    UartSendAt("AT+WKMOD1=NET");
    if (!UartWaitResponse("OK", AT_CMD_TIMEOUT)) {
        ESP_LOGE(TAG, "Failed to set NET mode");
        OnNetworkEvent(NetworkEvent::ModemErrorInitFailed);
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(500));

    // Step 6: Configure TCP target - YunDTU uses channel 1
    std::ostringstream cmd;
    cmd << "AT+SOCK1=TCP," << host << "," << port;
    UartFlush();
    UartSendAt(cmd.str());
    if (!UartWaitResponse("OK", AT_CMD_TIMEOUT)) {
        ESP_LOGE(TAG, "Failed to set TCP target");
        OnNetworkEvent(NetworkEvent::ModemErrorInitFailed);
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(500));

    // Step 7: Save settings & reboot FS800 into NET mode
    // AT+S saves parameters to flash and reboots FS800
    // After reboot, FS800 will auto-connect to configured TCP server
    ESP_LOGI(TAG, "Saving config and rebooting FS800...");
    UartFlush();
    UartSendAt("AT+S");

    // Don't wait for OK - FS800 will reboot
    vTaskDelay(pdMS_TO_TICKS(8000));

    // Step 8: Drain any boot messages FS800 may have sent during reboot
    ESP_LOGI(TAG, "Draining FS800 boot messages...");
    {
        uint8_t drain_buf[256];
        int drained = 0;
        while (true) {
            int len = uart_read_bytes(UART_NUM_1, drain_buf, sizeof(drain_buf),
                                       pdMS_TO_TICKS(200));
            if (len <= 0) break;
            drained += len;
        }
        ESP_LOGI(TAG, "Drained %d bytes of boot/startup data", drained);
    }

    // Give FS800 time to establish TCP connection after boot
    // YunDTU NET mode: after reboot, FS800 auto-connects to AT+SOCK1 target
    ESP_LOGI(TAG, "Waiting for FS800 to establish TCP connection...");
    vTaskDelay(pdMS_TO_TICKS(5000));

    // Step 9: Start UART RX task for transparent data forwarding
    network_->StartUartRxTask();

    fs800_ready_ = true;
    OnNetworkEvent(NetworkEvent::Connected);
    ESP_LOGI(TAG, "FS800 configured and ready");

    return true;
}

void Fs800Board::NetworkTaskEntry(void* arg) {
    auto* self = static_cast<Fs800Board*>(arg);
    self->NetworkTask();
    vTaskDelete(NULL);
}

void Fs800Board::NetworkTask() {
    OnNetworkEvent(NetworkEvent::ModemDetecting);

    // Initialize UART1
    UartInit(UART_NUM_1, baud_rate_);

    // Power up FS800 if power pin is configured
    if (power_pin_ != GPIO_NUM_NC) {
        gpio_config_t io_conf = {
            .pin_bit_mask = (1ULL << power_pin_),
            .mode = GPIO_MODE_OUTPUT,
            .pull_up_en = GPIO_PULLUP_DISABLE,
            .pull_down_en = GPIO_PULLDOWN_DISABLE,
            .intr_type = GPIO_INTR_DISABLE,
        };
        gpio_config(&io_conf);
        gpio_set_level(power_pin_, 1);
        vTaskDelay(pdMS_TO_TICKS(1000));

        // Toggle power key to start FS800 (active low pulse)
        gpio_set_level(power_pin_, 0);
        vTaskDelay(pdMS_TO_TICKS(1200));
        gpio_set_level(power_pin_, 1);
    }

    // Wait for FS800 to boot
    ESP_LOGI(TAG, "Waiting for FS800 to boot...");
    vTaskDelay(pdMS_TO_TICKS(FS800_BOOT_TIMEOUT));

    // FS800 is pre-configured via USB-TTL with NET mode + SOCK target.
    // Skip AT configuration, go straight to transparent data forwarding.
    ESP_LOGI(TAG, "FS800 pre-configured, starting RX task...");

    // Ensure websocket URL is set for FS800 (wss:// with TLS over TCP, port 443)
    {
        Settings ws_settings("websocket", true);
        std::string url = ws_settings.GetString("url");
        if (url.empty()) {
            url = "wss://api.tenclass.net/xiaozhi/v1/";
        }
        // Always force correct scheme and strip wrong port
        {
            size_t scheme_end = url.find("://");
            if (scheme_end != std::string::npos) {
                url = "wss" + url.substr(scheme_end); // Force wss://
            }
            // Strip port number, always use 443 (no explicit port in URL)
            size_t host_start = url.find("://") + 3;
            size_t port_colon = url.find(':', host_start);
            if (port_colon != std::string::npos) {
                size_t slash_after = url.find('/', port_colon);
                if (slash_after != std::string::npos) {
                    url = url.substr(0, port_colon) + url.substr(slash_after);
                } else {
                    url = url.substr(0, port_colon);
                }
            }
        }
        ws_settings.SetString("url", url);
        ESP_LOGI(TAG, "WebSocket URL: %s", url.c_str());
    }

    network_->StartUartRxTask();

    fs800_ready_ = true;
    OnNetworkEvent(NetworkEvent::Connected);
    ESP_LOGI(TAG, "FS800 ready (pre-configured NET mode)");
}

void Fs800Board::StartNetwork() {
    xTaskCreate(NetworkTaskEntry, "fs800_net", 4096, this, 5, NULL);
}

NetworkInterface* Fs800Board::GetNetwork() {
    return network_.get();
}

const char* Fs800Board::GetNetworkStateIcon() {
    if (!fs800_ready_) {
        return FONT_AWESOME_SIGNAL_OFF;
    }
    // In NET mode we can't query CSQ via AT without leaving transparent mode.
    // Assume good signal.
    return FONT_AWESOME_SIGNAL_GOOD;
}

void Fs800Board::SetPowerSaveLevel(PowerSaveLevel level) {
    (void)level;
}

std::string Fs800Board::GetBoardJson() {
    return "{\"type\":\"fs800\"}";
}

std::string Fs800Board::GetDeviceStatusJson() {
    return "{\"network\":\"4g\",\"module\":\"fs800\"}";
}
