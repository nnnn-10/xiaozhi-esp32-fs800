#ifndef FS800_BOARD_H
#define FS800_BOARD_H

#include <memory>
#include <string>
#include <functional>
#include <atomic>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/event_groups.h>
#include <driver/gpio.h>
#include <driver/uart.h>

#include <tcp.h>
#include <web_socket.h>
#include <network_interface.h>
#include "board.h"

class Fs800Network;

/**
 * @brief FS800 TCP transport using UART transparent mode.
 * 
 * FS800 in NET mode auto-connects to a pre-configured TCP server.
 * All UART data is transparently forwarded to/from the TCP socket.
 */
class Fs800Tcp : public Tcp {
public:
    Fs800Tcp(uart_port_t uart_num, Fs800Network* network);
    ~Fs800Tcp();

    bool Connect(const std::string& host, int port) override;
    void Disconnect() override;
    int Send(const std::string& data) override;
    int GetLastError() override;

    // Called by Fs800Network when data arrives from UART RX
    void OnUartData(const uint8_t* data, size_t len);

private:
    uart_port_t uart_num_;
    Fs800Network* network_;
    int last_error_ = 0;
};

/**
 * @brief SSL/TLS wrapper over Fs800Tcp transport.
 * 
 * Performs TLS encryption/decryption in software on ESP32,
 * using mbedtls over the FS800 UART TCP tunnel.
 * This allows wss:// connections through FS800's plain TCP.
 */
class Fs800Ssl : public Tcp {
public:
    Fs800Ssl(std::unique_ptr<Fs800Tcp> tcp, uart_port_t uart_num);
    ~Fs800Ssl();

    bool Connect(const std::string& host, int port) override;
    void Disconnect() override;
    int Send(const std::string& data) override;
    int GetLastError() override;

private:
    std::unique_ptr<Fs800Tcp> tcp_;
    uart_port_t uart_num_;
    int last_error_ = 0;

    // mbedtls
    void* ssl_ctx_ = nullptr;  // mbedtls_ssl_context*
    void* ssl_conf_ = nullptr; // mbedtls_ssl_config*
    void* cacert_ = nullptr;   // mbedtls_x509_crt*
    void* drbg_ = nullptr;     // mbedtls_ctr_drbg_context*
    void* entropy_ = nullptr;  // mbedtls_entropy_context*

    // Ring buffer for incoming raw data (UART → SSL decryption)
    static constexpr size_t RING_SIZE = 16384;
    uint8_t* ring_buf_ = nullptr;
    volatile size_t ring_read_ = 0;
    volatile size_t ring_write_ = 0;
    SemaphoreHandle_t data_sem_ = nullptr;
    portMUX_TYPE ring_lock_ = portMUX_INITIALIZER_UNLOCKED;

    // Receive task
    TaskHandle_t recv_task_ = nullptr;
    bool handshake_done_ = false;
    bool debug_logged_ = false;

    // FS@ line straddles UART reads? Track partial for next call
    bool pending_fs_ = false;
    std::string pending_buf_;

    static void RecvTaskEntry(void* arg);
    void RecvTask();
    void OnTcpData(const std::string& data);

    // mbedtls BIO callbacks
    static int BioSend(void* ctx, const unsigned char* buf, size_t len);
    static int BioRecv(void* ctx, unsigned char* buf, size_t len);
};

/**
 * @brief FS800 NetworkInterface implementation.
 * 
 * Returns Fs800Tcp instances for TCP connections.
 * WebSocket class will use Fs800Tcp as transport layer.
 */
class Fs800Network : public NetworkInterface {
public:
    explicit Fs800Network(uart_port_t uart_num);
    ~Fs800Network();

    std::unique_ptr<Http> CreateHttp(int connect_id = -1) override;
    std::unique_ptr<Tcp> CreateTcp(int connect_id = -1) override;
    std::unique_ptr<Tcp> CreateSsl(int connect_id = -1) override;
    std::unique_ptr<Udp> CreateUdp(int connect_id = -1) override;
    std::unique_ptr<Mqtt> CreateMqtt(int connect_id = -1) override;
    std::unique_ptr<WebSocket> CreateWebSocket(int connect_id = -1) override;

    // UART receive task
    void StartUartRxTask();
    void StopUartRxTask();
    void OnUartData(const uint8_t* data, size_t len);

    // Shutdown / restart for mode switching
    void Shutdown();

private:
    uart_port_t uart_num_;
    std::atomic<bool> running_{false};
    TaskHandle_t rx_task_ = nullptr;
    Fs800Tcp* active_tcp_ = nullptr;  // Single active TCP connection

    static void RxTaskEntry(void* arg);
    void RxTask();

    friend class Fs800Tcp;
};

/**
 * @brief FS800 4G module board driver (EzDTU firmware).
 * 
 * Uses EzDTU AT commands to configure NET transparent mode,
 * then provides a UART-based TCP transport for WebSocket.
 * 
 * Wiring: FS800 TX → ESP32 IO18 (UART1 RX)
 *         FS800 RX → ESP32 IO17 (UART1 TX)
 */
class Fs800Board : public Board {
public:
    Fs800Board(gpio_num_t tx_pin, gpio_num_t rx_pin,
               gpio_num_t power_pin = GPIO_NUM_NC,
               int baud_rate = 115200);
    ~Fs800Board();

    // Board interface
    std::string GetBoardType() override;
    void StartNetwork() override;
    NetworkInterface* GetNetwork() override;
    const char* GetNetworkStateIcon() override;
    void SetNetworkEventCallback(NetworkEventCallback callback) override;
    void SetPowerSaveLevel(PowerSaveLevel level) override;
    AudioCodec* GetAudioCodec() override { return nullptr; }
    std::string GetBoardJson() override;
    std::string GetDeviceStatusJson() override;

    // FS800-specific
    bool ConfigureFs800(const std::string& host, int port);

private:
    gpio_num_t tx_pin_;
    gpio_num_t rx_pin_;
    gpio_num_t power_pin_;
    int baud_rate_;
    std::unique_ptr<Fs800Network> network_;
    NetworkEventCallback network_event_callback_;

    bool fs800_ready_ = false;

    void OnNetworkEvent(NetworkEvent event, const std::string& data = "");

    // Network init task
    static void NetworkTaskEntry(void* arg);
    void NetworkTask();

    // UART helpers for AT command mode
    void UartSendAt(const std::string& cmd);
    bool UartWaitResponse(const std::string& expected, int timeout_ms);
    void UartFlush();
    void UartInit(uart_port_t uart_num, int baud);
};

#endif // FS800_BOARD_H
