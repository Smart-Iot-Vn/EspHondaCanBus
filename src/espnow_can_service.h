#pragma once

#include <Arduino.h>
#include <atomic>
#include <esp_now.h>
#include <WiFi.h>
#include <functional>
#include <esp_idf_version.h>
#include "can_protocol.h"

typedef std::function<void(const CanPacket &packet)> EspNowCanPacketCallback;

struct EspNowPeerConfig {
    uint8_t mac[CAN_MAC_LEN];
    uint8_t lmk[CAN_KEY_LEN];
    bool    encrypt;
};

struct EspNowSecurityConfig {
    bool        enabled;
    uint8_t     pmk[CAN_KEY_LEN];
    uint8_t     hmacKey[CAN_KEY_LEN];
    CanNodeRole senderRole;
    uint32_t    sessionEpoch;
};

class EspNowCanService {
public:
    static constexpr size_t kMaxTrustedPeers = 6;

    EspNowCanService();
    ~EspNowCanService();

    EspNowCanService(const EspNowCanService &) = delete;
    EspNowCanService &operator=(const EspNowCanService &) = delete;

    // Chế độ legacy (mặc định không mã hóa nếu peerMac == nullptr) - giữ tương thích các example cũ
    bool begin(const uint8_t *peerMac = nullptr,
               uint8_t channel = CAN_ESPNOW_DEFAULT_CHANNEL,
               wifi_power_t txPower = WIFI_POWER_11dBm);

    // Chế độ bảo mật: Unicast AES-128 CCMP (PMK + LMK) + Whitelist MAC + HMAC-SHA256 + Anti-Replay
    bool beginSecured(const EspNowSecurityConfig &securityConfig,
                      const EspNowPeerConfig *peers = nullptr,
                      size_t peerCount = 0,
                      uint8_t channel = CAN_ESPNOW_DEFAULT_CHANNEL,
                      wifi_power_t txPower = WIFI_POWER_11dBm);

    void end();

    bool addTrustedPeer(const uint8_t mac[CAN_MAC_LEN],
                        const uint8_t lmk[CAN_KEY_LEN],
                        bool encrypt = true);
    bool removeTrustedPeer(const uint8_t mac[CAN_MAC_LEN]);
    void clearTrustedPeers();
    size_t getTrustedPeerCount() const;
    bool getTrustedPeerInfo(size_t index,
                            uint8_t outMac[CAN_MAC_LEN],
                            bool *outHasSession = nullptr,
                            bool *outBackedOff = nullptr) const;
    bool getLocalMac(uint8_t outMac[CAN_MAC_LEN]) const;
    bool getLastRxMac(uint8_t outMac[CAN_MAC_LEN]) const;
    bool isSecurityEnabled() const { return _security.enabled; }

    bool setTxPower(wifi_power_t txPower);
    wifi_power_t getTxPower() const { return _txPower; }

    // Xử lý queue RX an toàn trong ngữ cảnh loop()/task chính để gọi callback onPacket()
    void update();

    bool sendPacket(const CanPacket &packet);
    bool sendPacketTo(const uint8_t targetMac[CAN_MAC_LEN], const CanPacket &packet);
    bool sendHeartbeat(CanBusState busState,
                       CanBitrate bitrate,
                       CanMode mode,
                       uint32_t totalFrames);
    bool sendRaw(const uint8_t *data, size_t length);

    bool receivePacket(CanPacket &outPacket, TickType_t waitTicks = 0);
    void onPacket(EspNowCanPacketCallback cb) { _onPacketCb = cb; }

    uint8_t getChannel() const { return _channel; }
    bool isInitialized() const { return _isInitialized; }
    bool isConnected(uint32_t timeoutMs = 2000) const;

    uint32_t getPacketsSent() const { return _packetsSent.load(); }
    uint32_t getPacketsFailed() const { return _packetsFailed.load(); }
    uint32_t getPacketsReceived() const { return _packetsReceived.load(); }
    uint32_t getPacketsDropped() const { return _packetsDropped.load(); }
    uint32_t getPacketsUntrustedMac() const { return _packetsUntrustedMac.load(); }
    uint32_t getPacketsAuthFailed() const { return _packetsAuthFailed.load(); }
    uint32_t getPacketsReplayRejected() const { return _packetsReplayRejected.load(); }

private:
    static constexpr size_t   kRxQueueLength = 64;
    static constexpr uint8_t  kMaxRxDispatchPerUpdate = 64;
    static constexpr uint8_t  kOfflinePeerFailThreshold = 40;
    static constexpr uint32_t kOfflinePeerProbeMs = 200;

    struct TrustedPeerSlot {
        bool     active;
        uint8_t  mac[CAN_MAC_LEN];
        uint8_t  lmk[CAN_KEY_LEN];
        bool     encrypt;
        bool     hasSession;
        uint32_t lastEpoch;
        uint32_t highestWireSeq;
        uint32_t replayMask;
        uint32_t lastControlEpoch;
        uint32_t highestControlSeq;
        uint8_t  consecutiveTxFailures;
        bool     txBackedOff;
        uint32_t lastTxAttemptMs;
    };

    struct RxEnvelopeItem {
        uint8_t srcMac[CAN_MAC_LEN];
        uint8_t rawLen;
        uint8_t raw[sizeof(SecureCanEnvelope)];
    };

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
    static void onDataSentStatic(const esp_now_send_info_t *info, esp_now_send_status_t status);
    static void onDataRecvStatic(const esp_now_recv_info_t *info, const uint8_t *data, int len);
#else
    static void onDataSentStatic(const uint8_t *mac, esp_now_send_status_t status);
    static void onDataRecvStatic(const uint8_t *mac, const uint8_t *data, int len);
#endif
    static void enqueueReceivedData(const uint8_t *srcMac, const uint8_t *data, int len);
    static void handleSendResult(const uint8_t *destMac, esp_now_send_status_t status);

    bool initRadioAndEspNow(uint8_t channel, wifi_power_t txPower);
    bool registerEspNowPeer(const TrustedPeerSlot &slot);
    int findPeerIndexLocked(const uint8_t mac[CAN_MAC_LEN]) const;
    bool dequeueAndVerify(CanPacket &outPacket, uint8_t outSrcMac[CAN_MAC_LEN], TickType_t waitTicks);
    bool verifyAndExtractSecure(const RxEnvelopeItem &item, CanPacket &outPacket);
    void buildSecureEnvelope(const CanPacket &packet, SecureCanEnvelope &outEnv);
    bool computeHmacTag(const SecureCanEnvelope &env, uint8_t outTag[CAN_HMAC_TAG_LEN]) const;
    static bool isValidUnicastMac(const uint8_t mac[CAN_MAC_LEN]);
    static bool constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len);

    static EspNowCanService *s_instance;

    uint8_t _peerAddress[CAN_MAC_LEN];
    uint8_t _channel;
    wifi_power_t _txPower;
    bool _isInitialized;

    EspNowSecurityConfig _security;
    TrustedPeerSlot _peers[kMaxTrustedPeers];
    mutable portMUX_TYPE _peerMux;
    uint32_t _txWireSeq;
    uint8_t _lastValidRxMac[CAN_MAC_LEN];

    QueueHandle_t _rxPacketQueue;
    EspNowCanPacketCallback _onPacketCb;

    std::atomic<uint32_t> _packetsSent;
    std::atomic<uint32_t> _packetsFailed;
    std::atomic<uint32_t> _packetsReceived;
    std::atomic<uint32_t> _packetsDropped;
    std::atomic<uint32_t> _packetsUntrustedMac;
    std::atomic<uint32_t> _packetsAuthFailed;
    std::atomic<uint32_t> _packetsReplayRejected;
    std::atomic<uint32_t> _lastRxTime;
};
