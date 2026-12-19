#include "espnow_can_service.h"
#include <cstddef>
#include <esp_wifi.h>
#include <mbedtls/md.h>

EspNowCanService *EspNowCanService::s_instance = nullptr;

EspNowCanService::EspNowCanService()
    : _channel(CAN_ESPNOW_DEFAULT_CHANNEL),
      _txPower(WIFI_POWER_11dBm),
      _isInitialized(false),
      _security{},
      _peers{},
      _peerMux(portMUX_INITIALIZER_UNLOCKED),
      _txWireSeq(0),
      _lastValidRxMac{0},
      _rxPacketQueue(nullptr),
      _onPacketCb(nullptr),
      _packetsSent(0),
      _packetsFailed(0),
      _packetsReceived(0),
      _packetsDropped(0),
      _packetsUntrustedMac(0),
      _packetsAuthFailed(0),
      _packetsReplayRejected(0),
      _lastRxTime(0) {
    memset(_peerAddress, 0xFF, sizeof(_peerAddress));
    s_instance = this;
}

EspNowCanService::~EspNowCanService() {
    end();
    if (s_instance == this) {
        s_instance = nullptr;
    }
}

bool EspNowCanService::isValidUnicastMac(const uint8_t mac[CAN_MAC_LEN]) {
    if (mac == nullptr) {
        return false;
    }
    bool allZero = true;
    bool allFf = true;
    for (size_t i = 0; i < CAN_MAC_LEN; ++i) {
        if (mac[i] != 0x00) {
            allZero = false;
        }
        if (mac[i] != 0xFF) {
            allFf = false;
        }
    }
    // Bit 0 của byte đầu MAC là multicast/broadcast bit -> unicast phải = 0
    bool isMulticast = (mac[0] & 0x01) != 0;
    return (!allZero && !allFf && !isMulticast);
}

bool EspNowCanService::constantTimeEqual(const uint8_t *a, const uint8_t *b, size_t len) {
    if (a == nullptr || b == nullptr) {
        return false;
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return (diff == 0);
}

int EspNowCanService::findPeerIndexLocked(const uint8_t mac[CAN_MAC_LEN]) const {
    if (mac == nullptr) {
        return -1;
    }
    for (size_t i = 0; i < kMaxTrustedPeers; ++i) {
        if (_peers[i].active && memcmp(_peers[i].mac, mac, CAN_MAC_LEN) == 0) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

bool EspNowCanService::initRadioAndEspNow(uint8_t channel, wifi_power_t txPower) {
    _channel = (channel >= 1 && channel <= 13) ? channel : CAN_ESPNOW_DEFAULT_CHANNEL;
    _txPower = txPower;

    _rxPacketQueue = xQueueCreate(kRxQueueLength, sizeof(RxEnvelopeItem));
    if (_rxPacketQueue == nullptr) {
        end();
        return false;
    }

    WiFi.mode(WIFI_STA);
    WiFi.disconnect(false, true);

    esp_wifi_set_ps(WIFI_PS_NONE);
    esp_wifi_set_max_tx_power(static_cast<int8_t>(_txPower));

    // Khóa kênh WiFi (mặc định Channel 2) để các node CAN luôn đồng bộ và tách khỏi K-Line (Channel 1)
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(_channel, WIFI_SECOND_CHAN_NONE);
    esp_wifi_set_promiscuous(false);

    if (esp_now_init() != ESP_OK) {
        end();
        return false;
    }

    esp_now_register_send_cb(onDataSentStatic);
    esp_now_register_recv_cb(onDataRecvStatic);
    return true;
}

bool EspNowCanService::registerEspNowPeer(const TrustedPeerSlot &slot) {
    if (!slot.active) {
        return false;
    }
    if (esp_now_is_peer_exist(slot.mac)) {
        esp_now_del_peer(slot.mac);
    }

    esp_now_peer_info_t peerInfo = {};
    memcpy(peerInfo.peer_addr, slot.mac, CAN_MAC_LEN);
    peerInfo.channel = _channel;
    peerInfo.ifidx = WIFI_IF_STA;
    peerInfo.encrypt = slot.encrypt;
    if (slot.encrypt) {
        memcpy(peerInfo.lmk, slot.lmk, CAN_KEY_LEN);
    }
    return (esp_now_add_peer(&peerInfo) == ESP_OK);
}

bool EspNowCanService::begin(const uint8_t *peerMac, uint8_t channel, wifi_power_t txPower) {
    end();

    _security = {};
    _security.enabled = false;
    clearTrustedPeers();

    if (peerMac != nullptr) {
        memcpy(_peerAddress, peerMac, CAN_MAC_LEN);
    } else {
        memset(_peerAddress, 0xFF, CAN_MAC_LEN);
    }

    if (!initRadioAndEspNow(channel, txPower)) {
        return false;
    }

    esp_now_peer_info_t peerInfo = {};
    memcpy(peerInfo.peer_addr, _peerAddress, CAN_MAC_LEN);
    peerInfo.channel = _channel;
    peerInfo.ifidx = WIFI_IF_STA;
    peerInfo.encrypt = false;

    if (esp_now_add_peer(&peerInfo) != ESP_OK) {
        end();
        return false;
    }

    _isInitialized = true;
    s_instance = this;
    return true;
}

bool EspNowCanService::beginSecured(const EspNowSecurityConfig &securityConfig,
                                    const EspNowPeerConfig *peers,
                                    size_t peerCount,
                                    uint8_t channel,
                                    wifi_power_t txPower) {
    end();

    _security = securityConfig;
    if (_security.sessionEpoch == 0) {
        _security.sessionEpoch = 1;
    }
    _txWireSeq = 0;
    memset(_lastValidRxMac, 0, sizeof(_lastValidRxMac));
    clearTrustedPeers();

    if (!initRadioAndEspNow(channel, txPower)) {
        return false;
    }

    if (_security.enabled) {
        if (esp_now_set_pmk(_security.pmk) != ESP_OK) {
            end();
            return false;
        }
    } else {
        // Legacy debug mode nếu người dùng tắt strict security
        memset(_peerAddress, 0xFF, CAN_MAC_LEN);
        esp_now_peer_info_t bcastPeer = {};
        memcpy(bcastPeer.peer_addr, _peerAddress, CAN_MAC_LEN);
        bcastPeer.channel = _channel;
        bcastPeer.ifidx = WIFI_IF_STA;
        bcastPeer.encrypt = false;
        if (esp_now_add_peer(&bcastPeer) != ESP_OK) {
            end();
            return false;
        }
    }

    _isInitialized = true;
    s_instance = this;

    if (peers != nullptr && peerCount > 0) {
        for (size_t i = 0; i < peerCount; ++i) {
            if (isValidUnicastMac(peers[i].mac)) {
                addTrustedPeer(peers[i].mac, peers[i].lmk, _security.enabled && peers[i].encrypt);
            }
        }
    }

    return true;
}

bool EspNowCanService::addTrustedPeer(const uint8_t mac[CAN_MAC_LEN],
                                      const uint8_t lmk[CAN_KEY_LEN],
                                      bool encrypt) {
    if (!isValidUnicastMac(mac)) {
        return false;
    }
    if (encrypt && lmk == nullptr) {
        return false;
    }

    TrustedPeerSlot slotCopy = {};
    bool ok = false;

    portENTER_CRITICAL(&_peerMux);
    int idx = findPeerIndexLocked(mac);
    if (idx < 0) {
        for (size_t i = 0; i < kMaxTrustedPeers; ++i) {
            if (!_peers[i].active) {
                idx = static_cast<int>(i);
                break;
            }
        }
    }
    if (idx >= 0) {
        TrustedPeerSlot &slot = _peers[idx];
        slot = {};
        slot.active = true;
        memcpy(slot.mac, mac, CAN_MAC_LEN);
        if (lmk != nullptr) {
            memcpy(slot.lmk, lmk, CAN_KEY_LEN);
        }
        slot.encrypt = encrypt;
        slotCopy = slot;
        ok = true;
    }
    portEXIT_CRITICAL(&_peerMux);

    if (!ok) {
        return false;
    }

    if (_isInitialized) {
        if (!registerEspNowPeer(slotCopy)) {
            removeTrustedPeer(mac);
            return false;
        }
    }
    return true;
}

bool EspNowCanService::removeTrustedPeer(const uint8_t mac[CAN_MAC_LEN]) {
    if (mac == nullptr) {
        return false;
    }

    bool found = false;
    portENTER_CRITICAL(&_peerMux);
    int idx = findPeerIndexLocked(mac);
    if (idx >= 0) {
        _peers[idx] = {};
        found = true;
    }
    portEXIT_CRITICAL(&_peerMux);

    if (_isInitialized && esp_now_is_peer_exist(mac)) {
        esp_now_del_peer(mac);
    }
    return found;
}

void EspNowCanService::clearTrustedPeers() {
    uint8_t oldMacs[kMaxTrustedPeers][CAN_MAC_LEN] = {};
    bool oldActive[kMaxTrustedPeers] = {};

    portENTER_CRITICAL(&_peerMux);
    for (size_t i = 0; i < kMaxTrustedPeers; ++i) {
        oldActive[i] = _peers[i].active;
        if (oldActive[i]) {
            memcpy(oldMacs[i], _peers[i].mac, CAN_MAC_LEN);
        }
        _peers[i] = {};
    }
    portEXIT_CRITICAL(&_peerMux);

    if (_isInitialized) {
        for (size_t i = 0; i < kMaxTrustedPeers; ++i) {
            if (oldActive[i] && esp_now_is_peer_exist(oldMacs[i])) {
                esp_now_del_peer(oldMacs[i]);
            }
        }
    }
}

size_t EspNowCanService::getTrustedPeerCount() const {
    size_t count = 0;
    portENTER_CRITICAL(&_peerMux);
    for (size_t i = 0; i < kMaxTrustedPeers; ++i) {
        if (_peers[i].active) {
            count++;
        }
    }
    portEXIT_CRITICAL(&_peerMux);
    return count;
}

bool EspNowCanService::getTrustedPeerInfo(size_t index,
                                          uint8_t outMac[CAN_MAC_LEN],
                                          bool *outHasSession,
                                          bool *outBackedOff) const {
    if (outMac == nullptr) {
        return false;
    }
    bool found = false;
    size_t cur = 0;
    portENTER_CRITICAL(&_peerMux);
    for (size_t i = 0; i < kMaxTrustedPeers; ++i) {
        if (!_peers[i].active) {
            continue;
        }
        if (cur == index) {
            memcpy(outMac, _peers[i].mac, CAN_MAC_LEN);
            if (outHasSession != nullptr) {
                *outHasSession = _peers[i].hasSession;
            }
            if (outBackedOff != nullptr) {
                *outBackedOff = _peers[i].txBackedOff;
            }
            found = true;
            break;
        }
        cur++;
    }
    portEXIT_CRITICAL(&_peerMux);
    return found;
}

bool EspNowCanService::getLocalMac(uint8_t outMac[CAN_MAC_LEN]) const {
    if (outMac == nullptr) {
        return false;
    }
    return (esp_wifi_get_mac(WIFI_IF_STA, outMac) == ESP_OK);
}

bool EspNowCanService::getLastRxMac(uint8_t outMac[CAN_MAC_LEN]) const {
    if (outMac == nullptr) {
        return false;
    }
    memcpy(outMac, _lastValidRxMac, CAN_MAC_LEN);
    return isValidUnicastMac(_lastValidRxMac);
}

bool EspNowCanService::setTxPower(wifi_power_t txPower) {
    _txPower = txPower;
    if (!_isInitialized) {
        return true;
    }
    return (esp_wifi_set_max_tx_power(static_cast<int8_t>(_txPower)) == ESP_OK);
}

void EspNowCanService::end() {
    if (_isInitialized) {
        esp_now_deinit();
        WiFi.mode(WIFI_OFF);
        _isInitialized = false;
    }
    if (_rxPacketQueue != nullptr) {
        vQueueDelete(_rxPacketQueue);
        _rxPacketQueue = nullptr;
    }
}

bool EspNowCanService::computeHmacTag(const SecureCanEnvelope &env,
                                      uint8_t outTag[CAN_HMAC_TAG_LEN]) const {
    const mbedtls_md_info_t *mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (mdInfo == nullptr) {
        return false;
    }
    uint8_t digest[32] = {};
    int rc = mbedtls_md_hmac(
        mdInfo,
        _security.hmacKey,
        CAN_KEY_LEN,
        reinterpret_cast<const unsigned char *>(&env),
        offsetof(SecureCanEnvelope, authTag),
        digest
    );
    if (rc != 0) {
        return false;
    }
    memcpy(outTag, digest, CAN_HMAC_TAG_LEN);
    return true;
}

void EspNowCanService::buildSecureEnvelope(const CanPacket &packet, SecureCanEnvelope &outEnv) {
    outEnv = {};
    outEnv.magic = CAN_SECURE_MAGIC;
    outEnv.version = CAN_SECURE_VERSION;
    outEnv.senderRole = static_cast<uint8_t>(_security.senderRole);
    outEnv.flags = 0;
    outEnv.sessionEpoch = _security.sessionEpoch;
    outEnv.wireSeq = ++_txWireSeq;
    if (outEnv.wireSeq == 0) {
        outEnv.wireSeq = ++_txWireSeq;
    }
    outEnv.payload = packet;
    computeHmacTag(outEnv, outEnv.authTag);
}

bool EspNowCanService::verifyAndExtractSecure(const RxEnvelopeItem &item, CanPacket &outPacket) {
    if (item.rawLen != sizeof(SecureCanEnvelope)) {
        _packetsAuthFailed++;
        return false;
    }

    SecureCanEnvelope env = {};
    memcpy(&env, item.raw, sizeof(SecureCanEnvelope));

    if (env.magic != CAN_SECURE_MAGIC || env.version != CAN_SECURE_VERSION) {
        _packetsAuthFailed++;
        return false;
    }
    if (env.payload.magic != CAN_PACKET_MAGIC || env.sessionEpoch == 0 || env.wireSeq == 0) {
        _packetsAuthFailed++;
        return false;
    }

    uint8_t expectedTag[CAN_HMAC_TAG_LEN] = {};
    if (!computeHmacTag(env, expectedTag) ||
        !constantTimeEqual(env.authTag, expectedTag, CAN_HMAC_TAG_LEN)) {
        _packetsAuthFailed++;
        return false;
    }

    // Kiểm tra MAC whitelist & chống Replay Attack theo từng Peer (sliding window 32-bit + strict control seq)
    bool replayOk = false;
    bool peerFound = false;

    portENTER_CRITICAL(&_peerMux);
    int idx = findPeerIndexLocked(item.srcMac);
    if (idx >= 0) {
        peerFound = true;
        TrustedPeerSlot &peer = _peers[idx];
        bool seqAccepted = false;

        if (!peer.hasSession || env.sessionEpoch > peer.lastEpoch) {
            seqAccepted = true;
        } else if (env.sessionEpoch == peer.lastEpoch) {
            if (env.wireSeq > peer.highestWireSeq) {
                seqAccepted = true;
            } else {
                uint32_t delta = peer.highestWireSeq - env.wireSeq;
                if (delta < 32U && (peer.replayMask & (1UL << delta)) == 0U) {
                    seqAccepted = true;
                }
            }
        }

        // Lệnh điều khiển ghi ra CAN Bus (SEND_RAW_CAN) bắt buộc tăng đơn điệu tuyệt đối (không chấp nhận out-of-order)
        if (seqAccepted && env.payload.type == static_cast<uint8_t>(CanPacketType::SEND_RAW_CAN)) {
            if (peer.lastControlEpoch != 0) {
                if (env.sessionEpoch < peer.lastControlEpoch) {
                    seqAccepted = false;
                } else if (env.sessionEpoch == peer.lastControlEpoch && env.wireSeq <= peer.highestControlSeq) {
                    seqAccepted = false;
                }
            }
        }

        if (seqAccepted) {
            if (!peer.hasSession || env.sessionEpoch > peer.lastEpoch) {
                peer.hasSession = true;
                peer.lastEpoch = env.sessionEpoch;
                peer.highestWireSeq = env.wireSeq;
                peer.replayMask = 1UL;
            } else if (env.wireSeq > peer.highestWireSeq) {
                uint32_t shift = env.wireSeq - peer.highestWireSeq;
                peer.replayMask = (shift >= 32U) ? 1UL : ((peer.replayMask << shift) | 1UL);
                peer.highestWireSeq = env.wireSeq;
            } else {
                uint32_t delta = peer.highestWireSeq - env.wireSeq;
                peer.replayMask |= (1UL << delta);
            }

            if (env.payload.type == static_cast<uint8_t>(CanPacketType::SEND_RAW_CAN)) {
                peer.lastControlEpoch = env.sessionEpoch;
                peer.highestControlSeq = env.wireSeq;
            }
            peer.consecutiveTxFailures = 0;
            peer.txBackedOff = false;
            replayOk = true;
        }
    }
    portEXIT_CRITICAL(&_peerMux);

    if (!peerFound) {
        _packetsUntrustedMac++;
        return false;
    }
    if (!replayOk) {
        _packetsReplayRejected++;
        return false;
    }

    outPacket = env.payload;
    return true;
}

bool EspNowCanService::dequeueAndVerify(CanPacket &outPacket,
                                        uint8_t outSrcMac[CAN_MAC_LEN],
                                        TickType_t waitTicks) {
    if (_rxPacketQueue == nullptr) {
        return false;
    }

    RxEnvelopeItem item = {};
    while (xQueueReceive(_rxPacketQueue, &item, waitTicks) == pdTRUE) {
        waitTicks = 0; // Chỉ chờ ở lần đầu tiên nếu có waitTicks

        if (_security.enabled) {
            if (!verifyAndExtractSecure(item, outPacket)) {
                continue;
            }
        } else {
            if (item.rawLen < 4 || item.raw[0] != CAN_PACKET_MAGIC) {
                _packetsAuthFailed++;
                continue;
            }
            outPacket = {};
            size_t copyLen = (item.rawLen > sizeof(CanPacket))
                                 ? sizeof(CanPacket)
                                 : static_cast<size_t>(item.rawLen);
            memcpy(&outPacket, item.raw, copyLen);
        }

        _packetsReceived++;
        _lastRxTime = millis();
        memcpy(_lastValidRxMac, item.srcMac, CAN_MAC_LEN);
        if (outSrcMac != nullptr) {
            memcpy(outSrcMac, item.srcMac, CAN_MAC_LEN);
        }
        return true;
    }

    return false;
}

void EspNowCanService::update() {
    if (!_isInitialized || _rxPacketQueue == nullptr || !_onPacketCb) {
        return;
    }

    CanPacket packet = {};
    uint8_t srcMac[CAN_MAC_LEN] = {};
    uint8_t processed = 0;
    while (processed < kMaxRxDispatchPerUpdate &&
           dequeueAndVerify(packet, srcMac, 0)) {
        processed++;
        _onPacketCb(packet);
    }
}

bool EspNowCanService::sendPacket(const CanPacket &packet) {
    if (!_isInitialized) {
        return false;
    }

    if (!_security.enabled) {
        esp_err_t result = esp_now_send(
            _peerAddress,
            reinterpret_cast<const uint8_t *>(&packet),
            sizeof(CanPacket)
        );
        if (result == ESP_OK) {
            _packetsSent++;
            return true;
        }
        _packetsFailed++;
        return false;
    }

    uint8_t targetMacs[kMaxTrustedPeers][CAN_MAC_LEN] = {};
    size_t count = 0;
    uint32_t now = millis();

    portENTER_CRITICAL(&_peerMux);
    for (size_t i = 0; i < kMaxTrustedPeers; ++i) {
        if (!_peers[i].active) {
            continue;
        }
        // Tránh nhồi toàn bộ CAN burst vào Peer đang tắt nguồn gây nghẽn hàng đợi TX Wi-Fi;
        // khi Peer bị backoff chỉ thăm dò 1 gói mỗi 500ms và tự phục hồi ngay khi có ACK.
        if (_peers[i].txBackedOff && (now - _peers[i].lastTxAttemptMs < kOfflinePeerProbeMs)) {
            continue;
        }
        _peers[i].lastTxAttemptMs = now;
        memcpy(targetMacs[count++], _peers[i].mac, CAN_MAC_LEN);
    }
    portEXIT_CRITICAL(&_peerMux);

    if (count == 0) {
        return false;
    }

    SecureCanEnvelope env = {};
    buildSecureEnvelope(packet, env);

    bool anySuccess = false;
    for (size_t i = 0; i < count; ++i) {
        esp_err_t result = ESP_FAIL;
        for (uint8_t attempt = 0; attempt < 4; ++attempt) {
            result = esp_now_send(
                targetMacs[i],
                reinterpret_cast<const uint8_t *>(&env),
                sizeof(SecureCanEnvelope)
            );
            if (result != ESP_ERR_ESPNOW_NO_MEM) {
                break;
            }
            // Mỗi khung 45B ở 1 Mbps mất ~1.2ms phát qua không trung -> chờ 1 nhịp ngắn để trống TX slot
            delayMicroseconds(1200);
        }
        if (result == ESP_OK) {
            _packetsSent++;
            anySuccess = true;
        } else {
            _packetsFailed++;
        }
    }
    return anySuccess;
}

bool EspNowCanService::sendPacketTo(const uint8_t targetMac[CAN_MAC_LEN], const CanPacket &packet) {
    if (!_isInitialized || !isValidUnicastMac(targetMac)) {
        return false;
    }

    if (!_security.enabled) {
        esp_err_t result = esp_now_send(
            targetMac,
            reinterpret_cast<const uint8_t *>(&packet),
            sizeof(CanPacket)
        );
        if (result == ESP_OK) {
            _packetsSent++;
            return true;
        }
        _packetsFailed++;
        return false;
    }

    bool trusted = false;
    portENTER_CRITICAL(&_peerMux);
    trusted = (findPeerIndexLocked(targetMac) >= 0);
    portEXIT_CRITICAL(&_peerMux);
    if (!trusted) {
        return false;
    }

    SecureCanEnvelope env = {};
    buildSecureEnvelope(packet, env);
    esp_err_t result = esp_now_send(
        targetMac,
        reinterpret_cast<const uint8_t *>(&env),
        sizeof(SecureCanEnvelope)
    );
    if (result == ESP_OK) {
        _packetsSent++;
        return true;
    }
    _packetsFailed++;
    return false;
}

bool EspNowCanService::sendHeartbeat(CanBusState busState,
                                     CanBitrate bitrate,
                                     CanMode mode,
                                     uint32_t totalFrames) {
    CanPacket heartbeat = {};
    heartbeat.magic = CAN_PACKET_MAGIC;
    heartbeat.type = static_cast<uint8_t>(CanPacketType::HEARTBEAT_STATUS);
    heartbeat.busState = static_cast<uint8_t>(busState);
    heartbeat.flags = (mode == CanMode::LISTEN_ONLY) ? CAN_FLAG_LISTEN : 0;
    heartbeat.canId = static_cast<uint32_t>(bitrate);
    heartbeat.dlc = 0;
    heartbeat.seq = totalFrames;
    heartbeat.timestampMs = millis();
    return sendPacket(heartbeat);
}

bool EspNowCanService::sendRaw(const uint8_t *data, size_t length) {
    if (!_isInitialized || data == nullptr || length == 0 || length > 250 || _security.enabled) {
        return false;
    }

    esp_err_t result = esp_now_send(_peerAddress, data, length);
    if (result == ESP_OK) {
        _packetsSent++;
        return true;
    }

    _packetsFailed++;
    return false;
}

bool EspNowCanService::receivePacket(CanPacket &outPacket, TickType_t waitTicks) {
    return dequeueAndVerify(outPacket, nullptr, waitTicks);
}

bool EspNowCanService::isConnected(uint32_t timeoutMs) const {
    uint32_t lastRx = _lastRxTime.load();
    if (!_isInitialized || lastRx == 0) {
        return false;
    }
    return (millis() - lastRx < timeoutMs);
}

void EspNowCanService::enqueueReceivedData(const uint8_t *srcMac, const uint8_t *data, int len) {
    if (s_instance == nullptr || srcMac == nullptr || data == nullptr || len < 4) {
        return;
    }
    if (len > static_cast<int>(sizeof(SecureCanEnvelope))) {
        return;
    }

    if (s_instance->_security.enabled) {
        if (len != static_cast<int>(sizeof(SecureCanEnvelope)) || data[0] != CAN_SECURE_MAGIC) {
            s_instance->_packetsAuthFailed++;
            return;
        }
        bool trusted = false;
        portENTER_CRITICAL(&s_instance->_peerMux);
        trusted = (s_instance->findPeerIndexLocked(srcMac) >= 0);
        portEXIT_CRITICAL(&s_instance->_peerMux);
        if (!trusted) {
            s_instance->_packetsUntrustedMac++;
            return;
        }
    } else {
        if (data[0] != CAN_PACKET_MAGIC) {
            return;
        }
    }

    if (s_instance->_rxPacketQueue != nullptr) {
        RxEnvelopeItem item = {};
        memcpy(item.srcMac, srcMac, CAN_MAC_LEN);
        item.rawLen = static_cast<uint8_t>(len);
        memcpy(item.raw, data, item.rawLen);

        if (xQueueSend(s_instance->_rxPacketQueue, &item, 0) != pdTRUE) {
            s_instance->_packetsDropped++;
        }
    }
}

void EspNowCanService::handleSendResult(const uint8_t *destMac, esp_now_send_status_t status) {
    if (s_instance == nullptr) {
        return;
    }
    if (status != ESP_NOW_SEND_SUCCESS) {
        s_instance->_packetsFailed++;
    }
    if (destMac == nullptr) {
        return;
    }

    portENTER_CRITICAL(&s_instance->_peerMux);
    int idx = s_instance->findPeerIndexLocked(destMac);
    if (idx >= 0) {
        TrustedPeerSlot &slot = s_instance->_peers[idx];
        if (status == ESP_NOW_SEND_SUCCESS) {
            slot.consecutiveTxFailures = 0;
            slot.txBackedOff = false;
        } else {
            if (slot.consecutiveTxFailures < 255U) {
                slot.consecutiveTxFailures++;
            }
            if (slot.consecutiveTxFailures >= kOfflinePeerFailThreshold) {
                slot.txBackedOff = true;
            }
        }
    }
    portEXIT_CRITICAL(&s_instance->_peerMux);
}

#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 0, 0)
void EspNowCanService::onDataSentStatic(const esp_now_send_info_t *info, esp_now_send_status_t status) {
    const uint8_t *destMac = (info != nullptr) ? info->des_addr : nullptr;
    handleSendResult(destMac, status);
}

void EspNowCanService::onDataRecvStatic(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
    if (info == nullptr || info->src_addr == nullptr) {
        return;
    }
    enqueueReceivedData(info->src_addr, data, len);
}
#else
void EspNowCanService::onDataSentStatic(const uint8_t *mac, esp_now_send_status_t status) {
    handleSendResult(mac, status);
}

void EspNowCanService::onDataRecvStatic(const uint8_t *mac, const uint8_t *data, int len) {
    enqueueReceivedData(mac, data, len);
}
#endif
