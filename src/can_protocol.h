#pragma once

#include <Arduino.h>

#pragma pack(push, 1)

static constexpr uint8_t CAN_PACKET_MAGIC = 0xC5;
static constexpr uint8_t CAN_SECURE_MAGIC = 0xC6;
static constexpr uint8_t CAN_SECURE_VERSION = 1;
static constexpr uint8_t CAN_ESPNOW_DEFAULT_CHANNEL = 2;
static constexpr uint8_t CAN_MAX_DLC = 8;
static constexpr size_t  CAN_KEY_LEN = 16;
static constexpr size_t  CAN_MAC_LEN = 6;
static constexpr size_t  CAN_HMAC_TAG_LEN = 8;

// Định danh loại gói tin trao đổi qua mạng không dây (ESP-NOW)
enum class CanPacketType : uint8_t {
    HEARTBEAT_STATUS = 0x01,  // Nhịp tim & trạng thái TWAI/CAN Bus của Reader
    RAW_CAN_FRAME    = 0x02,  // Khung tin CAN thô nhận được từ Bus
    TELEMETRY_FAST   = 0x03,  // Bản tin tổng hợp 1 gói (chống rớt khung ISO-TP đa khung)
    SEND_RAW_CAN     = 0x10,  // Lệnh từ Dashboard yêu cầu Reader phát khung CAN ra Bus
    CMD_ACK          = 0x11   // Phản hồi kết quả phát khung CAN từ Reader
};

// Vai trò của từng Node trong hệ thống
enum class CanNodeRole : uint8_t {
    UNKNOWN       = 0,
    CAN_READER    = 1,
    CAN_SIMULATOR = 2,
    DISPLAY_OLED  = 3,
    DISPLAY_S3    = 4
};

// Trạng thái hoạt động của bộ điều khiển CAN (TWAI)
enum class CanBusState : uint8_t {
    STOPPED    = 0,  // Chưa khởi động hoặc đã dừng
    RUNNING    = 1,  // Đang hoạt động (Listen-Only hoặc Normal)
    BUS_OFF    = 2,  // Lỗi Bus-Off (chờ tự phục hồi)
    RECOVERING = 3,  // Đang thực hiện chu trình phục hồi TWAI
    ERROR      = 4   // Lỗi khởi tạo phần cứng / driver
};

// Tốc độ baud tiêu chuẩn trên CAN Bus
enum class CanBitrate : uint32_t {
    KBPS_125  = 125000,
    KBPS_250  = 250000,
    KBPS_500  = 500000,
    KBPS_1000 = 1000000
};

// Chế độ hoạt động của TWAI Controller
enum class CanMode : uint8_t {
    LISTEN_ONLY = 0,  // Nghe lén thụ động, không phát ACK/TX (an toàn khi dò bus xe)
    NORMAL      = 1   // Giao tiếp 2 chiều đầy đủ (ACK + cho phép TX khung CAN)
};

// Bit flags cho CanPacket.flags
static constexpr uint8_t CAN_FLAG_EXTD   = 0x01;  // 1 = Extended ID (29-bit), 0 = Standard (11-bit)
static constexpr uint8_t CAN_FLAG_RTR    = 0x02;  // 1 = Remote Transmission Request
static constexpr uint8_t CAN_FLAG_LISTEN = 0x04;  // 1 = Reader đang ở chế độ Listen-Only

// Gói tin truyền thông RAW hai chiều giữa CAN Reader Node và Dashboard Node (25 bytes)
struct CanPacket {
    uint8_t  magic;          // Luôn là 0xC5 (CAN_PACKET_MAGIC)
    uint8_t  type;           // CanPacketType
    uint8_t  busState;       // CanBusState
    uint8_t  flags;          // Bitmask (CAN_FLAG_EXTD, CAN_FLAG_RTR, CAN_FLAG_LISTEN)
    uint32_t canId;          // CAN Identifier (11-bit hoặc 29-bit)
    uint8_t  dlc;            // Chiều dài dữ liệu (0 - 8 bytes)
    uint8_t  data[8];        // Payload RAW của CAN frame
    uint32_t seq;            // Số thứ tự gói tin (hoặc thống kê khi HEARTBEAT_STATUS)
    uint32_t timestampMs;    // Timestamp (millis) tại thời điểm Reader xử lý
};

// Khung bao bọc có xác thực HMAC-SHA256 & chống Replay Attack trên ESP-NOW (45 bytes)
struct SecureCanEnvelope {
    uint8_t   magic;                    // Luôn là 0xC6 (CAN_SECURE_MAGIC)
    uint8_t   version;                  // Phiên bản giao thức (CAN_SECURE_VERSION)
    uint8_t   senderRole;               // CanNodeRole của bên gửi
    uint8_t   flags;                    // Dự phòng (0)
    uint32_t  sessionEpoch;             // Tăng 1 lần mỗi lần boot/tái khởi tạo phiên
    uint32_t  wireSeq;                  // Số thứ tự tăng đơn điệu trong phiên
    CanPacket payload;                  // Dữ liệu CanPacket gốc (25 bytes)
    uint8_t   authTag[CAN_HMAC_TAG_LEN];// 8 bytes đầu của HMAC-SHA256
};

// Khung tin CAN chuẩn dùng nội bộ trên MCU
struct CanFrame {
    uint32_t id;             // CAN Identifier (11-bit hoặc 29-bit)
    uint8_t  dlc;            // Chiều dài payload (0 - 8 bytes)
    uint8_t  data[8];        // Dữ liệu payload
    bool     extd;           // true = 29-bit Extended ID, false = 11-bit Standard ID
    bool     rtr;            // true = Remote Transmission Request
    uint32_t timestampMs;    // Thời điểm nhận/tạo frame (millis)
};

// Cấu trúc dữ liệu đã giải mã để hiển thị lên Dashboard / Táp lô (Giai đoạn 2)
struct CanTelemetryData {
    uint8_t  busConnected;   // Trạng thái kết nối Reader/CAN (1: Có dữ liệu, 0: Mất kết nối)
    uint16_t rpm;            // Engine Speed (RPM)
    uint8_t  speed;          // Vehicle Speed (km/h)
    uint8_t  tps;            // Throttle Position (%)
    int8_t   ect;            // Engine Coolant Temperature (deg C)
    int8_t   iat;            // Intake Air Temperature (deg C)
    uint16_t map;            // Manifold Absolute Pressure (kPa)
    float    batteryVolt;    // Battery Voltage (V)
    uint8_t  gear;           // Số xe (0: Mo/Neutral, 1..6: Số 1..6, 0xFF: Chưa rõ)
    uint8_t  dtcCount;       // Số lượng mã lỗi động cơ DTC
    uint32_t timestampMs;    // Milliseconds timestamp
};

#pragma pack(pop)
