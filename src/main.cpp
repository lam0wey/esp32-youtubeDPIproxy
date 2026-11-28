#include <Arduino.h>
#include <ETH.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_task_wdt.h>
#include <nvs_flash.h>
#include <nvs.h>
#include <mdns.h>
#include <lwip/sockets.h>
#include <lwip/dns.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/aes.h>
#include <mbedtls/error.h>
#include <errno.h>
#include <stdarg.h>
#include "sdkconfig.h"
#include "esp_vfs_eventfd.h"

#if __has_include("secrets.h")
  #include "secrets.h"
#endif

#ifndef SECRET_WIFI_SSID
  #define SECRET_WIFI_SSID     "Xiaomi_06FA"
  #define SECRET_WIFI_PASSWORD "mazdist027"
#endif

#ifndef CONFIG_LWIP_MAX_SOCKETS
  #define CONFIG_LWIP_MAX_SOCKETS -1
#endif
#ifndef CONFIG_LWIP_MAX_ACTIVE_TCP
  #define CONFIG_LWIP_MAX_ACTIVE_TCP -1
#endif
#ifndef CONFIG_LWIP_MAX_LISTENING_TCP
  #define CONFIG_LWIP_MAX_LISTENING_TCP -1
#endif
#ifndef CONFIG_LWIP_TCP_MSL
  #define CONFIG_LWIP_TCP_MSL -1
#endif
#ifndef CONFIG_LWIP_TCP_WND_DEFAULT
  #define CONFIG_LWIP_TCP_WND_DEFAULT -1
#endif
#ifndef CONFIG_LWIP_TCP_SND_BUF_DEFAULT
  #define CONFIG_LWIP_TCP_SND_BUF_DEFAULT -1
#endif

// --- НАСТРОЙКИ СЕТИ WT32-ETH01 (LAN8720A RMII) ---
#ifndef ETH_PHY_ADDR
  #define ETH_PHY_ADDR   1
#endif
#define ETH_PHY_POWER    16
#define ETH_PHY_MDC      23
#define ETH_PHY_MDIO     18
#define ETH_PHY_TYPE     ETH_PHY_LAN8720
#define ETH_CLK_MODE     ETH_CLOCK_GPIO0_IN

const IPAddress STATIC_IP(192, 168, 31, 203);
const IPAddress GATEWAY_IP(192, 168, 31, 1);
const IPAddress SUBNET_MASK(255, 255, 255, 0);
const IPAddress DNS_SERVER_1(1, 1, 1, 1);
const IPAddress DNS_SERVER_2(8, 8, 8, 8);

const uint16_t PROXY_PORT = 8080;
int proxyListenFd = -1;

// --- СИСТЕМА REACTOR + HANDSHAKE + ISOLATED MGMT / TG-WS (Оптимизировано под WT32-ETH01 0 PSRAM) ---
#ifdef BOARD_HAS_PSRAM
  #define MAX_HANDSHAKE_WORKERS 3
  #define MAX_RELAY_SESSIONS    8
  #define MAX_STEADY_TUNNELS    8
  #define MAX_WS_SLOTS          3
  #define MAX_TX_STALL_BUFS     6
  #define SWR_DNS_CAPACITY      128
  #define HS_BUF_SIZE           8192
  #define HELLO_BUF_SIZE        2048
  #define BYPASS_BUF_SIZE       4096
  #define REACTOR_BUF_SIZE      4096
  #define REACTOR_STALL_SIZE    4096
  #define TG_WS_BUF_SIZE        4096
  #define TG_WS_REPLAY_MAX      1024
  #define MGMT_STACK_BYTES      4096
#else
  // WT32-ETH01: жёсткий бюджет под потолок liblwip.a (CONFIG_LWIP_MAX_SOCKETS = 16, MAX_ACTIVE_TCP = 16):
  // До 5 постоянных пар (10 сокетов: Reactor + TG-WS) + 2 HS воркера (до 4 сокетов) + listen (1) + DNS UDP (1) = 16!
  #define MAX_HANDSHAKE_WORKERS 2
  #define MAX_RELAY_SESSIONS    5
  #define MAX_STEADY_TUNNELS    5
  #define MAX_WS_SLOTS          2
  #define MAX_TX_STALL_BUFS     3
  #define SWR_DNS_CAPACITY      64
  #define HS_BUF_SIZE           2560
  #define HELLO_BUF_SIZE        1536
  #define BYPASS_BUF_SIZE       2048
  #define REACTOR_BUF_SIZE      2920
  #define REACTOR_STALL_SIZE    2920
  #define TG_WS_BUF_SIZE        2048
  #define TG_WS_REPLAY_MAX      512
  #define MGMT_STACK_BYTES      3584
#endif

const int MAX_CLIENTS = MAX_RELAY_SESSIONS;

SemaphoreHandle_t swrDnsMutex = NULL;
SemaphoreHandle_t dnsIoMutex = NULL;
SemaphoreHandle_t hsSlots = NULL;
#define clientSlots hsSlots
SemaphoreHandle_t wsSlots = NULL;
SemaphoreHandle_t tlsHandshakeMutex = NULL;
SemaphoreHandle_t logMutex = NULL;
SemaphoreHandle_t cacheMutex = NULL;
SemaphoreHandle_t wsTlsMutex = NULL;
SemaphoreHandle_t bypassPoolMutex = NULL;

volatile int wsWaitingCount = 0;
volatile int activeWsCount = 0;
volatile int activeRelayCount = 0;

QueueHandle_t incomingFdQueue = NULL;
QueueHandle_t mgmtFdQueue = NULL;
QueueHandle_t reactorAddQueue = NULL;
QueueHandle_t tgWsQueue = NULL;
QueueHandle_t dnsRefreshQueue = NULL;

// Handshake worker buffers & task handles (каждый воркер использует свой индекс 0..MAX_HANDSHAKE_WORKERS-1)
static uint8_t hsStreamBuffers[MAX_HANDSHAKE_WORKERS][HS_BUF_SIZE];
static uint8_t hsHelloBuffers[MAX_HANDSHAKE_WORKERS][HELLO_BUF_SIZE];
uint8_t* streamPool[MAX_HANDSHAKE_WORKERS];
uint8_t* helloPool[MAX_HANDSHAKE_WORKERS];

#define HS_STACK_BYTES 4096
alignas(16) static StackType_t hsWorkerStacks[MAX_HANDSHAKE_WORKERS][HS_STACK_BYTES / sizeof(StackType_t)];
static StaticTask_t hsWorkerTCBs[MAX_HANDSHAKE_WORKERS];
static TaskHandle_t hsWorkerHandles[MAX_HANDSHAKE_WORKERS];

// Isolated Management & Background SWR DNS Task (никогда не блокируется видеопотоками!)
alignas(16) static StackType_t mgmtTaskStack[MGMT_STACK_BYTES / sizeof(StackType_t)];
static StaticTask_t mgmtTCB;
static TaskHandle_t mgmtHandle;

// Dedicated Telegram WS Workers (не занимают Handshake-воркеров на 45с!)
#define TG_WS_STACK_BYTES 4608
alignas(16) static StackType_t tgWsStacks[MAX_WS_SLOTS][TG_WS_STACK_BYTES / sizeof(StackType_t)];
static StaticTask_t tgWsTCBs[MAX_WS_SLOTS];
static TaskHandle_t tgWsHandles[MAX_WS_SLOTS];
static uint8_t tgWsStreamBuffers[MAX_WS_SLOTS][14 + TG_WS_BUF_SIZE];

struct TgWsJob {
    int clientFd;
    int dcId;
    size_t replayLen;
    uint8_t replayBuf[TG_WS_REPLAY_MAX];
};
static TgWsJob tgWsJobs[MAX_WS_SLOTS];
static bool tgWsJobInUse[MAX_WS_SLOTS];
SemaphoreHandle_t tgJobMutex = NULL;

// Reactor Task & Zero-Stall Backpressure Pool
#define REACTOR_STACK_BYTES 4096
alignas(16) static StackType_t reactorTaskStack[REACTOR_STACK_BYTES / sizeof(StackType_t)];
static StaticTask_t reactorTCB;
static TaskHandle_t reactorHandle;

static uint8_t reactorRelayBuf[REACTOR_BUF_SIZE];
static uint8_t txStallPool[MAX_TX_STALL_BUFS][REACTOR_STALL_SIZE];
static bool txStallInUse[MAX_TX_STALL_BUFS];
static int reactorWakeFd = -1;

struct RelayHandoffMsg {
    int clientFd;
    int upstreamFd;
    bool isLongStream;
    char host[36];
};

struct RelaySession {
    int clientFd;
    int upstreamFd;
    uint32_t lastActivityMs;
    uint32_t bytesUp;
    uint32_t bytesDown;
    int8_t stallIdx[2]; // [0]: client->upstream, [1]: upstream->client
    uint16_t stallOff[2];
    uint16_t stallLen[2];
    bool isLongStream;
    bool inUse;
    char host[36];
};
static RelaySession relaySessions[MAX_RELAY_SESSIONS];
volatile uint32_t reactorLruEvictions = 0;

struct PendingAccept {
    int fd;
    uint32_t acceptMs;
    bool inUse;
};
#define MAX_PENDING_ACCEPTS 2
static PendingAccept pendingAccepts[MAX_PENDING_ACCEPTS];

volatile uint32_t minStackFreeBytes = 8192;
uint32_t csrfToken = 0;

volatile int forcedStrategy = -1;
volatile uint32_t emaTtfbMs = 75;

enum TgProxyMode { TG_MODE_AUTO = 0, TG_MODE_DIRECT = 1, TG_MODE_WS = 2 };
volatile int tgMode = TG_MODE_AUTO;
const char* TG_MODE_NAMES[3] = { "TG:Auto(Direct->WS)", "TG:DirectOnly", "TG:WSOnly" };

// По умолчанию сразу используем WS без потери 1 с на Direct TCP таймаут
volatile bool dcUseWs[6] = { true, true, true, true, true, true };

const int NUM_STRATEGIES = 5;
const char* STRAT_NAMES[NUM_STRATEGIES] = {
    "S0:Direct",
    "S1:TLSRECx3(sub+mid)",
    "S2:Split(1+sub+mid)",
    "S3:TLSRECx3+Split",
    "S4:Disorder(TTL1)"
};

uint8_t autoOrder[4] = { 3, 1, 2, 4 };
int32_t stratScore[NUM_STRATEGIES] = { 0, 10, 10, 25, 10 };

struct HostCacheEntry {
    char key[40];
    uint8_t strat;
    uint8_t consecFails;
    uint8_t slowCount;
    uint16_t okCount;
    uint16_t failCount;
    uint16_t emaTtfbMs;
    bool useAltGfeIp;
    uint32_t lastUsedMs;
};

const int CACHE_SIZE = 64;
HostCacheEntry hostCache[CACHE_SIZE];

const uint32_t NVS_BLOB_MAGIC = 0xAD530009;
struct NvsSnapshot {
    uint32_t magic;
    int32_t forcedStrat;
    int32_t savedTgMode;
    uint32_t gfeMediaIp;
    uint32_t gfeWebIp;
    int32_t scores[NUM_STRATEGIES];
    bool savedDcUseWs[6];
    HostCacheEntry entries[CACHE_SIZE];
    int32_t savedFakeTtl;
};
static NvsSnapshot nvsSnapBuf;

volatile bool nvsDirty = false;
volatile bool nvsForceSave = false;
bool initialNvsSaved = false;
unsigned long lastNvsSaveMs = 0;
const unsigned long NVS_SAVE_INTERVAL_MS = 20UL * 60UL * 1000UL;

IPAddress lastWorkingGfeMediaIp(142, 251, 154, 4);
IPAddress lastWorkingGfeWebIp(142, 251, 154, 4);
volatile int calibratedFakeTtl = 1;

struct SwrDnsEntry {
    char host[48];
    uint32_t ip;
    uint32_t expireMs;
    uint32_t staleMs;
    uint32_t lastUsedMs;
    bool refreshQueued;
    bool inUse;
};
static SwrDnsEntry swrDnsCache[SWR_DNS_CAPACITY];
struct DnsRefreshReq {
    char host[48];
};
static int dnsUdpFd = -1;
static uint16_t dnsTxCounter = 0x1234;
volatile uint32_t dnsCacheHits = 0;
volatile uint32_t dnsSwrStaleHits = 0;

const int LOG_LINES = 24;
const int LOG_LINE_LEN = 112;
char logs[LOG_LINES][LOG_LINE_LEN];
int logIndex = 0;

void logPrintf(const char* fmt, ...) {
    char msg[96];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    for (size_t i = 0; msg[i] != '\0'; i++) {
        if ((uint8_t)msg[i] < 0x20 || msg[i] == 0x7F) msg[i] = ' ';
    }

    char fullLine[LOG_LINE_LEN];
    snprintf(fullLine, sizeof(fullLine), "%lus | %s", millis() / 1000UL, msg);

    Serial.println(fullLine);

    if (logMutex && xSemaphoreTake(logMutex, 30 / portTICK_PERIOD_MS) == pdTRUE) {
        strncpy(logs[logIndex], fullLine, LOG_LINE_LEN - 1);
        logs[logIndex][LOG_LINE_LEN - 1] = '\0';
        logIndex = (logIndex + 1) % LOG_LINES;
        xSemaphoreGive(logMutex);
    }
}

void applyCleanDns() {
    ip_addr_t d1, d2;
    IP_ADDR4(&d1, 1, 1, 1, 1);
    IP_ADDR4(&d2, 8, 8, 8, 8);
    dns_setserver(0, &d1);
    dns_setserver(1, &d2);
}

void setNonBlocking(int fd, bool nonBlocking) {
    if (fd < 0) return;
    int nb = nonBlocking ? 1 : 0;
    ioctl(fd, FIONBIO, &nb);
}

void configureSocketTimeoutsAndKeepalive(int fd) {
    if (fd < 0) return;
    int flag = 1, idle = 30, intvl = 5, cnt = 3;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &flag, sizeof(flag));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));

    struct timeval sndTv = { 10, 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sndTv, sizeof(sndTv));
}

void closeFdAbort(int& fd) {
    if (fd >= 0) {
        struct linger sl = { 1, 0 };
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
        close(fd);
        fd = -1;
    }
}

void closeFdFinQuick(int& fd) {
    if (fd >= 0) {
        shutdown(fd, SHUT_WR);
        close(fd);
        fd = -1;
    }
}

void closeFdGracefulTask(int& fd) {
    closeFdFinQuick(fd);
}

int createListenSocket(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    int flag = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &flag, sizeof(flag));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &flag, sizeof(flag));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0 || listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    setNonBlocking(fd, true);
    return fd;
}

int connectTcpTimeout(const IPAddress& ip, uint16_t port, uint32_t timeoutMs) {
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    setNonBlocking(fd, true);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = (uint32_t)ip;

    int rc = connect(fd, (struct sockaddr*)&addr, sizeof(addr));
    if (rc < 0) {
        if (errno != EINPROGRESS && errno != EALREADY) {
            close(fd);
            return -1;
        }
        fd_set wfd;
        FD_ZERO(&wfd);
        FD_SET(fd, &wfd);
        struct timeval tv;
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        int sel = select(fd + 1, NULL, &wfd, NULL, &tv);
        if (sel <= 0 || !FD_ISSET(fd, &wfd)) {
            closeFdAbort(fd);
            return -1;
        }
        int soErr = 0;
        socklen_t errLen = sizeof(soErr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &errLen) < 0 || soErr != 0) {
            closeFdAbort(fd);
            return -1;
        }
    }
    setNonBlocking(fd, false);
    configureSocketTimeoutsAndKeepalive(fd);
    return fd;
}

bool isPrivateOrReservedIp(const IPAddress& ip) {
    uint8_t a = ip[0], b = ip[1];
    if (a == 0 || a == 10 || a == 127) return true;
    if (a == 192 && b == 168) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 169 && b == 254) return true;
    if (a == 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
}

bool isTelegramSubnetIp(const IPAddress& ip) {
    return (ip[0] == 149 && ip[1] == 154) || (ip[0] == 91 && ip[1] == 108);
}

IPAddress getCanonicalTelegramDcIp(int dcId) {
    switch (dcId) {
        case 1: return IPAddress(149, 154, 175, 50);
        case 2: return IPAddress(149, 154, 167, 50);
        case 3: return IPAddress(149, 154, 175, 100);
        case 4: return IPAddress(149, 154, 166, 120);
        case 5: return IPAddress(91, 108, 56, 130);
        default: return IPAddress(149, 154, 167, 50);
    }
}

bool isValidHostname(const char* h) {
    if (!h || h[0] == '\0' || h[0] == '.' || h[0] == '-') return false;
    size_t len = strlen(h);
    if (len > 253) return false;
    for (size_t i = 0; i < len; i++) {
        char c = h[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || (c == '.') || (c == '-');
        if (!ok) return false;
    }
    return (h[len - 1] != '-');
}

static size_t buildDnsQueryPacket(const char* host, uint8_t* outBuf, size_t maxLen, uint16_t txId) {
    if (!host || maxLen < 64) return 0;
    outBuf[0] = (uint8_t)(txId >> 8);
    outBuf[1] = (uint8_t)(txId & 0xFF);
    outBuf[2] = 0x01; // Std query, RD=1
    outBuf[3] = 0x00;
    outBuf[4] = 0x00; outBuf[5] = 0x01; // QDCOUNT = 1
    outBuf[6] = 0x00; outBuf[7] = 0x00; // ANCOUNT = 0
    outBuf[8] = 0x00; outBuf[9] = 0x00; // NSCOUNT = 0
    outBuf[10] = 0x00; outBuf[11] = 0x00; // ARCOUNT = 0

    size_t idx = 12;
    const char* p = host;
    while (*p) {
        const char* dot = strchr(p, '.');
        size_t labelLen = dot ? (size_t)(dot - p) : strlen(p);
        if (labelLen == 0 || labelLen > 63 || idx + 1 + labelLen + 5 > maxLen) return 0;
        outBuf[idx++] = (uint8_t)labelLen;
        memcpy(outBuf + idx, p, labelLen);
        idx += labelLen;
        if (!dot) break;
        p = dot + 1;
    }
    outBuf[idx++] = 0x00; // root label
    outBuf[idx++] = 0x00; outBuf[idx++] = 0x01; // QTYPE = 1 (A)
    outBuf[idx++] = 0x00; outBuf[idx++] = 0x01; // QCLASS = 1 (IN)
    return idx;
}

static bool skipDnsName(const uint8_t* buf, size_t len, size_t idx, size_t& nextIdx) {
    int steps = 0;
    size_t cur = idx;
    while (cur < len) {
        uint8_t l = buf[cur];
        if (l == 0) {
            nextIdx = cur + 1;
            return true;
        }
        if ((l & 0xC0) == 0xC0) {
            if (cur + 1 >= len) return false;
            nextIdx = cur + 2;
            return true;
        }
        if (l > 63 || ++steps > 64) return false;
        cur += 1 + l;
    }
    return false;
}

static bool parseDnsResponsePacket(const uint8_t* buf, size_t len, uint16_t expectedTxId, IPAddress& outIp, uint32_t& outTtlSec) {
    if (!buf || len < 12) return false;
    uint16_t txId = ((uint16_t)buf[0] << 8) | buf[1];
    if (txId != expectedTxId) return false;
    uint16_t flags = ((uint16_t)buf[2] << 8) | buf[3];
    if ((flags & 0x000F) != 0) return false;

    uint16_t qdCount = ((uint16_t)buf[4] << 8) | buf[5];
    uint16_t anCount = ((uint16_t)buf[6] << 8) | buf[7];
    if (anCount == 0) return false;

    size_t idx = 12;
    for (uint16_t q = 0; q < qdCount; q++) {
        if (!skipDnsName(buf, len, idx, idx)) return false;
        idx += 4;
        if (idx > len) return false;
    }

    for (uint16_t a = 0; a < anCount; a++) {
        if (!skipDnsName(buf, len, idx, idx)) break;
        if (idx + 10 > len) break;
        uint16_t rType = ((uint16_t)buf[idx] << 8) | buf[idx + 1];
        uint16_t rClass = ((uint16_t)buf[idx + 2] << 8) | buf[idx + 3];
        uint32_t ttl = ((uint32_t)buf[idx + 4] << 24) | ((uint32_t)buf[idx + 5] << 16) |
                       ((uint32_t)buf[idx + 6] << 8) | buf[idx + 7];
        uint16_t rdLen = ((uint16_t)buf[idx + 8] << 8) | buf[idx + 9];
        idx += 10;
        if (idx + rdLen > len) break;

        if (rType == 1 && rClass == 1 && rdLen == 4) {
            outIp = IPAddress(buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]);
            outTtlSec = (ttl > 0 && ttl <= 86400) ? ttl : 300;
            return true;
        }
        idx += rdLen;
    }
    return false;
}

static void updateSwrDnsEntry(const char* host, const IPAddress& resIp, uint32_t ttlSec) {
    if (!swrDnsMutex || xSemaphoreTake(swrDnsMutex, 40 / portTICK_PERIOD_MS) != pdTRUE) return;
    uint32_t now = millis();
    int targetIdx = -1;
    uint32_t oldestAge = 0;
    for (int i = 0; i < SWR_DNS_CAPACITY; i++) {
        if (!swrDnsCache[i].inUse) { targetIdx = i; break; }
        if (strncmp(swrDnsCache[i].host, host, 47) == 0) { targetIdx = i; break; }
        uint32_t age = now - swrDnsCache[i].lastUsedMs;
        if (age >= oldestAge) {
            oldestAge = age;
            targetIdx = i;
        }
    }
    if (targetIdx >= 0) {
        strncpy(swrDnsCache[targetIdx].host, host, 47);
        swrDnsCache[targetIdx].host[47] = '\0';
        swrDnsCache[targetIdx].ip = (uint32_t)resIp;
        swrDnsCache[targetIdx].expireMs = now + (ttlSec * 1000UL);
        swrDnsCache[targetIdx].staleMs = now + max(ttlSec * 2000UL, 1800000UL);
        swrDnsCache[targetIdx].lastUsedMs = now;
        swrDnsCache[targetIdx].refreshQueued = false;
        swrDnsCache[targetIdx].inUse = true;
    }
    xSemaphoreGive(swrDnsMutex);
}

static bool queryDnsUdpDual(const uint8_t* qBuf, size_t qLen, uint16_t txId1, IPAddress& outIp, uint32_t& outTtlSec) {
    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons(53);
    srv.sin_addr.s_addr = inet_addr("1.1.1.1");
    if (sendto(dnsUdpFd, qBuf, qLen, 0, (struct sockaddr*)&srv, sizeof(srv)) <= 0) return false;

    uint16_t txId2 = 0;
    bool sentBackup = false;
    uint32_t startMs = millis();
    const uint32_t totalBudgetMs = 360;

    while (millis() - startMs < totalBudgetMs) {
        uint32_t elapsed = millis() - startMs;
        if (!sentBackup && elapsed >= 100) {
            sentBackup = true;
            txId2 = ++dnsTxCounter;
            uint8_t qBuf2[128];
            memcpy(qBuf2, qBuf, qLen);
            qBuf2[0] = (uint8_t)(txId2 >> 8);
            qBuf2[1] = (uint8_t)(txId2 & 0xFF);
            srv.sin_addr.s_addr = inet_addr("8.8.8.8");
            sendto(dnsUdpFd, qBuf2, qLen, 0, (struct sockaddr*)&srv, sizeof(srv));
        }

        uint32_t waitStep = sentBackup ? (totalBudgetMs - elapsed)
                                       : ((100U - elapsed < totalBudgetMs - elapsed) ? (100U - elapsed) : (totalBudgetMs - elapsed));
        fd_set rfd;
        FD_ZERO(&rfd);
        FD_SET(dnsUdpFd, &rfd);
        struct timeval tv = { 0, (long)(waitStep * 1000UL) };
        int sel = select(dnsUdpFd + 1, &rfd, NULL, NULL, &tv);
        if (sel > 0) {
            uint8_t respBuf[512];
            while (true) {
                int rLen = recv(dnsUdpFd, respBuf, sizeof(respBuf), MSG_DONTWAIT);
                if (rLen <= 0) break;
                if (rLen >= 12) {
                    if (parseDnsResponsePacket(respBuf, (size_t)rLen, txId1, outIp, outTtlSec)) return true;
                    if (sentBackup && parseDnsResponsePacket(respBuf, (size_t)rLen, txId2, outIp, outTtlSec)) return true;
                }
            }
        }
    }
    return false;
}

static bool queryDnsUdpRaw(const char* host, IPAddress& outIp, uint32_t& outTtlSec) {
    if (!dnsIoMutex || xSemaphoreTake(dnsIoMutex, 450 / portTICK_PERIOD_MS) != pdTRUE) return false;

    if (dnsUdpFd < 0) {
        dnsUdpFd = socket(AF_INET, SOCK_DGRAM, 0);
        if (dnsUdpFd >= 0) {
            int flag = 1;
            setsockopt(dnsUdpFd, SOL_SOCKET, SO_REUSEADDR, &flag, sizeof(flag));
            struct sockaddr_in locAddr;
            memset(&locAddr, 0, sizeof(locAddr));
            locAddr.sin_family = AF_INET;
            locAddr.sin_port = htons(0);
            locAddr.sin_addr.s_addr = INADDR_ANY;
            bind(dnsUdpFd, (struct sockaddr*)&locAddr, sizeof(locAddr));
            setNonBlocking(dnsUdpFd, true);
        }
    }

    bool ok = false;
    if (dnsUdpFd >= 0) {
        uint8_t trash[128];
        while (recv(dnsUdpFd, trash, sizeof(trash), MSG_DONTWAIT) > 0) {}

        uint16_t txId = ++dnsTxCounter;
        uint8_t qBuf[128];
        size_t qLen = buildDnsQueryPacket(host, qBuf, sizeof(qBuf), txId);
        if (qLen > 0) {
            ok = queryDnsUdpDual(qBuf, qLen, txId, outIp, outTtlSec);
        }
    }

    xSemaphoreGive(dnsIoMutex);
    if (ok) updateSwrDnsEntry(host, outIp, outTtlSec);
    return ok;
}

void refreshDnsEntryBackground(const char* host) {
    if (!host || host[0] == '\0') return;
    IPAddress resIp;
    uint32_t ttlSec = 300;
    if (!queryDnsUdpRaw(host, resIp, ttlSec)) {
        if (swrDnsMutex && xSemaphoreTake(swrDnsMutex, 40 / portTICK_PERIOD_MS) == pdTRUE) {
            for (int i = 0; i < SWR_DNS_CAPACITY; i++) {
                if (swrDnsCache[i].inUse && strncmp(swrDnsCache[i].host, host, 47) == 0) {
                    swrDnsCache[i].refreshQueued = false;
                    break;
                }
            }
            xSemaphoreGive(swrDnsMutex);
        }
    }
}

bool resolveHostSafeAsync(const char* host, IPAddress& outIp) {
    if (!host || host[0] == '\0') return false;
    if (outIp.fromString(host)) return true;

    uint32_t now = millis();
    bool isFresh = false;
    bool isStale = false;
    bool needQueueRefresh = false;

    if (swrDnsMutex && xSemaphoreTake(swrDnsMutex, 40 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < SWR_DNS_CAPACITY; i++) {
            if (swrDnsCache[i].inUse && strncmp(swrDnsCache[i].host, host, 47) == 0) {
                swrDnsCache[i].lastUsedMs = now;
                outIp = IPAddress(swrDnsCache[i].ip);
                if ((int32_t)(swrDnsCache[i].expireMs - now) > 0) {
                    isFresh = true;
                } else if ((int32_t)(swrDnsCache[i].staleMs - now) > 0) {
                    isStale = true;
                    if (!swrDnsCache[i].refreshQueued) {
                        swrDnsCache[i].refreshQueued = true;
                        needQueueRefresh = true;
                    }
                }
                break;
            }
        }
        xSemaphoreGive(swrDnsMutex);
    }

    if (isFresh) {
        dnsCacheHits++;
        return true;
    }

    if (isStale) {
        if (needQueueRefresh && dnsRefreshQueue) {
            DnsRefreshReq req;
            strncpy(req.host, host, 47);
            req.host[47] = '\0';
            xQueueSend(dnsRefreshQueue, &req, 0);
        }
        dnsSwrStaleHits++;
        return true;
    }

    uint32_t ttlSec = 300;
    return queryDnsUdpRaw(host, outIp, ttlSec);
}

bool resolveHostSafe(const char* host, IPAddress& outIp) {
    return resolveHostSafeAsync(host, outIp);
}

const char* BASE_PAC_DOMAINS[] = {
    "youtube.com", "googlevideo.com", "ytimg.com", "ggpht.com", "gvt1.com",
    "youtu.be", "youtubei.googleapis.com", "youtube.googleapis.com",
    "jnn-pa.googleapis.com", "googleusercontent.com", "youtube-nocookie.com", "widevine.com",
    "gstatic.com",
    "discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media", "discordapp.io",
    "instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com",
    "telegram.org", "web.telegram.org", "t.me", "telegram.me", "telesco.pe"
};
const size_t BASE_PAC_COUNT = sizeof(BASE_PAC_DOMAINS) / sizeof(BASE_PAC_DOMAINS[0]);

const char* EXCLUDE_DOMAINS[] = {
    "ru", "su", "by", "kz", "yandex.net", "vk.com", "gosuslugi.ru", "sberbank.ru"
};
const size_t EXCLUDE_COUNT = sizeof(EXCLUDE_DOMAINS) / sizeof(EXCLUDE_DOMAINS[0]);

bool hasDomainSuffix(const String& h, const char* domain) {
    size_t hLen = h.length();
    size_t dLen = strlen(domain);
    if (hLen == dLen) return h.equalsIgnoreCase(domain);
    if (hLen > dLen + 1 && h.endsWith(domain) && h[hLen - dLen - 1] == '.') return true;
    return false;
}

bool isExcludedHost(const String& host) {
    String h = host;
    h.toLowerCase();
    for (size_t i = 0; i < EXCLUDE_COUNT; i++) {
        if (hasDomainSuffix(h, EXCLUDE_DOMAINS[i])) return true;
    }
    return false;
}

bool isGoogleFrontEndHost(const String& host) {
    return (hasDomainSuffix(host, "youtube.com") ||
            hasDomainSuffix(host, "googleapis.com") ||
            hasDomainSuffix(host, "ytimg.com") ||
            hasDomainSuffix(host, "ggpht.com") ||
            hasDomainSuffix(host, "googleusercontent.com") ||
            hasDomainSuffix(host, "youtu.be") ||
            host.equalsIgnoreCase("redirector.googlevideo.com"));
}

bool isGfeMediaHost(const String& host) {
    return (hasDomainSuffix(host, "ytimg.com") ||
            hasDomainSuffix(host, "ggpht.com") ||
            hasDomainSuffix(host, "googleusercontent.com"));
}

IPAddress getGfeFallbackIp(const String& host) {
    return isGfeMediaHost(host) ? lastWorkingGfeMediaIp : lastWorkingGfeWebIp;
}

void updateGfeFallbackIp(const String& host, const IPAddress& ip) {
    if (isGfeMediaHost(host)) lastWorkingGfeMediaIp = ip;
    else if (isGoogleFrontEndHost(host) && !host.equalsIgnoreCase("redirector.googlevideo.com")) {
        lastWorkingGfeWebIp = ip;
    }
}

String normalizeHostKey(const String& host) {
    String h = host;
    h.toLowerCase();
    if (h.endsWith(".googlevideo.com") && h != "redirector.googlevideo.com") {
        int snIdx = h.indexOf("sn-");
        if (snIdx >= 0) {
            String cluster = h.substring(snIdx, min((int)h.length(), snIdx + 8));
            int dotPos = cluster.indexOf('.');
            if (dotPos > 0) cluster = cluster.substring(0, dotPos);
            return cluster + ".googlevideo.com";
        }
        return "googlevideo.com";
    }
    int lastDot = h.lastIndexOf('.');
    if (lastDot > 0) {
        int prevDot = h.lastIndexOf('.', lastDot - 1);
        if (prevDot > 0) {
            String sld = h.substring(prevDot + 1);
            if (sld == "googleapis.com" || sld == "co.uk" || sld == "com.tr") {
                int thirdDot = h.lastIndexOf('.', prevDot - 1);
                if (thirdDot >= 0) return h.substring(thirdDot + 1);
                return h;
            }
            return sld;
        }
    }
    return h;
}

void rebuildAutoOrder() {
    uint8_t candidates[4] = { 3, 1, 2, 4 };
    for (int i = 0; i < 3; i++) {
        for (int j = i + 1; j < 4; j++) {
            if (stratScore[candidates[j]] > stratScore[candidates[i]]) {
                uint8_t tmp = candidates[i];
                candidates[i] = candidates[j];
                candidates[j] = tmp;
            }
        }
    }
    for (int i = 0; i < 4; i++) autoOrder[i] = candidates[i];
}

static uint32_t fnv1a32(const uint8_t* data, size_t len) {
    uint32_t h = 2166136261UL;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 16777619UL;
    }
    return h;
}
static uint32_t lastSavedSnapHash = 0;
static bool hasSavedSnapHash = false;

void saveCacheToNvs() {
    if (xSemaphoreTake(cacheMutex, 100 / portTICK_PERIOD_MS) != pdTRUE) {
        return;
    }
    bool forced = nvsForceSave;
    nvsSnapBuf.magic = NVS_BLOB_MAGIC;
    nvsSnapBuf.forcedStrat = forcedStrategy;
    nvsSnapBuf.savedTgMode = tgMode;
    nvsSnapBuf.gfeMediaIp = (uint32_t)lastWorkingGfeMediaIp;
    nvsSnapBuf.gfeWebIp = (uint32_t)lastWorkingGfeWebIp;
    nvsSnapBuf.savedFakeTtl = calibratedFakeTtl;
    memcpy(nvsSnapBuf.scores, stratScore, sizeof(stratScore));
    for (int i = 0; i < 6; i++) nvsSnapBuf.savedDcUseWs[i] = dcUseWs[i];
    memcpy(nvsSnapBuf.entries, hostCache, sizeof(hostCache));
    nvsDirty = false;
    nvsForceSave = false;
    initialNvsSaved = true;
    lastNvsSaveMs = millis();
    xSemaphoreGive(cacheMutex);

    uint32_t snapHash = fnv1a32((const uint8_t*)&nvsSnapBuf, sizeof(NvsSnapshot));
    if (!forced && hasSavedSnapHash && snapHash == lastSavedSnapHash) {
        return;
    }

    nvs_handle_t h;
    if (nvs_open("antidpi", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "snap_v9", &nvsSnapBuf, sizeof(NvsSnapshot));
        nvs_commit(h);
        nvs_close(h);
        lastSavedSnapHash = snapHash;
        hasSavedSnapHash = true;
    }
}

void loadCacheFromNvs() {
    nvs_handle_t h;
    if (nvs_open("antidpi", NVS_READONLY, &h) == ESP_OK) {
        size_t sz = sizeof(NvsSnapshot);
        if (nvs_get_blob(h, "snap_v9", &nvsSnapBuf, &sz) == ESP_OK && nvsSnapBuf.magic == NVS_BLOB_MAGIC) {
            if (nvsSnapBuf.forcedStrat >= -1 && nvsSnapBuf.forcedStrat < NUM_STRATEGIES) forcedStrategy = nvsSnapBuf.forcedStrat;
            if (nvsSnapBuf.savedTgMode >= 0 && nvsSnapBuf.savedTgMode <= 2) tgMode = nvsSnapBuf.savedTgMode;
            if (nvsSnapBuf.gfeMediaIp != 0 && !isPrivateOrReservedIp(IPAddress(nvsSnapBuf.gfeMediaIp))) lastWorkingGfeMediaIp = IPAddress(nvsSnapBuf.gfeMediaIp);
            if (nvsSnapBuf.gfeWebIp != 0 && !isPrivateOrReservedIp(IPAddress(nvsSnapBuf.gfeWebIp))) lastWorkingGfeWebIp = IPAddress(nvsSnapBuf.gfeWebIp);
            if (nvsSnapBuf.savedFakeTtl >= 1 && nvsSnapBuf.savedFakeTtl <= 3) calibratedFakeTtl = nvsSnapBuf.savedFakeTtl;
            memcpy(stratScore, nvsSnapBuf.scores, sizeof(stratScore));
            for (int i = 0; i < 6; i++) dcUseWs[i] = nvsSnapBuf.savedDcUseWs[i];
            memcpy(hostCache, nvsSnapBuf.entries, sizeof(hostCache));
            uint32_t now = millis();
            for (int i = 0; i < CACHE_SIZE; i++) {
                hostCache[i].lastUsedMs = now;
                hostCache[i].consecFails = 0;
                hostCache[i].slowCount = 0;
                hostCache[i].useAltGfeIp = false;
            }
            rebuildAutoOrder();
            initialNvsSaved = true;
            logPrintf("NVS loaded! Leader: %s | %s", STRAT_NAMES[autoOrder[0]], TG_MODE_NAMES[tgMode]);
        }
        nvs_close(h);
    }
}

uint8_t getHostStrategy(const String& host, bool& useAltIp) {
    useAltIp = false;
    if (isExcludedHost(host)) return 0;

    String key = normalizeHostKey(host);
    bool isVideoCluster = key.endsWith(".googlevideo.com") || (key == "googlevideo.com");
    bool isThumbOrApi   = key.endsWith("ytimg.com") || key.endsWith("ggpht.com") || key.endsWith("youtube.com") || key.endsWith("googleapis.com") || key.endsWith("googleusercontent.com");

    if (forcedStrategy >= 0 && forcedStrategy < NUM_STRATEGIES) {
        if (forcedStrategy == 4 && isThumbOrApi) return 3;
        return (uint8_t)forcedStrategy;
    }

    uint8_t defaultStrat = isVideoCluster ? 4 : (isThumbOrApi ? 3 : autoOrder[0]);
    uint8_t res = defaultStrat;

    if (xSemaphoreTake(cacheMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        res = defaultStrat;
        int freeIdx = -1, oldestIdx = 0;
        uint32_t oldestAge = 0;
        uint32_t now = millis();

        for (int i = 0; i < CACHE_SIZE; i++) {
            if (hostCache[i].key[0] != '\0' && strncmp(hostCache[i].key, key.c_str(), 39) == 0) {
                hostCache[i].lastUsedMs = now;
                res = hostCache[i].strat;
                useAltIp = hostCache[i].useAltGfeIp;
                xSemaphoreGive(cacheMutex);
                return res;
            }
            if (hostCache[i].key[0] == '\0' && freeIdx < 0) freeIdx = i;
            uint32_t age = now - hostCache[i].lastUsedMs;
            if (age >= oldestAge) {
                oldestAge = age;
                oldestIdx = i;
            }
        }

        int targetIdx = (freeIdx >= 0) ? freeIdx : oldestIdx;
        strncpy(hostCache[targetIdx].key, key.c_str(), 39);
        hostCache[targetIdx].key[39] = '\0';
        hostCache[targetIdx].strat = defaultStrat;
        hostCache[targetIdx].consecFails = 0;
        hostCache[targetIdx].slowCount = 0;
        hostCache[targetIdx].okCount = 0;
        hostCache[targetIdx].failCount = 0;
        hostCache[targetIdx].emaTtfbMs = 0;
        hostCache[targetIdx].useAltGfeIp = false;
        hostCache[targetIdx].lastUsedMs = now;
        res = hostCache[targetIdx].strat;
        xSemaphoreGive(cacheMutex);
    }
    return res;
}

void enableGfeIpFailoverOnly(const String& host, bool& useAltIp) {
    if (!isGoogleFrontEndHost(host)) return;
    String key = normalizeHostKey(host);
    if (xSemaphoreTake(cacheMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < CACHE_SIZE; i++) {
            if (hostCache[i].key[0] != '\0' && strncmp(hostCache[i].key, key.c_str(), 39) == 0) {
                hostCache[i].useAltGfeIp = true;
                useAltIp = true;
                break;
            }
        }
        xSemaphoreGive(cacheMutex);
    }
}

uint8_t reportHostFailure(const String& host, uint8_t usedStrat, bool& useAltIp) {
    uint8_t nextStrat = usedStrat;
    if (isExcludedHost(host) || forcedStrategy >= 0) return nextStrat;

    String key = normalizeHostKey(host);
    bool isThumbOrApi = key.endsWith("ytimg.com") || key.endsWith("ggpht.com") || key.endsWith("youtube.com") || key.endsWith("googleapis.com") || key.endsWith("googleusercontent.com");
    bool isVideoCluster = key.endsWith(".googlevideo.com") || (key == "googlevideo.com");

    if (xSemaphoreTake(cacheMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < CACHE_SIZE; i++) {
            if (hostCache[i].key[0] != '\0' && strncmp(hostCache[i].key, key.c_str(), 39) == 0) {
                hostCache[i].failCount++;
                hostCache[i].consecFails++;
                hostCache[i].slowCount = 0;

                if (isGoogleFrontEndHost(host) && !hostCache[i].useAltGfeIp) {
                    hostCache[i].useAltGfeIp = true;
                    hostCache[i].consecFails = 0;
                    useAltIp = true;
                    uint8_t keepStrat = isThumbOrApi ? 3 : autoOrder[0];
                    hostCache[i].strat = keepStrat;
                    nextStrat = keepStrat;
                    xSemaphoreGive(cacheMutex);
                    logPrintf("[GFE-FAILOVER] %s -> %s", key.c_str(), getGfeFallbackIp(host).toString().c_str());
                    return nextStrat;
                }

                if (hostCache[i].okCount > 0 && hostCache[i].consecFails < 2) {
                    nextStrat = hostCache[i].strat;
                    useAltIp = hostCache[i].useAltGfeIp;
                    xSemaphoreGive(cacheMutex);
                    return nextStrat;
                }

                hostCache[i].consecFails = 0;
                if (usedStrat == 4 && isVideoCluster && calibratedFakeTtl < 3) {
                    int prevTtl = calibratedFakeTtl;
                    calibratedFakeTtl++;
                    nvsDirty = true;
                    // Повторяем S4 с новым calibratedFakeTtl прежде чем уходить на другую стратегию
                    nextStrat = 4;
                    hostCache[i].strat = 4;
                    useAltIp = hostCache[i].useAltGfeIp;
                    xSemaphoreGive(cacheMutex);
                    logPrintf("[FAKE-TTL CALIB] %s TTL %d -> %d (retry S4)", key.c_str(), prevTtl, calibratedFakeTtl);
                    return nextStrat;
                }

                if (usedStrat < NUM_STRATEGIES && stratScore[usedStrat] > -50 && !isVideoCluster) {
                    stratScore[usedStrat] -= 1;
                    rebuildAutoOrder();
                }

                int nextPos = 0;
                for (int k = 0; k < 4; k++) {
                    if (autoOrder[k] == usedStrat) {
                        nextPos = (k + 1) % 4;
                        break;
                    }
                }
                nextStrat = autoOrder[nextPos];
                if (isThumbOrApi && nextStrat == 4) nextStrat = 3;
                hostCache[i].strat = nextStrat;
                useAltIp = hostCache[i].useAltGfeIp;
                xSemaphoreGive(cacheMutex);
                logPrintf("[ROTATE] %s: %s -> %s", key.c_str(), STRAT_NAMES[usedStrat], STRAT_NAMES[nextStrat]);
                return nextStrat;
            }
        }
        xSemaphoreGive(cacheMutex);
    }
    return nextStrat;
}

void reportHostSuccess(const String& host, uint8_t usedStrat, const IPAddress& connectedIp, unsigned long ttfbMs) {
    if (isExcludedHost(host)) return;
    if (usedStrat != 4 && ttfbMs > 5 && ttfbMs < 1000) {
        emaTtfbMs = (emaTtfbMs * 3 + (uint32_t)ttfbMs) / 4;
    }

    String key = normalizeHostKey(host);
    bool triggerDegrade = false;
    bool dummyAlt = false;

    if (xSemaphoreTake(cacheMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        if (usedStrat < NUM_STRATEGIES && stratScore[usedStrat] < 500) {
            stratScore[usedStrat] += 1;
            rebuildAutoOrder();
        }
        updateGfeFallbackIp(host, connectedIp);
        for (int i = 0; i < CACHE_SIZE; i++) {
            if (hostCache[i].key[0] != '\0' && strncmp(hostCache[i].key, key.c_str(), 39) == 0) {
                if (hostCache[i].okCount == 0 || hostCache[i].consecFails > 0) nvsDirty = true;
                hostCache[i].consecFails = 0;
                hostCache[i].okCount++;
                hostCache[i].useAltGfeIp = false;
                uint16_t curTtfb = (uint16_t)min(ttfbMs, 65000UL);
                hostCache[i].emaTtfbMs = (hostCache[i].emaTtfbMs == 0) ? curTtfb
                                         : (uint16_t)((hostCache[i].emaTtfbMs * 3 + curTtfb) / 4);

                uint32_t degradeThresh = (usedStrat == 4) ? 2500UL : 1800UL;
                if (ttfbMs > degradeThresh && forcedStrategy < 0 && !isGfeMediaHost(host)) {
                    hostCache[i].slowCount++;
                    if (hostCache[i].slowCount >= 3) {
                        hostCache[i].slowCount = 0;
                        triggerDegrade = true;
                    }
                } else {
                    hostCache[i].slowCount = 0;
                }
                break;
            }
        }
        xSemaphoreGive(cacheMutex);
    }

    if (triggerDegrade) {
        logPrintf("[TTFB DEGRADE] %s (%lums) -> rotate", key.c_str(), ttfbMs);
        reportHostFailure(host, usedStrat, dummyAlt);
    }
}

bool sendAll(int sockFd, const uint8_t* data, size_t len, int flags = 0) {
    size_t totalSent = 0;
    unsigned long lastProgressMs = millis();
    while (totalSent < len) {
        int n = send(sockFd, data + totalSent, len - totalSent, flags);
        if (n > 0) {
            totalSent += (size_t)n;
            lastProgressMs = millis();
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            if (millis() - lastProgressMs > 25000UL) return false;
            vTaskDelay(2 / portTICK_PERIOD_MS);
            continue;
        }
        return false;
    }
    return true;
}

bool recvExactFd(int fd, uint8_t* buf, size_t count, uint32_t timeoutMs = 3000) {
    size_t got = 0;
    unsigned long start = millis();
    while (got < count && (millis() - start < timeoutMs)) {
        fd_set rfd;
        FD_ZERO(&rfd);
        FD_SET(fd, &rfd);
        struct timeval tv = { 0, 50000 };
        int s = select(fd + 1, &rfd, NULL, NULL, &tv);
        if (s > 0) {
            int r = recv(fd, buf + got, count - got, 0);
            if (r <= 0) return false;
            got += (size_t)r;
        } else if (s < 0) {
            return false;
        }
    }
    return (got == count);
}

bool findSni(const uint8_t* data, size_t len, int& sniOffset, int& sniLen) {
    sniOffset = -1;
    sniLen = 0;
    if (len < 64 || data[0] != 0x16 || data[1] != 0x03 || data[5] != 0x01) return false;
    size_t pos = 43;
    if (pos >= len) return false;

    pos += 1 + data[pos];
    if (pos + 2 > len) return false;

    pos += 2 + ((data[pos] << 8) | data[pos + 1]);
    if (pos + 1 > len) return false;

    pos += 1 + data[pos];
    if (pos + 2 > len) return false;

    size_t ext_end = pos + 2 + ((data[pos] << 8) | data[pos + 1]);
    pos += 2;
    if (ext_end > len) ext_end = len;

    while (pos + 4 <= ext_end) {
        uint16_t ext_type = (data[pos] << 8) | data[pos + 1];
        uint16_t ext_len  = (data[pos + 2] << 8) | data[pos + 3];
        pos += 4;

        if (ext_type == 0x0000) {
            if (pos + 5 <= ext_end) {
                uint16_t nameLen = (data[pos + 3] << 8) | data[pos + 4];
                size_t offset = pos + 5;
                if (nameLen >= 3 && offset + nameLen <= len) {
                    sniOffset = (int)offset;
                    sniLen = (int)nameLen;
                    return true;
                }
            }
            return false;
        }
        if (pos + ext_len > ext_end) return false;
        pos += ext_len;
    }
    return false;
}

void calcSniCuts(const uint8_t* host, size_t len, int& cutSub, int& cutMid) {
    int firstDot = -1, lastDot = -1, prevDot = -1;
    for (size_t i = 0; i < len; i++) {
        if (host[i] == '.') {
            if (firstDot < 0) firstDot = (int)i;
            prevDot = lastDot;
            lastDot = (int)i;
        }
    }
    int startSld = prevDot + 1;
    int endSld = (lastDot < 0) ? (int)len : lastDot;
    cutMid = startSld + (endSld - startSld) / 2;

    if (firstDot >= 2 && firstDot < startSld) {
        cutSub = firstDot / 2;
    } else {
        cutSub = 2;
    }
    if (cutSub >= cutMid) {
        cutSub = (cutMid > 2) ? (cutMid / 2) : 1;
    }
}

bool executeClientHelloBypass(int sockFd, const uint8_t* buffer, size_t len, uint8_t strat, const char* hostStr, const IPAddress& ip) {
    if (strat == 0 || len < 64) return sendAll(sockFd, buffer, len, 0);

    int sniOff = -1, sniLen = 0;
    bool hasSni = findSni(buffer, len, sniOff, sniLen);
    if (!hasSni || sniOff < 43 || sniLen < 3) return sendAll(sockFd, buffer, len, 0);

    int relSub = 1, relMid = 2;
    calcSniCuts(buffer + sniOff, (size_t)sniLen, relSub, relMid);

    size_t cut1 = (size_t)(sniOff + relSub);
    size_t cut2 = (size_t)(sniOff + relMid);
    size_t pos1 = 6;

    if (cut1 <= pos1 || cut2 <= cut1 || cut2 + 1 >= len || len > BYPASS_BUF_SIZE - 16) {
        return sendAll(sockFd, buffer, len, 0);
    }

    bool ok = false;
    if (strat == 1 || strat == 3) {
        size_t p1Len = cut1 - 5;
        size_t p2Len = cut2 - cut1;
        size_t p3Len = len - cut2;

        static uint8_t bypassPool[2][BYPASS_BUF_SIZE];
        static bool bypassInUse[2] = { false, false };

        int bSlot = -1;
        if (bypassPoolMutex && xSemaphoreTake(bypassPoolMutex, 10 / portTICK_PERIOD_MS) == pdTRUE) {
            for (int i = 0; i < 2; i++) {
                if (!bypassInUse[i]) {
                    bypassInUse[i] = true;
                    bSlot = i;
                    break;
                }
            }
            xSemaphoreGive(bypassPoolMutex);
        }
        if (bSlot < 0) {
            return sendAll(sockFd, buffer, len, 0);
        }

        uint8_t* outBuf = bypassPool[bSlot];

        outBuf[0] = 0x16; outBuf[1] = buffer[1]; outBuf[2] = buffer[2];
        outBuf[3] = (p1Len >> 8) & 0xFF; outBuf[4] = p1Len & 0xFF;
        memcpy(outBuf + 5, buffer + 5, p1Len);

        size_t r2 = 5 + p1Len;
        outBuf[r2 + 0] = 0x16; outBuf[r2 + 1] = buffer[1]; outBuf[r2 + 2] = buffer[2];
        outBuf[r2 + 3] = (p2Len >> 8) & 0xFF; outBuf[r2 + 4] = p2Len & 0xFF;
        memcpy(outBuf + r2 + 5, buffer + cut1, p2Len);

        size_t r3 = r2 + 5 + p2Len;
        outBuf[r3 + 0] = 0x16; outBuf[r3 + 1] = buffer[1]; outBuf[r3 + 2] = buffer[2];
        outBuf[r3 + 3] = (p3Len >> 8) & 0xFF; outBuf[r3 + 4] = p3Len & 0xFF;
        memcpy(outBuf + r3 + 5, buffer + cut2, p3Len);

        if (strat == 1) {
            ok = sendAll(sockFd, outBuf, r2, 0);
            esp_rom_delay_us(400);
            ok = ok && sendAll(sockFd, outBuf + r2, r3 - r2, 0);
            esp_rom_delay_us(400);
            ok = ok && sendAll(sockFd, outBuf + r3, 5 + p3Len, 0);
        } else {
            ok = sendAll(sockFd, outBuf, pos1, 0);
            esp_rom_delay_us(400);
            ok = ok && sendAll(sockFd, outBuf + pos1, r2 - pos1, 0);
            esp_rom_delay_us(400);
            ok = ok && sendAll(sockFd, outBuf + r2, r3 - r2, 0);
            esp_rom_delay_us(400);
            ok = ok && sendAll(sockFd, outBuf + r3, 5 + p3Len, 0);
        }
        if (bypassPoolMutex && xSemaphoreTake(bypassPoolMutex, 20 / portTICK_PERIOD_MS) == pdTRUE) {
            bypassInUse[bSlot] = false;
            xSemaphoreGive(bypassPoolMutex);
        } else {
            bypassInUse[bSlot] = false;
        }
    } else if (strat == 2) {
        ok = sendAll(sockFd, buffer, pos1, 0);
        esp_rom_delay_us(400);
        ok = ok && sendAll(sockFd, buffer + pos1, cut1 - pos1, 0);
        esp_rom_delay_us(400);
        ok = ok && sendAll(sockFd, buffer + cut1, cut2 - cut1, 0);
        esp_rom_delay_us(400);
        ok = ok && sendAll(sockFd, buffer + cut2, len - cut2, 0);
    } else if (strat == 4) {
        int ttlLow = (calibratedFakeTtl >= 1 && calibratedFakeTtl <= 3) ? calibratedFakeTtl : 1;
        int ttlNorm = 64;
        // 1. Голова (0..cut1) с низким TTL; пауза ДО возврата TTL=64 чтобы tcpip_thread отправил пакет с ttlLow!
        setsockopt(sockFd, IPPROTO_IP, IP_TTL, &ttlLow, sizeof(ttlLow));
        ok = sendAll(sockFd, buffer, cut1, 0);
        vTaskDelay(2 / portTICK_PERIOD_MS);
        setsockopt(sockFd, IPPROTO_IP, IP_TTL, &ttlNorm, sizeof(ttlNorm));

        // 2. Хвост отправляем 4 отдельными TCP-сегментами.
        size_t tailStart = cut1;
        size_t tailLen = len - cut1;
        size_t s1 = (cut2 > cut1 && cut2 + 8 < len) ? (cut2 - cut1) : (tailLen / 4);
        size_t rem = tailLen - s1;
        size_t s2 = rem / 3;
        size_t s3 = rem / 3;
        size_t s4 = rem - s2 - s3;

        size_t p2 = tailStart + s1;
        size_t p3 = p2 + s2;
        size_t p4 = p3 + s3;

        ok = ok && sendAll(sockFd, buffer + tailStart, s1, 0);
        esp_rom_delay_us(400);
        ok = ok && sendAll(sockFd, buffer + p2, s2, 0);
        esp_rom_delay_us(400);
        ok = ok && sendAll(sockFd, buffer + p3, s3, 0);
        esp_rom_delay_us(400);
        if (s4 > 0) {
            ok = ok && sendAll(sockFd, buffer + p4, s4, 0);
        }
    } else {
        ok = sendAll(sockFd, buffer, len, 0);
    }

    logPrintf("[%s] %s [%u.%u.%u.%u] len=%u sni=%d cuts=%u,%u",
              STRAT_NAMES[strat], hostStr, ip[0], ip[1], ip[2], ip[3], (unsigned)len, sniOff, (unsigned)cut1, (unsigned)cut2);
    return ok;
}

// --- TELEGRAM HYBRID ENGINE ---

int extractDcFromObfuscated2(const uint8_t* hdr64) {
    uint8_t iv[16];
    memcpy(iv, hdr64 + 40, 16);

    uint16_t carry = 3;
    for (int i = 15; i >= 0 && carry > 0; i--) {
        uint16_t sum = (uint16_t)iv[i] + carry;
        iv[i] = (uint8_t)(sum & 0xFF);
        carry = sum >> 8;
    }

    uint8_t keystream[16];
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, hdr64 + 8, 256);
    mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, iv, keystream);
    mbedtls_aes_free(&aes);

    uint8_t plain[8];
    for (int i = 0; i < 8; i++) {
        plain[i] = hdr64[56 + i] ^ keystream[8 + i];
    }

    uint32_t tag = (uint32_t)plain[0] |
                   ((uint32_t)plain[1] << 8) |
                   ((uint32_t)plain[2] << 16) |
                   ((uint32_t)plain[3] << 24);

    if (tag != 0xefefefefUL && tag != 0xeeeeeeeeUL && tag != 0xddddddddUL) {
        return 0;
    }

    int16_t rawDc = (int16_t)((uint16_t)plain[4] | ((uint16_t)plain[5] << 8));
    int dc = (rawDc < 0) ? -rawDc : rawDc;
    if (dc > 10000) dc -= 10000;
    return (dc >= 1 && dc <= 5) ? dc : 0;
}

bool sendMtprotoSplitDirect(int sockFd, const uint8_t* data, size_t len) {
    if (len < 64) return sendAll(sockFd, data, len, 0);
    int ttlLow = 1, ttlNorm = 64;
    setsockopt(sockFd, IPPROTO_IP, IP_TTL, &ttlLow, sizeof(ttlLow));
    bool ok = sendAll(sockFd, data, 4, 0);
    setsockopt(sockFd, IPPROTO_IP, IP_TTL, &ttlNorm, sizeof(ttlNorm));
    vTaskDelay(3 / portTICK_PERIOD_MS);
    ok = ok && sendAll(sockFd, data + 4, 12, 0);
    vTaskDelay(3 / portTICK_PERIOD_MS);
    ok = ok && sendAll(sockFd, data + 16, 16, 0);
    vTaskDelay(3 / portTICK_PERIOD_MS);
    ok = ok && sendAll(sockFd, data + 32, len - 32, 0);
    return ok;
}

struct TlsBioContext {
    int sockFd;
    uint8_t strat;
    bool firstPacketSent;
    const char* host;
    IPAddress ip;
};

// Все контексты mbedTLS размещаются в статическом пуле .bss (0 байт malloc в runtime)
struct WsTlsBundle {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_context entropy;
};

static WsTlsBundle wsTlsPool[MAX_WS_SLOTS];
static bool wsTlsSlotInUse[MAX_WS_SLOTS];

void initWsTlsBundle(WsTlsBundle* b) {
    mbedtls_ssl_init(&b->ssl);
    mbedtls_ssl_config_init(&b->conf);
    mbedtls_ctr_drbg_init(&b->ctr_drbg);
    mbedtls_entropy_init(&b->entropy);
}

void freeWsTlsBundle(WsTlsBundle* b) {
    if (!b) return;
    mbedtls_ssl_free(&b->ssl);
    mbedtls_ssl_config_free(&b->conf);
    mbedtls_ctr_drbg_free(&b->ctr_drbg);
    mbedtls_entropy_free(&b->entropy);
}

WsTlsBundle* acquireWsTlsBundle(int* outIdx) {
    *outIdx = -1;
    if (xSemaphoreTake(wsTlsMutex, 200 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < MAX_WS_SLOTS; i++) {
            if (!wsTlsSlotInUse[i]) {
                wsTlsSlotInUse[i] = true;
                *outIdx = i;
                initWsTlsBundle(&wsTlsPool[i]);
                xSemaphoreGive(wsTlsMutex);
                return &wsTlsPool[i];
            }
        }
        xSemaphoreGive(wsTlsMutex);
    }
    return NULL;
}

void releaseWsTlsBundle(int idx) {
    if (idx < 0 || idx >= MAX_WS_SLOTS) return;
    freeWsTlsBundle(&wsTlsPool[idx]);
    if (xSemaphoreTake(wsTlsMutex, 200 / portTICK_PERIOD_MS) == pdTRUE) {
        wsTlsSlotInUse[idx] = false;
        xSemaphoreGive(wsTlsMutex);
    }
}

int mbedtlsFragmentedSend(void* ctx, const unsigned char* buf, size_t len) {
    TlsBioContext* bio = (TlsBioContext*)ctx;
    if (!bio->firstPacketSent && len >= 64 && buf[0] == 0x16 && buf[1] == 0x03) {
        bio->firstPacketSent = true;
        if (executeClientHelloBypass(bio->sockFd, buf, len, bio->strat, bio->host, bio->ip)) {
            return (int)len;
        }
        return MBEDTLS_ERR_SSL_CONN_EOF;
    }
    int n = send(bio->sockFd, buf, len, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_SSL_CONN_EOF;
    }
    return n;
}

int mbedtlsCustomRecv(void* ctx, unsigned char* buf, size_t len) {
    TlsBioContext* bio = (TlsBioContext*)ctx;
    int n = recv(bio->sockFd, buf, len, 0);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ;
        return MBEDTLS_ERR_SSL_CONN_EOF;
    }
    if (n == 0) return MBEDTLS_ERR_SSL_CONN_EOF;
    return n;
}

bool sslWriteAll(mbedtls_ssl_context* ssl, const uint8_t* data, size_t len) {
    size_t sent = 0;
    unsigned long lastProg = millis();
    while (sent < len) {
        int r = mbedtls_ssl_write(ssl, data + sent, len - sent);
        if (r > 0) {
            sent += (size_t)r;
            lastProg = millis();
            continue;
        }
        if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) {
            if (millis() - lastProg > 15000UL) return false;
            vTaskDelay(2 / portTICK_PERIOD_MS);
            continue;
        }
        return false;
    }
    return true;
}

bool sslReadExact(mbedtls_ssl_context* ssl, int sockFd, uint8_t* out, size_t count, uint32_t timeoutMs) {
    size_t got = 0;
    unsigned long start = millis();
    while (got < count && (millis() - start < timeoutMs)) {
        if (mbedtls_ssl_get_bytes_avail(ssl) == 0) {
            fd_set rfd;
            FD_ZERO(&rfd);
            FD_SET(sockFd, &rfd);
            struct timeval tv = { 0, 50000 };
            int s = select(sockFd + 1, &rfd, NULL, NULL, &tv);
            if (s < 0) return false;
            if (s == 0) continue;
        }
        int r = mbedtls_ssl_read(ssl, out + got, count - got);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            vTaskDelay(1 / portTICK_PERIOD_MS);
            continue;
        }
        return false;
    }
    return (got == count);
}

// Отправка единого замаскированного бинарного WebSocket-кадра по RFC 6455
// Если hasHeadroom14 == true, перед payload зарезервировано 14 байт -> отправка за 1 вызов sslWriteAll!
bool sendWsBinaryFrame(mbedtls_ssl_context* ssl, uint8_t* payload, size_t len, bool hasHeadroom14 = false) {
    if (len == 0) return true;
    uint8_t stackHdr[14];
    size_t hdrLen = 0;
    uint8_t b0 = 0x82; // FIN=1, Opcode=2 (Binary)
    uint8_t b1 = 0;
    if (len <= 125) {
        b1 = 0x80 | (uint8_t)len;
        hdrLen = 2;
    } else if (len <= 65535) {
        b1 = 0x80 | 126;
        hdrLen = 4;
    } else {
        b1 = 0x80 | 127;
        hdrLen = 10;
    }

    uint32_t maskKey = esp_random();
    uint8_t mask[4] = {
        (uint8_t)(maskKey & 0xFF),
        (uint8_t)((maskKey >> 8) & 0xFF),
        (uint8_t)((maskKey >> 16) & 0xFF),
        (uint8_t)((maskKey >> 24) & 0xFF)
    };

    uint8_t* hdr = hasHeadroom14 ? (payload - (hdrLen + 4)) : stackHdr;
    hdr[0] = b0;
    hdr[1] = b1;
    if (len > 125 && len <= 65535) {
        hdr[2] = (uint8_t)((len >> 8) & 0xFF);
        hdr[3] = (uint8_t)(len & 0xFF);
    } else if (len > 65535) {
        hdr[2] = 0; hdr[3] = 0; hdr[4] = 0; hdr[5] = 0;
        hdr[6] = (uint8_t)((len >> 24) & 0xFF);
        hdr[7] = (uint8_t)((len >> 16) & 0xFF);
        hdr[8] = (uint8_t)((len >> 8) & 0xFF);
        hdr[9] = (uint8_t)(len & 0xFF);
    }
    memcpy(hdr + hdrLen, mask, 4);
    hdrLen += 4;

    // Быстрое 32-битное маскирование для выровненных буферов (в 4 раза быстрее)
    if (((uintptr_t)payload & 3) == 0) {
        uint32_t mask32 = *(const uint32_t*)mask;
        uint32_t* p32 = (uint32_t*)payload;
        size_t words = len >> 2;
        for (size_t i = 0; i < words; i++) {
            p32[i] ^= mask32;
        }
        for (size_t i = words << 2; i < len; i++) {
            payload[i] ^= mask[i & 3];
        }
    } else {
        for (size_t i = 0; i < len; i++) {
            payload[i] ^= mask[i & 3];
        }
    }
    if (hasHeadroom14) {
        return sslWriteAll(ssl, hdr, hdrLen + len);
    }
    if (!sslWriteAll(ssl, hdr, hdrLen)) return false;
    return sslWriteAll(ssl, payload, len);
}

static mbedtls_ssl_session savedDcSession[6];
static bool dcSessionValid[6] = { false };

static void freeAllDcSessionsSafe() {
    if (tlsHandshakeMutex && xSemaphoreTake(tlsHandshakeMutex, 200 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < 6; i++) {
            if (dcSessionValid[i]) {
                mbedtls_ssl_session_free(&savedDcSession[i]);
                mbedtls_ssl_session_init(&savedDcSession[i]);
                dcSessionValid[i] = false;
            }
        }
        xSemaphoreGive(tlsHandshakeMutex);
    }
}

bool enqueueTelegramWsJob(int clientFd, int dcId, const uint8_t* replayBuf, size_t replayLen) {
    if (!tgWsQueue || !tgJobMutex || replayLen < 64 || replayLen > TG_WS_REPLAY_MAX) return false;
    if (dcId == 1 || dcId == 3) return false;

    __atomic_add_fetch(&wsWaitingCount, 1, __ATOMIC_RELAXED);
    BaseType_t gotSlot = xSemaphoreTake(wsSlots, 350 / portTICK_PERIOD_MS);
    __atomic_sub_fetch(&wsWaitingCount, 1, __ATOMIC_RELAXED);
    if (gotSlot != pdTRUE) {
        logPrintf("[TG-WS] Skip DC%d: all %d WS slots busy", dcId, MAX_WS_SLOTS);
        return false;
    }

    int jobIdx = -1;
    if (xSemaphoreTake(tgJobMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < MAX_WS_SLOTS; i++) {
            if (!tgWsJobInUse[i]) {
                tgWsJobInUse[i] = true;
                tgWsJobs[i].clientFd = clientFd;
                tgWsJobs[i].dcId = dcId;
                tgWsJobs[i].replayLen = replayLen;
                memcpy(tgWsJobs[i].replayBuf, replayBuf, replayLen);
                jobIdx = i;
                break;
            }
        }
        xSemaphoreGive(tgJobMutex);
    }

    if (jobIdx < 0) {
        xSemaphoreGive(wsSlots);
        return false;
    }

    if (xQueueSend(tgWsQueue, &jobIdx, 100 / portTICK_PERIOD_MS) != pdTRUE) {
        if (xSemaphoreTake(tgJobMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
            tgWsJobInUse[jobIdx] = false;
            xSemaphoreGive(tgJobMutex);
        }
        xSemaphoreGive(wsSlots);
        return false;
    }
    return true;
}

bool runTelegramWsBridge(int clientFd, int dcId, uint8_t* replayBuf, size_t replayLen, uint8_t* streamBuf) {
    if (clientFd < 0 || dcId == 1 || dcId == 3) {
        return false;
    }

    size_t maxBlk = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    if (ESP.getFreeHeap() < 25000 || maxBlk < 14000) {
        logPrintf("[TG-WS] Skip DC%d: low SRAM (free=%uB maxblk=%uB)",
                  dcId, (unsigned)ESP.getFreeHeap(), (unsigned)maxBlk);
        return false;
    }

    char wsHost[36];
    snprintf(wsHost, sizeof(wsHost), "kws%d.web.telegram.org", dcId);

    IPAddress wsIp;
    if (!resolveHostSafe(wsHost, wsIp) || isPrivateOrReservedIp(wsIp)) {
        wsIp = (dcId == 5) ? IPAddress(91, 108, 56, 130) : IPAddress(149, 154, 167, 220);
    }
    int wsFd = connectTcpTimeout(wsIp, 443, 1500);
    if (wsFd < 0) {
        IPAddress fallbackIp = (dcId == 5) ? IPAddress(91, 108, 56, 130) : IPAddress(149, 154, 167, 220);
        if (wsIp != fallbackIp) {
            wsIp = fallbackIp;
            wsFd = connectTcpTimeout(wsIp, 443, 1200);
        } else if (dcId == 5) {
            wsIp = IPAddress(149, 154, 167, 220);
            wsFd = connectTcpTimeout(wsIp, 443, 1200);
        }
    }

    if (wsFd < 0) {
        logPrintf("[TG-WS] TCP fail %s (%s)", wsHost, wsIp.toString().c_str());
        return false;
    }

    int wsTlsIdx = -1;
    WsTlsBundle* tls = acquireWsTlsBundle(&wsTlsIdx);
    if (!tls) {
        closeFdAbort(wsFd);
        return false;
    }

    bool handshakeOk = false;
    bool dummyAlt = false;
    uint8_t strat = getHostStrategy(String(wsHost), dummyAlt);
    int hsRet = 0;

    for (int attempt = 0; attempt < 2 && !handshakeOk; attempt++) {
        if (attempt > 0) {
            releaseWsTlsBundle(wsTlsIdx);
            closeFdAbort(wsFd);
            wsFd = connectTcpTimeout(wsIp, 443, 1200);
            if (wsFd < 0) return false;
            tls = acquireWsTlsBundle(&wsTlsIdx);
            if (!tls) {
                closeFdAbort(wsFd);
                return false;
            }
        }

        TlsBioContext bioCtx = { wsFd, strat, false, wsHost, wsIp };
        bool usedCachedSession = false;

        if (mbedtls_ctr_drbg_seed(&tls->ctr_drbg, mbedtls_entropy_func, &tls->entropy, NULL, 0) == 0 &&
            mbedtls_ssl_config_defaults(&tls->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0) {

            mbedtls_ssl_conf_authmode(&tls->conf, MBEDTLS_SSL_VERIFY_NONE);
            mbedtls_ssl_conf_rng(&tls->conf, mbedtls_ctr_drbg_random, &tls->ctr_drbg);

            if (mbedtls_ssl_setup(&tls->ssl, &tls->conf) == 0 &&
                mbedtls_ssl_set_hostname(&tls->ssl, wsHost) == 0) {

                mbedtls_ssl_set_bio(&tls->ssl, &bioCtx, mbedtlsFragmentedSend, mbedtlsCustomRecv, NULL);

                if (dcId >= 1 && dcId <= 5 && tlsHandshakeMutex &&
                    xSemaphoreTake(tlsHandshakeMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
                    if (dcSessionValid[dcId]) {
                        mbedtls_ssl_set_session(&tls->ssl, &savedDcSession[dcId]);
                        usedCachedSession = true;
                    }
                    xSemaphoreGive(tlsHandshakeMutex);
                }

                unsigned long hsStart = millis();
                while ((hsRet = mbedtls_ssl_handshake(&tls->ssl)) != 0) {
                    if (hsRet != MBEDTLS_ERR_SSL_WANT_READ && hsRet != MBEDTLS_ERR_SSL_WANT_WRITE) break;
                    if (millis() - hsStart > 2500) break;
                    vTaskDelay(2 / portTICK_PERIOD_MS);
                }

                if (dcId >= 1 && dcId <= 5 && tlsHandshakeMutex &&
                    xSemaphoreTake(tlsHandshakeMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
                    if (hsRet == 0) {
                        handshakeOk = true;
                        if (dcSessionValid[dcId]) {
                            mbedtls_ssl_session_free(&savedDcSession[dcId]);
                            mbedtls_ssl_session_init(&savedDcSession[dcId]);
                            dcSessionValid[dcId] = false;
                        }
                        if (mbedtls_ssl_get_session(&tls->ssl, &savedDcSession[dcId]) == 0) {
                            dcSessionValid[dcId] = true;
                        }
                    } else if (usedCachedSession) {
                        mbedtls_ssl_session_free(&savedDcSession[dcId]);
                        mbedtls_ssl_session_init(&savedDcSession[dcId]);
                        dcSessionValid[dcId] = false;
                    }
                    xSemaphoreGive(tlsHandshakeMutex);
                } else if (hsRet == 0) {
                    handshakeOk = true;
                }
            }
        }
        if (!usedCachedSession) break;
    }

    if (!handshakeOk) {
        logPrintf("[TG-WS] TLS fail %s (%s) err=-0x%04X", wsHost, wsIp.toString().c_str(), -hsRet);
        releaseWsTlsBundle(wsTlsIdx);
        closeFdAbort(wsFd);
        return false;
    }

    char* wsReq = (char*)streamBuf;
    int reqLen = snprintf(wsReq, 384,
             "GET /apiws HTTP/1.1\r\n"
             "Host: %s\r\n"
             "Upgrade: websocket\r\n"
             "Connection: Upgrade\r\n"
             "Origin: https://web.telegram.org\r\n"
             "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
             "Sec-WebSocket-Protocol: binary\r\n"
             "Sec-WebSocket-Version: 13\r\n\r\n", wsHost);

    bool wsUpgraded = false;
    if (sslWriteAll(&tls->ssl, (const uint8_t*)wsReq, (size_t)reqLen)) {
        size_t hdrLen = 0;
        unsigned long upgStart = millis();
        while (millis() - upgStart < 2500 && hdrLen < 1020) {
            int r = mbedtls_ssl_read(&tls->ssl, streamBuf + hdrLen, 1);
            if (r == 1) {
                hdrLen++;
                streamBuf[hdrLen] = '\0';
                if (hdrLen >= 4 && memcmp(streamBuf + hdrLen - 4, "\r\n\r\n", 4) == 0) {
                    if (strstr((const char*)streamBuf, " 101 ") != NULL) wsUpgraded = true;
                    break;
                }
            } else if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
                vTaskDelay(2 / portTICK_PERIOD_MS);
            } else {
                break;
            }
        }
    }

    bool replayOk = false;
    if (wsUpgraded && replayLen >= 64) {
        replayOk = sendWsBinaryFrame(&tls->ssl, replayBuf, replayLen);
    }

    if (!replayOk) {
        logPrintf("[TG-WS] Upgrade fail %s (%s)", wsHost, wsIp.toString().c_str());
        releaseWsTlsBundle(wsTlsIdx);
        closeFdAbort(wsFd);
        return false;
    }

    if (!dcUseWs[dcId]) {
        dcUseWs[dcId] = true;
        nvsDirty = true;
    }

    uint8_t* rawReadBuf = streamBuf;
    size_t totalClientPayload = replayLen;
    size_t totalServerPayload = 0;

    while (true) {
        int extra = recv(clientFd, rawReadBuf, TG_WS_BUF_SIZE, MSG_DONTWAIT);
        if (extra <= 0) break;
        totalClientPayload += (size_t)extra;
        if (!sendWsBinaryFrame(&tls->ssl, rawReadBuf, (size_t)extra, true)) {
            releaseWsTlsBundle(wsTlsIdx);
            closeFdAbort(wsFd);
            return false;
        }
    }

    logPrintf("[TG-WS OK] DC%d via %s tx=%uB", dcId, wsHost, (unsigned)totalClientPayload);

    unsigned long lastActMs = millis();

    while (clientFd >= 0 && wsFd >= 0) {
        bool hasSslPending = (mbedtls_ssl_get_bytes_avail(&tls->ssl) > 0);
        fd_set rfd;
        FD_ZERO(&rfd);
        FD_SET(clientFd, &rfd);
        FD_SET(wsFd, &rfd);
        int maxFd = (clientFd > wsFd ? clientFd : wsFd) + 1;

        struct timeval tv = { 0, hasSslPending ? 1000 : 200000 };
        int sel = select(maxFd, &rfd, NULL, NULL, &tv);
        if (sel == 0 && !hasSslPending) {
            unsigned long idleMs = millis() - lastActMs;
            bool isSmallProbe = (totalClientPayload <= 300 && totalServerPayload <= 600);

            if (wsWaitingCount > 0) {
                if ((isSmallProbe && idleMs > 1500UL) || idleMs > 5000UL) break;
            }
            uint32_t idleLimit = isSmallProbe ? 4000UL : ((uxSemaphoreGetCount(wsSlots) == 0) ? 25000UL : 45000UL);
            if (idleMs < idleLimit) continue;
            break;
        }
        if (sel < 0) break;

        if (FD_ISSET(clientFd, &rfd)) {
            int n = recv(clientFd, rawReadBuf, TG_WS_BUF_SIZE, 0);
            if (n <= 0) break;
            lastActMs = millis();
            totalClientPayload += (size_t)n;
            if (!sendWsBinaryFrame(&tls->ssl, rawReadBuf, (size_t)n, true)) break;
        }

        if (hasSslPending || FD_ISSET(wsFd, &rfd)) {
            uint8_t fh[2];
            if (!sslReadExact(&tls->ssl, wsFd, fh, 2, 5000)) break;
            lastActMs = millis();

            uint8_t opcode = fh[0] & 0x0F;
            bool masked = (fh[1] & 0x80) != 0;
            size_t payloadLen = fh[1] & 0x7F;

            if (payloadLen == 126) {
                uint8_t ext[2];
                if (!sslReadExact(&tls->ssl, wsFd, ext, 2, 3000)) break;
                payloadLen = ((size_t)ext[0] << 8) | ext[1];
            } else if (payloadLen == 127) {
                uint8_t ext[8];
                if (!sslReadExact(&tls->ssl, wsFd, ext, 8, 3000)) break;
                payloadLen = ((size_t)ext[4] << 24) | ((size_t)ext[5] << 16) | ((size_t)ext[6] << 8) | ext[7];
            }
            if (payloadLen > 16777216) break;

            uint8_t mask[4] = {0, 0, 0, 0};
            if (masked && !sslReadExact(&tls->ssl, wsFd, mask, 4, 3000)) break;

            if (opcode == 0x08) break;

            size_t rem = payloadLen;
            size_t maskIdx = 0;
            bool transferOk = true;
            while (rem > 0) {
                size_t chunk = (rem > TG_WS_BUF_SIZE) ? TG_WS_BUF_SIZE : rem;
                if (!sslReadExact(&tls->ssl, wsFd, streamBuf, chunk, 10000)) {
                    transferOk = false;
                    break;
                }
                if (masked) {
                    for (size_t i = 0; i < chunk; i++) streamBuf[i] ^= mask[(maskIdx++) & 3];
                }
                if (opcode == 0x02 || opcode == 0x00) {
                    totalServerPayload += chunk;
                    if (!sendAll(clientFd, streamBuf, chunk, 0)) {
                        transferOk = false;
                        break;
                    }
                }
                rem -= chunk;
            }
            if (!transferOk) break;

            if (opcode == 0x09) {
                uint8_t pong[6] = { 0x8A, 0x80, 0, 0, 0, 0 };
                sslWriteAll(&tls->ssl, pong, 6);
            }
        }
    }

    mbedtls_ssl_close_notify(&tls->ssl);
    releaseWsTlsBundle(wsTlsIdx);
    closeFdAbort(wsFd);
    return true;
}

void tgWsWorkerTask(void* param) {
    int myWsSlot = (int)(intptr_t)param;
    while (true) {
        int jobIdx = -1;
        if (xQueueReceive(tgWsQueue, &jobIdx, portMAX_DELAY) == pdTRUE) {
            if (jobIdx >= 0 && jobIdx < MAX_WS_SLOTS) {
                int clientFd = tgWsJobs[jobIdx].clientFd;
                int dcId = tgWsJobs[jobIdx].dcId;
                size_t replayLen = tgWsJobs[jobIdx].replayLen;

                __atomic_add_fetch(&activeWsCount, 1, __ATOMIC_RELAXED);
                bool ok = runTelegramWsBridge(clientFd, dcId, tgWsJobs[jobIdx].replayBuf, replayLen, tgWsStreamBuffers[myWsSlot] + 14);
                __atomic_sub_fetch(&activeWsCount, 1, __ATOMIC_RELAXED);

                if (ok) closeFdGracefulTask(clientFd);
                else closeFdAbort(clientFd);

                if (xSemaphoreTake(tgJobMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
                    tgWsJobInUse[jobIdx] = false;
                    xSemaphoreGive(tgJobMutex);
                }
                xSemaphoreGive(wsSlots);
            }

            uint32_t watermark = (uint32_t)uxTaskGetStackHighWaterMark(NULL);
            if (watermark < minStackFreeBytes) {
                minStackFreeBytes = watermark;
                if (watermark < 512) {
                    logPrintf("[WARN] Low TG WS stack: %u bytes", (unsigned)watermark);
                }
            }
        }
    }
}

bool reactorEnqueueHandoff(int clientFd, int upstreamFd, bool isLongStream, const char* host) {
    if (!reactorAddQueue || clientFd < 0 || upstreamFd < 0) return false;
    setNonBlocking(clientFd, true);
    setNonBlocking(upstreamFd, true);
    RelayHandoffMsg msg;
    msg.clientFd = clientFd;
    msg.upstreamFd = upstreamFd;
    msg.isLongStream = isLongStream;
    strncpy(msg.host, host ? host : "-", sizeof(msg.host) - 1);
    msg.host[sizeof(msg.host) - 1] = '\0';
    if (xQueueSend(reactorAddQueue, &msg, 40 / portTICK_PERIOD_MS) == pdTRUE) {
        if (reactorWakeFd >= 0) {
            uint64_t one = 1;
            write(reactorWakeFd, &one, sizeof(one));
        }
        return true;
    }
    return false;
}

bool runSocks5Session(int& clientFd, int slotIdx) {
    uint8_t* streamBuf = streamPool[slotIdx];
    uint8_t* replayBuf = helloPool[slotIdx];

    uint8_t hdr[2];
    if (!recvExactFd(clientFd, hdr, 2) || hdr[0] != 0x05) {
        closeFdAbort(clientFd);
        return false;
    }
    uint8_t nmethods = hdr[1];
    if (nmethods > 64 || (nmethods > 0 && !recvExactFd(clientFd, streamBuf, nmethods))) {
        closeFdAbort(clientFd);
        return false;
    }
    const uint8_t authOk[2] = { 0x05, 0x00 };
    if (!sendAll(clientFd, authOk, 2, 0)) {
        closeFdAbort(clientFd);
        return false;
    }

    uint8_t reqHdr[4];
    if (!recvExactFd(clientFd, reqHdr, 4) || reqHdr[0] != 0x05 || reqHdr[1] != 0x01) {
        closeFdAbort(clientFd);
        return false;
    }

    IPAddress targetIp;
    uint16_t port = 443;
    uint8_t atyp = reqHdr[3];

    if (atyp == 0x01) {
        uint8_t addrBuf[6];
        if (!recvExactFd(clientFd, addrBuf, 6)) {
            closeFdAbort(clientFd);
            return false;
        }
        targetIp = IPAddress(addrBuf[0], addrBuf[1], addrBuf[2], addrBuf[3]);
        port = ((uint16_t)addrBuf[4] << 8) | addrBuf[5];
    } else if (atyp == 0x03) {
        uint8_t dlen = 0;
        char* dom = (char*)streamBuf;
        uint8_t portBuf[2];
        if (!recvExactFd(clientFd, &dlen, 1) || dlen == 0 ||
            !recvExactFd(clientFd, (uint8_t*)dom, dlen) ||
            !recvExactFd(clientFd, portBuf, 2)) {
            closeFdAbort(clientFd);
            return false;
        }
        dom[dlen] = '\0';
        port = ((uint16_t)portBuf[0] << 8) | portBuf[1];
        if (!isValidHostname(dom) || !resolveHostSafe(dom, targetIp)) {
            closeFdAbort(clientFd);
            return false;
        }
    } else {
        const uint8_t errV6[10] = { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        sendAll(clientFd, errV6, 10, 0);
        closeFdGracefulTask(clientFd);
        return false;
    }

    if (isPrivateOrReservedIp(targetIp)) {
        const uint8_t errForb[10] = { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        sendAll(clientFd, errForb, 10, 0);
        closeFdGracefulTask(clientFd);
        return false;
    }

    if (dcUseWs[1] && targetIp[0] == 149 && targetIp[1] == 154 && (targetIp[2] == 175 || targetIp[2] == 174)) {
        const uint8_t errUnreach[10] = { 0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        sendAll(clientFd, errUnreach, 10, 0);
        closeFdGracefulTask(clientFd);
        return false;
    }

    const uint8_t socksOk[10] = { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    if (!sendAll(clientFd, socksOk, 10, 0)) {
        closeFdAbort(clientFd);
        return false;
    }

    if (!recvExactFd(clientFd, replayBuf, 64, 3000)) {
        closeFdAbort(clientFd);
        return false;
    }
    size_t replayLen = 64;

    int dcId = extractDcFromObfuscated2(replayBuf);

    if (dcId >= 1 && dcId <= 5 && !isTelegramSubnetIp(targetIp)) {
        targetIp = getCanonicalTelegramDcIp(dcId);
    }

    bool shouldTryWsDirectly = (dcId >= 1 && dcId <= 5) &&
                               (tgMode == TG_MODE_WS || (tgMode == TG_MODE_AUTO && dcUseWs[dcId]));

    if (shouldTryWsDirectly) {
        if (enqueueTelegramWsJob(clientFd, dcId, replayBuf, replayLen)) {
            clientFd = -1; // Право владения передано tgWsWorkerTask!
            return true;
        }
        closeFdAbort(clientFd);
        return false;
    }

    logPrintf("[TG] %s:%u dc=%d mode=%s",
              targetIp.toString().c_str(), port, dcId, TG_MODE_NAMES[tgMode]);

    int upstreamFd = connectTcpTimeout(targetIp, port, 1500);
    bool gotServerReply = false;

    if (upstreamFd < 0) {
        logPrintf("[TG-DIRECT TCP FAIL] %s:%u (dc=%d)", targetIp.toString().c_str(), port, dcId);
    } else {
        size_t maxReplay = (tgMode == TG_MODE_DIRECT) ? HELLO_BUF_SIZE : TG_WS_REPLAY_MAX;
        while (replayLen < maxReplay) {
            int extra = recv(clientFd, replayBuf + replayLen, maxReplay - replayLen, MSG_DONTWAIT);
            if (extra <= 0) break;
            replayLen += (size_t)extra;
        }

        if (sendMtprotoSplitDirect(upstreamFd, replayBuf, replayLen)) {
            unsigned long waitStart = millis();
            while (millis() - waitStart < 1000) {
                fd_set rfd;
                FD_ZERO(&rfd);
                if (replayLen < maxReplay) FD_SET(clientFd, &rfd);
                FD_SET(upstreamFd, &rfd);
                int maxFd = (clientFd > upstreamFd ? clientFd : upstreamFd) + 1;
                struct timeval tv = { 0, 100000 };

                int sel = select(maxFd, &rfd, NULL, NULL, &tv);
                if (sel < 0) break;

                if (sel > 0 && FD_ISSET(clientFd, &rfd) && replayLen < maxReplay) {
                    size_t space = maxReplay - replayLen;
                    int n = recv(clientFd, replayBuf + replayLen, space, 0);
                    if (n <= 0) {
                        closeFdAbort(upstreamFd);
                        closeFdAbort(clientFd);
                        return false;
                    }
                    if (!sendAll(upstreamFd, replayBuf + replayLen, (size_t)n, 0)) break;
                    replayLen += (size_t)n;
                }

                if (sel > 0 && FD_ISSET(upstreamFd, &rfd)) {
                    int n = recv(upstreamFd, streamBuf, HS_BUF_SIZE, 0);
                    if (n > 0) {
                        gotServerReply = true;
                        logPrintf("[TG-DIRECT OK %lums] DC%d (%s) rx=%db",
                                  millis() - waitStart, dcId, targetIp.toString().c_str(), n);
                        if (!sendAll(clientFd, streamBuf, (size_t)n, 0)) {
                            closeFdAbort(upstreamFd);
                            closeFdAbort(clientFd);
                            return false;
                        }
                    }
                    break;
                }
            }
        }
        if (!gotServerReply) {
            logPrintf("[TG-DIRECT DPI TIMEOUT] %s:%u (dc=%d)", targetIp.toString().c_str(), port, dcId);
        }
    }

    if (gotServerReply) {
        char tgHost[24];
        snprintf(tgHost, sizeof(tgHost), "tg-dc%d", dcId);
        if (reactorEnqueueHandoff(clientFd, upstreamFd, true, tgHost)) {
            clientFd = -1; // Передано в Reactor
            return true;
        }
        closeFdAbort(upstreamFd);
        closeFdGracefulTask(clientFd);
        return false;
    }

    closeFdAbort(upstreamFd);

    if (tgMode == TG_MODE_DIRECT || dcId < 1 || dcId > 5) {
        closeFdAbort(clientFd);
        return false;
    }

    if (!dcUseWs[dcId]) {
        dcUseWs[dcId] = true;
        nvsDirty = true;
    }

    if (enqueueTelegramWsJob(clientFd, dcId, replayBuf, replayLen)) {
        clientFd = -1;
        return true;
    }
    closeFdAbort(clientFd);
    return false;
}

// --- ГЕНЕРАЦИЯ PAC И ВЕБ-ПАНЕЛИ ---

String generatePacScript() {
#ifdef BOARD_HAS_PSRAM
    String myIp = (WiFi.status() == WL_CONNECTED) ? WiFi.localIP().toString() : STATIC_IP.toString();
#else
    String myIp = (ETH.linkUp() ? ETH.localIP().toString() : STATIC_IP.toString());
#endif
    String pac;
    pac.reserve(1024);
    pac += "var DOMS=[\n";
    for (size_t i = 0; i < BASE_PAC_COUNT; i++) {
        pac += "\"";
        pac += BASE_PAC_DOMAINS[i];
        pac += "\"";
        if (i + 1 < BASE_PAC_COUNT) pac += ",";
    }
    pac += "];\n";
    pac += "function FindProxyForURL(url, host) {\n";
    pac += "  var h = host.toLowerCase();\n";
    pac += "  if (isPlainHostName(h) || shExpMatch(h, '192.168.*') || shExpMatch(h, '10.*') || shExpMatch(h, '172.1[6-9].*') || shExpMatch(h, '172.2[0-9].*') || shExpMatch(h, '172.3[0-1].*') || shExpMatch(h, '127.*') || shExpMatch(h, '*.ru') || shExpMatch(h, '*.local')) return 'DIRECT';\n";
    pac += "  for (var i = 0; i < DOMS.length; i++) {\n";
    pac += "    var d = DOMS[i];\n";
    pac += "    if (h === d || dnsDomainIs(h, '.' + d)) return 'PROXY " + myIp + ":" + String(PROXY_PORT) + "';\n";
    pac += "  }\n";
    pac += "  return 'DIRECT';\n";
    pac += "}\n";
    return pac;
}

String generateDashboardHtml() {
    String myIp = (ETH.linkUp() ? ETH.localIP().toString() : STATIC_IP.toString());
    String pacUrl = "http://" + myIp + ":" + String(PROXY_PORT) + "/proxy.pac";
    String tokStr = String(csrfToken, HEX);

    int reactorBusy = (int)activeRelayCount;
    int hsBusy    = MAX_HANDSHAKE_WORKERS - (hsSlots ? (int)uxSemaphoreGetCount(hsSlots) : 0);
    int wsBusy    = (int)activeWsCount;

    String html;
    html.reserve(4500);
    html += "<!DOCTYPE html><html><head><meta charset='utf-8'><title>WT32-ETH01 AntiDPI</title>";
    html += "<style>body{font-family:sans-serif;background:#121212;color:#eee;padding:15px;max-width:840px;margin:auto;}";
    html += ".card{background:#1e1e1e;padding:15px;border-radius:10px;margin-bottom:15px;}";
    html += ".btn{display:inline-block;padding:7px 12px;margin:3px;background:#2c2c2c;color:#fff;text-decoration:none;border-radius:6px;font-size:13px;}";
    html += ".btn.active{background:#00bcd4;font-weight:bold;}";
    html += "input{width:95%;padding:8px;background:#2a2a2a;color:#00ffcc;border:none;border-radius:6px;text-align:center;margin-top:5px;}";
    html += "pre{background:#0b0c10;color:#00ffcc;padding:10px;border-radius:6px;overflow-x:auto;font-size:12px;line-height:1.4;}</style></head><body>";

    html += "<div class='card'><h3>WT32-ETH01 LAN8720A AntiDPI Reactor (" + myIp + ":" + String(PROXY_PORT) + ")</h3>";
    size_t curMaxBlk = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    html += "<p style='font-size:12px;color:#aaa;'>"
            "<b>Reactor: " + String(reactorBusy) + "/" + String(MAX_RELAY_SESSIONS) + "</b> (LRU Evictions: " + String(reactorLruEvictions) + ") | "
            "HS Workers: " + String(hsBusy) + "/" + String(MAX_HANDSHAKE_WORKERS) + " | "
            "TG WS: " + String(wsBusy) + "/" + String(MAX_WS_SLOTS) + "<br>"
            "DNS SWR Hits: " + String(dnsCacheHits) + " (Stale: " + String(dnsSwrStaleHits) + ") | Fake TTL: " + String(calibratedFakeTtl) + "<br>"
            "SRAM: " + String(ESP.getFreeHeap() / 1024) + " KB (MaxBlk: " + String(curMaxBlk / 1024) + " KB) | "
            "MinStack: " + String(minStackFreeBytes) + " B | EMA TTFB: " + String(emaTtfbMs) + " ms<br>";
    html += "sdkconfig: SOCK=" + String(CONFIG_LWIP_MAX_SOCKETS) +
            " | ACT_TCP=" + String(CONFIG_LWIP_MAX_ACTIVE_TCP) +
            " | WND=" + String(CONFIG_LWIP_TCP_WND_DEFAULT) +
            " | SND=" + String(CONFIG_LWIP_TCP_SND_BUF_DEFAULT) + "<br>";
    html += "TG DC Cache: DC1=" + String(dcUseWs[1] ? "Skip(US)" : "Dir") +
            " DC2=" + String(dcUseWs[2] ? "WS" : "Dir") +
            " DC3=" + String(dcUseWs[3] ? "Skip(US)" : "Dir") +
            " DC4=" + String(dcUseWs[4] ? "WS" : "Dir") +
            " DC5=" + String(dcUseWs[5] ? "WS" : "Dir") + "</p>";

    html += "<div><b>YouTube/Web:</b> ";
    html += "<a class='btn " + String(forcedStrategy == -1 ? "active" : "") + "' href='/set?s=-1&t=" + tokStr + "'>AUTO (Video-&gt;S4 | Web-&gt;S3)</a>";
    for (int i = 0; i < NUM_STRATEGIES; i++) {
        html += "<a class='btn " + String(forcedStrategy == i ? "active" : "") + "' href='/set?s=" + String(i) + "&t=" + tokStr + "'>" + String(STRAT_NAMES[i]) + "</a>";
    }
    html += "<p style='font-size:11px;color:#888;margin:3px 0 0 0;'>* Режим AUTO оптимален: S4 сбивает замедление видео (20ms), а S3 мгновенно отдаёт превью (60ms).</p>";
    html += "</div><div style='margin-top:8px;'><b>Telegram SOCKS5:</b> ";
    for (int m = 0; m < 3; m++) {
        html += "<a class='btn " + String(tgMode == m ? "active" : "") + "' href='/set?tg=" + String(m) + "&t=" + tokStr + "'>" + String(TG_MODE_NAMES[m]) + "</a>";
    }
    html += "<a class='btn' style='background:#5c3d00' href='/set?rst_dc=1&t=" + tokStr + "'>Probe Direct DC</a>";
    html += "<a class='btn' style='background:#b71c1c' href='/set?rst_cache=1&t=" + tokStr + "'>Clear Host Cache</a>";
    html += "<a class='btn' style='background:#2e7d32' href='/set?save=1&t=" + tokStr + "'>Save NVS</a></div>";
    html += "<p style='font-size:13px;color:#ccc;margin-bottom:0;'>PAC URL / SOCKS5 Port 8080:<br><input type='text' value='" + pacUrl + "' readonly></p></div>";

    html += "<div class='card'><b>Live Log (<a href='/' style='color:#00bcd4'>Refresh</a>):</b><pre>";
    if (xSemaphoreTake(logMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < LOG_LINES; i++) {
            int idx = (logIndex + i) % LOG_LINES;
            if (logs[idx][0] != '\0') {
                for (size_t cIdx = 0; logs[idx][cIdx] != '\0'; cIdx++) {
                    char ch = logs[idx][cIdx];
                    if (ch == '<') html += "&lt;";
                    else if (ch == '>') html += "&gt;";
                    else if (ch == '&') html += "&amp;";
                    else html += ch;
                }
                html += "\n";
            }
        }
        xSemaphoreGive(logMutex);
    }
    html += "</pre></div></body></html>";
    return html;
}

void handleDirectHttpOnProxyPort(int& clientFd, const char* firstLine) {
    const char* sp1 = strchr(firstLine, ' ');
    if (!sp1) { closeFdAbort(clientFd); return; }
    const char* uriStart = sp1 + 1;
    const char* sp2 = strchr(uriStart, ' ');
    String uri = sp2 ? String(uriStart).substring(0, sp2 - uriStart) : String(uriStart);

    if (uri.startsWith("http://")) {
        String httpsUrl = "https://" + uri.substring(7);
        httpsUrl.replace("\r", "");
        httpsUrl.replace("\n", "");
        String redir = "HTTP/1.1 308 Permanent Redirect\r\nLocation: " + httpsUrl + "\r\nConnection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)redir.c_str(), redir.length(), 0);
        closeFdGracefulTask(clientFd);
        return;
    }

    if (uri.startsWith("/proxy.pac")) {
        String pac = generatePacScript();
        String hdr = "HTTP/1.1 200 OK\r\n"
                     "Content-Type: application/x-ns-proxy-autoconfig\r\n"
                     "Cache-Control: no-cache, no-store, must-revalidate\r\n"
                     "Pragma: no-cache\r\n"
                     "Expires: 0\r\n"
                     "Content-Length: " + String(pac.length()) + "\r\n"
                     "Connection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)hdr.c_str(), hdr.length(), 0);
        sendAll(clientFd, (const uint8_t*)pac.c_str(), pac.length(), 0);
        closeFdGracefulTask(clientFd);
        return;
    }

    if (uri.startsWith("/set?")) {
        String expectedTok = "t=" + String(csrfToken, HEX);
        if (uri.indexOf(expectedTok) < 0) {
            const char* forb = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nInvalid CSRF token";
            sendAll(clientFd, (const uint8_t*)forb, strlen(forb), 0);
            closeFdGracefulTask(clientFd);
            return;
        }
        int sIdx = uri.indexOf("s=");
        if (sIdx >= 0) {
            int endIdx = uri.indexOf('&', sIdx);
            String val = (endIdx > 0) ? uri.substring(sIdx + 2, endIdx) : uri.substring(sIdx + 2);
            int s = val.toInt();
            if (s >= -1 && s < NUM_STRATEGIES) {
                forcedStrategy = s;
                nvsDirty = true;
                logPrintf(s == -1 ? "=== Mode: AUTO-DPI ===" : "=== Forced: %s ===", (s == -1 ? "" : STRAT_NAMES[s]));
            }
        }
        int tgIdx = uri.indexOf("tg=");
        if (tgIdx >= 0) {
            int m = uri.substring(tgIdx + 3, tgIdx + 4).toInt();
            if (m >= 0 && m <= 2) {
                tgMode = m;
                nvsDirty = true;
                logPrintf("=== Telegram Mode: %s ===", TG_MODE_NAMES[m]);
            }
        }
        if (uri.indexOf("rst_dc=1") >= 0) {
            for (int i = 0; i < 6; i++) dcUseWs[i] = false;
            nvsDirty = true;
            logPrintf("=== Telegram Direct Probe Enabled ===");
        }
        if (uri.indexOf("rst_cache=1") >= 0) {
            if (xSemaphoreTake(cacheMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
                memset(hostCache, 0, sizeof(hostCache));
                calibratedFakeTtl = 1;
                xSemaphoreGive(cacheMutex);
            }
            if (swrDnsMutex && xSemaphoreTake(swrDnsMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
                memset(swrDnsCache, 0, sizeof(swrDnsCache));
                xSemaphoreGive(swrDnsMutex);
            }
            freeAllDcSessionsSafe();
            nvsDirty = true;
            nvsForceSave = true;
            logPrintf("=== Host/DNS/TLS Cache Cleared & NVS Saved ===");
        }
        if (uri.indexOf("save=1") >= 0) {
            nvsForceSave = true;
            logPrintf("=== NVS save scheduled ===");
        }
        const char* redir = "HTTP/1.1 302 Found\r\nLocation: /\r\nConnection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)redir, strlen(redir), 0);
        closeFdGracefulTask(clientFd);
        return;
    }

    String html = generateDashboardHtml();
    String hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " +
                 String(html.length()) + "\r\nConnection: close\r\n\r\n";
    sendAll(clientFd, (const uint8_t*)hdr.c_str(), hdr.length(), 0);
    sendAll(clientFd, (const uint8_t*)html.c_str(), html.length(), 0);
    closeFdGracefulTask(clientFd);
}

// --- ISOLATED MANAGEMENT & BACKGROUND SWR DNS TASK ---
void mgmtTask(void* param) {
    char reqBuf[1024];
    while (true) {
        int clientFd = -1;
        if (xQueueReceive(mgmtFdQueue, &clientFd, 40 / portTICK_PERIOD_MS) == pdTRUE) {
            if (clientFd >= 0) {
                setNonBlocking(clientFd, false);
                configureSocketTimeoutsAndKeepalive(clientFd);
                size_t reqLen = 0;
                unsigned long startMs = millis();
                bool headerComplete = false;

                while (millis() - startMs < 2000 && reqLen < sizeof(reqBuf) - 1) {
                    fd_set rfd;
                    FD_ZERO(&rfd);
                    FD_SET(clientFd, &rfd);
                    struct timeval tv = { 0, 100000 };
                    int s = select(clientFd + 1, &rfd, NULL, NULL, &tv);
                    if (s <= 0) {
                        if (s < 0) break;
                        continue;
                    }
                    int r = recv(clientFd, reqBuf + reqLen, sizeof(reqBuf) - 1 - reqLen, 0);
                    if (r <= 0) break;
                    reqLen += (size_t)r;
                    reqBuf[reqLen] = '\0';
                    if (strstr(reqBuf, "\r\n\r\n") != NULL) {
                        headerComplete = true;
                        break;
                    }
                }

                if (!headerComplete) {
                    closeFdAbort(clientFd);
                } else {
                    char* eol = strstr(reqBuf, "\r\n");
                    if (eol) *eol = '\0';
                    if (strncmp(reqBuf, "GET ", 4) == 0 || strncmp(reqBuf, "HEAD ", 5) == 0) {
                        handleDirectHttpOnProxyPort(clientFd, reqBuf);
                    } else {
                        const char* badReq = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
                        sendAll(clientFd, (const uint8_t*)badReq, strlen(badReq), 0);
                        closeFdGracefulTask(clientFd);
                    }
                }
            }
        }

        // Фоновое обновление устаревших (Stale) записей DNS SWR — только когда нет срочных HTTP-запросов
        DnsRefreshReq dnsReq;
        while (uxQueueMessagesWaiting(mgmtFdQueue) == 0 && dnsRefreshQueue &&
               xQueueReceive(dnsRefreshQueue, &dnsReq, 0) == pdTRUE) {
            refreshDnsEntryBackground(dnsReq.host);
        }

        uint32_t watermark = (uint32_t)uxTaskGetStackHighWaterMark(NULL);
        if (watermark < minStackFreeBytes) minStackFreeBytes = watermark;
    }
}

// --- NON-BLOCKING REACTOR RELAY ENGINE ---
static int freeTxStallCount() {
    int cnt = 0;
    for (int i = 0; i < MAX_TX_STALL_BUFS; i++) {
        if (!txStallInUse[i]) cnt++;
    }
    return cnt;
}

static int8_t allocTxStallBuf() {
    for (int i = 0; i < MAX_TX_STALL_BUFS; i++) {
        if (!txStallInUse[i]) {
            txStallInUse[i] = true;
            return (int8_t)i;
        }
    }
    return -1;
}

static void freeTxStallBuf(int8_t& idx) {
    if (idx >= 0 && idx < MAX_TX_STALL_BUFS) {
        txStallInUse[idx] = false;
    }
    idx = -1;
}

static void closeRelaySession(int idx, bool activeAbortUpstream) {
    freeTxStallBuf(relaySessions[idx].stallIdx[0]);
    freeTxStallBuf(relaySessions[idx].stallIdx[1]);
    relaySessions[idx].stallOff[0] = 0;
    relaySessions[idx].stallLen[0] = 0;
    relaySessions[idx].stallOff[1] = 0;
    relaySessions[idx].stallLen[1] = 0;

    closeFdFinQuick(relaySessions[idx].clientFd);
    if (activeAbortUpstream) {
        closeFdAbort(relaySessions[idx].upstreamFd);
    } else {
        closeFdFinQuick(relaySessions[idx].upstreamFd);
    }
    relaySessions[idx].inUse = false;
}

static int evictOldestRelaySession(uint32_t now, uint32_t minIdleMs) {
    int bestIdx = -1;
    uint32_t bestAge = 0;

    // Сначала ищем самый старый простаивающий не-потоковый (web/thumbnail) сокет
    for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
        if (!relaySessions[i].inUse || relaySessions[i].isLongStream) continue;
        uint32_t age = now - relaySessions[i].lastActivityMs;
        if (age >= minIdleMs && age >= bestAge) {
            bestAge = age;
            bestIdx = i;
        }
    }
    // Если таких нет, ищем среди всех сессий (включая старые простаивающие видео-сегменты)
    if (bestIdx < 0) {
        for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
            if (!relaySessions[i].inUse) continue;
            uint32_t age = now - relaySessions[i].lastActivityMs;
            if (age >= minIdleMs && age >= bestAge) {
                bestAge = age;
                bestIdx = i;
            }
        }
    }

    if (bestIdx >= 0) {
        reactorLruEvictions++;
        logPrintf("[REACTOR-LRU] Evict: %s (idle %ums)", relaySessions[bestIdx].host, (unsigned)bestAge);
        closeRelaySession(bestIdx, true);
        return bestIdx;
    }
    return -1;
}

static bool reactorForwardData(int sessIdx, int dir, int dstFd, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = send(dstFd, data + sent, len - sent, MSG_DONTWAIT);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            size_t rem = len - sent;
            int8_t sIdx = allocTxStallBuf();
            if (sIdx >= 0 && rem <= REACTOR_STALL_SIZE) {
                memcpy(txStallPool[sIdx], data + sent, rem);
                relaySessions[sessIdx].stallIdx[dir] = sIdx;
                relaySessions[sessIdx].stallOff[dir] = 0;
                relaySessions[sessIdx].stallLen[dir] = (uint16_t)rem;
                return true;
            }
            // Если все слоты txStallPool заняты — короткий 5 мс fallback только для этого пакета
            unsigned long waitStart = millis();
            while (sent < len && millis() - waitStart < 5) {
                fd_set wfd;
                FD_ZERO(&wfd);
                FD_SET(dstFd, &wfd);
                struct timeval tv = { 0, 2000 };
                if (select(dstFd + 1, NULL, &wfd, NULL, &tv) > 0) {
                    int w = send(dstFd, data + sent, len - sent, MSG_DONTWAIT);
                    if (w > 0) { sent += (size_t)w; continue; }
                    if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return false;
                }
            }
            return (sent == len);
        }
        return false;
    }
    return true;
}

void reactorTask(void* param) {
    uint32_t lastSweepMs = millis();
    while (true) {
        uint32_t now = millis();
        int steadyCap = MAX_STEADY_TUNNELS - (int)activeWsCount;
        if (steadyCap < 2) steadyCap = 2;
        if (steadyCap > MAX_RELAY_SESSIONS) steadyCap = MAX_RELAY_SESSIONS;

        // 1. Прием новых хэндшейков без блокировки mutex на чтении/записи
        RelayHandoffMsg msg;
        while (reactorAddQueue && xQueueReceive(reactorAddQueue, &msg, 0) == pdTRUE) {
            int curUsed = 0;
            int freeSlot = -1;
            for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
                if (relaySessions[i].inUse) curUsed++;
                else if (freeSlot < 0) freeSlot = i;
            }

            int targetIdx = (curUsed < steadyCap) ? freeSlot : -1;
            if (targetIdx < 0) {
                targetIdx = evictOldestRelaySession(now, 1500);
                if (targetIdx < 0 && curUsed >= steadyCap) {
                    targetIdx = evictOldestRelaySession(now, 200);
                }
            }

            if (targetIdx >= 0) {
                relaySessions[targetIdx].clientFd = msg.clientFd;
                relaySessions[targetIdx].upstreamFd = msg.upstreamFd;
                relaySessions[targetIdx].lastActivityMs = now;
                relaySessions[targetIdx].bytesUp = 0;
                relaySessions[targetIdx].bytesDown = 0;
                relaySessions[targetIdx].stallIdx[0] = -1;
                relaySessions[targetIdx].stallIdx[1] = -1;
                relaySessions[targetIdx].stallOff[0] = 0;
                relaySessions[targetIdx].stallLen[0] = 0;
                relaySessions[targetIdx].stallOff[1] = 0;
                relaySessions[targetIdx].stallLen[1] = 0;
                relaySessions[targetIdx].isLongStream = msg.isLongStream;
                relaySessions[targetIdx].inUse = true;
                strncpy(relaySessions[targetIdx].host, msg.host, 35);
                relaySessions[targetIdx].host[35] = '\0';
            } else {
                closeFdFinQuick(msg.clientFd);
                closeFdAbort(msg.upstreamFd);
            }
        }

        // 2. Точный подсчет активных слотов + периодическая очистка простаивающих соединений
        int activeCount = 0;
        for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
            if (relaySessions[i].inUse) activeCount++;
        }

        if (now - lastSweepMs >= 500 || activeCount > steadyCap) {
            lastSweepMs = now;
            while (activeCount > steadyCap) {
                if (evictOldestRelaySession(now, 200) < 0) break;
                activeCount--;
            }
            for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
                if (!relaySessions[i].inUse) continue;
                uint32_t idleMs = now - relaySessions[i].lastActivityMs;
                uint32_t idleTimeout = relaySessions[i].isLongStream
                                       ? ((activeCount >= steadyCap) ? 25000UL : 90000UL)
                                       : ((activeCount >= steadyCap - 1) ? 8000UL : 45000UL);
                if (idleMs > idleTimeout) {
                    reactorLruEvictions++;
                    logPrintf("[REACTOR-IDLE] Close: %s (idle %ums)", relaySessions[i].host, (unsigned)idleMs);
                    closeRelaySession(i, true);
                    activeCount--;
                }
            }
        }
        activeRelayCount = activeCount;

        if (activeCount == 0) {
            if (reactorWakeFd >= 0) {
                fd_set wfd;
                FD_ZERO(&wfd);
                FD_SET(reactorWakeFd, &wfd);
                struct timeval idleTv = { 0, 250000 };
                if (select(reactorWakeFd + 1, &wfd, NULL, NULL, &idleTv) > 0 && FD_ISSET(reactorWakeFd, &wfd)) {
                    uint64_t val = 0;
                    read(reactorWakeFd, &val, sizeof(val));
                }
            } else {
                vTaskDelay(10 / portTICK_PERIOD_MS);
            }
            continue;
        }

        fd_set readFds, writeFds;
        FD_ZERO(&readFds);
        FD_ZERO(&writeFds);
        int maxFd = -1;
        bool hasWriteFds = false;

        if (reactorWakeFd >= 0) {
            FD_SET(reactorWakeFd, &readFds);
            if (reactorWakeFd > maxFd) maxFd = reactorWakeFd;
        }

        for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
            if (!relaySessions[i].inUse) continue;
            int cFd = relaySessions[i].clientFd;
            int uFd = relaySessions[i].upstreamFd;
            if (cFd >= 0) {
                if (relaySessions[i].stallIdx[0] < 0) {
                    FD_SET(cFd, &readFds);
                    if (cFd > maxFd) maxFd = cFd;
                }
                if (relaySessions[i].stallIdx[1] >= 0) {
                    FD_SET(cFd, &writeFds);
                    hasWriteFds = true;
                    if (cFd > maxFd) maxFd = cFd;
                }
            }
            if (uFd >= 0) {
                if (relaySessions[i].stallIdx[1] < 0) {
                    FD_SET(uFd, &readFds);
                    if (uFd > maxFd) maxFd = uFd;
                }
                if (relaySessions[i].stallIdx[0] >= 0) {
                    FD_SET(uFd, &writeFds);
                    hasWriteFds = true;
                    if (uFd > maxFd) maxFd = uFd;
                }
            }
        }

        if (maxFd < 0) {
            vTaskDelay(10 / portTICK_PERIOD_MS);
            continue;
        }

        struct timeval tv = { 0, 250000 }; // Пробуждение мгновенно через reactorWakeFd; таймаут только для sweep
        int sel = select(maxFd + 1, &readFds, hasWriteFds ? &writeFds : NULL, NULL, &tv);
        if (sel <= 0) continue;

        if (reactorWakeFd >= 0 && FD_ISSET(reactorWakeFd, &readFds)) {
            uint64_t val = 0;
            read(reactorWakeFd, &val, sizeof(val));
        }

        now = millis();
        for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
            if (!relaySessions[i].inUse) continue;
            int cFd = relaySessions[i].clientFd;
            int uFd = relaySessions[i].upstreamFd;
            bool closeSession = false;
            bool activeAbortUpstream = true;

            // Сначала доотправляем отложенные хвосты backpressure (writeFds)
            for (int dir = 0; dir < 2 && !closeSession; dir++) {
                int8_t sIdx = relaySessions[i].stallIdx[dir];
                if (sIdx < 0) continue;
                int dstFd = (dir == 0) ? uFd : cFd;
                if (dstFd >= 0 && FD_ISSET(dstFd, &writeFds)) {
                    uint16_t off = relaySessions[i].stallOff[dir];
                    uint16_t tot = relaySessions[i].stallLen[dir];
                    int w = send(dstFd, txStallPool[sIdx] + off, tot - off, MSG_DONTWAIT);
                    if (w > 0) {
                        off += (uint16_t)w;
                        relaySessions[i].lastActivityMs = now;
                        if (off >= tot) {
                            freeTxStallBuf(relaySessions[i].stallIdx[dir]);
                            relaySessions[i].stallOff[dir] = 0;
                            relaySessions[i].stallLen[dir] = 0;
                        } else {
                            relaySessions[i].stallOff[dir] = off;
                        }
                    } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        closeSession = true;
                    }
                }
            }

            if (!closeSession && cFd >= 0 && relaySessions[i].stallIdx[0] < 0 && FD_ISSET(cFd, &readFds)) {
                for (int burst = 0; burst < 3 && !closeSession && relaySessions[i].stallIdx[0] < 0; burst++) {
                    int r = recv(cFd, reactorRelayBuf, sizeof(reactorRelayBuf), MSG_DONTWAIT);
                    if (r > 0) {
                        relaySessions[i].lastActivityMs = now;
                        relaySessions[i].bytesUp += (uint32_t)r;
                        if (!reactorForwardData(i, 0, uFd, reactorRelayBuf, (size_t)r)) {
                            closeSession = true;
                        }
                    } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        closeSession = true;
                    } else {
                        break;
                    }
                }
            }

            if (!closeSession && uFd >= 0 && relaySessions[i].stallIdx[1] < 0 && FD_ISSET(uFd, &readFds)) {
                for (int burst = 0; burst < 3 && !closeSession && relaySessions[i].stallIdx[1] < 0; burst++) {
                    int r = recv(uFd, reactorRelayBuf, sizeof(reactorRelayBuf), MSG_DONTWAIT);
                    if (r > 0) {
                        relaySessions[i].lastActivityMs = now;
                        relaySessions[i].bytesDown += (uint32_t)r;
                        if (!reactorForwardData(i, 1, cFd, reactorRelayBuf, (size_t)r)) {
                            closeSession = true;
                        }
                    } else if (r == 0) {
                        activeAbortUpstream = false;
                        closeSession = true;
                    } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        closeSession = true;
                    } else {
                        break;
                    }
                }
            }

            if (closeSession) {
                closeRelaySession(i, activeAbortUpstream);
            }
        }
    }
}

// --- ОСНОВНАЯ ФУНКЦИЯ СЕССИИ (HANDSHAKE) ---
bool runProxySession(int& clientFd, int slotIdx) {
    setNonBlocking(clientFd, false);
    configureSocketTimeoutsAndKeepalive(clientFd);

    uint8_t firstByte = 0;
    if (recv(clientFd, &firstByte, 1, MSG_PEEK | MSG_DONTWAIT) <= 0) {
        fd_set initFds;
        FD_ZERO(&initFds);
        FD_SET(clientFd, &initFds);
        struct timeval initTv = { 1, 500000 };
        if (select(clientFd + 1, &initFds, NULL, NULL, &initTv) <= 0 ||
            recv(clientFd, &firstByte, 1, MSG_PEEK) <= 0) {
            closeFdAbort(clientFd);
            return false;
        }
    }

    if (firstByte == 0x05) {
        return runSocks5Session(clientFd, slotIdx);
    }

    char* reqBuf = (char*)streamPool[slotIdx];
    size_t reqLen = 0;
    unsigned long startMs = millis();
    bool headerComplete = false;

    while (millis() - startMs < 2000 && reqLen < 1023) {
        int peeked = recv(clientFd, reqBuf, 1023, MSG_PEEK | MSG_DONTWAIT);
        if (peeked > 0) {
            reqBuf[peeked] = '\0';
            char* endHdr = strstr(reqBuf, "\r\n\r\n");
            if (endHdr != NULL) {
                size_t exactLen = (size_t)(endHdr - reqBuf) + 4;
                if (recvExactFd(clientFd, (uint8_t*)reqBuf, exactLen, 500)) {
                    reqLen = exactLen;
                    reqBuf[reqLen] = '\0';
                    headerComplete = true;
                }
                break;
            }
            if (peeked >= 1023) break;
        } else if (peeked == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            break;
        }
        fd_set rfd;
        FD_ZERO(&rfd);
        FD_SET(clientFd, &rfd);
        struct timeval tv = { 0, 50000 };
        if (select(clientFd + 1, &rfd, NULL, NULL, &tv) < 0) break;
    }

    if (!headerComplete) {
        closeFdAbort(clientFd);
        return false;
    }

    char* eol = strstr(reqBuf, "\r\n");
    if (eol) *eol = '\0';

    if (strncmp(reqBuf, "GET ", 4) == 0 || strncmp(reqBuf, "HEAD ", 5) == 0) {
        handleDirectHttpOnProxyPort(clientFd, reqBuf);
        return false;
    }

    if (strncmp(reqBuf, "CONNECT ", 8) != 0) {
        const char* badReq = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)badReq, strlen(badReq), 0);
        closeFdGracefulTask(clientFd);
        return false;
    }

    char* targetStart = reqBuf + 8;
    char* spaceAfterTarget = strchr(targetStart, ' ');
    if (!spaceAfterTarget) { closeFdAbort(clientFd); return false; }
    *spaceAfterTarget = '\0';

    char* colon = strchr(targetStart, ':');
    uint16_t port = 443;
    if (colon) {
        *colon = '\0';
        port = (uint16_t)atoi(colon + 1);
    }

    if (port != 443 || !isValidHostname(targetStart)) {
        const char* forb = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)forb, strlen(forb), 0);
        closeFdGracefulTask(clientFd);
        return false;
    }

    String host = String(targetStart);
    bool isLongStream = host.endsWith(".googlevideo.com") || host.equalsIgnoreCase("googlevideo.com");
    bool useAltGfeIp = false;
    uint8_t activeStrat = getHostStrategy(host, useAltGfeIp);

    unsigned long dnsStart = millis();
    IPAddress targetIp;
    bool dnsOk = resolveHostSafe(host.c_str(), targetIp);
    if (!dnsOk) {
        if (isGoogleFrontEndHost(host)) {
            targetIp = getGfeFallbackIp(host);
            dnsOk = true;
            logPrintf("[DNS FAILOVER] %s -> %s", host.c_str(), targetIp.toString().c_str());
        } else {
            logPrintf("[DNS FAIL] %s", host.c_str());
            const char* badGw = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            sendAll(clientFd, (const uint8_t*)badGw, strlen(badGw), 0);
            closeFdGracefulTask(clientFd);
            return false;
        }
    }
    unsigned long dnsMs = millis() - dnsStart;

    if (isPrivateOrReservedIp(targetIp)) {
        logPrintf("[BLOCKED LAN IP] %s -> %s", host.c_str(), targetIp.toString().c_str());
        const char* forb = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)forb, strlen(forb), 0);
        closeFdGracefulTask(clientFd);
        return false;
    }

    int upstreamFd = connectTcpTimeout(targetIp, port, 1500);
    if (upstreamFd < 0) {
        logPrintf("[TCP FAIL] %s -> %s", host.c_str(), targetIp.toString().c_str());
        enableGfeIpFailoverOnly(host, useAltGfeIp);
        IPAddress altIp = getGfeFallbackIp(host);
        if (isGoogleFrontEndHost(host) && targetIp != altIp) {
            targetIp = altIp;
            upstreamFd = connectTcpTimeout(targetIp, port, 1200);
        }
        if (upstreamFd < 0) {
            const char* badGw = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            sendAll(clientFd, (const uint8_t*)badGw, strlen(badGw), 0);
            closeFdGracefulTask(clientFd);
            return false;
        }
    }

    const char* okMsg = "HTTP/1.1 200 Connection Established\r\n\r\n";
    if (!sendAll(clientFd, (const uint8_t*)okMsg, strlen(okMsg), 0)) {
        closeFdAbort(upstreamFd);
        closeFdAbort(clientFd);
        return false;
    }

    uint8_t* buffer = streamPool[slotIdx];
    uint8_t* savedHello = helloPool[slotIdx];
    size_t savedHelloLen = 0;
    int retryCount = 0;

    bool isFirstPacket = true;
    bool helloPending = false;
    bool gotServerReply = false;
    bool eofFromUpstream = false;
    unsigned long helloSentMs = 0;

    while (true) {
        fd_set readFds;
        FD_ZERO(&readFds);
        FD_SET(clientFd, &readFds);
        FD_SET(upstreamFd, &readFds);
        int maxFd = (clientFd > upstreamFd ? clientFd : upstreamFd) + 1;

        uint32_t fastLimit = constrain(emaTtfbMs * 10, 800UL, 1400UL);
        bool isThumbHost = host.endsWith("ytimg.com") || host.endsWith("ggpht.com") || host.endsWith("googleusercontent.com");
        uint32_t waitTimeoutMs = helloPending
                                 ? (isThumbHost ? 1000UL : ((activeStrat == 4) ? 3200UL : fastLimit))
                                 : 2000UL;

        struct timeval tv;
        tv.tv_sec = waitTimeoutMs / 1000;
        tv.tv_usec = (waitTimeoutMs % 1000) * 1000;

        int sel = select(maxFd, &readFds, NULL, NULL, &tv);
        if (sel == 0) {
            if (helloPending) {
                logPrintf("[TIMEOUT %lums] %s (%s)", (unsigned long)waitTimeoutMs, host.c_str(), targetIp.toString().c_str());
                activeStrat = reportHostFailure(host, activeStrat, useAltGfeIp);

                if (savedHelloLen > 0 && retryCount < 2) {
                    retryCount++;
                    closeFdAbort(upstreamFd);
                    if (useAltGfeIp && isGoogleFrontEndHost(host)) targetIp = getGfeFallbackIp(host);
                    upstreamFd = connectTcpTimeout(targetIp, port, 1200);
                    if (upstreamFd >= 0) {
                        helloSentMs = millis();
                        if (executeClientHelloBypass(upstreamFd, savedHello, savedHelloLen, activeStrat, host.c_str(), targetIp)) {
                            continue;
                        }
                    }
                }
            }
            break;
        }
        if (sel < 0) break;

        if (FD_ISSET(clientFd, &readFds)) {
            int len = recv(clientFd, buffer, HS_BUF_SIZE, 0);
            if (len <= 0) break;

            if (isFirstPacket) {
                isFirstPacket = false;
                if (len >= 5 && buffer[0] == 0x16 && buffer[1] == 0x03) {
                    size_t recLen = ((size_t)buffer[3] << 8) | buffer[4];
                    size_t totalExpected = 5 + recLen;
                    unsigned long t0 = millis();

                    while ((size_t)len < totalExpected && totalExpected <= HS_BUF_SIZE && millis() - t0 < 250) {
                        fd_set rfd;
                        FD_ZERO(&rfd);
                        FD_SET(clientFd, &rfd);
                        struct timeval stv = { 0, 20000 };
                        if (select(clientFd + 1, &rfd, NULL, NULL, &stv) > 0) {
                            int more = recv(clientFd, buffer + len, totalExpected - (size_t)len, 0);
                            if (more <= 0) break;
                            len += more;
                        }
                    }

                    if ((size_t)len == totalExpected && len >= 64) {
                        if ((size_t)len <= HELLO_BUF_SIZE) {
                            memcpy(savedHello, buffer, len);
                            savedHelloLen = (size_t)len;
                        }
                        helloPending = true;
                        helloSentMs = millis();
                        if (!executeClientHelloBypass(upstreamFd, buffer, (size_t)len, activeStrat, host.c_str(), targetIp)) {
                            logPrintf("[SEND ERR] %s errno=%d", host.c_str(), errno);
                            break;
                        }
                        continue;
                    }
                }
            }

            if (!sendAll(upstreamFd, buffer, (size_t)len, 0)) break;
        }

        if (FD_ISSET(upstreamFd, &readFds)) {
            int len = recv(upstreamFd, buffer, HS_BUF_SIZE, 0);
            if (len <= 0) {
                eofFromUpstream = true;
                if (helloPending) {
                    logPrintf("[RST/EOF %lums] %s (%s)", millis() - helloSentMs, host.c_str(), targetIp.toString().c_str());
                    activeStrat = reportHostFailure(host, activeStrat, useAltGfeIp);

                    if (savedHelloLen > 0 && retryCount < 2) {
                        retryCount++;
                        closeFdAbort(upstreamFd);
                        if (useAltGfeIp && isGoogleFrontEndHost(host)) targetIp = getGfeFallbackIp(host);
                        upstreamFd = connectTcpTimeout(targetIp, port, 1200);
                        if (upstreamFd >= 0) {
                            helloSentMs = millis();
                            if (executeClientHelloBypass(upstreamFd, savedHello, savedHelloLen, activeStrat, host.c_str(), targetIp)) {
                                continue;
                            }
                        }
                    }
                }
                break;
            }

            if (!gotServerReply) {
                gotServerReply = true;
                if (helloPending) {
                    helloPending = false;
                    savedHelloLen = 0;
                    unsigned long ttfb = millis() - helloSentMs;
                    logPrintf("[OK %lums] %s (%u.%u.%u.%u dns=%lums) rx=%db",
                              ttfb, host.c_str(), targetIp[0], targetIp[1], targetIp[2], targetIp[3], dnsMs, len);
                    reportHostSuccess(host, activeStrat, targetIp, ttfb);
                }
            }

            if (!sendAll(clientFd, buffer, (size_t)len, 0)) break;

            // Хэндшейк завершен: передаем пару raw FD в единый неблокирующий Reactor Relay!
            if (reactorEnqueueHandoff(clientFd, upstreamFd, isLongStream, host.c_str())) {
                clientFd = -1;
                upstreamFd = -1;
                return true;
            }
            break;
        }
    }

    if (gotServerReply) {
        if (eofFromUpstream) closeFdFinQuick(upstreamFd); else closeFdAbort(upstreamFd);
        closeFdGracefulTask(clientFd);
    } else {
        closeFdAbort(upstreamFd);
        closeFdAbort(clientFd);
    }
    return false;
}

void hsWorkerTask(void* param) {
    int mySlot = (int)(intptr_t)param;
    while (true) {
        int clientFd = -1;
        if (xQueueReceive(incomingFdQueue, &clientFd, portMAX_DELAY) == pdTRUE) {
            if (clientFd >= 0) {
                bool handedOff = runProxySession(clientFd, mySlot);
                if (!handedOff && clientFd >= 0) {
                    closeFdGracefulTask(clientFd);
                }
            }

            uint32_t watermark = (uint32_t)uxTaskGetStackHighWaterMark(NULL);
            if (watermark < minStackFreeBytes) {
                minStackFreeBytes = watermark;
                if (watermark < 512) {
                    logPrintf("[WARN] Low HS stack watermark: %u bytes", (unsigned)watermark);
                }
            }

            xSemaphoreGive(hsSlots);
        }
    }
}

void setup() {
    Serial.begin(115200);
    delay(300);

    logMutex = xSemaphoreCreateMutex();
    cacheMutex = xSemaphoreCreateMutex();
    swrDnsMutex = xSemaphoreCreateMutex();
    dnsIoMutex = xSemaphoreCreateMutex();
    tlsHandshakeMutex = xSemaphoreCreateMutex();
    wsTlsMutex = xSemaphoreCreateMutex();
    bypassPoolMutex = xSemaphoreCreateMutex();
    tgJobMutex = xSemaphoreCreateMutex();
    hsSlots = xSemaphoreCreateCounting(MAX_HANDSHAKE_WORKERS, MAX_HANDSHAKE_WORKERS);
    wsSlots = xSemaphoreCreateCounting(MAX_WS_SLOTS, MAX_WS_SLOTS);

    incomingFdQueue = xQueueCreate(MAX_HANDSHAKE_WORKERS * 2, sizeof(int));
    mgmtFdQueue = xQueueCreate(4, sizeof(int));
    reactorAddQueue = xQueueCreate(8, sizeof(RelayHandoffMsg));
    tgWsQueue = xQueueCreate(MAX_WS_SLOTS, sizeof(int));
    dnsRefreshQueue = xQueueCreate(8, sizeof(DnsRefreshReq));

    esp_vfs_eventfd_config_t evCfg = ESP_VFS_EVENTD_CONFIG_DEFAULT();
    evCfg.max_fds = 1;
    if (esp_vfs_eventfd_register(&evCfg) == ESP_OK) {
        reactorWakeFd = eventfd(0, 0);
    }

    memset(hostCache, 0, sizeof(hostCache));
    memset(swrDnsCache, 0, sizeof(swrDnsCache));
    memset(relaySessions, 0, sizeof(relaySessions));
    for (int i = 0; i < MAX_RELAY_SESSIONS; i++) {
        relaySessions[i].clientFd = -1;
        relaySessions[i].upstreamFd = -1;
        relaySessions[i].stallIdx[0] = -1;
        relaySessions[i].stallIdx[1] = -1;
    }
    memset(pendingAccepts, 0, sizeof(pendingAccepts));
    for (int i = 0; i < MAX_PENDING_ACCEPTS; i++) pendingAccepts[i].fd = -1;
    memset(txStallInUse, 0, sizeof(txStallInUse));
    memset(tgWsJobInUse, 0, sizeof(tgWsJobInUse));
    memset(logs, 0, sizeof(logs));
    memset(wsTlsSlotInUse, 0, sizeof(wsTlsSlotInUse));
    for (int i = 0; i < 6; i++) {
        mbedtls_ssl_session_init(&savedDcSession[i]);
        dcSessionValid[i] = false;
    }

    for (int i = 0; i < MAX_HANDSHAKE_WORKERS; i++) {
        streamPool[i] = hsStreamBuffers[i];
        helloPool[i]  = hsHelloBuffers[i];

        char tname[16];
        snprintf(tname, sizeof(tname), "hs_worker_%d", i);
        hsWorkerHandles[i] = xTaskCreateStaticPinnedToCore(
            hsWorkerTask,
            tname,
            HS_STACK_BYTES,
            (void*)(intptr_t)i,
            2,
            hsWorkerStacks[i],
            &hsWorkerTCBs[i],
            1
        );
    }

    for (int i = 0; i < MAX_WS_SLOTS; i++) {
        char tname[16];
        snprintf(tname, sizeof(tname), "tg_ws_%d", i);
        tgWsHandles[i] = xTaskCreateStaticPinnedToCore(
            tgWsWorkerTask,
            tname,
            TG_WS_STACK_BYTES,
            (void*)(intptr_t)i,
            1,
            tgWsStacks[i],
            &tgWsTCBs[i],
            0
        );
    }

    mgmtHandle = xTaskCreateStaticPinnedToCore(
        mgmtTask,
        "mgmt_http",
        MGMT_STACK_BYTES,
        NULL,
        1,
        mgmtTaskStack,
        &mgmtTCB,
        1
    );

    reactorHandle = xTaskCreateStaticPinnedToCore(
        reactorTask,
        "reactor_relay",
        REACTOR_STACK_BYTES,
        NULL,
        4,
        reactorTaskStack,
        &reactorTCB,
        1
    );

    csrfToken = esp_random();
    if (csrfToken == 0) csrfToken = 0x5A33C1F9;

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    loadCacheFromNvs();

#ifdef BOARD_HAS_PSRAM
    WiFi.mode(WIFI_STA);
    WiFi.setSleep(false);
    WiFi.onEvent([](arduino_event_id_t event, arduino_event_info_t info) {
        if (event == ARDUINO_EVENT_WIFI_STA_GOT_IP) {
            applyCleanDns();
            if (proxyListenFd < 0) proxyListenFd = createListenSocket(PROXY_PORT);
            logPrintf("[WIFI] IP: %s | Port: %u | ListenFD: %d | SRAM: %uKB",
                      WiFi.localIP().toString().c_str(), PROXY_PORT, proxyListenFd, (unsigned)(ESP.getFreeHeap() / 1024));
        }
    });
    WiFi.begin(SECRET_WIFI_SSID, SECRET_WIFI_PASSWORD);
#else
    // 1. Полное отключение Wi-Fi для экономии ~50 КБ внутренней SRAM на WT32-ETH01
    WiFi.mode(WIFI_OFF);
    esp_wifi_stop();
    esp_wifi_deinit();

    // 2. Аппаратный сброс PHY LAN8720A на плате WT32-ETH01
    pinMode(ETH_PHY_POWER, OUTPUT);
    digitalWrite(ETH_PHY_POWER, LOW);
    delay(50);
    digitalWrite(ETH_PHY_POWER, HIGH);
    delay(50);

    // 3. Подписка на сетевые события Ethernet
    WiFi.onEvent([](arduino_event_id_t event, arduino_event_info_t info) {
        switch (event) {
            case ARDUINO_EVENT_ETH_START:
                ETH.setHostname("wt32-antidpi");
                break;
            case ARDUINO_EVENT_ETH_CONNECTED:
                logPrintf("[ETH] Cable connected, waiting for IP...");
                break;
            case ARDUINO_EVENT_ETH_GOT_IP:
                applyCleanDns();
                if (proxyListenFd < 0) {
                    proxyListenFd = createListenSocket(PROXY_PORT);
                }
                logPrintf("[ETH] Link UP! IP: %s | Port: %u | ListenFD: %d | SRAM: %uKB",
                          ETH.localIP().toString().c_str(), PROXY_PORT, proxyListenFd, (unsigned)(ESP.getFreeHeap() / 1024));
                break;
            case ARDUINO_EVENT_ETH_DISCONNECTED:
                logPrintf("[ETH] Cable disconnected!");
                break;
            case ARDUINO_EVENT_ETH_STOP:
                logPrintf("[ETH] Driver stopped.");
                break;
            default:
                break;
        }
    });

    // 4. Статическая конфигурация и запуск LAN8720A
    ETH.config(STATIC_IP, GATEWAY_IP, SUBNET_MASK, DNS_SERVER_1, DNS_SERVER_2);
    ETH.begin(ETH_PHY_ADDR, ETH_PHY_POWER, ETH_PHY_MDC, ETH_PHY_MDIO, ETH_PHY_TYPE, ETH_CLK_MODE);
#endif

    if (mdns_init() == ESP_OK) {
        mdns_hostname_set("wt32eth");
        mdns_instance_name_set("WT32-ETH01 AntiDPI Proxy");
    }

    #if defined(ESP_ARDUINO_VERSION_MAJOR) && ESP_ARDUINO_VERSION_MAJOR >= 3
      esp_task_wdt_config_t wdtCfg = {
          .timeout_ms = 15000,
          .idle_core_mask = 0,
          .trigger_panic = true
      };
      esp_task_wdt_reconfigure(&wdtCfg);
    #else
      esp_task_wdt_init(15, true);
    #endif
    esp_task_wdt_add(NULL);

    logPrintf("WT32-ETH01 Init OK! Reactor [%d] + HS [%d] + WS [%d] + Mgmt | Heap: %uKB",
              MAX_RELAY_SESSIONS, MAX_HANDSHAKE_WORKERS, MAX_WS_SLOTS, (unsigned)(ESP.getFreeHeap() / 1024));
}

void loop() {
    esp_task_wdt_reset();

    unsigned long saveInterval = initialNvsSaved ? NVS_SAVE_INTERVAL_MS : 30000UL;
    unsigned long sinceLastSave = millis() - lastNvsSaveMs;
    if (nvsForceSave || (nvsDirty && sinceLastSave > saveInterval &&
        ((activeRelayCount == 0 && activeWsCount == 0) || sinceLastSave > saveInterval + 60000UL))) {
        saveCacheToNvs();
        logPrintf("=== Saved cache to NVS ===");
    }

    // 1. Неблокирующий приём новых TCP-соединений в pendingAccepts (без утечек shared_ptr WiFiClient)
    if (proxyListenFd >= 0) {
        for (int i = 0; i < MAX_PENDING_ACCEPTS; i++) {
            if (!pendingAccepts[i].inUse) {
                int newFd = accept(proxyListenFd, NULL, NULL);
                if (newFd < 0) break;
                setNonBlocking(newFd, true);
                int nodelay = 1;
                setsockopt(newFd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
                pendingAccepts[i].fd = newFd;
                pendingAccepts[i].acceptMs = millis();
                pendingAccepts[i].inUse = true;
            }
        }
    }

    // 2. Мгновенная маршрутизация: GET /proxy.pac -> mgmtTask (вне очереди прокси!), CONNECT/SOCKS5 -> HS workers
    uint32_t now = millis();
    for (int i = 0; i < MAX_PENDING_ACCEPTS; i++) {
        if (!pendingAccepts[i].inUse) continue;
        int fd = pendingAccepts[i].fd;

        uint8_t peekBuf[8];
        int r = recv(fd, peekBuf, sizeof(peekBuf), MSG_PEEK | MSG_DONTWAIT);
        if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            closeFdAbort(pendingAccepts[i].fd);
            pendingAccepts[i].inUse = false;
            continue;
        }
        if (r < 0) {
            if (now - pendingAccepts[i].acceptMs > 2000UL) {
                closeFdAbort(pendingAccepts[i].fd);
                pendingAccepts[i].inUse = false;
            }
            continue;
        }

        bool isSocks5 = (r >= 1 && peekBuf[0] == 0x05);
        bool isHttpGet = (r >= 4 && memcmp(peekBuf, "GET ", 4) == 0) ||
                         (r >= 5 && memcmp(peekBuf, "HEAD ", 5) == 0);
        bool isConnect = (r >= 8 && memcmp(peekBuf, "CONNECT ", 8) == 0);

        if (isHttpGet) {
            if (xQueueSend(mgmtFdQueue, &fd, 0) == pdTRUE) {
                pendingAccepts[i].fd = -1;
                pendingAccepts[i].inUse = false;
            } else if (now - pendingAccepts[i].acceptMs > 1000UL) {
                const char* busyResp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nConnection: close\r\n\r\n";
                send(fd, busyResp, strlen(busyResp), MSG_DONTWAIT);
                closeFdFinQuick(pendingAccepts[i].fd);
                pendingAccepts[i].inUse = false;
            }
            continue;
        }

        if (isSocks5 || isConnect) {
            if (xSemaphoreTake(hsSlots, 0) == pdTRUE) {
                if (xQueueSend(incomingFdQueue, &fd, 0) == pdTRUE) {
                    pendingAccepts[i].fd = -1;
                    pendingAccepts[i].inUse = false;
                } else {
                    xSemaphoreGive(hsSlots);
                }
            } else if (now - pendingAccepts[i].acceptMs > 300UL) {
                if (isConnect) {
                    const char* busyResp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nConnection: close\r\n\r\n";
                    send(fd, busyResp, strlen(busyResp), MSG_DONTWAIT);
                }
                closeFdFinQuick(pendingAccepts[i].fd);
                pendingAccepts[i].inUse = false;
            }
            continue;
        }

        if (r >= 8 || (now - pendingAccepts[i].acceptMs > 200UL)) {
            if (xQueueSend(mgmtFdQueue, &fd, 0) == pdTRUE) {
                pendingAccepts[i].fd = -1;
                pendingAccepts[i].inUse = false;
            } else {
                closeFdAbort(pendingAccepts[i].fd);
                pendingAccepts[i].inUse = false;
            }
        }
    }

    vTaskDelay(1 / portTICK_PERIOD_MS);
}