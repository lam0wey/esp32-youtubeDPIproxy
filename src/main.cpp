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
WiFiServer proxyServer(PROXY_PORT, 8);

// --- ПУЛ СЛОТОВ И БУФЕРОВ (Внутренняя SRAM WT32-ETH01, без PSRAM) ---
// 5 клиентов + 2 WS-туннеля: суммарно буферы занимают ~28 КБ DRAM в .bss
// 2x mbedTLS сессии ~50-60 КБ, сохраняя >170 КБ свободной кучи для lwIP и EMAC
const int MAX_CLIENTS  = 5;
const int MAX_WS_SLOTS = 2;
const size_t STREAM_BUF_SIZE = 4096;
const size_t HELLO_BUF_SIZE  = 1536;

SemaphoreHandle_t clientSlots;
SemaphoreHandle_t wsSlots;
SemaphoreHandle_t tlsHandshakeMutex;
SemaphoreHandle_t slotMaskMutex;
SemaphoreHandle_t logMutex;
SemaphoreHandle_t cacheMutex;
SemaphoreHandle_t dnsMutex;
SemaphoreHandle_t wsTlsMutex;

volatile int wsWaitingCount = 0;

bool slotInUse[MAX_CLIENTS];
static uint8_t streamBuffers[MAX_CLIENTS][STREAM_BUF_SIZE];
static uint8_t helloBuffers[MAX_CLIENTS][HELLO_BUF_SIZE];
uint8_t* streamPool[MAX_CLIENTS];
uint8_t* helloPool[MAX_CLIENTS];

// --- СТАТИЧЕСКИЙ ПУЛ ВОРКЕРОВ FREERTOS (0 байт malloc стеков/TCB в runtime) ---
#define WORKER_STACK_BYTES 4096
alignas(16) static StackType_t workerStacks[MAX_CLIENTS][WORKER_STACK_BYTES / sizeof(StackType_t)];
static StaticTask_t workerTCBs[MAX_CLIENTS];
static TaskHandle_t workerTaskHandles[MAX_CLIENTS];
static QueueHandle_t workerQueues[MAX_CLIENTS];
static WiFiClient clientSlotPool[MAX_CLIENTS];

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
    uint16_t okCount;
    uint16_t failCount;
    bool useAltGfeIp;
    uint32_t lastUsedMs;
};

const int CACHE_SIZE = 64;
HostCacheEntry hostCache[CACHE_SIZE];

const uint32_t NVS_BLOB_MAGIC = 0xAD530008;
struct NvsSnapshot {
    uint32_t magic;
    int32_t forcedStrat;
    int32_t savedTgMode;
    uint32_t gfeIp;
    int32_t scores[NUM_STRATEGIES];
    bool savedDcUseWs[6];
    HostCacheEntry entries[CACHE_SIZE];
};
static NvsSnapshot nvsSnapBuf;

volatile bool nvsDirty = false;
volatile bool nvsForceSave = false;
bool initialNvsSaved = false;
unsigned long lastNvsSaveMs = 0;
const unsigned long NVS_SAVE_INTERVAL_MS = 20UL * 60UL * 1000UL;

IPAddress lastWorkingGfeIp(142, 251, 154, 4);

struct DnsEntry {
    char host[48];
    uint32_t ip;
    uint32_t exp;
};
static DnsEntry dnsCache[32];
static int dnsNext = 0;
volatile uint32_t dnsCacheHits = 0;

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

    if (xSemaphoreTake(logMutex, 30 / portTICK_PERIOD_MS) == pdTRUE) {
        strncpy(logs[logIndex], fullLine, LOG_LINE_LEN - 1);
        logs[logIndex][LOG_LINE_LEN - 1] = '\0';
        logIndex = (logIndex + 1) % LOG_LINES;
        xSemaphoreGive(logMutex);
    }
}

int acquireSlotIndex() {
    int idx = -1;
    if (xSemaphoreTake(slotMaskMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!slotInUse[i]) {
                slotInUse[i] = true;
                idx = i;
                break;
            }
        }
        xSemaphoreGive(slotMaskMutex);
    }
    return idx;
}

void releaseSlotIndex(int idx) {
    if (idx < 0 || idx >= MAX_CLIENTS) return;
    if (xSemaphoreTake(slotMaskMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        slotInUse[idx] = false;
        xSemaphoreGive(slotMaskMutex);
    }
}

void applyCleanDns() {
    ip_addr_t d1, d2;
    IP_ADDR4(&d1, 1, 1, 1, 1);
    IP_ADDR4(&d2, 8, 8, 8, 8);
    dns_setserver(0, &d1);
    dns_setserver(1, &d2);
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

void closeSocketAbort(WiFiClient& c) {
    int fd = c.fd();
    if (fd >= 0) {
        struct linger sl = { 1, 0 };
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &sl, sizeof(sl));
    }
    c.stop();
}

void closeSocketGraceful(WiFiClient& c) {
    int fd = c.fd();
    if (fd >= 0) {
        shutdown(fd, SHUT_WR);
        uint8_t drain[64];
        unsigned long start = millis();
        while (millis() - start < 150) {
            int r = recv(fd, drain, sizeof(drain), MSG_DONTWAIT);
            if (r == 0) break;
            if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
            vTaskDelay(5 / portTICK_PERIOD_MS);
        }
    }
    c.stop();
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

bool resolveHostSafe(const char* host, IPAddress& outIp) {
    if (outIp.fromString(host)) return true;

    uint32_t now = millis();
    if (xSemaphoreTake(dnsMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
        for (auto& e : dnsCache) {
            if (e.ip && (int32_t)(e.exp - now) > 0 && strncmp(e.host, host, 47) == 0) {
                outIp = IPAddress(e.ip);
                dnsCacheHits++;
                xSemaphoreGive(dnsMutex);
                return true;
            }
        }
        xSemaphoreGive(dnsMutex);
    }

    // DNS-запрос lwIP выполняется ВНЕ мьютекса, чтобы не блокировать параллельные потоки
    bool ok = (WiFi.hostByName(host, outIp) == 1);
    if (ok) {
        if (xSemaphoreTake(dnsMutex, 100 / portTICK_PERIOD_MS) == pdTRUE) {
            DnsEntry& e = dnsCache[dnsNext++ % 32];
            strncpy(e.host, host, 47);
            e.host[47] = '\0';
            e.ip = (uint32_t)outIp;
            e.exp = millis() + 120000UL;
            xSemaphoreGive(dnsMutex);
        }
    }
    return ok;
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
            hasDomainSuffix(host, "youtu.be") ||
            host.equalsIgnoreCase("redirector.googlevideo.com"));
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

void saveCacheToNvs() {
    if (xSemaphoreTake(cacheMutex, 100 / portTICK_PERIOD_MS) != pdTRUE) {
        return;
    }
    nvsSnapBuf.magic = NVS_BLOB_MAGIC;
    nvsSnapBuf.forcedStrat = forcedStrategy;
    nvsSnapBuf.savedTgMode = tgMode;
    nvsSnapBuf.gfeIp = (uint32_t)lastWorkingGfeIp;
    memcpy(nvsSnapBuf.scores, stratScore, sizeof(stratScore));
    for (int i = 0; i < 6; i++) nvsSnapBuf.savedDcUseWs[i] = dcUseWs[i];
    memcpy(nvsSnapBuf.entries, hostCache, sizeof(hostCache));
    nvsDirty = false;
    nvsForceSave = false;
    initialNvsSaved = true;
    lastNvsSaveMs = millis();
    xSemaphoreGive(cacheMutex);

    nvs_handle_t h;
    if (nvs_open("antidpi", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_blob(h, "snap_v8", &nvsSnapBuf, sizeof(NvsSnapshot));
        nvs_commit(h);
        nvs_close(h);
    }
}

void loadCacheFromNvs() {
    nvs_handle_t h;
    if (nvs_open("antidpi", NVS_READONLY, &h) == ESP_OK) {
        size_t sz = sizeof(NvsSnapshot);
        if (nvs_get_blob(h, "snap_v8", &nvsSnapBuf, &sz) == ESP_OK && nvsSnapBuf.magic == NVS_BLOB_MAGIC) {
            if (nvsSnapBuf.forcedStrat >= -1 && nvsSnapBuf.forcedStrat < NUM_STRATEGIES) forcedStrategy = nvsSnapBuf.forcedStrat;
            if (nvsSnapBuf.savedTgMode >= 0 && nvsSnapBuf.savedTgMode <= 2) tgMode = nvsSnapBuf.savedTgMode;
            if (nvsSnapBuf.gfeIp != 0 && !isPrivateOrReservedIp(IPAddress(nvsSnapBuf.gfeIp))) lastWorkingGfeIp = IPAddress(nvsSnapBuf.gfeIp);
            memcpy(stratScore, nvsSnapBuf.scores, sizeof(stratScore));
            for (int i = 0; i < 6; i++) dcUseWs[i] = nvsSnapBuf.savedDcUseWs[i];
            memcpy(hostCache, nvsSnapBuf.entries, sizeof(hostCache));
            uint32_t now = millis();
            for (int i = 0; i < CACHE_SIZE; i++) {
                hostCache[i].lastUsedMs = now;
                hostCache[i].consecFails = 0;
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
        // Защита превью и API: даже при ручном форсе S4 картинки остаются на сверхбыстром S3,
        // чтобы не ломаться на Anycast-маршрутах Google Front End!
        if (forcedStrategy == 4 && isThumbOrApi) return 3;
        return (uint8_t)forcedStrategy;
    }

    uint8_t defaultStrat = isVideoCluster ? 4 : (isThumbOrApi ? 3 : autoOrder[0]);
    uint8_t res = defaultStrat;

    if (xSemaphoreTake(cacheMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        res = defaultStrat;
        int freeIdx = -1, oldestIdx = 0;
        uint32_t oldestTime = 0xFFFFFFFF;

        for (int i = 0; i < CACHE_SIZE; i++) {
            if (hostCache[i].key[0] != '\0' && strncmp(hostCache[i].key, key.c_str(), 39) == 0) {
                hostCache[i].lastUsedMs = millis();
                res = hostCache[i].strat;
                useAltIp = hostCache[i].useAltGfeIp;
                xSemaphoreGive(cacheMutex);
                return res;
            }
            if (hostCache[i].key[0] == '\0' && freeIdx < 0) freeIdx = i;
            if (hostCache[i].lastUsedMs < oldestTime) {
                oldestTime = hostCache[i].lastUsedMs;
                oldestIdx = i;
            }
        }

        int targetIdx = (freeIdx >= 0) ? freeIdx : oldestIdx;
        strncpy(hostCache[targetIdx].key, key.c_str(), 39);
        hostCache[targetIdx].key[39] = '\0';
        hostCache[targetIdx].strat = defaultStrat;
        hostCache[targetIdx].consecFails = 0;
        hostCache[targetIdx].okCount = 0;
        hostCache[targetIdx].failCount = 0;
        hostCache[targetIdx].useAltGfeIp = false;
        hostCache[targetIdx].lastUsedMs = millis();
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
    if (xSemaphoreTake(cacheMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        for (int i = 0; i < CACHE_SIZE; i++) {
            if (hostCache[i].key[0] != '\0' && strncmp(hostCache[i].key, key.c_str(), 39) == 0) {
                hostCache[i].failCount++;
                hostCache[i].consecFails++;

                if (isGoogleFrontEndHost(host) && !hostCache[i].useAltGfeIp) {
                    hostCache[i].useAltGfeIp = true;
                    hostCache[i].consecFails = 0;
                    useAltIp = true;
                    hostCache[i].strat = autoOrder[0];
                    nextStrat = autoOrder[0];
                    xSemaphoreGive(cacheMutex);
                    logPrintf("[GFE-FAILOVER] %s -> %s", key.c_str(), lastWorkingGfeIp.toString().c_str());
                    return nextStrat;
                }

                if (hostCache[i].okCount > 0 && hostCache[i].consecFails < 2) {
                    nextStrat = hostCache[i].strat;
                    useAltIp = hostCache[i].useAltGfeIp;
                    xSemaphoreGive(cacheMutex);
                    return nextStrat;
                }

                hostCache[i].consecFails = 0;
                if (usedStrat < NUM_STRATEGIES && stratScore[usedStrat] > -50 && !key.endsWith(".googlevideo.com")) {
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
    if (xSemaphoreTake(cacheMutex, 50 / portTICK_PERIOD_MS) == pdTRUE) {
        if (usedStrat < NUM_STRATEGIES && stratScore[usedStrat] < 500) {
            stratScore[usedStrat] += 1;
            rebuildAutoOrder();
        }
        if (isGoogleFrontEndHost(host) && !host.equalsIgnoreCase("redirector.googlevideo.com")) {
            lastWorkingGfeIp = connectedIp;
        }
        for (int i = 0; i < CACHE_SIZE; i++) {
            if (hostCache[i].key[0] != '\0' && strncmp(hostCache[i].key, key.c_str(), 39) == 0) {
                if (hostCache[i].okCount == 0 || hostCache[i].consecFails > 0) nvsDirty = true;
                hostCache[i].consecFails = 0;
                hostCache[i].okCount++;
                hostCache[i].useAltGfeIp = false;
                break;
            }
        }
        xSemaphoreGive(cacheMutex);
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

    if (cut1 <= pos1 || cut2 <= cut1 || cut2 + 1 >= len || len > STREAM_BUF_SIZE - 16) {
        return sendAll(sockFd, buffer, len, 0);
    }

    bool ok = false;
    if (strat == 1 || strat == 3) {
        size_t p1Len = cut1 - 5;
        size_t p2Len = cut2 - cut1;
        size_t p3Len = len - cut2;

        static uint8_t bypassBuf[STREAM_BUF_SIZE];
        static SemaphoreHandle_t bypassMutex = NULL;
        if (!bypassMutex) bypassMutex = xSemaphoreCreateMutex();

        if (xSemaphoreTake(bypassMutex, 200 / portTICK_PERIOD_MS) != pdTRUE) {
            return sendAll(sockFd, buffer, len, 0);
        }

        uint8_t* outBuf = bypassBuf;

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
            vTaskDelay(3 / portTICK_PERIOD_MS);
            ok = ok && sendAll(sockFd, outBuf + r2, r3 - r2, 0);
            vTaskDelay(3 / portTICK_PERIOD_MS);
            ok = ok && sendAll(sockFd, outBuf + r3, 5 + p3Len, 0);
        } else {
            ok = sendAll(sockFd, outBuf, pos1, 0);
            vTaskDelay(3 / portTICK_PERIOD_MS);
            ok = ok && sendAll(sockFd, outBuf + pos1, r2 - pos1, 0);
            vTaskDelay(3 / portTICK_PERIOD_MS);
            ok = ok && sendAll(sockFd, outBuf + r2, r3 - r2, 0);
            vTaskDelay(3 / portTICK_PERIOD_MS);
            ok = ok && sendAll(sockFd, outBuf + r3, 5 + p3Len, 0);
        }
        xSemaphoreGive(bypassMutex);
    } else if (strat == 2) {
        ok = sendAll(sockFd, buffer, pos1, 0);
        vTaskDelay(3 / portTICK_PERIOD_MS);
        ok = ok && sendAll(sockFd, buffer + pos1, cut1 - pos1, 0);
        vTaskDelay(3 / portTICK_PERIOD_MS);
        ok = ok && sendAll(sockFd, buffer + cut1, cut2 - cut1, 0);
        vTaskDelay(3 / portTICK_PERIOD_MS);
        ok = ok && sendAll(sockFd, buffer + cut2, len - cut2, 0);
    } else if (strat == 4) {
        int ttlLow = 1, ttlNorm = 64;
        // 1. Голова (0..cut1) с TTL=1 (умирает на домашнем роутере, сбивая трекер ТСПУ)
        setsockopt(sockFd, IPPROTO_IP, IP_TTL, &ttlLow, sizeof(ttlLow));
        ok = sendAll(sockFd, buffer, cut1, 0);
        setsockopt(sockFd, IPPROTO_IP, IP_TTL, &ttlNorm, sizeof(ttlNorm));
        vTaskDelay(2 / portTICK_PERIOD_MS);

        // 2. Хвост отправляем 4 отдельными TCP-сегментами.
        // Сервер шлёт Duplicate ACK на каждый сегмент. На 3-й DupACK lwIP мгновенно
        // запускает Fast Retransmit головы (0..cut1) с нормальным TTL=64 за ~50-80 мс без 2.5с RTO таймаута!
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
        vTaskDelay(2 / portTICK_PERIOD_MS);
        ok = ok && sendAll(sockFd, buffer + p2, s2, 0);
        vTaskDelay(2 / portTICK_PERIOD_MS);
        ok = ok && sendAll(sockFd, buffer + p3, s3, 0);
        vTaskDelay(2 / portTICK_PERIOD_MS);
        if (s4 > 0) {
            ok = ok && sendAll(sockFd, buffer + p4, s4, 0);
        }
    } else {
        ok = sendAll(sockFd, buffer, len, 0);
    }

    logPrintf("[%s] %s [%s] len=%u sni=%d cuts=%u,%u",
              STRAT_NAMES[strat], hostStr, ip.toString().c_str(), (unsigned)len, sniOff, (unsigned)cut1, (unsigned)cut2);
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
bool sendWsBinaryFrame(mbedtls_ssl_context* ssl, uint8_t* payload, size_t len) {
    if (len == 0) return true;
    uint8_t hdr[10];
    size_t hdrLen = 0;
    hdr[0] = 0x82; // FIN=1, Opcode=2 (Binary)
    if (len <= 125) {
        hdr[1] = 0x80 | (uint8_t)len;
        hdrLen = 2;
    } else if (len <= 65535) {
        hdr[1] = 0x80 | 126;
        hdr[2] = (uint8_t)((len >> 8) & 0xFF);
        hdr[3] = (uint8_t)(len & 0xFF);
        hdrLen = 4;
    } else {
        hdr[1] = 0x80 | 127;
        hdr[2] = 0; hdr[3] = 0; hdr[4] = 0; hdr[5] = 0;
        hdr[6] = (uint8_t)((len >> 24) & 0xFF);
        hdr[7] = (uint8_t)((len >> 16) & 0xFF);
        hdr[8] = (uint8_t)((len >> 8) & 0xFF);
        hdr[9] = (uint8_t)(len & 0xFF);
        hdrLen = 10;
    }
    uint32_t maskKey = esp_random();
    uint8_t mask[4] = {
        (uint8_t)(maskKey & 0xFF),
        (uint8_t)((maskKey >> 8) & 0xFF),
        (uint8_t)((maskKey >> 16) & 0xFF),
        (uint8_t)((maskKey >> 24) & 0xFF)
    };
    memcpy(hdr + hdrLen, mask, 4);
    hdrLen += 4;

    if (!sslWriteAll(ssl, hdr, hdrLen)) return false;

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
    return sslWriteAll(ssl, payload, len);
}

bool runTelegramWsFallback(WiFiClient& client, int dcId, const uint8_t* replayBuf, size_t replayLen, uint8_t* streamBuf) {
    // Шлюз 149.154.167.220 обслуживает европейские DC2 и DC4 (kws1/kws3 дают 302 Redirect)
    if (dcId == 1 || dcId == 3) {
        return false;
    }

    if (xSemaphoreTake(wsSlots, 0) != pdTRUE) {
        wsWaitingCount++;
        bool acquired = (xSemaphoreTake(wsSlots, 3000 / portTICK_PERIOD_MS) == pdTRUE);
        wsWaitingCount--;
        if (!acquired) {
            logPrintf("[TG-WS] Skip DC%d: all %d WS slots busy", dcId, MAX_WS_SLOTS);
            return false;
        }
    }

    size_t maxBlk = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    if (ESP.getFreeHeap() < 25000 || maxBlk < 14000) {
        logPrintf("[TG-WS] Skip DC%d: low SRAM (free=%uB maxblk=%uB)",
                  dcId, (unsigned)ESP.getFreeHeap(), (unsigned)maxBlk);
        xSemaphoreGive(wsSlots);
        return false;
    }

    char wsHost[36];
    snprintf(wsHost, sizeof(wsHost), "kws%d.web.telegram.org", dcId);

    IPAddress wsIp = (dcId == 5) ? IPAddress(91, 108, 56, 130) : IPAddress(149, 154, 167, 220);
    WiFiClient wsTcp;
    bool tcpConnected = wsTcp.connect(wsIp, 443, 1800);
    if (!tcpConnected && dcId == 5) {
        closeSocketAbort(wsTcp);
        wsIp = IPAddress(149, 154, 167, 220);
        tcpConnected = wsTcp.connect(wsIp, 443, 1500);
    }

    if (!tcpConnected) {
        logPrintf("[TG-WS] TCP fail %s (%s)", wsHost, wsIp.toString().c_str());
        xSemaphoreGive(wsSlots);
        return false;
    }

    int wsFd = wsTcp.fd();
    configureSocketTimeoutsAndKeepalive(wsFd);

    int wsTlsIdx = -1;
    WsTlsBundle* tls = acquireWsTlsBundle(&wsTlsIdx);
    if (!tls) {
        closeSocketAbort(wsTcp);
        xSemaphoreGive(wsSlots);
        return false;
    }

    bool handshakeOk = false;
    bool dummyAlt = false;
    uint8_t strat = getHostStrategy(String(wsHost), dummyAlt);
    TlsBioContext bioCtx = { wsFd, strat, false, wsHost, wsIp };

    int hsRet = 0;
    if (xSemaphoreTake(tlsHandshakeMutex, 8000 / portTICK_PERIOD_MS) == pdTRUE) {
        if (mbedtls_ctr_drbg_seed(&tls->ctr_drbg, mbedtls_entropy_func, &tls->entropy, NULL, 0) == 0 &&
            mbedtls_ssl_config_defaults(&tls->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0) {

            mbedtls_ssl_conf_authmode(&tls->conf, MBEDTLS_SSL_VERIFY_NONE);
            mbedtls_ssl_conf_rng(&tls->conf, mbedtls_ctr_drbg_random, &tls->ctr_drbg);

            if (mbedtls_ssl_setup(&tls->ssl, &tls->conf) == 0 &&
                mbedtls_ssl_set_hostname(&tls->ssl, wsHost) == 0) {

                mbedtls_ssl_set_bio(&tls->ssl, &bioCtx, mbedtlsFragmentedSend, mbedtlsCustomRecv, NULL);

                unsigned long hsStart = millis();
                while ((hsRet = mbedtls_ssl_handshake(&tls->ssl)) != 0) {
                    if (hsRet != MBEDTLS_ERR_SSL_WANT_READ && hsRet != MBEDTLS_ERR_SSL_WANT_WRITE) break;
                    if (millis() - hsStart > 6000) break;
                    vTaskDelay(2 / portTICK_PERIOD_MS);
                }
                if (hsRet == 0) handshakeOk = true;
            }
        }
        xSemaphoreGive(tlsHandshakeMutex);
    }

    if (!handshakeOk) {
        logPrintf("[TG-WS] TLS fail %s (%s) err=-0x%04X", wsHost, wsIp.toString().c_str(), -hsRet);
        releaseWsTlsBundle(wsTlsIdx);
        closeSocketAbort(wsTcp);
        xSemaphoreGive(wsSlots);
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
        replayOk = sendWsBinaryFrame(&tls->ssl, (uint8_t*)replayBuf, replayLen);
    }

    if (!replayOk) {
        logPrintf("[TG-WS] Upgrade fail %s (%s)", wsHost, wsIp.toString().c_str());
        releaseWsTlsBundle(wsTlsIdx);
        closeSocketAbort(wsTcp);
        xSemaphoreGive(wsSlots);
        return false;
    }

    if (!dcUseWs[dcId]) {
        dcUseWs[dcId] = true;
        nvsDirty = true;
    }

    int clientFd = client.fd();
    uint8_t* rawReadBuf = streamBuf;
    size_t totalClientPayload = replayLen;
    size_t totalServerPayload = 0;

    while (true) {
        int extra = recv(clientFd, rawReadBuf, STREAM_BUF_SIZE, MSG_DONTWAIT);
        if (extra <= 0) break;
        totalClientPayload += (size_t)extra;
        if (!sendWsBinaryFrame(&tls->ssl, rawReadBuf, (size_t)extra)) {
            releaseWsTlsBundle(wsTlsIdx);
            closeSocketAbort(wsTcp);
            closeSocketAbort(client);
            xSemaphoreGive(wsSlots);
            return false;
        }
    }

    logPrintf("[TG-WS OK] DC%d via %s tx=%uB", dcId, wsHost, (unsigned)totalClientPayload);

    unsigned long lastActMs = millis();

    while (client.connected() && wsTcp.connected()) {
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
            // Короткие проверочные соединения (105B, 153B, 233B)
            bool isSmallProbe = (totalClientPayload <= 300 && totalServerPayload <= 600);

            if (wsWaitingCount > 0) {
                // Если в очереди ждёт новый запрос: пробы уступают через 1.5 с, а отработавшие сессии — через 5 с тишины
                if ((isSmallProbe && idleMs > 1500UL) || idleMs > 5000UL) break;
            }
            uint32_t idleLimit = isSmallProbe ? 4000UL : ((uxSemaphoreGetCount(wsSlots) == 0) ? 25000UL : 45000UL);
            if (idleMs < idleLimit) continue;
            break;
        }
        if (sel < 0) break;

        if (FD_ISSET(clientFd, &rfd)) {
            int n = recv(clientFd, rawReadBuf, STREAM_BUF_SIZE, 0);
            if (n <= 0) break;
            lastActMs = millis();
            totalClientPayload += (size_t)n;
            if (!sendWsBinaryFrame(&tls->ssl, rawReadBuf, (size_t)n)) break;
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
            if (payloadLen > 16777216) break; // Защита от мусора/битых заголовков (16 МБ)

            uint8_t mask[4] = {0, 0, 0, 0};
            if (masked && !sslReadExact(&tls->ssl, wsFd, mask, 4, 3000)) break;

            if (opcode == 0x08) break;

            size_t rem = payloadLen;
            size_t maskIdx = 0;
            bool transferOk = true;
            while (rem > 0) {
                size_t chunk = (rem > STREAM_BUF_SIZE) ? STREAM_BUF_SIZE : rem;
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
    closeSocketAbort(wsTcp);
    closeSocketGraceful(client);
    xSemaphoreGive(wsSlots);
    return true;
}

void runSocks5Session(WiFiClient& client, int slotIdx) {
    int clientFd = client.fd();
    uint8_t* streamBuf = streamPool[slotIdx];
    uint8_t* replayBuf = helloPool[slotIdx];

    uint8_t hdr[2];
    if (!recvExactFd(clientFd, hdr, 2) || hdr[0] != 0x05) {
        closeSocketAbort(client);
        return;
    }
    uint8_t nmethods = hdr[1];
    if (nmethods > 64 || (nmethods > 0 && !recvExactFd(clientFd, streamBuf, nmethods))) {
        closeSocketAbort(client);
        return;
    }
    const uint8_t authOk[2] = { 0x05, 0x00 };
    if (!sendAll(clientFd, authOk, 2, 0)) {
        closeSocketAbort(client);
        return;
    }

    uint8_t reqHdr[4];
    if (!recvExactFd(clientFd, reqHdr, 4) || reqHdr[0] != 0x05 || reqHdr[1] != 0x01) {
        closeSocketAbort(client);
        return;
    }

    IPAddress targetIp;
    uint16_t port = 443;
    uint8_t atyp = reqHdr[3];

    if (atyp == 0x01) {
        uint8_t addrBuf[6];
        if (!recvExactFd(clientFd, addrBuf, 6)) {
            closeSocketAbort(client);
            return;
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
            closeSocketAbort(client);
            return;
        }
        dom[dlen] = '\0';
        port = ((uint16_t)portBuf[0] << 8) | portBuf[1];
        if (!isValidHostname(dom) || !resolveHostSafe(dom, targetIp)) {
            closeSocketAbort(client);
            return;
        }
    } else {
        const uint8_t errV6[10] = { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        sendAll(clientFd, errV6, 10, 0);
        closeSocketGraceful(client);
        return;
    }

    if (isPrivateOrReservedIp(targetIp)) {
        const uint8_t errForb[10] = { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        sendAll(clientFd, errForb, 10, 0);
        closeSocketGraceful(client);
        return;
    }

    // Если целевой IP принадлежит заблокированной американской подсети DC1/DC3 (149.154.175.*) и включён WS — отклоняем сразу
    if (dcUseWs[1] && targetIp[0] == 149 && targetIp[1] == 154 && (targetIp[2] == 175 || targetIp[2] == 174)) {
        const uint8_t errUnreach[10] = { 0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
        sendAll(clientFd, errUnreach, 10, 0);
        closeSocketGraceful(client);
        return;
    }

    const uint8_t socksOk[10] = { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    if (!sendAll(clientFd, socksOk, 10, 0)) {
        closeSocketAbort(client);
        return;
    }

    if (!recvExactFd(clientFd, replayBuf, 64, 3000)) {
        closeSocketAbort(client);
        return;
    }
    size_t replayLen = 64;

    int dcId = extractDcFromObfuscated2(replayBuf);

    if (dcId >= 1 && dcId <= 5 && !isTelegramSubnetIp(targetIp)) {
        targetIp = getCanonicalTelegramDcIp(dcId);
    }

    bool shouldTryWsDirectly = (dcId >= 1 && dcId <= 5) &&
                               (tgMode == TG_MODE_WS || (tgMode == TG_MODE_AUTO && dcUseWs[dcId]));

    if (shouldTryWsDirectly) {
        if (!runTelegramWsFallback(client, dcId, replayBuf, replayLen, streamBuf)) {
            closeSocketAbort(client);
        }
        return;
    }

    logPrintf("[TG] %s:%u dc=%d mode=%s",
              targetIp.toString().c_str(), port, dcId, TG_MODE_NAMES[tgMode]);

    WiFiClient upstream;
    bool directConnected = upstream.connect(targetIp, port, 1000);
    bool gotServerReply = false;
    bool eofFromUpstream = false;

    if (!directConnected) {
        logPrintf("[TG-DIRECT TCP FAIL] %s:%u (dc=%d)", targetIp.toString().c_str(), port, dcId);
    } else {
        int upstreamFd = upstream.fd();
        configureSocketTimeoutsAndKeepalive(upstreamFd);

        while (replayLen < HELLO_BUF_SIZE) {
            int extra = recv(clientFd, replayBuf + replayLen, HELLO_BUF_SIZE - replayLen, MSG_DONTWAIT);
            if (extra <= 0) break;
            replayLen += (size_t)extra;
        }

        if (sendMtprotoSplitDirect(upstreamFd, replayBuf, replayLen)) {
            unsigned long waitStart = millis();
            while (millis() - waitStart < 1000) {
                fd_set rfd;
                FD_ZERO(&rfd);
                if (replayLen < HELLO_BUF_SIZE) FD_SET(clientFd, &rfd);
                FD_SET(upstreamFd, &rfd);
                int maxFd = (clientFd > upstreamFd ? clientFd : upstreamFd) + 1;
                struct timeval tv = { 0, 100000 };

                int sel = select(maxFd, &rfd, NULL, NULL, &tv);
                if (sel < 0) break;

                if (sel > 0 && FD_ISSET(clientFd, &rfd) && replayLen < HELLO_BUF_SIZE) {
                    size_t space = HELLO_BUF_SIZE - replayLen;
                    int n = recv(clientFd, replayBuf + replayLen, space, 0);
                    if (n <= 0) {
                        closeSocketAbort(upstream);
                        closeSocketAbort(client);
                        return;
                    }
                    if (!sendAll(upstreamFd, replayBuf + replayLen, (size_t)n, 0)) break;
                    replayLen += (size_t)n;
                }

                if (sel > 0 && FD_ISSET(upstreamFd, &rfd)) {
                    int n = recv(upstreamFd, streamBuf, STREAM_BUF_SIZE, 0);
                    if (n > 0) {
                        gotServerReply = true;
                        logPrintf("[TG-DIRECT OK %lums] DC%d (%s) rx=%db",
                                  millis() - waitStart, dcId, targetIp.toString().c_str(), n);
                        if (!sendAll(clientFd, streamBuf, (size_t)n, 0)) {
                            closeSocketAbort(upstream);
                            closeSocketAbort(client);
                            return;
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
        int upstreamFd = upstream.fd();
        unsigned long lastActMs = millis();
        while (true) {
            fd_set rfd;
            FD_ZERO(&rfd);
            FD_SET(clientFd, &rfd);
            FD_SET(upstreamFd, &rfd);
            int maxFd = (clientFd > upstreamFd ? clientFd : upstreamFd) + 1;

            uint32_t idleLimit = (uxSemaphoreGetCount(clientSlots) == 0) ? 10000UL : 90000UL;
            struct timeval tv = { 1, 0 };

            int sel = select(maxFd, &rfd, NULL, NULL, &tv);
            if (sel == 0) {
                if (millis() - lastActMs < idleLimit) continue;
                break;
            }
            if (sel < 0) break;

            if (FD_ISSET(clientFd, &rfd)) {
                int n = recv(clientFd, streamBuf, STREAM_BUF_SIZE, 0);
                if (n <= 0 || !sendAll(upstreamFd, streamBuf, (size_t)n, 0)) break;
                lastActMs = millis();
            }
            if (FD_ISSET(upstreamFd, &rfd)) {
                int n = recv(upstreamFd, streamBuf, STREAM_BUF_SIZE, 0);
                if (n <= 0) { eofFromUpstream = true; break; }
                lastActMs = millis();
                if (!sendAll(clientFd, streamBuf, (size_t)n, 0)) break;
            }
        }
        if (eofFromUpstream) upstream.stop(); else closeSocketAbort(upstream);
        closeSocketGraceful(client);
        return;
    }

    closeSocketAbort(upstream);

    if (tgMode == TG_MODE_DIRECT || dcId < 1 || dcId > 5) {
        closeSocketAbort(client);
        return;
    }

    if (!dcUseWs[dcId]) {
        dcUseWs[dcId] = true;
        nvsDirty = true;
    }

    if (!runTelegramWsFallback(client, dcId, replayBuf, replayLen, streamBuf)) {
        closeSocketAbort(client);
    }
}

// --- ГЕНЕРАЦИЯ PAC И ВЕБ-ПАНЕЛИ ---

String generatePacScript() {
    String myIp = (ETH.linkUp() ? ETH.localIP().toString() : STATIC_IP.toString());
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
    pac += "  if (isPlainHostName(h) || shExpMatch(h, '192.168.*') || shExpMatch(h, '127.*') || shExpMatch(h, '*.ru') || shExpMatch(h, '*.local')) return 'DIRECT';\n";
    pac += "  for (var i = 0; i < DOMS.length; i++) {\n";
    pac += "    var d = DOMS[i];\n";
    pac += "    if (h === d || dnsDomainIs(h, '.' + d) || shExpMatch(h, '*.' + d) || (h.length > d.length && h.substring(h.length - d.length - 1) === '.' + d)) return 'PROXY " + myIp + ":" + String(PROXY_PORT) + "';\n";
    pac += "  }\n";
    pac += "  return 'DIRECT';\n";
    pac += "}\n";
    return pac;
}

String generateDashboardHtml() {
    String myIp = (ETH.linkUp() ? ETH.localIP().toString() : STATIC_IP.toString());
    String pacUrl = "http://" + myIp + ":" + String(PROXY_PORT) + "/proxy.pac";
    uint32_t curFastTimeout = constrain(emaTtfbMs * 10, 800UL, 1400UL);
    String tokStr = String(csrfToken, HEX);

    int slotsBusy = MAX_CLIENTS - (int)uxSemaphoreGetCount(clientSlots);
    int wsBusy    = MAX_WS_SLOTS - (int)uxSemaphoreGetCount(wsSlots);

    String html;
    html.reserve(4500);
    html += "<!DOCTYPE html><html><head><meta charset='utf-8'><title>WT32-ETH01 AntiDPI</title>";
    html += "<style>body{font-family:sans-serif;background:#121212;color:#eee;padding:15px;max-width:840px;margin:auto;}";
    html += ".card{background:#1e1e1e;padding:15px;border-radius:10px;margin-bottom:15px;}";
    html += ".btn{display:inline-block;padding:7px 12px;margin:3px;background:#2c2c2c;color:#fff;text-decoration:none;border-radius:6px;font-size:13px;}";
    html += ".btn.active{background:#00bcd4;font-weight:bold;}";
    html += "input{width:95%;padding:8px;background:#2a2a2a;color:#00ffcc;border:none;border-radius:6px;text-align:center;margin-top:5px;}";
    html += "pre{background:#0b0c10;color:#00ffcc;padding:10px;border-radius:6px;overflow-x:auto;font-size:12px;line-height:1.4;}</style></head><body>";

    html += "<div class='card'><h3>WT32-ETH01 LAN8720A AntiDPI (" + myIp + ":" + String(PROXY_PORT) + ")</h3>";
    size_t curMaxBlk = heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
    html += "<p style='font-size:12px;color:#aaa;'>"
            "<b>Slots busy: " + String(slotsBusy) + "/" + String(MAX_CLIENTS) + "</b> | "
            "WS busy: " + String(wsBusy) + "/" + String(MAX_WS_SLOTS) + " | "
            "DNS Cache Hits: " + String(dnsCacheHits) + "<br>"
            "SRAM: " + String(ESP.getFreeHeap() / 1024) + " KB (MaxBlk: " + String(curMaxBlk / 1024) + " KB) | "
            "MinStack: " + String(minStackFreeBytes) + " B | EMA TTFB: " + String(emaTtfbMs) + " ms (TO: " + String(curFastTimeout) + " ms)<br>";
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

void handleDirectHttpOnProxyPort(WiFiClient& client, const char* firstLine) {
    const char* sp1 = strchr(firstLine, ' ');
    if (!sp1) { closeSocketAbort(client); return; }
    const char* uriStart = sp1 + 1;
    const char* sp2 = strchr(uriStart, ' ');
    String uri = sp2 ? String(uriStart).substring(0, sp2 - uriStart) : String(uriStart);

    if (uri.startsWith("http://")) {
        String httpsUrl = "https://" + uri.substring(7);
        String redir = "HTTP/1.1 308 Permanent Redirect\r\nLocation: " + httpsUrl + "\r\nConnection: close\r\n\r\n";
        sendAll(client.fd(), (const uint8_t*)redir.c_str(), redir.length(), 0);
        closeSocketGraceful(client);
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
        sendAll(client.fd(), (const uint8_t*)hdr.c_str(), hdr.length(), 0);
        sendAll(client.fd(), (const uint8_t*)pac.c_str(), pac.length(), 0);
        closeSocketGraceful(client);
        return;
    }

    if (uri.startsWith("/set?")) {
        String expectedTok = "t=" + String(csrfToken, HEX);
        if (uri.indexOf(expectedTok) < 0) {
            const char* forb = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nInvalid CSRF token";
            sendAll(client.fd(), (const uint8_t*)forb, strlen(forb), 0);
            closeSocketGraceful(client);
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
                xSemaphoreGive(cacheMutex);
            }
            nvsDirty = true;
            nvsForceSave = true;
            logPrintf("=== Host Cache Cleared & NVS Saved ===");
        }
        if (uri.indexOf("save=1") >= 0) {
            nvsForceSave = true;
            logPrintf("=== NVS save scheduled ===");
        }
        const char* redir = "HTTP/1.1 302 Found\r\nLocation: /\r\nConnection: close\r\n\r\n";
        sendAll(client.fd(), (const uint8_t*)redir, strlen(redir), 0);
        closeSocketGraceful(client);
        return;
    }

    String html = generateDashboardHtml();
    String hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " +
                 String(html.length()) + "\r\nConnection: close\r\n\r\n";
    sendAll(client.fd(), (const uint8_t*)hdr.c_str(), hdr.length(), 0);
    sendAll(client.fd(), (const uint8_t*)html.c_str(), html.length(), 0);
    closeSocketGraceful(client);
}

// --- ОСНОВНАЯ ФУНКЦИЯ СЕССИИ ---
void runProxySession(WiFiClient& client, int slotIdx) {
    int clientFd = client.fd();
    configureSocketTimeoutsAndKeepalive(clientFd);

    fd_set initFds;
    FD_ZERO(&initFds);
    FD_SET(clientFd, &initFds);
    struct timeval initTv = { 3, 0 };
    if (select(clientFd + 1, &initFds, NULL, NULL, &initTv) <= 0) {
        closeSocketAbort(client);
        return;
    }

    uint8_t firstByte = 0;
    if (recv(clientFd, &firstByte, 1, MSG_PEEK) <= 0) {
        closeSocketAbort(client);
        return;
    }

    if (firstByte == 0x05) {
        runSocks5Session(client, slotIdx);
        return;
    }

    char* reqBuf = (char*)streamPool[slotIdx];
    size_t reqLen = 0;
    unsigned long startMs = millis();
    bool headerComplete = false;

    while (client.connected() && millis() - startMs < 3000 && reqLen < 1023) {
        int avail = client.available();
        if (avail > 0) {
            int c = client.read();
            if (c < 0) break;
            reqBuf[reqLen++] = (char)c;
            reqBuf[reqLen] = '\0';
            if (reqLen >= 4 && memcmp(reqBuf + reqLen - 4, "\r\n\r\n", 4) == 0) {
                headerComplete = true;
                break;
            }
        } else {
            vTaskDelay(1 / portTICK_PERIOD_MS);
        }
    }

    if (!headerComplete) {
        closeSocketAbort(client);
        return;
    }

    char* eol = strstr(reqBuf, "\r\n");
    if (eol) *eol = '\0';

    if (strncmp(reqBuf, "GET ", 4) == 0) {
        handleDirectHttpOnProxyPort(client, reqBuf);
        return;
    }

    if (strncmp(reqBuf, "CONNECT ", 8) != 0) {
        const char* badReq = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)badReq, strlen(badReq), 0);
        closeSocketGraceful(client);
        return;
    }

    char* targetStart = reqBuf + 8;
    char* spaceAfterTarget = strchr(targetStart, ' ');
    if (!spaceAfterTarget) { closeSocketAbort(client); return; }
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
        closeSocketGraceful(client);
        return;
    }

    String host = String(targetStart);
    bool useAltGfeIp = false;
    uint8_t activeStrat = getHostStrategy(host, useAltGfeIp);

    unsigned long dnsStart = millis();
    IPAddress targetIp;
    bool dnsOk = resolveHostSafe(host.c_str(), targetIp);
    if (!dnsOk) {
        if (isGoogleFrontEndHost(host)) {
            targetIp = lastWorkingGfeIp;
            dnsOk = true;
            logPrintf("[DNS FAILOVER] %s -> %s", host.c_str(), targetIp.toString().c_str());
        } else {
            logPrintf("[DNS FAIL] %s", host.c_str());
            const char* badGw = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            sendAll(clientFd, (const uint8_t*)badGw, strlen(badGw), 0);
            closeSocketGraceful(client);
            return;
        }
    }
    unsigned long dnsMs = millis() - dnsStart;

    if (isPrivateOrReservedIp(targetIp)) {
        logPrintf("[BLOCKED LAN IP] %s -> %s", host.c_str(), targetIp.toString().c_str());
        const char* forb = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n";
        sendAll(clientFd, (const uint8_t*)forb, strlen(forb), 0);
        closeSocketGraceful(client);
        return;
    }

    WiFiClient upstream;
    if (!upstream.connect(targetIp, port, 3000)) {
        logPrintf("[TCP FAIL] %s -> %s", host.c_str(), targetIp.toString().c_str());
        enableGfeIpFailoverOnly(host, useAltGfeIp);
        if (isGoogleFrontEndHost(host) && targetIp != lastWorkingGfeIp) {
            targetIp = lastWorkingGfeIp;
            if (!upstream.connect(targetIp, port, 2500)) {
                const char* badGw = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
                sendAll(clientFd, (const uint8_t*)badGw, strlen(badGw), 0);
                closeSocketGraceful(client);
                return;
            }
        } else {
            const char* badGw = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
            sendAll(clientFd, (const uint8_t*)badGw, strlen(badGw), 0);
            closeSocketGraceful(client);
            return;
        }
    }

    int upstreamFd = upstream.fd();
    configureSocketTimeoutsAndKeepalive(upstreamFd);

    const char* okMsg = "HTTP/1.1 200 Connection Established\r\n\r\n";
    if (!sendAll(clientFd, (const uint8_t*)okMsg, strlen(okMsg), 0)) {
        closeSocketAbort(upstream);
        closeSocketAbort(client);
        return;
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
    unsigned long lastActMs = millis();

    while (true) {
        fd_set readFds;
        FD_ZERO(&readFds);
        FD_SET(clientFd, &readFds);
        FD_SET(upstreamFd, &readFds);
        int maxFd = (clientFd > upstreamFd ? clientFd : upstreamFd) + 1;

        uint32_t fastLimit = constrain(emaTtfbMs * 10, 800UL, 1400UL);
        uint32_t idleLimit = (uxSemaphoreGetCount(clientSlots) == 0) ? 10000UL : 90000UL;
        bool isThumbHost = host.endsWith("ytimg.com") || host.endsWith("ggpht.com");
        uint32_t waitTimeoutMs = helloPending
                                 ? (isThumbHost ? 1000UL : ((activeStrat == 4) ? 3200UL : fastLimit))
                                 : 1000UL;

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
                    closeSocketAbort(upstream);
                    if (useAltGfeIp && isGoogleFrontEndHost(host)) targetIp = lastWorkingGfeIp;
                    if (upstream.connect(targetIp, port, 2500)) {
                        upstreamFd = upstream.fd();
                        configureSocketTimeoutsAndKeepalive(upstreamFd);
                        helloSentMs = millis();
                        lastActMs = millis();
                        if (executeClientHelloBypass(upstreamFd, savedHello, savedHelloLen, activeStrat, host.c_str(), targetIp)) {
                            continue;
                        }
                    }
                }
            } else if (millis() - lastActMs < idleLimit) {
                continue;
            }
            break;
        }
        if (sel < 0) break;

        if (FD_ISSET(clientFd, &readFds)) {
            int len = recv(clientFd, buffer, STREAM_BUF_SIZE, 0);
            if (len <= 0) break;
            lastActMs = millis();

            if (isFirstPacket) {
                isFirstPacket = false;
                if (len >= 5 && buffer[0] == 0x16 && buffer[1] == 0x03) {
                    size_t recLen = ((size_t)buffer[3] << 8) | buffer[4];
                    size_t totalExpected = 5 + recLen;
                    unsigned long t0 = millis();

                    while ((size_t)len < totalExpected && totalExpected <= STREAM_BUF_SIZE && millis() - t0 < 250) {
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
            int len = recv(upstreamFd, buffer, STREAM_BUF_SIZE, 0);
            if (len <= 0) {
                eofFromUpstream = true;
                if (helloPending) {
                    logPrintf("[RST/EOF %lums] %s (%s)", millis() - helloSentMs, host.c_str(), targetIp.toString().c_str());
                    activeStrat = reportHostFailure(host, activeStrat, useAltGfeIp);

                    if (savedHelloLen > 0 && retryCount < 2) {
                        retryCount++;
                        closeSocketAbort(upstream);
                        if (useAltGfeIp && isGoogleFrontEndHost(host)) targetIp = lastWorkingGfeIp;
                        if (upstream.connect(targetIp, port, 2500)) {
                            upstreamFd = upstream.fd();
                            configureSocketTimeoutsAndKeepalive(upstreamFd);
                            helloSentMs = millis();
                            lastActMs = millis();
                            if (executeClientHelloBypass(upstreamFd, savedHello, savedHelloLen, activeStrat, host.c_str(), targetIp)) {
                                continue;
                            }
                        }
                    }
                }
                break;
            }

            lastActMs = millis();

            if (!gotServerReply) {
                gotServerReply = true;
                if (helloPending) {
                    helloPending = false;
                    savedHelloLen = 0;
                    unsigned long ttfb = millis() - helloSentMs;
                    logPrintf("[OK %lums] %s (%s dns=%lums) rx=%db",
                              ttfb, host.c_str(), targetIp.toString().c_str(), dnsMs, len);
                    reportHostSuccess(host, activeStrat, targetIp, ttfb);
                }
            }

            if (!sendAll(clientFd, buffer, (size_t)len, 0)) break;
        }
    }

    if (gotServerReply) {
        if (eofFromUpstream) upstream.stop(); else closeSocketAbort(upstream);
        closeSocketGraceful(client);
    } else {
        closeSocketAbort(upstream);
        closeSocketAbort(client);
    }
}

void workerTask(void* param) {
    int mySlot = (int)(intptr_t)param;
    while (true) {
        int triggeredSlot = -1;
        if (xQueueReceive(workerQueues[mySlot], &triggeredSlot, portMAX_DELAY) == pdTRUE) {
            runProxySession(clientSlotPool[mySlot], mySlot);

            // 1. Закрываем сокет и сбрасываем shared_ptr дескриптора в воркере
            clientSlotPool[mySlot].stop();
            clientSlotPool[mySlot] = WiFiClient();

            // 2. Отслеживаем минимальный запас стека воркера
            uint32_t watermark = (uint32_t)uxTaskGetStackHighWaterMark(NULL);
            if (watermark < minStackFreeBytes) {
                minStackFreeBytes = watermark;
                if (watermark < 512) {
                    logPrintf("[WARN] Low worker stack watermark: %u bytes", (unsigned)watermark);
                }
            }

            // 3. Освобождаем слот строго после очистки ресурсов
            releaseSlotIndex(mySlot);
            xSemaphoreGive(clientSlots);
        }
    }
}

void setup() {
    Serial.begin(115200);
    delay(300);

    logMutex = xSemaphoreCreateMutex();
    cacheMutex = xSemaphoreCreateMutex();
    dnsMutex = xSemaphoreCreateMutex();
    slotMaskMutex = xSemaphoreCreateMutex();
    tlsHandshakeMutex = xSemaphoreCreateMutex();
    wsTlsMutex = xSemaphoreCreateMutex();
    clientSlots = xSemaphoreCreateCounting(MAX_CLIENTS, MAX_CLIENTS);
    wsSlots = xSemaphoreCreateCounting(MAX_WS_SLOTS, MAX_WS_SLOTS);

    memset(hostCache, 0, sizeof(hostCache));
    memset(dnsCache, 0, sizeof(dnsCache));
    memset(logs, 0, sizeof(logs));
    memset(slotInUse, 0, sizeof(slotInUse));
    memset(wsTlsSlotInUse, 0, sizeof(wsTlsSlotInUse));

    // Инициализация статических буферов и запуск пула задач воркеров
    for (int i = 0; i < MAX_CLIENTS; i++) {
        streamPool[i] = streamBuffers[i];
        helloPool[i]  = helloBuffers[i];
        workerQueues[i] = xQueueCreate(1, sizeof(int));

        char tname[12];
        snprintf(tname, sizeof(tname), "worker_%d", i);
        workerTaskHandles[i] = xTaskCreateStaticPinnedToCore(
            workerTask,
            tname,
            WORKER_STACK_BYTES,
            (void*)(intptr_t)i,
            1,
            workerStacks[i],
            &workerTCBs[i],
            1 // Pin to Core 1
        );
    }

    csrfToken = esp_random();
    if (csrfToken == 0) csrfToken = 0x5A33C1F9;

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
    loadCacheFromNvs();

    // 1. Полное отключение Wi-Fi для экономии ~50 КБ внутренней SRAM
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
                logPrintf("[ETH] Link UP! IP: %s | Port: %u | SRAM: %uKB",
                          ETH.localIP().toString().c_str(), PROXY_PORT, (unsigned)(ESP.getFreeHeap() / 1024));
                proxyServer.begin();
                proxyServer.setNoDelay(true);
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

    logPrintf("WT32-ETH01 Init OK! Static Worker Pool [%d tasks] | Free Heap: %uKB",
              MAX_CLIENTS, (unsigned)(ESP.getFreeHeap() / 1024));
}

void loop() {
    esp_task_wdt_reset();

    unsigned long saveInterval = initialNvsSaved ? NVS_SAVE_INTERVAL_MS : 30000UL;
    if (nvsForceSave || (nvsDirty && millis() - lastNvsSaveMs > saveInterval)) {
        saveCacheToNvs();
        logPrintf("=== Saved cache to NVS ===");
    }

    WiFiClient newClient = proxyServer.available();
    if (newClient) {
        if (xSemaphoreTake(clientSlots, 200 / portTICK_PERIOD_MS) == pdTRUE) {
            int slotIdx = acquireSlotIndex();
            if (slotIdx >= 0) {
                clientSlotPool[slotIdx] = newClient;
                if (xQueueSend(workerQueues[slotIdx], &slotIdx, 0) != pdTRUE) {
                    clientSlotPool[slotIdx].stop();
                    clientSlotPool[slotIdx] = WiFiClient();
                    releaseSlotIndex(slotIdx);
                    closeSocketGraceful(newClient);
                    xSemaphoreGive(clientSlots);
                }
            } else {
                closeSocketGraceful(newClient);
                xSemaphoreGive(clientSlots);
            }
        } else {
            // Мягкий ответ HTTP 503 вместо жесткого TCP RST:
            // браузер повторяет попытку, не помечая прокси как упавший и не уходя в DIRECT!
            int nfd = newClient.fd();
            if (nfd >= 0) {
                const char* busyResp = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nConnection: close\r\n\r\n";
                sendAll(nfd, (const uint8_t*)busyResp, strlen(busyResp), 0);
            }
            closeSocketGraceful(newClient);
        }
    }

    vTaskDelay(2 / portTICK_PERIOD_MS);
}