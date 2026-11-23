// tg_ws.h - Telegram: SOCKS5 -> WSS (kwsN.web.telegram.org) мост для ESP32-S3 (Arduino-ESP32)
//
// Подключается из main.cpp ПОСЛЕ определений: logPrintf, sendAll, resolveHostSafe, closeSocketAbort,
// closeSocketGraceful, configureSocketTimeoutsAndKeepalive, isPrivateOrReservedIp, getHostStrategy,
// reportHostSuccess, reportHostFailure, executeClientHelloBypass, acquireSlotIndex, releaseSlotIndex,
// пулов streamPool/clientSlots и счётчиков tgStat*. В Telegram: SOCKS5, адрес платы, порт TG_SOCKS_PORT.
//
// СТАТУС: не компилировалось и не проверялось на железе.

#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <lwip/sockets.h>
#include <esp_heap_caps.h>
#if __has_include(<esp_random.h>)
  #include <esp_random.h>
#else
  #include <esp_system.h>
#endif
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/aes.h>
#include <mbedtls/base64.h>

#ifndef MBEDTLS_ERR_NET_SEND_FAILED
  #define MBEDTLS_ERR_NET_SEND_FAILED -0x004E
#endif
#ifndef MBEDTLS_ERR_NET_RECV_FAILED
  #define MBEDTLS_ERR_NET_RECV_FAILED -0x004C
#endif
#ifndef MBEDTLS_ERR_NET_CONN_RESET
  #define MBEDTLS_ERR_NET_CONN_RESET -0x0050
#endif

// ---------------------------------------------------------------- настройки
static const int      TG_MAX_TLS           = 3;        // одновременных TLS-сессий
static const uint32_t TG_MIN_FREE_INTERNAL = 50000;    // меньше свободной внутренней SRAM: идём в прямой режим
static const uint32_t TG_HS_MS             = 4000;     // таймаут TLS-рукопожатия (для S4 больше)
static const uint32_t TG_IDLE_MS           = 120000;   // простой туннеля до закрытия
static const size_t   TG_CHUNK             = 8000;     // размер порции, буфер tx = 8192
static const bool     TG_DIRECT_SPLIT      = true;     // в прямом режиме резать 64-байтовый init на 2 сегмента
static const bool     TG_RESTRICT_TO_TG    = false;    // true: SOCKS5 пускает только в подсети Telegram

// IP веб-шлюзов по номеру DC (из примеров запуска tg-ws-proxy). 0.0.0.0 = резолвить kwsN.web.telegram.org
static const uint8_t TG_DC_IP[6][4] = {
    {0, 0, 0, 0},            // DC0 не существует
    {149, 154, 175, 205},    // DC1
    {149, 154, 167, 220},    // DC2
    {0, 0, 0, 0},            // DC3: через DNS
    {149, 154, 167, 220},    // DC4
    {0, 0, 0, 0}             // DC5: через DNS
};

static WiFiServer tgServer(TG_SOCKS_PORT);
static SemaphoreHandle_t tgTlsSlots;

// ---------------------------------------------------------------- утилиты
#define TG_NET(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))

static bool tgIsTelegramIp(const IPAddress& ip) {
    struct R { uint32_t net; uint8_t bits; };
    static const R rs[] = {
        {TG_NET(149, 154, 160, 0), 20}, {TG_NET(91, 108, 4, 0), 22},  {TG_NET(91, 108, 8, 0), 22},
        {TG_NET(91, 108, 12, 0), 22},   {TG_NET(91, 108, 16, 0), 22}, {TG_NET(91, 108, 20, 0), 22},
        {TG_NET(91, 108, 56, 0), 22},   {TG_NET(185, 76, 151, 0), 24}, {TG_NET(95, 161, 64, 0), 20}
    };
    uint32_t a = TG_NET(ip[0], ip[1], ip[2], ip[3]);
    for (size_t i = 0; i < sizeof(rs) / sizeof(rs[0]); i++) {
        uint32_t mask = rs[i].bits == 0 ? 0 : (0xFFFFFFFFu << (32 - rs[i].bits));
        if ((a & mask) == (rs[i].net & mask)) return true;
    }
    return false;
}

static bool tgHeapOk() {
    size_t freeInt = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    size_t blk     = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (freeInt < TG_MIN_FREE_INTERNAL || blk < 20000) {
        logPrintf("[TG] мало SRAM free=%u blk=%u, прямой режим", (unsigned)freeInt, (unsigned)blk);
        return false;
    }
    return true;
}

static void tgWaitFd(int fd, bool forWrite, int ms) {
    fd_set s;
    FD_ZERO(&s);
    FD_SET(fd, &s);
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    if (forWrite) select(fd + 1, NULL, &s, NULL, &tv);
    else          select(fd + 1, &s, NULL, NULL, &tv);
}

static bool tgRecvExact(int fd, uint8_t* buf, size_t n, uint32_t timeoutMs) {
    size_t got = 0;
    uint32_t t0 = millis();
    while (got < n) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(fd, &r);
        struct timeval tv = {0, 100000};
        int s = select(fd + 1, &r, NULL, NULL, &tv);
        if (s > 0) {
            int k = recv(fd, buf + got, n - got, 0);
            if (k <= 0) return false;
            got += k;
        } else if (millis() - t0 > timeoutMs) {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------- SOCKS5
static void tgSocksReply(int fd, uint8_t rep) {
    uint8_t r[10] = {5, rep, 0, 1, 0, 0, 0, 0, 0, 0};
    sendAll(fd, r, 10);
}

static bool tgSocksHandshake(int fd, IPAddress& dst, uint16_t& port) {
    uint8_t b[262];
    if (!tgRecvExact(fd, b, 2, 5000) || b[0] != 5) return false;
    if (!tgRecvExact(fd, b + 2, b[1], 5000)) return false;      // список методов
    const uint8_t noAuth[2] = {5, 0};
    if (!sendAll(fd, noAuth, 2)) return false;

    if (!tgRecvExact(fd, b, 4, 5000) || b[0] != 5) return false;
    if (b[1] != 1) { tgSocksReply(fd, 7); return false; }       // только CONNECT
    uint8_t atyp = b[3];

    if (atyp == 1) {                                            // IPv4
        if (!tgRecvExact(fd, b, 6, 5000)) return false;
        dst = IPAddress(b[0], b[1], b[2], b[3]);
        port = (b[4] << 8) | b[5];
    } else if (atyp == 3) {                                     // домен
        if (!tgRecvExact(fd, b, 1, 5000)) return false;
        uint8_t l = b[0];
        if (!tgRecvExact(fd, b, l + 2, 5000)) return false;
        char name[256];
        memcpy(name, b, l);
        name[l] = 0;
        port = (b[l] << 8) | b[l + 1];
        if (!isValidHostname(name) || !resolveHostSafe(name, dst)) { tgSocksReply(fd, 4); return false; }
    } else {                                                    // IPv6: клиент откатится на IPv4
        tgSocksReply(fd, 8);
        return false;
    }

    // Защита от SSRF: никаких адресов LAN, только типовые порты Telegram
    bool portOk = (port == 443 || port == 80 || port == 5222);
    if (isPrivateOrReservedIp(dst) || !portOk || (TG_RESTRICT_TO_TG && !tgIsTelegramIp(dst))) {
        logPrintf("[TG] отказ %s:%u", dst.toString().c_str(), (unsigned)port);
        tgSocksReply(fd, 2);
        return false;
    }
    tgSocksReply(fd, 0);
    return true;
}

// ---------------------------------------------------------------- номер DC из 64-байтового init
// obfuscated2: key = init[8..39], iv = init[40..55]. После расшифровки AES-256-CTR байты 56..59 = тег
// протокола (ef/ee/dd x4), байты 60..61 = номер DC (int16 LE, знак = media).
// ПРОВЕРИТЬ: номер DC в логе платы должен совпасть с логом tg-ws-proxy на ПК.
static int tgDcFromInit(const uint8_t* init) {
    uint8_t key[32], nonce[16], sb[16], plain[64];
    size_t off = 0;
    memcpy(key, init + 8, 32);
    memcpy(nonce, init + 40, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, key, 256);
    int rc = mbedtls_aes_crypt_ctr(&aes, 64, &off, nonce, sb, init, plain);
    mbedtls_aes_free(&aes);
    if (rc != 0) return -1;

    bool sameTag = plain[56] == plain[57] && plain[57] == plain[58] && plain[58] == plain[59];
    if (!sameTag || (plain[56] != 0xEF && plain[56] != 0xEE && plain[56] != 0xDD)) return -1;
    int16_t dc = (int16_t)(plain[60] | (plain[61] << 8));
    if (dc < 0) dc = -dc;
    return (dc >= 1 && dc <= 5) ? dc : -1;
}

// ---------------------------------------------------------------- TLS поверх своего сокета
struct TgTls {
    mbedtls_ssl_context      ssl;
    mbedtls_ssl_config       conf;
    mbedtls_entropy_context  ent;
    mbedtls_ctr_drbg_context drbg;
    int      fd;
    bool     firstSend;
    uint8_t  strat;
    uint32_t ip4;          // IPAddress хранить нельзя: у него есть vtable, а структура обнуляется memset
    char     sni[48];
};

// Первая запись (ClientHello) уходит через вашу стратегию нарезки, остальное обычным send()
static int tgBioSend(void* ctx, const unsigned char* buf, size_t len) {
    TgTls* t = (TgTls*)ctx;
    if (t->firstSend) {
        t->firstSend = false;
        if (len > 43 && buf[0] == 0x16 && buf[5] == 0x01) {
            bool ok = executeClientHelloBypass(t->fd, buf, len, t->strat, t->sni, IPAddress(t->ip4));
            return ok ? (int)len : MBEDTLS_ERR_NET_SEND_FAILED;
        }
    }
    int n = send(t->fd, buf, len, 0);
    if (n < 0) {
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? MBEDTLS_ERR_SSL_WANT_WRITE
                                                         : MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return n;
}

static int tgBioRecv(void* ctx, unsigned char* buf, size_t len) {
    TgTls* t = (TgTls*)ctx;
    int n = recv(t->fd, buf, len, MSG_DONTWAIT);
    if (n > 0) return n;
    if (n == 0) return MBEDTLS_ERR_NET_CONN_RESET;
    return (errno == EAGAIN || errno == EWOULDBLOCK) ? MBEDTLS_ERR_SSL_WANT_READ
                                                     : MBEDTLS_ERR_NET_RECV_FAILED;
}

static void tgTlsFree(TgTls* t) {
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_ctr_drbg_free(&t->drbg);
    mbedtls_entropy_free(&t->ent);
}

static bool tgTlsOpen(TgTls* t, int fd, const char* sni, uint8_t strat, uint32_t ip4) {
    memset(t, 0, sizeof(*t));
    mbedtls_ssl_init(&t->ssl);
    mbedtls_ssl_config_init(&t->conf);
    mbedtls_entropy_init(&t->ent);
    mbedtls_ctr_drbg_init(&t->drbg);
    t->fd = fd;
    t->firstSend = true;
    t->strat = strat;
    t->ip4 = ip4;
    strncpy(t->sni, sni, sizeof(t->sni) - 1);

    if (mbedtls_ctr_drbg_seed(&t->drbg, mbedtls_entropy_func, &t->ent, NULL, 0) != 0) return false;
    if (mbedtls_ssl_config_defaults(&t->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) return false;
    // Сертификат не проверяем: MTProto шифруется сквозным образом между клиентом и DC, шлюз видит
    // только непрозрачный поток. При желании подключите esp_crt_bundle_attach().
    mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_NONE);
    mbedtls_ssl_conf_rng(&t->conf, mbedtls_ctr_drbg_random, &t->drbg);
    if (mbedtls_ssl_setup(&t->ssl, &t->conf) != 0) return false;
    mbedtls_ssl_set_hostname(&t->ssl, t->sni);                 // SNI = домен, TCP идёт на другой IP
    mbedtls_ssl_set_bio(&t->ssl, t, tgBioSend, tgBioRecv, NULL);

    uint32_t limit = (strat == 4) ? 4500 : TG_HS_MS;           // S4 ждёт ретрансмита первого куска
    uint32_t t0 = millis();
    int r;
    while ((r = mbedtls_ssl_handshake(&t->ssl)) != 0) {
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            logPrintf("[TG] TLS err -0x%X %s", (unsigned)(-r), sni);
            return false;
        }
        if (millis() - t0 > limit) {
            logPrintf("[TG] TLS таймаут %s", sni);
            return false;
        }
        tgWaitFd(fd, r == MBEDTLS_ERR_SSL_WANT_WRITE, 50);
    }
    return true;
}

static bool tgTlsWriteAll(TgTls* t, const uint8_t* p, size_t n) {
    size_t off = 0;
    uint32_t t0 = millis();
    while (off < n) {
        int r = mbedtls_ssl_write(&t->ssl, p + off, n - off);
        if (r > 0) { off += r; t0 = millis(); continue; }
        if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ) {
            if (millis() - t0 > 20000) return false;
            tgWaitFd(t->fd, true, 50);
            continue;
        }
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- WebSocket (RFC 6455)
// Клиентские кадры обязаны быть замаскированы. tmp должен вмещать n + 14 байт.
static bool tgWsSend(TgTls* t, uint8_t opcode, const uint8_t* data, size_t n, uint8_t* tmp) {
    size_t h = 0;
    tmp[h++] = 0x80 | opcode;
    if (n < 126) {
        tmp[h++] = 0x80 | (uint8_t)n;
    } else {
        tmp[h++] = 0x80 | 126;
        tmp[h++] = (n >> 8) & 0xFF;
        tmp[h++] = n & 0xFF;
    }
    uint8_t mk[4];
    uint32_t r = esp_random();
    memcpy(mk, &r, 4);
    memcpy(tmp + h, mk, 4);
    h += 4;
    for (size_t i = 0; i < n; i++) tmp[h + i] = data[i] ^ mk[i & 3];
    return tgTlsWriteAll(t, tmp, h + n);
}

// 0 = 101 Switching Protocols, 1 = редирект 30x (WS закрыт для этого DC), -1 = ошибка
static int tgWsUpgrade(TgTls* t, const char* host) {
    uint8_t rnd[16];
    esp_fill_random(rnd, 16);
    unsigned char key[32];
    size_t kl = 0;
    mbedtls_base64_encode(key, sizeof(key) - 1, &kl, rnd, 16);
    key[kl] = 0;

    char req[480];
    int n = snprintf(req, sizeof(req),
        "GET /apiws HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: binary\r\n"       // ПРОВЕРИТЬ: нужен ли subprotocol
        "Origin: https://web.telegram.org\r\n"
        "User-Agent: Mozilla/5.0\r\n\r\n", host, (char*)key);
    if (n <= 0 || n >= (int)sizeof(req)) return -1;
    if (!tgTlsWriteAll(t, (const uint8_t*)req, n)) return -1;

    // Заголовки ответа читаем побайтно, чтобы не съесть первые WS-кадры
    char st[16] = {0};
    int stLen = 0, m = 0;
    static const char END[] = "\r\n\r\n";
    uint32_t t0 = millis();
    while (millis() - t0 < 5000) {
        uint8_t c;
        int r = mbedtls_ssl_read(&t->ssl, &c, 1);
        if (r == 1) {
            if (stLen < 15) st[stLen++] = (char)c;
            if (c == (uint8_t)END[m]) { if (++m == 4) break; }
            else m = (c == '\r') ? 1 : 0;
        } else if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            tgWaitFd(t->fd, false, 50);
        } else {
            return -1;
        }
    }
    if (m != 4) return -1;
    if (strncmp(st, "HTTP/1.1 101", 12) == 0) return 0;
    if (stLen > 9 && st[9] == '3') return 1;
    logPrintf("[TG] WS статус: %.15s", st);
    return -1;
}

// Разбор серверных кадров (без маски): данные уходят клиенту, ping отвечаем pong
struct TgWsRx {
    uint8_t  hdr[14];
    uint8_t  hl, need;
    uint64_t rem;
    uint8_t  op;
    bool     inPay;
    uint8_t  ping[125];
    uint8_t  pl;
};

static bool tgWsEnd(TgTls* t, TgWsRx& s, uint8_t* tx) {
    s.inPay = false;
    s.hl = 0;
    if (s.op == 8) return false;                                // close
    if (s.op == 9) return tgWsSend(t, 0xA, s.ping, s.pl, tx);   // ping -> pong
    return true;
}

static bool tgWsFeed(TgTls* t, TgWsRx& s, const uint8_t* p, size_t n, int cfd, uint8_t* tx) {
    size_t i = 0;
    while (i < n) {
        if (!s.inPay) {
            s.hdr[s.hl++] = p[i++];
            if (s.hl == 2) {
                uint8_t l7 = s.hdr[1] & 0x7F;
                s.need = 2 + (l7 == 126 ? 2 : (l7 == 127 ? 8 : 0)) + ((s.hdr[1] & 0x80) ? 4 : 0);
            }
            if (s.hl >= 2 && s.hl == s.need) {
                uint8_t l7 = s.hdr[1] & 0x7F;
                s.op = s.hdr[0] & 0x0F;
                if (l7 < 126) {
                    s.rem = l7;
                } else if (l7 == 126) {
                    s.rem = ((uint32_t)s.hdr[2] << 8) | s.hdr[3];
                } else {
                    s.rem = 0;
                    for (int k = 0; k < 8; k++) s.rem = (s.rem << 8) | s.hdr[2 + k];
                }
                s.inPay = true;
                s.pl = 0;
                if (s.rem == 0 && !tgWsEnd(t, s, tx)) return false;
            }
        } else {
            size_t take = (s.rem < (uint64_t)(n - i)) ? (size_t)s.rem : (n - i);
            if (s.op <= 2) {
                if (!sendAll(cfd, p + i, take)) return false;   // данные -> клиенту
            } else if (s.op == 9) {
                for (size_t k = 0; k < take && s.pl < 125; k++) s.ping[s.pl++] = p[i + k];
            }
            i += take;
            s.rem -= take;
            if (s.rem == 0 && !tgWsEnd(t, s, tx)) return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------- цикл туннеля через WS
// pool: 16 КБ из предвыделенного streamPool слота; первая половина - приём, вторая - кадры на отправку
static void tgRelayWs(TgTls* t, int cfd, const uint8_t* init, uint8_t* pool) {
    uint8_t* buf = pool;
    uint8_t* tx  = pool + 8192;
    TgWsRx rx;
    memset(&rx, 0, sizeof(rx));
    int ufd = t->fd;

    // 64-байтовый init уходит первым бинарным кадром как есть
    if (!tgWsSend(t, 0x2, init, 64, tx)) return;

    while (true) {
        bool pending = mbedtls_ssl_get_bytes_avail(&t->ssl) > 0 || mbedtls_ssl_check_pending(&t->ssl) > 0;
        if (!pending) {
            fd_set r;
            FD_ZERO(&r);
            FD_SET(cfd, &r);
            FD_SET(ufd, &r);
            struct timeval tv;
            tv.tv_sec = TG_IDLE_MS / 1000;
            tv.tv_usec = 0;
            if (select((cfd > ufd ? cfd : ufd) + 1, &r, NULL, NULL, &tv) <= 0) break;

            if (FD_ISSET(cfd, &r)) {                            // клиент -> шлюз
                int n = recv(cfd, buf, TG_CHUNK, 0);
                if (n <= 0) break;
                if (!tgWsSend(t, 0x2, buf, n, tx)) break;
            }
            if (!FD_ISSET(ufd, &r)) continue;
        }
        int n = mbedtls_ssl_read(&t->ssl, buf, TG_CHUNK);       // шлюз -> клиент
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            tgWaitFd(ufd, false, 5);
            continue;
        }
        if (n <= 0) break;
        if (!tgWsFeed(t, rx, buf, n, cfd, tx)) break;
    }
}

// true = WS-туннель был установлен (даже если потом закрылся), false = нужен прямой режим
static bool tgBridgeWs(WiFiClient& client, const uint8_t* init, int dc, uint8_t* pool) {
    int cfd = client.fd();
    IPAddress ip(TG_DC_IP[dc][0], TG_DC_IP[dc][1], TG_DC_IP[dc][2], TG_DC_IP[dc][3]);

    char domains[2][40];
    snprintf(domains[0], sizeof(domains[0]), "kws%d.web.telegram.org", dc);
    snprintf(domains[1], sizeof(domains[1]), "kws%d-1.web.telegram.org", dc);

    if ((uint32_t)ip == 0) {
        if (!resolveHostSafe(domains[0], ip) || isPrivateOrReservedIp(ip)) {
            logPrintf("[TG] DNS FAIL %s", domains[0]);
            return false;
        }
    }
    if (!tgHeapOk()) return false;

    TgTls* t = (TgTls*)calloc(1, sizeof(TgTls));
    if (!t) return false;

    bool established = false;
    for (int attempt = 0; attempt < 2 && !established; attempt++) {
        const char* dom = domains[attempt];
        bool alt = false;
        uint8_t strat = getHostStrategy(String(dom), alt);

        WiFiClient up;
        if (!up.connect(ip, 443, 3000)) {
            logPrintf("[TG] TCP FAIL %s %s", dom, ip.toString().c_str());
            continue;
        }
        configureSocketTimeoutsAndKeepalive(up.fd());

        bool tlsOk = tgTlsOpen(t, up.fd(), dom, strat, (uint32_t)ip);
        int ws = tlsOk ? tgWsUpgrade(t, dom) : -1;

        if (ws == 0) {
            reportHostSuccess(String(dom), strat, ip, 0);
            logPrintf("[TG] DC%d WS OK %s %s heap=%uKB", dc, dom, STRAT_NAMES[strat],
                      (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024));
            established = true;
            tgStatWsOk++;
            tgRelayWs(t, cfd, init, pool);
        } else if (!tlsOk) {
            reportHostFailure(String(dom), strat, alt);         // провал именно стратегии
        } else if (ws == 1) {
            logPrintf("[TG] WS редирект DC%d (закрыт) %s", dc, dom);
        }
        tgTlsFree(t);
        closeSocketAbort(up);
    }
    free(t);
    if (!established) tgStatWsFail++;
    return established;
}

// ---------------------------------------------------------------- прямой режим (запасной)
static void tgBridgeDirect(WiFiClient& client, const uint8_t* init, IPAddress dst, uint16_t port, uint8_t* pool) {
    WiFiClient up;
    if (!up.connect(dst, port, 3000)) {
        logPrintf("[TG] прямой TCP FAIL %s", dst.toString().c_str());
        return;
    }
    configureSocketTimeoutsAndKeepalive(up.fd());
    int cfd = client.fd(), ufd = up.fd();

    bool ok;
    if (TG_DIRECT_SPLIT) {
        ok = sendAll(ufd, init, 8);
        vTaskDelay(3 / portTICK_PERIOD_MS);
        ok = ok && sendAll(ufd, init + 8, 56);
    } else {
        ok = sendAll(ufd, init, 64);
    }

    uint8_t* buf = pool;
    while (ok) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(cfd, &r);
        FD_SET(ufd, &r);
        struct timeval tv;
        tv.tv_sec = TG_IDLE_MS / 1000;
        tv.tv_usec = 0;
        if (select((cfd > ufd ? cfd : ufd) + 1, &r, NULL, NULL, &tv) <= 0) break;
        if (FD_ISSET(cfd, &r)) {
            int n = recv(cfd, buf, 8192, 0);
            if (n <= 0 || !sendAll(ufd, buf, n)) break;
        }
        if (FD_ISSET(ufd, &r)) {
            int n = recv(ufd, buf, 8192, 0);
            if (n <= 0 || !sendAll(cfd, buf, n)) break;
        }
    }
    closeSocketAbort(up);
}

// ---------------------------------------------------------------- сессия, задача, запуск
// Сессия оформлена функцией с обычным return, чтобы локальные объекты корректно уничтожались
static void tgSession(WiFiClient& client, uint8_t* pool) {
    int cfd = client.fd();
    configureSocketTimeoutsAndKeepalive(cfd);
    IPAddress dst;
    uint16_t port = 0;
    uint8_t init[64];

    if (!tgSocksHandshake(cfd, dst, port) || !tgRecvExact(cfd, init, 64, 8000)) {
        closeSocketAbort(client);
        return;
    }

    int dc = tgDcFromInit(init);
    bool done = false;
    if (dc > 0 && xSemaphoreTake(tgTlsSlots, 0) == pdTRUE) {
        done = tgBridgeWs(client, init, dc, pool);
        xSemaphoreGive(tgTlsSlots);
    }
    if (!done) {
        tgStatDirect++;
        logPrintf("[TG] DC%d прямой режим %s:%u", dc, dst.toString().c_str(), (unsigned)port);
        tgBridgeDirect(client, init, dst, port, pool);
    }
    closeSocketGraceful(client);
}

struct TgTaskCtx {
    WiFiClient* client;
    int slotIdx;
};

static void tgTask(void* param) {
    TgTaskCtx* ctx = (TgTaskCtx*)param;
    WiFiClient* c = ctx->client;
    int idx = ctx->slotIdx;
    delete ctx;

    tgSession(*c, streamPool[idx]);

    delete c;
    releaseSlotIndex(idx);

    uint32_t watermark = (uint32_t)uxTaskGetStackHighWaterMark(NULL);
    if (watermark < minStackFreeBytes) {
        minStackFreeBytes = watermark;
        if (watermark < 1024) logPrintf("[WARN] TG стек: осталось %u байт", (unsigned)watermark);
    }
    xSemaphoreGive(clientSlots);       // слот общий с HTTP-прокси, чтобы не превысить лимит сокетов lwIP
    vTaskDelete(NULL);
}

static void tgWsBegin() {
    tgTlsSlots = xSemaphoreCreateCounting(TG_MAX_TLS, TG_MAX_TLS);
    tgServer.begin();
    tgServer.setNoDelay(true);
    logPrintf("[TG] SOCKS5 слушает порт %u", (unsigned)TG_SOCKS_PORT);
}

static void tgWsPoll() {
    if (uxSemaphoreGetCount(clientSlots) == 0) return;
    WiFiClient nc = tgServer.available();
    if (!nc) return;
    if (xSemaphoreTake(clientSlots, 0) != pdTRUE) { closeSocketAbort(nc); return; }

    int idx = acquireSlotIndex();
    if (idx < 0 || !streamPool[idx]) {
        if (idx >= 0) releaseSlotIndex(idx);
        closeSocketAbort(nc);
        xSemaphoreGive(clientSlots);
        return;
    }
    TgTaskCtx* ctx = new TgTaskCtx{ new WiFiClient(nc), idx };
    // 12 КБ стека: рукопожатие mbedTLS прожорливо. Если watermark в панели мал, поднимите до 16384
    if (xTaskCreatePinnedToCore(tgTask, "tgws", 12288, ctx, 1, NULL, 1) != pdPASS) {
        delete ctx->client;
        delete ctx;
        releaseSlotIndex(idx);
        closeSocketAbort(nc);
        xSemaphoreGive(clientSlots);
    }
}
