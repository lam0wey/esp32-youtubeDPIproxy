import unittest
import time

class SwrDnsCache:
    def __init__(self, capacity=64, fresh_ttl_sec=300, stale_ttl_sec=1800):
        self.capacity = capacity
        self.fresh_ttl = fresh_ttl_sec
        self.stale_ttl = stale_ttl_sec
        self.entries = {} # host -> {ip, expire, stale, last_used}

    def get(self, host, now):
        if host in self.entries:
            e = self.entries[host]
            e['last_used'] = now
            if now < e['expire']:
                return e['ip'], "FRESH"
            elif now < e['stale']:
                return e['ip'], "STALE"
            else:
                return None, "EXPIRED"
        return None, "MISS"

    def put(self, host, ip, now, custom_ttl=None):
        ttl = custom_ttl or self.fresh_ttl
        if len(self.entries) >= self.capacity and host not in self.entries:
            # LRU eviction
            oldest_host = min(self.entries.keys(), key=lambda h: self.entries[h]['last_used'])
            del self.entries[oldest_host]
        self.entries[host] = {
            'ip': ip,
            'expire': now + ttl,
            'stale': now + max(ttl * 2, self.stale_ttl),
            'last_used': now
        }

class ReactorSessionPool:
    def __init__(self, max_sessions=5):
        self.max_sessions = max_sessions
        self.sessions = [None] * max_sessions

    def allocate(self, client_fd, upstream_fd, host, now):
        # 1. Поиск свободного слота
        for i in range(self.max_sessions):
            if self.sessions[i] is None:
                self.sessions[i] = {
                    'client': client_fd,
                    'upstream': upstream_fd,
                    'host': host,
                    'last_act': now,
                    'bytes': 0
                }
                return i, False # slot, evicted

        # 2. LRU вытеснение простаивающей сессии (простой >= 1.5 сек, как в reactorTask)
        oldest_idx = -1
        oldest_time = now
        for i in range(self.max_sessions):
            s = self.sessions[i]
            if s and s['last_act'] < oldest_time:
                oldest_time = s['last_act']
                oldest_idx = i

        if oldest_idx >= 0 and (now - oldest_time) >= 1.5:
            evicted = self.sessions[oldest_idx]
            self.sessions[oldest_idx] = {
                'client': client_fd,
                'upstream': upstream_fd,
                'host': host,
                'last_act': now,
                'bytes': 0
            }
            return oldest_idx, True # вытеснено

        return -1, False # пул занят активными соединениями

class TestSwrAndLru(unittest.TestCase):
    def test_swr_states(self):
        cache = SwrDnsCache(capacity=2, fresh_ttl_sec=10, stale_ttl_sec=30)
        cache.put("youtube.com", "142.251.156.4", now=100)
        
        # Свежее попадание
        ip, status = cache.get("youtube.com", now=105)
        self.assertEqual(status, "FRESH")
        self.assertEqual(ip, "142.251.156.4")

        # Stale попадание (возврат старого IP + фоновое обновление)
        ip, status = cache.get("youtube.com", now=115)
        self.assertEqual(status, "STALE")
        self.assertEqual(ip, "142.251.156.4")

        # Expired
        ip, status = cache.get("youtube.com", now=140)
        self.assertEqual(status, "EXPIRED")

    def test_lru_reactor_eviction(self):
        pool = ReactorSessionPool(max_sessions=3)
        now = 100.0
        s0, _ = pool.allocate(1, 2, "yt1.com", now)
        s1, _ = pool.allocate(3, 4, "yt2.com", now + 0.2)
        s2, _ = pool.allocate(5, 6, "yt3.com", now + 0.4)
        self.assertEqual(len([s for s in pool.sessions if s is not None]), 3)

        # Попытка выделить 4-й слот сразу без простоя (< 1.5 сек)
        fail_slot, _ = pool.allocate(7, 8, "yt4.com", now + 1.0)
        self.assertEqual(fail_slot, -1)

        # Выделение спустя 2 сек после последнего простоя: старейший s0 (yt1.com) вытесняется!
        evict_slot, evicted = pool.allocate(7, 8, "yt4.com", now + 2.0)
        self.assertEqual(evict_slot, 0)
        self.assertTrue(evicted)
        self.assertEqual(pool.sessions[0]['host'], "yt4.com")

if __name__ == "__main__":
    unittest.main()
