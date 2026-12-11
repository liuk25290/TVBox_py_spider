#!/usr/bin/python
# -*- coding: utf-8 -*-
# 黄桃短剧 T4 影视源 (type:4)
# 站点: https://bf4a33.mcdkghtu.cc/
# 实测结论 (2026-12-10):
#   - 非 MacCMS 的 SSR HTML 短剧站, 无 API 采集接口, 数据全在 HTML / 站点自有 JSON 接口
#   - 推荐页 = 首页 /; 两个分类 = /ai-duanju/ (key=duanju) 与 /ai-manju/ (key=dongman-sm)
#   - 两分类筛选 = 站点实测的 4 种排序 new/hot/score/collect, 走 /api/list/fragment
#   - 封面图为 AES-128-CBC NoPadding 密文 (binary/octet-stream), 需 localProxy 解密
#   - 播放地址为 POST /api/videos/{id}/episodes/{ep}/playback 实时签发的 m3u8 直链
#
# 本地代理实测 (AVBox 1.4.2 win-x64, 2026-12-10):
#   - 代理地址必须带 do=py, 例 http://127.0.0.1:9978/proxy?do=py&url=...
#     (壳子只在该参数存在时把 /proxy 转发给源 localProxy; 裸 ?url= 或 ?type=img 直接 404)
#   - 壳子基类 base.spider.Spider 自带 getProxyUrl() -> {Proxy.getUrl()}?do=py, 端口由壳子给出
#   - 壳子对单次 /proxy 转发有 ~25s 硬超时, 源内解密必须远快于此
#     (逐字节 _gmul 版 AES 需 6.5s/105KB, 大图 20s+ 直接超时 -> 改用 T-table 0.14s/105KB)
import json
import os
import re
import threading
import time
from urllib.parse import quote, urljoin, urlparse, parse_qs

import requests
from lxml import etree
from base.spider import Spider


# ── 纯 Python AES-128-CBC 解密 (NoPadding, 复现 CryptoJS AES/CBC/NoPadding) ──
def _gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = ((a << 1) ^ (0x1B if hi else 0)) & 0xFF
        b >>= 1
    return r


_AES_EXP = [0] * 510
_AES_LOG = [0] * 256
_x = 1
for _i in range(255):
    _AES_EXP[_i] = _x
    _AES_LOG[_x] = _i
    _x = _gmul(_x, 3)
for _i in range(255, 510):
    _AES_EXP[_i] = _AES_EXP[_i - 255]


def _rotl8(v, n):
    return ((v << n) | (v >> (8 - n))) & 0xFF


_SBOX = [0] * 256
_INV_SBOX = [0] * 256
for _i in range(256):
    _inv = 0 if _i == 0 else _AES_EXP[255 - _AES_LOG[_i]]
    _SBOX[_i] = _inv ^ _rotl8(_inv, 1) ^ _rotl8(_inv, 2) ^ _rotl8(_inv, 3) ^ _rotl8(_inv, 4) ^ 0x63
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_AES_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


# ── T-table (解密) 预计算 ────────────────────────────────────
def _ror32(v, n):
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


_TD0 = [0] * 256
_TD1 = [0] * 256
_TD2 = [0] * 256
_TD3 = [0] * 256
_M9 = [0] * 256
_M11 = [0] * 256
_M13 = [0] * 256
_M14 = [0] * 256
for _i in range(256):
    _s = _INV_SBOX[_i]
    _t = ((_gmul(_s, 0x0E) << 24) | (_gmul(_s, 0x09) << 16) |
          (_gmul(_s, 0x0D) << 8) | _gmul(_s, 0x0B))
    _TD0[_i] = _t
    _TD1[_i] = _ror32(_t, 8)
    _TD2[_i] = _ror32(_t, 16)
    _TD3[_i] = _ror32(_t, 24)
    _M9[_i] = _gmul(_i, 0x09)
    _M11[_i] = _gmul(_i, 0x0B)
    _M13[_i] = _gmul(_i, 0x0D)
    _M14[_i] = _gmul(_i, 0x0E)


def _imc(w):
    """32 位轮密钥字的 InvMixColumns (等价逆密码前置处理)"""
    a0 = (w >> 24) & 0xFF
    a1 = (w >> 16) & 0xFF
    a2 = (w >> 8) & 0xFF
    a3 = w & 0xFF
    b0 = _M14[a0] ^ _M11[a1] ^ _M13[a2] ^ _M9[a3]
    b1 = _M9[a0] ^ _M14[a1] ^ _M11[a2] ^ _M13[a3]
    b2 = _M13[a0] ^ _M9[a1] ^ _M14[a2] ^ _M11[a3]
    b3 = _M11[a0] ^ _M13[a1] ^ _M9[a2] ^ _M14[a3]
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3


def _aes_expand(key):
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[c] for c in t]
            t[0] ^= _AES_RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


_DEC_RK_CACHE = {}


def _aes_dec_round_keys(key):
    """解密轮密钥 (32 位字形式), 轮 1..9 先做 InvMixColumns, 带缓存"""
    hit = _DEC_RK_CACHE.get(key)
    if hit is not None:
        return hit
    w = _aes_expand(key)
    rk = []
    for r in range(11):
        grp = [((w[4 * r + c][0] << 24) | (w[4 * r + c][1] << 16) |
                (w[4 * r + c][2] << 8) | w[4 * r + c][3]) for c in range(4)]
        if 0 < r < 10:
            grp = [_imc(x) for x in grp]
        rk.append(tuple(grp))
    rk = tuple(rk)
    _DEC_RK_CACHE[key] = rk
    return rk


def _aes_cbc_decrypt_nopad(data, key, iv):
    """AES-128-CBC, NoPadding。T-table (等价逆密码) 实现, ~0.7MB/s,
    比逐字节 _gmul 版快 40 倍, 避免壳子 25s 代理超时。"""
    try:
        if not data or len(data) < 16 or len(data) % 16 != 0:
            return None
        if len(key) != 16 or len(iv) != 16:
            return None
        rk = _aes_dec_round_keys(key)
        td0, td1, td2, td3, ibox = _TD0, _TD1, _TD2, _TD3, _INV_SBOX
        k10, k0 = rk[10], rk[0]
        rounds = (rk[9], rk[8], rk[7], rk[6], rk[5], rk[4], rk[3], rk[2], rk[1])
        out = bytearray(len(data))
        d = data
        p0 = (iv[0] << 24) | (iv[1] << 16) | (iv[2] << 8) | iv[3]
        p1 = (iv[4] << 24) | (iv[5] << 16) | (iv[6] << 8) | iv[7]
        p2 = (iv[8] << 24) | (iv[9] << 16) | (iv[10] << 8) | iv[11]
        p3 = (iv[12] << 24) | (iv[13] << 16) | (iv[14] << 8) | iv[15]
        for off in range(0, len(d), 16):
            c0 = (d[off] << 24) | (d[off + 1] << 16) | (d[off + 2] << 8) | d[off + 3]
            c1 = (d[off + 4] << 24) | (d[off + 5] << 16) | (d[off + 6] << 8) | d[off + 7]
            c2 = (d[off + 8] << 24) | (d[off + 9] << 16) | (d[off + 10] << 8) | d[off + 11]
            c3 = (d[off + 12] << 24) | (d[off + 13] << 16) | (d[off + 14] << 8) | d[off + 15]
            s0 = c0 ^ k10[0]
            s1 = c1 ^ k10[1]
            s2 = c2 ^ k10[2]
            s3 = c3 ^ k10[3]
            for k in rounds:
                t0 = td0[s0 >> 24] ^ td1[(s3 >> 16) & 0xFF] ^ td2[(s2 >> 8) & 0xFF] ^ td3[s1 & 0xFF] ^ k[0]
                t1 = td0[s1 >> 24] ^ td1[(s0 >> 16) & 0xFF] ^ td2[(s3 >> 8) & 0xFF] ^ td3[s2 & 0xFF] ^ k[1]
                t2 = td0[s2 >> 24] ^ td1[(s1 >> 16) & 0xFF] ^ td2[(s0 >> 8) & 0xFF] ^ td3[s3 & 0xFF] ^ k[2]
                t3 = td0[s3 >> 24] ^ td1[(s2 >> 16) & 0xFF] ^ td2[(s1 >> 8) & 0xFF] ^ td3[s0 & 0xFF] ^ k[3]
                s0, s1, s2, s3 = t0, t1, t2, t3
            f0 = ((ibox[s0 >> 24] << 24) | (ibox[(s3 >> 16) & 0xFF] << 16) |
                  (ibox[(s2 >> 8) & 0xFF] << 8) | ibox[s1 & 0xFF]) ^ k0[0] ^ p0
            f1 = ((ibox[s1 >> 24] << 24) | (ibox[(s0 >> 16) & 0xFF] << 16) |
                  (ibox[(s3 >> 8) & 0xFF] << 8) | ibox[s2 & 0xFF]) ^ k0[1] ^ p1
            f2 = ((ibox[s2 >> 24] << 24) | (ibox[(s1 >> 16) & 0xFF] << 16) |
                  (ibox[(s0 >> 8) & 0xFF] << 8) | ibox[s3 & 0xFF]) ^ k0[2] ^ p2
            f3 = ((ibox[s3 >> 24] << 24) | (ibox[(s2 >> 16) & 0xFF] << 16) |
                  (ibox[(s1 >> 8) & 0xFF] << 8) | ibox[s0 & 0xFF]) ^ k0[3] ^ p3
            out[off] = f0 >> 24
            out[off + 1] = (f0 >> 16) & 0xFF
            out[off + 2] = (f0 >> 8) & 0xFF
            out[off + 3] = f0 & 0xFF
            out[off + 4] = f1 >> 24
            out[off + 5] = (f1 >> 16) & 0xFF
            out[off + 6] = (f1 >> 8) & 0xFF
            out[off + 7] = f1 & 0xFF
            out[off + 8] = f2 >> 24
            out[off + 9] = (f2 >> 16) & 0xFF
            out[off + 10] = (f2 >> 8) & 0xFF
            out[off + 11] = f2 & 0xFF
            out[off + 12] = f3 >> 24
            out[off + 13] = (f3 >> 16) & 0xFF
            out[off + 14] = (f3 >> 8) & 0xFF
            out[off + 15] = f3 & 0xFF
            p0, p1, p2, p3 = c0, c1, c2, c3
        return bytes(out)
    except Exception:
        return None


# 前端首屏 crypto-image-config 下发的固定 16 字节 ASCII 密钥 (公开配置, 非账号凭据)
_IMG_KEY = b"f5d965df75336270"
_IMG_IV = b"97b60394abc2fbe1"

# 站点实测的 4 种排序, 两个分类共用同一套筛选结构
_SORT_VALUES = [
    {"v": "new", "n": "最新更新"},
    {"v": "hot", "n": "当前热播"},
    {"v": "score", "n": "高分推荐"},
    {"v": "collect", "n": "最多收藏"},
]
FILTERS = {
    "1": [{"key": "sort", "name": "排序", "value": _SORT_VALUES}],
    "2": [{"key": "sort", "name": "排序", "value": _SORT_VALUES}],
}


class Spider(Spider):
    def getName(self):
        return "黄桃短剧"

    def init(self, extend=""):
        self.host = "https://bf4a33.mcdkghtu.cc"
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Referer": self.host + "/",
        }
        self.categories = [
            {"type_id": "1", "type_name": "AI短剧"},
            {"type_id": "2", "type_name": "AI漫剧"},
        ]
        # 站点 fragment 接口的频道 key (实测: duanju / dongman-sm)
        self.channel_keys = {"1": "duanju", "2": "dongman-sm"}
        self.channel_paths = {"1": "/ai-duanju/", "2": "/ai-manju/"}
        self._totals = {}
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or \
            os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy") or ""
        if proxy.startswith("http"):
            self.session.proxies = {"http": proxy, "https": proxy}
        # 图片代理端口 (AVBox / FongMi / 影视仓 / OK影视 通用本地代理端口)
        self.proxy_port = self._detect_proxy_port()
        # 解密结果缓存: 同一张图壳子会重复请求 (列表滚动/进详情), 缓存避免二次拉取超时
        self._img_cache = {}
        self._img_lock = threading.Lock()
        self._proxy_base_cache = ""

    def _detect_proxy_port(self):
        """探测壳子本地代理端口; 默认 9978, 不通则试常见备选, 全不通仍回退 9978"""
        try:
            import socket
            for p in ("9978", "9979", "10500", "10600"):
                try:
                    sk = socket.create_connection(("127.0.0.1", int(p)), 0.15)
                    sk.close()
                    return p
                except Exception:
                    continue
        except Exception:
            pass
        return "9978"

    # ── 网络工具: 全部复用 session ────────────────────────────────
    def _get(self, url, referer=None, timeout=20, retry=2):
        h = dict(self.headers)
        if referer:
            h["Referer"] = referer
        for attempt in range(retry + 1):
            try:
                r = self.session.get(url, headers=h, timeout=timeout, verify=False,
                                     proxies=self.session.proxies or None)
                r.encoding = "utf-8"
                if r.status_code == 200:
                    return r.text or ""
                if r.status_code in (403, 429, 503) and attempt < retry:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                return ""
            except Exception:
                if attempt >= retry:
                    return ""
                time.sleep(0.6 * (attempt + 1))
        return ""

    def _get_bytes(self, url, referer=None, timeout=20):
        h = dict(self.headers)
        if referer:
            h["Referer"] = referer
        for attempt in range(2):
            try:
                r = self.session.get(url, headers=h, timeout=timeout, verify=False,
                                     proxies=self.session.proxies or None)
                if r.status_code == 200 and r.content:
                    return r.content
                if r.status_code in (403, 429, 503) and attempt == 0:
                    time.sleep(0.8)
                    continue
                return b""
            except Exception:
                if attempt == 1:
                    return b""
                time.sleep(0.4)
        return b""

    def _post(self, url, payload, referer=None, timeout=20, retry=2):
        h = dict(self.headers)
        h["Content-Type"] = "application/json"
        h["X-Requested-With"] = "XMLHttpRequest"
        if referer:
            h["Referer"] = referer
        for attempt in range(retry + 1):
            try:
                r = self.session.post(url, json=payload, headers=h, timeout=timeout,
                                      verify=False, proxies=self.session.proxies or None)
                r.encoding = "utf-8"
                if r.status_code == 200:
                    return r.text or ""
                if r.status_code in (403, 429, 503) and attempt < retry:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                return ""
            except Exception:
                if attempt >= retry:
                    return ""
                time.sleep(0.6 * (attempt + 1))
        return ""

    def _fix(self, url):
        if not url:
            return ""
        if url.startswith("//"):
            return "https:" + url
        return urljoin(self.host + "/", url)

    # ── 图片: 密文 URL 包装成本地代理地址 ──────────────────────────
    def _proxy_base(self):
        """壳子本地代理地址。优先用基类 getProxyUrl() (AVBox/FongMi 均提供, 自带 ?do=py),
        拿不到时回退到端口探测结果。"""
        hit = getattr(self, "_proxy_base_cache", None)
        if hit:
            return hit
        base = ""
        try:
            fn = getattr(self, "getProxyUrl", None)
            if callable(fn):
                u = fn(True)
                if isinstance(u, str) and u.startswith("http"):
                    base = u
        except Exception:
            base = ""
        if not base:
            base = "http://127.0.0.1:%s/proxy?do=py" % self.proxy_port
        # 有的壳子 configure 时把 base_url 设成 http://127.0.0.1:9978, 缺 /proxy 段
        if "/proxy" not in base:
            base = base.rstrip("/") + "/proxy"
        if "do=py" not in base:
            base += ("&" if "?" in base else "?") + "do=py"
        self._proxy_base_cache = base
        return base

    def _pic(self, url):
        u = self._fix(url or "")
        if not u:
            return ""
        # 必须带 do=py: AVBox 只在该参数存在时才把 /proxy 请求转发给源 localProxy,
        # 否则壳子自行处理并直接 404 (实测 type=img / 裸 url 均 404, 加 do=py 后 200 image/jpeg)
        base = self._proxy_base()
        sep = "&" if "?" in base else "?"
        return "%s%stype=img&url=%s" % (base, sep, quote(u, safe=""))

    def _resign_image(self, url):
        """auth_key 过期时向站点请求续签, 返回新 URL。"""
        try:
            text = self._post(self.host + "/api/edge/image", {"url": url},
                              referer=self.host + "/", timeout=12, retry=1)
            data = json.loads(text) if text else {}
            if data.get("status") == 1:
                return (data.get("data") or {}).get("url") or url
        except Exception:
            pass
        return url

    def _image_expired(self, url):
        m = re.search(r"[?&]auth_key=(\d+)-", url or "")
        if not m:
            return False
        try:
            return int(m.group(1)) <= int(time.time()) + 300
        except Exception:
            return False

    def _mime_of(self, data):
        if data[:3] == b"\xff\xd8\xff":
            end = data.find(b"\xff\xd9")
            return "image/jpeg", (data[:end + 2] if end > 0 else data)
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            return "image/png", data
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            return "image/webp", data
        if data[:3] == b"GIF":
            return "image/gif", data
        return "", data

    # ── 卡片解析: 首页/分类/搜索共用 ───────────────────────────────
    def _parse_cards(self, html):
        if not html:
            return []
        try:
            tree = etree.HTML(html)
        except Exception:
            return []
        out, seen = [], set()
        for art in tree.xpath('//article[contains(@class,"drama-card")]'):
            try:
                cls = " ".join(art.get("class", "").split())
                # 跳过推广位 (无 poster-link 的 ssp 容器)
                if "pm-ssp" in cls:
                    continue
                hrefs = art.xpath('.//a[contains(@class,"poster-link")]/@href')
                if not hrefs:
                    continue
                href = self._fix(hrefs[0])
                m = re.search(r"/drama/(\d+)/", href)
                if not m:
                    continue
                vid = m.group(1)
                if vid in seen:
                    continue
                seen.add(vid)
                names = art.xpath('.//h3/text()')
                name = " ".join("".join(names).split()) if names else ""
                if not name:
                    tn = art.xpath('.//a[contains(@class,"poster-link")]/@data-track-item-name')
                    name = " ".join(tn[0].split()) if tn else vid
                name = name.replace("#", " ").replace("$", " ")
                imgs = art.xpath('.//img[contains(@class,"poster-img")]/@data-src')
                if not imgs:
                    imgs = art.xpath('.//img[contains(@class,"poster-img")]/@data-fallback-src')
                pic = self._pic(imgs[0]) if imgs else ""
                remarks = ""
                fl = art.xpath('.//span[contains(@class,"eps-flag")]/text()')
                if fl:
                    remarks = " ".join(fl[0].split())
                else:
                    meta = art.xpath('.//div[contains(@class,"card-info")]//p/text()')
                    if meta:
                        remarks = " ".join(meta[0].split())
                out.append({
                    "vod_id": vid,
                    "vod_name": name or vid,
                    "vod_pic": pic,
                    "vod_remarks": remarks,
                })
            except Exception:
                continue
        return out

    def _pager(self, html):
        """返回 (pagecount, current)。片段与 SSR 页都带 data-pages。"""
        if not html:
            return 1, 1
        m = re.search(r'data-pages="(\d+)"', html)
        if m:
            try:
                return max(1, int(m.group(1))), 1
            except Exception:
                pass
        m = re.search(r"第\s*(\d+)\s*/\s*(\d+)\s*页", html)
        if m:
            try:
                return max(1, int(m.group(2))), int(m.group(1))
            except Exception:
                pass
        return 1, 1

    def _total(self, tid):
        """频道作品总数 (SSR 页 result-bar 的 '共 N 部作品')。"""
        key = str(tid)
        if key in self._totals:
            return self._totals[key]
        path = self.channel_paths.get(key)
        if not path:
            return 0
        html = self._get(self.host + path)
        m = re.search(r"共\s*<b>([\d,]+)</b>\s*部作品", html or "")
        total = 0
        if m:
            try:
                total = int(m.group(1).replace(",", ""))
            except Exception:
                total = 0
        self._totals[key] = total
        return total

    # ── 六接口 ────────────────────────────────────────────────────
    def homeContent(self, filter):
        html = self._get(self.host + "/")
        return {
            "class": self.categories,
            "list": self._parse_cards(html),
            "filters": FILTERS,
        }

    def homeVideoContent(self):
        # 推荐页 = 首页: 热播推荐 + 最近更新 + 各频道板块, 统一去重
        return {"list": self._parse_cards(self._get(self.host + "/"))}

    def categoryContent(self, tid, pg, filter, extend):
        key = self.channel_keys.get(str(tid), "duanju")
        try:
            page = max(1, int(pg))
        except Exception:
            page = 1
        ext = extend if isinstance(extend, dict) else {}
        if isinstance(extend, str) and extend.strip().startswith("{"):
            try:
                ext = json.loads(extend)
            except Exception:
                ext = {}
        sort = str(ext.get("sort") or "new")
        if sort not in ("new", "hot", "score", "collect"):
            sort = "new"
        api = "%s/api/list/fragment?scope=ninechannel&key=%s&sort=%s&page=%d" % (
            self.host, key, sort, page)
        html = self._get(api, referer=self.host + self.channel_paths.get(str(tid), "/ai-duanju/"),
                         retry=2)
        items = self._parse_cards(html)
        pagecount, _cur = self._pager(html)
        if not items:
            # 片段接口异常时回退 SSR 页 (仅 new 排序有效)
            html2 = self._get(self.host + self.channel_paths.get(str(tid), "/ai-duanju/") +
                              ("" if page <= 1 else "%d/" % page))
            items = self._parse_cards(html2)
            pagecount, _cur = self._pager(html2)
        return {
            "page": page,
            "pagecount": pagecount,
            "limit": len(items) or 24,
            "total": self._total(tid),
            "list": items,
        }

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            vids = [str(i).strip() for i in ids if str(i).strip()]
        else:
            vids = [i.strip() for i in str(ids or "").split(",") if i.strip()]
        out = []
        for vid in vids:
            try:
                m = re.match(r"^(\d+)", vid)
                if not m:
                    continue
                drama_id = m.group(1)
                url = "%s/drama/%s/" % (self.host, drama_id)
                html = self._get(url, referer=self.host + "/")
                if not html:
                    continue
                tree = etree.HTML(html)

                title = ""
                h1 = tree.xpath('//h1/text()')
                if h1:
                    title = " ".join(h1[0].split())
                if not title:
                    og = tree.xpath('//meta[@property="og:title"]/@content')
                    title = " ".join(og[0].split()) if og else drama_id
                title = title.replace("#", " ").replace("$", " ")

                pic = ""
                # og:image 指向 expose.eisees.com, 实测返回 0 字节; 优先取主海报 data-src
                p = tree.xpath('//img[contains(@class,"poster-img")]/@data-src')
                if p:
                    pic = self._pic(p[0])
                if not pic:
                    p = tree.xpath('//img[contains(@class,"poster-img")]/@data-fallback-src')
                    if p:
                        pic = self._pic(p[0])
                if not pic:
                    ogimg = tree.xpath('//meta[@property="og:image"]/@content')
                    if ogimg:
                        pic = self._pic(ogimg[0])

                content = ""
                intro = tree.xpath('//p[contains(@id,"nineDetailIntro")]//text()')
                if not intro:
                    intro = tree.xpath('//div[contains(@class,"detail-intro")]//p//text()')
                if not intro:
                    intro = tree.xpath('//div[contains(@class,"watch-intro-body")]//p//text()')
                if intro:
                    content = " ".join(" ".join(intro).split())
                if not content:
                    desc = tree.xpath('//meta[@name="description"]/@content')
                    content = " ".join(desc[0].split()) if desc else ""

                tags = [t.strip() for t in tree.xpath('//div[contains(@class,"detail-tags")]//a/text()')
                        if t.strip()]
                if not tags:
                    tags = [t.strip() for t in tree.xpath('//a[contains(@class,"watch-tag")]/text()')
                            if t.strip() and not t.strip().isdigit()]
                year = ""
                y = tree.xpath('//div[contains(@class,"detail-tags")]/span/text()')
                if not y:
                    y = tree.xpath('//span[@data-nine-year]/text()')
                if y:
                    year = " ".join(y[0].split())
                if not year:
                    ym = re.search(r"(20\d{2})", content)
                    year = ym.group(1) if ym else ""
                status = ""
                st = tree.xpath('//div[contains(@class,"detail-section-head")]//p/text()')
                if st:
                    status = " ".join(st[0].split())
                if not status:
                    st = tree.xpath('//span[@data-nine-status]/text()')
                    if st:
                        status = " ".join(st[0].split())

                # 分集: 站点 JSON 接口比 HTML 更可靠, 含每集 videoId
                eps_text = self._get("%s/videos/%s/episodes" % (self.host, drama_id),
                                     referer=url)
                ep_names, ep_ids = [], []
                try:
                    eps = (json.loads(eps_text).get("data") or {}).get("eps") or []
                    for ep in eps:
                        n = str(ep.get("n") or "")
                        if not n:
                            continue
                        ep_names.append("第%s集" % n)
                        ep_ids.append("%s_%s" % (drama_id, n))
                except Exception:
                    eps = []
                if not ep_ids:
                    for a in tree.xpath('//div[contains(@id,"nineEpisodeGrid")]//a'):
                        hrefs = a.xpath('./@href')
                        if not hrefs:
                            continue
                        em = re.search(r"/video/%s/(\d+)/" % re.escape(drama_id), hrefs[0])
                        n = em.group(1) if em else "1"
                        ep_names.append("第%s集" % n)
                        ep_ids.append("%s_%s" % (drama_id, n))

                play_url = "#".join("%s$%s" % (n, i) for n, i in zip(ep_names, ep_ids))
                v = {
                    "vod_id": drama_id,
                    "vod_name": title,
                    "vod_pic": pic,
                    "vod_content": content,
                    "vod_year": year,
                    "vod_area": "",
                    "vod_actor": "",
                    "vod_director": "",
                    "vod_remarks": status or (" / ".join(tags[:3]) if tags else ""),
                    "vod_play_from": "黄桃",
                    "vod_play_url": play_url,
                }
                if tags:
                    v["vod_tag"] = ",".join(tags)
                out.append(v)
            except Exception:
                continue
        return {"list": out}

    def searchContent(self, key, quick, pg="1"):
        try:
            page = max(1, int(pg))
        except Exception:
            page = 1
        q = quote(str(key or ""))
        path = "/search/video/%s/" % q
        url = self.host + path + ("" if page <= 1 else "%d/" % page)
        html = self._get(url, referer=self.host + "/")
        items = self._parse_cards(html)
        pagecount, _cur = self._pager(html)
        return {
            "list": items,
            "page": page,
            "pagecount": pagecount,
            "limit": len(items) or 24,
            "total": pagecount * 24,
        }

    def playerContent(self, flag, id, vipFlags):
        pid = str(id or "")
        m = re.match(r"^(\d+)_(\d+)$", pid)
        if not m:
            return {"parse": 1, "url": "", "header": dict(self.headers)}
        drama_id, ep = m.group(1), m.group(2)
        referer = "%s/video/%s/%s" % (self.host, drama_id, "" if ep == "1" else ep + "/")
        # 签名地址只在点击时实时取, 绝不缓存
        text = self._post("%s/api/videos/%s/episodes/%s/playback" % (self.host, drama_id, ep),
                          {}, referer=referer)
        try:
            data = (json.loads(text).get("data") or {}) if text else {}
        except Exception:
            data = {}
        streams = data.get("streams") or {}
        main = streams.get("main") or data.get("src") or ""
        if not main or not main.lower().startswith(("http://", "https://")):
            return {"parse": 1, "url": "", "header": dict(self.headers)}
        # #EXTM3U 门禁: 直链必须真能取到 HLS 清单, 不能是 HTML 播放页
        probe = self._get_bytes(main, referer=referer, timeout=15)
        if not probe or b"#EXTM3U" not in probe[:512]:
            return {"parse": 1, "url": "", "header": dict(self.headers)}
        h = dict(self.headers)
        h["Referer"] = referer
        cdn = data.get("cdn") or {}
        if cdn.get("m3u8Enabled") and cdn.get("authKey") and cdn.get("authValue"):
            h[cdn["authKey"]] = cdn["authValue"]
            if cdn.get("app"):
                h["x-cdn-app"] = str(cdn["app"])
        return {
            "parse": 0,
            "url": main,
            "header": h,
            "format": "application/x-mpegURL",
        }

    # ── 加密图片本地代理 ──────────────────────────────────────────
    def localProxy(self, param):
        try:
            if isinstance(param, str):
                if param.strip().startswith("{"):
                    param = json.loads(param)
                else:
                    param = parse_qs(urlparse(param).query) if "?" in param else {}
            if not isinstance(param, dict):
                param = {}
            url = param.get("url", "")
            if isinstance(url, list):
                url = url[0] if url else ""
            url = str(url or "")
            if not url.startswith(("http://", "https://")):
                return [404, "text/plain", b"", {}]
            with self._img_lock:
                hit = self._img_cache.get(url)
            if hit:
                return [200, hit[0], hit[1], {"Access-Control-Allow-Origin": "*"}]
            # AVBox 侧对 /proxy 转发有 ~25s 硬超时, 故单次 9s + 1 次重试 (最坏约 19s) 留足余量
            raw = self._get_bytes(url, referer=self.host + "/", timeout=9)
            if not raw:
                mime, body = self._mime_of(raw)
                if not mime:
                    new_url = self._resign_image(url)
                    if new_url != url:
                        raw = self._get_bytes(new_url, referer=self.host + "/", timeout=9)
            plain = _aes_cbc_decrypt_nopad(raw, _IMG_KEY, _IMG_IV)
            if plain is None:
                # CDN 偶尔直接返回明文图
                mime, body = self._mime_of(raw)
                if not mime:
                    return [404, "text/plain", b"", {}]
            else:
                mime, body = self._mime_of(plain)
                if not mime:
                    return [404, "text/plain", b"", {}]
            if not body:
                return [404, "text/plain", b"", {}]
            with self._img_lock:
                if len(self._img_cache) >= 200:
                    self._img_cache.clear()
                self._img_cache[url] = (mime, body)
            return [200, mime, body, {"Access-Control-Allow-Origin": "*"}]
        except Exception:
            return [404, "text/plain", b"", {}]

    def proxyPic(self, url):
        res = self.localProxy({"url": url})
        return res[2] if res and len(res) >= 3 else b""
