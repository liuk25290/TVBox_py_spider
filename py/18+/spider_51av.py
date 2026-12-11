# -*- coding: utf-8 -*-
# T4 影视源：51AV（bible.waddepcjh.cc）  v1.1
# v1.1 修复：图片代理契约改为 ?type=img&url=<明文URL>（旧 base64+proxy:// 壳不认）；
#            AES 解密换 T 表实现（196KB 从 12.1s → 0.28s），并加 24 条/8MB 内存缓存。
# 站点形态：服务端渲染 HTML（ThinkPHP 模板），列表卡片 class 含 xqbj-list-item
# 封面：pic.tukqxb.cn 返回 binary/octet-stream 的 AES-128-CBC 密文 → 必须 localProxy 解密
# 播放：HLS + #EXT-X-KEY:METHOD=AES-128，auth_key 有时效 → 点击时实时抓详情页取新 m3u8
import base64
import json
import re
import socket
import time
from urllib.parse import parse_qs, quote, unquote, urlparse

import requests
from base.spider import Spider

_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
_INV = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV[_v] = _i
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = ((a << 1) ^ (0x1B if hi else 0)) & 0xFF
        b >>= 1
    return r


def _build_td():
    """Td 表：把 InvSubBytes + InvMixColumns 合成 4 张 256 项 32 位表（解密加速用）。"""
    td = [[0] * 256 for _ in range(4)]
    for i in range(256):
        s = _INV[i]
        s2 = _gmul(s, 2)
        s4 = _gmul(s2, 2)
        s8 = _gmul(s4, 2)
        e = s8 ^ s4 ^ s2
        b = s8 ^ s2 ^ s
        d = s8 ^ s4 ^ s
        n = s8 ^ s
        td[0][i] = (e << 24) | (n << 16) | (d << 8) | b
        td[1][i] = (b << 24) | (e << 16) | (n << 8) | d
        td[2][i] = (d << 24) | (b << 16) | (e << 8) | n
        td[3][i] = (n << 24) | (d << 16) | (b << 8) | e
    return td


_TD0, _TD1, _TD2, _TD3 = _build_td()

# 有 pycryptodome 时优先走 C 实现（毫秒级）；没有则用下面的 T 表纯 Python 实现
try:
    from Crypto.Cipher import AES as _AESMOD
except Exception:
    _AESMOD = None


def _keys(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i * 4:i * 4 + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[x] for x in t]
            t[0] ^= _RCON[i // nk]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[x] for x in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    rks = []
    for r in range(nr + 1):
        for i in range(4):
            rks.append(int.from_bytes(bytes(w[4 * r + i]), "big"))
    return rks, nr


def _imc_word(v):
    """中间轮密钥必须做一次 InvMixColumns（T 表解密的等价变换）。"""
    a0 = (v >> 24) & 0xFF
    a1 = (v >> 16) & 0xFF
    a2 = (v >> 8) & 0xFF
    a3 = v & 0xFF
    b0 = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
    b1 = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
    b2 = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
    b3 = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3


def _dec_keys(key):
    rks, nr = _keys(key)
    for r in range(1, nr):
        for i in range(4):
            rks[4 * r + i] = _imc_word(rks[4 * r + i])
    return rks, nr


def _dec_word(s0, s1, s2, s3, rk):
    t0 = (_TD0[s0 >> 24] ^ _TD1[(s3 >> 16) & 0xFF] ^ _TD2[(s2 >> 8) & 0xFF]
          ^ _TD3[s1 & 0xFF] ^ rk[0])
    t1 = (_TD0[s1 >> 24] ^ _TD1[(s0 >> 16) & 0xFF] ^ _TD2[(s3 >> 8) & 0xFF]
          ^ _TD3[s2 & 0xFF] ^ rk[1])
    t2 = (_TD0[s2 >> 24] ^ _TD1[(s1 >> 16) & 0xFF] ^ _TD2[(s0 >> 8) & 0xFF]
          ^ _TD3[s3 & 0xFF] ^ rk[2])
    t3 = (_TD0[s3 >> 24] ^ _TD1[(s2 >> 16) & 0xFF] ^ _TD2[(s1 >> 8) & 0xFF]
          ^ _TD3[s0 & 0xFF] ^ rk[3])
    return (t0 & 0xFFFFFFFF, t1 & 0xFFFFFFFF, t2 & 0xFFFFFFFF, t3 & 0xFFFFFFFF)


def _dec_block(block, rks, nr):
    base = 4 * nr
    s0 = int.from_bytes(block[0:4], "big") ^ rks[base]
    s1 = int.from_bytes(block[4:8], "big") ^ rks[base + 1]
    s2 = int.from_bytes(block[8:12], "big") ^ rks[base + 2]
    s3 = int.from_bytes(block[12:16], "big") ^ rks[base + 3]
    for r in range(nr - 1, 0, -1):
        s0, s1, s2, s3 = _dec_word(s0, s1, s2, s3, rks[4 * r:4 * r + 4])
    b0 = ((_INV[s0 >> 24] << 24) | (_INV[(s3 >> 16) & 0xFF] << 16)
          | (_INV[(s2 >> 8) & 0xFF] << 8) | _INV[s1 & 0xFF])
    b1 = ((_INV[s1 >> 24] << 24) | (_INV[(s0 >> 16) & 0xFF] << 16)
          | (_INV[(s3 >> 8) & 0xFF] << 8) | _INV[s2 & 0xFF])
    b2 = ((_INV[s2 >> 24] << 24) | (_INV[(s1 >> 16) & 0xFF] << 16)
          | (_INV[(s0 >> 8) & 0xFF] << 8) | _INV[s3 & 0xFF])
    b3 = ((_INV[s3 >> 24] << 24) | (_INV[(s2 >> 16) & 0xFF] << 16)
          | (_INV[(s1 >> 8) & 0xFF] << 8) | _INV[s0 & 0xFF])
    return ((b0 ^ rks[0]) & 0xFFFFFFFF).to_bytes(4, "big") \
        + ((b1 ^ rks[1]) & 0xFFFFFFFF).to_bytes(4, "big") \
        + ((b2 ^ rks[2]) & 0xFFFFFFFF).to_bytes(4, "big") \
        + ((b3 ^ rks[3]) & 0xFFFFFFFF).to_bytes(4, "big")


def aes_cbc_dec(data, key, iv):
    """AES-CBC 解密 + PKCS7 去填充；失败返回 b''（绝不返回密文/半截块）。

    性能：196KB 封面 desktop 0.31s（T 表）/ 毫秒级（pycryptodome）；
    旧版逐字节乘法实现需 12s，正是「图片加载不出来」的根因之一。
    """
    if not data or len(key) not in (16, 24, 32) or len(iv) != 16:
        return b""
    if len(data) % 16:
        data = data[:len(data) - len(data) % 16]
    if not data:
        return b""
    if _AESMOD is not None:
        try:
            out = _AESMOD.new(key, _AESMOD.MODE_CBC, iv).decrypt(data)
        except Exception:
            out = b""
        if len(out) != len(data):
            out = b""
    else:
        out = b""
    if not out:
        rks, nr = _dec_keys(key)
        prev = int.from_bytes(iv, "big")
        buf = bytearray()
        for i in range(0, len(data), 16):
            c = data[i:i + 16]
            p = int.from_bytes(_dec_block(c, rks, nr), "big") ^ prev
            buf += p.to_bytes(16, "big")
            prev = int.from_bytes(c, "big")
        out = bytes(buf)
    n = out[-1] if out else 0
    if 1 <= n <= 16 and out.endswith(bytes([n]) * n):
        out = out[:-n]
    return out

def b64d(s):
    s = str(s or "").strip()
    if not s:
        return ""
    try:
        pad = "=" * (-len(s) % 4)
        return base64.b64decode(s + pad).decode("utf-8")
    except Exception:
        return ""


def sniff(body):
    if body[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if body[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if body[:3] == b"GIF":
        return "image/gif"
    if body[:4] == b"RIFF" and body[8:12] == b"WEBP":
        return "image/webp"
    return ""


class Spider(Spider):
    """列表/详情/搜索全部为 HTML；封面密文走 localProxy；播放 HLS 直链（parse:0）。"""

    HOST = "https://bible.waddepcjh.cc"
    UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
    # 分类：tid 即"带尾斜杠的列表根路径"，翻页规则统一为 {tid}{pg}/
    CATS = [
        ("/tags/3361/all/", "无码影片"),
        ("/tags/3131/all/", "日本素人"),
        ("/theme/detail/3/all/", "中文字幕"),
        ("/theme/detail/20/all/", "国产主播"),
        ("/theme/detail/19/all/", "国产探花"),
        ("/theme/detail/18/all/", "国产精品"),
        ("/theme/detail/21/all/", "AI精品"),
        ("/theme/detail/17/all/", "成人动漫"),
        ("/theme/detail/14/all/", "家庭伦理"),
        ("/recent/release/", "最近更新"),
    ]
    # 页面 __APP_RUNTIME_CONFIG__.crypto 中的 media_key/media_iv（ASCII 码 "_" 拼接解码后）
    MEDIA_KEY = b"f5d965df75336270"
    MEDIA_IV = b"97b60394abc2fbe1"

    def getName(self):
        return "51AV"

    def init(self, extend=""):
        ext = {}
        if isinstance(extend, dict):
            ext = extend
        elif isinstance(extend, str) and extend.strip().startswith("{"):
            try:
                ext = json.loads(extend)
            except Exception:
                ext = {}
        host = str(ext.get("host") or self.HOST).strip().rstrip("/")
        if not host.startswith("http"):
            host = "https://" + host
        self.host = host
        self.session = requests.Session()
        self.proxies = self._proxy(ext)
        self.headers = {
            "User-Agent": ext.get("ua") or self.UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Referer": self.host + "/",
        }
        # 图片本地代理端口：影视仓/OK影视/FongMi 通用 9978；壳提供 getProxyPort 时优先
        try:
            self.proxy_port = str(self.getProxyPort())
        except Exception:
            self.proxy_port = str(ext.get("proxy_port") or "9978")
        self._home_ts = 0.0
        self._home_html = ""
        # slug -> 原始封面 URL：详情页播放器配置 "pic": null，没有自带海报，
        # 打开详情时直接复用列表页缓存（不额外发请求）
        self._pic_cache = {}
        # 解密后的图片小缓存（同一封面常被列表/详情重复请求），上限 8MB / 24 条
        self._img_cache = {}
        self._img_order = []

    def _proxy(self, ext):
        """extend.proxy 优先，其次探测本机常见代理端口；禁止写死私人地址。"""
        p = ext.get("proxy")
        if isinstance(p, str) and p.strip():
            u = p.strip()
            if "://" not in u:
                u = "http://" + u
            return {"http": u, "https": u}
        for port in (7890, 7891, 1080, 10809, 20171):
            try:
                s = socket.socket()
                s.settimeout(0.05)
                s.connect(("127.0.0.1", port))
                s.close()
                u = "http://127.0.0.1:%d" % port
                return {"http": u, "https": u}
            except Exception:
                continue
        return {}

    def _get(self, url, referer=None, retry=3, stream=False):
        hd = dict(self.headers)
        if referer:
            hd["Referer"] = referer
        for i in range(retry):
            try:
                r = self.session.get(url, headers=hd, timeout=20, verify=False,
                                     stream=stream, proxies=self.proxies or None)
                if r.status_code == 200:
                    return r
            except Exception:
                pass
            time.sleep(0.6 * (i + 1))
        return None

    def _text(self, url, referer=None):
        r = self._get(url, referer)
        if r is None:
            return ""
        try:
            return r.text or ""
        except Exception:
            return ""

    def _clean(self, s):
        s = re.sub(r"<[^>]+>", " ", s or "")
        s = (s.replace("&quot;", '"').replace("&#39;", "'").replace("&apos;", "'")
             .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
             .replace("&nbsp;", " "))
        return re.sub(r"\s+", " ", s).strip()

    def _pic(self, url):
        """封面是 AES 密文，必须走本地代理解密。

        契约（按壳实测）：http://127.0.0.1:<port>/proxy?type=img&url=<quote(明文URL)>
        —— 早期用 proxy://do=img + base64，壳不认，导致整站图片空白。
        """
        u = (url or "").strip()
        if u.startswith("//"):
            u = "https:" + u
        if not u.startswith("http"):
            return ""
        q = quote(u, safe="")
        try:
            base = self.getProxyUrl()
        except Exception:
            base = ""
        if isinstance(base, str) and base.startswith("http"):
            sep = "&" if "?" in base else "?"
            return "%s%stype=img&url=%s" % (base, sep, q)
        return "http://127.0.0.1:%s/proxy?type=img&url=%s" % (self.proxy_port, q)

    def _cards(self, html, limit=0):
        out, seen = [], set()
        for m in re.finditer(r"<a\s([^>]*)>(.*?)</a>", html or "", re.S):
            attrs, inner = m.group(1), m.group(2)
            if "xqbj-list-item" not in attrs or "xqbj-list-item--ad" in attrs:
                continue
            hm = re.search(r'href="([^"]+)"', attrs)
            if not hm:
                continue
            href = hm.group(1).strip()
            if "/videos/" not in href or href in seen:
                continue
            seen.add(href)
            tm = re.search(r"<p[^>]*xqbj-list-item-title[^>]*>(.*?)</p>", inner, re.S)
            name = self._clean(tm.group(1)) if tm else ""
            if not name:
                am = re.search(r'alt="([^"]*)"', inner)
                name = self._clean(am.group(1)) if am else ""
            if not name:
                continue
            pic = ""
            for pat in (r'z-image-loader-url="([^"]+)"',
                        r'x-image-loader-url="([^"]+)"',
                        r'data-original="([^"]+)"',
                        r'src="(https?://[^"]+)"'):
                pm = re.search(pat, inner)
                if pm:
                    pic = pm.group(1)
                    break
            remark = ""
            bm = re.search(r"xqbj-list-item-video-wuma[^>]*>(.*?)</", inner, re.S)
            if bm:
                remark = self._clean(bm.group(1))
            if pic:
                if len(self._pic_cache) > 800:
                    self._pic_cache.clear()
                self._pic_cache[href] = pic
            out.append({
                "vod_id": href,
                "vod_name": name,
                "vod_pic": self._pic(pic),
                "vod_remarks": remark,
            })
            if limit and len(out) >= limit:
                break
        return out

    def _pager(self, html):
        m = re.search(r'data-max-page="(\d+)"', html or "")
        try:
            return int(m.group(1)) if m else 0
        except Exception:
            return 0

    def _home(self):
        now = time.time()
        if self._home_html and now - self._home_ts < 300:
            return self._home_html
        html = self._text(self.host + "/")
        if html and "xqbj-list-item" in html:
            self._home_html = html
            self._home_ts = now
        return html or self._home_html

    def homeContent(self, filter):
        html = self._home()
        classes = [{"type_id": t, "type_name": n} for t, n in self.CATS]
        return {"class": classes, "filters": {}, "list": self._cards(html, 60)}

    def homeVideoContent(self):
        return {"list": self._cards(self._home(), 60)}

    def categoryContent(self, tid, pg, filter, extend):
        tid = str(tid or "").strip()
        if not tid.startswith("/"):
            tid = self.CATS[0][0]
        if not tid.endswith("/"):
            tid += "/"
        try:
            pg = int(str(pg).strip())
        except Exception:
            pg = 1
        if pg < 1:
            pg = 1
        url = "%s%s%d/" % (self.host, tid, pg)
        html = self._text(url)
        if not html and pg == 1:
            html = self._text("%s%s" % (self.host, tid))
        vids = self._cards(html)
        total = self._pager(html)
        return {
            "page": pg,
            "pagecount": total if total >= pg else (pg + 1 if vids else pg),
            "limit": len(vids) if vids else 60,
            "total": total if total else len(vids),
            "list": vids,
        }

    def _ld(self, html):
        m = re.search(r'<script type="application/ld\+json">(.*?)</script>', html or "", re.S)
        if not m:
            return {}
        try:
            data = json.loads(m.group(1))
        except Exception:
            return {}
        graph = data.get("@graph") if isinstance(data, dict) else None
        for g in (graph or []):
            if isinstance(g, dict) and g.get("@type") == "VideoObject":
                return g
        return {}

    def _dur(self, iso):
        m = re.match(r"PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?", iso or "")
        if not m:
            return ""
        h, mi, se = [int(x) if x else 0 for x in m.groups()]
        if h:
            return "%d:%02d:%02d" % (h, mi, se)
        return "%02d:%02d" % (mi, se)

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            id_list = [str(i).strip() for i in ids if str(i).strip()]
        else:
            id_list = [i.strip() for i in str(ids or "").split(",") if i.strip()]
        out = []
        for raw in id_list[:3]:
            path = raw if raw.startswith("/") else "/videos/" + raw.strip("/") + "/"
            html = self._text(self.host + path)
            if not html:
                continue
            tm = re.search(r'<h1[^>]*class="[^"]*detail-text[^"]*"[^>]*>(.*?)</h1>', html, re.S)
            name = self._clean(tm.group(1)) if tm else ""
            ld = self._ld(html)
            if not name:
                name = str(ld.get("name") or "").strip()
            if not name:
                continue
            content = str(ld.get("description") or "").strip()
            year = str(ld.get("uploadDate") or "")[:4]
            remark = self._dur(str(ld.get("duration") or ""))
            cm = re.search(r'info-label">\s*番号:\s*</span>\s*<span[^>]*>([^<]+)</span>', html)
            code = self._clean(cm.group(1)) if cm else ""
            tags = [self._clean(t) for t in
                    re.findall(r'<a[^>]*class="[^"]*tag-item[^"]*"[^>]*>(.*?)</a>', html, re.S)]
            tags = [t for t in dict.fromkeys(tags) if t]
            if code and remark:
                remark = "%s · %s" % (code, remark)
            elif code:
                remark = code
            out.append({
                "vod_id": path,
                "vod_name": name,
                "vod_pic": self._pic(self._pic_cache.get(path, "")),
                "vod_year": year,
                "vod_area": "",
                "vod_remarks": remark,
                "vod_actor": "",
                "vod_director": "",
                "vod_content": content,
                "vod_play_from": "51AV",
                "vod_play_url": "正片$" + path,
                "vod_tag": "",
                "vod_class": ",".join(tags),
            })
        return {"list": out}

    def searchContent(self, key, quick, pg):
        kw = quote(str(key or "").strip().replace("/", " "), safe="")
        if not kw:
            return {"page": 1, "pagecount": 0, "limit": 0, "total": 0, "list": []}
        try:
            pg = int(str(pg).strip())
        except Exception:
            pg = 1
        if pg < 1:
            pg = 1
        html = self._text("%s/search/%s/release/all/%d/" % (self.host, kw, pg))
        if not html and pg == 1:
            html = self._text("%s/search/%s/" % (self.host, kw))
        vids = self._cards(html)
        total = self._pager(html)
        return {
            "page": pg,
            "pagecount": total if total >= pg else (pg + 1 if vids else pg),
            "limit": len(vids) if vids else 60,
            "total": total if total else len(vids),
            "list": vids,
        }

    def _first_m3u8(self, html):
        for u in re.findall(r"https?://[^\"'\s<>\\]+?\.m3u8[^\"'\s<>\\]*", html or ""):
            if u.startswith("http"):
                return u
        return ""

    def _probe_media(self, url):
        """媒体门禁：m3u8 必须含 #EXTM3U；其他必须 video/ 或 ftyp。"""
        if not str(url or "").startswith("http"):
            return ""
        try:
            r = self.session.get(url, headers=self.headers, timeout=15, verify=False,
                                 stream=True, proxies=self.proxies or None)
            if not r.ok:
                return ""
            data = next(r.iter_content(4096), b"")
            ctype = (r.headers.get("Content-Type") or "").lower()
            if re.search(r"\.m3u8(?:$|[?#])", urlparse(r.url).path, re.I) or "mpegurl" in ctype:
                return r.url if b"#EXTM3U" in data else ""
            if "video/" in ctype or data[4:12].find(b"ftyp") >= 0:
                return r.url
        except Exception:
            return ""
        return ""

    def playerContent(self, flag, id, vipFlags):
        raw = str(id or "").strip()
        url = raw if raw.startswith("http") else ""
        if not url:
            path = raw if raw.startswith("/") else "/videos/" + raw.strip("/") + "/"
            url = self._first_m3u8(self._text(self.host + path))
        media = self._probe_media(url)
        if media:
            return {"parse": 0, "jx": 0, "url": media,
                    "header": dict(self.headers), "format": "application/x-mpegURL"}
        return {"parse": 1, "jx": 0, "url": url, "header": dict(self.headers)}

    def _param(self, param):
        """壳可能传 dict / JSON 字符串 / "type=img&url=..." / 带 ? 的完整 URL。"""
        if isinstance(param, dict):
            return param
        s = str(param or "")
        if s.strip().startswith("{"):
            try:
                d = json.loads(s)
                return d if isinstance(d, dict) else {}
            except Exception:
                return {}
        qs = urlparse(s).query if "?" in s else s
        try:
            d = parse_qs(qs, keep_blank_values=True)
        except Exception:
            return {}
        return {k: (v[0] if isinstance(v, list) and v else v) for k, v in d.items()}

    def localProxy(self, param):
        p = self._param(param)
        if not p:
            return [404, "text/plain", b"", {}]
        kind = str(p.get("type") or p.get("do") or "img").lower()
        if kind not in ("img", "image", "pic"):
            return [404, "text/plain", b"", {}]
        url = p.get("url") or p.get("u") or ""
        if isinstance(url, list):
            url = url[0] if url else ""
        url = unquote(str(url or ""))
        hit = self._img_cache.get(url)
        if hit:
            return [200, sniff(hit), hit, {"Access-Control-Allow-Origin": "*",
                                           "Cache-Control": "max-age=86400"}]
        if not url.startswith("http"):
            legacy = b64d(url)          # 兼容旧版 base64 参数
            if legacy.startswith("http"):
                url = legacy
        if not url.startswith("http"):
            return [404, "text/plain", b"", {}]
        r = self._get(url, referer=self.host + "/")
        if r is None:
            return [404, "text/plain", b"", {}]
        raw = r.content or b""
        if not raw:
            return [404, "text/plain", b"", {}]
        body = b""
        cands = [raw]
        try:
            alt = base64.b64decode(raw + b"===", validate=False)
            if alt:
                cands.append(alt)
        except Exception:
            pass
        for cand in cands:
            dec = aes_cbc_dec(cand, self.MEDIA_KEY, self.MEDIA_IV)
            if dec and sniff(dec):
                body = dec
                break
        if not body and sniff(raw):     # CDN 偶尔直接给明文图
            body = raw
        if not body:
            return [404, "text/plain", b"", {}]
        mime = sniff(body)
        if mime == "image/jpeg":
            end = body.find(b"\xff\xd9")
            if end > 0:
                body = body[:end + 2]
        if len(self._img_order) >= 24 or sum(len(x) for x in self._img_cache.values()) > 8 * 1024 * 1024:
            while self._img_order and (len(self._img_order) >= 24
                                       or sum(len(x) for x in self._img_cache.values()) > 8 * 1024 * 1024):
                old = self._img_order.pop(0)
                self._img_cache.pop(old, None)
        self._img_cache[url] = body
        self._img_order.append(url)
        return [200, mime, body, {"Access-Control-Allow-Origin": "*",
                                  "Cache-Control": "max-age=86400"}]

    def proxyPic(self, url):
        res = self.localProxy({"type": "img", "url": url})
        return res[2] if res and len(res) >= 3 else b""

    def isVideoFormat(self, url):
        return bool(re.search(r"\.(?:m3u8|mp4)(?:$|[?#])", str(url or ""), re.I))
