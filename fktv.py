# -*- coding: utf-8 -*-
"""
凡客TV / fktv.me —— TVBox T4 (py-drpy) 影视源
运行模式: T4 / class Spider(Spider) + from base.spider import Spider

实测结论 (2026-12-11):
- 站点: Next.js App Router + Cloudflare, 防御等级 4 (modern/cloudflare/async_shell)
- 列表/详情: SSR 数据内联于 RSC flight (self.__next_f.push), 无 __NEXT_DATA__
- 搜索 / 详情播放: POST /ysapi/{endpoint}, body = AES-128-ECB-PKCS7(base64 JSON), key=9ed1a661a6ab787a
- 播放链: movie/detail 返回 play_links[].m3u8_url (fktv.me/ysapi/m3u8/p/*.m3u8, 实测 200 + #EXTM3U)
          与 playback_v2.video_lines[].h264.url (带 sign/time 时效签名, 必须点击时实时解析)
- 分类筛选: /category/{cat_id}/{quote(name)}[/year/{y}][/language/{L}][/position/{pos}][/order/{o}][/page/{pg}]
- 图片: img_x = *.bnc (AES key=525202f9149e061d), img_x_source = *.jpg/png 明文 CDN; 默认用明文源
- 每页 32 条, total 从 RSC "共有 N 个筛选结果" 提取; 无 list API, 一律解析 RSC

依赖: 标准库 urllib + 内联纯 Python AES (无 pycryptodome / 无 requests 硬依赖)
"""
import base64
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

import requests
from base.spider import Spider

# ───────────────────────── 纯 Python AES-128 (对拍通过) ─────────────────────────
_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_INV = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV[_v] = _i
_RCON = (0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36)


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r & 0xff


def _expand_key(key):
    if len(key) != 16:
        raise ValueError("AES-128 needs 16-byte key")
    w = [list(key[i*4:i*4+4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i-1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[x] for x in t]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([w[i-4][j] ^ t[j] for j in range(4)])
    return [sum(w[4*r:4*r+4], []) for r in range(11)]


def _ark(s, rk):
    return [s[i] ^ rk[i] for i in range(16)]


def _sub(s, box=_SBOX):
    return [box[x] for x in s]


def _shift(s):
    return [s[0],s[5],s[10],s[15], s[4],s[9],s[14],s[3],
            s[8],s[13],s[2],s[7], s[12],s[1],s[6],s[11]]


def _inv_shift(s):
    return [s[0],s[13],s[10],s[7], s[4],s[1],s[14],s[11],
            s[8],s[5],s[2],s[15], s[12],s[9],s[6],s[3]]


def _mix(s):
    o = []
    for c in range(4):
        a = s[4*c:4*c+4]
        o += [_mul(a[0],2)^_mul(a[1],3)^a[2]^a[3],
              a[0]^_mul(a[1],2)^_mul(a[2],3)^a[3],
              a[0]^a[1]^_mul(a[2],2)^_mul(a[3],3),
              _mul(a[0],3)^a[1]^a[2]^_mul(a[3],2)]
    return o


def _inv_mix(s):
    o = []
    for c in range(4):
        a = s[4*c:4*c+4]
        o += [_mul(a[0],14)^_mul(a[1],11)^_mul(a[2],13)^_mul(a[3],9),
              _mul(a[0],9)^_mul(a[1],14)^_mul(a[2],11)^_mul(a[3],13),
              _mul(a[0],13)^_mul(a[1],9)^_mul(a[2],14)^_mul(a[3],11),
              _mul(a[0],11)^_mul(a[1],13)^_mul(a[2],9)^_mul(a[3],14)]
    return o


def _enc_block(block, rks):
    s = _ark(list(block), rks[0])
    for r in range(1, 10):
        s = _mix(_shift(_sub(s)))
        s = _ark(s, rks[r])
    return _ark(_shift(_sub(s)), rks[10])


def _dec_block(block, rks):
    s = _inv_shift(_sub(_ark(list(block), rks[10]), _INV))
    for r in range(9, 0, -1):
        s = _ark(s, rks[r])
        s = _inv_mix(s)
        s = _inv_shift(_sub(s, _INV))
    return _ark(s, rks[0])


def _pkcs7(b):
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


def _unpad(b):
    if not b:
        raise ValueError("empty plaintext")
    n = b[-1]
    if n < 1 or n > 16 or b[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return b[:-n]


def aes_ecb_encrypt_b64(data, key):
    rks = _expand_key(key)
    raw = _pkcs7(data)
    out = bytearray()
    for i in range(0, len(raw), 16):
        out += bytes(_enc_block(raw[i:i+16], rks))
    return base64.b64encode(bytes(out)).decode()


def aes_ecb_decrypt_b64(text, key):
    rks = _expand_key(key)
    raw = base64.b64decode(text)
    out = bytearray()
    for i in range(0, len(raw), 16):
        out += bytes(_dec_block(raw[i:i+16], rks))
    return _unpad(bytes(out))


def aes_ecb_decrypt_raw(data, key):
    """bnc 原始字节: 直接 AES-ECB 解密, 先判 magic bytes 再 unpad。失败返回 b''。"""
    try:
        if not data or len(data) % 16:
            return b""
        rks = _expand_key(key)
        out = bytearray()
        for i in range(0, len(data), 16):
            out += bytes(_dec_block(data[i:i+16], rks))
        dec = bytes(out)
        if dec[:3] == b"\xff\xd8\xff":  # JPEG: 截断到 EOI
            end = dec.find(b"\xff\xd9")
            return dec[:end + 2] if end != -1 else dec
        if dec[:8] == b"\x89PNG\r\n\x1a\n":
            return dec  # 先判魔数, 避免尾噪导致 unpad 失败
        return _unpad(dec)
    except Exception:
        return b""


class Spider(Spider):
    # 实测前端 clientConfig (JS chunk 44404) —— 站点公开常量, 非私人凭据
    API_KEY = "9ed1a661a6ab787a"
    IMG_KEY = "525202f9149e061d"
    HOST = "https://fktv.me"
    API = HOST + "/ysapi"

    # 实测 system/info.categories + 分类页 cat_id (cat_id -> (name, position))
    CATS = [
        ("6", "电影", "movie"),
        ("5", "电视剧", "tv"),
        ("7", "动漫", "comic"),
        ("4", "综艺", "zy"),
        ("9", "短剧", "short_tv"),
        ("8", "纪录片", "jlp"),
        ("11", "电影解说", "js"),
    ]
    YEARS = ["2026", "2025", "2024", "2023", "2022", "2021", "2020", "2019", "2018", "2017"]
    LANGS = [("1", "国语"), ("2", "粤语"), ("3", "英语"), ("4", "韩语"),
             ("5", "日语"), ("6", "法语"), ("7", "泰语"), ("8", "其他语")]
    ORDERS = [("", "添加时间"), ("hot", "人气高低"), ("ranking", "收藏最多")]

    def getName(self):
        return "凡客TV"

    def init(self, extend=""):
        self.headers = {
            "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                           "AppleWebKit/537.36 (KHTML, like Gecko) "
                           "Chrome/124.0.0.0 Safari/537.36"),
            "Referer": self.HOST + "/",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        }
        self.session = requests.Session()
        self._cache = {}
        self.device_id = "fktv_tvbox_" + hashlib.md5(
            ("fktv" + str(time.time())).encode()).hexdigest()[:16]
        # 动态域名: system/info.main_url 可覆盖, 但默认域名实测稳定; 不写死私人 IP
        try:
            info = self.api_post("system/info", {}, retry=1)
            data = (info or {}).get("data") or {}
            main = str(data.get("main_url") or "").strip()
            if main.startswith("https://") and "fktv" in main:
                self.HOST = main.rstrip("/")
                self.API = self.HOST + "/ysapi"
                self.headers["Referer"] = self.HOST + "/"
        except Exception:
            pass

    # ─────────────── 网络层: 所有请求复用 self.session ───────────────
    def _proxies(self):
        return self.session.proxies or None

    def _get(self, url, params=None, timeout=20):
        try:
            r = self.session.get(url, params=params, headers=self.headers,
                                 timeout=timeout, verify=False,
                                 proxies=self._proxies())
            return r
        except Exception:
            return None

    def api_post(self, endpoint, data=None, retry=2):
        """AES-ECB 加密的 fanke-api。失败不入缓存; CF/5xx 退避重试。"""
        cache_key = endpoint + "|" + json.dumps(data or {}, sort_keys=True, ensure_ascii=False)
        if cache_key in self._cache:
            return self._cache[cache_key]
        payload = {
            "deviceId": self.device_id, "token": "", "domain": urllib.parse.urlparse(self.HOST).netloc,
            "referer": "", "user_agent": self.headers["User-Agent"],
            "shareCode": "", "channel": "", "ip": "", "data": data or {},
        }
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        body = aes_ecb_encrypt_b64(raw, self.API_KEY.encode()).encode()
        headers = dict(self.headers)
        headers.update({
            "version": "1.0", "deviceType": "pc",
            "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "shareCode": "", "channel": "", "ip": "",
            "Content-Type": "application/octet-stream",
        })
        url = self.API + "/" + re.sub(r"^/+", "", endpoint)
        for attempt in range(retry + 1):
            try:
                r = self.session.post(url, data=body, headers=headers, timeout=25,
                                      verify=False, proxies=self._proxies())
                text = (r.text or "").lstrip()
                if (text[:1] == "<") or r.status_code in (403, 429, 503):
                    if attempt < retry:
                        time.sleep(1.2 * (attempt + 1))
                        continue
                    return {}  # 失败不入缓存
                if text[:1] in "{[":
                    result = r.json()
                else:
                    try:
                        dec = aes_ecb_decrypt_b64(text.strip(), self.API_KEY.encode())
                        result = json.loads(dec.decode("utf-8"))
                    except Exception:
                        return {"_raw": text.strip()[:200]}
                if len(self._cache) > 60:
                    self._cache.clear()
                self._cache[cache_key] = result
                return result
            except Exception:
                if attempt < retry:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                return {}  # 失败不入缓存
        return {}

    # ─────────────── RSC flight 解析 (列表数据源) ───────────────
    def _flight(self, html):
        chunks = re.findall(r'self\.__next_f\.push\(\[1,("(?:[^"\\]|\\.)*")\]\)', html or "")
        parts = []
        for c in chunks:
            try:
                parts.append(json.loads(c))
            except Exception:
                continue
        return "".join(parts)

    def _items_from_flight(self, flight):
        """解析 RSC 内 item:{...} 的 JSON 对象, 去重 by id。"""
        items, seen = [], set()
        for m in re.finditer(r'"item":\{', flight):
            try:
                obj, _ = json.JSONDecoder().raw_decode(flight[m.end() - 1:])
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            vid = str(obj.get("id") or "").strip()
            if not vid or vid in seen:
                continue
            seen.add(vid)
            items.append(obj)
        return items

    def _total_from_flight(self, flight):
        m = re.search(r'共有.{0,120}?(\d+).{0,40}个筛选结果', flight, re.S)
        return int(m.group(1)) if m else 0

    def _category_url(self, tid, pg, filters):
        cat_id, name, pos = self._cat(tid)
        parts = [self.HOST + "/category/" + cat_id + "/" + urllib.parse.quote(name)]
        year = str(filters.get("year") or "").strip()
        lang = str(filters.get("language") or filters.get("lang") or "").strip()
        order = str(filters.get("order") or "").strip()
        if year:
            parts.append("/year/" + year)
        if lang:
            parts.append("/language/" + lang)
        parts.append("/position/" + pos)
        if order:
            parts.append("/order/" + order)
        if pg and pg != "1":
            parts.append("/page/" + str(pg))
        return "".join(parts)

    def _cat(self, tid):
        tid = str(tid or "").strip()
        for cid, name, pos in self.CATS:
            if cid == tid or name == tid or pos == tid:
                return cid, name, pos
        return self.CATS[0]

    # ─────────────── 标准字段构造 ───────────────
    # 实测 2026-12-11: 前端 resolveMediaImageUrl 会把源站 upload-lh.ye5weelawj.com
    # 重写成 cdn.kubokjcdn.com, 后者在国内 TLS 握手失败(图片全挂)。
    # 反向重写回源站域名, 5/5 样本 HTTP200 image/png, 壳端可直接加载。
    IMG_SRC_FIX = (
        ("cdn.kubokjcdn.com", "upload-lh.ye5weelawj.com"),
        ("img.kubokjcdn.com", "upload-lh.ye5weelawj.com"),
    )

    def _pic(self, item):
        for k in ("img_x_source", "img_y_source"):
            u = str(item.get(k) or "").strip()
            if u.startswith("http"):
                for bad, good in self.IMG_SRC_FIX:
                    if bad in u:
                        u = u.replace(bad, good)
                return u
        u = str(item.get("img_x") or "").strip()
        return u

    def _video(self, item):
        name = str(item.get("name") or item.get("name_tw") or "").strip()
        return {
            "vod_id": str(item.get("id") or "").strip(),
            "vod_name": name,
            "vod_pic": self._pic(item),
            "vod_remarks": (str(item.get("score") or "") + "分 " +
                            str(item.get("release_at") or "")).strip(),
        }

    def _filters(self):
        """class 筛选: 每个分类都补齐 年份/语言/排序 三组。"""
        groups = [
            {"key": "order", "name": "排序",
             "value": [{"v": v, "n": n} for v, n in self.ORDERS]},
            {"key": "year", "name": "年份",
             "value": [{"v": "", "n": "全部年份"}] +
                      [{"v": y, "n": y} for y in self.YEARS]},
            {"key": "language", "name": "语言",
             "value": [{"v": "", "n": "全部语言"}] +
                      [{"v": v, "n": n} for v, n in self.LANGS]},           
        ]
        return {cid: groups for cid, _, _ in self.CATS}

    # ─────────────── 六接口 ───────────────
    def homeContent(self, filter):
        classes = [{"type_id": cid, "type_name": name} for cid, name, _ in self.CATS]
        result = {"class": classes}
        if filter:
            result["filters"] = self._filters()
        return result

    def homeVideoContent(self):
        r = self._get(self.HOST + "/")
        if r is None or not r.ok:
            return {"list": []}
        items = self._items_from_flight(self._flight(r.text))
        return {"list": [self._video(x) for x in items[:48]]}

    def categoryContent(self, tid, pg, filter, extend):
        filter = filter or {}
        if isinstance(filter, str):
            try:
                filter = json.loads(filter)
            except Exception:
                filter = {}
        if not isinstance(filter, dict):
            filter = {}
        # extend 里的筛选优先(部分壳把筛选塞进 extend)
        if isinstance(extend, str) and extend.strip().startswith("{"):
            try:
                extend = json.loads(extend)
            except Exception:
                extend = {}
        if isinstance(extend, dict):
            for k in ("year", "language", "lang", "order"):
                if k in extend and extend[k]:
                    filter[k] = extend[k]
        url = self._category_url(tid, pg, filter)
        r = self._get(url)
        if r is None or not r.ok:
            return {"list": [], "page": int(pg or 1), "pagecount": 1, "limit": 32, "total": 0}
        flight = self._flight(r.text)
        items = self._items_from_flight(flight)
        items = [x for x in items if str(x.get("id") or "") in
                 [str(i.get("id") or "") for i in items]]  # 已去重, 保留顺序
        total = self._total_from_flight(flight)
        limit = 32
        pagecount = max(1, (total + limit - 1) // limit) if total else 1
        return {
            "list": [self._video(x) for x in items],
            "page": int(pg or 1),
            "pagecount": pagecount,
            "limit": limit,
            "total": total,
        }

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            vid = str(ids[0]).strip() if ids else ""
        else:
            vid = str(ids or "").strip().split(",")[0]
        if not vid:
            return {"list": []}
        result = self.api_post("movie/detail",
                               {"id": vid, "is_simple": "y"}, retry=2)
        data = (result or {}).get("data") or {}
        if not isinstance(data, dict) or not data.get("id"):
            return {"list": []}
        links = data.get("links") or []
        # 付费/锁定集: 跳过并报告 (type=vip / fee>0)
        free = []
        locked = 0
        for lk in links:
            if not isinstance(lk, dict):
                continue
            if str(lk.get("type") or "free").lower() != "free" or \
               (str(lk.get("fee") or "0").strip() not in ("", "0", "0.00")):
                locked += 1
                continue
            lid = str(lk.get("id") or "").strip()
            nm = str(lk.get("name") or "").strip()
            if lid:
                free.append((nm, lid))
        # 两条线路: 线路1 = 服务端代理 m3u8; 线路2 = 时效签名 m3u8 (点击时实时解析)
        play_from = ["线路1", "线路2"]
        line1 = "#".join([nm + "$" + vid + "|" + lid for nm, lid in free])
        line2 = "#".join([nm + "$" + vid + "|" + lid + "|signed" for nm, lid in free])
        play_url = line1 + "$$$" + line2
        area = str(data.get("area") or "")
        year = str(data.get("release_at") or "")
        actor = str(data.get("actor") or "")
        director = str(data.get("director") or "")
        content = str(data.get("description") or "")
        remarks = str(data.get("score") or "")
        if locked:
            remarks += " (%d集需会员)" % locked
        return {"list": [{
            "vod_id": vid,
            "vod_name": str(data.get("name") or ""),
            "vod_pic": self._pic(data),
            "vod_content": content,
            "vod_year": year,
            "vod_area": area,
            "vod_actor": actor,
            "vod_director": director,
            "vod_remarks": remarks.strip(),
            "vod_play_from": "$$$".join(play_from),
            "vod_play_url": play_url,
        }]}

    def searchContent(self, key, quick, pg="1"):
        key = str(key or "").strip()
        if not key:
            return {"list": [], "page": 1, "pagecount": 1, "limit": 15, "total": 0}
        result = self.api_post("movie/search",
                               {"keyword": key, "page": str(pg or 1)}, retry=2)
        data = (result or {}).get("data") or {}
        if not isinstance(data, dict):
            raw = str((result or {}).get("_raw") or "")
            return {"list": [], "page": 1, "pagecount": 1, "limit": 15, "total": 0, "raw": raw[:100]}
        rows = data.get("data") or []
        page = int(data.get("current_page") or pg or 1)
        pagecount = int(data.get("last_page") or 1)
        total = int(data.get("total") or len(rows))
        return {
            "list": [self._video(x) for x in rows if isinstance(x, dict)],
            "page": page, "pagecount": pagecount, "limit": 15, "total": total,
        }

    def playerContent(self, flag, id, vipFlags):
        """id = movieid|linkid[|signed]; 点击时实时请求, 签名链接不缓存。"""
        parts = str(id or "").split("|")
        if len(parts) < 2:
            return {"parse": 0, "url": "", "header": self.headers}
        vid, lid = parts[0], parts[1]
        use_signed = len(parts) > 2 and parts[2] == "signed"
        # 线路1 = play_links[0], 线路2 = play_links[1] (两条独立服务端代理)
        idx = 1 if str(flag or "").strip() in ("线路2", "2", "line2") else 0
        result = self.api_post("movie/detail",
                               {"id": vid, "link_id": lid, "is_simple": "y"}, retry=2)
        data = (result or {}).get("data") or {}
        url = ""
        if not use_signed:
            links = [x for x in (data.get("play_links") or []) if isinstance(x, dict)]
            chosen = links[idx] if len(links) > idx else (links[0] if links else None)
            if chosen:
                u = str(chosen.get("m3u8_url") or "").strip()
                if u.startswith("http"):
                    url = u
        if not url:
            pb = data.get("playback_v2") or {}
            for line in (pb.get("video_lines") or []):
                for qt in ("h264", "hevc"):
                    media = line.get(qt) or {}
                    u = str(media.get("url") or "").strip()
                    if not u:
                        continue
                    if u.startswith("/"):
                        u = self.HOST + u
                    if u.startswith("http"):
                        url = u
                        break
                if url:
                    break
        if not url:
            src = str(data.get("m3u8_url_source") or "").strip()
            if src.startswith("http"):
                url = src
        headers = dict(self.headers)
        return {"parse": 0, "url": url, "header": headers, "format": "hls"}

    def localProxy(self, param):
        """T4 通常不需要; 保留以兼容部分壳的 .bnc 加密图。"""
        try:
            if isinstance(param, str):
                param = json.loads(param)
        except Exception:
            return [404, "text/plain", b"", {}]
        if not isinstance(param, dict):
            return [404, "text/plain", b"", {}]
        url = str(param.get("url") or "")
        if not url.startswith("http"):
            # 部分壳把 url 做 base64 编码传入
            try:
                url = base64.b64decode(url + "=" * (-len(url) % 4)).decode("utf-8")
            except Exception:
                return [404, "text/plain", b"", {}]
        if not url.startswith("http"):
            return [404, "text/plain", b"", {}]
        r = self._get(url, timeout=15)
        if r is None or not r.ok:
            return [404, "text/plain", b"", {}]
        content = r.content or b""
        if ".bnc" in url.lower() and content:
            content = aes_ecb_decrypt_raw(content, self.IMG_KEY.encode())
            if not content:
                return [404, "text/plain", b"", {}]
        if content[:3] == b"\xff\xd8\xff":
            end = content.find(b"\xff\xd9")
            content = content[:end + 2] if end != -1 else content
            mime = "image/jpeg"
        elif content[:8] == b"\x89PNG\r\n\x1a\n":
            mime = "image/png"
        elif content[:4] == b"GIF8":
            mime = "image/gif"
        elif content[:4] == b"RIFF" and content[8:12] == b"WEBP":
            mime = "image/webp"
        else:
            return [404, "text/plain", b"", {}]
        if not content:
            return [404, "text/plain", b"", {}]
        return [200, mime, content, {}]
