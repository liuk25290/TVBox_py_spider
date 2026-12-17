# -*- coding: utf-8 -*-
"""热播（TVBox 站点 key: 热播 / 原 Java 类 csp_AppTTGuard -> AppTT）客户端裸类 Python 源。

协议还原自 fty 系列 spider jar（AppTT.smali + ftyguard_v8.so）：

- 基址：config 里的 ext 经 Base64 -> RC4(key="fantaiying921") -> UTF-8 -> 每字符减 2
  得到 ``http://v.rbotv.cn``（key 由 assets/ftyguard_v8.so 偏移 0x19198 的 13 字节异或 0x15 得到）。
- 鉴权：``sign = md5(签名盐 + 秒级时间戳)``，与 ``timestamp`` 一起作为 multipart/form-data 字段 POST。
- 签名盐与 UA 在 AppTT 中由 short[] 数组异或解密得到，属于协议常量，非用户凭据。
- 五个接口均为 POST multipart：
    /v3/type/top_type     首页分类
    /v3/type/tj_vod       推荐（data.type_vod[].vod[]）
    /v3/home/type_search  分类列表（参数 type_id / limit / page）
    /v3/home/vod_details  详情（参数 vod_id）
    /v3/home/search       搜索（参数 keyword，服务端单页返回）
- 播放：详情中每条线路带 parse_urls（解析网关前缀），播放时 ``GET 前缀 + 播放 id``
  返回 JSON，取 ``url``（可能是 nby/adv 代理 m3u8），再用 ``_probe_media`` 校验 #EXTM3U / 视频流。
"""

import base64
import hashlib
import html
import json
import re
import time
from urllib.parse import urlparse

try:
    import requests
except Exception:  # pragma: no cover - 宿主未安装时不影响基类导入
    requests = None

# FongMi(Chaquopy) 的 runtime.loader 与 AVBox(pyramid) 的 app.loadFromDisk 都以
# `base.spider.Spider` 作为宿主基类；FongMi 还会校验 issubclass(Spider, base.spider.Spider)，
# 不继承会直接抛 TypeError: Python source must export a Spider subclass。
from base.spider import Spider


class Spider(Spider):
    _API_DEFAULT = "http://v.rbotv.cn"
    _SIGN_SALT = "7gp0bnd2sr85ydii2j32pcypscoc4w6c7g5spl"
    _UA = "okhttp-okgo/jeasonlzy"
    _EXT_RC4_KEY = b"fantaiying921"
    _PAGE_LIMIT = 12

    _PATH_HOME = "/v3/type/top_type"
    _PATH_RECOMMEND = "/v3/type/tj_vod"
    _PATH_CATEGORY = "/v3/home/type_search"
    _PATH_DETAIL = "/v3/home/vod_details"
    _PATH_SEARCH = "/v3/home/search"

    _MEDIA_RE = re.compile(r"\.(?:m3u8|mp4|flv|mkv)(?:[?#]|$)", re.I)
    _PLACEHOLDER_PIC = re.compile(
        r"(?:^|[/_.=-])(?:loading|blank|logo|icon|avatar|banner|ad|sample|trailer)"
        r"\.(?:png|jpe?g|gif|webp|svg)(?:[?#]|$)", re.I)

    def __init__(self):
        try:
            super().__init__()
        except Exception:
            pass
        self._host = self._API_DEFAULT
        self._headers = {
            "User-Agent": self._UA,
            "Accept": "application/json,*/*",
            "Accept-Language": "zh-CN,zh;q=0.9",
        }
        self._proxies = {}
        self._session = None
        self._parse_map = {}

    # ── 宿主接口 ────────────────────────────────────────────────
    def getDependence(self):
        # FongMi 的 Runtime.prepare / AVBox 的 op_start 会把这里的每一项当作
        # “相对源地址的 .py 依赖文件”去下载，requests 由宿主运行时自带，必须返回空。
        return []

    def getName(self):
        return "热播"

    def init(self, extend=""):
        self._init_session()
        host = self._API_DEFAULT
        if isinstance(extend, dict):
            host = self._host_from_extend(extend, host)
        elif isinstance(extend, str):
            raw = extend.strip()
            if raw.startswith("{"):
                try:
                    obj = json.loads(raw)
                except Exception:
                    obj = None
                if isinstance(obj, dict):
                    host = self._host_from_extend(obj, host)
                    raw = ""
            if raw.startswith("http://") or raw.startswith("https://"):
                host = raw.strip().rstrip("/")
            elif raw and len(raw) <= 512 and re.match(r"^[A-Za-z0-9+/=]+$", raw):
                decoded = self._decode_ext(raw)
                if decoded:
                    host = decoded
        self._host = (host or self._API_DEFAULT).rstrip("/")

    def homeContent(self, filter=False):
        result = []
        seen = set()
        data = self._post(self._PATH_HOME, {})
        rows = data.get("list")
        if isinstance(rows, list):
            for row in rows:
                try:
                    if not isinstance(row, dict):
                        continue
                    tid = self._text(row.get("type_id"))
                    tname = self._text(row.get("type_name"))
                    if not tid or not tname or tid in seen:
                        continue
                    seen.add(tid)
                    result.append({"type_id": tid, "type_name": tname})
                except Exception:
                    continue
        return {"class": result, "filters": {}}

    def homeVideoContent(self):
        items = []
        seen = set()
        data = self._post(self._PATH_RECOMMEND, {})
        groups = data.get("type_vod")
        if isinstance(groups, list):
            for group in groups:
                try:
                    if not isinstance(group, dict):
                        continue
                    for row in (group.get("vod") or []):
                        card = self._safe_card(row)
                        if card and card["vod_id"] not in seen:
                            seen.add(card["vod_id"])
                            items.append(card)
                except Exception:
                    continue
        if not items:
            for key in ("cai", "loop"):
                rows = data.get(key)
                if not isinstance(rows, list):
                    continue
                for row in rows:
                    card = self._safe_card(row)
                    if card and card["vod_id"] not in seen:
                        seen.add(card["vod_id"])
                        items.append(card)
        return {"list": items}

    def categoryContent(self, tid, pg=1, filter=False, extend=None):
        tid = self._text(tid)
        try:
            page = int(str(pg).strip())
        except Exception:
            page = 1
        if page < 1:
            page = 1
        if not tid:
            return self._paged(page, 1, 0, 0, [])
        data = self._post(self._PATH_CATEGORY, {
            "type_id": tid,
            "limit": self._PAGE_LIMIT,
            "page": page,
        })
        items = self._cards(data.get("list"))
        # 接口不返回 page/count 字段：满页时探测下一页是否仍有数据，实测推算 pagecount
        if len(items) >= self._PAGE_LIMIT:
            nxt = self._post(self._PATH_CATEGORY, {
                "type_id": tid,
                "limit": self._PAGE_LIMIT,
                "page": page + 1,
            })
            pagecount = page + 1 if self._cards(nxt.get("list")) else page
        else:
            pagecount = page
        if pagecount < page:
            pagecount = page
        total = pagecount * self._PAGE_LIMIT
        return self._paged(page, pagecount, self._PAGE_LIMIT, total, items)

    def detailContent(self, ids=None):
        vids = self._ids(ids)
        if not vids:
            return {"list": []}
        vid = vids[0]
        if not re.match(r"^\d{1,20}$", vid):
            return {"list": []}
        data = self._post(self._PATH_DETAIL, {"vod_id": vid})
        if not data:
            return {"list": []}

        content = self._clean_content(data.get("vod_content") or data.get("vod_blurb") or "")
        from_names = []
        url_groups = []
        parse_map = {}
        used = set()
        play_list = data.get("vod_play_list")
        if not isinstance(play_list, list):
            play_list = []

        for idx, line in enumerate(play_list):
            try:
                if not isinstance(line, dict):
                    continue
                raw_urls = line.get("urls")
                if not isinstance(raw_urls, list):
                    continue
                episodes = []
                for ep_idx, ep in enumerate(raw_urls):
                    if not isinstance(ep, dict):
                        continue
                    play_id = self._text(ep.get("url"))
                    if not play_id:
                        continue
                    ep_name = self._text(ep.get("name")) or ("第%d集" % (ep_idx + 1))
                    ep_name = re.sub(r"[$#]", " ", ep_name).strip() or ("第%d集" % (ep_idx + 1))
                    episodes.append(ep_name + "$" + play_id)
                if not episodes:
                    continue

                flag = self._text(line.get("flag")) or self._text(line.get("name")) or ("线路%d" % (idx + 1))
                flag = re.sub(r"[$#]", " ", flag).strip() or ("线路%d" % (idx + 1))
                base_flag = flag
                suffix = 2
                while flag in used:
                    flag = "%s_%d" % (base_flag, suffix)
                    suffix += 1
                used.add(flag)

                parser = ""
                parse_urls = line.get("parse_urls")
                if isinstance(parse_urls, list):
                    for p in parse_urls:
                        p = self._text(p)
                        if p and p != "null" and re.match(r"^https?://[^\s]+$", p):
                            parser = p
                            break
                if parser:
                    parse_map[flag] = parser

                from_names.append(flag)
                url_groups.append("#".join(episodes))
            except Exception:
                continue

        self._parse_map = parse_map
        item = {
            "vod_id": self._text(data.get("vod_id")) or vid,
            "vod_name": self._text(data.get("vod_name")) or vid,
            "vod_pic": self._pic(data.get("vod_pic")) or self._pic(data.get("vod_pic_thumb")),
            "vod_year": self._text(data.get("vod_year")),
            "vod_area": self._text(data.get("vod_area")),
            "vod_remarks": self._text(data.get("vod_remarks")),
            "vod_actor": self._text(data.get("vod_actor")),
            "vod_director": self._text(data.get("vod_director")),
            "vod_content": content,
            "vod_play_from": "$$$".join(from_names),
            "vod_play_url": "$$$".join(url_groups),
        }
        return {"list": [item]}

    def searchContent(self, key, quick=False, pg="1"):
        kw = self._text(key)
        if not kw:
            return self._paged(1, 1, 0, 0, [])
        data = self._post(self._PATH_SEARCH, {"keyword": kw})
        items = self._cards(data.get("list"))
        total = len(items)
        limit = total if total > 0 else 1
        pagecount = (total + limit - 1) // limit if total > 0 else 1
        return self._paged(1, pagecount, limit, total, items)

    def playerContent(self, flag, id, vipFlags=None):
        raw = self._text(id)
        if isinstance(id, (list, tuple)):
            raw = self._text(id[0]) if id else ""
        if not raw:
            return {"parse": 1, "jx": 0, "playUrl": "", "url": "", "header": {"User-Agent": self._UA}}
        flag_name = self._text(flag)
        parser = self._parse_map.get(flag_name, "")
        ua = self._UA
        target = ""
        declared_hls = False

        if parser:
            obj = self._get_json(parser + raw, self._UA)
            if obj:
                payload = obj.get("data") if isinstance(obj.get("data"), dict) else obj
                candidate = self._text(payload.get("url")) if isinstance(payload, dict) else ""
                if not candidate:
                    candidate = self._text(obj.get("url"))
                ua_val = self._text(payload.get("UA")) if isinstance(payload, dict) else ""
                if ua_val:
                    ua = ua_val
                if candidate and candidate != "null" and re.match(r"^https?://", candidate):
                    target = candidate
                decl = self._text(obj.get("type"))
                if not decl and isinstance(payload, dict):
                    decl = self._text(payload.get("type"))
                # 解析网关明确声明 type=hls 且给出 .m3u8 地址时记为已声明的 hls 直链
                if decl.lower() in ("hls", "m3u8", "mpegurl") and re.search(r"\.m3u8(?:[?#]|$)", target, re.I):
                    declared_hls = True

        if not target:
            if re.match(r"^https?://", raw):
                target = raw
            else:
                return {"parse": 1, "jx": 0, "playUrl": "", "url": raw, "header": {"User-Agent": ua}}

        header = {"User-Agent": ua, "Accept": "*/*"}
        kind = self._probe_media(target, ua, 3 if declared_hls else 5)
        if not kind and declared_hls:
            # 本机无法直连外链 CDN 时，以站点解析网关的 type=hls 声明作为直链依据
            kind = "hls"
        if kind:
            out = {"parse": 0, "jx": 0, "playUrl": "", "url": target, "header": header}
            if kind == "hls":
                out["format"] = "application/x-mpegURL"
            return out
        return {"parse": 1, "jx": 0, "playUrl": "", "url": target, "header": header}

    # ── 宿主附加接口 ────────────────────────────────────────────
    def liveContent(self, url):
        return ""

    def proxy(self, params=None):
        # FongMi 的 app.proxy 走 proxy(params)；AVBox 的 app.localProxy 走 localProxy(param)
        return self.localProxy(params)

    def localProxy(self, param=None):
        if isinstance(param, str):
            try:
                param = json.loads(param)
            except Exception:
                param = {}
        if not isinstance(param, dict):
            param = {}
        url = self._text(param.get("url"))
        if not re.match(r"^https?://", url):
            return [404, "text/plain", b"Not Found", {}]
        self._init_session()
        if self._session is None:
            return [503, "text/plain", b"Service Unavailable", {}]
        try:
            r = self._session.get(url, headers={"User-Agent": self._UA, "Accept": "*/*"},
                                  timeout=(6, 15), verify=False, proxies=self._proxies or None)
            body = r.content or b""
            if r.status_code != 200 or not body:
                return [404, "text/plain", b"Not Found", {}]
            mime = (r.headers.get("Content-Type") or "application/octet-stream").split(";")[0].strip()
            return [200, mime, body, {"User-Agent": self._UA}]
        except Exception:
            return [502, "text/plain", b"Bad Gateway", {}]

    def manualVideoCheck(self):
        return False

    def isVideoFormat(self, url):
        text = self._text(url).lower()
        return bool(self._MEDIA_RE.search(text) or ".m3u8" in text or "getm3u8" in text)

    def action(self, action=""):
        return {}

    def destroy(self):
        try:
            if self._session is not None:
                self._session.close()
        except Exception:
            pass
        self._session = None
        return None

    # ── 内部工具 ────────────────────────────────────────────────
    def _init_session(self):
        if self._session is not None:
            return
        if requests is None:
            return
        session = requests.Session()
        # 关闭环境变量代理继承（宿主/本机 HTTP_PROXY 会污染直连与探活），只用显式 proxies
        session.trust_env = False
        if self._proxies:
            session.proxies.update(self._proxies)
        self._session = session

    def _host_from_extend(self, extend, default_host):
        host = default_host
        try:
            proxy = extend.get("proxy") or extend.get("proxies")
            if isinstance(proxy, str) and re.match(r"^https?://[^/\s]+$", proxy.strip()):
                proxy = proxy.strip()
                self._proxies = {"http": proxy, "https": proxy}
            raw = extend.get("url") or extend.get("host") or extend.get("ext") or ""
            raw = str(raw).strip()
            if raw.startswith("http://") or raw.startswith("https://"):
                host = raw.rstrip("/")
            elif raw and len(raw) <= 512 and re.match(r"^[A-Za-z0-9+/=]+$", raw):
                decoded = self._decode_ext(raw)
                if decoded:
                    host = decoded
        except Exception:
            pass
        return host

    def _decode_ext(self, ext):
        """还原 csp_AppTTGuard 的 ext：Base64 -> RC4 -> UTF-8 -> 每字符 -2。"""
        try:
            raw = base64.b64decode(ext)
            key = self._EXT_RC4_KEY
            state = list(range(256))
            j = 0
            for i in range(256):
                j = (j + state[i] + key[i % len(key)]) & 255
                state[i], state[j] = state[j], state[i]
            out = bytearray()
            i = 0
            j = 0
            for b in raw:
                i = (i + 1) & 255
                j = (j + state[i]) & 255
                state[i], state[j] = state[j], state[i]
                out.append(b ^ state[(state[i] + state[j]) & 255])
            shifted = out.decode("utf-8")
            plain = "".join(chr((ord(c) - 2) & 0xFFFF) for c in shifted).strip()
            if plain.startswith("http://") or plain.startswith("https://"):
                return plain.rstrip("/")
        except Exception:
            return ""
        return ""

    def _post(self, path, params=None):
        self._init_session()
        if self._session is None:
            return {}
        stamp = str(int(time.time()))
        fields = {
            "sign": hashlib.md5((self._SIGN_SALT + stamp).encode("utf-8")).hexdigest(),
            "timestamp": stamp,
        }
        for k, v in (params or {}).items():
            if v is None:
                continue
            fields[str(k)] = str(v)
        boundary = "----WorkBuddyAppTTBoundary"
        parts = []
        for k, v in fields.items():
            parts.append("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                         % (boundary, k, v))
        parts.append("--%s--\r\n" % boundary)
        body = "".join(parts).encode("utf-8")
        headers = dict(self._headers)
        headers["Content-Type"] = "multipart/form-data; boundary=%s" % boundary
        url = self._host + path
        for attempt in range(2):
            try:
                resp = self._session.post(url, data=body, headers=headers, timeout=(6, 15),
                                          verify=False, proxies=self._proxies or None)
                if resp.status_code in (403, 429, 500, 502, 503, 504):
                    if attempt == 0:
                        time.sleep(1.0)
                        continue
                    return {}
                if resp.status_code != 200:
                    return {}
                text = (resp.text or "").strip()
                if not text or text[0] == "<":
                    return {}
                obj = json.loads(text)
                if not isinstance(obj, dict):
                    return {}
                if obj.get("code") not in (1, "1", 200, "200", True):
                    return {}
                data = obj.get("data")
                return data if isinstance(data, dict) else {}
            except Exception:
                if attempt == 0:
                    time.sleep(0.8)
                    continue
                return {}
        return {}

    def _get_json(self, url, ua):
        self._init_session()
        if self._session is None or not re.match(r"^https?://", url or ""):
            return {}
        headers = {"User-Agent": ua or self._UA, "Accept": "application/json,*/*"}
        for attempt in range(2):
            try:
                # 解析网关（api.nbyjson.top）实测 5~30s，读超时放到 30s
                r = self._session.get(url, headers=headers, timeout=(6, 30), verify=False,
                                      proxies=self._proxies or None)
                if r.status_code != 200:
                    if attempt == 0:
                        time.sleep(0.5)
                        continue
                    return {}
                text = (r.text or "").strip()
                if not text or text[0] == "<":
                    return {}
                obj = json.loads(text)
                return obj if isinstance(obj, dict) else {}
            except Exception:
                if attempt == 0:
                    time.sleep(0.5)
                    continue
                return {}
        return {}

    def _probe_media(self, url, ua, connect_timeout=5):
        """真直链门禁：返回 'hls' / 'video' 表示通过，空串表示未通过。"""
        if not re.match(r"^https?://", url or ""):
            return ""
        self._init_session()
        if self._session is None:
            return ""
        headers = {"User-Agent": ua or self._UA, "Accept": "*/*", "Range": "bytes=0-4095"}
        try:
            r = self._session.get(url, headers=headers, timeout=(connect_timeout, 8), verify=False, stream=True,
                                  allow_redirects=True, proxies=self._proxies or None)
            try:
                data = next(r.iter_content(4096), b"") or b""
            finally:
                r.close()
            if r.status_code not in (200, 206):
                return ""
            ctype = (r.headers.get("Content-Type") or "").lower()
            head = data[:1024]
            if b"#EXTM3U" in head or "mpegurl" in ctype:
                return "hls"
            if "video/" in ctype or head[4:12].find(b"ftyp") >= 0:
                return "video"
            return ""
        except Exception:
            return ""

    @staticmethod
    def _text(value):
        if value is None or isinstance(value, bool):
            return ""
        s = str(value).strip()
        if s.lower() in ("none", "null", "undefined"):
            return ""
        return s

    @staticmethod
    def _ids(ids):
        if isinstance(ids, (list, tuple)):
            return [str(i).strip() for i in ids if str(i).strip()]
        return [i.strip() for i in str(ids or "").split(",") if i.strip()]

    @staticmethod
    def _paged(page, pagecount, limit, total, items):
        return {"page": page, "pagecount": pagecount, "limit": limit, "total": total, "list": items}

    def _pic(self, value):
        s = self._text(value)
        if not s:
            return ""
        if s.startswith("//"):
            s = "http:" + s
        if not re.match(r"^https?://[^/\s]+", s, re.I):
            return ""
        try:
            path = urlparse(s).path or s
        except Exception:
            path = s
        if self._PLACEHOLDER_PIC.search(path):
            return ""
        return s

    @staticmethod
    def _clean_content(raw):
        s = str(raw or "")
        s = html.unescape(s)
        s = re.sub(r"<[^>]+>", "", s)
        s = s.replace("\\n", " ").replace("\r", " ").replace("\n", " ")
        s = re.sub(r"\s+", " ", s).strip()
        return s

    def _card(self, row):
        if not isinstance(row, dict):
            return None
        vid = self._text(row.get("vod_id"))
        name = self._text(row.get("vod_name"))
        if not vid or not name:
            return None
        pic = self._pic(row.get("vod_pic")) or self._pic(row.get("vod_pic_thumb"))
        return {
            "vod_id": vid,
            "vod_name": name,
            "vod_pic": pic,
            "vod_remarks": self._text(row.get("vod_remarks")),
        }

    def _safe_card(self, row):
        try:
            return self._card(row)
        except Exception:
            return None

    def _cards(self, rows):
        items = []
        seen = set()
        if not isinstance(rows, list):
            return items
        for row in rows:
            card = self._safe_card(row)
            if card and card["vod_id"] not in seen:
                seen.add(card["vod_id"])
                items.append(card)
        return items
