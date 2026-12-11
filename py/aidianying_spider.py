# -*- coding: utf-8 -*-
"""
爱电影 (2bwmv4.com) T4 / Python 影视源  ——  适配 TVBox 内核 / AVBox 桌面版 (type:4)

站点实测画像 (2026-12-11):
  - Next.js RSC 服务端渲染，前端走 /mw-movie/anonymous/* JSON API
  - API 请求必须带应用签名: sign = SHA1( MD5(sorted_params + "&key=<SIGN_KEY>&t=<ms>") )
  - 分类参数 type1 = 一级分类, type = 二级 typeId(整数),
    v_class/area/year/lang = 文本筛选值, pageNum/pageSize 分页
  - 播放: /anonymous/v2/video/episode/url 返回 1080/720/480 三条 m3u8 (实测 #EXTM3U, 带 auth_key 时效)
  - 筛选字典: /anonymous/v1/get/filer/list 一次返回全部一级分类的 typeList/plotList/districtList/yearList/languageList

契约: class Spider(Spider) + from base.spider import Spider (T4); 不覆盖父类 fetch。
"""
import hashlib
import json
import os
import re
import time
import uuid
import warnings

import requests
from urllib.parse import quote

warnings.filterwarnings("ignore")

from base.spider import Spider


class Spider(Spider):
    HOST = "https://2bwmv4.com"
    API_PREFIX = "/mw-movie"
    SIGN_KEY = "cb808529bae6b6be45ecfab29a4889bc"
    UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

    # 一级分类 (实测首页 RSC + filer/list 的 top-level key)
    CATS = [
        ("1", "电影"),
        ("2", "电视剧"),
        ("3", "综艺"),
        ("4", "动漫"),
        ("88", "短剧"),
    ]

    # 画质线路 (episode/url 实测返回 1080/720/480)
    QUALITY = [(1080, "蓝光"), (720, "高清"), (480, "标清")]

    def getName(self):
        return "爱电影"

    # ------------------------------------------------------------------ init
    def init(self, extend=""):
        ext = self._norm_extend(extend)
        self.host = str(ext.get("host") or self.HOST).rstrip("/")
        self.api_base = self.host + self.API_PREFIX
        self.device_id = str(uuid.uuid4())
        self.session = requests.Session()
        self.headers = {
            "User-Agent": self.UA,
            "Accept": "application/json, text/plain, */*",
            "Referer": self.host + "/",
            "Origin": self.host,
        }
        # 代理统一挂在 session 上，所有请求复用 (extend.proxy > 环境变量)
        proxy = str(ext.get("proxy") or os.environ.get("HTTPS_PROXY")
                    or os.environ.get("https_proxy") or "").strip()
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self._filters_cache = {}

    # -------------------------------------------------------------- 签名封装
    def _norm_extend(self, extend):
        if isinstance(extend, dict):
            return extend
        if isinstance(extend, (list, tuple)):
            return {}
        if isinstance(extend, str) and extend.strip().startswith("{"):
            try:
                obj = json.loads(extend)
                return obj if isinstance(obj, dict) else {}
            except Exception:
                return {}
        return {}

    def _clean_params(self, params):
        out = {}
        for k, v in (params or {}).items():
            if v is None:
                continue
            s = str(v).strip()
            if not s or s in ("undefined", "null"):
                continue
            out[k] = v
        return out

    def _sign(self, params):
        """复现前端 modules/57731 的 Xx():
             g = [sorted(k=v) + '&'] + 'key=SIGN_KEY&t=ms'
             sign = sha1(md5(g).hexdigest()).hexdigest()
        """
        t = str(int(time.time() * 1000))
        clean = self._clean_params(params)
        qs = "&".join("%s=%s" % (k, clean[k]) for k in sorted(clean.keys()))
        g = (qs + "&" if qs else "") + "key=" + self.SIGN_KEY + "&t=" + t
        md5hex = hashlib.md5(g.encode("utf-8")).hexdigest()
        sign = hashlib.sha1(md5hex.encode("utf-8")).hexdigest()
        return {"sign": sign, "t": t,
                "deviceId": self.device_id, "authorization": ""}

    def _api(self, path, params=None, _retry=0):
        """统一 API 请求；失败绝不入缓存；CF/网关错误退避重试。"""
        params = self._clean_params(params)
        try:
            headers = dict(self.headers)
            headers.update(self._sign(params))
            r = self.session.get(self.api_base + path, params=params,
                                 headers=headers, timeout=20, verify=False,
                                 proxies=self.session.proxies or None)
            text = (r.text or "").lstrip()
            if text[:1] == "<" or r.status_code in (403, 429, 503):
                if _retry < 2:
                    time.sleep(1.2 * (_retry + 1))
                    return self._api(path, params, _retry + 1)
                return {}
            data = r.json()
            if int(data.get("code") or 0) != 200:
                return {}
            d = data.get("data")
            return d if isinstance(d, (dict, list)) else {}
        except Exception:
            if _retry < 2:
                time.sleep(1.2 * (_retry + 1))
                return self._api(path, params, _retry + 1)
            return {}

    # ------------------------------------------------------------ 字段映射
    def _s(self, v):
        if v is None:
            return ""
        if isinstance(v, bool):
            return "1" if v else "0"
        return str(v)

    def _list_item(self, v):
        v = v or {}
        return {
            "vod_id": self._s(v.get("vodId")),
            "vod_name": self._s(v.get("vodName")),
            "vod_pic": self._s(v.get("vodPic")),
            "vod_remarks": (self._s(v.get("vodRemarks"))
                            or self._s(v.get("vodSerial"))),
        }

    # ------------------------------------------------------------- 筛选字典
    _FILTER_KEYS = [
        ("typeList", "type", "分类", "id"),       # itemValue 是整数 typeId
        ("plotList", "v_class", "剧情", "text"),  # 传文本
        ("districtList", "area", "地区", "text"),
        ("yearList", "year", "年份", "text"),
        ("languageList", "lang", "语言", "text"),
    ]
    # 电影(type1=1)的 type 参数被站点服务端忽略（传数字 ID 结果等同不筛选），
    # 且 typeList 选项与 plotList 完全重复，故电影不展示「分类」，只保留「剧情」。
    _SKIP_FILTER_KEYS = {"1": {"type"}}

    def _filters_from(self, data):
        result = {}
        if not isinstance(data, dict):
            return result
        allowed = {tid for tid, _ in self.CATS}
        for tid, cfg in data.items():
            if str(tid) not in allowed:   # 跳过体育直播等跳转分类的空筛选
                continue
            cfg = cfg or {}
            group = []
            skip = self._SKIP_FILTER_KEYS.get(str(tid), set())
            for src, key, label, mode in self._FILTER_KEYS:
                if key in skip:
                    continue
                rows = cfg.get(src) or []
                if not rows:
                    continue
                values = [{"n": "全部", "v": ""}]
                for x in rows:
                    if not isinstance(x, dict):
                        continue
                    n = self._s(x.get("itemText"))
                    raw = self._s(x.get("itemValue"))
                    v = raw if mode == "id" else n
                    if n and v:
                        values.append({"n": n, "v": v})
                if len(values) > 1:
                    group.append({"key": key, "name": label, "value": values})
            result[str(tid)] = group
        return result

    def _get_filters(self):
        if self._filters_cache:
            return self._filters_cache
        data = self._api("/anonymous/v1/get/filer/list", {})
        filters = self._filters_from(data)
        if not filters:  # 静态兜底：站点字典接口偶发失败时仍给出可用筛选
            filters = self._fallback_filters()
        self._filters_cache = filters
        return filters

    def _fallback_filters(self):
        """从站点实测字典提取的核心筛选值 (接口失败时的最小可用集)。"""
        def g(items, key, name, mode="text"):
            vals = [{"n": "全部", "v": ""}]
            for n, v in items:
                vals.append({"n": n, "v": (v if mode == "id" else n)})
            return {"key": key, "name": name, "value": vals}

        movie_plot = [("喜剧", "1"), ("动作", "2"), ("爱情", "3"), ("科幻", "4"),
                      ("悬疑", "5"), ("奇幻", "6"), ("恐怖", "7"), ("剧情", "8")]
        tv_type = [("国产剧", "14"), ("欧美剧", "15"), ("港台剧", "16"),
                   ("日韩剧", "62"), ("其他剧", "68")]
        variety_type = [("国产综艺", "69"), ("港台综艺", "70"),
                        ("日韩综艺", "72"), ("欧美综艺", "73")]
        anime_type = [("国产动漫", "75"), ("日韩动漫", "76"), ("欧美动漫", "77")]
        short_type = [("喜剧", "100"), ("奇幻", "99"), ("惊悚", "98"),
                      ("悬疑", "97"), ("古装", "96"), ("剧情", "94"), ("爱情", "95")]
        area = [("中国大陆", "1"), ("中国香港", "2"), ("美国", "4"),
                ("日本", "5"), ("韩国", "6"), ("其他", "11")]
        year = [(str(y), "") for y in range(2026, 2015, -1)]
        lang = [("国语", "1"), ("英语", "2"), ("粤语", "3"), ("日语", "5")]
        base_plot = g(movie_plot, "v_class", "剧情")
        base_area = g(area, "area", "地区")
        base_year = g(year, "year", "年份")
        base_lang = g(lang, "lang", "语言")
        return {
            "1": [base_plot, base_area, base_year, base_lang],
            "2": [g(tv_type, "type", "分类", "id"), base_plot, base_area, base_year, base_lang],
            "3": [g(variety_type, "type", "分类", "id"),
                  g([("真人秀", "1"), ("音乐", "2"), ("脱口秀", "3")], "v_class", "剧情"),
                  base_area, base_year, base_lang],
            "4": [g(anime_type, "type", "分类", "id"),
                  g([("喜剧", "1"), ("科幻", "2"), ("热血", "3"), ("冒险", "4")], "v_class", "剧情"),
                  base_area, base_year, base_lang],
            "88": [g(short_type, "type", "分类", "id"),
                   g([("逆袭", "1"), ("甜宠", "2"), ("虐恋", "3"),
                      ("穿越", "4"), ("重生", "5")], "v_class", "剧情"),
                   base_year],
        }

    # ------------------------------------------------------------- 六接口
    def homeContent(self, filter):
        classes = [{"type_id": tid, "type_name": name} for tid, name in self.CATS]
        return {"class": classes, "filters": self._get_filters()}

    def homeVideoContent(self):
        data = self._api("/anonymous/home/newest/list", {"typeId": "1"})
        groups = (data or {}).get("allList") or []
        items, seen = [], set()
        for grp in groups:
            for v in (grp or {}).get("vodList") or []:
                vid = self._s(v.get("vodId"))
                if not vid or vid in seen:
                    continue
                seen.add(vid)
                items.append(self._list_item(v))
            if len(items) >= 60:
                break
        return {"list": items}

    def categoryContent(self, tid, pg, filter, extend):
        try:
            page = int(pg) if str(pg).isdigit() else 1
        except Exception:
            page = 1
        if page < 1:
            page = 1
        params = {"pageNum": str(page), "pageSize": "20", "type1": str(tid)}
        ext = self._norm_extend(extend)
        # 实测映射: type 为整数二级 typeId; 其余四项为文本值
        for key in ("type", "v_class", "area", "year", "lang"):
            val = ext.get(key)
            if val is not None and str(val).strip():
                params[key] = str(val).strip()
        data = self._api("/anonymous/video/list", params)
        data = data if isinstance(data, dict) else {}
        items = [self._list_item(v) for v in (data.get("list") or [])]
        try:
            pagecount = max(1, int(data.get("totalPage") or 1))
            limit = max(1, int(data.get("pageSize") or 20))
            total = max(0, int(data.get("totalCount") or len(items)))
        except Exception:
            pagecount, limit, total = 1, 20, len(items)
        return {"page": page, "pagecount": pagecount, "limit": limit,
                "total": total, "list": items}

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            vids = [self._s(i) for i in ids if self._s(i)]
        else:
            vids = [x.strip() for x in str(ids or "").split(",") if x.strip()]
        results = []
        for vid in vids:
            try:
                data = self._api("/anonymous/video/detail", {"id": vid})
                if not data or not isinstance(data, dict):
                    continue
                eps = data.get("episodeList") or []
                froms, urls = [], []
                for res, label in self.QUALITY:
                    lines = []
                    if eps:
                        for i, e in enumerate(eps):
                            e = e or {}
                            nid = self._s(e.get("nid"))
                            if not nid:
                                continue
                            name = self._s(e.get("name")) or str(i + 1)
                            name = name.replace("#", " ").replace("$", " ").replace("|", " ")
                            lines.append("%s$%s|%s|%s" % (name, vid, nid, res))
                    else:
                        # 电影无分集: 用 nid=0 兜底, playerContent 会用 vid 取播放
                        lines.append("正片$%s|0|%s" % (vid, res))
                    if lines:
                        froms.append(label)
                        urls.append("#".join(lines))
                if not froms:
                    continue
                results.append({
                    "vod_id": self._s(data.get("vodId")) or vid,
                    "vod_name": self._s(data.get("vodName")),
                    "vod_pic": self._s(data.get("vodPic")),
                    "vod_content": self._s(data.get("vodContent") or data.get("vodBlurb")),
                    "vod_year": self._s(data.get("vodYear")),
                    "vod_area": self._s(data.get("vodArea")),
                    "vod_actor": self._s(data.get("vodActor")),
                    "vod_director": self._s(data.get("vodDirector")),
                    "vod_class": self._s(data.get("vodClass")),
                    "vod_remarks": (self._s(data.get("vodRemarks"))
                                    or self._s(data.get("vodSerial"))),
                    "vod_play_from": "$$$".join(froms),
                    "vod_play_url": "$$$".join(urls),
                })
            except Exception:
                continue
        return {"list": results}

    def searchContent(self, key, quick, pg="1"):
        try:
            page = int(pg) if str(pg).isdigit() else 1
        except Exception:
            page = 1
        if page < 1:
            page = 1
        data = self._api("/anonymous/video/searchByWordPageable",
                         {"keyword": str(key or ""), "pageNum": str(page),
                          "pageSize": "20"})
        data = data if isinstance(data, dict) else {}
        items = [self._list_item(v) for v in (data.get("list") or [])]
        try:
            pagecount = max(1, int(data.get("totalPage") or 1))
            total = max(0, int(data.get("totalCount") or len(items)))
        except Exception:
            pagecount, total = 1, len(items)
        return {"page": page, "pagecount": pagecount, "limit": 20,
                "total": total, "list": items}

    def playerContent(self, flag, id, vipFlags):
        parts = str(id or "").split("|")
        vid = parts[0] if parts else ""
        nid = parts[1] if len(parts) > 1 else "0"
        res = parts[2] if len(parts) > 2 else "1080"
        empty = {"parse": 0, "url": "", "header": {}, "format": "hls"}
        if not vid:
            return empty
        params = {"clientType": "1", "id": vid, "nid": nid}
        data = self._api("/anonymous/v2/video/episode/url", params)
        urls = (data.get("list") or []) if isinstance(data, dict) else []
        if not urls:
            return empty
        target = None
        for u in urls:
            if str((u or {}).get("resolution")) == str(res):
                target = u
                break
        if target is None:
            target = urls[0]
        url = self._s((target or {}).get("url"))
        if not url.startswith(("http://", "https://")):
            return empty
        # 真直链门禁: 实测该 m3u8 返回 '#EXTM3U' + application/vnd.apple.mpegurl,
        # 且 auth_key 有时效 -> 必须在点击时实时解析, 不在详情缓存。
        return {
            "parse": 0,
            "url": url,
            "header": {"User-Agent": self.UA, "Referer": self.host + "/"},
            "format": "hls",
        }

    def _probe_media(self, url):
        """真直链验证 (供门禁/自检调用): m3u8 必须返回 #EXTM3U。"""
        if not str(url).startswith(("http://", "https://")):
            return ""
        try:
            r = self.session.get(url, headers=self.headers, timeout=15,
                                 verify=False, stream=True,
                                 proxies=self.session.proxies or None)
            head = next(r.iter_content(512), b"")
            return r.url if r.ok and b"#EXTM3U" in head else ""
        except Exception:
            return ""
