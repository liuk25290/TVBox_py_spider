#!/usr/bin/python
# -*- coding: utf-8 -*-
"""南瓜影视 T4 源。

站点是 Vue/Vite SPA，HTML 为空壳；全部数据来自同源 JSON API：
    /api/home            首页
    /api/catalog/types   频道与类型
    /api/channel/{key}   分类列表（catalog=1&page=&size=）
    /api/video/{id}      详情与播放源
    /api/search          搜索
详情接口的 sources[].episodes[].url 已经是 http(s) m3u8 直链，
playerContent 仍按 spider-craft 铁律过真直链门禁后才标 parse:0。
"""
import json
import math
import re
import time
from urllib.parse import urljoin, urlparse

import requests
from base.spider import Spider


class Spider(Spider):
    def getName(self):
        return "南瓜影视"

    def init(self, extend=""):
        self.host = "https://nangua1.tv"
        self.api = self.host + "/api"
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
            "Referer": self.host + "/",
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "zh-CN,zh;q=0.9",
        }
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        # 频道中文名来自前端路由表；API 未返回的频道不会出现在线路上。
        self.channel_names = {
            "movie": "电影", "drama": "电视剧", "variety": "综艺",
            "anime": "动漫", "short": "短剧", "doc": "纪录片",
            "sports": "体育", "chinese": "华人", "music": "音乐", "game": "游戏",
        }
        self.page_size = 60
        # 与前端 catalog 页保持一致：全部 / 地区 / 语言 / 年份 / 排序
        self.regions = ["大陆", "香港", "台湾", "美国", "日本", "韩国", "英国",
                        "法国", "德国", "印度", "泰国", "丹麦", "瑞典", "巴西",
                        "加拿大", "俄罗斯", "意大利", "比利时", "爱尔兰", "西班牙",
                        "澳大利亚", "其他"]
        self.languages = ["国语", "粤语", "英语", "日语", "韩语", "法语", "其他"]
        this_year = time.localtime().tm_year
        self.years = ([str(y) for y in range(this_year, 2019, -1)]
                      + ["2010s", "2000s", "1990s", "1980s", "earlier"])
        self.sorts = [("all", "综合"), ("new", "最新"), ("hot", "最热"),
                      ("rating", "评分")]

    # ── 基础工具 ──────────────────────────────────────────────
    def _get_json(self, path, params=None):
        """统一请求入口：复用 session 与 proxies；失败绝不写缓存。"""
        try:
            r = self.session.get(
                self.api + path, params=params or None, headers=self.headers,
                timeout=20, verify=False, proxies=self.session.proxies or None,
            )
            if not r.ok:
                return {}
            text = (r.text or "").lstrip()
            # 挑战页 / 网关错误不当空数据，也不缓存
            if text[:1] in ("<", "{"):
                try:
                    obj = r.json()
                except ValueError:
                    return {}
            else:
                return {"_raw": text[:200]}
            if not isinstance(obj, dict) or obj.get("code") != 0:
                return {}
            return obj.get("data") or {}
        except (requests.RequestException, ValueError):
            return {}

    def _fix_url(self, url):
        if not url:
            return ""
        if str(url).startswith("//"):
            return "https:" + str(url)
        return urljoin(self.host + "/", str(url))

    def _clean(self, value):
        text = re.sub(r"<br\s*/?>", " ", str(value or ""), flags=re.I)
        text = re.sub(r"<[^>]+>", " ", text)
        text = text.replace("&nbsp;", " ").replace("&amp;", "&")
        text = text.replace("&lt;", "<").replace("&gt;", ">")
        text = text.replace("&quot;", '"').replace("&#39;", "'")
        return " ".join(text.split())

    def _safe(self, value):
        """标题里的 $ / # 会破坏分集结构，统一替换为空格。"""
        return str(value or "").replace("$", " ").replace("#", " ").strip()

    def _is_media(self, url):
        try:
            p = urlparse(str(url or ""))
        except Exception:
            return False
        return p.scheme in ("http", "https") and bool(
            re.search(r"\.(?:m3u8|mp4)(?:$|[?#])", p.path, re.I)
        )

    def _probe_media(self, url):
        """parse:0 门禁：m3u8 必须有 #EXTM3U，mp4 必须有 video/ 或 ftyp。"""
        if not self._is_media(url):
            return ""
        try:
            r = self.session.get(
                url, headers={**self.headers, "Range": "bytes=0-4095"},
                timeout=15, verify=False, stream=True,
                proxies=self.session.proxies or None,
            )
            data = next(r.iter_content(4096), b"")
            ctype = r.headers.get("Content-Type", "").lower()
            if not r.ok:
                return ""
            if re.search(r"\.m3u8(?:$|[?#])", urlparse(r.url).path, re.I):
                return r.url if b"#EXTM3U" in data else ""
            return r.url if ("video/" in ctype or data[4:12].find(b"ftyp") >= 0) else ""
        except Exception:
            return ""

    def _item(self, v):
        if not isinstance(v, dict):
            return {}
        return {
            "vod_id": str(v.get("id") or ""),
            "vod_name": self._safe(v.get("title") or v.get("subtitle")),
            "vod_pic": self._fix_url(v.get("cover") or v.get("wide")),
            "vod_remarks": self._safe(v.get("latest") or v.get("category")),
        }

    def _extend_dict(self, extend):
        if isinstance(extend, dict):
            return dict(extend)
        if isinstance(extend, str) and extend.strip().startswith("{"):
            try:
                obj = json.loads(extend)
                return obj if isinstance(obj, dict) else {}
            except ValueError:
                return {}
        return {}

    # ── 六接口 ────────────────────────────────────────────────
    def homeContent(self, filter):
        types = self._get_json("/catalog/types")
        class_list, filters = [], {}
        if isinstance(types, dict):
            for key, values in types.items():
                class_list.append({
                    "type_id": str(key),
                    "type_name": self.channel_names.get(str(key), str(key)),
                })
                all_opt = {"v": "", "n": "全部"}
                groups = []
                groups.append({"key": "sort", "name": "排序", "value": [
                        {"v": v, "n": n} for v, n in self.sorts]})
                if isinstance(values, list) and values:
                    groups.append({
                        "key": "type", "name": "类型",
                        "value": [all_opt] + [
                            {"v": str(x), "n": str(x)} for x in values],
                    })
                groups.extend([
                    {"key": "region", "name": "地区", "value": [all_opt] + [
                        {"v": x, "n": x} for x in self.regions]},
                    {"key": "language", "name": "语言", "value": [all_opt] + [
                        {"v": x, "n": x} for x in self.languages]},
                    {"key": "year", "name": "年份", "value": [all_opt] + [
                        {"v": y, "n": ("更早" if y == "earlier" else y)}
                        for y in self.years]},                  
                ])
                filters[str(key)] = groups
        return {"class": class_list, "list": self.homeVideoContent().get("list", []),
                "filters": filters}

    def homeVideoContent(self):
        data = self._get_json("/home")
        out, seen = [], set()
        if not isinstance(data, dict):
            return {"list": out}
        candidates = list(data.get("hero") or [])
        for row in (data.get("rows") or []):
            if isinstance(row, dict):
                candidates.extend(row.get("videos") or [])
        for v in candidates:
            item = self._item(v)
            vid = item.get("vod_id")
            if vid and vid not in seen:
                seen.add(vid)
                out.append(item)
        return {"list": out}

    def categoryContent(self, tid, pg, filter, extend):
        try:
            page = int(pg) if str(pg).isdigit() else 1
        except Exception:
            page = 1
        page = max(1, page)
        params = {"catalog": 1, "page": page, "size": self.page_size}
        extra = {}
        if isinstance(filter, dict):
            extra.update(filter)
        extra.update(self._extend_dict(extend))  # extend 优先于 filter
        for key in ("type", "genre", "region", "language", "year", "sort"):
            value = extra.get(key)
            if isinstance(value, dict):  # 兼容客户端传 {"v": "...", "n": "..."}
                value = value.get("v") or value.get("n")
            value = str(value or "").strip()
            if value and value not in ("全部", "0"):
                params[key] = value
        # 前端默认按最新排序；不选排序时与站点展示保持一致
        params.setdefault("sort", "new")
        if not params.get("type") and params.get("genre"):
            params["type"] = params.pop("genre")
        params.pop("genre", None)
        data = self._get_json("/channel/" + str(tid or "movie"), params)
        if not isinstance(data, dict):
            data = {}
        items = [self._item(v) for v in (data.get("list") or [])]
        items = [x for x in items if x.get("vod_id")]
        total = int(data.get("total") or 0)
        limit = int(data.get("size") or self.page_size)
        pagecount = max(1, int(math.ceil(total / float(limit)))) if total else page
        return {"page": page, "pagecount": pagecount, "limit": limit,
                "total": total, "list": items}

    def detailContent(self, ids):
        if not isinstance(ids, (list, tuple)):
            ids = [i.strip() for i in str(ids or "").split(",") if i.strip()]
        out = []
        for vid in ids:
            vid = str(vid).strip()
            if not vid:
                continue
            try:
                data = self._get_json("/video/" + vid)
                if not isinstance(data, dict) or not data:
                    continue
                sources = data.get("sources") or []
                names, lines = [], []
                for source in sources:
                    if not isinstance(source, dict):
                        continue
                    episodes = []
                    for ep in (source.get("episodes") or []):
                        if not isinstance(ep, dict):
                            continue
                        url = str(ep.get("url") or "").strip()
                        if not url:
                            continue
                        title = self._safe(ep.get("name") or ep.get("num") or "播放")
                        episodes.append(title + "$" + url)
                    if not episodes:
                        continue
                    names.append(self._safe(source.get("name") or "线路"))
                    lines.append("#".join(episodes))
                if not lines:
                    continue
                out.append({
                    "vod_id": str(data.get("id") or vid),
                    "vod_name": self._safe(data.get("title") or data.get("subtitle")),
                    "vod_pic": self._fix_url(data.get("cover") or data.get("wide")),
                    "vod_remarks": self._safe(data.get("latest") or data.get("category")),
                    "vod_content": self._clean(data.get("description")),
                    "vod_year": str(data.get("year") or ""),
                    "vod_area": str(data.get("region") or ""),
                    "vod_actor": ",".join([str(x) for x in (data.get("actors") or [])]),
                    "vod_director": str(data.get("director") or ""),
                    "vod_play_from": "$$$".join(names),
                    "vod_play_url": "$$$".join(lines),
                })
            except Exception:
                continue
        return {"list": out}

    def searchContent(self, key, quick, pg="1"):
        try:
            page = int(pg) if str(pg).isdigit() else 1
        except Exception:
            page = 1
        page = max(1, page)
        data = self._get_json("/search", {
            "q": str(key or ""), "page": page, "size": self.page_size,
        })
        if not isinstance(data, dict):
            data = {}
        items = [self._item(v) for v in (data.get("list") or [])]
        items = [x for x in items if x.get("vod_id")]
        total = int(data.get("total") or 0)
        limit = int(data.get("size") or self.page_size)
        return {
            "list": items, "page": page,
            "pagecount": max(1, int(math.ceil(total / float(limit)))) if total else page,
            "limit": limit, "total": total,
        }

    def playerContent(self, flag, id, vipFlags):
        url = str(id or "").strip()
        ok = bool(self._probe_media(url))
        return {
            "parse": 0 if ok else 1,
            "url": url,
            "header": dict(self.headers),
        }
