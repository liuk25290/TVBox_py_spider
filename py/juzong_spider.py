#!/usr/bin/python
# -*- coding: utf-8 -*-
"""剧踪影院 T4 影视源。

实测链路：
  /vodtype/{tid}-{pg}/        分类分页
  /voddetail/{id}/            详情 + 线路（h3 标题即线路名）
  /vodplay/{id}-{sid}-{nid}/  播放页 player_data.url = juzong1-xxx 编码串
  jzpic.ok1333.cn/?url=<code> 取动态 WGART_PARSE_TOKEN
  /wgart/api.php?action=try_json_api&video_url=<code>&parse_token=<token>  解析直链
"""
import json
import re
import time
from urllib.parse import quote, urljoin, urlparse

import requests
from lxml import etree
from base.spider import Spider


class Spider(Spider):
    def getName(self):
        return "剧踪影院"

    def init(self, extend=""):
        self.name = "剧踪影院"
        self.host = "https://www.juzong01.me"
        self.parse_host = "https://jzpic.ok1333.cn"
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) "
                          "Chrome/120.0.0.0 Safari/537.36",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Referer": self.host + "/",
        }
        self.categories = [
            {"type_id": "1", "type_name": "电影"},
            {"type_id": "2", "type_name": "剧集"},
            {"type_id": "3", "type_name": "综艺"},
            {"type_id": "4", "type_name": "动漫"},
        ]
        # 筛选项实测自各分类页 stui-screen__list；站点不支持 ?type=，
        # 子类筛选必须走 ?tid=<子类ID>，故这里把类型值直接存成 tid。
        years = [{"n": str(y), "v": str(y)} for y in range(2026, 2004, -1)]
        by = [{"n": "最新更新", "v": "time"}, {"n": "最近热播", "v": "hits"}]
        all_opt = [{"n": "全部", "v": ""}]
        self.filters = {
            "1": [
                {"key": "by", "name": "排序", "value": by},
                {"key": "type", "name": "类型", "value": all_opt + [
                    {"n": n, "v": str(v)} for n, v in [
                        ("动作片", 6), ("喜剧片", 7), ("爱情片", 8), ("科幻片", 9),
                        ("恐怖片", 10), ("剧情片", 11), ("战争片", 12),
                        ("犯罪片", 22), ("动画片", 23)]]},
                {"key": "area", "name": "地区", "value": all_opt + [
                    {"n": x, "v": x} for x in [
                        "大陆", "香港", "台湾", "美国", "法国", "英国", "日本",
                        "韩国", "德国", "泰国", "印度", "意大利", "西班牙",
                        "加拿大", "其他"]]},
                {"key": "year", "name": "年份", "value": all_opt + years},
            ],
            "2": [
                {"key": "by", "name": "排序", "value": by},
                {"key": "type", "name": "类型", "value": all_opt + [
                    {"n": n, "v": str(v)} for n, v in [
                        ("国产剧", 13), ("港台剧", 14), ("日韩剧", 15),
                        ("欧美剧", 16), ("海外剧", 20)]]},
                {"key": "area", "name": "地区", "value": all_opt + [
                    {"n": x, "v": x} for x in [
                        "大陆", "韩国", "香港", "台湾", "日本", "美国", "泰国",
                        "英国", "新加坡", "其他"]]},
                {"key": "year", "name": "年份", "value": all_opt + years},
            ],
            "3": [
                {"key": "by", "name": "排序", "value": by},
                {"key": "area", "name": "地区", "value": all_opt + [
                    {"n": x, "v": x} for x in ["大陆", "港台", "日韩", "欧美"]]},
                {"key": "year", "name": "年份", "value": all_opt + years},
            ],
            "4": [
                {"key": "by", "name": "排序", "value": by},
                {"key": "area", "name": "地区", "value": all_opt + [
                    {"n": x, "v": x} for x in ["国产", "日本", "欧美", "其他"]]},
                {"key": "year", "name": "年份", "value": all_opt + years},
            ],
        }
        self.type_names = {
            opt["n"]: opt["v"]
            for rows in self.filters.values() for row in rows
            if row["key"] == "type" for opt in row["value"]
        }
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        self._cache = {}

    # ── 基础工具 ──────────────────────────────────────────────
    def _get(self, url, params=None, referer=None, retry=2):
        """统一请求：403/429/503 退避重试（首次会话 cookie 挑战），失败返回空串。"""
        headers = dict(self.headers)
        if referer:
            headers["Referer"] = referer
        for attempt in range(retry + 1):
            try:
                r = self.session.get(
                    url, params=params, headers=headers, timeout=20,
                    verify=False, proxies=self.session.proxies or None)
                if r.status_code in (403, 429, 503):
                    if attempt < retry:
                        time.sleep(0.8 * (attempt + 1))
                        continue
                    return ""
                if not r.ok:
                    return ""
                r.encoding = r.apparent_encoding or "utf-8"
                return r.text
            except (requests.RequestException, ValueError):
                if attempt < retry:
                    time.sleep(0.8 * (attempt + 1))
                    continue
                return ""
        return ""

    def _get_json(self, url, params=None, referer=None, retry=2):
        """JSON 请求：失败结果绝不入缓存，非 JSON 短文本原样透传。"""
        key = url + "?" + json.dumps(params or {}, sort_keys=True, ensure_ascii=False)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        headers = dict(self.headers)
        if referer:
            headers["Referer"] = referer
        for attempt in range(retry + 1):
            try:
                r = self.session.get(
                    url, params=params, headers=headers, timeout=25,
                    verify=False, proxies=self.session.proxies or None)
                text = (r.text or "").lstrip()
                if r.status_code in (403, 429, 503) or text[:1] == "<":
                    if attempt < retry:
                        time.sleep(1.2 * (attempt + 1))
                        continue
                    return {}
                data = r.json()
                if len(self._cache) > 80:
                    self._cache.clear()
                self._cache[key] = data
                return data
            except (requests.RequestException, ValueError):
                if attempt < retry:
                    time.sleep(1.2 * (attempt + 1))
                    continue
                return {}
        return {}

    def _fix(self, url):
        return urljoin(self.host + "/", url or "") if url else ""

    @staticmethod
    def _text(node):
        return " ".join("".join(node.xpath(".//text()")).split()) if node is not None else ""

    @staticmethod
    def _clean(value):
        return re.sub(r"\s+", " ", str(value or "").replace("#", " ").replace("$", " ")).strip()

    @staticmethod
    def _is_media(url):
        try:
            p = urlparse(url)
        except ValueError:
            return False
        if p.scheme not in ("http", "https"):
            return False
        # 本站 signed mp4 的后缀在 query 里（name=jz.mp4），path 无扩展名
        target = p.path + "?" + p.query
        return bool(re.search(r"\.(?:m3u8|mp4)(?:$|[?#&=])", target, re.I))

    def _probe_media(self, url):
        """parse:0 门禁：M3U8 必须含 #EXTM3U，mp4 必须有 ftyp/video MIME。"""
        if not self._is_media(url):
            return ""
        try:
            r = self.session.get(
                url, headers={**self.headers, "Range": "bytes=0-4095"},
                timeout=15, verify=False, stream=True,
                proxies=self.session.proxies or None)
            data = next(r.iter_content(4096), b"")
            ctype = r.headers.get("Content-Type", "").lower()
            if not r.ok:
                return ""
            if re.search(r"\.m3u8(?:$|[?#])", urlparse(r.url).path, re.I):
                return r.url if b"#EXTM3U" in data else ""
            return r.url if ("video/" in ctype or data[4:12].find(b"ftyp") >= 0) else ""
        except (requests.RequestException, StopIteration, OSError):
            return ""

    @staticmethod
    def _extract_json_obj(text, anchor):
        """花括号配平提取，避免 player_data 嵌套对象被非贪婪正则截断。"""
        i = text.find(anchor)
        if i < 0:
            return None
        i = text.find("{", i)
        if i < 0:
            return None
        depth, in_str, esc = 0, False, False
        for j in range(i, len(text)):
            c = text[j]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
                continue
            if c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[i:j + 1])
                    except ValueError:
                        return None
        return None

    def _list(self, html):
        """分类/首页/搜索列表：三级兜底。"""
        tree = etree.HTML(html or "")
        if tree is None:
            return []
        out, seen = [], set()
        items = (tree.xpath('//a[contains(@class,"stui-vodlist__thumb")]')
                 or tree.xpath('//a[contains(@href,"/voddetail/") and .//img]')
                 or tree.xpath('//div[contains(@class,"stui-vodlist__box")]//a[.//img]'))
        for a in items:
            try:
                href = a.get("href") or ""
                m = re.search(r"/voddetail/(\d+)", href)
                if not m or m.group(1) in seen:
                    continue
                seen.add(m.group(1))
                imgs = a.xpath(".//img")
                img = imgs[0] if imgs else None
                # 首页封面挂在 <a data-original> 上，详情/分类部分页面挂在 <img> 上
                pic_raw = (a.get("data-original") or a.get("data-src")
                           or a.get("_src") or "")
                if not pic_raw and img is not None:
                    pic_raw = (img.get("data-original") or img.get("data-src")
                               or img.get("src") or "")
                pic = self._fix(pic_raw)
                name = self._clean(a.get("title") or (img.get("alt") if img is not None else "")
                                   or self._text(a))
                remarks = self._text(a.xpath('.//span[contains(@class,"pic-text")]')[0]) \
                    if a.xpath('.//span[contains(@class,"pic-text")]') else ""
                if not name:
                    continue
                out.append({"vod_id": m.group(1), "vod_name": name,
                            "vod_pic": pic, "vod_remarks": self._clean(remarks)})
            except (ValueError, IndexError, TypeError):
                continue
        return out

    @staticmethod
    def _pagecount(html, pg):
        tree = etree.HTML(html or "")
        if tree is None:
            return pg
        nums = []
        for a in tree.xpath('//ul[contains(@class,"stui-page")]//a'
                            ' | //div[contains(@class,"stui-page")]//a'):
            href = a.get("href") or ""
            text = "".join(a.xpath(".//text()")).strip()
            m = re.search(r"/vod(?:type|show)/\d+-(\d+)", href, re.I)
            if m:
                nums.append(int(m.group(1)))
            elif text.isdigit():
                nums.append(int(text))
        nxt = tree.xpath('//a[contains(normalize-space(.),"下一页")]')
        return max(nums + [pg + 1 if nxt else pg])

    # ── 六接口 ────────────────────────────────────────────────
    def homeContent(self, filter):
        html = self._get(self.host)
        return {"class": self.categories, "list": self._list(html),
                "filters": self.filters}

    def homeVideoContent(self):
        return {"list": self._list(self._get(self.host))}

    def categoryContent(self, tid, pg, filter, extend):
        pg = int(pg) if str(pg).isdigit() else 1
        tid = str(tid)
        ext = extend if isinstance(extend, dict) else {}
        if isinstance(extend, str) and extend.strip().startswith("{"):
            try:
                ext = json.loads(extend)
            except ValueError:
                ext = {}
        if not isinstance(ext, dict):
            ext = {}
        if not ext and isinstance(filter, dict):
            ext = filter

        params = {}
        for key in ("area", "year", "by"):
            val = ext.get(key)
            if isinstance(val, dict):
                val = val.get("v") or val.get("n")
            val = str(val or "").strip()
            if val:
                params[key] = val
        # 站点忽略 ?type=，子类实际走 ?tid=；同时兼容客户端传中文类型名
        typ = ext.get("type")
        if isinstance(typ, dict):
            typ = typ.get("v") or typ.get("n")
        typ = str(typ or "").strip()
        if typ:
            tid_val = self.type_names.get(typ, typ)
            if tid_val.isdigit():
                params["tid"] = tid_val

        html = self._get(self.host + "/vodtype/%s-%d/" % (tid, pg), params=params)
        items = self._list(html)
        pages = self._pagecount(html, pg)
        return {"page": pg, "pagecount": pages, "limit": len(items) or 42,
                "total": pages * 42, "list": items}

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            ids = [str(i).strip() for i in ids if str(i).strip()]
        else:
            ids = [i.strip() for i in str(ids or "").split(",") if i.strip()]
        out = []
        for vid in ids:
            try:
                html = self._get(self.host + "/voddetail/%s/" % vid)
                tree = etree.HTML(html or "")
                if tree is None:
                    continue
                h1 = tree.xpath('//div[contains(@class,"stui-content__detail")]//h1')
                name = self._clean(self._text(h1[0])) if h1 else vid
                pics = (tree.xpath('//div[contains(@class,"stui-content__thumb")]'
                                   '//img/@data-original')
                        or tree.xpath('//div[contains(@class,"stui-content__thumb")]//img/@src')
                        or [""])
                pic = self._fix(pics[0])
                actor, director, year, area, content = "", "", "", "", ""
                for p in tree.xpath('//div[contains(@class,"stui-content__detail")]//p'):
                    tx = self._text(p)
                    if tx.startswith("主演："):
                        actor = tx.split("：", 1)[1].strip()
                    elif tx.startswith("导演："):
                        director = tx.split("：", 1)[1].strip()
                    elif tx.startswith("简介："):
                        content = tx.split("：", 1)[1].strip()
                    elif "类型：" in tx and "地区：" in tx and "年份：" in tx:
                        # 页面常把三项连写为「类型：X地区：Y年份：Z」，用正则切分
                        m_area = re.search(r"地区：(.+?)年份：", tx)
                        m_year = re.search(r"年份：(\d{4})", tx)
                        if m_area:
                            area = m_area.group(1).strip()
                        if m_year:
                            year = m_year.group(1).strip()

                # 线路名：详情页每个 playlist 面板的 h3，按页面首次出现顺序（非 sid 数值顺序）
                line_names, groups, order, seen_item = {}, {}, [], set()
                panels = tree.xpath('//div[contains(@class,"stui-pannel")]'
                                    '[.//ul[contains(@class,"stui-content__playlist")]]')
                for panel in panels:
                    uls = panel.xpath('.//ul[contains(@class,"stui-content__playlist")]')
                    if not uls:
                        continue
                    links = uls[0].xpath('.//a[@href]')
                    if not links:
                        continue
                    m = re.search(r"/vodplay/\d+-(\d+)-", links[0].get("href") or "")
                    if not m:
                        continue
                    sid = m.group(1)
                    if sid in groups:
                        continue
                    h3 = panel.xpath('.//h3[contains(@class,"title")]')
                    line_names[sid] = self._clean(self._text(h3[0])) if h3 else "线路" + sid
                    groups[sid] = []
                    order.append(sid)

                for ul in tree.xpath('//ul[contains(@class,"stui-content__playlist")]'):
                    links = ul.xpath('.//a[@href]')
                    if not links:
                        continue
                    m = re.search(r"/vodplay/\d+-(\d+)-", links[0].get("href") or "")
                    if not m:
                        continue
                    sid = m.group(1)
                    if sid not in groups:
                        continue
                    for a in links:
                        title = self._clean(self._text(a))
                        href = a.get("href") or ""
                        if not title or not href or title in ("立即播放", "选择播放源"):
                            continue
                        item = title + "$" + self._fix(href)
                        if item not in seen_item:
                            seen_item.add(item)
                            groups[sid].append(item)

                if not order:
                    continue
                out.append({
                    "vod_id": str(vid), "vod_name": name, "vod_pic": pic,
                    "vod_content": content, "vod_year": year, "vod_area": area,
                    "vod_actor": actor, "vod_director": director,
                    "vod_play_from": "$$$".join(line_names[s] for s in order),
                    "vod_play_url": "$$$".join("#".join(groups[s]) for s in order),
                })
            except (ValueError, IndexError, TypeError, etree.ParserError):
                continue
        return {"list": out}

    def searchContent(self, key, quick, pg="1"):
        pg = int(pg) if str(pg).isdigit() else 1
        html = self._get(self.host + "/vodsearch/-------------/",
                         params={"wd": key, "page": pg})
        items = self._list(html)
        pages = self._pagecount(html, pg)
        return {"page": pg, "pagecount": pages, "limit": len(items) or 20,
                "total": pages * 20, "list": items}

    # ── 播放链：player_data.url → 外部解析 API → 真直链 ────────
    def _parse_token(self, code):
        """每次实时取 token：解析页内联 WGART_PARSE_TOKEN，缓存会过期。"""
        html = self._get(self.parse_host + "/", params={
            "url": code, "name": "x", "id": "0", "ep": "1",
        }, referer=self.host + "/")
        m = re.search(r'WGART_PARSE_TOKEN\s*=\s*["\']([^"\']+)', html or "")
        return m.group(1) if m else ""

    def _resolve_media(self, play_url):
        url = self._fix(play_url)
        if not url:
            return ""
        html = self._get(url, referer=self.host + "/")
        obj = self._extract_json_obj(html, "player_data")
        if not obj:
            return ""
        code = obj.get("url") or ""
        if not code:
            return ""
        if code.startswith("http://") or code.startswith("https://"):
            return self._probe_media(code)
        token = self._parse_token(code)
        if not token:
            return ""
        data = self._get_json(self.parse_host + "/wgart/api.php", params={
            "action": "try_json_api", "video_url": code, "parse_token": token,
        }, referer=self.parse_host + "/")
        media = ((data.get("data") or {}).get("url") or "") if isinstance(data, dict) else ""
        if not media:
            return ""
        return self._probe_media(media.replace("\\/", "/"))

    def playerContent(self, flag, id, vipFlags):
        url = self._resolve_media(id)
        ok = bool(url) and self._is_media(url)
        return {"parse": 0 if ok else 1,
                "url": url or self._fix(id),
                "header": dict(self.headers)}
