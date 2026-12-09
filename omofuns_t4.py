#!/usr/bin/python
# -*- coding: utf-8 -*-
# OmoFun动漫 T4 影视源 (type:4)
# 站点: https://www.omofuns.com/  MacCMS v10 定制 the4 模板 (动漫垂直站)
# 关键实现: JS 时间签名安全验证复现 + 12 段 show URL 筛选 + player_aaaa 直链解析
import base64
import json
import os
import re
import time
from urllib.parse import quote, unquote, urlencode, urljoin, urlparse

import requests
from lxml import etree
from base.spider import Spider

# ── 纯 Python AES-128-CBC 解密 (精品线路 iframe 的 playData 算法) ──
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
    _x = _gmul(_x, 3)  # 0x03 是本原元 (0x02 阶仅 51)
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


def _aes_decrypt(cipher_b64, key, iv):
    """AES-128-CBC 解密 + PKCS7 去填充, 等价 CryptoJS playData()."""
    data = base64.b64decode(cipher_b64)
    w = _aes_expand(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        block = data[off:off + 16]
        if len(block) < 16:
            break
        s = list(block)
        for i in range(16):
            s[i] ^= w[40 + i // 4][i % 4]
        for r in range(9, 0, -1):
            old = s[:]
            for row in range(4):
                for col in range(4):
                    s[row + 4 * col] = old[row + 4 * ((col - row) % 4)]
            s = [_INV_SBOX[c] for c in s]
            for i in range(16):
                s[i] ^= w[r * 4 + i // 4][i % 4]
            for col in range(4):
                a = s[4 * col:4 * col + 4]
                s[4 * col] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
                s[4 * col + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
                s[4 * col + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
                s[4 * col + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
        old = s[:]
        for row in range(4):
            for col in range(4):
                s[row + 4 * col] = old[row + 4 * ((col - row) % 4)]
        s = [_INV_SBOX[c] for c in s]
        for i in range(16):
            s[i] ^= w[i // 4][i % 4]
        out += bytes(s[i] ^ prev[i] for i in range(16))
        prev = block
    pad = out[-1] if out else 0
    if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
        out = out[:-pad]
    return bytes(out)


_AES_KEY = b"ABABEF777999CCCD"  # playData() 中 CryptoJS.enc.Utf8.parse 的固定 key

# 站点 JS 验证用的固定 XOR 密钥 (来自验证页 Uint8Array, 公开前端常量, 非凭据)
_VERIFY_KEY = bytes([0x4e, 0x3f, 0xa9, 0xc2, 0x12, 0x7d, 0x88, 0xef,
                     0x55, 0xaa, 0x0b, 0xcd, 0xde, 0xad, 0xbe, 0xef])

# 每个分类独立实测的筛选项: [显示名, 站点 URL 段值]
# 剧情/年份值已是 URL-encoded (站点 show 路径直接拼接该段), 排序为明文 time/hits/score
FILTERS = {
    "1": [
        {"key": 'by', "name": '排序', "value": [{"n": '时间', "v": 'time'}, {"n": '人气', "v": 'hits'}, {"n": '评分', "v": 'score'}]},
        {"key": 'plot', "name": '剧情', "value": [{"n": '全部', "v": ''}, {"n": '后宫', "v": '%E5%90%8E%E5%AE%AB'}, {"n": '校园', "v": '%E6%A0%A1%E5%9B%AD'}, {"n": '爱情', "v": '%E7%88%B1%E6%83%85'}, {"n": '恋爱', "v": '%E6%81%8B%E7%88%B1'}, {"n": '热血', "v": '%E7%83%AD%E8%A1%80'}, {"n": '战斗', "v": '%E6%88%98%E6%96%97'}, {"n": '竞技', "v": '%E7%AB%9E%E6%8A%80'}, {"n": '青春', "v": '%E9%9D%92%E6%98%A5'}, {"n": '百合', "v": '%E7%99%BE%E5%90%88'}, {"n": '治愈', "v": '%E6%B2%BB%E6%84%88'}, {"n": '喜剧', "v": '%E5%96%9C%E5%89%A7'}, {"n": '动作', "v": '%E5%8A%A8%E4%BD%9C'}, {"n": '科幻', "v": '%E7%A7%91%E5%B9%BB'}, {"n": '奇幻', "v": '%E5%A5%87%E5%B9%BB'}, {"n": '冒险', "v": '%E5%86%92%E9%99%A9'}, {"n": '搞笑', "v": '%E6%90%9E%E7%AC%91'}, {"n": '悬疑', "v": '%E6%82%AC%E7%96%91'}, {"n": '推理', "v": '%E6%8E%A8%E7%90%86'}, {"n": '耽美', "v": '%E8%80%BD%E7%BE%8E'}, {"n": '美少女', "v": '%E7%BE%8E%E5%B0%91%E5%A5%B3'}, {"n": '乙女向', "v": '%E4%B9%99%E5%A5%B3%E5%90%91'}, {"n": '励志', "v": '%E5%8A%B1%E5%BF%97'}, {"n": '武侠', "v": '%E6%AD%A6%E4%BE%A0'}, {"n": '恐怖', "v": '%E6%81%90%E6%80%96'}, {"n": '惊悚', "v": '%E6%83%8A%E6%82%9A'}, {"n": '运动', "v": '%E8%BF%90%E5%8A%A8'}, {"n": '萝莉', "v": '%E8%90%9D%E8%8E%89'}, {"n": '魔法', "v": '%E9%AD%94%E6%B3%95'}, {"n": '神魔', "v": '%E7%A5%9E%E9%AD%94'}, {"n": '机战', "v": '%E6%9C%BA%E6%88%98'}, {"n": '社会', "v": '%E7%A4%BE%E4%BC%9A'}, {"n": '职场', "v": '%E8%81%8C%E5%9C%BA'}, {"n": '犯罪', "v": '%E7%8A%AF%E7%BD%AA'}, {"n": '历史', "v": '%E5%8E%86%E5%8F%B2'}, {"n": '战争', "v": '%E6%88%98%E4%BA%89'}, {"n": '歌舞', "v": '%E6%AD%8C%E8%88%9E'}, {"n": '音乐', "v": '%E9%9F%B3%E4%B9%90'}, {"n": '西部', "v": '%E8%A5%BF%E9%83%A8'}, {"n": '灾难', "v": '%E7%81%BE%E9%9A%BE'}, {"n": '短片', "v": '%E7%9F%AD%E7%89%87'}, {"n": '泡面番', "v": '%E6%B3%A1%E9%9D%A2%E7%95%AA'}, {"n": '动画', "v": '%E5%8A%A8%E7%94%BB'}]},
        {"key": 'year', "name": '年份', "value": [{"n": '全部', "v": ''}, {"n": '2026', "v": '2026'}, {"n": '2025', "v": '2025'}, {"n": '2024', "v": '2024'}, {"n": '2023', "v": '2023'}, {"n": '2022', "v": '2022'}, {"n": '2021', "v": '2021'}, {"n": '2020', "v": '2020'}, {"n": '2019', "v": '2019'}, {"n": '2018', "v": '2018'}, {"n": '2017', "v": '2017'}, {"n": '2016', "v": '2016'}, {"n": '2015', "v": '2015'}, {"n": '2014', "v": '2014'}, {"n": '2013', "v": '2013'}, {"n": '2012', "v": '2012'}, {"n": '2011', "v": '2011'}, {"n": '2010', "v": '2010'}, {"n": '2009', "v": '2009'}, {"n": '2008', "v": '2008'}, {"n": '2007', "v": '2007'}, {"n": '2006', "v": '2006'}, {"n": '2005', "v": '2005'}, {"n": '2004', "v": '2004'}, {"n": '2003', "v": '2003'}, {"n": '2002', "v": '2002'}, {"n": '2001', "v": '2001'}, {"n": '2000', "v": '2000'}, {"n": '更早', "v": '%E6%9B%B4%E6%97%A9'}]},       
    ],
    "2": [
        {"key": 'by', "name": '排序', "value": [{"n": '时间', "v": 'time'}, {"n": '人气', "v": 'hits'}, {"n": '评分', "v": 'score'}]},
        {"key": 'plot', "name": '剧情', "value": [{"n": '全部', "v": ''}, {"n": '奇幻', "v": '%E5%A5%87%E5%B9%BB'}, {"n": '热血', "v": '%E7%83%AD%E8%A1%80'}, {"n": '穿越', "v": '%E7%A9%BF%E8%B6%8A'}, {"n": '末日', "v": '%E6%9C%AB%E6%97%A5'}, {"n": '搞笑', "v": '%E6%90%9E%E7%AC%91'}, {"n": '玄幻', "v": '%E7%8E%84%E5%B9%BB'}, {"n": '战斗', "v": '%E6%88%98%E6%96%97'}, {"n": '重生', "v": '%E9%87%8D%E7%94%9F'}, {"n": '冒险', "v": '%E5%86%92%E9%99%A9'}, {"n": '仙侠', "v": '%E4%BB%99%E4%BE%A0'}, {"n": '神魔', "v": '%E7%A5%9E%E9%AD%94'}, {"n": '修仙', "v": '%E4%BF%AE%E4%BB%99'}, {"n": '剧情', "v": '%E5%89%A7%E6%83%85'}, {"n": '动作', "v": '%E5%8A%A8%E4%BD%9C'}, {"n": '喜剧', "v": '%E5%96%9C%E5%89%A7'}, {"n": '励志', "v": '%E5%8A%B1%E5%BF%97'}, {"n": '古风', "v": '%E5%8F%A4%E9%A3%8E'}, {"n": '科幻', "v": '%E7%A7%91%E5%B9%BB'}, {"n": '武侠', "v": '%E6%AD%A6%E4%BE%A0'}, {"n": '都市', "v": '%E9%83%BD%E5%B8%82'}, {"n": '古装', "v": '%E5%8F%A4%E8%A3%85'}, {"n": '机战', "v": '%E6%9C%BA%E6%88%98'}, {"n": '校园', "v": '%E6%A0%A1%E5%9B%AD'}, {"n": '成长', "v": '%E6%88%90%E9%95%BF'}, {"n": '少儿', "v": '%E5%B0%91%E5%84%BF'}, {"n": '爱情', "v": '%E7%88%B1%E6%83%85'}, {"n": '悬疑', "v": '%E6%82%AC%E7%96%91'}, {"n": '推理', "v": '%E6%8E%A8%E7%90%86'}, {"n": '恐怖', "v": '%E6%81%90%E6%80%96'}, {"n": '惊悚', "v": '%E6%83%8A%E6%82%9A'}, {"n": '运动', "v": '%E8%BF%90%E5%8A%A8'}, {"n": '犯罪', "v": '%E7%8A%AF%E7%BD%AA'}, {"n": '历史', "v": '%E5%8E%86%E5%8F%B2'}, {"n": '战争', "v": '%E6%88%98%E4%BA%89'}, {"n": '歌舞', "v": '%E6%AD%8C%E8%88%9E'}, {"n": '音乐', "v": '%E9%9F%B3%E4%B9%90'}, {"n": '西部', "v": '%E8%A5%BF%E9%83%A8'}, {"n": '灾难', "v": '%E7%81%BE%E9%9A%BE'}, {"n": '短片', "v": '%E7%9F%AD%E7%89%87'}, {"n": '动画', "v": '%E5%8A%A8%E7%94%BB'}]},
        {"key": 'year', "name": '年份', "value": [{"n": '全部', "v": ''}, {"n": '2026', "v": '2026'}, {"n": '2025', "v": '2025'}, {"n": '2024', "v": '2024'}, {"n": '2023', "v": '2023'}, {"n": '2022', "v": '2022'}, {"n": '2021', "v": '2021'}, {"n": '2020', "v": '2020'}, {"n": '2019', "v": '2019'}, {"n": '2018', "v": '2018'}, {"n": '2017', "v": '2017'}, {"n": '2016', "v": '2016'}, {"n": '2015', "v": '2015'}, {"n": '2014', "v": '2014'}, {"n": '2013', "v": '2013'}, {"n": '2012', "v": '2012'}, {"n": '2011', "v": '2011'}, {"n": '2010', "v": '2010'}, {"n": '2009', "v": '2009'}, {"n": '2008', "v": '2008'}, {"n": '2007', "v": '2007'}, {"n": '2006', "v": '2006'}, {"n": '2005', "v": '2005'}, {"n": '2004', "v": '2004'}, {"n": '2003', "v": '2003'}, {"n": '2002', "v": '2002'}, {"n": '2001', "v": '2001'}, {"n": '2000', "v": '2000'}, {"n": '更早', "v": '%E6%9B%B4%E6%97%A9'}]},       
    ],
    "5": [
        {"key": 'by', "name": '排序', "value": [{"n": '时间', "v": 'time'}, {"n": '人气', "v": 'hits'}, {"n": '评分', "v": 'score'}]},
        {"key": 'plot', "name": '剧情', "value": [{"n": '全部', "v": ''}, {"n": '奇幻', "v": '%E5%A5%87%E5%B9%BB'}, {"n": '热血', "v": '%E7%83%AD%E8%A1%80'}, {"n": '穿越', "v": '%E7%A9%BF%E8%B6%8A'}, {"n": '末日', "v": '%E6%9C%AB%E6%97%A5'}, {"n": '搞笑', "v": '%E6%90%9E%E7%AC%91'}, {"n": '玄幻', "v": '%E7%8E%84%E5%B9%BB'}, {"n": '战斗', "v": '%E6%88%98%E6%96%97'}, {"n": '重生', "v": '%E9%87%8D%E7%94%9F'}, {"n": '冒险', "v": '%E5%86%92%E9%99%A9'}, {"n": '仙侠', "v": '%E4%BB%99%E4%BE%A0'}, {"n": '神魔', "v": '%E7%A5%9E%E9%AD%94'}, {"n": '修仙', "v": '%E4%BF%AE%E4%BB%99'}, {"n": '剧情', "v": '%E5%89%A7%E6%83%85'}, {"n": '动作', "v": '%E5%8A%A8%E4%BD%9C'}, {"n": '喜剧', "v": '%E5%96%9C%E5%89%A7'}, {"n": '励志', "v": '%E5%8A%B1%E5%BF%97'}, {"n": '古风', "v": '%E5%8F%A4%E9%A3%8E'}, {"n": '科幻', "v": '%E7%A7%91%E5%B9%BB'}, {"n": '武侠', "v": '%E6%AD%A6%E4%BE%A0'}, {"n": '都市', "v": '%E9%83%BD%E5%B8%82'}, {"n": '古装', "v": '%E5%8F%A4%E8%A3%85'}, {"n": '机战', "v": '%E6%9C%BA%E6%88%98'}, {"n": '校园', "v": '%E6%A0%A1%E5%9B%AD'}, {"n": '成长', "v": '%E6%88%90%E9%95%BF'}, {"n": '少儿', "v": '%E5%B0%91%E5%84%BF'}, {"n": '爱情', "v": '%E7%88%B1%E6%83%85'}, {"n": '悬疑', "v": '%E6%82%AC%E7%96%91'}, {"n": '推理', "v": '%E6%8E%A8%E7%90%86'}, {"n": '恐怖', "v": '%E6%81%90%E6%80%96'}, {"n": '惊悚', "v": '%E6%83%8A%E6%82%9A'}, {"n": '运动', "v": '%E8%BF%90%E5%8A%A8'}, {"n": '犯罪', "v": '%E7%8A%AF%E7%BD%AA'}, {"n": '历史', "v": '%E5%8E%86%E5%8F%B2'}, {"n": '战争', "v": '%E6%88%98%E4%BA%89'}, {"n": '歌舞', "v": '%E6%AD%8C%E8%88%9E'}, {"n": '音乐', "v": '%E9%9F%B3%E4%B9%90'}, {"n": '西部', "v": '%E8%A5%BF%E9%83%A8'}, {"n": '灾难', "v": '%E7%81%BE%E9%9A%BE'}, {"n": '短片', "v": '%E7%9F%AD%E7%89%87'}, {"n": '动画', "v": '%E5%8A%A8%E7%94%BB'}]},
        {"key": 'year', "name": '年份', "value": [{"n": '全部', "v": ''}, {"n": '2026', "v": '2026'}, {"n": '2025', "v": '2025'}, {"n": '2024', "v": '2024'}, {"n": '2023', "v": '2023'}, {"n": '2022', "v": '2022'}, {"n": '2021', "v": '2021'}, {"n": '2020', "v": '2020'}, {"n": '2019', "v": '2019'}, {"n": '2018', "v": '2018'}, {"n": '2017', "v": '2017'}, {"n": '2016', "v": '2016'}, {"n": '2015', "v": '2015'}, {"n": '2014', "v": '2014'}, {"n": '2013', "v": '2013'}, {"n": '2012', "v": '2012'}, {"n": '2011', "v": '2011'}, {"n": '2010', "v": '2010'}, {"n": '2009', "v": '2009'}, {"n": '2008', "v": '2008'}, {"n": '2007', "v": '2007'}, {"n": '2006', "v": '2006'}, {"n": '2005', "v": '2005'}, {"n": '2004', "v": '2004'}, {"n": '2003', "v": '2003'}, {"n": '2002', "v": '2002'}, {"n": '2001', "v": '2001'}, {"n": '2000', "v": '2000'}, {"n": '更早', "v": '%E6%9B%B4%E6%97%A9'}]},       
    ],
    "24": [
        {"key": 'by', "name": '排序', "value": [{"n": '时间', "v": 'time'}, {"n": '人气', "v": 'hits'}, {"n": '评分', "v": 'score'}]},
        {"key": 'plot', "name": '剧情', "value": [{"n": '全部', "v": ''}, {"n": '后宫', "v": '%E5%90%8E%E5%AE%AB'}, {"n": '校园', "v": '%E6%A0%A1%E5%9B%AD'}, {"n": '爱情', "v": '%E7%88%B1%E6%83%85'}, {"n": '热血', "v": '%E7%83%AD%E8%A1%80'}, {"n": '战斗', "v": '%E6%88%98%E6%96%97'}, {"n": '竞技', "v": '%E7%AB%9E%E6%8A%80'}, {"n": '青春', "v": '%E9%9D%92%E6%98%A5'}, {"n": '百合', "v": '%E7%99%BE%E5%90%88'}, {"n": '治愈', "v": '%E6%B2%BB%E6%84%88'}, {"n": '喜剧', "v": '%E5%96%9C%E5%89%A7'}, {"n": '穿越', "v": '%E7%A9%BF%E8%B6%8A'}, {"n": '动作', "v": '%E5%8A%A8%E4%BD%9C'}, {"n": '科幻', "v": '%E7%A7%91%E5%B9%BB'}, {"n": '奇幻', "v": '%E5%A5%87%E5%B9%BB'}, {"n": '冒险', "v": '%E5%86%92%E9%99%A9'}, {"n": '末日', "v": '%E6%9C%AB%E6%97%A5'}, {"n": '玄幻', "v": '%E7%8E%84%E5%B9%BB'}, {"n": '搞笑', "v": '%E6%90%9E%E7%AC%91'}, {"n": '重生', "v": '%E9%87%8D%E7%94%9F'}, {"n": '悬疑', "v": '%E6%82%AC%E7%96%91'}, {"n": '推理', "v": '%E6%8E%A8%E7%90%86'}, {"n": '耽美', "v": '%E8%80%BD%E7%BE%8E'}, {"n": '美少女', "v": '%E7%BE%8E%E5%B0%91%E5%A5%B3'}, {"n": '乙女向', "v": '%E4%B9%99%E5%A5%B3%E5%90%91'}, {"n": '励志', "v": '%E5%8A%B1%E5%BF%97'}, {"n": '武侠', "v": '%E6%AD%A6%E4%BE%A0'}, {"n": '恐怖', "v": '%E6%81%90%E6%80%96'}, {"n": '惊悚', "v": '%E6%83%8A%E6%82%9A'}, {"n": '运动', "v": '%E8%BF%90%E5%8A%A8'}, {"n": '萝莉', "v": '%E8%90%9D%E8%8E%89'}, {"n": '魔法', "v": '%E9%AD%94%E6%B3%95'}, {"n": '仙侠', "v": '%E4%BB%99%E4%BE%A0'}, {"n": '修仙', "v": '%E4%BF%AE%E4%BB%99'}, {"n": '剧情', "v": '%E5%89%A7%E6%83%85'}, {"n": '神魔', "v": '%E7%A5%9E%E9%AD%94'}, {"n": '机战', "v": '%E6%9C%BA%E6%88%98'}, {"n": '社会', "v": '%E7%A4%BE%E4%BC%9A'}, {"n": '职场', "v": '%E8%81%8C%E5%9C%BA'}, {"n": '犯罪', "v": '%E7%8A%AF%E7%BD%AA'}, {"n": '历史', "v": '%E5%8E%86%E5%8F%B2'}, {"n": '战争', "v": '%E6%88%98%E4%BA%89'}, {"n": '歌舞', "v": '%E6%AD%8C%E8%88%9E'}, {"n": '音乐', "v": '%E9%9F%B3%E4%B9%90'}, {"n": '西部', "v": '%E8%A5%BF%E9%83%A8'}, {"n": '灾难', "v": '%E7%81%BE%E9%9A%BE'}, {"n": '古风', "v": '%E5%8F%A4%E9%A3%8E'}, {"n": '古装', "v": '%E5%8F%A4%E8%A3%85'}, {"n": '都市', "v": '%E9%83%BD%E5%B8%82'}, {"n": '成长', "v": '%E6%88%90%E9%95%BF'}, {"n": '少儿', "v": '%E5%B0%91%E5%84%BF'}, {"n": '动画', "v": '%E5%8A%A8%E7%94%BB'}]},
        {"key": 'year', "name": '年份', "value": [{"n": '全部', "v": ''}, {"n": '2026', "v": '2026'}, {"n": '2025', "v": '2025'}, {"n": '2024', "v": '2024'}, {"n": '2023', "v": '2023'}, {"n": '2022', "v": '2022'}, {"n": '2021', "v": '2021'}, {"n": '2020', "v": '2020'}, {"n": '2019', "v": '2019'}, {"n": '2018', "v": '2018'}, {"n": '2017', "v": '2017'}, {"n": '2016', "v": '2016'}, {"n": '2015', "v": '2015'}, {"n": '2014', "v": '2014'}, {"n": '2013', "v": '2013'}, {"n": '2012', "v": '2012'}, {"n": '2011', "v": '2011'}, {"n": '2010', "v": '2010'}, {"n": '2009', "v": '2009'}, {"n": '2008', "v": '2008'}, {"n": '2007', "v": '2007'}, {"n": '2006', "v": '2006'}, {"n": '2005', "v": '2005'}, {"n": '2004', "v": '2004'}, {"n": '2003', "v": '2003'}, {"n": '2002', "v": '2002'}, {"n": '2001', "v": '2001'}, {"n": '2000', "v": '2000'}, {"n": '更早', "v": '%E6%9B%B4%E6%97%A9'}]},       
    ],
    "4": [
        {"key": 'by', "name": '排序', "value": [{"n": '时间', "v": 'time'}, {"n": '人气', "v": 'hits'}, {"n": '评分', "v": 'score'}]},
        {"key": 'plot', "name": '剧情', "value": [{"n": '全部', "v": ''}, {"n": '少儿', "v": '%E5%B0%91%E5%84%BF'}, {"n": '喜剧', "v": '%E5%96%9C%E5%89%A7'}, {"n": '动作', "v": '%E5%8A%A8%E4%BD%9C'}, {"n": '科幻', "v": '%E7%A7%91%E5%B9%BB'}, {"n": '奇幻', "v": '%E5%A5%87%E5%B9%BB'}, {"n": '爱情', "v": '%E7%88%B1%E6%83%85'}, {"n": '悬疑', "v": '%E6%82%AC%E7%96%91'}, {"n": '推理', "v": '%E6%8E%A8%E7%90%86'}, {"n": '同性', "v": '%E5%90%8C%E6%80%A7'}, {"n": '耽美', "v": '%E8%80%BD%E7%BE%8E'}, {"n": '武侠', "v": '%E6%AD%A6%E4%BE%A0'}, {"n": '恐怖', "v": '%E6%81%90%E6%80%96'}, {"n": '惊悚', "v": '%E6%83%8A%E6%82%9A'}, {"n": '运动', "v": '%E8%BF%90%E5%8A%A8'}, {"n": '冒险', "v": '%E5%86%92%E9%99%A9'}, {"n": '犯罪', "v": '%E7%8A%AF%E7%BD%AA'}, {"n": '历史', "v": '%E5%8E%86%E5%8F%B2'}, {"n": '战争', "v": '%E6%88%98%E4%BA%89'}, {"n": '歌舞', "v": '%E6%AD%8C%E8%88%9E'}, {"n": '音乐', "v": '%E9%9F%B3%E4%B9%90'}, {"n": '西部', "v": '%E8%A5%BF%E9%83%A8'}, {"n": '灾难', "v": '%E7%81%BE%E9%9A%BE'}, {"n": '短片', "v": '%E7%9F%AD%E7%89%87'}, {"n": '动画', "v": '%E5%8A%A8%E7%94%BB'}]},
        {"key": 'year', "name": '年份', "value": [{"n": '全部', "v": ''}, {"n": '2026', "v": '2026'}, {"n": '2025', "v": '2025'}, {"n": '2024', "v": '2024'}, {"n": '2023', "v": '2023'}, {"n": '2022', "v": '2022'}, {"n": '2021', "v": '2021'}, {"n": '2020', "v": '2020'}, {"n": '2019', "v": '2019'}, {"n": '2018', "v": '2018'}, {"n": '2017', "v": '2017'}, {"n": '2016', "v": '2016'}, {"n": '2015', "v": '2015'}, {"n": '2014', "v": '2014'}, {"n": '2013', "v": '2013'}, {"n": '2012', "v": '2012'}, {"n": '2011', "v": '2011'}, {"n": '2010', "v": '2010'}, {"n": '2009', "v": '2009'}, {"n": '2008', "v": '2008'}, {"n": '2007', "v": '2007'}, {"n": '2006', "v": '2006'}, {"n": '2005', "v": '2005'}, {"n": '2004', "v": '2004'}, {"n": '2003', "v": '2003'}, {"n": '2002', "v": '2002'}, {"n": '2001', "v": '2001'}, {"n": '2000', "v": '2000'}, {"n": '更早', "v": '%E6%9B%B4%E6%97%A9'}]},       
    ],
    "3": [
        {"key": 'by', "name": '排序', "value": [{"n": '时间', "v": 'time'}, {"n": '人气', "v": 'hits'}, {"n": '评分', "v": 'score'}]},
        {"key": 'plot', "name": '剧情', "value": [{"n": '全部', "v": ''}, {"n": '少儿', "v": '%E5%B0%91%E5%84%BF'}, {"n": '恶搞', "v": '%E6%81%B6%E6%90%9E'}, {"n": '烧脑', "v": '%E7%83%A7%E8%84%91'}, {"n": '喜剧', "v": '%E5%96%9C%E5%89%A7'}, {"n": '动作', "v": '%E5%8A%A8%E4%BD%9C'}, {"n": '科幻', "v": '%E7%A7%91%E5%B9%BB'}, {"n": '奇幻', "v": '%E5%A5%87%E5%B9%BB'}, {"n": '爱情', "v": '%E7%88%B1%E6%83%85'}, {"n": '同性', "v": '%E5%90%8C%E6%80%A7'}, {"n": '耽美', "v": '%E8%80%BD%E7%BE%8E'}, {"n": '悬疑', "v": '%E6%82%AC%E7%96%91'}, {"n": '推理', "v": '%E6%8E%A8%E7%90%86'}, {"n": '武侠', "v": '%E6%AD%A6%E4%BE%A0'}, {"n": '恐怖', "v": '%E6%81%90%E6%80%96'}, {"n": '惊悚', "v": '%E6%83%8A%E6%82%9A'}, {"n": '运动', "v": '%E8%BF%90%E5%8A%A8'}, {"n": '冒险', "v": '%E5%86%92%E9%99%A9'}, {"n": '犯罪', "v": '%E7%8A%AF%E7%BD%AA'}, {"n": '历史', "v": '%E5%8E%86%E5%8F%B2'}, {"n": '战争', "v": '%E6%88%98%E4%BA%89'}, {"n": '歌舞', "v": '%E6%AD%8C%E8%88%9E'}, {"n": '音乐', "v": '%E9%9F%B3%E4%B9%90'}, {"n": '西部', "v": '%E8%A5%BF%E9%83%A8'}, {"n": '灾难', "v": '%E7%81%BE%E9%9A%BE'}, {"n": '短片', "v": '%E7%9F%AD%E7%89%87'}, {"n": '动画', "v": '%E5%8A%A8%E7%94%BB'}]},
        {"key": 'year', "name": '年份', "value": [{"n": '全部', "v": ''}, {"n": '2026', "v": '2026'}, {"n": '2025', "v": '2025'}, {"n": '2024', "v": '2024'}, {"n": '2023', "v": '2023'}, {"n": '2022', "v": '2022'}, {"n": '2021', "v": '2021'}, {"n": '2020', "v": '2020'}, {"n": '2019', "v": '2019'}, {"n": '2018', "v": '2018'}, {"n": '2017', "v": '2017'}, {"n": '2016', "v": '2016'}, {"n": '2015', "v": '2015'}, {"n": '2014', "v": '2014'}, {"n": '2013', "v": '2013'}, {"n": '2012', "v": '2012'}, {"n": '2011', "v": '2011'}, {"n": '2010', "v": '2010'}, {"n": '2009', "v": '2009'}, {"n": '2008', "v": '2008'}, {"n": '2007', "v": '2007'}, {"n": '2006', "v": '2006'}, {"n": '2005', "v": '2005'}, {"n": '2004', "v": '2004'}, {"n": '2003', "v": '2003'}, {"n": '2002', "v": '2002'}, {"n": '2001', "v": '2001'}, {"n": '2000', "v": '2000'}, {"n": '更早', "v": '%E6%9B%B4%E6%97%A9'}]},       
    ],
}

# 线路 from code -> 显示名 (来自 playerconfig.js player_list, 实测)
LINE_NAMES = {
    'bfzym3u8': '暴风', 'lzm3u8': '量子', '1080zyk': '优质',
    'mp4': '精品', 'ffm3u8': '非凡', 'rym3u8': '如意', 'dyttm3u8': '天堂',
}


class Spider(Spider):
    def getName(self):
        return "OmoFun动漫"

    def init(self, extend=""):
        self.host = "https://www.omofuns.com"
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0 Safari/537.36",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Referer": self.host + "/",
        }
        self.categories = [
            {"type_id": "1", "type_name": "日漫"},
            {"type_id": "2", "type_name": "国漫"},
            {"type_id": "5", "type_name": "动画"},
            {"type_id": "24", "type_name": "剧场"},
            {"type_id": "4", "type_name": "特摄"},
            {"type_id": "3", "type_name": "美漫"},
        ]
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        # 复用宿主代理; 本地调试时可设环境变量
        proxy = os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY") or ""
        if proxy and re.match(r"^https?://", proxy):
            self.session.proxies = {"http": proxy, "https": proxy}
        self._verify_done = set()

    # ── 站点 JS 安全验证: XOR(ms timestamp) + Base64 ──────────
    def _verify_token(self):
        ts = str(int(time.time() * 1000)).encode("utf-8")
        enc = bytes(ts[i] ^ _VERIFY_KEY[i % len(_VERIFY_KEY)] for i in range(len(ts)))
        return base64.b64encode(enc).decode("ascii")

    def _clear_verify(self, url, vtype):
        """POST verify_check 清除访问过多的安全验证 (type=show/search 实测)."""
        key = (vtype, urlparse(url).netloc)
        if key in self._verify_done:
            return
        try:
            self.session.post(
                self.host + "/index.php/ajax/verify_check?type=" + vtype,
                data={"i": self._verify_token()},
                headers={"X-Requested-With": "XMLHttpRequest", "Referer": url},
                timeout=15, verify=False, proxies=self.session.proxies or None)
            self._verify_done.add(key)
        except Exception:
            pass

    def _get(self, url, referer=None, vtype="show", retry=2):
        """带安全验证自愈的请求; 全部复用 session 与 proxies."""
        for attempt in range(retry + 1):
            try:
                h = dict(self.headers)
                if referer:
                    h["Referer"] = referer
                r = self.session.get(url, headers=h, timeout=20, verify=False,
                                     proxies=self.session.proxies or None)
                r.encoding = "utf-8"
                text = r.text or ""
                if "系统安全验证" in text:
                    self._verify_done.discard((vtype, urlparse(url).netloc))
                    self._clear_verify(url, vtype)
                    time.sleep(0.2)
                    continue
                return text
            except Exception:
                if attempt >= retry:
                    return ""
                time.sleep(0.5 * (attempt + 1))
        return ""

    def _fix(self, url):
        if not url:
            return ""
        if url.startswith("//"):
            return "https:" + url
        return urljoin(self.host + "/", url)

    def _text(self, node):
        return " ".join("".join(node.xpath(".//text()")).split()) if node is not None else ""

    def _is_media(self, url):
        try:
            p = urlparse(url)
            if p.scheme not in ("http", "https"):
                return False
            if re.search(r"\.(?:m3u8|mp4)(?:$|[?#])", p.path, re.I):
                return True
            # 精品线路 CDN 直链 path 无扩展名, mime_type 在 query 中
            return bool(re.search(r"mime_type=video_mp4", p.query, re.I))
        except Exception:
            return False

    def _probe_media(self, url):
        """真直链门禁: Range 探首包, m3u8 必须 #EXTM3U, mp4 必须 ftyp/video/*."""
        if not self._is_media(url):
            return ""
        try:
            r = self.session.get(url, headers={**self.headers, "Range": "bytes=0-4095"},
                                 timeout=15, verify=False, stream=True,
                                 proxies=self.session.proxies or None)
            data = next(r.iter_content(4096), b"")
            ctype = r.headers.get("Content-Type", "").lower()
            if not r.ok:
                return ""
            if re.search(r"\.m3u8(?:$|[?#])", urlparse(r.url).path, re.I):
                return r.url if b"#EXTM3U" in data else ""
            return r.url if ("video/" in ctype or data[4:12].find(b"ftyp") >= 0) else ""
        except Exception:
            return ""

    def _extract_json_obj(self, text, anchor):
        """花括号配平提取 (player_aaaa 含嵌套 vod_data, 非贪婪正则会截断)."""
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
                    except Exception:
                        return None
        return None

    def _list(self, html):
        """列表卡片: li > a[href^=/anime/] (含 lazyload data-original 封面)."""
        tree = etree.HTML(html or "")
        out, seen = [], set()
        anchors = (tree.xpath('//ul[contains(@class,"play-list-content")]//a')
                   or tree.xpath('//a[contains(@href,"/anime/") and @data-original]')
                   or tree.xpath('//a[contains(@href,"/anime/") and .//b]'))
        for a in anchors:
            try:
                href = a.get("href", "")
                m = re.search(r"/anime/([0-9a-f]+)\.html", href)
                if not m or m.group(1) in seen:
                    continue
                vid = m.group(1)
                title = a.get("title") or ""
                if not title:
                    title = self._text(a)
                if not title or title in ("立即播放", "选择播放源"):
                    continue
                seen.add(vid)
                pc = a.get("data-original") or a.get("data-src") or ""
                marks = a.xpath('.//b/text()')
                remarks = ""
                if marks:
                    marks = [str(x).strip() for x in marks if str(x).strip()]
                    remarks = "/".join(marks[-2:])
                out.append({
                    "vod_id": vid,
                    "vod_name": title.replace("#", " ").replace("$", " "),
                    "vod_pic": self._fix(pc),
                    "vod_remarks": remarks,
                })
            except Exception:
                continue
        return out

    def _pagecount(self, html, pg):
        """真实分页: /show/{tid}--------{page}---.html 的第 8 段."""
        tree = etree.HTML(html or "")
        nums = []
        for a in tree.xpath('//a[contains(@href,"/show/")]'):
            href = a.get("href", "")
            body = href.split("/show/")[-1].replace(".html", "")
            parts = body.split("-")
            # 只取第 8 段页码; 年份在第 11 段, 不能当页数 (否则 pagecount=2026)
            if len(parts) == 12 and parts[8].isdigit():
                nums.append(int(parts[8]))
        return max(nums + [pg if pg > 0 else 1])

    def homeContent(self, filter):
        return {
            "class": self.categories,
            "list": self._list(self._get(self.host + "/", vtype="show")),
            "filters": FILTERS,
        }

    def homeVideoContent(self):
        return {"list": self._list(self._get(self.host + "/", vtype="show"))}

    def categoryContent(self, tid, pg, filter, extend):
        pg = int(pg) if str(pg).isdigit() else 1
        ext = extend if isinstance(extend, dict) else {}
        # 12 段 show URL: 0=tid 2=排序 3=剧情 8=页码 11=年份
        parts = [""] * 12
        parts[0] = str(tid)
        parts[8] = str(pg)
        plot = ext.get("plot") or ""
        year = ext.get("year") or ""
        by = ext.get("by") or ""
        if plot:
            parts[3] = quote(plot) if not re.match(r"^%[0-9A-Fa-f]{2}", plot) else plot
        if year:
            parts[11] = year
        if by:
            parts[2] = by
        url = "%s/show/%s.html" % (self.host, "-".join(parts))
        html = self._get(url, referer=self.host + "/", vtype="show")
        items = self._list(html)
        return {
            "page": pg,
            "pagecount": self._pagecount(html, pg),
            "limit": len(items) or 20,
            "total": 0,
            "list": items,
        }

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            ids = [str(i).strip() for i in ids if str(i).strip()]
        else:
            ids = [i.strip() for i in str(ids or "").split(",") if i.strip()]
        out = []
        for vid in ids:
            try:
                url = "%s/anime/%s.html" % (self.host, vid)
                html = self._get(url, referer=self.host + "/", vtype="show")
                tree = etree.HTML(html or "")
                h1 = tree.xpath('//h1//text() | //h2//text()')
                name = " ".join("".join(h1).split()) if h1 else vid
                mpic = re.search(r'data-pic="([^"]+)"', html or "")
                pic = self._fix(mpic.group(1)) if mpic else ""
                if not pic:
                    mp = tree.xpath('//meta[@property="og:image"]/@content')
                    pic = self._fix(mp[0]) if mp else ""
                # 线路面板含多层嵌套 div 与 1-50/51-100 分组, 非贪婪正则会截断,
                # 改用 lxml 直接取面板内所有 /play/ 链接 (按 DOM 顺序即线路顺序)
                groups, order, seen = {}, [], set()
                for panel in tree.xpath('//div[starts-with(@id,"playlist")]'):
                    sid = re.sub(r"\D", "", panel.get("id", ""))
                    if not sid:
                        continue
                    if sid not in groups:
                        groups[sid] = []
                        order.append(sid)
                    for a in panel.xpath('.//a[contains(@href,"/play/")]'):
                        href = a.get("href", "")
                        title = (a.get("title") or self._text(a)).strip()
                        if not href or not title or title in ("立即播放", "选择播放源"):
                            continue
                        item = "%s$%s" % (title.replace("#", " ").replace("$", " "),
                                          self._fix(href))
                        if item not in seen:
                            groups[sid].append(item)
                            seen.add(item)
                from_code = {}
                for fm in re.finditer(r'var\s+player_aaaa\s*=\s*(\{.*?\})\s*</script>',
                                      html or "", re.S):
                    try:
                        obj = json.loads(fm.group(1))
                        from_code[str(obj.get("sid", ""))] = obj.get("from", "")
                    except Exception:
                        continue
                # 线路显示名: 优先 channel-tab 文本 (与 sid 直接对应, 实测最准)
                tab_names = {}
                for sm in re.finditer(
                        r'<a[^>]*href="#playlist(\d+)"[^>]*>(.*?)</a>', html or "", re.S):
                    tab_names[sm.group(1)] = re.sub(r"<[^>]+>", "", sm.group(2)).strip()
                names = []
                urls = []
                for sid in order:
                    code = from_code.get(sid, "")
                    nm = tab_names.get(sid, "") or LINE_NAMES.get(code, "线路" + sid)
                    nm = re.sub(r"选择播放源|播放线路|展开|收起|立即播放|\d+$", "", nm).strip() or LINE_NAMES.get(code, "线路" + sid)
                    names.append(nm)
                    urls.append("#".join(groups[sid]))
                vod = {
                    "vod_id": str(vid),
                    "vod_name": name,
                    "vod_pic": pic,
                    "vod_play_from": "$$$".join(names),
                    "vod_play_url": "$$$".join(urls),
                }
                # 详情字段补充 ( MacCMS 定制模板 )
                if minfo := re.search(r'类型：([^/<\s]+(?:/[^/<\s]+)*)', html or ""):
                    vod["vod_class"] = minfo.group(1).strip()
                if marea := re.search(r'地区：([\u4e00-\u9fa5A-Za-z]+)', html or ""):
                    vod["vod_area"] = marea.group(1).strip()
                if myear := re.search(r'年份：(\d{4})', html or ""):
                    vod["vod_year"] = myear.group(1)
                if mactor := re.search(r'声优：([^<]+)', html or ""):
                    vod["vod_actor"] = mactor.group(1).strip()
                if mdesc := re.search(r'剧情[:：]\s*([^"<]+)', html or ""):
                    vod["vod_content"] = mdesc.group(1).strip()
                out.append(vod)
            except Exception:
                continue
        return {"list": out}

    def searchContent(self, key, quick, pg="1"):
        pg = int(pg) if str(pg).isdigit() else 1
        try:
            q = quote(str(key or ""))
            if pg > 1:
                url = "%s/search/-------------.html?wd=%s&page=%d" % (self.host, q, pg)
            else:
                url = "%s/search/-------------.html?wd=%s" % (self.host, q)
            html = self._get(url, referer=self.host + "/", vtype="search")
            return {"list": self._list(html), "page": pg}
        except Exception:
            return {"list": [], "page": pg}

    def _decode_premium(self, purl, html, obj):
        """精品线路 mp4: 复现 mp4.js iframe 参数, 请求 iframe 后 AES 解密 playData."""
        try:
            vd = obj.get("vod_data") or {}
            pic = str(vd.get("vod_pic") or "").strip()
            ph = "https://as.cfhls.top/"
            if re.match(r"^mac://", pic, re.I):
                bare = re.sub(r"^mac://", "", pic, flags=re.I).lstrip("/")
                um = re.search(r"(?:^|/)upload/.*$", bare, re.I)
                pic = um.group(0).lstrip("/") if um else "https://" + bare
            if pic.startswith("//"):
                pic = "https:" + pic
            if re.match(r"^https?://", pic, re.I):
                ph = ""
            else:
                pic = pic.lstrip("/")
            if not pic:
                ph = ""
            dmid = ""
            dm = re.search(r'var\s+d4ddy\s*=\s*\{[^}]*?"dmid"\s*:\s*"([^"]+)"', html or "")
            if dm:
                dmid = dm.group(1)
            # player_aaaa.url 本身是 URL 编码的 (%64%30...), 必须 unquote 后再作 iframe 参数
            premium_key = unquote(str(obj.get("url") or ""))
            params = {
                "url": premium_key,
                "dmid": dmid,
                "next": obj.get("link_next") or "",
                "name": vd.get("vod_name") or "",
                "sid": obj.get("sid") or "",
                "nid": obj.get("nid") or "",
                "ph": ph,
                "h": self.host,
                "pic": pic,
            }
            iframe = "https://art.v2player.top:8989/player/?" + urlencode(params)
            ih = self._get(iframe, referer=purl, vtype="show")
            pm = re.search(r"playData\('([^']+)','([^']+)'\)", ih or "")
            if not pm:
                return ""
            plain = _aes_decrypt(pm.group(1), _AES_KEY, bytes.fromhex(pm.group(2)))
            media = plain.decode("utf-8", "replace")
            return media if media.startswith(("http://", "https://")) else ""
        except Exception:
            return ""

    def playerContent(self, flag, id, vipFlags):
        # id 为集数播放页 URL (detailContent 写入的完整链接)
        try:
            purl = self._fix(id)
            if not purl:
                return {"parse": 1, "url": "", "header": self.headers}
            html = self._get(purl, referer=self.host + "/", vtype="show")
            obj = self._extract_json_obj(html, "player_aaaa")
            if obj is None:
                return {"parse": 1, "url": purl, "header": self.headers}
            raw = obj.get("url") or obj.get("url_next") or ""
            media = unquote(raw)
            # 精品线路: url = 32位hex_N, 由 iframe 的 playData() AES-CBC 解密
            if re.match(r"^[0-9a-fA-F]{32}(?:_\d+)?$", media):
                media = self._decode_premium(purl, html, obj) or ""
            # 站点对 url 做 URL 编码; unquote 后应为 http(s) 直链
            if not media.lower().startswith(("http://", "https://")):
                return {"parse": 1, "url": purl, "header": self.headers}
            # 部分 CDN 路径含 IE 风格 %uXXXX (中文集数), 转为标准 UTF-8 percent 编码
            media = re.sub(r"%u([0-9a-fA-F]{4})",
                           lambda m: quote(chr(int(m.group(1), 16))), media)
            ok = self._probe_media(media)
            if ok:
                return {"parse": 0, "url": ok, "header": self.headers}
            return {"parse": 1, "url": media, "header": self.headers}
        except Exception:
            return {"parse": 1, "url": "", "header": self.headers}
