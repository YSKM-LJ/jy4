"""
核心逆向参数：w = _ᖗᕿᕾᖈ[_ᕺᖀᖈᖆ(119)](u) + _
    _：看见 setPublic 以及258位公钥 和 "10001"，确定是一个RSA加密，n是四次随机数拼接传入RSA
    u：key是同上的16位 n值，iv是 "0000000000000000"，加密的字符串是传入的params1

"""
import os
os.environ["PYTHONUTF8"] = "1"
import requests, json, random, re, time, execjs
from ddddocr import DdddOcr



class Spider(object):
    def __init__(self):
        self.url1 = "https://gcaptcha4.geetest.com/load"
        self.url2 = "https://gcaptcha4.geetest.com/verify"
        self.headers = {
            "Accept": "*/*",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "Pragma": "no-cache",
            "Referer": "https://gt4.geetest.com/",
            "Sec-Fetch-Dest": "script",
            "Sec-Fetch-Mode": "no-cors",
            "Sec-Fetch-Site": "same-site",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
            "sec-ch-ua": "\"Not;A=Brand\";v=\"8\", \"Chromium\";v=\"150\", \"Google Chrome\";v=\"150\"",
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": "\"Windows\""
        }
        self.cookies = {
            "captcha_v4_user": "6f4eecdb3d35469e98b3895d711041c8",
            "language": "zh",
            "sensorsdata2015jssdkcross": "%7B%22distinct_id%22%3A%2219fa227443b8b0-063aecf78074de4-26071951-1821369-19fa227443c1eb2%22%2C%22first_id%22%3A%22%22%2C%22props%22%3A%7B%22%24latest_traffic_source_type%22%3A%22%E7%9B%B4%E6%8E%A5%E6%B5%81%E9%87%8F%22%2C%22%24latest_search_keyword%22%3A%22%E6%9C%AA%E5%8F%96%E5%88%B0%E5%80%BC_%E7%9B%B4%E6%8E%A5%E6%89%93%E5%BC%80%22%2C%22%24latest_referrer%22%3A%22%22%2C%22%24latest_landing_page%22%3A%22https%3A%2F%2Fwww.geetest.com%2Fadaptive-captcha%22%2C%22%24latest_utm_source%22%3A%22baidu%22%2C%22%24latest_utm_medium%22%3A%22cpc%22%2C%22%24latest_utm_campaign%22%3A%22%E7%99%BE%E5%BA%A6SEM%22%2C%22%24latest_utm_content%22%3A%22%E5%93%81%E7%89%8C%E8%AF%8D%E7%B3%BB%E5%88%97%22%2C%22%24latest_utm_term%22%3A%22%E6%9E%81%E9%AA%8C%22%7D%2C%22%24device_id%22%3A%2219fa227443b8b0-063aecf78074de4-26071951-1821369-19fa227443c1eb2%22%7D",
            "Hm_lvt_25b04a5e7a64668b9b88e2711fb5f0c4": "1785131910,1785556078,1785718426,1785814893"
        }
        self.ocr = self.ocr = DdddOcr()

        with open("js_code.js", 'r', encoding="utf-8") as f:
            self.ctx = execjs.compile(f.read())

    def get_moveX(self, slice_url, bg_url):
        slide_bytes = requests.get(slice_url).content
        bg_bytes = requests.get(bg_url).content
        res = self.ocr.slide_match(slide_bytes, bg_bytes, simple_target=True)
        if res:
            gap_x = res['target'][0]
            print(f'缺口x坐标: {gap_x}')
            return gap_x
        else:
            print("识别失败")


    def get_challenge(self):
        """
        获取challenge参数用于请求load接口
        :return:
        """
        def repl(match):
            c = match.group(0)
            r = random.randint(0, 15)  # 0~15
            if c == 'x':
                v = r
            else:  # c == 'y'
                v = (r & 0x3) | 0x8  # 8~11 (0x8~0xb)
            return format(v, 'x')  # 转为十六进制小写字符串

        template = 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'
        return re.sub(r'[xy]', repl, template)

    def get_img_par(self, challenge):
        """
        请求load接口后获取一系列参数用于请求verify接口
        :param challenge:
        :param time:
        :return:
        """
        params = {
            "callback": f"geetest_{int(time.time() * 1000)}",
            "captcha_id": "54088bb07d2df3c46b79f80300b0abbe",
            "challenge": challenge,
            "client_type": "web",
            "risk_type": "slide",
            "lang": "zh"
        }
        response = requests.get(self.url1, headers=self.headers, cookies=self.cookies, params=params)
        # print(response.text)
        print("load接口===>", response.status_code)

        response_json = json.loads(re.search(r'geetest_\d+\((\{.*\})\)', response.text).group(1))
        # print(response_json)
        lot_number = response_json['data']['lot_number']
        payload = response_json['data']['payload']
        process_token = response_json['data']['process_token']
        slice_url = "https://static.geetest.com/" + response_json['data']['slice']
        bg_url = "https://static.geetest.com/" + response_json['data']['bg']
        version = response_json['data']['pow_detail']['version']
        bits = response_json['data']['pow_detail']['bits']
        hashfunc = response_json['data']['pow_detail']['hashfunc']
        datetime = response_json['data']['pow_detail']['datetime']
        return params['captcha_id'], lot_number, payload, process_token, slice_url, bg_url, version, bits, hashfunc, datetime

    def fetch_verify(self, captcha_id, lot_number, payload, process_token, moveX, version, bits, hashfunc, datetime):
        w = self.ctx.call("get_w", moveX, lot_number, version, bits, hashfunc, datetime, captcha_id)
        # print(w)

        params = {
            "callback": f"geetest_{int(time.time() * 1000)}",
            "captcha_id": captcha_id,
            "client_type": "web",
            "lot_number": lot_number,
            "risk_type": "slide",
            "payload": payload,
            "process_token": process_token,
            "payload_protocol": "1",
            "pt": "1",
            "w": w
        }
        # print(params)
        for i in range(50):
            response = requests.get(self.url2, headers=self.headers, cookies=self.cookies, params=params)
            print(response.text)
            print(response)

    def main(self):
        challenge = self.get_challenge()
        captcha_id, lot_number, payload, process_token, slice_url, bg_url, version, bits, hashfunc, datetime = self.get_img_par(challenge)
        print(slice_url)
        print(bg_url)
        moveX = self.get_moveX(slice_url, bg_url)
        self.fetch_verify(captcha_id, lot_number, payload, process_token, moveX,version, bits, hashfunc, datetime)


if __name__ == '__main__':
    s = Spider()
    s.main()


