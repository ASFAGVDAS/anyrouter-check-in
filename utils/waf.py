"""WAF (Aliyun / SafeLine) challenge solver and bypass utilities."""

import re

import httpx

from utils.debug import debug_print


def solve_acw_sc_v2(arg1: str) -> str:
	"""Solve Aliyun WAF JavaScript challenge for acw_sc__v2 cookie."""
	m = [
		0xF,
		0x23,
		0x1D,
		0x18,
		0x21,
		0x10,
		0x1,
		0x26,
		0xA,
		0x9,
		0x13,
		0x1F,
		0x28,
		0x1B,
		0x16,
		0x17,
		0x19,
		0xD,
		0x6,
		0xB,
		0x27,
		0x12,
		0x14,
		0x8,
		0xE,
		0x15,
		0x20,
		0x1A,
		0x2,
		0x1E,
		0x7,
		0x4,
		0x11,
		0x5,
		0x3,
		0x1C,
		0x22,
		0x25,
		0xC,
		0x24,
	]
	p = '3000176000856006061501533003690027800375'
	q = [''] * len(m)
	for x in range(len(arg1)):
		y = arg1[x]
		for z in range(len(m)):
			if m[z] == x + 1:
				q[z] = y
	u = ''.join(q)
	v = ''
	for x in range(0, min(len(u), len(p)), 2):
		val_u = int(u[x : x + 2], 16)
		val_p = int(p[x : x + 2], 16)
		xor_val = hex(val_u ^ val_p)[2:]
		if len(xor_val) == 1:
			xor_val = '0' + xor_val
		v += xor_val
	return v


def extract_and_solve_waf(html_or_text: str) -> str | None:
	"""Extract arg1 from HTML and compute acw_sc__v2 cookie value."""
	if not html_or_text or 'arg1=' not in html_or_text:
		return None
	match = re.search(r"arg1=['\"]([A-F0-9]+)['\"]", html_or_text, re.IGNORECASE)
	if not match:
		return None
	try:
		return solve_acw_sc_v2(match.group(1))
	except Exception as e:
		debug_print(f'[WAF] Failed to solve acw_sc__v2: {e}')
		return None


def get_waf_cookies_fast(domain: str, headers: dict | None = None, proxy: str | None = None) -> dict[str, str]:
	"""Lightweight HTTP-based WAF challenge resolver (no browser required)."""
	cookies: dict[str, str] = {}
	req_headers = {
		'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
		'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
	}
	if headers:
		req_headers.update(headers)

	client_kwargs = {'timeout': 15.0, 'follow_redirects': True}
	if proxy:
		client_kwargs['proxy'] = proxy

	try:
		with httpx.Client(**client_kwargs) as client:
			resp = client.get(domain, headers=req_headers)
			for k, v in resp.cookies.items():
				cookies[k] = v

			cookie_val = extract_and_solve_waf(resp.text)
			if cookie_val:
				cookies['acw_sc__v2'] = cookie_val
				debug_print(f'[WAF] Solved acw_sc__v2 via fast solver: {cookie_val[:10]}...')
	except Exception as e:
		debug_print(f'[WAF] Fast WAF bypass failed: {e}')

	return cookies
