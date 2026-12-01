import httpx

from utils.waf import extract_and_solve_waf, get_waf_cookies_fast, solve_acw_sc_v2


def test_solve_acw_sc_v2():
	# Known arg1 from Aliyun WAF
	arg1 = 'CA3C1A47783D2E5B70B58A3EBFF809E0CAB0F87A'
	result = solve_acw_sc_v2(arg1)
	assert isinstance(result, str)
	assert len(result) == 40
	assert all(c in '0123456789abcdef' for c in result)


def test_extract_and_solve_waf():
	html = "<html><script>var arg1='CA3C1A47783D2E5B70B58A3EBFF809E0CAB0F87A';</script></html>"
	result = extract_and_solve_waf(html)
	assert result is not None
	assert len(result) == 40


def test_extract_and_solve_waf_none():
	assert extract_and_solve_waf('') is None
	assert extract_and_solve_waf('<html><body>Normal Page</body></html>') is None


def test_get_waf_cookies_fast_mock(monkeypatch):
	class MockResponse:
		text = "<html><script>var arg1='CA3C1A47783D2E5B70B58A3EBFF809E0CAB0F87A';</script></html>"
		cookies = {'acw_tc': 'test_tc'}

	class MockClient:
		def __init__(self, **kwargs):
			pass

		def __enter__(self):
			return self

		def __exit__(self, exc_type, exc_val, exc_tb):
			pass

		def get(self, url, **kwargs):
			return MockResponse()

	monkeypatch.setattr(httpx, 'Client', MockClient)
	cookies = get_waf_cookies_fast('https://example.com')
	assert cookies['acw_tc'] == 'test_tc'
	assert 'acw_sc__v2' in cookies
	assert len(cookies['acw_sc__v2']) == 40
