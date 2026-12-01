import httpx
import pytest

import checkin
from utils.config import AccountConfig, AppConfig


def _mock_httpx_client(monkeypatch, handler):
	real_client = httpx.Client
	transport = httpx.MockTransport(handler)

	def fake_client(**kwargs):
		kwargs.pop('http2', None)
		kwargs['transport'] = transport
		return real_client(**kwargs)

	monkeypatch.setattr(checkin.httpx, 'Client', fake_client)
	monkeypatch.setattr('checkin.get_waf_cookies_fast', lambda *args, **kwargs: {'acw_sc__v2': 'mock_waf'})


@pytest.mark.asyncio
async def test_check_in_account_with_access_token_success(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	calls = []
	self_calls = 0

	def handler(request: httpx.Request) -> httpx.Response:
		nonlocal self_calls
		calls.append((request.method, request.url.path, request.headers.get('Authorization')))
		if request.url.path == '/api/user/self':
			self_calls += 1
			quota = 50_000_000 if self_calls == 1 else 62_500_000
			return httpx.Response(200, json={'success': True, 'data': {'quota': quota, 'used_quota': 5_000_000}})
		if request.url.path == '/api/user/checkin' and request.method == 'POST':
			return httpx.Response(
				200,
				json={
					'success': True,
					'message': 'Check-in successful',
					'data': {'quota_awarded': 12_500_000, 'checkin_date': '2026-12-01'},
				},
			)
		return httpx.Response(404, json={'success': False, 'message': 'not found'})

	_mock_httpx_client(monkeypatch, handler)
	app_config = AppConfig.load_from_env()
	account = AccountConfig(name='Main PAT', access_token='pat_abc123', provider='anyrouter')

	success, before, after = await checkin.check_in_account(account, 0, app_config)

	assert success is True
	assert before is not None and before['quota'] == 100.0
	assert after is not None and after['quota'] == 125.0
	assert calls == [
		('GET', '/api/user/self', 'Bearer pat_abc123'),
		('POST', '/api/user/checkin', 'Bearer pat_abc123'),
		('GET', '/api/user/self', 'Bearer pat_abc123'),
	]


@pytest.mark.asyncio
async def test_check_in_account_with_minimal_wallet_write_scope_still_succeeds(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	def handler(request: httpx.Request) -> httpx.Response:
		if request.url.path == '/api/user/self':
			return httpx.Response(
				403,
				json={
					'success': False,
					'code': 'ACCESS_TOKEN_SCOPE_DENIED',
					'message': 'The access token lacks the required permission: profile:read',
				},
			)
		if request.url.path == '/api/user/checkin' and request.method == 'POST':
			return httpx.Response(200, json={'success': False, 'message': 'Already checked in today'})
		return httpx.Response(404)

	_mock_httpx_client(monkeypatch, handler)
	app_config = AppConfig.load_from_env()
	account = AccountConfig(name='Minimal PAT', access_token='pat_wallet_only', provider='anyrouter')

	success, before, after = await checkin.check_in_account(account, 0, app_config)

	assert success is True
	assert before is not None and before['success'] is False
	assert 'profile:read' in before['error']
	assert after is not None and after['success'] is False


@pytest.mark.asyncio
async def test_check_in_account_with_api_login_jwt(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	calls = []

	def handler(request: httpx.Request) -> httpx.Response:
		calls.append((request.method, request.url.path, request.headers.get('Authorization')))
		if request.url.path == '/api/user/login' and request.method == 'POST':
			return httpx.Response(
				200,
				json={
					'success': True,
					'message': '',
					'data': {
						'access_token': 'jwt_short_lived_token',
						'token_type': 'Bearer',
						'user': {'id': 42},
					},
				},
			)
		if request.url.path == '/api/user/self':
			assert request.headers.get('Authorization') == 'Bearer jwt_short_lived_token'
			return httpx.Response(200, json={'success': True, 'data': {'quota': 50_000_000, 'used_quota': 0}})
		if request.url.path == '/api/user/checkin' and request.method == 'POST':
			assert request.headers.get('Authorization') == 'Bearer jwt_short_lived_token'
			return httpx.Response(200, json={'success': True, 'data': {'quota_awarded': 12_500_000}})
		return httpx.Response(404)

	_mock_httpx_client(monkeypatch, handler)
	app_config = AppConfig.load_from_env()
	account = AccountConfig(name='Password User', username='alice', password='pw', provider='anyrouter')

	success, before, after = await checkin.check_in_account(account, 0, app_config)

	assert success is True
	assert before is not None and before['success'] is True
	assert after is not None and after['success'] is True
	assert calls[0] == ('POST', '/api/user/login', None)
	assert calls[2] == ('POST', '/api/user/checkin', 'Bearer jwt_short_lived_token')


@pytest.mark.asyncio
async def test_api_login_returns_false_on_2fa_challenge_or_invalid_token(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	def handler(request: httpx.Request) -> httpx.Response:
		if request.url.path == '/api/user/login':
			return httpx.Response(200, json={'success': True, 'data': {'require_2fa': True}})
		return httpx.Response(401, json={'success': False, 'message': 'Unauthorized, invalid access token'})

	_mock_httpx_client(monkeypatch, handler)
	app_config = AppConfig.load_from_env()
	account = AccountConfig(name='2FA User', email='alice@example.com', password='pw', provider='anyrouter')

	success, before, after = await checkin.check_in_account(account, 0, app_config)

	assert success is False
	assert before is None
	assert after is None


@pytest.mark.asyncio
async def test_check_in_fails_cleanly_on_401_invalid_access_token(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	def handler(request: httpx.Request) -> httpx.Response:
		return httpx.Response(
			401,
			json={
				'code': 'AUTH_UNAUTHORIZED',
				'message': 'Unauthorized, invalid access token',
				'success': False,
			},
		)

	_mock_httpx_client(monkeypatch, handler)
	app_config = AppConfig.load_from_env()
	account = AccountConfig(name='Expired PAT', access_token='bad_token', provider='anyrouter')

	success, before, after = await checkin.check_in_account(account, 0, app_config)

	assert success is False
	assert before is not None and 'invalid access token' in before['error']
	assert after is not None and 'invalid access token' in after['error']
