import json

from utils.config import AppConfig, ProviderConfig, load_accounts_config


def test_builtin_provider_profile_persistence_defaults(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	config = AppConfig.load_from_env()

	assert config.providers['anyrouter'].persist_profile is True
	assert config.providers['agentrouter'].persist_profile is False


def test_builtin_anyrouter_uses_newapi_v1_defaults(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)

	config = AppConfig.load_from_env()
	anyrouter = config.providers['anyrouter']

	assert anyrouter.domain == 'https://anyrouter.top'
	assert anyrouter.login_path == '/sign-in'
	assert anyrouter.login_api_path == '/api/user/login'
	assert anyrouter.sign_in_path == '/api/user/checkin'
	assert anyrouter.user_info_path == '/api/user/self'
	assert anyrouter.bypass_method == 'waf_cookies'
	assert set(anyrouter.waf_cookie_names) == {'acw_tc', 'cdn_sec_tc', 'acw_sc__v2'}
	assert anyrouter.api_login is True


def test_provider_profile_persistence_can_override_builtin(monkeypatch):
	monkeypatch.setenv(
		'PROVIDERS',
		json.dumps(
			{
				'anyrouter': {'domain': 'https://anyrouter.top', 'persist_profile': False},
				'agentrouter': {'domain': 'https://agentrouter.org', 'persist_profile': True},
			}
		),
	)

	config = AppConfig.load_from_env()

	assert config.providers['anyrouter'].persist_profile is False
	assert config.providers['agentrouter'].persist_profile is True


def test_provider_partial_override_inherits_domain_and_defaults(monkeypatch):
	monkeypatch.setenv('PROVIDERS', json.dumps({'anyrouter': {'use_proxy': True}}))

	config = AppConfig.load_from_env()
	anyrouter = config.providers['anyrouter']

	assert anyrouter.domain == 'https://anyrouter.top'
	assert anyrouter.sign_in_path == '/api/user/checkin'
	assert anyrouter.api_login is True
	assert anyrouter.use_proxy is True


def test_custom_provider_profile_persistence_defaults_to_false(monkeypatch):
	monkeypatch.setenv('PROVIDERS', json.dumps({'custom': {'domain': 'https://custom.example.com'}}))

	config = AppConfig.load_from_env()

	assert config.providers['custom'].persist_profile is False
	assert config.providers['custom'].api_login is False


def test_provider_from_dict_inherits_profile_persistence_from_defaults():
	defaults = ProviderConfig(name='custom', domain='https://old.example.com', persist_profile=True)

	provider = ProviderConfig.from_dict(
		'custom',
		{'domain': 'https://new.example.com'},
		defaults=defaults,
	)

	assert provider.persist_profile is True


def test_load_accounts_config_supports_access_token_and_strips_bearer(monkeypatch):
	monkeypatch.setenv(
		'ANYROUTER_ACCOUNTS',
		json.dumps(
			[
				{'name': 'PAT 账号', 'access_token': 'Bearer pat_secret_123'},
				{'name': '账密账号', 'username': 'alice', 'password': 'secret'},
				{'name': '邮箱账号', 'email': 'bob@example.com', 'password': 'secret'},
				{'name': 'Cookie 账号', 'provider': 'agentrouter', 'cookies': {'session': 'abc'}, 'api_user': '12345'},
			]
		),
	)

	accounts = load_accounts_config()

	assert accounts is not None
	assert len(accounts) == 4
	assert accounts[0].has_access_token() is True
	assert accounts[0].access_token == 'pat_secret_123'
	assert accounts[1].has_login_credentials() is True
	assert accounts[1].get_login_identifier() == 'alice'
	assert accounts[2].has_login_credentials() is True
	assert accounts[2].get_login_identifier() == 'bob@example.com'
	assert accounts[3].cookies == {'session': 'abc'}
	assert accounts[3].api_user == '12345'


def test_load_accounts_config_rejects_missing_credentials_or_cookie_without_api_user(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'name': 'Invalid', 'access_token': '   '}]))
	assert load_accounts_config() is None

	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'name': 'CookieOnly', 'cookies': {'session': 'abc'}}]))
	assert load_accounts_config() is None
