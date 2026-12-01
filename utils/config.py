#!/usr/bin/env python3
"""
配置管理模块
"""

import json
import os
from dataclasses import dataclass
from typing import Dict, List, Literal


@dataclass
class ProviderConfig:
	"""Provider 配置"""

	name: str
	domain: str
	login_path: str = '/login'
	login_api_path: str = '/api/user/login'
	sign_in_path: str | None = '/api/user/sign_in'
	user_info_path: str = '/api/user/self'
	api_user_key: str = 'new-api-user'
	bypass_method: Literal['waf_cookies'] | None = None
	waf_cookie_names: List[str] | None = None
	use_proxy: bool = False
	persist_profile: bool = False
	api_login: bool = False

	def __post_init__(self):
		required_waf_cookies = set()
		if self.waf_cookie_names and isinstance(self.waf_cookie_names, List):
			for item in self.waf_cookie_names:
				name = '' if not item or not isinstance(item, str) else item.strip()
				if not name:
					print(f'[WARNING] Found invalid WAF cookie name: {item}')
					continue

				required_waf_cookies.add(name)

		if not required_waf_cookies:
			self.bypass_method = None

		self.waf_cookie_names = list(required_waf_cookies)

	@classmethod
	def from_dict(cls, name: str, data: dict, *, defaults: 'ProviderConfig | None' = None) -> 'ProviderConfig':
		"""从字典创建 ProviderConfig

		配置格式:
		- 基础: {"domain": "https://example.com"}
		- 完整: {"domain": "https://example.com", "login_path": "/sign-in", "sign_in_path": "/api/user/checkin", ...}
		"""
		default_use_proxy = defaults.use_proxy if defaults else False
		default_persist_profile = defaults.persist_profile if defaults else False
		default_api_login = defaults.api_login if defaults else False
		domain = data.get('domain', defaults.domain) if defaults else data['domain']
		return cls(
			name=name,
			domain=domain,
			login_path=data.get('login_path', defaults.login_path if defaults else '/login'),
			login_api_path=data.get('login_api_path', defaults.login_api_path if defaults else '/api/user/login'),
			sign_in_path=data.get('sign_in_path', defaults.sign_in_path if defaults else '/api/user/sign_in'),
			user_info_path=data.get('user_info_path', defaults.user_info_path if defaults else '/api/user/self'),
			api_user_key=data.get('api_user_key', defaults.api_user_key if defaults else 'new-api-user'),
			bypass_method=data.get('bypass_method', defaults.bypass_method if defaults else None),
			waf_cookie_names=data.get('waf_cookie_names', defaults.waf_cookie_names if defaults else None),
			use_proxy=data.get('use_proxy', default_use_proxy),
			persist_profile=data.get('persist_profile', default_persist_profile),
			api_login=data.get('api_login', default_api_login),
		)

	def needs_waf_cookies(self) -> bool:
		"""判断是否需要获取 WAF cookies"""
		return self.bypass_method == 'waf_cookies'

	def needs_manual_check_in(self) -> bool:
		"""判断是否需要手动调用签到接口"""
		return self.sign_in_path is not None


@dataclass
class AppConfig:
	"""应用配置"""

	providers: Dict[str, ProviderConfig]

	@classmethod
	def load_from_env(cls) -> 'AppConfig':
		"""从环境变量加载配置"""
		providers = {
			'anyrouter': ProviderConfig(
				name='anyrouter',
				domain='https://anyrouter.top',
				login_path='/sign-in',
				login_api_path='/api/user/login',
				sign_in_path='/api/user/checkin',
				user_info_path='/api/user/self',
				api_user_key='new-api-user',
				bypass_method='waf_cookies',
				waf_cookie_names=['acw_tc', 'cdn_sec_tc', 'acw_sc__v2'],
				use_proxy=False,
				persist_profile=True,
				api_login=True,
			),
			'agentrouter': ProviderConfig(
				name='agentrouter',
				domain='https://agentrouter.org',
				login_path='/login',
				login_api_path='/api/user/login',
				sign_in_path=None,  # 无需签到接口，查询用户信息时自动完成签到
				user_info_path='/api/user/self',
				api_user_key='new-api-user',
				bypass_method='waf_cookies',
				waf_cookie_names=['acw_tc'],
				use_proxy=True,
				persist_profile=False,
				api_login=False,
			),
		}

		# 尝试从环境变量加载自定义 providers
		providers_str = os.getenv('PROVIDERS')
		if providers_str:
			try:
				providers_data = json.loads(providers_str)

				if not isinstance(providers_data, dict):
					print('[WARNING] PROVIDERS must be a JSON object, ignoring custom providers')
					return cls(providers=providers)

				# 解析自定义 providers,会覆盖默认配置
				for name, provider_data in providers_data.items():
					try:
						providers[name] = ProviderConfig.from_dict(
							name,
							provider_data,
							defaults=providers.get(name),
						)
					except Exception as e:
						print(f'[WARNING] Failed to parse provider "{name}": {e}, skipping')
						continue

				print(f'[INFO] Loaded {len(providers_data)} custom provider(s) from PROVIDERS environment variable')
			except json.JSONDecodeError as e:
				print(
					f'[WARNING] Failed to parse PROVIDERS environment variable: {e}, using default configuration only'
				)
			except Exception as e:
				print(f'[WARNING] Error loading PROVIDERS: {e}, using default configuration only')

		return cls(providers=providers)

	def get_provider(self, name: str) -> ProviderConfig | None:
		"""获取指定 provider 配置"""
		return self.providers.get(name)


@dataclass
class AccountConfig:
	"""账号配置"""

	cookies: dict | str | None = None
	api_user: str | None = None
	provider: str = 'anyrouter'
	name: str | None = None
	username: str | None = None
	email: str | None = None
	password: str | None = None
	access_token: str | None = None

	@staticmethod
	def _normalize_optional_str(value: object) -> str | None:
		if not isinstance(value, str):
			return None
		stripped = value.strip()
		return stripped if stripped else None

	@classmethod
	def normalize_access_token(cls, value: object) -> str | None:
		token = cls._normalize_optional_str(value)
		if not token:
			return None
		if token.lower().startswith('bearer '):
			token = token[7:].strip()
		return token if token else None

	@classmethod
	def from_dict(cls, data: dict, index: int) -> 'AccountConfig':
		"""从字典创建 AccountConfig"""
		provider = data.get('provider', 'anyrouter')
		name = data.get('name', f'Account {index + 1}')
		api_user_raw = data.get('api_user')
		api_user = str(api_user_raw).strip() if api_user_raw is not None and str(api_user_raw).strip() else None

		return cls(
			cookies=data.get('cookies'),
			api_user=api_user,
			provider=provider,
			name=name if name else None,
			username=cls._normalize_optional_str(data.get('username')),
			email=cls._normalize_optional_str(data.get('email')),
			password=data.get('password') if isinstance(data.get('password'), str) and data.get('password') else None,
			access_token=cls.normalize_access_token(data.get('access_token')),
		)

	def has_access_token(self) -> bool:
		"""是否配置了个人访问令牌（PAT）"""
		return bool(self.access_token)

	def get_login_identifier(self) -> str | None:
		"""获取账密登录标识（优先 username，兼容 email）"""
		return self.username or self.email

	def has_login_credentials(self) -> bool:
		"""是否配置了用户名/邮箱密码登录"""
		return bool(self.get_login_identifier() and self.password)

	def get_display_name(self, index: int) -> str:
		"""获取显示名称"""
		return self.name if self.name else f'Account {index + 1}'


def load_accounts_config() -> list[AccountConfig] | None:
	"""从环境变量加载账号配置"""
	accounts_str = os.getenv('ANYROUTER_ACCOUNTS')
	if not accounts_str:
		print('ERROR: ANYROUTER_ACCOUNTS environment variable not found')
		return None

	try:
		accounts_data = json.loads(accounts_str)
	except json.JSONDecodeError as e:
		print(f'ERROR: ANYROUTER_ACCOUNTS JSON 解析失败: {e}')
		print('HINT: 常见原因 - 末尾多余逗号、使用了单引号、包含注释、或换行格式问题')
		return None

	try:
		if not isinstance(accounts_data, list):
			print('ERROR: Account configuration must use array format [{}]')
			return None

		accounts = []
		for i, account_dict in enumerate(accounts_data):
			if not isinstance(account_dict, dict):
				print(f'ERROR: Account {i + 1} configuration format is incorrect')
				return None

			has_access_token = bool(AccountConfig.normalize_access_token(account_dict.get('access_token')))
			has_login = bool(
				(
					AccountConfig._normalize_optional_str(account_dict.get('username'))
					or AccountConfig._normalize_optional_str(account_dict.get('email'))
				)
				and isinstance(account_dict.get('password'), str)
				and account_dict.get('password')
			)
			has_cookies = 'cookies' in account_dict and bool(account_dict['cookies'])

			if not has_access_token and not has_login and not has_cookies:
				print(f'ERROR: Account {i + 1} must configure access_token, username/email + password, or cookies')
				return None

			if not has_access_token and not has_login and 'api_user' not in account_dict:
				print(
					f'ERROR: Account {i + 1} missing required field (api_user) - only access_token or username/email+password can omit it'
				)
				return None

			if 'name' in account_dict and not account_dict['name']:
				print(f'ERROR: Account {i + 1} name field cannot be empty')
				return None

			accounts.append(AccountConfig.from_dict(account_dict, i))

		return accounts
	except Exception as e:
		print(f'ERROR: Account configuration format is incorrect: {e}')
		return None
