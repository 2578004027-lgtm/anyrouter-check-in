"""Read official session-management state using verified cached login sessions."""

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx

import checkin
from utils.auth_cache import AuthTokenCache
from utils.config import AppConfig, load_accounts_config


async def main():
	cache = AuthTokenCache.from_env()
	if cache is None:
		raise ValueError('Encrypted session cache is required')
	provider = AppConfig.load_from_env().get_provider('anyrouter')
	if provider is None or provider.domain != 'https://anyrouter.top':
		raise ValueError('Unexpected provider origin')
	results = []
	for account in load_accounts_config() or []:
		if account.provider != 'anyrouter':
			continue
		row = {'account': account.email, 'inspected': False}
		token = cache.get(provider.domain, account.email or '')
		if not token:
			row['error'] = 'no_verified_cached_session'
		else:
			try:
				waf = await checkin.prepare_cookies(account.email, provider, {})
				if waf is None:
					raise ValueError('site_not_ready')
				with httpx.Client(http2=True, timeout=30) as client:
					client.cookies.update(waf)
					headers = {
						'Authorization': 'Bearer ' + token,
						'Accept': 'application/json',
						'Origin': provider.domain,
						'Referer': provider.domain + '/security',
					}
					own = client.get(provider.domain + '/api/user/self', headers=headers)
					own_body = own.json()
					user = own_body.get('data', {})
					if (
						own.status_code != 200
						or own_body.get('success') is not True
						or account.email not in (user.get('username'), user.get('email'))
					):
						row['error'] = 'identity_not_verified'
					else:
						response = client.get(provider.domain + '/api/user/auth/sessions', headers=headers)
						row['http'] = response.status_code
						body = response.json()
						data = body.get('data')
						row['top_keys'] = sorted(body) if isinstance(body, dict) else []
						if isinstance(data, dict):
							row['data_keys'] = sorted(data)
						sessions = (
							data
							if isinstance(data, list)
							else (data.get('sessions') if isinstance(data, dict) else None)
						)
						if response.status_code == 200 and body.get('success') is True and isinstance(sessions, list):
							row['inspected'] = True
							row['session_count'] = len(sessions)
							row['sessions'] = [
								{
									'current': item.get('current'),
									'field_names': sorted(item),
									'login_method': item.get('login_method'),
									'created_at': item.get('created_at'),
									'expires_at': item.get('expires_at'),
								}
								for item in sessions
								if isinstance(item, dict)
							]
						else:
							row['error'] = 'session_list_not_verified'
			except Exception as error:
				row['error'] = type(error).__name__
		results.append(row)
		print('[SESSION_INSPECT] ' + json.dumps(row, ensure_ascii=False), flush=True)
	Path('session-inspection.json').write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')


if __name__ == '__main__':
	asyncio.run(main())
