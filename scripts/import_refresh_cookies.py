"""Validate supplied cookies and import only server-verified identities."""

import asyncio
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx

import checkin
from utils.auth_cache import AuthTokenCache
from utils.config import AppConfig, load_accounts_config


def import_cookie(client, cache, provider, expected: set[str], value: str, index: int) -> dict:
	row = {'index': index, 'imported': False}
	client.cookies.set('new_api_refresh', value, domain='anyrouter.top', path='/api/user/auth')
	headers = {'Accept': 'application/json', 'Origin': provider.domain, 'Referer': provider.domain + '/security'}
	response = client.post(provider.domain + '/api/user/auth/refresh', headers=headers, timeout=30)
	row['http'] = response.status_code
	body = response.json()
	data = body.get('data', {})
	user = data.get('user', {})
	token = data.get('access_token')
	valid = (
		response.status_code == 200
		and body.get('success') is True
		and isinstance(token, str)
		and token
		and user.get('id')
	)
	identity = next((name for name in expected if name in (user.get('username'), user.get('email'))), None)
	if not valid or not identity:
		row['error'] = 'refresh_rejected_or_unexpected_identity'
		return row
	if os.getenv('GITHUB_ACTIONS') == 'true':
		print(f'::add-mask::{token}', flush=True)
	headers['Authorization'] = 'Bearer ' + token
	self_response = client.get(provider.domain + '/api/user/self', headers=headers, timeout=30)
	self_body = self_response.json()
	self_user = self_body.get('data', {})
	if (
		self_response.status_code != 200
		or self_body.get('success') is not True
		or self_user.get('id') != user.get('id')
		or identity not in (self_user.get('username'), self_user.get('email'))
	):
		row['error'] = 'identity_check_failed'
		return row
	checkin.cache_bearer_session(client, cache, provider, identity, token)
	row.update(account=identity, imported=True)
	return row


def discover_routes(client, domain: str) -> list[str]:
	page = client.get(domain + '/security', timeout=30)
	assets = re.findall(r'<script[^>]+src=["\']([^"\']+\.js)["\']', page.text)
	routes = set()
	for asset in assets[:4]:
		url = urljoin(domain, asset)
		if urlsplit(url).netloc != 'anyrouter.top':
			continue
		text = client.get(url, timeout=30).text
		for match in re.finditer(r'["\'](/api/[^"\']*session[^"\']*)["\']', text):
			routes.add(match.group(1))
	return sorted(routes)


async def main():
	values = json.loads(os.environ['ANYROUTER_REFRESH_IMPORT'])
	accounts = load_accounts_config() or []
	expected = {account.email for account in accounts if account.provider == 'anyrouter' and account.email}
	if not isinstance(values, list) or not values or not all(isinstance(v, str) and v for v in values):
		raise ValueError('Cookie import must be an array of refresh cookie strings')
	for value in values:
		if os.getenv('GITHUB_ACTIONS') == 'true':
			print(f'::add-mask::{value}', flush=True)
	cache = AuthTokenCache.from_env()
	if cache is None or not expected:
		raise ValueError('Encrypted cache key and expected identities are required')
	provider = AppConfig.load_from_env().get_provider('anyrouter')
	if provider is None or provider.domain != 'https://anyrouter.top':
		raise ValueError('Import destination must be https://anyrouter.top')
	results = []
	seen = set()
	routes = []
	for index, value in enumerate(values, 1):
		row = {'index': index, 'imported': False}
		try:
			waf = await checkin.prepare_cookies(f'Import {index}', provider, {})
			if waf is None:
				row['error'] = 'site_not_ready'
			else:
				with httpx.Client(http2=True, timeout=30) as client:
					client.cookies.update(waf)
					row = import_cookie(client, cache, provider, expected, value, index)
					if row['imported']:
						seen.add(row['account'])
						if not routes:
							try:
								routes = discover_routes(client, provider.domain)
							except Exception:
								print('[SESSION_ROUTES] Discovery unavailable', flush=True)
		except Exception as error:
			row['error'] = type(error).__name__
		results.append(row)
		print('[COOKIE_IMPORT] ' + json.dumps(row, ensure_ascii=False), flush=True)
	summary = {
		'expected_accounts': len(expected),
		'verified_accounts': len(seen),
		'results': results,
		'session_routes': routes,
	}
	Path('cookie-import-summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
	print('[SESSION_ROUTES] ' + json.dumps(routes), flush=True)
	return 0 if seen == expected else 1


if __name__ == '__main__':
	raise SystemExit(asyncio.run(main()))
