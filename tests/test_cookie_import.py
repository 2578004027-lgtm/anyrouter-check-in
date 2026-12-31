import httpx
import pytest
from cryptography.fernet import Fernet

from scripts.import_refresh_cookies import import_cookie
from utils.auth_cache import AuthTokenCache
from utils.config import ProviderConfig


@pytest.mark.parametrize('mode', ['valid', 'unknown', 'mismatch', 'rejected'])
def test_cookie_import_matches_identity_and_preserves_other_accounts(tmp_path, mode):
	cache = AuthTokenCache(tmp_path / 'cache.enc', Fernet.generate_key().decode())
	cache.put('https://anyrouter.top', 'other', 'keep-token', refresh_token='keep-refresh')
	provider = ProviderConfig(name='anyrouter', domain='https://anyrouter.top')
	calls = []

	def handle(request):
		calls.append(request.url.path)
		assert request.url.host == 'anyrouter.top'
		if request.url.path == '/api/user/auth/refresh':
			assert 'new_api_refresh=supplied-cookie' in request.headers['Cookie']
			if mode == 'rejected':
				return httpx.Response(401, json={'success': False})
			return httpx.Response(
				200,
				headers={'Set-Cookie': 'new_api_refresh=rotated-cookie; Path=/api/user/auth; HttpOnly'},
				json={
					'success': True,
					'data': {
						'access_token': 'new-token',
						'user': {'id': 42, 'username': 'stranger' if mode == 'unknown' else 'fixture'},
					},
				},
			)
		assert request.url.path == '/api/user/self'
		assert request.headers['Authorization'] == 'Bearer new-token'
		return httpx.Response(
			200, json={'success': True, 'data': {'id': 43 if mode == 'mismatch' else 42, 'username': 'fixture'}}
		)

	with httpx.Client(transport=httpx.MockTransport(handle)) as client:
		result = import_cookie(client, cache, provider, {'fixture'}, 'supplied-cookie', 1)
	assert result['imported'] == (mode == 'valid')
	assert '/api/user/login' not in calls
	assert cache.get('https://anyrouter.top', 'other') == 'keep-token'
	assert cache.get_refresh('https://anyrouter.top', 'other') == 'keep-refresh'
	if mode == 'valid':
		assert result['account'] == 'fixture'
		assert cache.get_refresh('https://anyrouter.top', 'fixture') == 'rotated-cookie'
	else:
		assert cache.get('https://anyrouter.top', 'fixture') is None
	assert b'rotated-cookie' not in cache.path.read_bytes()
