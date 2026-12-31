import json
from unittest.mock import AsyncMock

import httpx
import pytest
from cryptography.fernet import Fernet

import checkin
from utils.auth_cache import AuthTokenCache
from utils.config import AccountConfig, AppConfig, ProviderConfig


@pytest.fixture
def profile_api(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	monkeypatch.delenv('AUTH_CACHE_KEY', raising=False)
	monkeypatch.delenv('AUTH_CACHE_PATH', raising=False)
	monkeypatch.delenv('CHECKIN_COOKIE_ONLY', raising=False)
	state = {'checked': False, 'posts': 0, 'calls': [], 'login': 'valid', 'post': 'valid', 'status': 'valid'}

	def handle(request):
		path = request.url.path
		state['calls'].append((request.method, path))
		if path == '/api/user/auth/refresh':
			if state.get('refresh') == 'server_error':
				return httpx.Response(503, json={'success': False})
			if 'new_api_refresh=valid-refresh' not in request.headers.get('Cookie', ''):
				return httpx.Response(401, json={'success': False})
			return httpx.Response(
				200,
				headers={'Set-Cookie': 'new_api_refresh=rotated-refresh; Path=/api/user/auth; HttpOnly'},
				json={
					'success': True,
					'data': {
						'access_token': 'fixture-token',
						'user': {'id': 42, 'username': state.get('refresh_user', 'fixture')},
					},
				},
			)
		if path == '/api/user/login':
			assert json.loads(request.content) == {'username': 'fixture', 'password': 'fixture-password'}
			if state['login'] == 'html':
				return httpx.Response(200, text='<html>challenge</html>')
			if state['login'] == 'rejected':
				return httpx.Response(200, json={'success': False, 'data': None})
			if state['login'] == 'list':
				return httpx.Response(200, json=[])
			if state['login'] == 'session_limit':
				return httpx.Response(409, json={'success': False, 'code': 'AUTH_SESSION_LIMIT', 'message': 'Conflict'})
			data = {'access_token': 'fixture-token', 'user': {'id': 42, 'username': 'fixture'}}
			if state['login'] == 'wrong_identity':
				data['user']['username'] = 'someone-else'
			if state['login'] == 'missing_token':
				data.pop('access_token')
			return httpx.Response(200, json={'success': True, 'data': data})
		authorized = request.headers.get(
			'Authorization'
		) == 'Bearer fixture-token' or 'session=valid-browser' in request.headers.get('Cookie', '')
		if path == '/api/user/self' and not authorized:
			return httpx.Response(401, json={'success': False})
		assert authorized
		assert 'new-api-user' not in request.headers
		if path == '/api/user/self':
			if state.get('self') == 'server_error':
				return httpx.Response(503, json={'success': False})
			return httpx.Response(
				200,
				json={
					'success': True,
					'data': {
						'id': 42,
						'username': state.get('username', 'fixture'),
						'quota': 50000000 + int(state['checked']) * 12500000,
						'used_quota': 0,
					},
				},
			)
		assert path == '/api/user/checkin'
		if request.method == 'POST':
			state['posts'] += 1
			if state['post'] == 'html':
				return httpx.Response(200, text='<html>success challenge</html>')
			if state['post'] == 'unconfirmed':
				return httpx.Response(200, json={'success': True})
			state['checked'] = True
			return httpx.Response(200, json={'success': True})
		if state['status'] == 'unauthorized':
			return httpx.Response(401, json={'success': False})
		if state['status'] == 'html':
			return httpx.Response(200, text='<html>challenge</html>')
		return httpx.Response(
			200,
			json={
				'success': True,
				'data': {
					'enabled': state['status'] != 'disabled',
					'stats': {'checked_in_today': state['checked'] if state['status'] != 'malformed' else 'false'},
				},
			},
		)

	real_client = httpx.Client
	monkeypatch.setattr(
		checkin.httpx, 'Client', lambda **kwargs: real_client(transport=httpx.MockTransport(handle), **kwargs)
	)
	return state


def run_profile():
	return checkin.run_check_in_requests(
		{},
		AccountConfig(cookies=None, email='fixture', password='fixture-password', api_user='obsolete'),
		'fixture',
		AppConfig.load_from_env().get_provider('anyrouter'),
	)


def test_new_login_checkin_and_balance(profile_api, capsys):
	success, before, after = run_profile()
	assert success
	assert after['quota'] - before['quota'] == 25
	assert profile_api['checked'] is True
	assert profile_api['posts'] == 1
	output = capsys.readouterr().out
	assert 'fixture-token' not in output and 'fixture-password' not in output


def test_already_checked_in_does_not_post(profile_api):
	profile_api['checked'] = True
	assert run_profile()[0] is True
	assert profile_api['posts'] == 0


@pytest.fixture
def encrypted_cache(monkeypatch, tmp_path, profile_api):
	key = Fernet.generate_key().decode()
	path = tmp_path / 'tokens.enc'
	monkeypatch.setenv('AUTH_CACHE_KEY', key)
	monkeypatch.setenv('AUTH_CACHE_PATH', str(path))
	return path, key


def test_cached_session_reused_without_creating_another_login(profile_api, encrypted_cache):
	assert run_profile()[0] is True
	path, key = encrypted_cache
	assert b'fixture-token' not in path.read_bytes()
	assert b'fixture-password' not in path.read_bytes()
	assert AuthTokenCache(path, key).get('https://anyrouter.top', 'fixture') == 'fixture-token'
	assert AuthTokenCache(path, key).get('https://different.test', 'fixture') is None
	profile_api['calls'].clear()
	profile_api['login'] = 'session_limit'
	assert run_profile()[0] is True
	assert ('POST', '/api/user/login') not in profile_api['calls']


def test_expired_cached_session_creates_only_one_new_login(profile_api, encrypted_cache):
	path, key = encrypted_cache
	AuthTokenCache(path, key).put('https://anyrouter.top', 'fixture', 'expired')
	assert run_profile()[0] is True
	assert profile_api['calls'][:2] == [('GET', '/api/user/self'), ('POST', '/api/user/login')]
	assert profile_api['calls'].count(('POST', '/api/user/login')) == 1
	assert AuthTokenCache(path, key).get('https://anyrouter.top', 'fixture') == 'fixture-token'


def test_transient_profile_error_preserves_cache_without_new_login(profile_api, encrypted_cache, monkeypatch):
	path, key = encrypted_cache
	AuthTokenCache(path, key).put('https://anyrouter.top', 'fixture', 'fixture-token')
	profile_api['self'] = 'server_error'
	monkeypatch.setattr(checkin.time, 'sleep', lambda _: None)
	assert run_profile()[0] is False
	assert ('POST', '/api/user/login') not in profile_api['calls']
	assert AuthTokenCache(path, key).get('https://anyrouter.top', 'fixture') == 'fixture-token'


def test_unreadable_cache_stops_without_creating_sessions(profile_api, encrypted_cache):
	path, _ = encrypted_cache
	path.write_bytes(b'not a valid encrypted cache')
	assert run_profile()[0] is False
	assert profile_api['calls'] == []


def test_session_limit_reports_action_without_retry(profile_api, capsys):
	profile_api['login'] = 'session_limit'
	assert run_profile()[0] is False
	assert profile_api['calls'] == [('POST', '/api/user/login')]
	output = capsys.readouterr().out
	assert 'AUTH_SESSION_LIMIT' in output and 'end an unused session' in output
	assert 'fixture-password' not in output and 'fixture-token' not in output


@pytest.mark.parametrize('method', ['access_token', 'cookies'])
def test_existing_browser_session_works_without_password(profile_api, encrypted_cache, method):
	cookies = {'session': 'valid-browser'} if method == 'cookies' else {}
	account = AccountConfig(
		cookies=cookies, email='fixture', access_token='fixture-token' if method == 'access_token' else None
	)
	assert checkin.run_check_in_requests(
		cookies, account, 'fixture', AppConfig.load_from_env().get_provider('anyrouter')
	)[0]
	assert ('POST', '/api/user/login') not in profile_api['calls']


def test_browser_session_for_wrong_account_never_checks_in(profile_api):
	profile_api['username'] = 'someone-else'
	account = AccountConfig(cookies=None, email='fixture', access_token='fixture-token')
	assert (
		checkin.run_check_in_requests({}, account, 'fixture', AppConfig.load_from_env().get_provider('anyrouter'))[0]
		is False
	)
	assert profile_api['calls'] == [('GET', '/api/user/self')]


def test_expired_access_token_refreshes_existing_session_without_login(profile_api, encrypted_cache):
	path, key = encrypted_cache
	AuthTokenCache(path, key).put('https://anyrouter.top', 'fixture', 'expired', refresh_token='valid-refresh')
	profile_api['login'] = 'session_limit'
	assert run_profile()[0]
	assert profile_api['calls'][:2] == [('GET', '/api/user/self'), ('POST', '/api/user/auth/refresh')]
	assert ('POST', '/api/user/login') not in profile_api['calls']
	cache = AuthTokenCache(path, key)
	assert cache.get_refresh('https://anyrouter.top', 'fixture') == 'rotated-refresh'
	assert b'rotated-refresh' not in path.read_bytes()


def test_browser_refresh_cookie_only_works_without_password(profile_api, encrypted_cache):
	account = AccountConfig(cookies={'new_api_refresh': 'valid-refresh'}, email='fixture')
	assert checkin.run_check_in_requests(
		account.cookies, account, 'fixture', AppConfig.load_from_env().get_provider('anyrouter')
	)[0]
	assert profile_api['calls'][0] == ('POST', '/api/user/auth/refresh')
	assert ('POST', '/api/user/login') not in profile_api['calls']


@pytest.mark.parametrize('existing', ['missing', 'expired_access', 'expired_refresh'])
def test_cookie_only_never_submits_password_when_session_unusable(profile_api, encrypted_cache, monkeypatch, existing):
	path, key = encrypted_cache
	monkeypatch.setenv('CHECKIN_COOKIE_ONLY', 'true')
	if existing != 'missing':
		AuthTokenCache(path, key).put(
			'https://anyrouter.top',
			'fixture',
			'expired',
			refresh_token='invalid-refresh' if existing == 'expired_refresh' else None,
		)
	assert run_profile()[0] is False
	assert ('POST', '/api/user/login') not in profile_api['calls']
	assert profile_api['posts'] == 0


def test_cookie_only_valid_refresh_works_with_password_available(profile_api, encrypted_cache, monkeypatch):
	path, key = encrypted_cache
	monkeypatch.setenv('CHECKIN_COOKIE_ONLY', 'true')
	AuthTokenCache(path, key).put('https://anyrouter.top', 'fixture', 'expired', refresh_token='valid-refresh')
	assert run_profile()[0] is True
	assert ('POST', '/api/user/login') not in profile_api['calls']


@pytest.mark.parametrize('failure', ['server_error', 'wrong_identity'])
def test_failed_refresh_does_not_fall_back_to_new_login(profile_api, encrypted_cache, failure):
	path, key = encrypted_cache
	AuthTokenCache(path, key).put('https://anyrouter.top', 'fixture', 'expired', refresh_token='valid-refresh')
	if failure == 'wrong_identity':
		profile_api['refresh_user'] = 'someone-else'
	else:
		profile_api['refresh'] = failure
	assert run_profile()[0] is False
	assert ('POST', '/api/user/login') not in profile_api['calls']


@pytest.mark.parametrize('mode', ['html', 'rejected', 'list', 'missing_token', 'wrong_identity'])
def test_invalid_login_stops_before_account_requests(profile_api, mode):
	profile_api['login'] = mode
	assert run_profile()[0] is False
	assert profile_api['calls'] == [('POST', '/api/user/login')]


@pytest.mark.parametrize('mode', ['unauthorized', 'html', 'disabled', 'malformed'])
def test_unknown_status_does_not_submit(profile_api, mode):
	profile_api['status'] = mode
	assert run_profile()[0] is False
	assert profile_api['posts'] == 0


@pytest.mark.parametrize('mode', ['html', 'unconfirmed'])
def test_http_200_without_checked_status_is_failure(profile_api, mode):
	profile_api['post'] = mode
	assert run_profile()[0] is False
	assert profile_api['posts'] == 1


async def test_anyrouter_rejects_cookies_without_password(profile_api):
	result = await checkin.check_in_account(
		AccountConfig(cookies={'session': 'old'}, api_user='42'), 0, AppConfig.load_from_env()
	)
	assert result[0] is False
	assert profile_api['calls'] == []


async def test_anyrouter_uses_browser_and_ignores_imports(profile_api, monkeypatch):
	login = AsyncMock(return_value=(True, None, None))
	monkeypatch.setattr(checkin, 'run_password_checkin', login)
	account = AccountConfig.from_dict(
		{'email': 'fixture', 'password': 'fixture-password', 'cookies': {'session': 'old'}, 'access_token': 'obsolete'},
		0,
	)
	assert account.cookies is None and account.access_token is None
	assert (await checkin.check_in_account(account, 0, AppConfig.load_from_env()))[0]
	login.assert_awaited_once_with(account, 'Account 1')
	assert not profile_api['calls']


def test_other_provider_retains_session_protocol(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	provider = AppConfig.load_from_env().get_provider('agentrouter')
	assert provider.auth_mode == 'session'
	assert provider.check_in_status_path is None
	assert provider.sign_in_path is None
	custom = ProviderConfig.from_dict('custom', {'domain': 'https://example.test'})
	assert custom.sign_in_path == '/api/user/sign_in'
	assert custom.auth_mode == 'session'


@pytest.mark.parametrize('results,exit_code', [([True, True], 0), ([True, False], 1), ([False, False], 1)])
async def test_workflow_fails_if_any_account_fails(monkeypatch, results, exit_code):
	accounts = [AccountConfig(cookies=None, email='fixture', password='fixture-password') for _ in results]
	monkeypatch.setattr(checkin, 'load_accounts_config', lambda: accounts)
	monkeypatch.setattr(checkin, 'load_balance_hash', lambda: None)
	monkeypatch.setattr(
		checkin, 'check_in_account', AsyncMock(side_effect=[(success, None, None) for success in results])
	)
	monkeypatch.setattr(checkin.notify, 'push_message', lambda *args, **kwargs: None)
	with pytest.raises(SystemExit) as exc:
		await checkin.main()
	assert exc.value.code == exit_code


@pytest.mark.parametrize('failure', ['timeout', 'server_error'])
def test_transient_reads_retry_and_recover(monkeypatch, failure):
	calls = []
	delays = []
	monkeypatch.setattr(checkin.time, 'sleep', delays.append)

	def handle(request):
		calls.append(request.method)
		if len(calls) < 3:
			if failure == 'timeout':
				raise httpx.ReadTimeout('temporary', request=request)
			return httpx.Response(503)
		return httpx.Response(200, json={'success': True, 'data': {'quota': 12500000}})

	with httpx.Client(transport=httpx.MockTransport(handle)) as client:
		result = checkin.get_user_info(client, {}, 'https://example.test/api/user/self')
	assert result['success'] is True
	assert calls == ['GET', 'GET', 'GET']
	assert delays == [1, 2]


@pytest.mark.parametrize('status,expected_calls', [(401, 1), (429, 3), (503, 3)])
def test_read_retries_are_bounded_and_do_not_retry_auth(monkeypatch, status, expected_calls):
	calls = []
	monkeypatch.setattr(checkin.time, 'sleep', lambda seconds: None)

	def handle(request):
		calls.append(request.method)
		return httpx.Response(status)

	with httpx.Client(transport=httpx.MockTransport(handle)) as client:
		assert checkin.get_user_info(client, {}, 'https://example.test/api/user/self')['success'] is False
	assert len(calls) == expected_calls
