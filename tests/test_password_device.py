"""Exercise the real browser controls against a local, fully intercepted site."""

import os
from pathlib import Path

import pytest
from playwright.async_api import async_playwright

from utils.anyrouter import ORIGIN, process_page
from utils.config import AccountConfig


@pytest.mark.parametrize('case', ['new', 'already', 'failed_check', 'failed_logout', 'wrong_user', 'session_limit'])
async def test_password_login_and_scoped_logout(case, capsys):
	state = {'checked': case == 'already', 'login': 0, 'post': 0, 'logout': 0, 'wrong_device': 0}

	async def site(route):
		req = route.request
		assert req.url.startswith(ORIGIN + '/')
		path = req.url.removeprefix(ORIGIN)
		if path == '/sign-in':
			doc = """<h2>登录</h2><form method=post action="/start">
                <label>用户名或电子邮件<input name=user></label>
                <label>密码<input type=password name=pass></label>
                <button>登录</button></form>"""
		elif path == '/start':
			state['login'] += 1
			assert req.post_data == 'user=fixture&pass=demo-pass'
			doc = (
				'<a href="/profile">个人资料</a>'
				if case != 'session_limit'
				else '<span>活跃登录会话数量已达上限</span>'
			)
		elif path == '/profile':
			who = 'other' if case == 'wrong_user' else 'fixture'
			doc = f'<h1>{who}</h1><button>每日签到</button>'
			if state['checked']:
				doc += '<button disabled>已签到</button>'
			else:
				doc += """<button onclick="fetch('/check',{method:'POST'}).then(r=>{if(r.ok){this.disabled=true;this.innerText='已签到'}})">立即签到</button>"""
		elif path == '/check':
			state['post'] += 1
			state['checked'] = case != 'failed_check'
			return await route.fulfill(status=200 if state['checked'] else 503, body='{}')
		elif path == '/security':
			doc = """<button onclick="location.href='/wrong'">退出其他会话</button>
                <div>Old device<button onclick="location.href='/wrong'">登出</button></div>
                <div><span>当前</span><button onclick="document.querySelector('dialog').showModal()">登出</button></div>
                <dialog><h2>退出当前设备？</h2><button>取消</button><button onclick="location.href='/finish'">登出</button></dialog>"""
		elif path == '/finish':
			state['logout'] += 1
			if case != 'failed_logout':
				return await route.fulfill(status=302, headers={'Location': ORIGIN + '/sign-in'}, body='')
			doc = '未登出'
		elif path == '/wrong':
			state['wrong_device'] += 1
			doc = 'wrong device'
		else:
			return await route.abort()
		await route.fulfill(content_type='text/html; charset=utf-8', body=doc)

	async with async_playwright() as pw:
		opts = {}
		if not Path(pw.chromium.executable_path).exists() and os.name == 'nt':
			opts['channel'] = 'msedge'
		try:
			browser = await pw.chromium.launch(**opts)
		except Exception as exc:
			if 'executable' in str(exc).lower() and not os.environ.get('REQUIRE_BROWSER_TESTS'):
				pytest.skip('Install Playwright Chromium for browser tests')
			raise
		try:
			page = await browser.new_page()
			page.set_default_timeout(1800)
			page.set_default_navigation_timeout(4000)
			await page.route('**/*', site)
			account = AccountConfig(
				cookies={'session': 'unused'}, email='fixture', password='demo-pass', access_token='unused'
			)
			ok = await process_page(page, account, 'demo')
		finally:
			await browser.close()
	assert state['login'] == 1
	assert state['post'] == int(case in ('new', 'failed_check', 'failed_logout'))
	assert state['logout'] == int(case != 'session_limit')
	assert state['wrong_device'] == 0
	assert ok == (case in ('new', 'already'))
	out = capsys.readouterr().out
	assert 'demo-pass' not in out
	assert ('[LOGOUT]' in out) == (case not in ('session_limit', 'failed_logout'))
	if case == 'session_limit':
		assert 'AUTH_SESSION_LIMIT' in out
	if case == 'failed_check':
		assert 'HTTP 503' in out
