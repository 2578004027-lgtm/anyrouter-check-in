"""Password login, daily check-in and sign-out in a fresh AnyRouter browser context."""

import re
from urllib.parse import urlsplit

from playwright.async_api import Page, Response, async_playwright

from utils.config import AccountConfig

ORIGIN = 'https://anyrouter.top'
SIGN_IN = re.compile(r'^https://anyrouter\.top/sign-in(?:[/?#]|$)')
PROFILE = re.compile(r'^https://anyrouter\.top/profile(?:[/?#]|$)')
SECURITY = re.compile(r'^https://anyrouter\.top/security(?:[/?#]|$)')
DONE = re.compile(
	r'^(?:已签到|今日已签到|今天已签到|已签到成功|Checked in(?: today)?|Already checked in(?: today)?)$', re.I
)
CHECK = re.compile(r'^(?:签到|立即签到|今日签到|马上签到|去签到|Check[ -]?in(?: now)?)$', re.I)
LOGOUT = re.compile(r'^(?:登出|退出登录|Sign out|Log out)$', re.I)
CURRENT = re.compile(r'^(?:当前|当前设备|Current|Current device)$', re.I)


def on_site(page: Page) -> bool:
	parts = urlsplit(page.url)
	return parts.scheme == 'https' and parts.netloc == 'anyrouter.top'


async def check_today(page: Page, identity: str) -> str:
	await page.goto(ORIGIN + '/profile', wait_until='domcontentloaded')
	await page.wait_for_url(PROFILE)
	done = page.get_by_role('button', name=DONE)
	submit = page.get_by_role('button', name=CHECK)
	await done.or_(submit).first.wait_for(state='visible')
	if not on_site(page):
		raise ValueError('Unexpected site')
	if '@' in identity:
		await page.get_by_text(re.compile(r'(?<![\w.+-])' + re.escape(identity) + r'(?![\w.-])', re.I)).first.wait_for(
			state='visible'
		)
	else:
		await page.get_by_role('heading', name=identity, exact=True).wait_for(state='visible')
	status = 'already checked in'
	if not await done.is_visible():
		await submit.click()
		await done.wait_for(state='visible')
		status = 'checked in'
	# Reopen the profile so a transient success message cannot count as a saved check-in.
	await page.reload(wait_until='domcontentloaded')
	await page.wait_for_url(PROFILE)
	await done.wait_for(state='visible')
	if not await done.is_disabled():
		raise ValueError('Daily status not confirmed')
	return status


async def sign_out_current(page: Page) -> None:
	await page.goto(ORIGIN + '/security', wait_until='domcontentloaded')
	await page.wait_for_url(SECURITY)
	await page.get_by_text(CURRENT).wait_for(state='visible')
	if not on_site(page):
		raise ValueError('Unexpected site')
	# Only click an action belonging to the current row. Never use "sign out other sessions".
	current = page.get_by_text(CURRENT)
	row = current.locator(
		'xpath=ancestor::*[.//button[normalize-space(.)="登出" or normalize-space(.)="退出登录" or normalize-space(.)="Sign out" or normalize-space(.)="Log out"]][1]'
	)
	action = row.get_by_role('button', name=LOGOUT)
	await action.first.wait_for(state='visible')
	if await action.count() != 1:
		raise ValueError('Ambiguous current device')
	await action.click()
	confirm = page.get_by_role(
		'heading',
		name=re.compile(r'^(?:退出当前设备|Sign out (?:of |on )?this device|Log out of this device)[?？]?$', re.I),
	)
	await confirm.wait_for(state='visible')
	dialog = confirm.locator('xpath=ancestor::*[@role="dialog" or @role="alertdialog"][1]')
	if not await dialog.count():
		dialog = confirm.locator(
			'xpath=ancestor::*[.//button[normalize-space(.)="取消" or normalize-space(.)="Cancel"]][1]'
		)
	await dialog.get_by_role('button', name=LOGOUT).click()
	await page.wait_for_url(SIGN_IN, wait_until='commit')
	await page.get_by_role('button', name=re.compile(r'^(登录|Sign in|Log in)$', re.I)).wait_for(state='visible')


async def process_page(page: Page, account: AccountConfig, name: str) -> bool:
	assert account.email and account.password
	logged_in = False
	verified = False
	signed_out = False
	step = 'open login'
	# Record status codes only. Do not store response bodies, cookies or request data.
	failures: set[int] = set()

	def note_failure(response: Response) -> None:
		if (
			response.url.startswith(ORIGIN + '/')
			and response.request.resource_type in ('xhr', 'fetch', 'document')
			and response.status >= 400
		):
			failures.add(response.status)

	def diagnosis() -> str:
		return ' HTTP ' + ','.join(map(str, sorted(failures))) if failures else ''

	page.on('response', note_failure)
	try:
		await page.goto(ORIGIN + '/sign-in', wait_until='domcontentloaded')
		username = page.get_by_role(
			'textbox', name=re.compile(r'用户名或电子邮件|用户名或邮箱|Username or email', re.I)
		)
		password = page.locator('input[type="password"]')
		await username.wait_for(state='visible')
		if not SIGN_IN.match(page.url):
			raise ValueError('Unexpected login destination')
		step = 'password login'
		failures.clear()
		await username.fill(account.email)
		await password.fill(account.password)
		await page.get_by_role('button', name=re.compile(r'^(登录|Sign in|Log in)$', re.I)).click()
		rejected = page.get_by_text(
			re.compile(
				r'会话数量已达上限|active session limit|密码错误|密码不正确|invalid credentials|incorrect password|用户名或密码|账号或密码|请求过于频繁|请稍后再试|too many requests|rate limit',
				re.I,
			)
		)
		home = page.get_by_role(
			'link',
			name=re.compile(
				r'^(?:个人资料|Profile|安全与访问|Security & Access|控制台|Dashboard|概览|Overview)$', re.I
			),
		).first
		await home.or_(rejected).first.wait_for(state='visible')
		if await rejected.first.is_visible():
			limit = re.search(r'会话数量已达上限|session limit', await rejected.first.inner_text(), re.I)
			print(f'[FAILED] {name}: ' + ('AUTH_SESSION_LIMIT' if limit else 'Login rejected') + diagnosis())
			return False
		if not on_site(page) or SIGN_IN.match(page.url):
			raise ValueError('Login not confirmed')
		logged_in = True
		print(f'[AUTH] {name}: Password login succeeded')
		step = 'profile check-in'
		failures.clear()
		status = await check_today(page, account.email)
		verified = True
		print(f'[CHECKIN] {name}: {status} (verified after reload)')
	except Exception as exc:
		print(f'[FAILED] {name}: {step} failed ({type(exc).__name__}){diagnosis()}')
	finally:
		if logged_in:
			failures.clear()
			try:
				await sign_out_current(page)
				signed_out = True
				print(f'[LOGOUT] {name}: Current device signed out (login page confirmed)')
			except Exception as exc:
				print(f'[FAILED] {name}: Current-device logout not confirmed ({type(exc).__name__}){diagnosis()}')
		page.remove_listener('response', note_failure)
	return verified and signed_out


async def run_password_checkin(account: AccountConfig, name: str) -> tuple[bool, None, None]:
	if not account.has_login_credentials():
		print(f'[FAILED] {name}: Username/email and password required')
		return False, None, None
	try:
		async with async_playwright() as playwright:
			browser = await playwright.chromium.launch(headless=True)
			try:
				context = await browser.new_context(
					locale='zh-CN', accept_downloads=False, viewport={'width': 1440, 'height': 900}
				)
				context.set_default_timeout(30000)
				context.set_default_navigation_timeout(45000)
				try:
					result = await process_page(await context.new_page(), account, name)
				finally:
					await context.close()
			finally:
				await browser.close()
		return result, None, None
	except Exception as exc:
		print(f'[FAILED] {name}: Browser task failed ({type(exc).__name__})')
		return False, None, None
