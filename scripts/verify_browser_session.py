"""Verify refresh and reuse for the one imported browser account, without password login."""
import asyncio
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import checkin
from utils.config import AppConfig, load_accounts_config


async def main():
	accounts = load_accounts_config() or []
	account = next(item for item in accounts if item.email == 'wbp3540')
	account.access_token = None
	account.password = None
	with tempfile.TemporaryDirectory() as temporary:
		os.environ['AUTH_CACHE_PATH'] = str(Path(temporary) / 'cache.enc')
		config = AppConfig.load_from_env()
		first = (await checkin.check_in_account(account, 0, config))[0]
		second = (await checkin.check_in_account(account, 0, config))[0]
		print(f'[VERIFY_REFRESH] first={first}, second={second}, password_login_disabled=True')
		return 0 if first and second else 1


if __name__ == '__main__':
	raise SystemExit(asyncio.run(main()))
