"""Report one configured login failure without printing credentials or tokens."""

import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import checkin
from utils.config import AccountConfig, AppConfig


async def main():
	accounts = json.loads(os.environ['ANYROUTER_ACCOUNTS'])
	value = next(item for item in accounts if item.get('provider', 'anyrouter') == 'anyrouter')
	account = AccountConfig.from_dict(value, 0)
	redactions = [item for item in value.values() if isinstance(item, str) and item]
	post = checkin.httpx.Client.post

	def observed_post(client, url, *args, **kwargs):
		response = post(client, url, *args, **kwargs)
		if str(url).endswith('/api/user/login'):
			print(f'[DIAGNOSTIC] Login HTTP {response.status_code}', flush=True)
			try:
				body = response.json()
			except ValueError:
				print('[DIAGNOSTIC] Login response is not JSON', flush=True)
			else:
				if isinstance(body, dict):
					print('[DIAGNOSTIC] Response keys: ' + ', '.join(body), flush=True)
					for key in ('success', 'code', 'message', 'msg', 'error', 'detail'):
						text = body.get(key)
						if isinstance(text, (str, bool, int)):
							text = str(text)
							for secret in sorted(redactions, key=len, reverse=True):
								text = text.replace(secret, '[REDACTED]')
							print(f'[DIAGNOSTIC] {key}: {text[:1000]}', flush=True)
		return response

	checkin.httpx.Client.post = observed_post
	result = await checkin.check_in_account(account, 0, AppConfig.load_from_env())
	print(f'[DIAGNOSTIC] Account flow success: {result[0]}', flush=True)


if __name__ == '__main__':
	asyncio.run(main())
