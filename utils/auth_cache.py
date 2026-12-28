"""Authenticated encryption for reusable login tokens; never persist plaintext tokens."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


class AuthTokenCache:
	def __init__(self, path: Path, key: str):
		self.path = path
		self.cipher = Fernet(key.encode('ascii'))
		self.tokens: dict[str, str] = {}
		if path.exists():
			try:
				payload = json.loads(self.cipher.decrypt(path.read_bytes()))
				if payload.get('version') != 1 or not isinstance(payload.get('tokens'), dict):
					raise ValueError('Unsupported auth cache format')
				if not all(isinstance(k, str) and isinstance(v, str) and v for k, v in payload['tokens'].items()):
					raise ValueError('Invalid auth cache entries')
				self.tokens = payload['tokens']
			except (InvalidToken, ValueError, TypeError, AttributeError) as exc:
				raise ValueError(
					'Cannot read encrypted auth cache; check AUTH_CACHE_KEY before logging in again'
				) from exc

	@classmethod
	def from_env(cls) -> 'AuthTokenCache | None':
		key = os.getenv('AUTH_CACHE_KEY', '').strip()
		return cls(Path(os.getenv('AUTH_CACHE_PATH', '.auth_cache.enc')), key) if key else None

	@staticmethod
	def account_key(domain: str, username: str) -> str:
		identity = json.dumps([domain.rstrip('/'), username], ensure_ascii=False, separators=(',', ':'))
		return hashlib.sha256(identity.encode()).hexdigest()

	def get(self, domain: str, username: str) -> str | None:
		return self.tokens.get(self.account_key(domain, username))

	def put(self, domain: str, username: str, token: str) -> None:
		self.tokens[self.account_key(domain, username)] = token
		self._save()

	def remove(self, domain: str, username: str) -> None:
		self.tokens.pop(self.account_key(domain, username), None)
		self._save()

	def _save(self) -> None:
		payload = json.dumps({'version': 1, 'tokens': self.tokens}, ensure_ascii=False).encode()
		encrypted = self.cipher.encrypt(payload)
		self.path.parent.mkdir(parents=True, exist_ok=True)
		temp_path = None
		try:
			with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as stream:
				temp_path = Path(stream.name)
				stream.write(encrypted)
				stream.flush()
				os.fsync(stream.fileno())
			os.replace(temp_path, self.path)
		finally:
			if temp_path:
				temp_path.unlink(missing_ok=True)
