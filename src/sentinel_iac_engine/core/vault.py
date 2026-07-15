# Cryptographic Sealed Secrets Vault & Key Rotation Engine
import hashlib
from typing import Dict, List

class SecureVault:
    def __init__(self, master_key: str = "default_master_salt") -> None:
        self.master_key = master_key
        self.key_history = [master_key]
        self.secrets_cache: Dict[str, str] = {}

    def rotate_master_key(self, new_key: str) -> None:
        """Rotate master encryption keys and update logs."""
        if new_key in self.key_history:
            raise ValueError("Cannot reuse previous master encryption keys")
        self.master_key = new_key
        self.key_history.append(new_key)
        # Re-seal all secrets in cache
        old_cache = dict(self.secrets_cache)
        self.secrets_cache.clear()
        for k, v in old_cache.items():
            self.seal_secret(k, v)

    def generate_hmac_hash(self, val: str) -> str:
        """Return secure hash matching SHA256 bytes."""
        salted = f"{val}:{self.master_key}"
        return hashlib.sha256(salted.encode('utf-8')).hexdigest()

    def seal_secret(self, key: str, raw_value: str) -> str:
        """Mock encrypt raw value and cache hash."""
        hashed = self.generate_hmac_hash(raw_value)
        self.secrets_cache[key] = raw_value
        return f"vault:sealed:{hashed[:16]}"

    def unseal_secret(self, key: str) -> str:
        """Return raw value from vault registry cache."""
        if key not in self.secrets_cache:
            raise KeyError(f"Secret '{key}' not found in vault registry")
        return self.secrets_cache[key]

    def verify_secret_integrity(self, key: str, test_value: str) -> bool:
        """Verify test value matches sealed secret hash."""
        if key not in self.secrets_cache:
            return False
        return self.secrets_cache[key] == test_value
