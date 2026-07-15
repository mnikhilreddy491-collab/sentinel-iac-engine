# Comprehensive Unit Tests for SecureVault cryptographic cache and master key rotations
import pytest
from sentinel_iac_engine.core.vault import SecureVault

def test_vault_initialization():
    vault = SecureVault()
    assert vault.master_key == "default_master_salt"
    assert len(vault.key_history) == 1
    assert vault.key_history[0] == "default_master_salt"
    
    # Custom initial key
    vault_custom = SecureVault("my_salt_123")
    assert vault_custom.master_key == "my_salt_123"

def test_vault_seal_unseal():
    vault = SecureVault()
    sealed = vault.seal_secret("pwd", "my_secret_password")
    assert sealed.startswith("vault:sealed:")
    assert len(sealed) == 29 # "vault:sealed:" (13 chars) + 16 chars hash
    
    unsealed = vault.unseal_secret("pwd")
    assert unsealed == "my_secret_password"
    
    # Seal another secret
    sealed2 = vault.seal_secret("api_token", "token_val_456")
    assert sealed2.startswith("vault:sealed:")
    assert vault.unseal_secret("api_token") == "token_val_456"

def test_vault_verify_secret_integrity():
    vault = SecureVault()
    vault.seal_secret("key1", "val1")
    
    assert vault.verify_secret_integrity("key1", "val1") is True
    assert vault.verify_secret_integrity("key1", "wrong_val") is False
    assert vault.verify_secret_integrity("non_existent", "val1") is False

def test_vault_unseal_missing_raises():
    vault = SecureVault()
    with pytest.raises(KeyError) as exc_info:
        vault.unseal_secret("missing_key")
    assert "Secret 'missing_key' not found" in str(exc_info.value)

def test_vault_rotate_master_key():
    vault = SecureVault()
    vault.seal_secret("k1", "my_secret")
    old_sealed_hash = vault.generate_hmac_hash("my_secret")
    
    vault.rotate_master_key("new_strong_key_123")
    assert vault.master_key == "new_strong_key_123"
    assert len(vault.key_history) == 2
    assert vault.key_history[1] == "new_strong_key_123"
    
    # Check it can still be unsealed and is properly sealed under new key
    assert vault.unseal_secret("k1") == "my_secret"
    new_sealed_hash = vault.generate_hmac_hash("my_secret")
    assert old_sealed_hash != new_sealed_hash

def test_vault_rotate_prevent_reusing_keys():
    vault = SecureVault()
    vault.rotate_master_key("key2")
    vault.rotate_master_key("key3")
    
    with pytest.raises(ValueError) as exc_info:
        # Try to reuse initial key
        vault.rotate_master_key("default_master_salt")
    assert "Cannot reuse previous master encryption keys" in str(exc_info.value)
    
    with pytest.raises(ValueError):
        # Try to reuse key2
        vault.rotate_master_key("key2")

def test_vault_hmac_hash_generation():
    vault1 = SecureVault("salt_a")
    vault2 = SecureVault("salt_b")
    
    val = "sensitive_payload"
    hash1 = vault1.generate_hmac_hash(val)
    hash2 = vault2.generate_hmac_hash(val)
    
    # Different master keys must produce different hashes
    assert hash1 != hash2
    assert len(hash1) == 64 # SHA-256 output length
    assert len(hash2) == 64
    
    # Confirm reproducibility under same key
    assert hash1 == vault1.generate_hmac_hash(val)

def test_vault_extra_multiple_consecutive_rotations():
    vault = SecureVault("salt_0")
    vault.seal_secret("sec", "val")
    
    # Rotate 10 times
    for i in range(1, 11):
        vault.rotate_master_key(f"salt_{i}")
        assert vault.unseal_secret("sec") == "val"
        
    assert len(vault.key_history) == 11
    assert vault.master_key == "salt_10"

def test_vault_extra_hash_collision_resistance():
    vault = SecureVault()
    # Ensure two similar values have different hashes
    hash1 = vault.generate_hmac_hash("value_1")
    hash2 = vault.generate_hmac_hash("value_2")
    assert hash1 != hash2
