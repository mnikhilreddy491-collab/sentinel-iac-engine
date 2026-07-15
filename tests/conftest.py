# Pytest fixtures and test setup configuration
import os
import json
import pytest

@pytest.fixture
def mock_policies_dir(tmp_path):
    """Create a directory with a set of sample hierarchical JSON policy files."""
    policies = {
        "base_security": {
            "inherits": [],
            "secrets": {
                "admin_pass": "vault:sealed:super_admin_pass_123",
                "default_salt": "salt_value_core"
            },
            "rules": [
                {"resource": "sys.auth.*", "effect": "deny"},
                {"resource": "app.core.read", "effect": "allow"},
                {"resource": "app.public.*", "effect": "allow"}
            ]
        },
        "middle_app": {
            "inherits": ["base_security"],
            "secrets": {
                "db_conn_str": "postgresql://{{envs.DB_USER}}:{{secrets.admin_pass}}@localhost:5432/main",
                "session_ttl": 3600
            },
            "rules": [
                {"resource": "app.core.write", "effect": "allow"},
                {"resource": "app.billing.*", "effect": "deny"}
            ]
        },
        "leaf_service": {
            "inherits": ["middle_app"],
            "secrets": {
                "service_endpoint": "https://service.internal/api/v1",
                "vault_addr": "https://vault.internal:8200"
            },
            "rules": [
                {"resource": "app.billing.invoice.create", "effect": "allow"},
                {"resource": "sys.auth.sudo", "effect": "deny"}
            ],
            "plugins_config": {
                "aws_iam": {
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject", "s3:PutObject"],
                            "Resource": "arn:aws:s3:::my-bucket/*"
                        }
                    ]
                },
                "k8s_rbac": {
                    "rules": [
                        {
                            "verbs": ["get", "list"],
                            "resources": ["pods", "services"],
                            "apiGroups": [""]
                        }
                    ]
                },
                "vault_secrets": {
                    "path": {
                        "secret/data/app/*": {
                            "capabilities": ["read", "list"]
                        }
                    }
                },
                "postgres_db": {
                    "host": "10.0.0.5",
                    "port": 5433,
                    "user": "app_user",
                    "sslmode": "verify-full",
                    "connect_timeout": 10
                },
                "nginx_ingress": {
                    "metadata": {
                        "annotations": {
                            "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                            "nginx.ingress.kubernetes.io/proxy-body-size": "10m",
                            "nginx.ingress.kubernetes.io/enable-cors": "true",
                            "nginx.ingress.kubernetes.io/cors-allow-origin": "https://example.com"
                        }
                    }
                },
                "github_actions": {
                    "permissions": {
                        "contents": "read",
                        "id-token": "read"
                    },
                    "jobs": {
                        "build": {
                            "runs-on": "ubuntu-latest",
                            "steps": [
                                {
                                    "uses": "actions/checkout@ac593985615ec2ede58e132d2e21d2b1cbd6127c"
                                }
                            ]
                        }
                    }
                },
                "okta_auth": {
                    "authentication": {
                        "session_max_lifetime_hours": 8,
                        "network_zone_required": True
                    },
                    "mfa": {
                        "required": True,
                        "allowed_factors": ["totp", "webauthn"]
                    }
                },
                "slack_notify": {
                    "webhook_url": "vault:sealed:slack_webhook_abc",
                    "default_channel": "#alerts-security",
                    "username_override": False
                }
            }
        },
        "cycle_a": {
            "inherits": ["cycle_b"],
            "rules": []
        },
        "cycle_b": {
            "inherits": ["cycle_a"],
            "rules": []
        },
        "secret_cycle_a": {
            "inherits": [],
            "secrets": {
                "foo": "{{secrets.bar}}"
            }
        },
        "secret_cycle_b": {
            "inherits": ["secret_cycle_a"],
            "secrets": {
                "bar": "{{secrets.foo}}"
            }
        },
        "deep_secrets": {
            "inherits": [],
            "secrets": {
                "level1": "{{secrets.level2}}",
                "level2": "{{secrets.level3}}",
                "level3": "{{secrets.level4}}",
                "level4": "{{secrets.level5}}",
                "level5": "{{secrets.level6}}",
                "level6": "deep_val"
            }
        }
    }
    
    d = tmp_path / "policies"
    d.mkdir()
    for name, data in policies.items():
        p = d / f"{name}.json"
        with open(p, "w", encoding="utf-8") as f:
            json.dump(data, f)
            
    return str(d)
