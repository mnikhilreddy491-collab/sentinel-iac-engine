# Base policy plugin interface
from abc import ABC, abstractmethod
from typing import Dict, Any, List

class BasePolicyPlugin(ABC):
    @property
    @abstractmethod
    def plugin_name(self) -> str:
        pass

    @abstractmethod
    def validate_policy_schema(self, policy_data: dict) -> bool:
        pass

    @abstractmethod
    def check_plugin_compliance(self, context: dict) -> Dict[str, Any]:
        pass

    def get_default_secrets(self) -> Dict[str, Any]:
        return {}

    def get_default_rules(self) -> List[Dict[str, Any]]:
        return []

    def get_compliance_metadata(self) -> Dict[str, Any]:
        return {}
        
    def get_troubleshooting_tips(self) -> List[str]:
        return []

    def get_scientific_constants(self) -> Dict[str, float]:
        return {}

    def validate_domain_parameters(self, params: Dict[str, Any]) -> bool:
        return True
