"""Detection package."""

from .engine import CompiledRule, DetectionEngine, evaluate_rule_on_event, event_to_dict
from .sigma_compat import RuleValidationError, get_compatibility_matrix, validate_sigma_yaml_dict
from .tuning import evaluate_tuning_rules, sync_tuning_files_to_db

__all__ = [
    "CompiledRule",
    "DetectionEngine",
    "evaluate_rule_on_event",
    "event_to_dict",
    "RuleValidationError",
    "get_compatibility_matrix",
    "validate_sigma_yaml_dict",
    "evaluate_tuning_rules",
    "sync_tuning_files_to_db",
]
