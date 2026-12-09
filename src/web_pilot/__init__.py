"""web-pilot: deterministic replay, credential vault, recording, healing, CLI & workbench.

Public names are imported lazily (PEP 562), so `import web_pilot` and `python -m web_pilot.gate`
work on a machine that has no Playwright yet; the first access to a name imports its module.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from web_pilot.chain import (
        ChainDefinition,
        ChainResult,
        load_chain,
        run_chain,
    )
    from web_pilot.credentials import (
        CredentialProvider,
        DictCredentialProvider,
        EncryptedStorageStateVault,
        LocalEncryptedCredentialStore,
    )
    from web_pilot.engine import (
        ReasonCode,
        RunResult,
        StepEvidence,
        run,
    )
    from web_pilot.flow import (
        DEFAULT_DANGER_KEYWORDS,
        FlowDefinition,
        FlowDiff,
        FlowStep,
        FlowValidationError,
        LocatorCandidate,
        diff_flows,
        load_flow,
        validate_flow_data,
    )
    from web_pilot.healer import (
        HealProposal,
        HealResult,
        accept_proposal,
        heal_flow,
        load_proposal,
        reject_proposal,
    )
    from web_pilot.llm import (
        ModelAuditEntry,
        ModelCallError,
        ModelConfig,
        ModelNotConfiguredError,
        OpenAICompatClient,
    )
    from web_pilot.recorder import (
        RecordResult,
        record_flow,
    )

_LAZY: dict[str, str] = {
    "ChainDefinition": "web_pilot.chain",
    "ChainResult": "web_pilot.chain",
    "load_chain": "web_pilot.chain",
    "run_chain": "web_pilot.chain",
    "CredentialProvider": "web_pilot.credentials",
    "DictCredentialProvider": "web_pilot.credentials",
    "EncryptedStorageStateVault": "web_pilot.credentials",
    "LocalEncryptedCredentialStore": "web_pilot.credentials",
    "ReasonCode": "web_pilot.engine",
    "RunResult": "web_pilot.engine",
    "StepEvidence": "web_pilot.engine",
    "run": "web_pilot.engine",
    "DEFAULT_DANGER_KEYWORDS": "web_pilot.flow",
    "FlowDefinition": "web_pilot.flow",
    "FlowDiff": "web_pilot.flow",
    "FlowStep": "web_pilot.flow",
    "FlowValidationError": "web_pilot.flow",
    "LocatorCandidate": "web_pilot.flow",
    "diff_flows": "web_pilot.flow",
    "load_flow": "web_pilot.flow",
    "validate_flow_data": "web_pilot.flow",
    "HealProposal": "web_pilot.healer",
    "HealResult": "web_pilot.healer",
    "accept_proposal": "web_pilot.healer",
    "heal_flow": "web_pilot.healer",
    "load_proposal": "web_pilot.healer",
    "reject_proposal": "web_pilot.healer",
    "ModelAuditEntry": "web_pilot.llm",
    "ModelCallError": "web_pilot.llm",
    "ModelConfig": "web_pilot.llm",
    "ModelNotConfiguredError": "web_pilot.llm",
    "OpenAICompatClient": "web_pilot.llm",
    "RecordResult": "web_pilot.recorder",
    "record_flow": "web_pilot.recorder",
}

__all__ = [
    "ChainDefinition",
    "ChainResult",
    "CredentialProvider",
    "DEFAULT_DANGER_KEYWORDS",
    "DictCredentialProvider",
    "EncryptedStorageStateVault",
    "FlowDefinition",
    "FlowDiff",
    "FlowStep",
    "FlowValidationError",
    "HealProposal",
    "HealResult",
    "LocalEncryptedCredentialStore",
    "LocatorCandidate",
    "ModelAuditEntry",
    "ModelCallError",
    "ModelConfig",
    "ModelNotConfiguredError",
    "OpenAICompatClient",
    "ReasonCode",
    "RecordResult",
    "RunResult",
    "StepEvidence",
    "accept_proposal",
    "diff_flows",
    "heal_flow",
    "load_chain",
    "load_flow",
    "load_proposal",
    "record_flow",
    "reject_proposal",
    "run",
    "run_chain",
    "validate_flow_data",
]


def __getattr__(name: str) -> Any:
    module_name = _LAZY.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module_name), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY))
