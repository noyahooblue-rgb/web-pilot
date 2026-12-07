"""web-pilot: deterministic replay, credential vault, recording, healing, CLI & workbench."""

from web_pilot.chain import ChainDefinition, ChainResult, load_chain, run_chain
from web_pilot.credentials import (
    CredentialProvider,
    DictCredentialProvider,
    EncryptedStorageStateVault,
    LocalEncryptedCredentialStore,
)
from web_pilot.engine import ReasonCode, RunResult, StepEvidence, run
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
from web_pilot.recorder import RecordResult, record_flow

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
