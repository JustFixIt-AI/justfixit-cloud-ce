"""
justfixit.models — Pydantic v2 models matching shared-types contracts.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


# ─── System State ───────────────────────────────────────────────


class OsInfo(BaseModel):
    platform: Literal["windows", "macos", "linux"]
    version: str
    build: Optional[str] = None
    arch: Literal["x64", "arm64"]


class HardwareInfo(BaseModel):
    cpu: str
    ram_gb: float
    gpu: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None


class InstalledSoftware(BaseModel):
    name: str
    version: str
    publisher: Optional[str] = None


class ServiceInfo(BaseModel):
    name: str
    status: Literal["running", "stopped", "disabled", "unknown"]
    start_type: Optional[Literal["automatic", "manual", "disabled"]] = None


class ProcessInfo(BaseModel):
    name: str
    pid: int
    cpu_percent: Optional[float] = None
    memory_mb: Optional[float] = None


class ErrorEntry(BaseModel):
    source: str
    code: Optional[str] = None
    message: str
    timestamp: str
    severity: Literal["info", "warning", "error", "critical"]


class NetworkAdapter(BaseModel):
    name: str
    type: Literal["ethernet", "wifi", "vpn", "other"]
    status: Literal["connected", "disconnected"]
    ip_address: Optional[str] = None


class NetworkInfo(BaseModel):
    connected: bool
    adapters: list[NetworkAdapter]
    dns_servers: Optional[list[str]] = None


class DiskInfo(BaseModel):
    drive: str
    total_gb: float
    free_gb: float
    filesystem: str
    health: Optional[Literal["healthy", "warning", "critical"]] = None


class SystemState(BaseModel):
    os: OsInfo
    hardware: HardwareInfo
    software: list[InstalledSoftware]
    services: list[ServiceInfo]
    processes: list[ProcessInfo]
    errors: list[ErrorEntry]
    network: NetworkInfo
    disk: list[DiskInfo]
    symptoms: list[str]


# ─── Diagnosis ──────────────────────────────────────────────────

ProblemCategory = Literal[
    "software-repair",
    "system-update",
    "network",
    "disk",
    "performance",
    "driver",
    "security",
    "printer",
    "browser",
    "other",
]


class Problem(BaseModel):
    id: str
    category: ProblemCategory
    title: str
    description: str
    confidence: float
    severity: Literal["low", "medium", "high", "critical"]
    related_errors: list[str]


class DiagnosisResult(BaseModel):
    problems: list[Problem]
    diagnostic_id: Optional[str] = None
    diagnosis: Optional[str] = None
    confidence: Optional[float] = None
    fix_package_id: Optional[str] = None
    candidate_jfx_plan: Optional[dict] = None
    health_score: Optional[float] = None
    timestamp: Optional[str] = None


# ─── JFX Package ────────────────────────────────────────────────

PackageTier = Literal["vendor", "verified", "community", "experimental"]
TrustLevel = Literal["quarantine", "bronze", "silver", "gold", "platinum"]


class JfxSignature(BaseModel):
    signer: str
    signature: str
    certificate: Optional[str] = None


class JfxSignatures(BaseModel):
    vendor: Optional[JfxSignature] = None
    platform: Optional[JfxSignature] = None
    content_hash: str
    signature_format: Optional[Literal["ed25519", "rsa-sha256", "sigstore"]] = None


class JfxMetadata(BaseModel):
    name: str
    description: str
    author: str
    platform: list[str]
    category: ProblemCategory
    risk_level: Literal["low", "medium", "high", "critical"]
    estimated_time_minutes: float
    requires_reboot: bool
    tags: list[str]
    tier: Optional[PackageTier] = None


class JfxDiagnostics(BaseModel):
    detection_rules: list[str]
    applies_when: Literal["ALL", "ANY"]


class JfxStep(BaseModel):
    step: int
    op: str
    args: Optional[dict[str, str]] = None
    capture: Optional[str] = None
    on_fail: Literal["CONTINUE", "ABORT", "ROLLBACK", "LOG_WARNING", "RETRY"]
    timeout_seconds: Optional[int] = None


class JfxExecution(BaseModel):
    pre_flight: Optional[list[JfxStep]] = None
    steps: list[JfxStep]
    post_flight: Optional[list[JfxStep]] = None


class JfxRollback(BaseModel):
    steps: list[JfxStep]


class JfxVerification(BaseModel):
    success_criteria: list[str]
    verification_steps: Optional[list[JfxStep]] = None
    timeout_minutes: Optional[float] = None


class JfxPackage(BaseModel):
    jfx_version: str
    package_id: str
    version: str
    metadata: JfxMetadata
    signatures: JfxSignatures
    diagnostics: JfxDiagnostics
    prerequisites: list[str]
    execution: JfxExecution
    rollback: JfxRollback
    verification: JfxVerification


# ─── Fix Selection ──────────────────────────────────────────────


class FixRecommendation(BaseModel):
    recommended: JfxPackage
    alternatives: list[JfxPackage] = Field(default_factory=list)
    risk_score: float
    confirmation_token: str


# ─── Execution ──────────────────────────────────────────────────

ExecutionOutcome = Literal["success", "failure", "partial", "rollback"]


class ExecutionResult(BaseModel):
    execution_id: str
    approved: bool
    risk_score: float
    consensus: Optional[dict] = None


# ─── Outcome Reporting ──────────────────────────────────────────


class OutcomeReport(BaseModel):
    acknowledged: bool


# ─── Search ─────────────────────────────────────────────────────


class PackageSummary(BaseModel):
    package_id: str
    version: str
    name: str
    description: str
    tier: PackageTier
    trust_level: TrustLevel
    score: float
    success_rate: float
    execution_count: int
    platform: list[str]
    category: ProblemCategory
    risk_level: Literal["low", "medium", "high", "critical"]


class SearchResult(BaseModel):
    results: list[PackageSummary]
    total: int
    page: int = 1
