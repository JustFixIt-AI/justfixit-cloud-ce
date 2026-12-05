"""Shared test fixtures for the justfixit SDK tests."""

import pytest

from justfixit.models import (
    DiskInfo,
    ErrorEntry,
    HardwareInfo,
    InstalledSoftware,
    NetworkInfo,
    OsInfo,
    ProcessInfo,
    ServiceInfo,
    SystemState,
)


@pytest.fixture
def sample_system_state() -> SystemState:
    return SystemState(
        os=OsInfo(platform="windows", version="11", arch="x64"),
        hardware=HardwareInfo(cpu="Intel i7", ram_gb=16),
        software=[InstalledSoftware(name="Office", version="365")],
        services=[ServiceInfo(name="Spooler", status="running")],
        processes=[ProcessInfo(name="explorer.exe", pid=1234)],
        errors=[
            ErrorEntry(
                source="EventLog",
                message="Application crash",
                timestamp="2024-01-01T00:00:00Z",
                severity="error",
            )
        ],
        network=NetworkInfo(connected=True, adapters=[]),
        disk=[DiskInfo(drive="C:", total_gb=500, free_gb=100, filesystem="NTFS")],
        symptoms=["slow startup"],
    )
