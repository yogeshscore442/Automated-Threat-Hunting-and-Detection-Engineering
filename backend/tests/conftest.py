"""Shared pytest fixtures for isolated ThreatHunt-X backend tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import Base, create_app_engine  # noqa: E402


@pytest.fixture()
def db_session(tmp_path: Path) -> Session:
    db_file = tmp_path / "test_threathunt.db"
    engine = create_app_engine(f"sqlite:///{db_file.as_posix()}")
    import app.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def rules_dir() -> Path:
    return PROJECT_ROOT / "rules"
