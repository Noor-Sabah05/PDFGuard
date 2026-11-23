import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.main import create_app


@pytest.fixture
def settings(tmp_path):
    return Settings(data_dir=tmp_path / "data")


@pytest.fixture
def app(settings):
    return create_app(settings)


@pytest.fixture
def conn(settings):
    """A fresh, initialised database connection (autocommit mode; use transaction() for atomic groups)."""
    from backend.app.db.connection import connect, init_db

    init_db(settings)
    connection = connect(settings.db_path)
    yield connection
    connection.close()


@pytest.fixture
def client(app):
    # raise_server_exceptions=False so unhandled errors are rendered by our handler, like in production
    return TestClient(app, raise_server_exceptions=False)
