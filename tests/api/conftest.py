import pytest
from fastapi.testclient import TestClient

from backend.app.config import Settings
from backend.app.db.connection import connect, init_db
from backend.app.main import create_app
from backend.app.security import passwords
from backend.app.services.analysis import AnalysisRunner
from backend.app.services.users import UserService

PASSWORD = "correct-horse-battery"
START_TIME = 1_700_000_000


class FakeClock:
    def __init__(self, now: int = START_TIME):
        self.now = now

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def fast_password_hashing(monkeypatch):
    monkeypatch.setattr(passwords, "SCRYPT_N", 2**10)


@pytest.fixture
def settings(tmp_path):
    return Settings(data_dir=tmp_path / "data")


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def app(settings, clock):
    application = create_app(settings)
    application.state.clock = clock
    return application


@pytest.fixture
def conn(settings):
    """A fresh, initialised database connection (autocommit mode; use transaction() for atomic groups)."""
    init_db(settings)
    connection = connect(settings.db_path)
    yield connection
    connection.close()


@pytest.fixture
def client(app):
    # raise_server_exceptions=False so unhandled errors are rendered by our handler, like in production
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def make_user(conn, clock):
    def factory(username="alice", role="analyst", password=PASSWORD):
        return UserService(conn, clock).create_user(username=username, password=password, role=role, via="test")

    return factory


@pytest.fixture
def login(app):
    """Returns (client, csrf_token) for a freshly logged-in user; each call gets its own cookie jar."""

    def do_login(username="alice", password=PASSWORD):
        session_client = TestClient(app, raise_server_exceptions=False)
        response = session_client.post("/auth/login", json={"username": username, "password": password})
        assert response.status_code == 200, response.text
        return session_client, response.json()["csrf_token"]

    return do_login


@pytest.fixture
def use_engine(app, settings):
    def install(engine):
        app.state.analysis_runner = AnalysisRunner(settings, analyze=engine)
        return engine

    return install
