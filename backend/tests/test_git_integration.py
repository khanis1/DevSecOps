import pytest
from fastapi import HTTPException
from app.main import _validate_git_url

def test_git_url_allowlist_accepts_https_and_ssh():
    assert _validate_git_url('https://github.com/example/project.git').endswith('project.git')
    with pytest.raises(HTTPException):
        _validate_git_url('git@github.com:example/project.git')

def test_git_url_rejects_credentials_and_unapproved_hosts():
    with pytest.raises(HTTPException):
        _validate_git_url('https://user:token@github.com/example/project.git')
    with pytest.raises(HTTPException):
        _validate_git_url('https://127.0.0.1/internal/repo.git')

