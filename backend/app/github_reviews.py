"""Read GitHub pull-request reviews and comments, including CodeRabbit bot feedback."""
from __future__ import annotations
import os
import httpx

def fetch_pull_request_reviews(owner: str, repo: str, number: int) -> dict:
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("GITHUB_TOKEN is not configured. Use a fine-grained token with pull-request read access.")
    if not owner.replace("-", "").replace("_", "").isalnum() or not repo.replace("-", "").replace("_", "").isalnum():
        raise ValueError("Invalid GitHub owner or repository.")
    if number < 1:
        raise ValueError("Pull request number must be positive.")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    base = f"https://api.github.com/repos/{owner}/{repo}/pulls/{number}"
    with httpx.Client(timeout=20, follow_redirects=False, headers=headers) as client:
        review_response = client.get(base + "/reviews")
        comment_response = client.get(base + "/comments")
    if review_response.status_code >= 400 or comment_response.status_code >= 400:
        raise RuntimeError(f"GitHub API request failed (reviews={review_response.status_code}, comments={comment_response.status_code}).")
    reviews, comments = review_response.json(), comment_response.json()
    normalized = []
    for item in reviews + comments:
        user = item.get("user") or {}
        login = user.get("login", "unknown")
        body = item.get("body") or ""
        if not body.strip():
            continue
        normalized.append({
            "id": item.get("id"), "author": login,
            "is_coderabbit": "coderabbit" in login.lower() or "coderabbit" in (user.get("type") or "").lower(),
            "state": item.get("state", "COMMENTED"),
            "path": item.get("path"), "line": item.get("line") or item.get("original_line"),
            "body": body[:12000], "html_url": item.get("html_url"),
            "created_at": item.get("submitted_at") or item.get("created_at"),
        })
    return {"owner": owner, "repository": repo, "pull_request": number,
            "coderabbit_reviews": [x for x in normalized if x["is_coderabbit"]],
            "all_reviews": normalized}
