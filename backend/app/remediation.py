"""Plain-language fix guidance used by the PDF report.

Keyed by OWASP ZAP rule id. Each entry is (who fixes it, why it matters, steps to fix).
"""

SERVER = "Server / DevOps"
DEV = "Developers"
REVIEW = "Security review"

ZAP_GUIDANCE = {
    "10003": (DEV, "An old JavaScript library with known weaknesses is served to visitors.",
              ["Update the library, or the plugin or theme that ships it, to a supported release.",
               "Remove the library if no page needs it, then clear caches and the CDN."]),
    "20020": (SERVER, "The server reports a software version that has known vulnerabilities.",
              ["Check the installed version on the server (operating system package may include backported fixes).",
               "Apply the vendor security updates, then hide the version: Apache 'ServerTokens Prod' and 'ServerSignature Off'."]),
    "10038": (SERVER, "Without a Content Security Policy, an injected script can run freely in the browser.",
              ["Add a Content-Security-Policy header. Start in Content-Security-Policy-Report-Only mode.",
               "List only the sources the site really uses, test the pages, then enforce the policy."]),
    "10055": (SERVER, "The Content Security Policy is too open, so it gives little protection.",
              ["Add the missing directives (for example default-src, frame-ancestors, form-action).",
               "Replace wildcards with exact hosts. Move inline script and style to files, or use nonces or hashes."]),
    "10020": (SERVER, "Another site can show your pages inside a hidden frame and trick users into clicking.",
              ["Send the header: X-Frame-Options: SAMEORIGIN",
               "Or add to the Content Security Policy: frame-ancestors 'self'"]),
    "10202": (DEV, "A form without an anti-CSRF token may let another site submit it as the logged-in user.",
              ["For each form that changes data, add a CSRF token and check it on the server (WordPress: nonces).",
               "Forms that only search or read data may be a false positive. Confirm and record it."]),
    "90003": (DEV, "If an external host is compromised, changed scripts or styles would load without warning.",
              ["Add integrity and crossorigin attributes to external script and link tags.",
               "Or host the files yourself. Files that change often cannot use integrity."]),
    "10035": (SERVER, "Browsers may connect over plain HTTP, where traffic can be read or changed.",
              ["Confirm every subdomain works over HTTPS.",
               "Send: Strict-Transport-Security: max-age=31536000 (add includeSubDomains only when all are ready)."]),
    "10021": (SERVER, "A browser may guess a file type and run content it should not.",
              ["Send the header on every response: X-Content-Type-Options: nosniff"]),
    "10036": (SERVER, "The Server header tells attackers which software and version to target.",
              ["Apache: ServerTokens Prod and ServerSignature Off. Nginx: server_tokens off.",
               "Check the CDN or load balancer does not add the version again."]),
    "10037": (SERVER, "The X-Powered-By header reveals the technology in use.",
              ["Remove the header (PHP: expose_php = Off)."]),
    "10054": (DEV, "A cookie without SameSite can be sent with requests coming from other sites.",
              ["Set SameSite=Lax (or Strict) on the cookie, together with Secure and HttpOnly."]),
    "10010": (DEV, "Scripts can read a cookie that lacks HttpOnly.", ["Set the HttpOnly flag on session cookies."]),
    "10011": (DEV, "A cookie without Secure can travel over plain HTTP.", ["Set the Secure flag on cookies."]),
    "10063": (SERVER, "Browser features such as camera or location are not restricted.",
              ["Send a Permissions-Policy header that disables the features the site does not use."]),
    "10017": (DEV, "Scripts from other domains run with full access to your pages.",
              ["Keep only trusted suppliers. Host scripts yourself or add integrity attributes."]),
    "10015": (SERVER, "Private pages could be kept by browsers or proxies.",
              ["For pages with personal data send: Cache-Control: no-store",
               "Long caching of public images, CSS and scripts is normal."]),
    "10096": (REVIEW, "A number that looks like a timestamp is visible. It is usually harmless.",
              ["Confirm the value is not sensitive. No change is needed if it is public."]),
    "10027": (REVIEW, "Comments in the page or script may reveal internal details.",
              ["Review the comments and remove any that mention internal systems, accounts or secrets."]),
    "10031": (REVIEW, "User input appears inside page attributes. It could be a sign of cross-site scripting.",
              ["Test these parameters manually. Encode output (WordPress: esc_attr, esc_url)."]),
    "10112": (REVIEW, "Informational: the scanner detected session handling.", ["No action needed."]),
    "10109": (REVIEW, "Informational: the site is built with modern JavaScript.", ["No action needed."]),
}

CATEGORY_GUIDANCE = {
    "SECRETS": (DEV, "A secret stored in code can be used by anyone who can read it.",
                ["Revoke and replace the secret first.", "Remove it from the code and history, and use a secret store."]),
    "SAST": (DEV, "The code at this location may be exploitable.",
             ["Check whether user input reaches this code.", "Apply the safe API or validation named by the rule, and add a test."]),
    "SCA": (DEV, "A dependency has a known vulnerability.",
            ["Upgrade to a fixed version and update the lock file.", "Run the tests and scan again."]),
    "IAC": (SERVER, "An infrastructure setting is weaker than recommended.",
            ["Change the configuration named by the rule and redeploy."]),
    "LICENSE": (REVIEW, "A dependency licence may not be allowed.", ["Confirm the licence with the responsible team."]),
    "CODE_QUALITY": (DEV, "This makes the code harder to maintain safely.", ["Refactor or fix the warning during normal work."]),
    "DAST": (DEV, "The running application showed this weakness.",
             ["Open the reference link, apply the recommended change and scan again."]),
}


def guidance_for(finding: dict) -> tuple[str, str, list[str]]:
    category = finding.get("category") or "OTHER"
    if category == "DAST" and str(finding.get("rule_id")) in ZAP_GUIDANCE:
        return ZAP_GUIDANCE[str(finding["rule_id"])]
    owner, why, steps = CATEGORY_GUIDANCE.get(category, (REVIEW, "Review this result.", ["Confirm it and apply a fix."]))
    if category == "SCA" and finding.get("package") and finding.get("fixed_version"):
        steps = [f"Upgrade {finding['package']} from {finding.get('installed_version') or 'the current version'} "
                 f"to {finding['fixed_version']} or later."] + steps[1:]
    if finding.get("remediation"):
        steps = [finding["remediation"]]
    return owner, why, steps
