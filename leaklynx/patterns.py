"""Detection rules for LeakLynx: known secret formats + generic + entropy."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str  # critical | high | medium | low
    regex: re.Pattern
    description: str
    secret_group: int = 0  # 0 = whole match


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern)


RULES: list[Rule] = [
    Rule("private-key", "Private key (PEM)", "critical",
         _r(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
         "A PEM private key block is committed in plain text."),
    Rule("putty-private-key", "PuTTY private key", "critical",
         _r(r"PuTTY-User-Key-File-\d+:"),
         "A PuTTY private key file is committed in plain text."),
    Rule("aws-access-key", "AWS access key ID", "critical",
         _r(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
         "AWS access key ID. Pair it with a secret key and the account is open."),
    Rule("aws-secret", "AWS secret access key", "critical",
         _r(r"(?i)['\"]?aws[_\- ]?secret[_\- ]?(?:access[_\- ]?)?key['\"]?\s*[:=]\s*['\"]([A-Za-z0-9/+=]{40})['\"]"),
         "AWS secret access key assigned in code.", secret_group=1),
    Rule("gcp-service-account", "Google service account key", "critical",
         _r(r'"type"\s*:\s*"service_account"'),
         "Google Cloud service-account JSON key file."),
    Rule("google-api-key", "Google API key", "high",
         _r(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
         "Google API key (Maps, Firebase, YouTube and more)."),
    Rule("google-oauth-secret", "Google OAuth client secret", "high",
         _r(r"\bGOCSPX-[A-Za-z0-9_\-]{20,}\b"),
         "Google OAuth client secret; can impersonate your app in OAuth flows."),
    Rule("github-token", "GitHub token", "critical",
         _r(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b"),
         "GitHub personal/OAuth/app token."),
    Rule("github-fine-grained", "GitHub fine-grained PAT", "critical",
         _r(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b"),
         "GitHub fine-grained personal access token."),
    Rule("gitlab-token", "GitLab token", "critical",
         _r(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
         "GitLab personal access token."),
    Rule("slack-token", "Slack token", "high",
         _r(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
         "Slack bot/user/app token."),
    Rule("slack-app-token", "Slack app-level token", "high",
         _r(r"\bxapp-[A-Za-z0-9\-]{10,}\b"),
         "Slack app-level token; can open Socket Mode connections as your app."),
    Rule("slack-webhook", "Slack webhook URL", "high",
         _r(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_/]+"),
         "Slack incoming webhook URL; anyone can post to the channel."),
    Rule("stripe-key", "Stripe secret key", "critical",
         _r(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
         "Stripe secret/restricted key. Live keys move real money."),
    Rule("stripe-webhook-secret", "Stripe webhook secret", "high",
         _r(r"\bwhsec_[A-Za-z0-9]{16,}\b"),
         "Stripe webhook signing secret; can forge webhook events."),
    Rule("openai-key", "OpenAI API key", "high",
         _r(r"\bsk-(?!ant-|or-)(?:proj-)?[A-Za-z0-9_\-]{20,}\b"),
         "OpenAI API key; leaked keys get drained for credits."),
    Rule("anthropic-key", "Anthropic API key", "high",
         _r(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
         "Anthropic (Claude) API key."),
    Rule("sendgrid-key", "SendGrid API key", "high",
         _r(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
         "SendGrid API key; can send mail as your domain."),
    Rule("twilio-key", "Twilio API key", "high",
         _r(r"\bSK[0-9a-fA-F]{32}\b"),
         "Twilio API key SID format."),
    Rule("npm-token", "npm token", "high",
         _r(r"\bnpm_[A-Za-z0-9]{36}\b"),
         "npm access token; can publish packages as you."),
    Rule("pypi-token", "PyPI token", "high",
         _r(r"\bpypi-[A-Za-z0-9_\-]{50,}\b"),
         "PyPI upload token; can publish packages as you."),
    Rule("telegram-bot", "Telegram bot token", "high",
         _r(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b"),
         "Telegram bot token; full control of the bot."),
    Rule("discord-webhook", "Discord webhook URL", "medium",
         _r(r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+"),
         "Discord webhook URL; anyone can post to the channel."),
    Rule("jwt", "JSON Web Token (JWT)", "medium",
         _r(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
         "A signed JWT hard-coded in source. Check its expiry and claims."),
    Rule("db-url", "Database URL with password", "critical",
         _r(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|cockroachdb)://[^\s:'\"/@]+:([^\s'\"/@]{3,})@"),
         "Database/queue connection string with an embedded password.", secret_group=1),
    Rule("basic-auth-url", "URL with embedded credentials", "high",
         _r(r"https?://[^\s:'\"/@]+:([^\s'\"/@]{3,})@[^\s'\"]+"),
         "HTTP URL with a password in it.", secret_group=1),
    Rule("bearer-token", "Hard-coded Bearer token", "high",
         _r(r"(?i)['\"]?authorization['\"]?\s*[:=]\s*['\"]?Bearer\s+([A-Za-z0-9._\-+/=]{16,})"),
         "Hard-coded Authorization Bearer token.", secret_group=1),
    Rule("azure-storage", "Azure storage connection string", "critical",
         _r(r"(?i)DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=([A-Za-z0-9+/=]{40,})"),
         "Azure Storage account key in a connection string.", secret_group=1),
    Rule("heroku-key", "Heroku API key", "high",
         _r(r"(?i)heroku[^\n]{0,30}['\"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]"),
         "Heroku API key (UUID format near the word heroku).", secret_group=1),
    Rule("shopify-token", "Shopify access token", "critical",
         _r(r"\bshp(?:at|ca|pa|ss)_[A-Za-z0-9]{32,}\b"),
         "Shopify Admin API access token; full store access."),
    Rule("square-token", "Square access token", "critical",
         _r(r"\b(?:sq0atp-[A-Za-z0-9_\-]{22,}|EAAA[A-Za-z0-9_\-]{40,})\b"),
         "Square access token; can move money and read payments."),
    Rule("digitalocean-token", "DigitalOcean token", "critical",
         _r(r"\bdop_v1_[0-9a-f]{64}\b"),
         "DigitalOcean personal access token; full cloud account access."),
    Rule("linear-key", "Linear API key", "high",
         _r(r"\blin_api_[A-Za-z0-9]{40,}\b"),
         "Linear API key."),
    Rule("age-secret-key", "age secret key", "critical",
         _r(r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b"),
         "age encryption secret key; decrypts everything encrypted to it."),
    Rule("vault-token", "HashiCorp Vault token", "critical",
         _r(r"\bhv[sb]\.[A-Za-z0-9_\-]{20,}\b"),
         "HashiCorp Vault service/batch token."),
    Rule("doppler-token", "Doppler token", "high",
         _r(r"\bdp\.(?:st|sa|ct|scim|audit)\.[A-Za-z0-9_\-]{20,}\b"),
         "Doppler secrets-manager token."),
    Rule("supabase-key", "Supabase service key", "high",
         _r(r"\bsbp_[0-9a-f]{40}\b"),
         "Supabase personal access token."),
    Rule("cloudflare-token", "Cloudflare API token", "high",
         _r(r"(?i)cloudflare[^\n]{0,40}['\"]([A-Za-z0-9_\-]{40})['\"]"),
         "Cloudflare API token assigned near the word cloudflare.",
         secret_group=1),
    Rule("openrouter-key", "OpenRouter API key", "high",
         _r(r"\bsk-or-v1-[0-9a-f]{64}\b"),
         "OpenRouter API key; leaked keys get drained for credits."),
    Rule("generic-assignment", "Hard-coded secret assignment", "high",
         _r(r"(?i)['\"`]?(?:[A-Za-z][A-Za-z0-9]{0,30}[_\-]){0,4}(?:api[_\-]?key|apikey|secret[_\-]?key|client[_\-]?secret|access[_\-]?token|refresh[_\-]?token|session[_\-]?key|access[_\-]?key|auth[_\-]?token|private[_\-]?token|private[_\-]?key|encryption[_\-]?key|signing[_\-]?key|secret|token|password|passwd|pwd)\b['\"`]?\s*[:=]\s*['\"`]([^'\"`\s]{8,})['\"`]"),
         "A secret-looking variable assigned a literal value.", secret_group=1),
]

# Values that are obviously placeholders, not real secrets.
_PLACEHOLDER = re.compile(
    # The word must end at a separator, digit or end of value, so real
    # values such as "testing12345" or "noneShallPass99" are not
    # suppressed just for starting with a placeholder word.
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|your[_\- ]|"
    r"(?:example|sample|dummy|test|insert|replace|todo|none|null|undefined|"
    r"true|false|placeholder|changeme|change[_\- ]?me)(?:[_\- ]|\d|$)|"
    r"(?:password123?|admin123?|letmein|secret123?)(?:[_\- ]|$)|"
    r"\$\{|<[^>]+>|\{\{)"
)
_ENV_REF = re.compile(r"(?i)(os\.environ|process\.env|getenv|env\(|config\[|settings\.|vault)")


def is_placeholder(value: str) -> bool:
    v = value.strip()
    if len(v) < 8:
        return True
    if _PLACEHOLDER.search(v):
        return True
    if len(set(v)) <= 2:  # aaaaaaaa, 11111111
        return True
    return False


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


_QUOTED = re.compile(r"""['"]([A-Za-z0-9+/=_\-]{20,})['"]""")
_HEX_HASH = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def entropy_candidates(line: str, threshold: float = 4.5):
    """Yield high-entropy quoted strings that look like random secrets."""
    for m in _QUOTED.finditer(line):
        value = m.group(1)
        if _HEX_HASH.match(value):  # likely a hash/checksum, not a secret
            continue
        if is_placeholder(value):
            continue
        has_mix = (
            any(c.islower() for c in value)
            and any(c.isupper() for c in value)
            and any(c.isdigit() for c in value)
        )
        if has_mix and shannon_entropy(value) >= threshold:
            yield value, m.start(1)
