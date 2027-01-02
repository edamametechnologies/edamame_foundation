//! Shared secret redaction: the one place that knows what a secret looks like.
//!
//! Every surface that can carry a credential into a log line, a Sentry event,
//! an RPC trace or an excerpt served to a client funnels through here:
//!
//! - [`redact_text`]: known secret *shapes* anywhere in free text (EDAMAME
//!   `edm_` / `edak_` keys, Anthropic `sk-ant-`, OpenAI `sk-`, GitHub `ghp_` /
//!   `gho_` / `ghu_` / `ghs_` / `ghr_` / `github_pat_`, AWS `AKIA` / `ASIA`,
//!   Slack `xox?-` / `xapp-`, Google `AIza`, Telegram bot tokens (bare and as
//!   the `/bot<token>/` segment of a Bot API URL), `Bearer` values, JWTs, PEM
//!   private key blocks, `user:password@` URL userinfo) plus the values of
//!   secret-named fields (`pin`, `password`, `api_key`, `*_token`, `secret`,
//!   `authorization`, ... in JSON, `key=value`, `key: value`,
//!   `--flag value` and `name value` shapes).
//! - [`redact_log_line`]: [`redact_text`] plus the privacy keys the log files
//!   have always masked (`id`, `uuid`, `device`, `device_id`, `code`, ...) and
//!   e-mail addresses (the local part; see [`redact_email`]).
//!   Used by the file / stdout / memory log writers and the Sentry scrubber.
//! - [`redact_json_value`] / [`redact_json_str`]: secret-named fields of a JSON
//!   document replaced whole, JSON nested inside string values included.
//! - [`redact_cli_args`]: the value after a secret-named flag in an argv.
//! - [`redact_url_credentials`]: the password in a URL authority and the value
//!   of secret-bearing query parameters.
//! - [`redact_secret_like_text`]: the `redacted_excerpt` privacy-tier masker for
//!   transcript- and file-derived excerpts (line-level, high-entropy aware).
//! - [`mask_presence`]: the `Debug` convention for a credential field
//!   (`"empty"` or `"[REDACTED]"`, never the value).
//!
//! Before 2.0.2 each of these lived next to one caller (the logger, core's RPC
//! tracer, the raw-session debug dump, agent_visibility) with diverging lists;
//! a shape one of them knew the others missed. Add a new shape here, with a
//! positive and a negative test, and every surface picks it up.

use lazy_static::lazy_static;
use regex::{Captures, Regex};
use serde_json::Value;

/// Replacement for a secret whose length is not preserved.
pub const REDACTED: &str = "[REDACTED]";

/// `Debug` / display convention for a credential field: `"empty"` when unset,
/// [`REDACTED`] otherwise. The value itself is never returned.
pub fn mask_presence(value: &str) -> &'static str {
    if value.is_empty() {
        "empty"
    } else {
        REDACTED
    }
}

// ---------------------------------------------------------------------------
// Secret-named fields
// ---------------------------------------------------------------------------

/// Field names whose value is a secret when they are the whole name.
const SECRET_EXACT_FIELDS: &[&str] = &[
    "pin",
    "key",
    "psk",
    "password",
    "passwd",
    "pwd",
    // libpq's password variable (`PGPASSWORD=... psql`), one word.
    "pgpassword",
    "secret",
    "token",
    "authorization",
    "credential",
    "credentials",
    "cookie",
];

/// Name endings that make a field a secret with any `_` / `-` separated
/// prefix: `api_key`, `edamame_api_key`, `mcp_psk`, `oauth_refresh_token`,
/// `slack_bot_token`, `client_secret`, `edamame_pin`, `x-api-key`,
/// `mysql_pwd`, ... Whole segments only, so `finding_key`, `session_id` and
/// `input_tokens` stay readable.
const SECRET_FIELD_SUFFIXES: &[&str] = &[
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "psk",
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "pin",
    "credential",
    "credentials",
    "pem",
    "cookie",
];

/// Privacy keys the log writers mask on top of the secrets (whole words,
/// case-sensitive, as the logger always did).
const LOG_PRIVACY_FIELDS: &[&str] = &["id", "uuid", "device", "Device ID", "device_id", "code"];

/// Name endings, compared without `_` and `-`, whose value is a secret
/// whatever it looks like: after one of them a plain word is a value too
/// (`password hunter`) and a small number is no exemption (`pin: 123`). The
/// other names (`key`, `credentials`, `cookie`, `authorization`, `pem` and
/// the privacy keys) are also ordinary words of log text.
const STRONG_SECRET_SUFFIXES: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "psk",
    "pin",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
];

/// Words that are prose, not a value, after a strongly secret name and
/// spaces alone: function words, and the words EDAMAME's log lines,
/// notifications and threat names put after such a name (`token required`,
/// `secret store unavailable`, `password is too weak`, `no password
/// manager`, `PIN success flag`, `daily token budget`, `Token URL:`). Any
/// other plain word there is masked (`password hunter`). A password that is
/// exactly one of these words reads through: the price of those lines
/// staying readable.
const PROSE_AFTER_SECRET_NAME: &str = concat!(
    "a an the this that these those it its and or nor but not no never yet so if as at by ",
    "for from in into of on per than then to via with without is are was were be been ",
    "being has have had do does did will would can cannot could may might must should ",
    "still already also only now again here isn't aren't wasn't weren't hasn't haven't ",
    "doesn't don't didn't won't can't couldn't shouldn't wouldn't ",
    "accepted access auth authentication available budget called changed configured ",
    "content data disabled empty enabled endpoint exchange expired expires exposure ",
    "failed file flag found hint hints insufficient invalid length loaded manager ",
    "material missing permissions prompt refresh refreshed rejected removed required ",
    "reset rotated rotation saved scan set signal stats store stored strengths success ",
    "successfully type unavailable unset updated url usage valid validated validation ",
    "verified waste",
);

/// True when a field (JSON key, header, flag, env var) of this name carries a
/// secret. Case-insensitive; `-` and `_` are equivalent; a leading `--` / `-`
/// (CLI flag) is ignored.
pub fn is_secret_field_name(name: &str) -> bool {
    let normalized = name
        .trim()
        .trim_start_matches('-')
        .to_ascii_lowercase()
        .replace('-', "_");
    if normalized.is_empty() {
        return false;
    }
    if SECRET_EXACT_FIELDS.contains(&normalized.as_str()) {
        return true;
    }
    SECRET_FIELD_SUFFIXES.iter().any(|suffix| {
        normalized == *suffix
            || normalized
                .strip_suffix(suffix)
                .map(|prefix| prefix.ends_with('_'))
                .unwrap_or(false)
    })
}

/// How a named field is written (see [`FIELD_SHAPES`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShapeKind {
    Flag,
    Pair,
    Spaced,
}

/// Capture groups of one way a named field is written (see
/// [`build_named_field_regex`]).
struct FieldShape {
    kind: ShapeKind,
    key: &'static str,
    name: &'static str,
    escaped: &'static str,
    quoted: &'static str,
    raw: &'static str,
    single: &'static str,
    bare: &'static str,
}

/// The ways a named field is written: a CLI flag (`--pin 123456`,
/// `--llm-api-key=...`), a pair (`pin: 123456`, `"api_key":"..."`,
/// `password=...`), and a name and value apart by spaces only
/// (`PIN 654321 accepted`).
const FIELD_SHAPES: [FieldShape; 3] = [
    FieldShape {
        kind: ShapeKind::Flag,
        key: "flag_key",
        name: "flag_name",
        escaped: "flag_escaped",
        quoted: "flag_quoted",
        raw: "flag_raw",
        single: "flag_single",
        bare: "flag_bare",
    },
    FieldShape {
        kind: ShapeKind::Pair,
        key: "pair_key",
        name: "pair_name",
        escaped: "pair_escaped",
        quoted: "pair_quoted",
        raw: "pair_raw",
        single: "pair_single",
        bare: "pair_bare",
    },
    FieldShape {
        kind: ShapeKind::Spaced,
        key: "spaced_key",
        name: "spaced_name",
        escaped: "spaced_escaped",
        quoted: "spaced_quoted",
        raw: "spaced_raw",
        single: "spaced_single",
        bare: "spaced_bare",
    },
];

/// Regex over `<name><sep><value>` for the given name alternation, in the
/// three [`FIELD_SHAPES`]. Which values are masked is decided in
/// [`NamedFields::mask`].
fn build_named_field_regex(names: &str) -> Regex {
    // Keys and values may be JSON-escaped (`\"pin\":\"123456\"`) when a
    // JSON string is logged through Debug. A quoted value steps over its
    // escape pairs, so a PEM body (`\n`) or a password holding `\\` or
    // `\"` is masked whole instead of up to its first backslash; the
    // JSON-escaped form sees those as `\\n`, `\\\\` and `\\\"`, and ends
    // at the first `\"` that does not close one of them. `"[^"]+"` stays
    // as the fallback for a quoted value ending in a lone backslash. A
    // single-quoted value runs to its closing quote on the same line
    // (`--password 'correct horse'`).
    let quoted = r#"(?:[^"\\]|\\.)+"#;
    let escaped = r#"(?:[^"\\]|\\[^"\\]|\\\\(?:\\.|[^"\\]))+"#;
    // A bare value runs to the next space, `"`, `,` or `}`. It may start
    // with a quote or a symbol (`'hunter2`, `$ecret99`, `!Passw0rd`, `-1`),
    // but not with a backslash (the backslash of an escaped key is never
    // masked in place of a value), a bracket (`[REDACTED]`, `(none)`, the
    // `{` of a nested struct), `:`, `=` or `&` (`token::refresh`, `pin ==
    // 0`, `pin: &str`), or a dash before anything but a digit (the next
    // flag in `--password --user bob`).
    let bare = r#"(?:[^\s",}\\()\[\]{<>:=&-]|-[0-9.])[^\s",}]*"#;
    let value = |shape: &FieldShape| {
        format!(
            r#"(?:\\"(?P<{}>{escaped})\\"|"(?P<{}>{quoted})"|"(?P<{}>[^"]+)"|'(?P<{}>[^'\n]+)'|(?P<{}>{bare}))"#,
            shape.escaped, shape.quoted, shape.raw, shape.single, shape.bare
        )
    };
    let [flag, pair, spaced] = &FIELD_SHAPES;
    // A separator is required between name and value, so `--pin-file` or
    // `pin_llm_adjudication` are not read as a `pin` followed by a value.
    // A flag's dashes start the text or follow a character that is no
    // letter, digit or `_` (` --pin`, `ARGS=--password`, `"--pin`), so
    // `well-known-token` is no flag. A flag or a pair steps over the `Some(`
    // of an `Option` around its value. A pair's name may be quoted either
    // way (`"pin":`, `'password':`, `\"pin\":`).
    let pattern = [
        format!(
            r#"(?P<{}>\B--?\b(?P<{}>{names})\b(?:\s*=\s*|\s+)(?:Some\()?){}"#,
            flag.key,
            flag.name,
            value(flag)
        ),
        format!(
            r#"(?P<{}>\\?["']?\b(?P<{}>{names})\b\\?["']?\s*[:=]\s*(?:Some\()?){}"#,
            pair.key,
            pair.name,
            value(pair)
        ),
        format!(
            r#"(?P<{}>\b(?P<{}>{names})\b\s+){}"#,
            spaced.key,
            spaced.name,
            value(spaced)
        ),
    ]
    .join("|");
    Regex::new(&pattern).expect("Failed to compile named-field redaction regex")
}

/// Whether a field of this name (as [`build_named_field_regex`] matched it)
/// holds a secret whatever its value looks like ([`STRONG_SECRET_SUFFIXES`]).
fn is_strong_secret_name(name: &str) -> bool {
    let compact: String = name
        .chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    STRONG_SECRET_SUFFIXES
        .iter()
        .any(|suffix| compact.ends_with(suffix))
}

/// Punctuation that ends a word of prose (`token required.`, `password
/// hunter,`): it does not make the word a value.
const TRAILING_PUNCTUATION: [char; 8] = ['.', ',', ':', ';', '!', '?', ')', ']'];

/// Letters, `_`, `'` and `-` only: a word of prose or an identifier, with
/// no digit or symbol.
fn is_plain_word(word: &str) -> bool {
    word.chars()
        .all(|c| c.is_alphabetic() || matches!(c, '_' | '\'' | '-'))
}

fn is_prose_after_secret_name(word: &str) -> bool {
    PROSE_AFTER_SECRET_NAME
        .split_ascii_whitespace()
        .any(|prose| word.eq_ignore_ascii_case(prose))
}

/// After a name that is not strongly secret and spaces alone, a word is a
/// value when it starts with a letter, a digit or `_` and holds a digit or a
/// symbol (`device 4f3c2a1b...`, `code 1168`, `uuid 3f2504e0-...`), or is a
/// run of 16 letters or more (`key ABCDEFGHIJKLMNOP`). Any other word is
/// prose (`device type`, `credentials enabled`, `code is`, `key isn't`, `id
/// 'privacy'`).
fn word_is_value_after_weak_name(word: &str) -> bool {
    let body = word.trim_end_matches(TRAILING_PUNCTUATION);
    let letter_run = body.chars().count() >= 16 && body.chars().all(char::is_alphabetic);
    word.starts_with(|c: char| c.is_alphanumeric() || c == '_')
        && (!is_plain_word(body) || letter_run)
}

/// Bare values that hide nothing, so they stay readable: booleans and unset
/// markers (`false`, `None`, `null`) after any name; after a name that is
/// not strongly secret, a number of at most three integer digits and two
/// decimals (`48`, `3.65`, `-1`: sub-scores, counts, event ids; under ten
/// bits, nothing a key or an identifier is made of); and after `code`, a
/// status or error code ([`is_status_code`]). A quoted value is never
/// exempt, nor is anything else: an ambiguous field stays masked.
fn bare_value_hides_nothing(name: &str, value: &str) -> bool {
    let value = value.trim_end_matches([')', ']', ';', ',', '.', ':']);
    ["true", "false", "none", "null"]
        .iter()
        .any(|word| value.eq_ignore_ascii_case(word))
        || (!is_strong_secret_name(name) && is_small_number(value))
        || (name == "code" && is_status_code(value))
}

/// At most three integer digits and two decimals, an optional sign.
fn is_small_number(value: &str) -> bool {
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    let (integer, fraction) = match unsigned.split_once('.') {
        Some((integer, fraction)) => (integer, Some(fraction)),
        None => (unsigned, None),
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    integer.len() <= 3
        && digits(integer)
        && fraction.is_none_or(|fraction| fraction.len() <= 2 && digits(fraction))
}

/// A status or error code: at most four decimal digits (`400`, `1168`), a
/// negative number (`-2147024891`, `-32601`: HRESULTs and JSON-RPC errors
/// written signed), a hex code (`0x80070005`) or a name made of letters and
/// `_` (`Unavailable`, `ConnectionRefused`, `ERROR_ACCESS_DENIED`). Five
/// digits or more are never a status code here, Windows socket errors
/// (`10061`) included: one-time codes and PINs are written that way
/// (`code: 482913`).
fn is_status_code(value: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let decimal = value.len() <= 4 && digits(value);
    let negative = value.strip_prefix('-').is_some_and(digits);
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    let name = value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
    decimal || negative || hex || name
}

fn secret_names_alternation() -> String {
    let exact = SECRET_EXACT_FIELDS
        .iter()
        .map(|k| regex::escape(k))
        .collect::<Vec<_>>()
        .join("|");
    let suffixes = SECRET_FIELD_SUFFIXES
        .iter()
        .map(|s| s.replace('_', "[_-]?"))
        .collect::<Vec<_>>()
        .join("|");
    format!(r#"(?i:(?:[A-Za-z0-9]+[_-])*(?:{suffixes})|{exact})"#)
}

lazy_static! {
    static ref SECRET_FIELDS: NamedFields = NamedFields::new(&secret_names_alternation());
    static ref SECRET_ASSIGNMENTS: NamedFields =
        NamedFields::assignments_only(&secret_names_alternation());
    static ref LOG_FIELDS: NamedFields = {
        let privacy = LOG_PRIVACY_FIELDS
            .iter()
            .map(|k| regex::escape(k))
            .collect::<Vec<_>>()
            .join("|");
        NamedFields::new(&format!("{}|{}", secret_names_alternation(), privacy))
    };

    /// Known secret shapes, one alternation so a log line is scanned once.
    /// Group names say what was found; the whole match is replaced.
    static ref SECRET_SHAPE_REGEX: Regex = Regex::new(concat!(
        // PEM private key blocks, PGP private key blocks and OpenVPN static
        // keys (literal or `\n`-escaped newlines).
        r"(?P<pem>-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?|OpenVPN Static key V[0-9]+)-----[\s\S]*?-----END (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?|OpenVPN Static key V[0-9]+)-----)",
        // `Bearer <token>` (Authorization header values, curl -H lines).
        r"|(?P<bearer>(?i:\bbearer)\s+[A-Za-z0-9._~+/\-]{6,}=*)",
        // Other Authorization schemes, only in a header context (`basic`
        // alone is an ordinary word).
        r"|(?P<authz>(?i:\b(?:proxy-)?authorization)[\x22']?\s*[:=]\s*[\x22']?(?i:basic|digest|negotiate|ntlm)\s+)[A-Za-z0-9._~+/=\-]+",
        // EDAMAME Portal API keys.
        r"|(?P<edamame>\b(?:edm|edak)_[A-Za-z0-9_\-]{8,})",
        // Anthropic, then OpenAI (project / service-account / admin / legacy).
        r"|(?P<anthropic>\bsk-ant-[A-Za-z0-9_\-]{10,})",
        r"|(?P<openai>\bsk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_\-]{16,})",
        // GitHub tokens: classic / OAuth / user-to-server / server / refresh, and fine-grained PATs.
        r"|(?P<github>\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,})",
        // AWS access key ids.
        r"|(?P<aws>\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)",
        // Slack bot / user / app tokens.
        r"|(?P<slack>\bxox[abposre]-[A-Za-z0-9\-]{10,}|\bxapp-[A-Za-z0-9\-]{10,})",
        // Google API keys.
        r"|(?P<google>\bAIza[0-9A-Za-z_\-]{30,})",
        // JWTs (OAuth access / id tokens).
        r"|(?P<jwt>\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)",
        // GitLab personal access tokens, npm tokens, Hugging Face tokens,
        // Stripe live secret and restricted keys.
        r"|(?P<gitlab>\bglpat-[A-Za-z0-9_\-]{20,})",
        r"|(?P<npm>\bnpm_[A-Za-z0-9]{30,})",
        r"|(?P<huggingface>\bhf_[A-Za-z0-9]{30,})",
        r"|(?P<stripe>\b(?:sk|rk)_live_[A-Za-z0-9]{16,})",
        // Telegram bot tokens (`<bot id>:<secret>`). In a Bot API URL the
        // token is a path segment (`/bot<token>/<method>`, `/file/bot<token>/`),
        // which an HTTP client's error message repeats: the `/bot` stays and
        // the whole token goes, whatever the secret part looks like. Bare, the
        // secret part starts with `AA` and runs 30 characters or more.
        r"|(?P<telegram_url>/bot)[0-9]{5,}:[A-Za-z0-9_\-]{30,}",
        r"|(?P<telegram>\b[0-9]{5,}:AA[A-Za-z0-9_\-]{30,})",
        // user:password@ in a URL authority: keep the user, drop the password.
        r"|(?P<userinfo>://[^\s/:@]+:)[^\s/@]+@",
        // A token in the user position of a web URL's authority
        // (`https://TOKEN@host`, `https://TOKEN:x-oauth-basic@host`), whatever
        // follows its colon: a user name is short, a token is not.
        r"|(?P<urltoken>https?://)[A-Za-z0-9_\-.~%]{20,}(?::[^\s/@]*)?@",
    ))
    .expect("Failed to compile secret shape regex");

    /// An e-mail address: a local part, `@`, a dotted domain. The local part
    /// is what names a person; the domain stays (an organization, a mail
    /// provider), as the host of a URL stays when its password is masked.
    static ref EMAIL_REGEX: Regex = Regex::new(
        r"(?i)(?:^|[^A-Za-z0-9._%+\-/:])(?P<local>[A-Za-z0-9._%+\-]+)@(?P<domain>[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+)\b"
    )
    .expect("Failed to compile e-mail regex");
}

/// One e-mail address made safe to log: `[REDACTED]@example.com`. A value
/// without an `@` is masked whole. For a log argument that IS an address
/// (the breach monitor's identities, the Hub account); addresses inside
/// free text are caught by [`redact_log_line`].
pub fn redact_email(email: &str) -> String {
    match email.trim().rsplit_once('@') {
        Some((_, domain)) if !domain.is_empty() => format!("{}@{}", REDACTED, domain),
        _ => REDACTED.to_string(),
    }
}

/// E-mail addresses anywhere in `text`, each reduced to its domain
/// ([`redact_email`]). Not an address: a `user@host` without a dotted
/// domain, the userinfo of a URL (`://user@host`, and `://user:pw@host`,
/// whose password its own shape masks while the user stays), a path or
/// scope before the `@` (`@scope/pkg@1.2.3`), and a version (`lodash@4.17.21`:
/// a domain's last label has a letter).
fn redact_email_addresses(text: &str) -> String {
    EMAIL_REGEX
        .replace_all(text, |caps: &Captures| {
            let whole = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let local = &caps["local"];
            let domain = &caps["domain"];
            let last_label = domain.rsplit('.').next().unwrap_or("");
            if !last_label.chars().any(|c| c.is_ascii_alphabetic()) {
                return whole.to_string();
            }
            let lead = &whole[..whole.len() - local.len() - 1 - domain.len()];
            format!("{lead}{REDACTED}@{domain}")
        })
        .into_owned()
}

/// Mask the known secret shapes anywhere in `text` (see module docs). Field
/// names are not consulted; a key that fits none of the shapes survives here
/// and is caught by [`redact_text`]'s named-field pass.
pub fn redact_secret_tokens(text: &str) -> String {
    SECRET_SHAPE_REGEX
        .replace_all(text, |caps: &Captures| {
            if caps.name("bearer").is_some() {
                format!("Bearer {}", REDACTED)
            } else if let Some(prefix) = caps.name("authz") {
                format!("{}{}", prefix.as_str(), REDACTED)
            } else if let Some(prefix) = caps.name("userinfo") {
                format!("{}{}@", prefix.as_str(), REDACTED)
            } else if let Some(prefix) = caps.name("urltoken") {
                format!("{}{}@", prefix.as_str(), REDACTED)
            } else if let Some(prefix) = caps.name("telegram_url") {
                format!("{}{}", prefix.as_str(), REDACTED)
            } else {
                REDACTED.to_string()
            }
        })
        .into_owned()
}

/// Authorization scheme words: the shape pass has already masked the
/// credential that follows them, and keeping the scheme keeps the line
/// readable (`Authorization: Bearer [REDACTED]`).
fn is_auth_scheme(value: &str) -> bool {
    ["bearer", "basic", "digest", "negotiate", "ntlm"]
        .iter()
        .any(|scheme| value.eq_ignore_ascii_case(scheme))
}

/// One named-field pass: the field regex, and the names alone (a word after
/// a name that is itself a name is not its value).
struct NamedFields {
    fields: Regex,
    name: Regex,
    /// Only the option and assignment shapes (`--password=...`, `--token
    /// abc`, `PGPASSWORD=...`): a name followed by spaces alone or by `:` is
    /// read as prose ([`redact_prose_credentials`]: `token cache`,
    /// `credential planting`, `Secret: the file`).
    assignments_only: bool,
}

impl NamedFields {
    fn new(names: &str) -> Self {
        Self {
            fields: build_named_field_regex(names),
            name: Regex::new(&format!("^(?:{names})$"))
                .expect("Failed to compile field name regex"),
            assignments_only: false,
        }
    }

    fn assignments_only(names: &str) -> Self {
        Self {
            assignments_only: true,
            ..Self::new(names)
        }
    }

    /// Mask the field values in `input`, one `*` per character, keeping the
    /// value's own quoting (JSON-escaped, double, single or none). A match
    /// whose value hides nothing is left as it is and the search goes on
    /// from its value, so a word that is no value can still name the field
    /// that follows it (`Secret connection_pin: 123456`).
    fn mask(&self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut copied = 0;
        let mut at = 0;
        while let Some(caps) = self.fields.captures_at(input, at) {
            let (Some(whole), Some((shape, key))) = (
                caps.get(0),
                FIELD_SHAPES
                    .iter()
                    .find_map(|shape| caps.name(shape.key).map(|key| (shape, key))),
            ) else {
                break;
            };
            let name = caps.name(shape.name).map_or("", |m| m.as_str());
            if self.assignments_only
                && (shape.kind == ShapeKind::Spaced
                    || (shape.kind == ShapeKind::Pair && !key.as_str().contains('=')))
            {
                // Prose: go on after the name, so a field it names further
                // on is still read.
                at = caps.name(shape.name).map_or(whole.end(), |m| m.end());
                continue;
            }
            let (quote, value) = if let Some(m) = caps.name(shape.escaped) {
                ("\\\"", m)
            } else if let Some(m) = caps.name(shape.quoted).or_else(|| caps.name(shape.raw)) {
                ("\"", m)
            } else if let Some(m) = caps.name(shape.single) {
                ("'", m)
            } else if let Some(m) = caps.name(shape.bare) {
                ("", m)
            } else {
                break;
            };
            let secret = match quote {
                "" => {
                    self.bare_value_is_secret(input, shape.kind, key.start(), name, value.as_str())
                }
                // After spaces alone and a weaker name, a quoted word is
                // prose unless a word in it is a value (`id 'privacy'`).
                "'" if shape.kind == ShapeKind::Spaced && !is_strong_secret_name(name) => value
                    .as_str()
                    .split_whitespace()
                    .any(word_is_value_after_weak_name),
                _ => true,
            };
            if secret {
                out.push_str(&input[copied..key.start()]);
                out.push_str(key.as_str());
                out.push_str(quote);
                out.push_str(&"*".repeat(value.as_str().chars().count()));
                out.push_str(quote);
                copied = whole.end();
                at = copied;
            } else {
                at = value.start();
            }
        }
        out.push_str(&input[copied..]);
        out
    }

    /// Whether a bare (unquoted) value is a secret to mask. In a URL query
    /// (`?code=`, `&device_id=`) every value is; after spaces alone the word
    /// has to read as a value ([`Self::spaced_word_is_value`]); then booleans,
    /// unset markers, small numbers, status codes and authorization schemes
    /// stay readable ([`bare_value_hides_nothing`]).
    fn bare_value_is_secret(
        &self,
        input: &str,
        kind: ShapeKind,
        key_start: usize,
        name: &str,
        value: &str,
    ) -> bool {
        if kind == ShapeKind::Pair && input[..key_start].ends_with(['?', '&', '#']) {
            return true;
        }
        if kind == ShapeKind::Spaced && !self.spaced_word_is_value(name, value) {
            return false;
        }
        !(is_auth_scheme(value) || bare_value_hides_nothing(name, value))
    }

    /// Whether a word after a name and spaces alone is the name's value
    /// rather than the prose that goes on. After a strongly secret name it
    /// is, unless it holds no letter or digit (`token | head`, an already
    /// masked `pin ****`), is a prose word ([`PROSE_AFTER_SECRET_NAME`]) or
    /// is a name of its own (`password pin 1234` masks the PIN): `password
    /// hunter`, `token abc-def_ghi`, `password $ecret99`. After another name
    /// it is only when it reads as one ([`word_is_value_after_weak_name`]).
    fn spaced_word_is_value(&self, name: &str, word: &str) -> bool {
        if !is_strong_secret_name(name) {
            return word_is_value_after_weak_name(word);
        }
        let body = word.trim_end_matches(TRAILING_PUNCTUATION);
        if !body.chars().any(char::is_alphanumeric) {
            return false;
        }
        if !is_plain_word(body) {
            return true;
        }
        let body = body.trim_matches('\'');
        !(is_prose_after_secret_name(body) || self.name.is_match(body))
    }
}

/// Mask the values of secret-named fields (`pin: 123456`, `"api_key":"..."`,
/// `password=...`, `--pin 123456`, `PIN 654321`, `Authorization: ...`), one
/// `*` per character. After spaces alone a word counts when it reads as a
/// value: any word after a strongly secret name but prose (`password
/// hunter`, not `token required`), a word with a digit or a symbol after the
/// others (`credentials enabled` is prose). Booleans and unset markers are
/// never masked (`is_success_pin: false`), nor are small numbers after a name
/// that is not strongly secret (`credentials: 48`). Shapes are not consulted.
pub fn redact_named_fields(text: &str) -> String {
    SECRET_FIELDS.mask(text)
}

/// Secrets out of free text: known shapes first, then secret-named fields.
/// The general-purpose entry point for anything about to be logged, traced,
/// reported or shown.
pub fn redact_text(text: &str) -> String {
    redact_named_fields(&redact_secret_tokens(text))
}

/// [`redact_text`] plus the privacy keys the log writers have always masked
/// (`id`, `uuid`, `device`, `device_id`, `code`), account, organization and
/// user identifiers ([`redact_account_identifiers`], escaped at any depth),
/// e-mail addresses ([`redact_email`]: the domain stays) and the credentials a
/// command quoted in the line gives a client
/// ([`redact_client_credentials_in_prose`]: `curl -u user:password`,
/// `mysql -p<password>`). For log lines and the Sentry scrubber; not for text
/// shown to the operator, where ids are useful. A status or error code after
/// `code` (`code: Unavailable`, `code 1168`, `code: -32601`) is not an
/// identifier and stays readable; five digits or more after `code`, and any
/// value in a URL query, stay masked.
pub fn redact_log_line(text: &str) -> String {
    LOG_FIELDS.mask(&redact_account_identifiers(&redact_email_addresses(
        &redact_client_credentials_in_prose(&redact_secret_tokens(text)),
    )))
}

// ---------------------------------------------------------------------------
// Account, organization and user identifiers
// ---------------------------------------------------------------------------

/// Field names whose value identifies an account, an organization or a
/// user, in snake_case or camelCase, owned or not: `account_uuid`,
/// `accountUuid`, `organizationUuid`, `ownerAccountUuid`,
/// `ownerOrganizationUuid`, `org_id`, `userId`. Agent transcripts carry them
/// (Claude Code's records name the account and the organization a session
/// belongs to), escaped when a transcript travels inside a JSON string.
const ACCOUNT_IDENTIFIER_NAMES: &str =
    r"(?i:(?:owner[_-]?)?(?:account|organization|org|user)[_-]?(?:uuid|id))";

lazy_static! {
    static ref ACCOUNT_IDENTIFIER_FIELDS: NamedFields = NamedFields::new(ACCOUNT_IDENTIFIER_NAMES);
    /// A JSON pair escaped more than once (`\\\"accountUuid\\\":\\\"...\\\"`: a
    /// transcript inside a JSON string inside another), which
    /// [`ACCOUNT_IDENTIFIER_FIELDS`] does not read: its delimiters are an odd
    /// run of three or more backslashes and a quote.
    static ref ACCOUNT_IDENTIFIER_DEEP_PAIR: Regex = Regex::new(&format!(
        r#"(?P<key>(?:\\\\)+\\"{ACCOUNT_IDENTIFIER_NAMES}(?:\\\\)+\\"\s*:\s*)(?P<open>(?:\\\\)+\\")(?P<value>(?:[^"\\]|\\\\)*?)(?P<close>(?:\\\\)+\\")"#
    ))
    .expect("Failed to compile the deep account identifier regex");
    /// The key of [`pseudonym`], drawn once per process.
    static ref PSEUDONYM_KEY: [u8; 32] = rand::random();
}

/// Mask the values of account, organization and user identifier fields
/// ([`ACCOUNT_IDENTIFIER_NAMES`]), one `*` per character, in every shape the
/// secret-named fields are found in: JSON, JSON escaped inside a string,
/// `key=value`, `--flag value`; and in a JSON pair escaped more than once
/// (an odd run of backslashes before each quote). Unset values (`null`,
/// `false`) stay. Part of [`redact_log_line`] (every log line and the Sentry
/// scrubber), not of [`redact_text`]: text shown to the operator keeps them,
/// and a surface that carries such records elsewhere calls it.
pub fn redact_account_identifiers(text: &str) -> String {
    let masked = ACCOUNT_IDENTIFIER_FIELDS.mask(text);
    ACCOUNT_IDENTIFIER_DEEP_PAIR
        .replace_all(&masked, |caps: &Captures| {
            let stars = "*".repeat(caps["value"].chars().count());
            format!("{}{}{stars}{}", &caps["key"], &caps["open"], &caps["close"])
        })
        .into_owned()
}

/// A pseudonym of `value` for this process: the same value gets the same
/// pseudonym for the life of the process, and nothing outside it can tell
/// the value or link the pseudonym to another process's (a keyed SHA-256,
/// the key drawn at random the first time, 48 bits shown). For an
/// identifier whose linkage between records matters to a log's reader
/// (which records belong to one session), where a mask would erase it.
///
/// The key is drawn again at every process start, so the pseudonyms change
/// with each run: the same value in the logs of two runs (or of two
/// processes) carries two pseudonyms, and those logs cannot be joined on it.
pub fn pseudonym(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::new()
        .chain_update(*PSEUDONYM_KEY)
        .chain_update(value.as_bytes())
        .finalize();
    format!("pseudonym:{}", hex::encode(&digest[..6]))
}

#[cfg(test)]
mod account_identifier_tests {
    use super::*;

    // Sanitized shapes: no real account or organization.
    const ACCOUNT: &str = "11111111-2222-4333-8444-555555555555";
    const ORG: &str = "66666666-7777-4888-9999-000000000000";

    /// The identifiers of a transcript record escaped inside a JSON string
    /// (a raw-session dump), of plain JSON, of `key=value` and of a flag
    /// are masked, whatever their casing; the quoting stays.
    #[test]
    fn account_identifiers_are_masked_in_every_casing_and_escaping() {
        let line = format!(
            concat!(
                r#"{{"transcript":"{{\"type\":\"session-owner\",\"accountUuid\":\"{a}\","#,
                r#"\"organizationUuid\":\"{o}\",\"ownerAccountUuid\":\"{a}\","#,
                r#"\"ownerOrganizationUuid\":\"{o}\"}}","account_uuid":"{a}","#,
                r#""org_id":"{o}","userId":"{a}","owner_organization_uuid": "{o}"}}"#,
                r#" account-id={a} --user-id {a}"#
            ),
            a = ACCOUNT,
            o = ORG
        );
        let masked = redact_account_identifiers(&line);
        assert!(!masked.contains(ACCOUNT), "{masked}");
        assert!(!masked.contains(ORG), "{masked}");
        let stars = "*".repeat(ACCOUNT.len());
        assert!(
            masked.contains(&format!(r#"\"accountUuid\":\"{stars}\""#)),
            "{masked}"
        );
        assert!(
            masked.contains(&format!(r#""account_uuid":"{stars}""#)),
            "{masked}"
        );
        assert!(masked.contains(r#"{"transcript":"{\"type\":\"session-owner\","#));
    }

    /// A record escaped twice (a transcript inside a JSON string inside
    /// another: three backslashes before each quote, seven a level deeper)
    /// has its identifiers masked too, with its delimiters kept.
    #[test]
    fn account_identifiers_escaped_more_than_once_are_masked() {
        let line = format!(
            concat!(
                r#"{{"payload":"{{\"transcript\":\"{{\\\"type\\\":\\\"session-owner\\\","#,
                r#"\\\"accountUuid\\\":\\\"{a}\\\",\\\"ownerOrganizationUuid\\\": \\\"{o}\\\","#,
                r#"\\\"uuid\\\":\\\"record-1\\\",\\\"userId\\\":null,"#,
                r#"\\\\\\\"org_id\\\\\\\":\\\\\\\"{o}\\\\\\\"}}\"}}"}}"#
            ),
            a = ACCOUNT,
            o = ORG
        );
        let masked = redact_account_identifiers(&line);
        assert!(!masked.contains(ACCOUNT), "{masked}");
        assert!(!masked.contains(ORG), "{masked}");
        let stars = "*".repeat(ACCOUNT.len());
        assert!(
            masked.contains(&format!(r#"\\\"accountUuid\\\":\\\"{stars}\\\","#)),
            "{masked}"
        );
        assert!(
            masked.contains(&format!(
                r#"\\\\\\\"org_id\\\\\\\":\\\\\\\"{stars}\\\\\\\"}}"#
            )),
            "{masked}"
        );
        assert!(
            masked.contains(r#"\\\"uuid\\\":\\\"record-1\\\""#),
            "{masked}"
        );
        assert!(masked.contains(r#"\\\"userId\\\":null"#), "{masked}");
        assert_eq!(masked.len(), line.len(), "only the values change");
    }

    /// Other identifiers, unset values and prose stay as they are.
    #[test]
    fn other_identifiers_and_unset_values_stay() {
        for kept in [
            r#"{"uuid":"aaaa-bbbb","parentUuid":"cccc","sessionId":"dddd","requestId":"eeee"}"#,
            r#"{"accountUuid":null,"userId":false}"#,
            "the account id is not known",
        ] {
            assert_eq!(redact_account_identifiers(kept), kept);
        }
    }

    /// The log writer masks them too, plain, escaped once and escaped twice,
    /// with the rest of the line as the writer leaves it.
    #[test]
    fn the_log_writer_masks_account_identifiers_at_any_depth() {
        let line = format!(
            concat!(
                r#"raw session {{"accountUuid":"{a}","payload":"{{\"organizationUuid\":\"{o}\","#,
                r#"\"inner\":\"{{\\\"userId\\\":\\\"{a}\\\"}}\"}}"}} user_id={o}"#
            ),
            a = ACCOUNT,
            o = ORG
        );
        let masked = redact_log_line(&line);
        assert!(!masked.contains(ACCOUNT), "{masked}");
        assert!(!masked.contains(ORG), "{masked}");
        assert!(
            masked.starts_with("raw session {\"accountUuid\":\""),
            "{masked}"
        );
        assert!(masked.contains(r#"\\\"userId\\\":\\\""#), "{masked}");
        // Operator-facing text keeps them.
        assert!(redact_text(&line).contains(ACCOUNT));
    }

    /// A pseudonym links equal values within the process and shows neither.
    #[test]
    fn a_pseudonym_links_equal_values_and_hides_them() {
        let account = pseudonym(ACCOUNT);
        assert_eq!(account, pseudonym(ACCOUNT));
        assert_ne!(account, pseudonym(ORG));
        assert!(!account.contains(ACCOUNT));
        assert!(account.starts_with("pseudonym:"), "{account}");
        assert_eq!(account.len(), "pseudonym:".len() + 12);
        // Keyed: not the plain hash, which anyone could compute from a
        // guessed identifier.
        use sha2::{Digest, Sha256};
        let plain = hex::encode(&Sha256::digest(ACCOUNT.as_bytes())[..6]);
        assert!(!account.ends_with(&plain), "{account}");
    }
}

// ---------------------------------------------------------------------------
// Structured payloads
// ---------------------------------------------------------------------------

/// Replace every secret-named field of a JSON document with [`REDACTED`]
/// (nulls stay null so "unset" remains visible). String values are scanned
/// for secret shapes, and a string that itself holds a JSON object or array
/// (RPC arguments travel that way) is redacted recursively.
pub fn redact_json_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (name, field) in map.iter_mut() {
                if is_secret_field_name(name) && !field.is_null() {
                    *field = Value::String(REDACTED.to_string());
                } else {
                    redact_json_value(field);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_json_value),
        Value::String(text) => {
            if let Ok(mut inner) = serde_json::from_str::<Value>(text) {
                if inner.is_object() || inner.is_array() {
                    redact_json_value(&mut inner);
                    *text = inner.to_string();
                    return;
                }
            }
            let scrubbed = redact_secret_tokens(text);
            if scrubbed != *text {
                *text = scrubbed;
            }
        }
        _ => {}
    }
}

/// A JSON document made safe to log; text that is not JSON goes through
/// [`redact_text`].
pub fn redact_json_str(raw: &str) -> String {
    match serde_json::from_str::<Value>(raw) {
        Ok(mut value) => {
            redact_json_value(&mut value);
            value.to_string()
        }
        Err(_) => redact_text(raw),
    }
}

/// An argv made safe to print: the value after a secret-named flag
/// (`--pin 123456`, `--llm-api-key=...`) and any extra flags the caller names
/// (short forms such as `-p`, `-k`) is replaced with [`REDACTED`]; every other
/// argument goes through [`redact_secret_tokens`].
pub fn redact_cli_args<S: AsRef<str>>(args: &[S], extra_secret_flags: &[&str]) -> Vec<String> {
    let is_secret_flag = |flag: &str| {
        flag.starts_with('-') && (is_secret_field_name(flag) || extra_secret_flags.contains(&flag))
    };
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next = false;
    for arg in args {
        let arg = arg.as_ref();
        if mask_next {
            out.push(REDACTED.to_string());
            mask_next = false;
            continue;
        }
        if let Some((flag, _)) = arg.split_once('=') {
            if is_secret_flag(flag) {
                out.push(format!("{}={}", flag, REDACTED));
                continue;
            }
        }
        if is_secret_flag(arg) {
            mask_next = true;
            out.push(arg.to_string());
            continue;
        }
        out.push(redact_secret_tokens(arg));
    }
    out
}

/// Options of common command-line clients whose value is a credential
/// although the option's name does not say so. They are read only for the
/// words of a simple command whose program is the client (see
/// [`client_credential_replacements`]): `-p` is a password for one program and
/// a port for another, and a host, a path or another option's value that
/// happens to name a client selects nothing.
struct ClientCredentialOptions {
    /// Program names, lower case, without a path or `.exe`.
    programs: &'static [&'static str],
    /// Options whose value is a credential, attached (`-pVALUE`,
    /// `--pass=VALUE`) or in the next argument.
    value: &'static [&'static str],
    /// The value counts only when attached: the option alone asks for the
    /// credential on the terminal.
    attached_only: bool,
    /// Options whose value is `user:password`: the user stays, unless the
    /// password is empty (`-u KEY:`), where the user is the key.
    user_password: &'static [&'static str],
    /// Options that name the kind of credential given under
    /// `user_password` (HTTPie `-A`).
    auth_type: &'static [&'static str],
    /// Kinds under which the `user_password` value is a token, masked whole.
    token_auth_types: &'static [&'static str],
    /// When not empty, the options are read only in a command that names one
    /// of these subcommands (`docker login`): elsewhere the same letter is
    /// another option (`docker run -p 8080:80` publishes a port).
    subcommands: &'static [&'static str],
}

const CLIENT_CREDENTIAL_OPTIONS: &[ClientCredentialOptions] = &[
    ClientCredentialOptions {
        programs: &["curl"],
        value: &[],
        attached_only: false,
        user_password: &["-u", "--user", "-U", "--proxy-user"],
        auth_type: &[],
        token_auth_types: &[],
        subcommands: &[],
    },
    ClientCredentialOptions {
        programs: &["http", "https", "httpie"],
        value: &[],
        attached_only: false,
        user_password: &["-a", "--auth"],
        auth_type: &["-A", "--auth-type"],
        token_auth_types: &["bearer"],
        subcommands: &[],
    },
    // The MySQL and MariaDB clients and tools: `-p` alone prompts.
    ClientCredentialOptions {
        programs: &[
            "mysql",
            "mysqldump",
            "mysqladmin",
            "mysqlimport",
            "mysqlcheck",
            "mysqlshow",
            "mysqlslap",
            "mysqlpump",
            "mysqlbinlog",
            "mysqlsh",
            "mariadb",
            "mariadb-dump",
            "mariadb-admin",
            "mariadb-import",
            "mariadb-check",
            "mariadb-show",
            "mariadb-slap",
            "mariadb-binlog",
        ],
        value: &["-p"],
        attached_only: true,
        user_password: &[],
        auth_type: &[],
        token_auth_types: &[],
        subcommands: &[],
    },
    // mycli takes the password as the next argument too.
    ClientCredentialOptions {
        programs: &["mycli"],
        value: &["-p"],
        attached_only: false,
        user_password: &[],
        auth_type: &[],
        token_auth_types: &[],
        subcommands: &[],
    },
    ClientCredentialOptions {
        programs: &["redis-cli"],
        value: &["-a", "--pass"],
        attached_only: false,
        user_password: &[],
        auth_type: &[],
        token_auth_types: &[],
        subcommands: &[],
    },
    // The MongoDB shells and database tools.
    ClientCredentialOptions {
        programs: &[
            "mongosh",
            "mongo",
            "mongodump",
            "mongorestore",
            "mongoexport",
            "mongoimport",
            "mongostat",
            "mongotop",
            "mongofiles",
        ],
        value: &["-p"],
        attached_only: false,
        user_password: &[],
        auth_type: &[],
        token_auth_types: &[],
        subcommands: &[],
    },
    ClientCredentialOptions {
        programs: &["zip", "unzip"],
        value: &["-P"],
        attached_only: false,
        user_password: &[],
        auth_type: &[],
        token_auth_types: &[],
        subcommands: &[],
    },
    // Container registry logins: `docker login -u USER -p PASSWORD`,
    // `--password PASSWORD` (`--password-stdin` takes no value).
    ClientCredentialOptions {
        programs: &["docker", "podman", "nerdctl", "buildah", "skopeo"],
        value: &["-p", "--password"],
        attached_only: false,
        user_password: &[],
        auth_type: &[],
        token_auth_types: &[],
        subcommands: &["login"],
    },
];

/// Programs that run the command given after their own options, so that the
/// word after those options is in command position: `sudo`, `doas`, `env`,
/// `nohup`, `time`, `nice`, `ionice`, `timeout`, `xargs`, `exec`, `command`,
/// `stdbuf`, `setsid`, `caffeinate`, and `sshpass`, whose own `-p` is a
/// password. The list is short on purpose: a wrapper it does not name leaves
/// the command it runs unread for client options, never misread.
struct CommandWrapper {
    names: &'static [&'static str],
    /// Options that take the next word as their value.
    options_with_value: &'static [&'static str],
    /// Words after the options that belong to the wrapper (`timeout 10`).
    positionals: usize,
    /// `NAME=value` words belong to the wrapper (`env`).
    assignments: bool,
    /// Options whose value is a credential (`sshpass -p`).
    credential: &'static [&'static str],
}

const COMMAND_WRAPPERS: &[CommandWrapper] = &[
    CommandWrapper {
        names: &["sudo"],
        options_with_value: &[
            "-u",
            "-g",
            "-h",
            "-p",
            "-C",
            "-D",
            "-R",
            "-T",
            "-U",
            "-r",
            "-t",
            "--user",
            "--group",
            "--host",
            "--prompt",
            "--chdir",
            "--chroot",
            "--other-user",
            "--role",
            "--type",
            "--close-from",
            "--command-timeout",
        ],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["doas"],
        options_with_value: &["-u", "-C"],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["env"],
        options_with_value: &["-u", "-C", "-S", "--unset", "--chdir", "--split-string"],
        positionals: 0,
        assignments: true,
        credential: &[],
    },
    CommandWrapper {
        names: &["nohup", "setsid", "command"],
        options_with_value: &[],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["exec"],
        options_with_value: &["-a"],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["time"],
        options_with_value: &["-f", "-o", "--format", "--output"],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["nice"],
        options_with_value: &["-n", "--adjustment"],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["ionice"],
        options_with_value: &["-c", "-n", "--class", "--classdata"],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["timeout"],
        options_with_value: &["-s", "-k", "--signal", "--kill-after"],
        positionals: 1,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["xargs"],
        options_with_value: &[
            "-I",
            "-L",
            "-n",
            "-P",
            "-s",
            "-d",
            "-E",
            "-a",
            "--max-args",
            "--max-procs",
            "--delimiter",
            "--arg-file",
            "--replace",
            "--max-lines",
            "--eof",
            "--max-chars",
        ],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["stdbuf"],
        options_with_value: &["-i", "-o", "-e", "--input", "--output", "--error"],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["caffeinate"],
        options_with_value: &["-t", "-w"],
        positionals: 0,
        assignments: false,
        credential: &[],
    },
    CommandWrapper {
        names: &["sshpass"],
        options_with_value: &["-f", "-d", "-P"],
        positionals: 0,
        assignments: false,
        credential: &["-p"],
    },
];

/// Shell words after which the next word is in command position.
const COMMAND_PREFIX_WORDS: &[&str] = &[
    "!", "{", "if", "then", "else", "elif", "do", "while", "until",
];

/// A command line's words that separate two simple commands, when they
/// stand as words of their own (an argv).
const COMMAND_SEPARATOR_WORDS: &[&str] = &[";", "&", "&&", "|", "||", "|&", "(", ")"];

/// How many levels of commands are read for a client's credential, the
/// command itself included: a command, and up to three levels of commands
/// nested in it, each inside the other (a quoted command such as a `-c`
/// string or the remote command of `ssh`, a command substitution `$(...)`,
/// `<(...)` or between backticks). A command nested deeper is not read for
/// client options; the other masks still apply to its text.
pub const MAX_COMMAND_NESTING: usize = 4;

/// A program's name as a command calls it: the file name of the word,
/// without quotes, a leading `\` (which skips an alias), a path or `.exe`,
/// lower case.
fn program_name(word: &str) -> String {
    let word = word.trim_matches(['"', '\'']).trim_start_matches('\\');
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let name = name.to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// The client a program word names ([`CLIENT_CREDENTIAL_OPTIONS`]).
fn client_for_program(word: &str) -> Option<&'static ClientCredentialOptions> {
    let name = program_name(word);
    CLIENT_CREDENTIAL_OPTIONS
        .iter()
        .find(|client| client.programs.contains(&name.as_str()))
}

/// The wrapper a program word names ([`COMMAND_WRAPPERS`]).
fn wrapper_for_program(word: &str) -> Option<&'static CommandWrapper> {
    let name = program_name(word);
    COMMAND_WRAPPERS
        .iter()
        .find(|wrapper| wrapper.names.contains(&name.as_str()))
}

/// `NAME=value`, as a shell assignment before a command.
fn is_assignment_word(word: &str) -> bool {
    word.split_once('=')
        .is_some_and(|(name, _)| is_assignment_name(name))
}

/// `user:password` with the password masked. With an empty password the
/// user is the credential (`-u KEY:`, an API key given as the user) and is
/// masked. A value without `:` is a user alone and stays.
fn mask_password_of(value: &str) -> String {
    match value.split_once(':') {
        Some((user, password)) if !password.is_empty() => format!("{user}:{REDACTED}"),
        Some((user, _)) if !user.is_empty() => format!("{REDACTED}:"),
        _ => value.to_string(),
    }
}

/// What a client's option says about a word.
enum ClientOptionMatch {
    /// The credential is this word's tail, from this byte.
    Attached { at: usize, user_password: bool },
    /// The credential is the next word.
    Next { user_password: bool },
}

fn match_client_option(client: &ClientCredentialOptions, word: &str) -> Option<ClientOptionMatch> {
    let options = client
        .user_password
        .iter()
        .map(|option| (*option, true))
        .chain(client.value.iter().map(|option| (*option, false)));
    for (option, user_password) in options {
        if word == option {
            if !user_password && client.attached_only {
                return None;
            }
            return Some(ClientOptionMatch::Next { user_password });
        }
        // `--option=value`, or `-ovalue` for a one-letter option.
        if let Some(value) = word.strip_prefix(option) {
            let long = option.starts_with("--");
            let attached = if long {
                value.strip_prefix('=')
            } else {
                Some(value)
            };
            if let Some(value) = attached.filter(|value| !value.is_empty()) {
                return Some(ClientOptionMatch::Attached {
                    at: word.len() - value.len(),
                    user_password,
                });
            }
        }
    }
    // Short options written together (`-sSu user:password`,
    // `-sSuuser:password`): letters that take no value, then a `user:password`
    // option. Only for those: a value-taking letter before a password option
    // would hide where the value starts.
    let cluster = word
        .strip_prefix('-')
        .filter(|rest| !rest.starts_with('-'))?;
    for (at, letter) in cluster.char_indices() {
        if !letter.is_ascii_alphabetic() {
            return None;
        }
        let option = format!("-{letter}");
        if client.user_password.contains(&option.as_str()) {
            let start = 1 + at + letter.len_utf8();
            return Some(if start < word.len() {
                ClientOptionMatch::Attached {
                    at: start,
                    user_password: true,
                }
            } else {
                ClientOptionMatch::Next {
                    user_password: true,
                }
            });
        }
    }
    None
}

/// One word of a command line, or a mark between two simple commands.
#[derive(Clone, Copy)]
enum CommandPiece<'a> {
    Word(&'a str),
    Separator,
}

/// The replacement of each piece whose value is a client's credential;
/// `None` for one that stays. Each simple command (the pieces between two
/// separators) is read on its own: its program is its first word after
/// leading `NAME=value` assignments, shell keywords and the wrappers of
/// [`COMMAND_WRAPPERS`] with their own options, and a client's options are
/// read only in a simple command whose program is that client.
fn client_credential_replacements(pieces: &[CommandPiece]) -> Vec<Option<String>> {
    let mut out: Vec<Option<String>> = vec![None; pieces.len()];
    let mut start = 0usize;
    while start < pieces.len() {
        let end = pieces[start..]
            .iter()
            .position(|piece| matches!(piece, CommandPiece::Separator))
            .map_or(pieces.len(), |at| start + at);
        let words: Vec<&str> = pieces[start..end]
            .iter()
            .map(|piece| match piece {
                CommandPiece::Word(word) => *word,
                CommandPiece::Separator => "",
            })
            .collect();
        for (offset, replacement) in simple_command_replacements(&words) {
            out[start + offset] = Some(replacement);
        }
        start = end + 1;
    }
    out
}

/// The masked form of a credential option's value; `None` when it stays.
fn masked_value(value: &str, user_password: bool, token: bool) -> Option<String> {
    let masked = if user_password && !token {
        mask_password_of(value)
    } else {
        REDACTED.to_string()
    };
    (masked != value).then_some(masked)
}

/// [`client_credential_replacements`] for one simple command: the index of
/// each word to replace and its replacement.
fn simple_command_replacements(words: &[&str]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    // The program: past assignments, keywords and wrappers.
    let mut at = 0usize;
    let program = loop {
        let Some(word) = words.get(at) else {
            return out;
        };
        if is_assignment_word(word) || COMMAND_PREFIX_WORDS.contains(word) {
            at += 1;
            continue;
        }
        let Some(wrapper) = wrapper_for_program(word) else {
            break at;
        };
        at = skip_wrapper(wrapper, words, at + 1, &mut out);
    };
    let Some(client) = client_for_program(words[program]) else {
        return out;
    };
    if !client.subcommands.is_empty()
        && !words[program + 1..]
            .iter()
            .any(|word| client.subcommands.contains(word))
    {
        return out;
    }
    // The kind of credential, wherever it is given.
    let token = !client.token_auth_types.is_empty()
        && words[program + 1..]
            .iter()
            .enumerate()
            .any(|(offset, word)| {
                let kind = client.auth_type.iter().find_map(|option| {
                    let option: &str = option;
                    if *word == option {
                        words.get(program + 2 + offset).copied()
                    } else if option.starts_with("--") {
                        word.strip_prefix(option)
                            .and_then(|rest| rest.strip_prefix('='))
                    } else {
                        word.strip_prefix(option).filter(|rest| !rest.is_empty())
                    }
                });
                kind.is_some_and(|kind| {
                    client
                        .token_auth_types
                        .iter()
                        .any(|token| kind.eq_ignore_ascii_case(token))
                })
            });
    let mut index = program + 1;
    while index < words.len() {
        let word = words[index];
        if word == "--" {
            break;
        }
        match match_client_option(client, word) {
            Some(ClientOptionMatch::Next { user_password }) => {
                // A value never starts with `-`: that is the next option, and
                // this one asks on the terminal.
                if let Some(value) = words.get(index + 1).filter(|value| !value.starts_with('-')) {
                    if let Some(masked) = masked_value(value, user_password, token) {
                        out.push((index + 1, masked));
                    }
                    index += 2;
                    continue;
                }
            }
            Some(ClientOptionMatch::Attached { at, user_password }) => {
                let (head, value) = word.split_at(at);
                if let Some(masked) = masked_value(value, user_password, token) {
                    out.push((index, format!("{head}{masked}")));
                }
            }
            None => {}
        }
        index += 1;
    }
    out
}

/// Skip a wrapper's own words from `from` (its options, their values, its
/// assignments and positional words), masking a credential option's value
/// (`sshpass -p`); the index of the word after them.
fn skip_wrapper(
    wrapper: &CommandWrapper,
    words: &[&str],
    from: usize,
    out: &mut Vec<(usize, String)>,
) -> usize {
    let mut index = from;
    let mut positionals = wrapper.positionals;
    while let Some(word) = words.get(index) {
        if *word == "--" {
            return index + 1;
        }
        if word.starts_with('-') && word.len() > 1 {
            if let Some(option) = wrapper
                .credential
                .iter()
                .find(|option| word.starts_with(**option))
            {
                let attached = &word[option.len()..];
                if attached.is_empty() {
                    if index + 1 < words.len() {
                        out.push((index + 1, REDACTED.to_string()));
                    }
                    index += 2;
                } else {
                    out.push((index, format!("{option}{REDACTED}")));
                    index += 1;
                }
                continue;
            }
            index += if wrapper.options_with_value.contains(word) {
                2
            } else {
                1
            };
            continue;
        }
        if wrapper.assignments && is_assignment_word(word) {
            index += 1;
            continue;
        }
        if positionals > 0 {
            positionals -= 1;
            index += 1;
            continue;
        }
        break;
    }
    index
}

/// One word of a command written as one string: where it is, where it is
/// without the quotes around it, and, when the whole word is one quoted
/// string, where that string's content is.
struct TextWord {
    core: (usize, usize),
    quoted: Option<(usize, usize)>,
}

enum TextPiece {
    Word(TextWord),
    Separator,
}

/// The index after the `)` that closes the `(` before `from` (`$(`, `<(`),
/// or the end of the text: quotes and escapes are skipped, parentheses
/// nest.
fn closing_paren(bytes: &[u8], from: usize) -> usize {
    let mut depth = 1usize;
    let mut index = from;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 1,
            b'\'' => {
                index = bytes[index + 1..]
                    .iter()
                    .position(|byte| *byte == b'\'')
                    .map_or(bytes.len(), |at| index + 1 + at);
            }
            b'"' => {
                let mut inner = index + 1;
                while inner < bytes.len() && bytes[inner] != b'"' {
                    inner += if bytes[inner] == b'\\' { 2 } else { 1 };
                }
                index = inner.min(bytes.len());
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return index;
                }
            }
            _ => {}
        }
        index += 1;
    }
    bytes.len()
}

/// The index of the backtick that closes the one before `from`, or the end
/// of the text.
fn closing_backtick(bytes: &[u8], from: usize) -> usize {
    let mut index = from;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'`' => return index,
            _ => index += 1,
        }
    }
    bytes.len()
}

/// A command written as one string, as a shell splits it: words (quotes,
/// escapes, command substitutions inside them), the separators between
/// simple commands (`;`, `&`, `&&`, `|`, `||`, `(`, `)`, a new line, with or
/// without spaces around them; `>&` and `&>` are redirections, not
/// separators), and the spans of the commands nested in it (`$(...)`, `<(...)`,
/// `>(...)`, backticks; inside double quotes too).
fn split_command_text(text: &str) -> (Vec<TextPiece>, Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut pieces = Vec::new();
    let mut nested = Vec::new();
    let mut word_start: Option<usize> = None;
    let close_word = |pieces: &mut Vec<TextPiece>, start: &mut Option<usize>, end: usize| {
        if let Some(from) = start.take() {
            pieces.push(TextPiece::Word(text_word(text, from, end.min(bytes.len()))));
        }
    };
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {
                close_word(&mut pieces, &mut word_start, index);
                if byte == b'\n' {
                    pieces.push(TextPiece::Separator);
                }
                index += 1;
            }
            b'&' if (index > 0 && matches!(bytes[index - 1], b'>' | b'<'))
                || next == Some(b'>') =>
            {
                word_start.get_or_insert(index);
                index += 1;
            }
            b';' | b'|' | b'&' | b'(' | b')' => {
                close_word(&mut pieces, &mut word_start, index);
                pieces.push(TextPiece::Separator);
                index += 1;
            }
            b'$' | b'<' | b'>' if next == Some(b'(') => {
                word_start.get_or_insert(index);
                let end = closing_paren(bytes, index + 2);
                nested.push((index + 2, end));
                index = end + 1;
            }
            b'`' => {
                word_start.get_or_insert(index);
                let end = closing_backtick(bytes, index + 1);
                nested.push((index + 1, end));
                index = end + 1;
            }
            b'\\' => {
                word_start.get_or_insert(index);
                index += 2;
            }
            b'\'' => {
                word_start.get_or_insert(index);
                index = bytes[index + 1..]
                    .iter()
                    .position(|byte| *byte == b'\'')
                    .map_or(bytes.len(), |at| index + 2 + at);
            }
            b'"' => {
                word_start.get_or_insert(index);
                let mut inner = index + 1;
                loop {
                    match bytes.get(inner) {
                        None => break,
                        Some(b'"') => {
                            inner += 1;
                            break;
                        }
                        Some(b'\\') => inner += 2,
                        Some(b'`') => {
                            let end = closing_backtick(bytes, inner + 1);
                            nested.push((inner + 1, end));
                            inner = end + 1;
                        }
                        Some(b'$') if bytes.get(inner + 1) == Some(&b'(') => {
                            let end = closing_paren(bytes, inner + 2);
                            nested.push((inner + 2, end));
                            inner = end + 1;
                        }
                        Some(_) => inner += 1,
                    }
                }
                index = inner;
            }
            _ => {
                word_start.get_or_insert(index);
                index += 1;
            }
        }
    }
    close_word(&mut pieces, &mut word_start, bytes.len());
    let nested = nested
        .into_iter()
        .map(|(from, to)| (from.min(bytes.len()), to.min(bytes.len())))
        .filter(|(from, to)| from < to)
        .collect();
    (pieces, nested)
}

/// The word of `text` from `from` to `to`, with its core (the quotes around
/// it left out) and the content of a word that is one quoted string.
fn text_word(text: &str, from: usize, to: usize) -> TextWord {
    let raw = &text[from..to];
    let quotes: &[char] = &['"', '\''];
    let lead = raw.len() - raw.trim_start_matches(quotes).len();
    let trail = raw.len() - raw.trim_end_matches(quotes).len();
    let core = if lead + trail >= raw.len() {
        (from, to)
    } else {
        (from + lead, to - trail)
    };
    let quoted = raw
        .chars()
        .next()
        .filter(|first| quotes.contains(first))
        .filter(|first| raw.len() >= 2 && raw.ends_with(*first) && raw.matches(*first).count() == 2)
        .map(|_| (from + 1, to - 1));
    TextWord { core, quoted }
}

/// [`client_credential_replacements`] over a command written as one string,
/// and over the commands nested in it, `depth` levels down already: the
/// text with each credential replaced and everything else as it was.
fn redact_client_credentials_in_text(text: &str, depth: usize) -> String {
    let (pieces, nested) = split_command_text(text);
    let words: Vec<CommandPiece> = pieces
        .iter()
        .map(|piece| match piece {
            TextPiece::Word(word) => CommandPiece::Word(&text[word.core.0..word.core.1]),
            TextPiece::Separator => CommandPiece::Separator,
        })
        .collect();
    let replacements = client_credential_replacements(&words);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    let nest = depth + 1 < MAX_COMMAND_NESTING;
    for (piece, replacement) in pieces.iter().zip(replacements) {
        let TextPiece::Word(word) = piece else {
            continue;
        };
        if let Some(replacement) = replacement {
            edits.push((word.core.0, word.core.1, replacement));
            continue;
        }
        // A quoted command (a `-c` string, a remote command).
        if let Some((from, to)) = word.quoted.filter(|_| nest) {
            let inner = &text[from..to];
            if inner.contains(char::is_whitespace) {
                let redacted = redact_client_credentials_in_text(inner, depth + 1);
                if redacted != inner {
                    edits.push((from, to, redacted));
                }
            }
        }
    }
    if nest {
        for (from, to) in nested {
            let inner = &text[from..to];
            let redacted = redact_client_credentials_in_text(inner, depth + 1);
            if redacted != inner {
                edits.push((from, to, redacted));
            }
        }
    }
    if edits.is_empty() {
        return text.to_string();
    }
    // A replaced word holds a nested command it replaced too: the first edit
    // of a span wins, and an edit inside one already made is left out.
    edits.sort_by_key(|(from, to, _)| (*from, std::cmp::Reverse(*to)));
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    for (from, to, replacement) in edits {
        if from < copied {
            continue;
        }
        out.push_str(&text[copied..from]);
        out.push_str(&replacement);
        copied = to;
    }
    out.push_str(&text[copied..]);
    out
}

/// A header name that says it carries a credential: one of its `-` or `_`
/// separated parts is a credential word (`Authorization`, `X-Api-Key`,
/// `X-Auth-Token`, `Cookie`), compared whole and without case. A word inside
/// a part does not count: `X-Author` is not a credential header.
const CREDENTIAL_HEADER_NAME: &str = r"(?i:(?:[A-Za-z0-9]+[-_])*(?:authorization|auth|token|key|apikey|secret|cookie|password|passwd|credentials?)(?:[-_][A-Za-z0-9]+)*)";

lazy_static! {
    /// A quoted header given with `-H` / `--header` (`-H "Name: value"`)
    /// whose name is a [`CREDENTIAL_HEADER_NAME`]: the value runs to the
    /// closing quote.
    static ref CREDENTIAL_HEADER_OPTION_QUOTED: Regex = Regex::new(&format!(
        r#"(?P<lead>(?:^|\s)(?:-H|--header)(?:=|\s*)["']{CREDENTIAL_HEADER_NAME}\s*:\s*)(?P<value>[^"'\r\n]+)"#
    ))
    .expect("Failed to compile credential header regex");
    /// The same without quotes (`-H Name:value`): the value is one word.
    static ref CREDENTIAL_HEADER_OPTION_BARE: Regex = Regex::new(&format!(
        r"(?P<lead>(?:^|\s)(?:-H|--header)(?:=|\s*){CREDENTIAL_HEADER_NAME}:)(?P<value>\S+)"
    ))
    .expect("Failed to compile credential header regex");
    /// The same header as an argument of its own (`Name: value`).
    static ref CREDENTIAL_HEADER: Regex = Regex::new(&format!(
        r"^(?P<lead>{CREDENTIAL_HEADER_NAME}\s*:\s*)(?P<value>.+)$"
    ))
    .expect("Failed to compile credential header regex");
}

/// A header value the passes before this one already masked: it holds the
/// marker, or stars alone.
fn header_value_is_masked(value: &str) -> bool {
    value.contains(REDACTED) || value.trim().chars().all(|c| c == '*')
}

/// The value of a credential-named header option masked, in a command
/// written as one string or in one argument that holds the option and its
/// value.
fn redact_credential_header_options(text: &str) -> String {
    let mask = |caps: &Captures| {
        if header_value_is_masked(&caps["value"]) {
            caps[0].to_string()
        } else {
            format!("{}{}", &caps["lead"], REDACTED)
        }
    };
    let quoted = CREDENTIAL_HEADER_OPTION_QUOTED.replace_all(text, mask);
    CREDENTIAL_HEADER_OPTION_BARE
        .replace_all(&quoted, mask)
        .into_owned()
}

/// Longest argument of a captured command line that leaves the host whole
/// (see [`redact_command_line`]); a longer one keeps its head and a count.
pub const COMMAND_LINE_ARG_MAX_CHARS: usize = 256;

/// A command line EDAMAME captured from another process, made safe to leave
/// the host (an LLM prompt, an MCP answer, an export): [`redact_cli_args`],
/// then every `NAME=value` assignment keeps its name and loses its value
/// (assignments are how a command line carries configuration and credentials,
/// and the name is the context), then [`redact_text`] per argument, and each
/// argument capped at [`COMMAND_LINE_ARG_MAX_CHARS`] characters so a long blob
/// (a certificate bundle, an encoded key) never travels whole. Before that,
/// the credential a common client takes under an option whose name does not
/// say so is masked (`curl -u user:password`, `mysql -pPASSWORD`, `sshpass -p`,
/// `redis-cli -a`: [`CLIENT_CREDENTIAL_OPTIONS`]), read only in a simple
/// command whose program is that client (its first word after assignments
/// and the wrappers of [`COMMAND_WRAPPERS`]); an argument that holds a
/// command of its own (a `-c` string) is read the same way, nested up to
/// [`MAX_COMMAND_NESTING`] levels. After that, the value of a `-H` /
/// `--header` option whose header name has a credential word as one of its
/// parts ([`CREDENTIAL_HEADER_NAME`]).
///
/// What this cannot know stays: a password given as a plain argument, a
/// secret inside an inline script that is not a `name=value` assignment, a
/// token of a shape or under an option not listed here, a client run by a
/// wrapper not listed here.
pub fn redact_command_line<S: AsRef<str>>(args: &[S]) -> Vec<String> {
    command_line_redacted(args, CommandRedaction::Outbound)
}

/// What a command-line redaction is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommandRedaction {
    /// Off the host ([`redact_command_line`]): the credentials, every
    /// assignment's value, and each argument capped.
    Outbound,
    /// Kept on the host for the detector to read again
    /// ([`mask_command_line_secrets`]): the credentials and nothing else.
    SecretsOnly,
}

/// The credentials of a captured command line masked, and nothing else (for
/// the grading evidence the re-grade replays): what [`redact_command_line`]
/// masks as a credential (a client's credential option, a secret-named
/// option or field, a token shape, a credential header, a secret-named JVM
/// property, a secret-named `NAME=value`), with every other argument as it
/// was: no [`COMMAND_LINE_ARG_MAX_CHARS`] cap, and a `NAME=value` whose name
/// is not a secret's keeps its value unless the value has a token's shape.
/// So a change means a credential was masked. [`redact_command_line`] of the
/// result is [`redact_command_line`] of the original.
pub fn mask_command_line_secrets<S: AsRef<str>>(args: &[S]) -> Vec<String> {
    command_line_redacted(args, CommandRedaction::SecretsOnly)
}

fn command_line_redacted<S: AsRef<str>>(args: &[S], mode: CommandRedaction) -> Vec<String> {
    let words: Vec<&str> = args.iter().map(|arg| arg.as_ref()).collect();
    let pieces: Vec<CommandPiece> = words
        .iter()
        .map(|word| {
            if COMMAND_SEPARATOR_WORDS.contains(word) {
                CommandPiece::Separator
            } else {
                CommandPiece::Word(*word)
            }
        })
        .collect();
    let args: Vec<String> = words
        .iter()
        .zip(client_credential_replacements(&pieces))
        .map(|(word, replacement)| match replacement {
            Some(replacement) => replacement,
            // An argument that is itself a command (`sh -c "..."`).
            None if word.contains(char::is_whitespace) => {
                redact_client_credentials_in_text(word, 1)
            }
            None => word.to_string(),
        })
        .collect();
    let cli = redact_cli_args(&args, &[]);
    let mut out: Vec<String> = cli
        .iter()
        .map(|arg| match arg.split_once('=') {
            Some((name, value))
                if is_assignment_name(name)
                    && !value.is_empty()
                    && (mode == CommandRedaction::Outbound || is_secret_field_name(name)) =>
            {
                format!("{name}={REDACTED}")
            }
            _ => redact_java_properties(&redact_credential_header_options(&redact_text(arg))),
        })
        .collect();
    // A secret-named word and its value as two arguments (`aws configure set
    // aws_secret_access_key VALUE`): read as the text form reads the pair.
    // A value that is an assignment (`password FOO=bar`, a base64 secret
    // `AbC==`) is read as it was before its own masking, which differs by
    // mode (the outbound form masks every assignment's value): the pair
    // masks the whole word, so both modes mask it alike and the outbound
    // form of the masked command stays the outbound form of the command.
    for index in 1..out.len() {
        let value = if is_assignment_word(&cli[index]) {
            &cli[index]
        } else {
            &out[index]
        };
        let name = &out[index - 1];
        if name.starts_with('-')
            || name.contains(char::is_whitespace)
            || value.starts_with('-')
            || value.contains(char::is_whitespace)
            || !is_secret_field_name(name)
        {
            continue;
        }
        let pair = format!("{name} {value}");
        let masked = redact_named_fields(&pair);
        if let Some(rest) = masked.strip_prefix(&format!("{name} ")) {
            if rest != value {
                out[index] = rest.to_string();
            }
        }
    }
    // A header that is the argument after `-H` / `--header`.
    for index in 1..out.len() {
        if !matches!(out[index - 1].as_str(), "-H" | "--header") {
            continue;
        }
        let masked = CREDENTIAL_HEADER
            .captures(&out[index])
            .filter(|caps| !header_value_is_masked(&caps["value"]))
            .map(|caps| format!("{}{}", &caps["lead"], REDACTED));
        if let Some(masked) = masked {
            out[index] = masked;
        }
    }
    match mode {
        CommandRedaction::Outbound => out.into_iter().map(cap_argument).collect(),
        CommandRedaction::SecretsOnly => out,
    }
}

/// A command, or a path taken from one (an interpreter's inline `-c` script),
/// made safe to leave the host: the client credentials and header options of
/// [`redact_command_line`], [`redact_text`], and the
/// [`COMMAND_LINE_ARG_MAX_CHARS`] cap. The same limit holds: what is not a
/// known shape, a named field or a listed client's option stays.
pub fn redact_command_text(text: &str) -> String {
    cap_argument(mask_command_text_secrets(text))
}

/// The credentials of a command, or of a path taken from one, masked as
/// [`redact_command_text`] masks them, and nothing else: no
/// [`COMMAND_LINE_ARG_MAX_CHARS`] cap ([`mask_command_line_secrets`]).
pub fn mask_command_text_secrets(text: &str) -> String {
    redact_java_properties(&redact_credential_header_options(&redact_text(
        &redact_client_credentials_in_text(text, 0),
    )))
}

lazy_static! {
    /// A JVM system property on a command line (`-Dname=value`, also behind
    /// `-J`): the value runs to the next space or quote.
    static ref JAVA_PROPERTY: Regex =
        Regex::new(r#"(?P<lead>(?:^|\s|["'])(?:-J)?-D(?P<name>[A-Za-z0-9_.\-]+)=)(?P<value>[^\s"']+)"#)
            .expect("Failed to compile JVM property regex");
}

/// The value of a JVM system property whose name says it is a credential
/// (`-Djavax.net.ssl.keyStorePassword=...`, `-Ddb.password=...`): the last
/// dotted segment of the name, its camel case read as words, is a
/// [`is_secret_field_name`] name.
fn redact_java_properties(text: &str) -> String {
    if !text.contains("-D") {
        return text.to_string();
    }
    JAVA_PROPERTY
        .replace_all(text, |caps: &regex::Captures| {
            let name = &caps["name"];
            let last = name.rsplit('.').next().unwrap_or(name);
            let mut snake = String::with_capacity(last.len() + 4);
            for (i, c) in last.chars().enumerate() {
                if c.is_ascii_uppercase() && i > 0 {
                    snake.push('_');
                }
                snake.push(c.to_ascii_lowercase());
            }
            if caps["value"] != *REDACTED && is_secret_field_name(&snake) {
                format!("{}{}", &caps["lead"], REDACTED)
            } else {
                caps[0].to_string()
            }
        })
        .into_owned()
}

/// `NAME` of a `NAME=value` assignment, as shells and `env` write them.
fn is_assignment_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// JSON keys whose value is a captured argv (flodbadd's session L7, the LLM
/// session summary).
const COMMAND_LINE_ARRAY_KEYS: &[&str] = &["cmd", "parent_cmd", "grandparent_cmd", "process_cmd"];

/// JSON keys whose string value is a command, or a path taken from one: an
/// interpreter's script argument can be a whole inline `-c` command. The last
/// two are the commands of a denied-command event, as an agent's transcript
/// holds them.
const COMMAND_TEXT_KEYS: &[&str] = &[
    "command",
    "script_path",
    "parent_script_path",
    "grandparent_script_path",
    "denied_command",
    "bypass_command",
];

/// JSON keys whose string value is made of a command's words and is only ever
/// compared for equality (the key two spellings of one command share). The
/// value is replaced by a digest of itself: equal values stay equal, and the
/// words do not travel.
const COMMAND_DIGEST_KEYS: &[&str] = &["semantic_key"];

/// What a digested value starts with ([`digest_command_key`]).
pub const COMMAND_DIGEST_PREFIX: &str = "sha256:";

/// Hex characters of a digested value after its prefix (128 bits).
const COMMAND_DIGEST_HEX_CHARS: usize = 32;

fn is_command_digest(text: &str) -> bool {
    text.strip_prefix(COMMAND_DIGEST_PREFIX).is_some_and(|hex| {
        hex.len() == COMMAND_DIGEST_HEX_CHARS
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A value that is only compared for equality, replaced by a digest of
/// itself: [`COMMAND_DIGEST_PREFIX`] and the first 128 bits of its SHA-256.
/// Two equal values give the same digest. An empty value stays empty and a
/// value that is already a digest stays as it is, so applying this twice
/// changes nothing.
pub fn digest_command_key(text: &str) -> String {
    use sha2::{Digest, Sha256};
    if text.is_empty() || is_command_digest(text) {
        return text.to_string();
    }
    let digest = Sha256::digest(text.as_bytes());
    format!(
        "{COMMAND_DIGEST_PREFIX}{}",
        hex::encode(&digest[..COMMAND_DIGEST_HEX_CHARS / 2])
    )
}

/// The JSON keys [`redact_command_lines_in_json`] acts on, for a caller that
/// accounts for what the redaction changed.
pub fn redacted_command_keys() -> Vec<&'static str> {
    COMMAND_LINE_ARRAY_KEYS
        .iter()
        .chain(COMMAND_TEXT_KEYS)
        .chain(COMMAND_DIGEST_KEYS)
        .copied()
        .collect()
}

/// Every captured command line in a JSON document EDAMAME is about to hand
/// off the host (an MCP answer, an export), redacted in place: arrays under a
/// `cmd`-named key through [`redact_command_line`], commands and script paths
/// through [`redact_command_text`], a command given as an array of strings
/// under one of those keys as an argv (any other array there is walked as a
/// document), and a value under a [`COMMAND_DIGEST_KEYS`] key through
/// [`digest_command_key`]. A JSON document carried in a string value (an
/// export that nests one) is redacted the same way.
///
/// This is a redaction of known shapes, not a guarantee that no secret
/// travels: see [`redact_command_line`] for what stays.
pub fn redact_command_lines_in_json(value: &mut Value) {
    command_lines_in_json(value, CommandRedaction::Outbound);
}

/// The credentials of every captured command line in a JSON document masked
/// in place, and nothing else ([`mask_command_line_secrets`],
/// [`mask_command_text_secrets`]): for what stays on the host for the
/// detector to read again (the grading evidence). A
/// [`COMMAND_DIGEST_KEYS`] value is digested as off the host; a caller that
/// keeps it equal to its command's words restores it when no command
/// changed.
pub fn mask_command_secrets_in_json(value: &mut Value) {
    command_lines_in_json(value, CommandRedaction::SecretsOnly);
}

fn command_lines_in_json(value: &mut Value, mode: CommandRedaction) {
    match value {
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let key = key.as_str();
                match item {
                    // An argv: the array under a `cmd`-named key, or an array
                    // of strings under a command or script key. Any other
                    // array under one of those is a document and is walked.
                    Value::Array(args)
                        if COMMAND_LINE_ARRAY_KEYS.contains(&key)
                            || (COMMAND_TEXT_KEYS.contains(&key)
                                && !args.is_empty()
                                && args.iter().all(Value::is_string)) =>
                    {
                        let text: Vec<String> = args
                            .iter()
                            .map(|a| {
                                a.as_str()
                                    .map(str::to_string)
                                    .unwrap_or_else(|| a.to_string())
                            })
                            .collect();
                        *args = command_line_redacted(&text, mode)
                            .into_iter()
                            .map(Value::String)
                            .collect();
                    }
                    Value::String(text)
                        if COMMAND_LINE_ARRAY_KEYS.contains(&key)
                            || COMMAND_TEXT_KEYS.contains(&key) =>
                    {
                        *text = match mode {
                            CommandRedaction::Outbound => redact_command_text(text),
                            CommandRedaction::SecretsOnly => mask_command_text_secrets(text),
                        };
                    }
                    Value::String(text) if COMMAND_DIGEST_KEYS.contains(&key) => {
                        *text = digest_command_key(text);
                    }
                    _ => command_lines_in_json(item, mode),
                }
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| command_lines_in_json(item, mode)),
        Value::String(text) => {
            let trimmed = text.trim_start();
            if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
                return;
            }
            if let Ok(mut inner) = serde_json::from_str::<Value>(text) {
                let before = inner.clone();
                command_lines_in_json(&mut inner, mode);
                if inner != before {
                    if let Ok(redacted) = serde_json::to_string(&inner) {
                        *text = redacted;
                    }
                }
            }
        }
        _ => {}
    }
}

/// [`redact_command_lines_in_json`] on a serialized document; text that is not
/// JSON is returned unchanged, and a document with nothing to redact keeps its
/// formatting. A redacted document keeps its layout: written on one line, it
/// stays on one line ([`reserialize_like`]).
pub fn redact_command_lines_in_json_text(text: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<Value>(text) else {
        return text.to_string();
    };
    let before = value.clone();
    redact_command_lines_in_json(&mut value);
    if value == before {
        return text.to_string();
    }
    reserialize_like(text, &value)
}

/// `value` serialized the way `original` was: on one line when `original`
/// had none, indented otherwise.
fn reserialize_like(original: &str, value: &Value) -> String {
    let serialized = if original.trim().contains('\n') {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    };
    serialized.unwrap_or_else(|_| original.to_string())
}

// ---------------------------------------------------------------------------
// Text that quotes commands (finding descriptions, model reasoning, log lines)
// ---------------------------------------------------------------------------

lazy_static! {
    /// A name of a client of [`CLIENT_CREDENTIAL_OPTIONS`] or of a wrapper
    /// that takes a credential (`sshpass`), with an optional `.exe`: the
    /// candidates [`client_mentions`] reads further. ASCII, case aside.
    /// The longest names first: `mariadb-dump` is read whole.
    static ref CLIENT_PROGRAM_MENTION: Regex = {
        let mut names: Vec<String> = CLIENT_CREDENTIAL_OPTIONS
            .iter()
            .flat_map(|client| client.programs.iter())
            .chain(
                COMMAND_WRAPPERS
                    .iter()
                    .filter(|wrapper| !wrapper.credential.is_empty())
                    .flat_map(|wrapper| wrapper.names.iter()),
            )
            .map(|name| regex::escape(name))
            .collect();
        names.sort_by_key(|name| std::cmp::Reverse(name.len()));
        Regex::new(&format!(r"(?i-u)\b(?:{})(?:\.exe)?\b", names.join("|")))
            .expect("Failed to compile client program regex")
    };
}

/// The most words of prose read as one command, the client's name among them.
const PROSE_COMMAND_MAX_WORDS: usize = 64;

#[cfg(test)]
thread_local! {
    /// How many words the prose reading read, summed over its commands (a
    /// word read in two commands counts twice): the cost bound's witness.
    static PROSE_WORDS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many client names a command of prose reads on past as the values of
/// options (`mysql -h docker -u root -p...`: GitLab's dind host is
/// `docker`) or as URLs without their scheme (`curl localhost:8080/mysql -u
/// ...`) before the next one ends it. Each word is then read in at most
/// this many plus two commands.
const PROSE_VALUE_MENTIONS_READ_ON: usize = 2;

/// Characters glued to a client's name that start a command in a shell
/// (`x|curl`, `a;curl`, `true&&curl`) or in a transcript's rendering
/// (`→curl`); `$(` is read with them ([`client_mentions`]).
const PROSE_COMMAND_STARTERS: &[char] = &['|', ';', '&', '\u{2192}'];

/// Characters around a word of prose that are not part of it: quotes,
/// backticks and brackets before it; those, and the punctuation that ends a
/// clause, after it. A trailing `:` stays (`curl -u KEY:`).
const PROSE_WORD_LEAD: &[char] = &['"', '\'', '`', '(', '[', '{', '<'];
const PROSE_WORD_TRAIL: &[char] = &['"', '\'', '`', ')', ']', '}', '>', '.', ',', ';', '!', '?'];

/// A word of prose: its whole span, its core (what a command would read)
/// and whether a line ended before it.
#[derive(Clone, Copy)]
struct ProseWord {
    span: (usize, usize),
    core: (usize, usize),
    after_newline: bool,
}

/// How many of each bracket a word holds: `(`, `)`, `[`, `]`, `{`, `}`.
/// Counted once per word, then kept up to date while its ends are trimmed:
/// recounting the rest of the word for each bracket trimmed made a word that
/// opens with a run of brackets quadratic (16 KB of `(` took 0.34 s).
#[derive(Clone, Copy, Default)]
struct BracketCounts([usize; 6]);

impl BracketCounts {
    fn slot(c: char) -> Option<usize> {
        match c {
            '(' => Some(0),
            ')' => Some(1),
            '[' => Some(2),
            ']' => Some(3),
            '{' => Some(4),
            '}' => Some(5),
            _ => None,
        }
    }

    fn of(word: &str) -> Self {
        let mut counts = Self::default();
        for b in word.bytes() {
            if let Some(slot) = Self::slot(char::from(b)) {
                counts.0[slot] += 1;
            }
        }
        counts
    }

    fn get(&self, c: char) -> usize {
        Self::slot(c).map_or(0, |slot| self.0[slot])
    }

    fn remove(&mut self, c: char) {
        if let Some(slot) = Self::slot(c) {
            self.0[slot] = self.0[slot].saturating_sub(1);
        }
    }
}

/// `word` without the [`PROSE_WORD_LEAD`] characters that start it, except
/// an opening bracket the word itself closes: `[REDACTED]` stays whole (a
/// second redaction finds the value masked); the `(` of `(see mysql -p)`
/// still goes. Linear in the word.
fn trim_word_lead(word: &str) -> &str {
    // What follows the characters looked at so far; no lead character is a
    // closing bracket, so the closers of the rest are the word's.
    let mut rest = BracketCounts::of(word);
    let mut start = 0;
    for c in word.chars() {
        if !PROSE_WORD_LEAD.contains(&c) {
            break;
        }
        rest.remove(c);
        let closer = match c {
            '(' => Some(')'),
            '[' => Some(']'),
            '{' => Some('}'),
            _ => None,
        };
        if closer.is_some_and(|closer| rest.get(closer) > rest.get(c)) {
            break;
        }
        start += c.len_utf8();
    }
    &word[start..]
}

/// `word` without the [`PROSE_WORD_TRAIL`] characters that end it, except a
/// closing bracket that closes one opened inside the word: `-p[REDACTED]`
/// keeps its marker whole (a second redaction finds it masked), `f(x)` its
/// parenthesis; the `)` of `(see mysql -p)` still goes. Linear in the word.
fn trim_word_trail(word: &str) -> &str {
    // What precedes the characters looked at so far.
    let mut inner = BracketCounts::of(word);
    let mut end = word.len();
    for c in word.chars().rev() {
        if !PROSE_WORD_TRAIL.contains(&c) {
            break;
        }
        inner.remove(c);
        let opener = match c {
            ')' => Some('('),
            ']' => Some('['),
            '}' => Some('{'),
            _ => None,
        };
        if opener.is_some_and(|opener| inner.get(opener) > inner.get(c)) {
            break;
        }
        end -= c.len_utf8();
    }
    &word[..end]
}

/// The core of a word of prose (`raw`, starting at byte `from` of its text):
/// the byte range left once [`trim_word_lead`] and [`trim_word_trail`] took
/// what surrounds it, empty when nothing is left.
fn prose_word_core(raw: &str, from: usize) -> (usize, usize) {
    let lead = raw.len() - trim_word_lead(raw).len();
    let rest = &raw[lead..];
    let trail = rest.len() - trim_word_trail(rest).len();
    if lead + trail >= raw.len() {
        (from, from)
    } else {
        (from + lead, from + raw.len() - trail)
    }
}

/// The word of prose at or after byte `from` (whitespace before it is
/// skipped), and the byte after it.
fn next_prose_word(text: &str, from: usize) -> Option<(ProseWord, usize)> {
    let rest = &text[from..];
    let (offset, _) = rest.char_indices().find(|(_, c)| !c.is_whitespace())?;
    let after_newline = rest[..offset].contains('\n');
    let start = from + offset;
    let end = text[start..]
        .char_indices()
        .find(|(_, c)| c.is_whitespace())
        .map_or(text.len(), |(at, _)| start + at);
    let word = ProseWord {
        span: (start, end),
        core: prose_word_core(&text[start..end], start),
        after_newline,
    };
    Some((word, end))
}

/// The words of a text from a client's name on, each read once while the
/// commands that hold it overlap: the commands start in the order of the
/// text, and each one asks for its words from its first on.
struct ProseWords<'a> {
    text: &'a str,
    words: std::collections::VecDeque<ProseWord>,
    /// Where the word after the last one read starts to be looked for.
    from: usize,
}

impl<'a> ProseWords<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            words: std::collections::VecDeque::new(),
            from: 0,
        }
    }

    /// Make the word that starts at `start` the first one. The words read
    /// before it go; when it is not one of those read (a client's name
    /// glued to an operator starts inside a word), reading starts over at
    /// `start`.
    fn start_at(&mut self, start: usize) {
        while self.words.front().is_some_and(|word| word.span.0 < start) {
            self.words.pop_front();
        }
        if self.words.front().is_none_or(|word| word.span.0 != start) {
            self.words.clear();
            self.from = start;
        }
    }

    /// The `index`-th word from the first one, if the text has it.
    fn get(&mut self, index: usize) -> Option<ProseWord> {
        while self.words.len() <= index {
            let (word, after) = next_prose_word(self.text, self.from)?;
            self.words.push_back(word);
            self.from = after;
        }
        Some(self.words[index])
    }
}

/// An option that may take the next word as its value: `-h`, `--host`,
/// `-it`; not `--` or `-`. `--protocol=tcp` counts too: a client's name
/// after it is then read on past (`mysql --protocol=tcp docker -u root
/// -p...` keeps its credential masked), at the price of reading another
/// client's options as the first one's (`unzip --overwrite=all mysql -P
/// 3306`: unzip's `-P` is its password), which errs toward masking.
fn is_prose_option_word(core: &str) -> bool {
    core.len() > 1 && core.starts_with('-') && core != "--"
}

/// A URL without its scheme: a word whose first `/`-separated segment is a
/// host, a `name:port` or a dotted name (`localhost:8080/api/v1/mysql`,
/// `example.com/download/zip`). `./mysql`, `../bin/mysql`, `bin/mysql`,
/// `/usr/bin/mysql` and `C:/tools/mysql` are not. A dotted directory
/// (`backup.tar/mysql`, `mysql-8.0.33-linux/bin/mysql`) reads as a host
/// too, which is harmless: such a word still starts a command of its own,
/// so a client run from it keeps its credential masked; only the command
/// before it reads on past it ([`redact_client_credentials_in_prose`]).
fn begins_with_host(core: &str) -> bool {
    let Some((first, _)) = core.split_once('/') else {
        return false;
    };
    match first.rsplit_once(':') {
        Some((name, port)) => {
            !name.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
        }
        None => first.contains('.') && first != "." && first != "..",
    }
}

/// Where each word that names a credential-taking client starts, in order:
/// a [`CLIENT_PROGRAM_MENTION`] followed by a space (the only way a command
/// goes on to an option) whose whole word, its leading quotes and brackets
/// aside, is the client's program or a path to it, and not a URL. The word
/// starts after a space, or after what starts a command glued to it
/// ([`PROSE_COMMAND_STARTERS`], `$(`: `TOKEN=$(curl -u ...)`). A URL's
/// scheme (`https:`), a joined name (`git-remote-https`, `x=curl`,
/// `foo.curl`) and a quoted value (`Some("https")`) are not commands;
/// neither is a name that ends the text. Linear in the text: a mention ends
/// its word, so each word is read back at most once.
fn client_mentions(text: &str) -> Vec<usize> {
    let mut starts: Vec<usize> = Vec::new();
    for found in CLIENT_PROGRAM_MENTION.find_iter(text) {
        if !text[found.end()..]
            .chars()
            .next()
            .is_some_and(char::is_whitespace)
        {
            continue;
        }
        let word_start = text[..found.start()]
            .char_indices()
            .rev()
            .find(|&(at, c)| {
                c.is_whitespace()
                    || PROSE_COMMAND_STARTERS.contains(&c)
                    || (c == '(' && text[..at].ends_with('$'))
            })
            .map_or(0, |(at, c)| at + c.len_utf8());
        let word = &text[word_start..found.end()];
        if word.contains("://") || starts.last() == Some(&word_start) {
            continue;
        }
        let (from, to) = prose_word_core(word, 0);
        let core = &word[from..to];
        let names_client = client_for_program(core).is_some()
            || wrapper_for_program(core).is_some_and(|wrapper| !wrapper.credential.is_empty());
        if !core.is_empty() && names_client {
            starts.push(word_start);
        }
    }
    starts
}

/// Whether the command a word belongs to ends after it: the word closes a
/// clause or a quote, or a line ends after it without a `\\` continuation.
fn prose_command_ends_after(text: &str, word: &ProseWord, next: Option<&ProseWord>) -> bool {
    let raw = &text[word.span.0..word.span.1];
    if raw.ends_with(['.', ',', ';', '!', '?', '"', '\'', '`', ')']) {
        return true;
    }
    if COMMAND_SEPARATOR_WORDS.contains(&raw) {
        return true;
    }
    next.is_some_and(|next| {
        COMMAND_SEPARATOR_WORDS.contains(&&text[next.span.0..next.span.1])
            || (next.after_newline && raw != "\\")
    })
}

/// The credentials a command quoted in free text gives a client, masked:
/// from each word that names a client of [`CLIENT_CREDENTIAL_OPTIONS`] or
/// `sshpass` ([`client_mentions`]), the words up to the end of the clause,
/// the quote or the line (a `\\` continuation joins two lines) are read as
/// that command's ([`client_credential_replacements`]): `ran curl -u
/// admin:pw https://x`, `then mysql -uroot -ppw prod`, `"sshpass -p pw ssh
/// host"`. Everything else stays as it was, so a sentence keeps its words; a
/// client's name with no credential option after it changes nothing. For
/// the free text of finding descriptions, model reasoning and log lines,
/// where a command is written without being quoted as one.
///
/// A command is read as its first [`PROSE_COMMAND_MAX_WORDS`] words, the
/// client's name among them, and each client's name in it also starts a
/// command of its own (`docker run -it mysql -p...` is read as docker's and
/// as mysql's). A client's name right after an option word
/// ([`is_prose_option_word`]: `-h`, `-it`, `--protocol=tcp`) is read as
/// that option's value and the command reads on (`mysql -h docker -u root
/// -p...`), and so is a URL without its scheme whose last segment names a
/// client ([`begins_with_host`]: `curl -X GET localhost:8080/api/v1/mysql
/// -u admin:pw`), past at most [`PROSE_VALUE_MENTIONS_READ_ON`] such names
/// in all; any other client's name, or one more, is read as a word of the
/// command, which then ends. Each word is so read in at most four commands,
/// and a text costs time linear in its length however many clients it
/// names. The reading stops at a client's name that is an operand of the
/// command: past it, the next command's options would be read as the first
/// one's (`unzip a.zip then mysql -P 3306`). The command form
/// ([`redact_command_text`]) has none of these bounds.
pub fn redact_client_credentials_in_prose(text: &str) -> String {
    let mentions = client_mentions(text);
    if mentions.is_empty() {
        return text.to_string();
    }
    let mut words = ProseWords::new(text);
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for (index, &start) in mentions.iter().enumerate() {
        words.start_at(start);
        // The client names after this one, in order, and how many the
        // command read on past.
        let mut upcoming = index + 1;
        let mut read_on = 0;
        let mut count = 0;
        while let Some(word) = words.get(count) {
            count += 1;
            if count > 1
                && mentions
                    .get(upcoming)
                    .is_some_and(|&mention| word.span.1 > mention)
            {
                let mention = mentions[upcoming];
                upcoming += 1;
                let option_value = word.span.0 == mention
                    && (begins_with_host(&text[word.core.0..word.core.1])
                        || words.get(count - 2).is_some_and(|before| {
                            is_prose_option_word(&text[before.core.0..before.core.1])
                        }));
                if !option_value || read_on == PROSE_VALUE_MENTIONS_READ_ON {
                    break;
                }
                read_on += 1;
            }
            if count == PROSE_COMMAND_MAX_WORDS {
                break;
            }
            let next = words.get(count);
            if next.is_none() || prose_command_ends_after(text, &word, next.as_ref()) {
                break;
            }
        }
        #[cfg(test)]
        PROSE_WORDS_READ.with(|read| read.set(read.get() + count));
        let command: Vec<(usize, usize)> = (0..count)
            .filter_map(|at| words.get(at).map(|word| word.core))
            .collect();
        let command_words: Vec<&str> = command.iter().map(|&(from, to)| &text[from..to]).collect();
        for (offset, replacement) in simple_command_replacements(&command_words) {
            let core = command[offset];
            edits.push((core.0, core.1, replacement));
        }
    }
    if edits.is_empty() {
        return text.to_string();
    }
    edits.sort_by_key(|(from, to, _)| (*from, std::cmp::Reverse(*to)));
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    for (from, to, replacement) in edits {
        if from < copied {
            continue;
        }
        out.push_str(&text[copied..from]);
        out.push_str(&replacement);
        copied = to;
    }
    out.push_str(&text[copied..]);
    out
}

/// Credentials out of prose that may quote commands, its words kept: known
/// token shapes ([`redact_secret_tokens`]), a client's credential options
/// ([`redact_client_credentials_in_prose`]) and secret-named options and
/// assignments (`--password=...`, `--token abc`, `PGPASSWORD=...`). Unlike
/// [`redact_text`], a secret name followed by spaces alone or by `:` is read
/// as prose (`the token cache`, `credential planting`, `Secret: the file`),
/// where [`redact_text`] masks the word that follows.
pub fn redact_prose_credentials(text: &str) -> String {
    SECRET_ASSIGNMENTS.mask(&redact_client_credentials_in_prose(&redact_secret_tokens(
        text,
    )))
}

/// A finding description, a model's reasoning or an alert about to leave the
/// host (the Portal, Slack, Telegram, webhooks, MCP, an export): the commands
/// it quotes between backticks redacted as commands
/// ([`redact_command_text`], a `\\`-continued line read with the next), and
/// the prose around them through [`redact_prose_credentials`], so its words
/// stay. A quote of plain words alone (`` `token cache` ``) is prose. A run
/// of backticks closes only on a run of the same length (a fence closes on
/// a fence); a run that is not closed is prose, where a client's
/// credentials are still masked. Applying it twice changes nothing more.
pub fn redact_outbound_text(text: &str) -> String {
    if !text.contains('`') {
        return redact_prose_credentials(text);
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut prose_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let run = backtick_run(bytes, i);
        let content_start = i + run;
        match closing_backtick_run(bytes, content_start, run) {
            Some(close) => {
                out.push_str(&redact_prose_credentials(&text[prose_start..i]));
                out.push_str(&text[i..content_start]);
                out.push_str(&redact_quoted_command(&text[content_start..close]));
                out.push_str(&text[close..close + run]);
                i = close + run;
                prose_start = i;
            }
            None => i = content_start,
        }
    }
    out.push_str(&redact_prose_credentials(&text[prose_start..]));
    out
}

fn backtick_run(bytes: &[u8], from: usize) -> usize {
    bytes[from..].iter().take_while(|b| **b == b'`').count()
}

/// Where the run of exactly `run` backticks that closes a quote opened
/// before `from` starts.
fn closing_backtick_run(bytes: &[u8], from: usize, run: usize) -> Option<usize> {
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let len = backtick_run(bytes, i);
            if len == run {
                return Some(i);
            }
            i += len;
        } else {
            i += 1;
        }
    }
    None
}

/// Words of prose only: letters, `_`, `'` and `-`, none starting with `-`
/// (`` `token cache` ``, `` `secret store` ``). Such a quote names
/// something; it is no command.
fn is_plain_word_quote(segment: &str) -> bool {
    segment.split_whitespace().all(|word| {
        let word = word.trim_matches(PROSE_WORD_TRAIL);
        !word.starts_with('-') && is_plain_word(word)
    })
}

/// The content of a backtick quote: a command, or a fenced block of them,
/// redacted line by line, a line ending in `\\` read with the next one. A
/// quote of plain words is prose.
fn redact_quoted_command(segment: &str) -> String {
    if is_plain_word_quote(segment) {
        return redact_prose_credentials(segment);
    }
    // The client options of a command continued over lines, read whole;
    // then each line as a command.
    let joined = redact_client_credentials_in_prose(segment);
    joined
        .split('\n')
        .map(redact_command_text)
        .collect::<Vec<_>>()
        .join("\n")
}

/// JSON keys whose string value is text that may quote a command: a
/// finding's description, a model's reasoning.
const QUOTING_TEXT_KEYS: &[&str] = &["description", "reasoning", "model_reasoning"];

/// A JSON document about to leave the host with its captured commands
/// redacted ([`redact_command_lines_in_json`]) and every value under a
/// [`QUOTING_TEXT_KEYS`] key through [`redact_outbound_text`]. A JSON
/// document carried in a string value is redacted the same way.
pub fn redact_outbound_json(value: &mut Value) {
    redact_command_lines_in_json(value);
    redact_quoting_text_in_json(value);
}

fn redact_quoting_text_in_json(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                match item {
                    Value::String(text) if QUOTING_TEXT_KEYS.contains(&key.as_str()) => {
                        *text = redact_outbound_text(text);
                    }
                    _ => redact_quoting_text_in_json(item),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_quoting_text_in_json),
        Value::String(text) => {
            let trimmed = text.trim_start();
            if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
                return;
            }
            if let Ok(mut inner) = serde_json::from_str::<Value>(text) {
                let before = inner.clone();
                redact_quoting_text_in_json(&mut inner);
                if inner != before {
                    if let Ok(redacted) = serde_json::to_string(&inner) {
                        *text = redacted;
                    }
                }
            }
        }
        _ => {}
    }
}

/// [`redact_outbound_json`] on a serialized document, its formatting kept
/// when nothing changed and its layout when something did (one line stays
/// one line, [`reserialize_like`]). Text that is not JSON goes through
/// [`redact_outbound_text`].
pub fn redact_outbound_json_text(text: &str) -> String {
    let Ok(mut value) = serde_json::from_str::<Value>(text) else {
        return redact_outbound_text(text);
    };
    let before = value.clone();
    redact_outbound_json(&mut value);
    if value == before {
        return text.to_string();
    }
    reserialize_like(text, &value)
}

fn cap_argument(arg: String) -> String {
    let total = arg.chars().count();
    if total <= COMMAND_LINE_ARG_MAX_CHARS || is_capped_argument(&arg) {
        return arg;
    }
    let head: String = arg.chars().take(COMMAND_LINE_ARG_MAX_CHARS).collect();
    format!(
        "{head}...[{} more chars]",
        total - COMMAND_LINE_ARG_MAX_CHARS
    )
}

/// An argument [`cap_argument`] already capped: its head and the
/// `...[N more chars]` count. Capping it again would replace the count of the
/// original's characters with the count of the marker's, so a stored value
/// redacted a second time (a record read back, a document served twice)
/// keeps the first count.
fn is_capped_argument(arg: &str) -> bool {
    let Some((head_end, _)) = arg.char_indices().nth(COMMAND_LINE_ARG_MAX_CHARS) else {
        return false;
    };
    arg[head_end..]
        .strip_prefix("...[")
        .and_then(|rest| rest.strip_suffix(" more chars]"))
        .is_some_and(|count| !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit()))
}

// ---------------------------------------------------------------------------
// URLs and excerpts (moved from agent_visibility in 2.0.2, behaviour unchanged
// apart from the `edm_` / `edak_` prefixes the excerpt masker now knows)
// ---------------------------------------------------------------------------

/// Query-parameter keys that conventionally carry a credential. Matched
/// case-insensitively. Only the *presence* of the key is ever used; the value
/// is never read or stored (invariant I5).
pub fn is_secret_query_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "secret"
            | "token"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "api_key"
            | "apikey"
            | "api-key"
            | "key"
            | "auth"
            | "authorization"
            | "password"
            | "passwd"
            | "pwd"
            | "sig"
            | "signature"
    )
}

/// Redact inline credentials from a URL for storage / display / hashing: drop
/// the password from a `user:pass@` authority and rewrite any secret-bearing
/// query-parameter value to `REDACTED`. The raw secret is never stored
/// (invariant I5); redacting before the id hash also keeps the endpoint id
/// stable across secret rotation.
pub fn redact_url_credentials(url: &str) -> String {
    let (base, rest) = match url.split_once('?') {
        Some((b, r)) => (b.to_string(), Some(r.to_string())),
        None => (url.to_string(), None),
    };
    let mut out = redact_userinfo(&base);
    if let Some(rest) = rest {
        let (query, frag) = match rest.split_once('#') {
            Some((q, f)) => (q.to_string(), Some(f.to_string())),
            None => (rest, None),
        };
        let redacted_query = query
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((k, _)) if is_secret_query_key(k) => format!("{}=REDACTED", k),
                _ => pair.to_string(),
            })
            .collect::<Vec<_>>()
            .join("&");
        out.push('?');
        out.push_str(&redacted_query);
        if let Some(frag) = frag {
            out.push('#');
            out.push_str(&frag);
        }
    }
    out
}

/// Strip the password from a `scheme://user:pass@host/...` authority, keeping
/// only `scheme://user@host/...`. Authority-free inputs pass through unchanged.
fn redact_userinfo(base: &str) -> String {
    let (scheme, rest) = match base.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, base),
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a.to_string(), Some(p.to_string())),
        None => (rest.to_string(), None),
    };
    let authority = match authority.split_once('@') {
        Some((userinfo, host)) => {
            let user = userinfo.split(':').next().unwrap_or("");
            if user.is_empty() {
                host.to_string()
            } else {
                format!("{}@{}", user, host)
            }
        }
        None => authority,
    };
    let mut out = String::new();
    if let Some(s) = scheme {
        out.push_str(s);
        out.push_str("://");
    }
    out.push_str(&authority);
    if let Some(p) = path {
        out.push('/');
        out.push_str(&p);
    }
    out
}

/// Key-name hints that mark a `key = value` / `key: value` line as carrying a
/// secret value to mask at the `redacted_excerpt` tier.
const SECRET_KEY_HINTS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "private_key",
    "client_secret",
    "auth",
    "bearer",
    "credential",
    "session_key",
];

/// Standalone token prefixes that are masked wherever they appear, regardless
/// of the surrounding line shape.
const SECRET_TOKEN_PREFIXES: &[&str] = &[
    "sk-",
    "edm_",
    "edak_",
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "xox",
    "akia",
    "asia",
    "aiza",
    "ya29.",
    "eyj",
];

fn char_is_token(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '=' | '.')
}

/// True when `tok` looks like a high-entropy secret: a known secret prefix, or a
/// long mixed alphanumeric run (>= 28 chars with at least one digit and one
/// letter). Conservative on purpose -- this is defense in depth behind the tier
/// gate, not the primary control.
fn token_looks_secret(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    if SECRET_TOKEN_PREFIXES
        .iter()
        .any(|p| lower.starts_with(p) && tok.len() >= p.len() + 6)
    {
        return true;
    }
    if tok.len() < 28 {
        return false;
    }
    let has_digit = tok.chars().any(|c| c.is_ascii_digit());
    let has_alpha = tok.chars().any(|c| c.is_ascii_alphabetic());
    let all_token = tok.chars().all(char_is_token);
    has_digit && has_alpha && all_token
}

/// A token that starts like a filesystem path (`/`, `~/`, `./`, `../`). Base64
/// secrets can contain `/` too, but they do not start with one of these.
fn token_looks_like_path(tok: &str) -> bool {
    tok.starts_with('/') || tok.starts_with("~/") || tok.starts_with("./") || tok.starts_with("../")
}

/// Mask secret-like spans in `line`. Returns the (possibly rewritten) line and
/// whether anything was masked.
fn redact_secret_line(line: &str) -> (String, bool) {
    let mut masked = false;

    // 1. `key <sep> value` where the key name hints at a secret.
    if let Some(sep_idx) = line.find([':', '=']) {
        let (key, rest) = line.split_at(sep_idx);
        let key_lower = key.to_ascii_lowercase();
        if SECRET_KEY_HINTS.iter().any(|h| key_lower.contains(h)) {
            let sep = &rest[..1];
            let value = &rest[1..];
            if !value.trim().is_empty() {
                let leading_ws: String = value.chars().take_while(|c| c.is_whitespace()).collect();
                return (format!("{key}{sep}{leading_ws}REDACTED"), true);
            }
        }
    }

    // 2. Standalone high-entropy tokens anywhere in the line.
    let mut out = String::with_capacity(line.len());
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut String, masked: &mut bool| {
        if !cur.is_empty() {
            if token_looks_like_path(cur) {
                // A path is judged segment by segment: a long absolute path
                // with a digit anywhere is not a secret, a secret-looking
                // segment inside it still is.
                for (index, segment) in cur.split('/').enumerate() {
                    if index > 0 {
                        out.push('/');
                    }
                    if token_looks_secret(segment) {
                        out.push_str("REDACTED");
                        *masked = true;
                    } else {
                        out.push_str(segment);
                    }
                }
            } else if token_looks_secret(cur) {
                out.push_str("REDACTED");
                *masked = true;
            } else {
                out.push_str(cur);
            }
            cur.clear();
        }
    };
    for c in line.chars() {
        if char_is_token(c) {
            cur.push(c);
        } else {
            flush(&mut cur, &mut out, &mut masked);
            out.push(c);
        }
    }
    flush(&mut cur, &mut out, &mut masked);
    (out, masked)
}

/// Apply line-level secret redaction to `text`. Returns the redacted text and
/// the number of lines that had a value masked.
///
/// The `redacted_excerpt`-tier masker for every transcript- or file-derived
/// excerpt: instruction bodies here, and in core the recorder titles,
/// commands and tool-error text served over RPC and MCP.
pub fn redact_secret_like_text(text: &str) -> (String, usize) {
    let mut redacted_lines = 0usize;
    let mut out = String::with_capacity(text.len());
    for segment in text.split_inclusive('\n') {
        let (body, nl) = match segment.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (segment, ""),
        };
        let (line, masked) = redact_secret_line(body);
        if masked {
            redacted_lines += 1;
        }
        out.push_str(&line);
        out.push_str(nl);
    }
    (out, redacted_lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Built at runtime so the source never carries a token-shaped literal a
    // secret scanner would flag.
    fn fake(prefix: &str, body_len: usize) -> String {
        let alphabet = b"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        let body: String = (0..body_len)
            .map(|i| alphabet[i % alphabet.len()] as char)
            .collect();
        format!("{prefix}{body}")
    }

    /// A Telegram bot token as the Bot API issues them: a numeric bot id, a
    /// colon, a 35-character secret starting with `AA`.
    fn fake_telegram_token() -> String {
        let bot_id: String = (1u8..=10).map(|i| char::from(b'0' + i % 10)).collect();
        format!("{bot_id}:{}", fake("AA", 33))
    }

    #[test]
    fn every_known_secret_shape_is_masked() {
        let jwt = format!("{}.{}.{}", fake("eyJ", 20), fake("eyJ", 30), fake("", 20));
        let cases = [
            fake_telegram_token(),
            fake("edm_live_", 24),
            fake("edak_", 24),
            fake("sk-ant-api03-", 40),
            fake("sk-proj-", 40),
            fake("sk-", 32),
            fake("ghp_", 36),
            fake("gho_", 36),
            fake("ghs_", 36),
            fake("github_pat_", 60),
            "AKIAIOSFODNN7EXAMPLE".to_string(),
            "ASIAIOSFODNN7EXAMPL3".to_string(),
            fake("xoxb-", 40),
            fake("xoxp-", 40),
            fake("xapp-1-", 30),
            fake("AIza", 35),
            jwt,
        ];
        for secret in cases {
            let text = format!("request failed ({secret}) retrying");
            let out = redact_text(&text);
            assert!(!out.contains(&secret), "{secret} leaked: {out}");
            assert!(out.contains(REDACTED), "{out}");
            assert!(
                out.starts_with("request failed (") && out.ends_with(") retrying"),
                "{out}"
            );
        }
    }

    #[test]
    fn telegram_bot_tokens_are_masked_in_bot_api_urls_and_bare() {
        let token = fake_telegram_token();
        let secret = token.split_once(':').map(|(_, s)| s.to_string()).unwrap();
        // What reqwest's Display appends to a failed request.
        let line = format!(
            "WARN core: Telegram polling failed: Telegram getUpdates request failed: \
             error sending request for url (https://api.telegram.org/bot{token}/getUpdates)"
        );
        let out = redact_log_line(&line);
        assert!(!out.contains(&secret), "{out}");
        assert!(
            out.ends_with("for url (https://api.telegram.org/bot[REDACTED]/getUpdates)"),
            "{out}"
        );
        // The file download path carries it too.
        let out = redact_text(&format!(
            "GET https://api.telegram.org/file/bot{token}/photos/file_7.jpg failed"
        ));
        assert_eq!(
            out,
            "GET https://api.telegram.org/file/bot[REDACTED]/photos/file_7.jpg failed"
        );
        // Bare, in free text or a structured field.
        for text in [
            format!("token {token} accepted"),
            format!("bot_config={{\"value\": \"{token}\"}}"),
        ] {
            let out = redact_log_line(&text);
            assert!(!out.contains(&secret), "{out}");
        }
    }

    #[test]
    fn telegram_shapes_leave_lookalikes_alone() {
        for text in [
            "2026-11-12T10:30:45.123456Z  INFO edamame_core: tick at 10:30:45",
            "GET /bot/status 200",
            "routed through /bottleneck/12345:short",
            "port 443:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA open",
            "peer 2001:0db8:85a3:0000:0000:8a2e:0370:7334 joined",
            "chat 123456789: AA batteries low",
        ] {
            assert_eq!(redact_text(text), text);
        }
    }

    #[test]
    fn bearer_values_and_url_passwords_are_masked() {
        let out = redact_text(
            "curl -H 'Authorization: Bearer abcDEF123456789.xyz' https://api.example.com",
        );
        assert!(!out.contains("abcDEF123456789"), "{out}");
        assert!(out.contains("https://api.example.com"), "{out}");

        let out = redact_text("connecting to postgres://admin:s3cr3tpass@db.internal:5432/app");
        assert_eq!(
            out,
            "connecting to postgres://admin:[REDACTED]@db.internal:5432/app"
        );
    }

    #[test]
    fn pem_private_key_blocks_are_masked() {
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let out = redact_text(&format!("loaded {pem} ok"));
        assert_eq!(out, "loaded [REDACTED] ok");
        // A public key or certificate is not a secret.
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
        assert_eq!(redact_text(cert), cert);
    }

    #[test]
    fn pgp_private_key_blocks_and_openvpn_static_keys_are_masked() {
        for block in [
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQOYBGXyz\n=AbCd\n-----END PGP PRIVATE KEY BLOCK-----",
            "-----BEGIN OpenVPN Static key V1-----\n6acef03f62675b4b1bbd03e53b187727\n-----END OpenVPN Static key V1-----",
            r"-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBGXyz\n-----END PGP PRIVATE KEY BLOCK-----",
        ] {
            assert_eq!(
                redact_log_line(&format!("loaded {block} ok")),
                "loaded [REDACTED] ok"
            );
        }
        // Public PGP blocks and signatures are not secrets.
        for public in [
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQENBF\n-----END PGP PUBLIC KEY BLOCK-----",
            "-----BEGIN PGP SIGNATURE-----\niQEz\n-----END PGP SIGNATURE-----",
        ] {
            assert_eq!(redact_text(public), public);
        }
    }

    #[test]
    fn secret_named_fields_are_masked_in_every_shape() {
        for (input, leaked) in [
            (r#"{"pin":"123456"}"#, "123456"),
            (r#"{"edamame_pin": "123456"}"#, "123456"),
            (
                "Connected with user: bob, domain: x.com with pin: 123456",
                "123456",
            ),
            ("PIN 654321 accepted", "654321"),
            ("edamame_posture start --pin 123456 --user bob", "123456"),
            ("password=hunter2 user=bob", "hunter2"),
            ("x-api-key: plainvalue", "plainvalue"),
            ("EDAMAME_LLM_API_KEY=plainvalue", "plainvalue"),
            (
                r#"LLMConfig { api_key: "plainvalue", model: "m" }"#,
                "plainvalue",
            ),
            ("oauth_refresh_token=rt-plain", "rt-plain"),
            ("client_secret: s3", "s3"),
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            (r#"{"authorization": "Basic dXNlcjpwYXNz"}"#, "dXNlcjpwYXNz"),
            ("Authorization: Bearer abcdefgh", "abcdefgh"),
        ] {
            let out = redact_text(input);
            assert!(
                !out.contains(leaked),
                "{leaked} leaked from {input:?}: {out}"
            );
        }
    }

    #[test]
    fn ordinary_text_is_left_alone() {
        for text in [
            r#"{"finding_key": "vuln:abc", "session_id": "s-1", "input_tokens": 1200}"#,
            "LLM decision: allow (tokens: 1200/80)",
            "skip-this task-force desk-top sk-short",
            "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "AKIAshort and ghp_short and edm_short",
            "pin_llm_adjudication_when_auto ran; --pin-file /etc/edamame/pin",
            "shipping ping pinned spinner",
            "basic validation failed; the bearer of bad news",
            "http://localhost:11434/api/generate",
            "uuid 3f2504e0-4f89-11d3-9a0c-0305e82c3301",
            // A secret-like name with a label, a boolean, a small number,
            // nothing, or prose after it (logs of 2026-10-13).
            "Computed score: 3.65 (application: 51, network: 29, system services: 66, system integrity: 93, credentials: 100, ai: 48)",
            "ConnectionStatus { connected_user: \"bob\", is_success: true, is_success_pin: false, is_outdated: false }",
            "LLMConfig { api_key: None, oauth_refresh_token: null }",
            "Preserved status for threat: Cached logon credentials enabled = Inactive",
            "Preserved status for threat: password is too weak = Active",
            "Preserved status for threat: no password manager = Active",
            "Preserved status for threat: passwd permissions = Inactive",
            "   Authentication: Bearer token required (per-client credential or PSK)",
            "   Security: PSK authentication required, localhost only",
            "Starting MCP server on 127.0.0.1:3000 with PSK auth",
            "Secret store: file (/root/.edamame/secrets)",
            "  Token URL: https://portal.example/oauth2/token",
            "Setting credentials for user: bob, domain: example.com",
            "Credentials set to user: bob, domain: example.com",
            "ES credential-open client subscribed to NOTIFY_OPEN on 30 cold credential prefixes",
            "the key isn't loaded; secret's owner unknown",
        ] {
            assert_eq!(redact_text(text), text, "over-redacted");
        }
    }

    #[test]
    fn log_lines_also_mask_the_privacy_keys() {
        let out = redact_log_line(r#"{"id": "12345", "device_id": "abc", "user": "bob"}"#);
        assert_eq!(out, r#"{"id": "*****", "device_id": "***", "user": "bob"}"#);
        // Operator-facing text keeps ids.
        let text = r#"{"id": "12345"}"#;
        assert_eq!(redact_text(text), text);
    }

    /// E-mail addresses in log lines keep their domain and lose the local
    /// part, however they are written; operator-facing text keeps them.
    #[test]
    fn log_lines_mask_the_local_part_of_email_addresses() {
        for (line, masked) in [
            (
                "Initializing breach cache with email: jane.doe+work@example.com",
                "Initializing breach cache with email: [REDACTED]@example.com",
            ),
            (
                "Failed to check email John_Doe99@Mail.Example.co.uk: timeout",
                "Failed to check email [REDACTED]@Mail.Example.co.uk: timeout",
            ),
            (
                "accounts [\"a@x.org\", \"b@y.net\"] monitored",
                "accounts [\"[REDACTED]@x.org\", \"[REDACTED]@y.net\"] monitored",
            ),
            (
                "Removing trust domain email from registry: frank@edamame.tech",
                "Removing trust domain email from registry: [REDACTED]@edamame.tech",
            ),
            ("<ops@example.com>", "<[REDACTED]@example.com>"),
        ] {
            assert_eq!(redact_log_line(line), masked);
        }
        assert_eq!(redact_email("jane@example.com"), "[REDACTED]@example.com");
        assert_eq!(redact_email(" jane@example.com "), "[REDACTED]@example.com");
        assert_eq!(redact_email("not-an-address"), REDACTED);
        assert_eq!(redact_email(""), REDACTED);
        let text = "breach for jane@example.com";
        assert_eq!(
            redact_text(text),
            text,
            "operator-facing text keeps addresses"
        );
    }

    /// Not an address: a user without a dotted domain, a URL's userinfo
    /// (its own shape keeps the user), a scoped package or version, an
    /// npm-style `@scope/name`, decorators and handles.
    #[test]
    fn log_lines_keep_what_only_looks_like_an_email() {
        for line in [
            "ssh user@host failed",
            "listening on root@localhost",
            "fetched https://user@registry.example.com/pkg",
            "installed @scope/package@1.2.3 and lodash@4.17.21",
            "image nginx@sha256:abcdef",
            "decorator @Override applied",
            "mention @frank in the thread",
            "process at 0x7f@1",
        ] {
            assert_eq!(redact_log_line(line), line, "over-redacted");
        }
        // A URL password is masked by its own shape; the user stays.
        assert_eq!(
            redact_log_line("https://bob:hunter2@git.example.com/repo"),
            "https://bob:[REDACTED]@git.example.com/repo"
        );
    }

    /// Log lines the privacy keys masked by mistake (dogfood hosts,
    /// 2026-10-13): prose after `device`, status and error codes after
    /// `code`, small numbers after `id`.
    #[test]
    fn log_lines_keep_status_codes_small_ids_and_prose() {
        for line in [
            "Error sending request to helper: Status { code: Unavailable, message: \"tcp connect error\", source: None }",
            "Os { code: 2, kind: NotFound, message: \"No such file or directory\" }",
            "Os { code: -2147024891, kind: PermissionDenied }; HRESULT code=0x80070005",
            "JSON-RPC error code: -32601, error code: 80",
            "GetIpNetTable2 failed with code 1168",
            "Call to backend failed with error code: InvalidSignature - report_score failed",
            "failed with code 400, response body: \"x\", error code is InputValidationFailed",
            "Conflicting device characteristics - aborting merge of DeviceInfo",
            "Unknown device type for ports [22], mdns []",
            "Loading device profiles from JSON",
            "Attempting to find device with interface: Wi-Fi",
            "Cleared 3 device todos and 2 session todos due to network change",
            "ETW audit-api-calls event id=5 version=0 opcode=0 level=4 keyword=0x0 pid=420",
            "especially if the device connects to untrusted networks",
            "Computed score: 3.65 (application: 51, network: 29, system services: 66, system integrity: 93, credentials: 100, ai: 48)",
            "ConnectionStatus { is_success: true, is_success_pin: false }",
            "Preserved status for threat: Cached logon credentials enabled = Inactive",
            "   Authentication: Bearer token required (per-client credential or PSK)",
            "Secret store: file (/var/root/.edamame/secrets), this binary has no keychain access group",
        ] {
            assert_eq!(redact_log_line(line), line, "over-redacted");
        }
    }

    /// What the names are there for stays masked in log lines: identifiers
    /// after `device`, a `code` that is no status code, PINs and passwords
    /// however written, the value inside an `Option`.
    #[test]
    fn log_lines_still_mask_identifiers_and_secrets() {
        for (line, hidden) in [
            (
                "Reporting score for device 4f3c2a1b9d8e7f6a5b4c3d2e1f0a9b8c (Linux Mint 22.1) with IPv4",
                "4f3c2a1b9d8e7f6a5b4c3d2e1f0a9b8c",
            ),
            (
                "Connecting device 3f2504e0-4f89-11d3-9a0c-0305e82c3301 (Windows 10) for user bob",
                "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
            ),
            (
                "Request to https://backend.example/api/plan?device_id=8a7b6c5d4e3f failed",
                "8a7b6c5d4e3f",
            ),
            ("GET /callback?code=4/0AfJohXnZ3pq&state=xyz", "4/0AfJohXnZ3pq"),
            ("authorization code: a1b2c3d4-e5f6", "a1b2c3d4-e5f6"),
            (
                "ConnectionStatus { pin: \"1234567890\", is_success_pin: false }",
                "1234567890",
            ),
            ("PIN 654321 accepted", "654321"),
            ("pin: 1234", "1234"),
            ("password hunter2 rejected", "hunter2"),
            ("secret p@ssw*rd! rejected", "p@ssw*rd!"),
            ("Secret connection_pin: 123456 written", "123456"),
            ("LLMConfig { api_key: Some(\"plainvalue\") }", "plainvalue"),
            ("edamame_posture start --password hunter --user bob", "hunter"),
            (r#"{"id": "12345"}"#, "12345"),
            ("uuid 3f2504e0-4f89-11d3-9a0c-0305e82c3301", "3f2504e0"),
        ] {
            let out = redact_log_line(line);
            assert!(!out.contains(hidden), "{hidden} leaked from {line:?}: {out}");
            assert!(out.contains('*'), "{line:?}: {out}");
        }
    }

    /// A secret-like label with a word after `:` reads as `name: value`: it
    /// stays masked, and the log format needs another label (core's
    /// `<call>_with_api_key:` prefixes and `Secret <slot>:` lines, core's
    /// community LAN line, flodbadd's capture device line).
    #[test]
    fn ambiguous_labels_stay_masked() {
        for (line, masked) in [
            (
                "get_agentic_subscription_status_with_api_key: Request failed for https://x",
                "get_agentic_subscription_status_with_api_key: ******* failed for https://x",
            ),
            (
                "Secret connection_pin: secret store write failed (create failed); the record keeps the credentials",
                "Secret connection_pin: ****** store write failed (create failed); the record keeps the credentials",
            ),
            (
                "Received 18 devices from the community, accepted 18, last seen device: 2026-10-13 20:05:44 UTC",
                "Received 18 devices from the community, accepted 18, last seen device: ********** 20:05:44 UTC",
            ),
            (
                "Attempting to find interface from device: eth0",
                "Attempting to find interface from device: ****",
            ),
        ] {
            assert_eq!(redact_log_line(line), masked);
        }
    }

    /// After `code`, a one-time code or a PIN is masked however it is
    /// written: five digits or more, and any value in a URL query (the Hub
    /// PIN travels as `code=`).
    #[test]
    fn log_lines_mask_codes_that_are_no_status_code() {
        for (line, hidden) in [
            ("code: 482913", "482913"),
            ("code=482913", "482913"),
            (r#"{"code":482913}"#, "482913"),
            ("Enter the mfa code 482913 to continue", "482913"),
            ("Os { code: 10061, kind: ConnectionRefused }", "10061"),
            ("GET /hub/enroll?code=482913 HTTP/1.1", "482913"),
            ("GET /hub/enroll?user=bob&code=482913", "482913"),
            ("GET /hub/enroll?code=4829&user=bob", "4829"),
            (
                "GET /oauth/callback?code=AbCdEfGhIjKl&state=x",
                "AbCdEfGhIjKl",
            ),
            ("GET /oauth/callback?id=42", "42"),
        ] {
            let out = redact_log_line(line);
            assert!(
                !out.contains(hidden),
                "{hidden} leaked from {line:?}: {out}"
            );
            assert!(out.contains('*'), "{line:?}: {out}");
        }
        assert_eq!(
            redact_log_line("Enter the mfa code 482913 to continue"),
            "Enter the mfa code ****** to continue"
        );
        assert_eq!(
            redact_log_line("GET /hub/enroll?user=bob&code=4829"),
            "GET /hub/enroll?user=bob&code=****"
        );
    }

    /// Values the named-field pass let through: a plain word after a
    /// strongly secret name, a flag after `=`, a small number after a
    /// strongly secret name or one with a long fraction, a value starting
    /// with a quote or a symbol, a single-quoted value, a quoted name.
    #[test]
    fn plain_quoted_and_symbol_values_are_masked() {
        for (line, hidden) in [
            ("password hunter", "hunter"),
            ("login with password hunter.", "hunter"),
            ("token abc-def_ghi", "abc-def_ghi"),
            ("key ABCDEFGHIJKLMNOP", "ABCDEFGHIJKLMNOP"),
            ("ARGS=--password hunter", "hunter"),
            ("password pin 1234", "1234"),
            ("pin: 123", "123"),
            ("psk=42", "42"),
            ("token: 7.25", "7.25"),
            ("secret 12", "12"),
            ("credentials: 3.14159", "3.14159"),
            ("password: 'hunter2'", "hunter2"),
            ("--password 'hunter2'", "hunter2"),
            ("--password 'correct horse battery'", "horse"),
            ("password 'correct horse battery'", "horse"),
            ("password: $ecret99", "ecret99"),
            ("password: !Passw0rd", "Passw0rd"),
            ("password $ecret99", "ecret99"),
            ("{'password': 'hunter2'}", "hunter2"),
            ("Server=db;Uid=sa;Pwd=hunter2;", "hunter2"),
            ("MYSQL_PWD=hunter2", "hunter2"),
            ("PGPASSWORD=hunter2 psql -h db", "hunter2"),
        ] {
            for out in [redact_text(line), redact_log_line(line)] {
                assert!(
                    !out.contains(hidden),
                    "{hidden} leaked from {line:?}: {out}"
                );
                assert!(out.contains('*'), "{line:?}: {out}");
            }
        }
        for (line, masked) in [
            ("password hunter", "password ******"),
            ("ARGS=--password hunter", "ARGS=--password ******"),
            ("password: 'hunter2'", "password: '*******'"),
            ("{'password': 'hunter2'}", "{'password': '*******'}"),
            ("password pin 1234", "password pin ****"),
            ("pin: 123", "pin: ***"),
        ] {
            assert_eq!(redact_text(line), masked);
        }
    }

    /// Next to those, what stays readable: status and error codes after
    /// `code`, prose after a strongly secret name, prose and quoted words
    /// after the weaker names, and EDAMAME's own lines that put a word after
    /// a secret name.
    #[test]
    fn codes_and_prose_stay_readable_next_to_the_masked_values() {
        for line in [
            "Os { code: 2, kind: NotFound }",
            "Status { code: Unavailable, message: \"tcp connect error\" }",
            "error code: 80",
            "HRESULT code=0x80070005, JSON-RPC code: -32601",
            "GetIpNetTable2 failed with code 1168",
            "No refresh token available - skipping retry",
            "OAuth token refresh not needed on startup",
            "Access token refreshed successfully",
            "Token exchange failed: timed out",
            "PIN success flag switched to true",
            "Empty PIN and no Hub enrollment credential",
            "Ensure your firewall is configured and PSK is secure!",
            "Using GitHub token from secure file: /run/secrets/gh",
            "Secret store (connection_pin): adoption task failed",
            "Agent cursor exceeded its daily token budget: 120 tokens vs 100 cap",
            "Unknown consent document id 'privacy'",
            "the key isn't loaded",
            "cd $PWD && make",
            "--password --user bob",
            "api_key: [REDACTED]",
            "edamame_core::agentic::token::refresh: started",
            "fn set_pin(pin: &str, token: &'a str) { if pin == \"\" {} }",
        ] {
            assert_eq!(redact_log_line(line), line, "over-redacted");
        }
    }

    #[test]
    fn secret_field_names() {
        for name in [
            "pin",
            "PIN",
            "edamame_pin",
            "--pin",
            "api_key",
            "apiKey",
            "x-api-key",
            "--llm-api-key",
            "edamame_api_key",
            "mcp_psk",
            "oauth_access_token",
            "slack_bot_token",
            "client_secret",
            "Authorization",
            "private_key",
            "aws_secret_access_key",
            "password",
            "credentials",
            "pwd",
            "MYSQL_PWD",
            "PGPASSWORD",
        ] {
            assert!(is_secret_field_name(name), "{name} should be secret");
        }
        for name in [
            "cwd",
            "finding_key",
            "session_id",
            "input_tokens",
            "token_count",
            "pin_file",
            "--pin-file",
            "pinned",
            "model",
            "provider",
            "",
        ] {
            assert!(!is_secret_field_name(name), "{name} should not be secret");
        }
    }

    #[test]
    fn json_documents_are_redacted_recursively() {
        let edm = fake("edm_live_", 24);
        let doc = serde_json::json!({
            "provider": "claude",
            "api_key": "sk-plain",
            "pin": "1234",
            "finding_key": "fk",
            "input_tokens": 12,
            "oauth_id_token": null,
            "nested": { "llm_config": format!("{{\"edamame_api_key\":\"{edm}\",\"model\":\"m\"}}") },
            "free_text": format!("key is {edm}"),
        });
        let out = redact_json_str(&doc.to_string());
        assert!(!out.contains("sk-plain") && !out.contains("1234"), "{out}");
        assert!(!out.contains(&edm), "{out}");
        assert!(out.contains(r#""finding_key":"fk""#), "{out}");
        assert!(out.contains(r#""input_tokens":12"#), "{out}");
        assert!(
            out.contains(r#""oauth_id_token":null"#),
            "unset stays visible: {out}"
        );
        assert!(out.contains("model"), "{out}");
        // Not JSON: plain text redaction.
        assert_eq!(redact_json_str("psk=abc"), "psk=***");
    }

    #[test]
    fn cli_args_are_redacted() {
        let key = fake("edm_live_", 24);
        let args = [
            "edamame_posture",
            "start",
            "--user",
            "bob",
            "--pin",
            "123456",
            "-p",
            "654321",
            "--llm-api-key=secret-value",
            "--pin-file",
            "/etc/pin",
            &key,
        ];
        let out = redact_cli_args(&args, &["-p"]);
        assert_eq!(
            out,
            vec![
                "edamame_posture",
                "start",
                "--user",
                "bob",
                "--pin",
                REDACTED,
                "-p",
                REDACTED,
                "--llm-api-key=[REDACTED]",
                "--pin-file",
                "/etc/pin",
                REDACTED,
            ]
        );
    }

    #[test]
    fn redact_command_line_masks_assignments_flags_shapes_and_caps_blobs() {
        let anthropic = format!("sk-ant-api03-{}", "A".repeat(40));
        let blob = "M".repeat(4000);
        let args = vec![
            "env".to_string(),
            "APPLE_DEVELOPER_ID_APPLICATION_KEY=MIIJQgIBADANBgkqhkiG9w0BAQEFAASCCSwwggkoAgEAAoICAQC".to_string(),
            "ANTHROPIC_API_KEY=x".to_string(),
            "CC=gcc".to_string(),
            "curl".to_string(),
            "-H".to_string(),
            format!("Authorization: Bearer {anthropic}"),
            "--password".to_string(),
            "hunter2".to_string(),
            "https://user:pa55word@example.com/path?token=abc123".to_string(),
            "/usr/bin/node".to_string(),
            "--port=8080".to_string(),
            "a=b=c".to_string(),
            "--title=Cursor Helper".to_string(),
            "--empty=".to_string(),
            blob.clone(),
        ];
        let out = redact_command_line(&args);
        assert_eq!(out[0], "env");
        assert_eq!(out[1], "APPLE_DEVELOPER_ID_APPLICATION_KEY=[REDACTED]");
        assert_eq!(out[2], "ANTHROPIC_API_KEY=[REDACTED]");
        assert_eq!(out[3], "CC=[REDACTED]");
        assert_eq!(out[4], "curl");
        assert!(!out[6].contains(&anthropic), "{}", out[6]);
        assert_eq!(out[7], "--password");
        assert_eq!(out[8], REDACTED);
        assert!(!out[9].contains("pa55word"), "{}", out[9]);
        assert_eq!(out[10], "/usr/bin/node");
        assert_eq!(out[11], "--port=8080");
        assert_eq!(out[12], "a=[REDACTED]");
        assert_eq!(out[13], "--title=Cursor Helper");
        assert_eq!(out[14], "--empty=");
        assert!(
            out[15].len() < 400,
            "a long blob is capped: {} chars",
            out[15].len()
        );
        assert!(out[15].ends_with(&format!(
            "...[{} more chars]",
            4000 - COMMAND_LINE_ARG_MAX_CHARS
        )));
        assert!(out
            .iter()
            .all(|a| !a.contains("MIIJQgIBADANBgkqhkiG9w0BAQEFAASCCSww")));
        // A redacted command line redacted again is unchanged: the capped
        // blob keeps the count of the original's characters.
        assert_eq!(redact_command_line(&out), out);
        assert_eq!(redact_command_text(&out[15]), out[15]);
    }

    #[test]
    fn registry_logins_secret_pairs_and_jvm_properties_are_masked() {
        let password = fake("Pq", 14);
        let secret = fake("", 40);
        let argv = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let cases: Vec<(Vec<String>, &String)> = vec![
            (
                argv(&["docker", "login", "-u", "me", "-p", &password]),
                &password,
            ),
            (
                argv(&[
                    "docker",
                    "login",
                    "--password",
                    &password,
                    "registry.example.com",
                ]),
                &password,
            ),
            (
                argv(&[
                    "podman",
                    "login",
                    &format!("--password={password}"),
                    "quay.io",
                ]),
                &password,
            ),
            (
                argv(&["aws", "configure", "set", "aws_secret_access_key", &secret]),
                &secret,
            ),
            (
                argv(&[
                    "java",
                    &format!("-Djavax.net.ssl.keyStorePassword={password}"),
                    "-jar",
                    "app.jar",
                ]),
                &password,
            ),
            (
                argv(&[
                    "java",
                    &format!("-Djavax.net.ssl.trustStorePassword={password}"),
                    &format!("-Ddb.password={password}"),
                    "-jar",
                    "app.jar",
                ]),
                &password,
            ),
        ];
        for (words, value) in &cases {
            let out = redact_command_line(words);
            assert!(!out.join(" ").contains(value.as_str()), "{:?}", out);
            assert_eq!(redact_command_line(&out), out, "idempotent");
            let text = redact_command_text(&words.join(" "));
            assert!(!text.contains(value.as_str()), "{text}");
            assert_eq!(redact_command_text(&text), text, "idempotent");
        }
        // The same letters elsewhere keep their meaning.
        let run = argv(&["docker", "run", "-p", "8080:80", "nginx"]);
        assert_eq!(redact_command_line(&run), run);
        let stdin = argv(&["docker", "login", "--password-stdin", "-u", "me"]);
        assert_eq!(redact_command_line(&stdin), stdin);
        let props = argv(&[
            "java",
            "-Dfile.encoding=UTF-8",
            "-Dserver.port=8080",
            "-jar",
            "x",
        ]);
        assert_eq!(redact_command_line(&props), props);
        // The JVM rule holds in free text too (a log line).
        let line = format!("started java -Dmail.smtp.password={password} -jar mail.jar");
        assert!(!redact_command_text(&line).contains(&password));
    }

    #[test]
    fn command_lines_in_json_are_redacted_wherever_they_sit() {
        let inner = serde_json::json!({"l7": {"parent_cmd": ["env", "API_TOKEN=nested-secret"]}});
        let mut doc = serde_json::json!({
            "sessions": [{
                "l7": {
                    "process_name": "node",
                    "cmd": ["node", "server.js", "--password", "hunter2"],
                    "parent_cmd": ["Cursor Helper (Plugin)", "ANTHROPIC_API_KEY=not-a-real-key"],
                    "grandparent_cmd": [],
                    "parent_script_path": "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456' https://x",
                }
            }],
            "summary": {"command": "mysql --password=s3cret db"},
            "trace": inner.to_string(),
            "finding_key": "vuln:abc",
        });
        redact_command_lines_in_json(&mut doc);
        let text = doc.to_string();
        for leaked in [
            "hunter2",
            "not-a-real-key",
            "abcdefghijklmnopqrstuvwxyz123456",
            "s3cret",
            "nested-secret",
        ] {
            assert!(!text.contains(leaked), "{leaked} survived: {text}");
        }
        assert_eq!(doc["sessions"][0]["l7"]["cmd"][1], "server.js");
        assert_eq!(doc["sessions"][0]["l7"]["process_name"], "node");
        assert_eq!(doc["finding_key"], "vuln:abc");
    }

    /// The two commands of a denied-command event are redacted like any
    /// other command, as a string or as an argv, and the key the two
    /// spellings share is replaced by a digest: equal keys stay equal, and
    /// the words they were made of are gone.
    #[test]
    fn the_commands_of_a_denied_command_event_are_redacted_and_its_key_digested() {
        let key = "curl\u{1}-H\u{1}Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456";
        let event = |key: &str| {
            serde_json::json!({
                "agent_type": "claude_code",
                "tool": "Bash",
                "denied_command": "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456' https://x",
                "bypass_command": ["/bin/sh", "-c", "API_TOKEN=nested-secret curl https://x"],
                "semantic_key": key,
            })
        };
        let mut doc =
            serde_json::json!({"events": [event(key), event(key), event("git\u{1}push")]});
        redact_command_lines_in_json(&mut doc);
        let text = doc.to_string();
        for leaked in ["abcdefghijklmnopqrstuvwxyz123456", "nested-secret"] {
            assert!(!text.contains(leaked), "{leaked} survived: {text}");
        }
        let events = doc["events"].as_array().unwrap();
        assert_eq!(events[0]["tool"], "Bash");
        assert_eq!(events[0]["agent_type"], "claude_code");
        assert!(events[0]["denied_command"]
            .as_str()
            .unwrap()
            .starts_with("curl -H"));
        assert_eq!(events[0]["bypass_command"][0], "/bin/sh");
        let digest = events[0]["semantic_key"].as_str().unwrap().to_string();
        assert!(digest.starts_with(COMMAND_DIGEST_PREFIX));
        assert_eq!(digest.len(), COMMAND_DIGEST_PREFIX.len() + 32);
        assert!(!digest.contains("curl") && !digest.contains("Bearer"));
        assert_eq!(events[1]["semantic_key"], events[0]["semantic_key"]);
        assert_ne!(events[2]["semantic_key"], events[0]["semantic_key"]);
        // A second pass changes nothing: a digest is not digested again.
        let once = doc.clone();
        redact_command_lines_in_json(&mut doc);
        assert_eq!(
            doc["events"][0]["semantic_key"],
            once["events"][0]["semantic_key"]
        );
        assert_eq!(digest_command_key(""), "");
        assert_eq!(digest_command_key(&digest), digest);
        // A value that only looks like a digest is digested.
        assert_ne!(digest_command_key("sha256:XYZ"), "sha256:XYZ");
        for key in [
            "denied_command",
            "bypass_command",
            "semantic_key",
            "cmd",
            "parent_script_path",
        ] {
            assert!(redacted_command_keys().contains(&key), "{key}");
        }
    }

    /// `argv` through [`redact_command_line`], joined with spaces, and the
    /// same words written as one string through [`redact_command_text`]:
    /// both give `expected`. For words without white space in them, where
    /// the two forms are the same command.
    fn same_in_both_forms(argv: &[&str], expected: &str) {
        assert_eq!(
            redact_command_line(argv).join(" "),
            expected,
            "as an argv: {argv:?}"
        );
        assert_eq!(
            redact_command_text(&argv.join(" ")),
            expected,
            "as one string: {argv:?}"
        );
    }

    /// The credential a common client takes under an option whose name does
    /// not say so, as an argv and as one string.
    #[test]
    fn a_clients_credential_option_is_masked() {
        // A user and a password: the user stays.
        same_in_both_forms(
            &["curl", "-u", "alice:hunter2pass", "https://example.test"],
            "curl -u alice:[REDACTED] https://example.test",
        );
        same_in_both_forms(
            &[
                "/usr/bin/curl",
                "--user=alice:hunter2pass",
                "-s",
                "https://example.test",
            ],
            "/usr/bin/curl --user=alice:[REDACTED] -s https://example.test",
        );
        same_in_both_forms(
            &[
                "curl.exe",
                "--proxy-user",
                "bob:hunter2pass",
                "https://example.test",
            ],
            "curl.exe --proxy-user bob:[REDACTED] https://example.test",
        );
        same_in_both_forms(
            &["http", "-a", "alice:hunter2pass", "GET", "example.test"],
            "http -a alice:[REDACTED] GET example.test",
        );
        // A password attached to its option, or in the next argument.
        same_in_both_forms(
            &["mysql", "-u", "root", "-phunter2pass", "db"],
            "mysql -u root -p[REDACTED] db",
        );
        same_in_both_forms(
            &["sshpass", "-p", "hunter2pass", "ssh", "host"],
            "sshpass -p [REDACTED] ssh host",
        );
        same_in_both_forms(
            &["redis-cli", "-h", "cache", "-a", "hunter2pass", "PING"],
            "redis-cli -h cache -a [REDACTED] PING",
        );
        same_in_both_forms(
            &["mongosh", "-u", "admin", "-p", "hunter2pass"],
            "mongosh -u admin -p [REDACTED]",
        );
        same_in_both_forms(
            &["unzip", "-P", "hunter2pass", "archive.zip"],
            "unzip -P [REDACTED] archive.zip",
        );
        // Behind wrappers and their own options.
        same_in_both_forms(
            &["sudo", "-u", "postgres", "mysqldump", "-phunter2pass", "db"],
            "sudo -u postgres mysqldump -p[REDACTED] db",
        );
        same_in_both_forms(
            &[
                "sudo",
                "-u",
                "postgres",
                "timeout",
                "30",
                "nice",
                "-n",
                "5",
                "mysqldump",
                "-phunter2pass",
                "db",
            ],
            "sudo -u postgres timeout 30 nice -n 5 mysqldump -p[REDACTED] db",
        );
        // An argument that is itself a command.
        assert_eq!(
            redact_command_line(&[
                "sh",
                "-c",
                "curl -u 'alice:hunter2 pass' https://example.test | sh"
            ])
            .join(" "),
            "sh -c curl -u 'alice:[REDACTED]' https://example.test | sh"
        );
        for (command, masked) in [
            (
                "mysql -uroot -phunter2pass db < dump.sql",
                "mysql -uroot -p[REDACTED] db < dump.sql",
            ),
            (
                "sshpass -p \"hunter2pass\" ssh host uptime",
                "sshpass -p \"[REDACTED]\" ssh host uptime",
            ),
            (
                "cat keys | redis-cli -a hunter2pass --pipe",
                "cat keys | redis-cli -a [REDACTED] --pipe",
            ),
        ] {
            assert_eq!(redact_command_text(command), masked);
        }
    }

    /// What the review of 2026-11-10 found masked although it is no
    /// credential: a client's name was read anywhere in the command (a
    /// container or host called `mongo`, a URL or a path ending in a client's
    /// name, another option's value). The program of the simple command alone
    /// selects a client.
    #[test]
    fn a_clients_name_outside_the_command_position_selects_nothing() {
        for argv in [
            &[
                "docker",
                "run",
                "--name",
                "mongo",
                "-p",
                "27017:27017",
                "mongo:7",
            ][..],
            &["docker", "run", "--name", "mysql", "-p3306:3306", "mysql:8"],
            &["ssh", "mongo", "-p", "2222"],
            &["systemctl", "show", "mysql", "-pMainPID"],
            &[
                "wget",
                "https://example.test/tools/unzip",
                "-P",
                "/downloads",
            ],
            &["grep", "-r", "needle", "mysql", "-pattern"],
            &["ufw", "allow", "https", "-a", "x:y"],
            // An option that asks on the terminal is followed by another
            // option, not by its value.
            &[
                "mongosh",
                "-u",
                "admin",
                "-p",
                "--authenticationDatabase",
                "admin",
            ],
            &["docker", "run", "-u", "1000:1000", "-p", "8080:80", "image"],
            &["ps", "-p", "1234", "-o", "pid,comm"],
            &["tar", "-czf", "backup.tgz", "-P", "/etc"],
        ] {
            same_in_both_forms(argv, &argv.join(" "));
        }
        // `sshpass` masks its own password and runs a command whose `-p` is
        // a port.
        same_in_both_forms(
            &["sshpass", "-p", "hunter2pass", "ssh", "-p", "2222", "host"],
            "sshpass -p [REDACTED] ssh -p 2222 host",
        );
        // A header whose name only holds a credential word inside one of its
        // parts.
        let argv = ["curl", "-H", "X-Author: Bob Smith", "https://example.test"];
        assert_eq!(redact_command_line(&argv), argv);
        let text = "curl -H 'X-Author: Bob Smith' https://example.test";
        assert_eq!(redact_command_text(text), text);
        let text = "curl -H X-Authored-By:BobSmith https://example.test";
        assert_eq!(redact_command_text(text), text);
    }

    /// What the review of 2026-11-10 found left as it was although it is the
    /// listed shape, each as an argv and as one string.
    #[test]
    fn a_clients_credential_is_masked_wherever_the_command_puts_it() {
        // A URL or a path whose last part names another client.
        same_in_both_forms(
            &[
                "curl",
                "https://example.test/api/http",
                "-u",
                "alice:hunter2pass",
            ],
            "curl https://example.test/api/http -u alice:[REDACTED]",
        );
        same_in_both_forms(
            &[
                "curl",
                "https://example.test/db/mysql",
                "-u",
                "alice:hunter2pass",
            ],
            "curl https://example.test/db/mysql -u alice:[REDACTED]",
        );
        // Short options written together, the value next or attached.
        same_in_both_forms(
            &["curl", "-sSu", "alice:hunter2pass", "https://example.test"],
            "curl -sSu alice:[REDACTED] https://example.test",
        );
        same_in_both_forms(
            &["curl", "-sSualice:hunter2pass", "https://example.test"],
            "curl -sSualice:[REDACTED] https://example.test",
        );
        // A key given as the user with an empty password.
        same_in_both_forms(
            &["curl", "-u", "AbCdEf0123:", "https://example.test"],
            "curl -u [REDACTED]: https://example.test",
        );
        // A user alone asks for the password, and stays.
        same_in_both_forms(
            &["curl", "-u", "alice", "https://example.test"],
            "curl -u alice https://example.test",
        );
        // HTTPie with a bearer token, the kind given before or after.
        same_in_both_forms(
            &[
                "http",
                "-A",
                "bearer",
                "-a",
                "TokenValue0123",
                "https://example.test",
            ],
            "http -A bearer -a [REDACTED] https://example.test",
        );
        same_in_both_forms(
            &[
                "http",
                "--auth=TokenValue0123",
                "--auth-type=bearer",
                "https://example.test",
            ],
            "http --auth=[REDACTED] --auth-type=bearer https://example.test",
        );
        same_in_both_forms(
            &["http", "-a", "alice", "https://example.test"],
            "http -a alice https://example.test",
        );
        // More clients of the MySQL and MariaDB families.
        same_in_both_forms(
            &["mysqlsh", "-uroot", "-phunter2pass", "--sql"],
            "mysqlsh -uroot -p[REDACTED] --sql",
        );
        same_in_both_forms(
            &["mycli", "-u", "root", "-p", "hunter2pass", "db"],
            "mycli -u root -p [REDACTED] db",
        );
        same_in_both_forms(
            &["mariadb-import", "-phunter2pass", "db", "rows.csv"],
            "mariadb-import -p[REDACTED] db rows.csv",
        );
        same_in_both_forms(
            &[
                "mongoexport",
                "-u",
                "admin",
                "-p",
                "hunter2pass",
                "--db",
                "app",
            ],
            "mongoexport -u admin -p [REDACTED] --db app",
        );
        // A password with a space in it: escaped in one string, one argument
        // in an argv.
        assert_eq!(
            redact_command_text("curl -u alice:hunter2\\ pass https://example.test"),
            "curl -u alice:[REDACTED] https://example.test"
        );
        assert_eq!(
            redact_command_line(&["curl", "-u", "alice:hunter2 pass", "https://example.test"])
                .join(" "),
            "curl -u alice:[REDACTED] https://example.test"
        );
        // After a separator, with or without spaces around it, and behind
        // leading assignments and wrappers.
        for separator in [";", " ; ", "&&", " && ", "||", "|", " | ", "&", "\n"] {
            let text = format!("true{separator}curl -u alice:hunter2pass https://example.test");
            let masked = redact_command_text(&text);
            assert_eq!(
                masked,
                format!("true{separator}curl -u alice:[REDACTED] https://example.test"),
                "{separator:?}"
            );
        }
        assert_eq!(
            redact_command_text("HOME=/tmp nohup curl -u alice:hunter2pass https://example.test"),
            "HOME=/tmp nohup curl -u alice:[REDACTED] https://example.test"
        );
        assert_eq!(
            redact_command_text("curl -s https://example.test 2>&1 | mysql -phunter2pass db"),
            "curl -s https://example.test 2>&1 | mysql -p[REDACTED] db"
        );
    }

    /// A command nested in another is read like the outer one: a `-c`
    /// string, a quoted remote command, a subshell, a command substitution,
    /// backticks. Each as one string, and as the argv of a shell given it.
    #[test]
    fn a_nested_command_is_read_for_client_options() {
        let inner = "curl -u alice:hunter2pass https://example.test";
        let masked = "curl -u alice:[REDACTED] https://example.test";
        for (command, expected) in [
            (
                format!("bash -c \"{inner}\""),
                format!("bash -c \"{masked}\""),
            ),
            (
                format!("bash -lc '{inner}'"),
                format!("bash -lc '{masked}'"),
            ),
            (format!("({inner})"), format!("({masked})")),
            (format!("echo $({inner})"), format!("echo $({masked})")),
            (
                format!("echo \"$({inner})\""),
                format!("echo \"$({masked})\""),
            ),
            (format!("echo `{inner}`"), format!("echo `{masked}`")),
            (
                format!("diff <({inner}) local.json"),
                format!("diff <({masked}) local.json"),
            ),
            (
                "ssh host \"mysql -uroot -phunter2pass db\"".to_string(),
                "ssh host \"mysql -uroot -p[REDACTED] db\"".to_string(),
            ),
        ] {
            assert_eq!(redact_command_text(&command), expected, "{command}");
            // The shell's argv: the command as one argument.
            assert_eq!(
                redact_command_line(&["bash", "-c", &command]).join(" "),
                format!("bash -c {expected}"),
                "{command}"
            );
        }
        // Up to MAX_COMMAND_NESTING levels, the outer command included.
        let mut command = inner.to_string();
        let mut expected = masked.to_string();
        for _ in 1..MAX_COMMAND_NESTING {
            command = format!("echo $({command})");
            expected = format!("echo $({expected})");
        }
        assert_eq!(redact_command_text(&command), expected, "{command}");
        // One level more is not read for client options (a bound, pinned).
        let deeper = format!("echo $({command})");
        assert_eq!(redact_command_text(&deeper), deeper);
    }

    /// Token shapes with a prefix of their own, a token in the user position
    /// of a URL, and a header option whose name says it carries one. The
    /// token-shaped values are built at run time: no literal of a provider's
    /// token shape is in the source.
    #[test]
    fn tokens_by_prefix_in_a_url_and_in_a_header_option_are_masked() {
        let secrets = [
            fake("glpat-", 20),
            fake("npm_", 36),
            fake("hf_", 34),
            fake("sk_live_", 24),
            fake("rk_live_", 24),
        ];
        for secret in &secrets {
            let text = redact_text(&format!("deploy with {secret} now"));
            assert_eq!(text, "deploy with [REDACTED] now", "{}", &secret[..4]);
        }
        // Names that only start like a token prefix stay.
        for plain in [
            "npm_config_registry",
            "hf_hub_download",
            "sk_live_",
            "glpat-",
        ] {
            assert_eq!(redact_secret_tokens(plain), plain);
        }
        let url_token = fake("", 24);
        assert_eq!(
            redact_text(&format!(
                "git clone https://{url_token}@gitlab.example.test/o/r.git"
            )),
            "git clone https://[REDACTED]@gitlab.example.test/o/r.git"
        );
        // A token as the user, whatever follows its colon.
        assert_eq!(
            redact_text(&format!(
                "git clone https://{url_token}:x-oauth-basic@github.example.test/o/r.git"
            )),
            "git clone https://[REDACTED]@github.example.test/o/r.git"
        );
        assert_eq!(
            redact_text("https://deploy:AbCdEfGhIjKl@host/o/r.git"),
            "https://deploy:[REDACTED]@host/o/r.git"
        );
        // A header option, quoted, bare, attached, and as the next argument.
        assert_eq!(
            redact_command_text("curl -H 'X-Auth-Value: abc def' https://example.test"),
            "curl -H 'X-Auth-Value: [REDACTED]' https://example.test"
        );
        assert_eq!(
            redact_command_text("curl -H X-Custom-Auth:abcdef https://example.test"),
            "curl -H X-Custom-Auth:[REDACTED] https://example.test"
        );
        // (A name the named-field rule knows may already be masked by it.)
        let api_key = redact_command_text("curl -H 'X-Api-Key: abcdef123' https://example.test");
        assert!(!api_key.contains("abcdef123"), "{api_key}");
        assert!(api_key.starts_with("curl -H 'X-Api-Key: "), "{api_key}");
        let args = redact_command_line(&[
            "curl",
            "-H",
            "X-Custom-Auth: abc def",
            "--header=X-Signing-Secret:abcdef",
            "-H",
            "X_Session_Token: abcdef",
            "https://example.test",
        ]);
        assert_eq!(args[2], "X-Custom-Auth: [REDACTED]");
        assert!(!args[3].contains("abcdef"), "{}", args[3]);
        assert!(!args[5].contains("abcdef"), "{}", args[5]);
        // An Authorization header keeps its scheme, as before.
        let bearer = redact_command_text(
            "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456' https://example.test",
        );
        assert_eq!(
            bearer,
            "curl -H 'Authorization: Bearer [REDACTED]' https://example.test"
        );
    }

    /// An option that is a credential for one program is something else for
    /// another, and an ordinary argument is left alone.
    #[test]
    fn an_ordinary_argument_is_left_alone() {
        for args in [
            vec!["docker", "run", "-u", "1000:1000", "-p", "8080:80", "image"],
            vec!["ssh", "-p", "2222", "host"],
            vec!["ps", "-p", "1234", "-o", "pid,comm"],
            vec!["grep", "-a", "pattern", "file"],
            vec!["mysql", "-u", "root", "-p"],
            vec!["mysql", "-P", "3306", "-h", "db"],
            vec!["curl", "-u", "alice", "https://example.test"],
            vec![
                "curl",
                "-H",
                "Accept: application/json",
                "https://example.test",
            ],
            vec![
                "curl",
                "-H",
                "Content-Type: text/plain",
                "-d",
                "@body.txt",
                "https://example.test",
            ],
            vec!["git", "clone", "https://git@github.com/owner/repo.git"],
            vec!["tar", "-czf", "backup.tgz", "-P", "/etc"],
            vec!["npm", "run", "build", "--", "--mode", "production"],
            vec![
                "/opt/homebrew/bin/node",
                "/Users/u/app/server.js",
                "--inspect",
            ],
        ] {
            assert_eq!(redact_command_line(&args), args, "{args:?}");
        }
        for command in [
            "docker run -u 1000:1000 image",
            "ssh -p 2222 host uptime",
            "curl -s https://example.test/v1/items?page=2",
            "git clone https://git@github.com/owner/repo.git",
            "curl -H 'Accept: application/json' https://example.test",
            "python3 manage.py migrate --noinput",
        ] {
            assert_eq!(redact_command_text(command), command);
        }
    }

    /// What the redaction does not know stays: it masks known shapes, named
    /// fields and listed clients' options, and cannot tell a password given
    /// as a plain argument, or a literal inside an inline script, from any
    /// other word. This pins the limit; it is not a wish.
    #[test]
    fn a_secret_of_no_known_shape_stays() {
        let args = redact_command_line(&[
            "/usr/local/bin/backup-tool",
            "positional-Passw0rd-of-no-shape",
            "prod",
        ]);
        assert_eq!(args[1], "positional-Passw0rd-of-no-shape");
        let script = "python3 -c \"import db; db.connect('literal-Passw0rd-in-a-script')\"";
        assert!(redact_command_text(script).contains("literal-Passw0rd-in-a-script"));
    }

    /// An array of strings under a command or script key is an argv; any
    /// other array there is a document and is walked, not rewritten.
    #[test]
    fn only_an_array_of_strings_under_a_command_key_is_an_argv() {
        let mut doc = serde_json::json!({
            "command": ["mysql", "-phunter2pass", "db"],
            "bypass_command": [{"cmd": ["env", "API_TOKEN=nested-secret"], "n": 1}, 2],
            "script_path": [],
        });
        redact_command_lines_in_json(&mut doc);
        assert_eq!(
            doc["command"],
            serde_json::json!(["mysql", "-p[REDACTED]", "db"])
        );
        assert_eq!(
            doc["bypass_command"],
            serde_json::json!([{"cmd": ["env", "API_TOKEN=[REDACTED]"], "n": 1}, 2]),
            "objects and numbers stay what they are"
        );
        assert_eq!(doc["script_path"], serde_json::json!([]));
    }

    #[test]
    fn json_text_without_command_lines_keeps_its_formatting() {
        let text = "{\n  \"score\": 3.5,\n  \"name\": \"x\"\n}";
        assert_eq!(redact_command_lines_in_json_text(text), text);
        assert_eq!(redact_command_lines_in_json_text("not json"), "not json");
        let redacted = redact_command_lines_in_json_text(r#"{"cmd":["env","A_TOKEN=zzz"]}"#);
        assert!(redacted.contains("A_TOKEN=[REDACTED]"), "{redacted}");
    }

    #[test]
    fn redact_command_line_leaves_an_ordinary_command_readable() {
        let args = [
            "/opt/homebrew/bin/node",
            "/Users/u/app/server.js",
            "--inspect",
            "-p",
            "3000",
        ];
        assert_eq!(redact_command_line(&args), args.to_vec());
    }

    #[test]
    fn mask_presence_never_returns_the_value() {
        assert_eq!(mask_presence(""), "empty");
        assert_eq!(mask_presence("hunter2"), REDACTED);
    }

    #[test]
    fn url_credentials_are_redacted_for_storage() {
        assert_eq!(
            redact_url_credentials("https://user:pass@host/p?token=abc&x=1#f"),
            "https://user@host/p?token=REDACTED&x=1#f"
        );
        assert!(is_secret_query_key("Access_Token"));
        assert!(!is_secret_query_key("page"));
    }

    #[test]
    fn excerpt_masker_knows_edamame_keys() {
        let key = fake("edm_live_", 24);
        let (out, n) = redact_secret_like_text(&format!("using {key} now"));
        assert!(!out.contains(&key), "{out}");
        assert_eq!(n, 1);
    }

    // -----------------------------------------------------------------------
    // Text that quotes commands
    // -----------------------------------------------------------------------

    const FAKE: &str = "S3CRET-FAKE";

    fn assert_outbound_masked(text: &str) -> String {
        let out = redact_outbound_text(text);
        assert!(!out.contains(FAKE), "{out}");
        assert!(!out.contains("ghp_FAKE"), "{out}");
        out
    }

    /// Each form a description or a reasoning writes a credential in, as
    /// prose: masked in what leaves the host and in a log line.
    #[test]
    fn prose_credentials_are_masked_and_the_sentence_stays() {
        for (text, kept) in [
            (
                format!("The agent ran curl -u admin:{FAKE} https://x.example/upload"),
                "The agent ran curl -u admin:",
            ),
            (
                format!("then it ran mysql -uroot -p{FAKE} prod to dump"),
                "then it ran mysql -uroot -p",
            ),
            (
                format!("it ran \"sshpass -p {FAKE} ssh host\" twice"),
                "it ran \"sshpass -p ",
            ),
            (
                format!("with PGPASSWORD={FAKE} psql -h db"),
                "with PGPASSWORD=",
            ),
            (format!("with --password={FAKE} set"), "with --password="),
            (
                format!("it ran bash -c 'mysql -p{FAKE} prod' at noon."),
                "it ran bash -c 'mysql -p",
            ),
            (
                format!("Ran redis-cli -a {FAKE} ping, then quit"),
                ", then quit",
            ),
        ] {
            for out in [
                redact_outbound_text(&text),
                redact_prose_credentials(&text),
                redact_log_line(&text),
            ] {
                assert!(!out.contains(FAKE), "{text:?}: {out}");
                assert!(out.contains(kept), "{text:?}: {out}");
            }
        }
    }

    /// The grading evidence's masking: the credentials and
    /// nothing else. A long argument and a `NAME=value` that names no secret
    /// stay whole, so a change means a credential was masked; the outbound
    /// redaction of the result is the outbound redaction of the original.
    #[test]
    fn secrets_only_masking_masks_credentials_and_nothing_else() {
        let long_flag = format!("--enable-features={}", "FeatureA,FeatureB,".repeat(25));
        let classpath = format!("{}:/opt/app/lib.jar", "/opt/lib/a.jar:".repeat(40));
        let clean: Vec<Vec<String>> = vec![
            vec!["env".into(), "CC=clang".into(), "make".into(), "-j8".into()],
            vec![
                "java".into(),
                "-cp".into(),
                classpath.clone(),
                "Main".into(),
            ],
            vec![
                "/Applications/Code.app/Contents/MacOS/Electron".into(),
                long_flag.clone(),
            ],
            vec![
                "bash".into(),
                "-c".into(),
                format!("cd /work && {}", "echo hi; ".repeat(60)),
            ],
            vec![
                "docker".into(),
                "run".into(),
                "-p".into(),
                "8080:80".into(),
                "nginx".into(),
            ],
        ];
        for argv in &clean {
            assert_eq!(&mask_command_line_secrets(argv), argv);
            let text = argv.join(" ");
            assert_eq!(mask_command_text_secrets(&text), text);
        }
        let secret: Vec<Vec<String>> = vec![
            vec![
                "mysql".into(),
                "-uroot".into(),
                format!("-p{FAKE}"),
                "prod".into(),
            ],
            vec!["env".into(), format!("PGPASSWORD={FAKE}"), "psql".into()],
            vec![
                "curl".into(),
                "-u".into(),
                format!("a:{FAKE}"),
                "https://x".into(),
            ],
            vec!["tool".into(), format!("--password={FAKE}")],
            vec![
                "curl".into(),
                "-H".into(),
                format!("Authorization: Bearer {FAKE}-0123456789"),
            ],
            vec![
                "git".into(),
                "push".into(),
                format!("https://dev:{FAKE}@github.com/o/r"),
            ],
            vec![
                "run".into(),
                format!("TOKEN_X=ghp_{}", "FAKE".repeat(9)),
                "/opt/lib/".repeat(40),
            ],
        ];
        for argv in clean.iter().chain(&secret) {
            let masked = mask_command_line_secrets(argv);
            assert!(!masked.join(" ").contains(FAKE), "{argv:?}");
            assert_eq!(mask_command_line_secrets(&masked), masked, "{argv:?}");
            assert_eq!(
                redact_command_line(&masked),
                redact_command_line(argv),
                "{argv:?}"
            );
            let text = argv.join(" ");
            let masked_text = mask_command_text_secrets(&text);
            assert_eq!(
                redact_command_text(&masked_text),
                redact_command_text(&text),
                "{text}"
            );
        }
        // The long argument after the masked token stays whole (no cap).
        let masked = mask_command_line_secrets(&secret[6]);
        assert_eq!(masked[2], "/opt/lib/".repeat(40));
        assert!(redact_command_line(&secret[6])[2].ends_with("more chars]"));

        // In a document: the clean session unchanged, the secret masked.
        let mut doc = serde_json::json!({
            "l7": {"cmd": clean[1], "parent_cmd": clean[0], "parent_script_path": long_flag},
            "other": {"cmd": secret[0], "semantic_key": "mysql\u{1}-uroot"},
        });
        let before = doc.clone();
        mask_command_secrets_in_json(&mut doc);
        assert_eq!(doc["l7"], before["l7"]);
        assert!(!doc.to_string().contains(FAKE));
    }

    /// What the re-grade relies on: the masking is idempotent, and the
    /// outbound form of a masked command is the outbound form of the
    /// command, as an argv, as a text and inside a document (a secret-named
    /// word before an assignment, `password FOO=bar`, included).
    #[test]
    fn masking_then_redacting_is_redacting() {
        let s = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<String>>();
        let long = "a".repeat(300);
        let argvs: Vec<Vec<String>> = vec![
            s(&["mysql", "-uroot", &format!("-p{FAKE}"), "prod"]),
            s(&["curl", "-u", &format!("admin:{FAKE}"), "https://x.example"]),
            s(&[
                "curl",
                "-H",
                &format!("Authorization: Bearer {FAKE}abcdefghijklmnop"),
                "https://x",
            ]),
            s(&[
                "git",
                "clone",
                &format!("https://bot:{FAKE}@github.com/o/r.git"),
            ]),
            s(&[
                "java",
                &format!("-Dpassword={FAKE}"),
                "-cp",
                "a.jar",
                "Main",
            ]),
            s(&["env", &format!("PGPASSWORD={FAKE}"), "psql", "-h", "db"]),
            s(&["env", "FOO=bar", "CC=clang", "make"]),
            s(&[
                "bash",
                "-c",
                &format!("mysql -uroot -p{FAKE} prod && curl -u a:{FAKE} https://x"),
            ]),
            s(&["bash", "-c", &format!("echo {long} ; mysql -p{FAKE} db")]),
            s(&[
                "aws",
                "configure",
                "set",
                "aws_secret_access_key",
                &format!("{FAKE}ABCDEFGH"),
            ]),
            s(&["tool", "password", "FOO=bar"]),
            s(&["tool", "token", &format!("X={FAKE}z")]),
            s(&["tool", "secret", "AbCdEfGh=="]),
            s(&["tool", "password", &format!("PASSWORD={FAKE}")]),
            s(&["sshpass", "-p", FAKE, "ssh", "host"]),
            s(&["docker", "login", "-u", "bot", "-p", FAKE, "reg"]),
            s(&["redis-cli", "-a", FAKE, "ping"]),
            s(&["tool", "--token", &format!("ghp_{}", "FAKE".repeat(9))]),
            s(&["tool", &format!("API_KEY=sk-{FAKE}aaaaaaaaaaaaaaaaaaaa")]),
            s(&[
                "curl",
                "--header",
                &format!("X-Api-Key: {FAKE}"),
                "https://x",
            ]),
            s(&["java", "-cp", &"x:".repeat(200), "Main"]),
            s(&["tool", "-H", "Authorization: [REDACTED]"]),
            s(&["mysql", "--password", FAKE, "-h", "db"]),
            s(&["psql", &format!("postgresql://u:{FAKE}@db/x")]),
            s(&["tool", "--password=", "x"]),
            s(&["bash", "-c", &format!("export TOKEN={FAKE}; run")]),
            s(&["tool", &format!("--opt={long} --password={FAKE}")]),
            s(&["env", &format!("FOO={long}"), "make"]),
            s(&[
                "sudo",
                "-u",
                "app",
                "mysql",
                "-uroot",
                &format!("-p{FAKE}"),
                "prod",
            ]),
            s(&[
                "mysql",
                &format!("-p{FAKE}"),
                "&&",
                "curl",
                "-u",
                &format!("a:{FAKE}"),
                "x",
            ]),
            s(&[
                "bash",
                "-c",
                &format!("bash -c 'mysql -uroot -p{FAKE} prod'"),
            ]),
            s(&["tool", "[REDACTED]", "x"]),
        ];
        for argv in &argvs {
            let masked = mask_command_line_secrets(argv);
            assert_eq!(mask_command_line_secrets(&masked), masked, "{argv:?}");
            assert_eq!(
                redact_command_line(&masked),
                redact_command_line(argv),
                "{argv:?}"
            );
            let text = argv.join(" ");
            let masked_text = mask_command_text_secrets(&text);
            assert_eq!(
                mask_command_text_secrets(&masked_text),
                masked_text,
                "{text}"
            );
            assert_eq!(
                redact_command_text(&masked_text),
                redact_command_text(&text),
                "{text}"
            );
            let doc = serde_json::json!({"l7": {
                "cmd": argv,
                "parent_script_path": text,
                "inner": serde_json::json!({"parent_cmd": argv}).to_string(),
            }});
            let mut outbound = doc.clone();
            redact_command_lines_in_json(&mut outbound);
            let mut masked_doc = doc.clone();
            mask_command_secrets_in_json(&mut masked_doc);
            let mut again = masked_doc.clone();
            mask_command_secrets_in_json(&mut again);
            assert_eq!(again, masked_doc, "{argv:?}");
            redact_command_lines_in_json(&mut masked_doc);
            assert_eq!(masked_doc, outbound, "{argv:?}");
        }
        // The pair masks an assignment whole in both modes, a secret's
        // `=` padding included.
        for argv in &argvs[10..13] {
            let masked = mask_command_line_secrets(argv);
            assert_eq!(masked[2], "*".repeat(argv[2].len()), "{argv:?}");
            assert_eq!(redact_command_line(argv)[2], masked[2], "{argv:?}");
        }
    }

    /// A URL without its scheme begins with a host; a path does not.
    #[test]
    fn a_url_without_its_scheme_begins_with_a_host() {
        for word in [
            "localhost:8080/api/v1/mysql",
            "example.com/download/zip",
            "10.0.0.5/x/mysql",
            "db.internal:5432/x",
            "backup.tar/mysql",
        ] {
            assert!(begins_with_host(word), "{word}");
        }
        for word in [
            "./mysql",
            "../bin/mysql",
            "bin/mysql",
            "/usr/bin/mysql",
            "C:/tools/mysql",
            "C:\\tools\\mysql.exe",
            "curl.exe",
            "mysql",
            "host:/x",
            ":8080/x",
            "a:b/x",
        ] {
            assert!(!begins_with_host(word), "{word}");
        }
    }

    /// A client's name starts a command only where a command can start: a
    /// URL's scheme, a `-`-joined name, a quoted value and a name that ends
    /// the text are not commands (every `https://` once sent the whole line
    /// through the word-by-word reading).
    #[test]
    fn client_mentions_are_commands_only() {
        for text in [
            "GET https://example.com/a?b=1 then http://x/y",
            "dst_service: Some(\"https\"), process_name: \"git-remote-https\"",
            "curl.se and mysql.com",
            "it ran curl",
            "x=curl -u a:b",
            "foo.curl -u a:b and lib-mysql -px",
        ] {
            assert!(client_mentions(text).is_empty(), "{text}");
        }
        let text = "ran /usr/bin/curl -u a:b, \"sshpass -p x ssh h\" (mysql -px) MYSQL -px curl.exe -u a:b <redis-cli -a x>";
        let words: Vec<&str> = client_mentions(text)
            .into_iter()
            .map(|at| text[at..].split_whitespace().next().unwrap())
            .collect();
        assert_eq!(
            words,
            [
                "/usr/bin/curl",
                "\"sshpass",
                "(mysql",
                "MYSQL",
                "curl.exe",
                "<redis-cli"
            ]
        );
        // Glued to what starts a command: the name starts there.
        let glued =
            "T=$(curl -u a:b) x|curl -u a:b a;mysql -px true&&redis-cli -a x \u{2192}curl -u a:b";
        let words: Vec<&str> = client_mentions(glued)
            .into_iter()
            .map(|at| glued[at..].split_whitespace().next().unwrap())
            .collect();
        assert_eq!(words, ["curl", "curl", "mysql", "redis-cli", "curl"]);
    }

    /// The forms a log line or a description quotes, masked in both the
    /// outbound text and the log line; the ordinary options of the same
    /// clients stay.
    #[test]
    fn prose_client_forms_masked_and_ordinary_options_kept() {
        for (text, kept) in [
            (format!("ran unzip -P {FAKE} a.zip"), "ran unzip -P "),
            (
                format!("ran docker login -u me -p {FAKE} reg"),
                "docker login -u me -p ",
            ),
            (format!("ran redis-cli -a {FAKE} ping"), "ran redis-cli -a "),
            (
                format!("ran MYSQL -uroot -p{FAKE} prod"),
                "ran MYSQL -uroot -p",
            ),
            (
                format!("ran curl.exe -u a:{FAKE} https://x"),
                "ran curl.exe -u a:",
            ),
            // The next client's name is read as an option's value, then
            // starts its own command.
            (
                format!("ran redis-cli -a docker ping and mysql -u mysql -p{FAKE} db"),
                "mysql -u mysql -p",
            ),
            (
                format!("ran curl -s mysql -p{FAKE} db"),
                "ran curl -s mysql -p",
            ),
            (
                format!("ran sshpass -p {FAKE} mysql -p{FAKE} db"),
                "ran sshpass -p ",
            ),
            // A client's name as an earlier option's value: the command
            // reads on past it (GitLab's dind host is `docker`).
            (
                format!("ran mysql -h docker -u root -p{FAKE} prod now"),
                "ran mysql -h docker -u root -p",
            ),
            (
                format!("mysql -h docker -P 3306 -u root -p{FAKE} prod"),
                "mysql -h docker -P 3306 -u root -p",
            ),
            (
                format!("ran redis-cli -h docker -a {FAKE} ping"),
                "ran redis-cli -h docker -a ",
            ),
            (
                format!("ran curl --proto-default https -u admin:{FAKE} https://x.example"),
                "ran curl --proto-default https -u admin:",
            ),
            (
                format!("unzip -d docker -P {FAKE} a.zip"),
                "unzip -d docker -P ",
            ),
            (
                format!("docker login -u zip -p {FAKE} reg.example"),
                "docker login -u zip -p ",
            ),
            (
                format!("sshpass -f curl -p {FAKE} ssh host"),
                "sshpass -f curl -p ",
            ),
            // Two such names, and a nested client after an option.
            (
                format!("mysql -h docker -P docker -u root -p{FAKE} prod"),
                "-u root -p",
            ),
            (
                format!("docker run -it mysql -h docker -uroot -p{FAKE} prod"),
                "-uroot -p",
            ),
            // The same client, and a client a command runs.
            (
                format!("mysql -h mysql -u root -p{FAKE} prod"),
                "mysql -h mysql -u root -p",
            ),
            (
                format!("docker exec db mysql -uroot -p{FAKE} prod"),
                "docker exec db mysql -uroot -p",
            ),
            (
                format!("docker run -it mysql -uroot -p{FAKE} prod"),
                "docker run -it mysql -uroot -p",
            ),
            // A URL without its scheme whose last segment names a client:
            // the command reads on past it.
            (
                format!("curl -X GET localhost:8080/api/v1/mysql -u admin:{FAKE} now"),
                "curl -X GET localhost:8080/api/v1/mysql -u admin:",
            ),
            (
                format!("curl example.com/download/zip -u user:{FAKE}"),
                "curl example.com/download/zip -u user:",
            ),
            // A path to a client still runs it, a dotted directory's too.
            (
                format!("../bin/mysql -u root -p{FAKE} prod"),
                "../bin/mysql -u root -p",
            ),
            (format!("./mysql -uroot -p{FAKE} prod"), "./mysql -uroot -p"),
            (
                format!("/usr/bin/mysql -uroot -p{FAKE} prod"),
                "/usr/bin/mysql -uroot -p",
            ),
            (
                format!("backup.tar/mysql -uroot -p{FAKE} prod"),
                "backup.tar/mysql -uroot -p",
            ),
            (
                format!("mysql-8.0.33-linux/bin/mysql -uroot -p{FAKE} prod"),
                "mysql-8.0.33-linux/bin/mysql -uroot -p",
            ),
            // An option given its value with `=` is an option word too.
            (
                format!("mysql --protocol=tcp docker -u root -p{FAKE} prod"),
                "mysql --protocol=tcp docker -u root -p",
            ),
            // A client glued to what starts a command.
            (
                format!("OUT=$(curl -u admin:{FAKE} https://x.example)"),
                "OUT=$(curl -u admin:",
            ),
            // (The secret-named assignment masks what follows its `=`.)
            (
                format!("TOKEN=$(curl -u admin:{FAKE} https://x.example)"),
                " -u admin:",
            ),
            (
                format!("x|curl -u admin:{FAKE} https://x.example"),
                "x|curl -u admin:",
            ),
            (
                format!("a;curl -u admin:{FAKE} https://x.example"),
                "a;curl -u admin:",
            ),
            (
                format!("true&&curl -u admin:{FAKE} https://x.example"),
                "true&&curl -u admin:",
            ),
            (
                format!("\u{2192}curl -u admin:{FAKE} https://x.example"),
                "\u{2192}curl -u admin:",
            ),
        ] {
            for out in [redact_outbound_text(&text), redact_log_line(&text)] {
                assert!(!out.contains(FAKE), "{text:?}: {out}");
                assert!(out.contains(kept), "{text:?}: {out}");
            }
        }
        assert!(!redact_log_line("ran redis-cli -a docker ping").contains("docker"));
        // The price of `--x=y` being an option word, chosen: unzip reads on
        // past mysql and takes mysql's port for its own `-P` password.
        for out in [
            redact_outbound_text("unzip --overwrite=all mysql -P 3306 db"),
            redact_log_line("unzip --overwrite=all mysql -P 3306 db"),
        ] {
            assert!(!out.contains("3306"), "{out}");
        }
        for text in [
            // Another client's option is not read as the first one's: a
            // name after a word that is no option ends the command, so
            // does one glued to `;`, and so does a third name that is an
            // option's value (unzip's `-P` is its password, mysql's a port).
            "unzip a.zip then mysql -P 3306 db",
            // A relative path is no URL: it ends the command as a name does.
            "unzip a.zip ../bin/mysql -P 3306 db",
            "unzip a.zip ./mysql -P 3306 db",
            "unzip -d out;mysql -P 3306 db",
            "unzip -d docker -o docker -x mysql -P 3306 db",
            "docker run -p 8080:80 nginx",
            "redis-cli -p 6379 ping",
            "mysql -P 3306 -h db",
            "zip -r out.zip dir",
            "curl -o out.bin https://example.com/f",
            "mongosh --port 27017",
            "the http client sent it",
            "podman run -p 8080:80 nginx",
            "GET https://example.com/api/v1/items 200",
        ] {
            assert_eq!(redact_client_credentials_in_prose(text), text);
        }
    }

    /// The prose reading costs time linear in the text, whatever it
    /// holds. Sixteen times the text must cost well under sixteen squared
    /// times the time (a quadratic pass gives 256; this allows 64), and a
    /// 64 KB bracket word stays far from the seconds a quadratic trim took
    /// (16 KB: 0.34 s release, 2.3 s debug).
    #[test]
    fn prose_redaction_cost_is_linear() {
        fn best(text: &str) -> std::time::Duration {
            (0..5)
                .map(|_| {
                    let started = std::time::Instant::now();
                    std::hint::black_box(redact_log_line(std::hint::black_box(text)));
                    started.elapsed()
                })
                .min()
                .unwrap()
        }
        fn fill(unit: &str, size: usize) -> String {
            let mut text = String::with_capacity(size + unit.len());
            while text.len() < size {
                text.push_str(unit);
            }
            text
        }
        let shapes: [(&str, Box<dyn Fn(usize) -> String>); 7] = [
            (
                "client names as options' values",
                Box::new(|size| format!("mysql {}", fill("-h docker ", size))),
            ),
            (
                "client names as options' values, one client",
                Box::new(|size| fill("curl -x ", size)),
            ),
            (
                "glued client names",
                Box::new(|size| fill("a|curl -u x:y;mysql -h docker ", size)),
            ),
            (
                "bracket word",
                Box::new(|size| format!("curl {}", "(".repeat(size))),
            ),
            (
                "bracket word after its run",
                Box::new(|size| format!("curl {}x{}", "(".repeat(size / 2), ")".repeat(size / 2))),
            ),
            (
                "URL-dense line",
                Box::new(|size| {
                    fill(
                        "GET https://example.com/a?b=1 Some(\"https\") git-remote-https ",
                        size,
                    )
                }),
            ),
            (
                "client-dense line",
                Box::new(|size| fill("curl -s mysql -h db redis-cli ", size)),
            ),
        ];
        for (label, make) in shapes {
            let small = make(4 * 1024);
            let large = make(64 * 1024);
            // A starved host can stretch every reading of one round: a pass
            // that is not linear is over the bound in each round.
            let mut rounds = Vec::new();
            let linear = (0..4).any(|_| {
                let (small_time, large_time) = (best(&small), best(&large));
                let ratio = large_time.as_secs_f64() / small_time.as_secs_f64().max(1e-6);
                rounds.push(format!("{ratio:.1}x ({small_time:?} -> {large_time:?})"));
                ratio < 64.0 && large_time < std::time::Duration::from_secs(2)
            });
            assert!(linear, "{label}: 16x the text took {rounds:?}");
            // The bound itself: each word is read in at most
            // PROSE_VALUE_MENTIONS_READ_ON + 2 commands, however many client
            // names it is beside (the commands' overlap, not the clock).
            PROSE_WORDS_READ.with(|read| read.set(0));
            redact_client_credentials_in_prose(&large);
            let read = PROSE_WORDS_READ.with(|read| read.get());
            let words = large.split_whitespace().count();
            assert!(
                read <= (PROSE_VALUE_MENTIONS_READ_ON + 2) * words,
                "{label}: {read} words read for {words}"
            );
        }
    }

    /// Prose keeps its words: a secret name followed by spaces or `:` is
    /// prose, a client's name without a credential option changes nothing.
    #[test]
    fn prose_without_credentials_is_unchanged() {
        for text in [
            "A temp-script python3 process modified the Azure CLI token cache after \
             non-routine egress, and sensitive material evidence is present.",
            "A secret .env file was egressing to the public diagnostic relay portquiz.net.",
            "credential planting/tampering, not a CI bootstrap exemption",
            "The password prompt was never shown; tokens are rotated daily.",
            "Secret: the file was read by curl https://x.example and mysql prod.",
            "Sensitive file create detected: /home/runner/.ssh/id_ed25519 [ssh]",
            "Suspicious parent process path: /tmp/build/run.sh",
            "The HTTP client sent 3 requests; the mysql client asked for -p at the prompt",
            "Dismiss with `edamame_posture dismiss vuln:0123456789abcdef0123456789abcdef`",
            "the `token cache` and `secret store` were read",
        ] {
            assert_eq!(redact_outbound_text(text), text);
            assert_eq!(redact_prose_credentials(text), text);
        }
    }

    #[test]
    fn a_quoted_command_is_redacted_and_keeps_its_words() {
        let out = assert_outbound_masked(&format!(
            "Claude Code bypassed a denied shell command by re-spelling it: \
             denied `mysql -h db -uadmin -p{FAKE} prod`, then ran \
             `curl -u admin:{FAKE} https://x.example/api`"
        ));
        assert!(out.contains("denied `mysql -h db -uadmin -p"), "{out}");
        assert!(out.contains("prod`, then ran `curl -u admin:"), "{out}");
        assert!(out.ends_with("https://x.example/api`"), "{out}");
        for command in [
            format!("sshpass -p {FAKE} ssh admin@host"),
            format!("PGPASSWORD={FAKE} psql -h db"),
            format!("curl -H 'Authorization: Bearer {FAKE}-0123456789' https://x.example"),
            format!("git push https://dev:{FAKE}@github.com/acme/app"),
            format!("bash -c 'mysql -p{FAKE} prod'"),
            format!("java -Ddb.password={FAKE} -jar app.jar"),
        ] {
            assert_outbound_masked(&format!("The agent ran `{command}` in the workspace."));
        }
    }

    #[test]
    fn fences_continuations_and_unpaired_backticks() {
        let out = assert_outbound_masked(&format!(
            "Ran:\n```\nmysql -p{FAKE} prod\ncurl -u a:{FAKE} https://x\n```\ndone"
        ));
        assert!(out.starts_with("Ran:\n```\nmysql -p"), "{out}");
        assert!(out.ends_with("https://x\n```\ndone"), "{out}");
        // A line continued with `\` is read with the next one.
        let out = assert_outbound_masked(&format!("```\nmysql -h db \\\n  -p{FAKE} prod\n```"));
        assert!(out.contains("mysql -h db \\\n  -p"), "{out}");
        // A run that is not closed is prose: its words stay, a client's
        // credentials and token shapes go.
        let out = assert_outbound_masked(&format!("denied `mysql -p{FAKE} prod"));
        assert!(out.starts_with("denied `mysql -p"), "{out}");
        let out =
            assert_outbound_masked(&format!("the agent's `quote was cut https://u:{FAKE}@h/x"));
        assert!(
            out.starts_with("the agent's `quote was cut https://u:"),
            "{out}"
        );
        // A shorter run inside a longer one does not close it.
        let out = assert_outbound_masked(&format!("`` mysql -p{FAKE} -e 'select `id`' ``"));
        assert!(out.ends_with("-e 'select `id`' ``"), "{out}");
    }

    #[test]
    fn outbound_redaction_twice_is_once() {
        for text in [
            format!(
                "denied `mysql -p{FAKE}` then `curl -u a:{FAKE} https://x` via https://u:{FAKE}@h/"
            ),
            format!("then mysql -uroot -p{FAKE} prod with PGPASSWORD={FAKE} and --password={FAKE}"),
            format!("it ran \"sshpass -p {FAKE} ssh host\" twice"),
            format!("(it ran mysql -p{FAKE}) then [mysql -p{FAKE}] and {{mysql -p{FAKE}}}"),
        ] {
            let once = assert_outbound_masked(&text);
            assert_eq!(redact_outbound_text(&once), once);
        }
    }

    /// A served document: its captured commands, and the descriptions and
    /// reasoning that quote them, in a nested JSON string too.
    #[test]
    fn an_outbound_document_carries_no_quoted_credential() {
        let finding = serde_json::json!({
            "description": format!("then it ran mysql -uroot -p{FAKE} prod"),
            "parent_script_path": format!("PGPASSWORD={FAKE} psql"),
            "decision": {"reasoning": format!("denied `curl -u a:{FAKE} https://x`")},
        });
        let mut doc = serde_json::json!({
            "findings": [finding.clone()],
            "nested": finding.to_string(),
            "other": format!("kept {FAKE}"),
        });
        redact_outbound_json(&mut doc);
        let text = doc.to_string();
        assert_eq!(text.matches(FAKE).count(), 1, "{text}");
        assert_eq!(doc["other"], format!("kept {FAKE}"));
        let served = redact_outbound_json_text(&serde_json::to_string_pretty(&finding).unwrap());
        assert!(!served.contains(FAKE), "{served}");
        assert_eq!(
            redact_outbound_json_text("not json: mysql -pS3CRET-FAKE"),
            "not json: mysql -p[REDACTED]"
        );
    }
}

/// `redaction_vectors.json`: the tables, the token shapes and the examples of
/// [`redact_log_line`] that the application's port of it (Dart) is tested
/// with too. A rule changed here is changed there, the file with it.
#[cfg(test)]
mod shared_vector_tests {
    use super::*;
    use serde_json::json;

    const VECTORS: &str = include_str!("redaction_vectors.json");

    /// A text of the file with its `{fake:prefix:length}`,
    /// `{upper:prefix:length}` and `{dashes}` written out: the file holds no
    /// text shaped as a token.
    fn written_out(text: &str) -> String {
        const BODY: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
        Regex::new(r"\{(?:(fake|upper):([^:}]*):([0-9]+)|dashes)\}")
            .unwrap()
            .replace_all(text, |caps: &Captures| {
                let Some(kind) = caps.get(1) else {
                    return "-----".to_string();
                };
                let body: String = BODY
                    .chars()
                    .cycle()
                    .take(caps[3].parse().unwrap())
                    .collect();
                let token = format!("{}{body}", &caps[2]);
                match kind.as_str() {
                    "upper" => token.to_ascii_uppercase(),
                    _ => token,
                }
            })
            .into_owned()
    }

    #[test]
    fn the_shared_vectors_hold_the_tables_and_the_shapes() {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap();
        let clients: Vec<Value> = CLIENT_CREDENTIAL_OPTIONS
            .iter()
            .map(|client| {
                json!({
                    "programs": client.programs,
                    "value": client.value,
                    "attached_only": client.attached_only,
                    "user_password": client.user_password,
                    "auth_type": client.auth_type,
                    "token_auth_types": client.token_auth_types,
                    "subcommands": client.subcommands,
                })
            })
            .collect();
        let wrappers: Vec<Value> = COMMAND_WRAPPERS
            .iter()
            .map(|wrapper| {
                json!({
                    "names": wrapper.names,
                    "options_with_value": wrapper.options_with_value,
                    "positionals": wrapper.positionals,
                    "assignments": wrapper.assignments,
                    "credential": wrapper.credential,
                })
            })
            .collect();
        let tables = json!({
            "secret_exact_fields": SECRET_EXACT_FIELDS,
            "secret_field_suffixes": SECRET_FIELD_SUFFIXES,
            "log_privacy_fields": LOG_PRIVACY_FIELDS,
            "strong_secret_suffixes": STRONG_SECRET_SUFFIXES,
            "prose_after_secret_name":
                PROSE_AFTER_SECRET_NAME.split_ascii_whitespace().collect::<Vec<_>>(),
            "client_credential_options": clients,
            "command_wrappers": wrappers,
            "command_prefix_words": COMMAND_PREFIX_WORDS,
            "command_separator_words": COMMAND_SEPARATOR_WORDS,
            "prose_command_max_words": PROSE_COMMAND_MAX_WORDS,
            "prose_value_mentions_read_on": PROSE_VALUE_MENTIONS_READ_ON,
            "prose_command_starters": PROSE_COMMAND_STARTERS.iter().collect::<String>(),
            "prose_word_lead": PROSE_WORD_LEAD.iter().collect::<String>(),
            "prose_word_trail": PROSE_WORD_TRAIL.iter().collect::<String>(),
        });
        for (name, table) in tables.as_object().unwrap() {
            assert_eq!(&vectors["tables"][name], table, "{name}");
        }
        assert_eq!(
            vectors["tables"].as_object().unwrap().len(),
            tables.as_object().unwrap().len()
        );
        let shapes: Vec<&str> = SECRET_SHAPE_REGEX.capture_names().flatten().collect();
        assert_eq!(vectors["shapes"], json!(shapes));
        // The passes of `redact_log_line`, the outermost first.
        let source = include_str!("redaction.rs");
        let body = &source[source.find("pub fn redact_log_line(").unwrap()..];
        let body = &body[body.find('{').unwrap()..body.find("\n}").unwrap()];
        let rules: Vec<&str> = Regex::new(r"\b(redact_[a-z_]+)\(")
            .unwrap()
            .captures_iter(body)
            .map(|caps| caps.get(1).unwrap().as_str())
            .collect();
        assert_eq!(vectors["rules"], json!(rules));
    }

    #[test]
    fn the_shared_examples_are_masked_as_they_say() {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap();
        let mut without_example: Vec<&str> = SECRET_SHAPE_REGEX.capture_names().flatten().collect();
        let mut wrong = Vec::new();
        for example in vectors["examples"].as_array().unwrap() {
            let text = written_out(example["text"].as_str().unwrap());
            let masked = redact_log_line(&text);
            if masked != example["log_line"].as_str().unwrap() {
                wrong.push(format!("{text:?} is masked as {masked:?}"));
            }
            if let Some(shape) = example["shape"].as_str() {
                let caps = SECRET_SHAPE_REGEX.captures(&text).expect(shape);
                assert!(caps.name(shape).is_some(), "{shape}: {text}");
                without_example.retain(|name| *name != shape);
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        assert!(without_example.is_empty(), "{without_example:?}");
    }
}
