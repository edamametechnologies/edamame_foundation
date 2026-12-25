#!/usr/bin/env bash
# A secret does not go on a command line. This file checks a repository for
# that, offline, in two parts.
#
# 1. The steps that give a job its git token: a step that configures git for
#    a private repository ("Configure git ... private ...", or any step that
#    writes the github.com credential helper), in two shapes:
#      self-hosted  the token in a file under $RUNNER_TEMP, read by a
#                   credential helper in a git config file there
#                   (GIT_CONFIG_GLOBAL); "Remove the git credentials" closes
#                   the job;
#      hosted       the same helper in the account's global config, no
#                   cleanup.
#    Each distinct body found in the workflows is run as GitHub runs a step
#    (bash --noprofile --norc -eo pipefail; a hosted body under the shells
#    its steps run it with: the step's shell:, the job's or the workflow's
#    defaults, else the runner's default: bash, pwsh on Windows (a
#    `runs-on` naming Windows; a matrix that names it: both), and in a
#    container job bash and sh -e; sh for alpine.sh; pwsh as GitHub runs it,
#    reported UNTESTED where no pwsh is installed (a failure on a GitHub
#    runner, GITHUB_ACTIONS=true), never run as bash; the self-hosted,
#    cleanup and fetch steps must run under bash), in a temporary HOME. The
#    harness gives a made-up token to every variable whose name ends in
#    TOKEN that the body reads. The states of the account's ~/.gitconfig:
#      none          no ~/.gitconfig;
#      plain         settings, an identity and a credential helper of its own;
#      rewrite       (self-hosted) github.com URLs rewritten, for fetches and
#                    pushes, to carry a credential, between other sections;
#      rewrite-crlf  the same with CRLF line ends;
#      rewrite-link  the same, ~/.gitconfig a relative link to the file;
#      rewrite-0444, rewrite-0400
#                    the same, ~/.gitconfig read-only.
#    In every state, after the setup: no github.com URL is rewritten to carry
#    a credential, for a fetch or for a push; `git credential fill` for
#    github.com answers the job's token, and for another host nothing; no
#    other helper is asked or, on approve, told; no config file and no
#    GITHUB_ENV line holds the token; one file under RUNNER_TEMP holds it,
#    owner-only. A self-hosted job's identity is the one its setup sets, the
#    same in every setup step of the repository. The self-hosted cleanup must
#    exit 0, leave nothing under RUNNER_TEMP and, in the rewrite states,
#    remove that rewrite from ~/.gitconfig and nothing else, the file keeping
#    its mode and a link staying a link. Six cleanups at once on one
#    ~/.gitconfig, ten times: none may fail, leave a temporary file, lose a
#    section or change the file's mode. A cleanup whose copy cannot be
#    written (here the file size limit, in the middle of the file) must fail,
#    leave ~/.gitconfig as it was and no temporary file, and print only a
#    fixed ::error:: line and the shell's write error.
#
#    The self-hosted runs use the bash on PATH, as GitHub's `shell: bash`
#    does; where /bin/bash is bash 3 (macOS) and not that one, they run a
#    second time under it.
#
#    A step that fetches the dependencies ("Fetch the dependencies ...", or
#    any step whose `cargo fetch` reads a token) gives git the token through a
#    credential helper in the step's environment (GIT_CONFIG_COUNT), after an
#    empty one that drops every helper configured before. It runs with a fake
#    cargo that does what `cargo fetch` does with git: `git credential fill`
#    for github.com, then `git credential approve` with the answer. A
#    recording helper sits in the global config and, where the test can
#    replace it, in the system config (GIT_CONFIG_SYSTEM; Apple's git reads
#    one more file of its own: there the system level stays off). git must
#    get the job's token from the step's helper, with no URL rewrite; no
#    recording helper may be asked or told anything; the token must be on no
#    command line, in no file under the step's HOME, temp and XDG directories
#    and in none of its output; cargo must fetch with git
#    (CARGO_NET_GIT_FETCH_WITH_CLI=true), `cargo fetch --locked`; and a
#    failing cargo must fail the step.
#
# 2. The lint. No workflow, composite action, workflow template, Makefile or
#    script (under .github, tools, scripts, docker, ci, macos, windows, linux,
#    ios and android, at the top of the repository, and those a workflow or
#    one of these names, two levels deep; in a git checkout only the files git
#    does not ignore) may put a secret on a command line. The shapes it knows
#    are its classes, listed below. It reads lines: a guard against known
#    shapes, not a proof.
#
#    A line the repository keeps goes into ci/credential_lint_exceptions.txt,
#    beside this file, with its reason; an entry whose line is gone fails:
#
#      <path in the repository> [<class>]: <reason>
#          <the whole line as the file has it, its indentation left out>
#          <another line of the same file and class>
#
#    A line of a test fixture may opt out with the comment
#    `credential-lint: allow` (or `url-credential-lint: allow`) and a reason.
#
# Every repository that runs this holds the same file, byte for byte, with
# its own exceptions.
#
# Usage: ci/test_git_credentials_steps.sh [repo dir or workflow file]...
#        (default: this repository)
#        ci/test_git_credentials_steps.sh --self-test   (the lint's own cases)
# Needs bash, git and python3 (standard library only). Exit 1 on a failure.
set -uo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"

# --- the lint ----------------------------------------------------------------
# read, not $(cat <<'PY' ...): bash 3.2 (macOS's /bin/bash) scans a here-document
# inside $( ) for quotes and stops at the lint's backticks.
IFS= read -r -d '' lint_py <<'PY' || true
import os, re, subprocess, sys

# A secret does not go on a command line. Each class is a shape that puts one
# there.
#
# url          a credential inside a URL: a userinfo carrying an expansion
#              (`$X`, `${X}`, `${{ ... }}`, `$(...)`) or a user:password pair
#              (an insteadOf carrying one too). A bare `user@host`
#              (ssh://git@...) is no credential.
# header       `-H` / `--header` with Authorization, PRIVATE-TOKEN,
#              X-NuGet-ApiKey (and the like) or a secret expression, or a
#              header that is wholly an expansion whose name says it holds a
#              credential (`-H "$AUTH_HEADER"`; `-H "$ACCEPT_HEADER"` is not
#              read as one); a header read from a file or stdin (`-H @-`,
#              `-H @<(echo ...)`: echo is the shell's own) is fine.
# option       a secret-valued option given an expansion: --passphrase,
#              --password, --pin, --api-key, --token, --auth-token,
#              --access-token, --client-secret, --oauth2-bearer, --pat,
#              AzureSignTool's -kva / -kvs, `security ... -p / -P`,
#              `choco|nuget push -k`, `docker login -p`, `gh secret set
#              --body`, `-p` of vsce, ovsx, twine, az, sshpass and altool,
#              `signtool /p`, `ssh-keygen -N / -P`, openssl's `-k` / `-K`,
#              mysql's `-p<password>`, `unzip|zip -P`, 7-Zip's
#              `-p<password>` (these by the program that is the command word,
#              in its own command: `pip install twine && mkdir -p` is not one),
#              `-password` but for openssl's `file:` / `env:` / `fd:`,
#              `npm|pnpm|yarn config set ..._authToken` and `npm ...
#              --//host/:_authToken=`, `-u user:$TOKEN`, a secret as `name=`
#              value of `gh api -f/-F`, `kubectl --from-literal`, `terraform
#              -var`, `docker build --build-arg`, a `-D` / `-P` property
#              (maven, gradle, a JVM, cmake) whose name ends in pass,
#              password, passphrase, token, secret or api key, `aws
#              configure set`, `vault login`, `bundle config`, a
#              git `credential.helper` that expands a secret, any
#              `--<...>-password` / `-passwd` / `-passphrase` (wget's
#              `--http-password`), redis-cli's `-a` / `--pass`, `cargo login
#              <token>`, `snyk auth <token>`, `poetry config pypi-token.<repo>`
#              / `http-basic.<repo>`, an msbuild or dotnet `/p:` / `-p:`
#              property whose name ends like a secret's; and any
#              `--<...>-token` / `--<...>secret<...>` given a secret expression
#              (not `--<...>-file` / `-path`: a name of where to read it).
#              A program's secret option is added when a script uses one.
# env          a secret in an environment assignment that is a command's
#              argument: `env NAME=$SECRET cmd`, `sudo NAME=$SECRET cmd`,
#              `docker|podman run -e NAME=$SECRET` (export it, and give
#              `docker -e NAME` the name alone).
# extraheader  git's http.extraheader given an expansion (`-c
#              http.extraheader=...`, `git config http...extraheader ...`).
# query        a token in a query string (`?token=`, `&access_token=`,
#              `?key=`) built from a secret expression.
# data         a secret expression in a curl request body or form field
#              (`-d`, `--data*`, `-F`, `--form*`); `-d @file` and `@-` are fine.
# define       a flutter `--dart-define=NAME=<secret expression>`, and
#              `--dart-define-from-file`.
# argument     a secret known to be one (`${{ secrets.* }}`, `${{
#              github.token }}`, or a name bound to one in the same file) as
#              any argument of a program, whatever the option: in a workflow's
#              run blocks, a script, a Makefile recipe. Not an argument of a
#              shell builtin (echo, printf, test, read, ...), a PowerShell
#              cmdlet, a .NET call or a function of the same file, nor an
#              assignment, a hashtable entry, a redirection, a here-string or
#              a here-document's body; not a secret whose name says it is an
#              identifier or a location (KEY_ID, _URL: as for names). Python
#              files are not read for it. A command ends at a control operator
#              outside quotes; a command substitution inside double quotes is
#              read as a command of its own. A name that only says it holds a
#              secret (`$X_TOKEN`) is read as one by the other classes, not
#              by this one.
#
# A secret expression: `${{ secrets.* }}` or `${{ github.token }}`, or a
# variable whose name says it holds one (TOKEN, SECRET, PASSWORD, PASSPHRASE,
# KEY, PAT, PIN, ...; not a name that ends in FILE, PATH, DIR, URL, TYPE,
# NAME, ID, HOST or PORT, which names where or what kind: TOKEN_FILE,
# TOKEN_TYPE, KEY_ID; SECRET_ID stays one) or is bound to a secret in the
# same file (`NAME: ${{ secrets.X }}`). A single-quoted value is literal to
# the shell and PowerShell, and is not read (but for `${{ }}`, which GitHub
# expands before the shell runs, and in a Makefile, where make expands it).
# Only the url class reads comments. A secret in the environment (`export X`,
# a step's `env:`, `NAME=$X cmd`) is on no command line.
EXPR = re.compile(r'\$\{\{.*?\}\}|\$\([^()]*\)')
URL = re.compile(r'://([^\s/@\'"<>`]*)@')
ALLOW = 'credential-lint: allow'  # also matches `url-credential-lint: allow`

GHA = re.compile(r'\$\{\{(.*?)\}\}')
GHA_SECRET = re.compile(r'\$\{\{\s*(?:secrets\.[A-Za-z0-9_]+|github\.token)\s*\}\}')
SECRET_NAME = re.compile(r'(?i)token|secret|passw|passphrase|api_?key|apikey|private_?key|credential'
                         r'|(?:^|_)(?:pat|pin|key)(?:_|$)')
# Where or what kind, not the secret: TOKEN_FILE, SECRET_PATH, TOKEN_TYPE, KEY_ID.
NOT_SECRET_NAME = re.compile(r'(?i)(?:^|_)(?:file|path|dir|url|uri|type|name|id|host|port)$')
SECRET_ID = re.compile(r'(?i)secret_?id$')
VARS = re.compile(r'\$env:([A-Za-z_][A-Za-z0-9_]*)|\$\{?([A-Za-z_][A-Za-z0-9_]*)'
                  r'|\$\(([A-Za-z_][A-Za-z0-9_]*)\)|%([A-Za-z_][A-Za-z0-9_]*)%|\{([A-Za-z_][A-Za-z0-9_]*)\}')
BOUND = re.compile(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["\']?\$\{\{\s*(?:secrets\.|github\.token\b)', re.M)
EXPANSION = re.compile(r'(?<!\\)\$|%[A-Za-z_][A-Za-z0-9_]*%|(?<!\\)\{[A-Za-z_]')

SENSITIVE_HEADERS = {'authorization', 'proxy-authorization', 'private-token', 'job-token',
                     'x-nuget-apikey', 'x-api-key', 'api-key', 'x-auth-token', 'cookie'}
HEADER = re.compile(r'(?<![\w-])(?:-H|--header)(?![\w-])')
OPTION = re.compile(r'(?<![\w-])(--passphrase|--password|--(?!no-)[\w-]+-pass(?:word|wd|phrase)|--pin|--api-?key|--azure-key-vault-client-secret'
                    r'|--azure-key-vault-accesstoken|-kv[as]|-(?:src|dest)?storepass|-keypass'
                    r'|--token|--auth-?token|--access-?token|--client-secret|--oauth2-bearer|--pat)(?![\w-])')
# Any other --<...>-token / --<...>secret<...>: only with a secret expression
# (`--secret id=npm,src=$HOME/.npmrc` names a file), and not --<...>-file /
# -path / -dir (where to read it).
OPTION_NAMED = re.compile(r'(?<![\w-])--[\w-]*(?:-token|secret[\w-]*)(?![\w-])')
NAMED_WHERE = re.compile(r'-(?:file|path|dir|id|name)$')
# The command word of a command: the line's (after a YAML `- run:`), or after
# ; & | ( { $( ` then do else, behind sudo, exec, xcrun, npx, python -m and a
# path. A program named in another command's arguments (`pip install twine`)
# is not one.
CMD = (r'(?:^\s*(?:-\s+)?(?:run:\s*)?|[;&|({]\s*|\$\(\s*|`\s*|\b(?:then|do|else)\s+)'
       r'(?:(?:sudo(?:\s+-\S+)*|exec|command|nohup|time|xcrun|npx|pnpx|uvx|pipx\s+run|python3?\s+-m|py\s+-m)\s+)*'
       r'["\']?(?:[\w.~:$\\{}/-]*[/\\])?')
def program(names, option, value=r''):
    """`option` of a program among `names`, in that program's own command."""
    return re.compile(CMD + r'(?:' + names + r')(?:\.exe|\.cmd)?["\']?(?=\s|$)[^;&|]*?' + option + value)
PROGRAM_P = program(r'vsce|ovsx|twine|az|sshpass|altool', r'(?<![\w-])-p(?![\w-])')
ATTACHED_P = program(r'mysql|mysqldump|mysqladmin|7z|7za|7zz', r'(?<![\w-])-p', r'(\S+)')
ZIP_P = program(r'unzip|zip', r'(?<![\w-])-P(?![\w-])')
SIGNTOOL_P = program(r'signtool', r'(?<![\w/-])[/-]p(?![\w-])')
KEYGEN_P = program(r'ssh-keygen', r'(?<![\w-])-[NP](?![\w-])')
# openssl enc's password (-k) and raw key (-K); -kfile names where to read it.
OPENSSL_K = program(r'openssl', r'(?<![\w-])-[kK](?![\w-])')
REDIS_A = program(r'redis-cli|redis-benchmark', r'(?<![\w-])(?:-a|--pass)(?![\w-])')
NPM_AUTH = re.compile(r'\b(?:npm|pnpm|yarn)\b.*?\b(?:config\s+)?set\b.*?(?:_authToken|_auth|_password|npmAuthToken)\b[=\s]+(\S+)')
NPM_OPT = re.compile(r'\b(?:npm|pnpm|yarn|npx)\b[^;&|]*?--\S*:(?:_authToken|_auth|_password)=(\S+)')
DATA = re.compile(r'(?<![\w-])(?:-d|--data(?:-raw|-binary|-urlencode|-ascii)?|-F|--form(?:-string)?)(?![\w-])')
FORM = re.compile(r'(?<![\w-])(?:-F|--form)(?![\w-])')
# openssl and apksigner: only a `pass:` value is the secret itself (env:, fd:,
# file: name where to read it). -password reads the same way, but a bare
# expansion is the password of another program's -password.
PASS_OPTION = re.compile(r'(?<![\w-])(?:-pass(?:in|out)?|--ks-pass|--key-pass)(?![\w-])')
PASSWORD_OPTION = re.compile(r'(?<![\w-])-password(?![\w-])')
# name=value arguments that carry a secret when the value is a secret
# expression or the name is a secret's and the value an expansion.
KV_OPTIONS = (re.compile(r'\bgh\s+api\b[^;&|]*?(?<![\w-])(?:-f|-F|--field|--raw-field)(?![\w-])'),
              re.compile(r'(?<![\w-])--from-literal(?![\w-])'),
              re.compile(r'(?<![\w-])-var(?![\w-])'),
              re.compile(r'(?<![\w-])--build-arg(?![\w-])'))
# A -D / -P property (maven, gradle, a JVM, cmake): a secret when its value is
# a secret expression, or its name ends like a secret's and its value expands.
PROPERTY = re.compile(r'(?<![\w-])-[DP]([A-Za-z_][\w.-]*)=')
PROPERTY_SECRET = re.compile(r'(?i)(?:pass|passwd|password|passphrase|token|secret|api_?key)$')
AWS_SET = re.compile(r'\baws\s+configure\s+set\s+([\w.]+)')
WHOLE_ARGS = (re.compile(r'\bvault\s+login\b([^;&|]*)'),
              re.compile(r'\bbundle\s+config\b([^;&|]*)'),
              re.compile(r'\bcargo\s+login\b([^;&|]*)'),
              re.compile(r'\bsnyk\s+auth\b([^;&|]*)'))
# poetry's token or basic-auth password, given after the setting's name.
POETRY = re.compile(r'\bpoetry\s+config\s+(?:--\S+\s+)*(?:pypi-token|http-basic)\.\S+([^;&|]*)')
# An msbuild / dotnet property list: /p:A=1;B=2 (or -p:, /property:).
MSBUILD_P = re.compile(r'(?<![\w/-])[/-](?:p|property):', re.I)
# A git credential helper given on the command line (`-c credential.helper=`,
# `git config credential.helper`): its value, quoted after the `=` or around
# the whole `name=value` argument.
CRED_HELPER = re.compile(r'(?<![\w.])(["\']?)credential\.(?:[^\s=]*\.)?helper(?:=|\s+)', re.I)
DOCKER_E = re.compile(r'\b(?:docker|podman|nerdctl)\b[^;&|]*?(?<![\w-])(?:-e|--env)(?![\w-])')
ENV_CMD = re.compile(CMD + r'(?:env|sudo)(?:\s+-[\w-]+)*((?:\s+[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|\'[^\']*\'|\S+))+)')
ASSIGN = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|\S+)')
SECURITY = (re.compile(r'\bsecurity\s+[\w-]+\b.*?(?<![\w-])-[pPw](?![\w-])'),
            re.compile(r'\bsecurity\s+set-key-partition-list\b.*?(?<![\w-])-k(?![\w-])'))
PUSH_KEY = re.compile(r'\b(?:choco|nuget)(?:\.exe)?\b.*\bpush\b.*?(?<![\w-])(?:-k|--key|-ApiKey)(?![\w-])')
DOCKER = re.compile(r'\bdocker\s+login\b.*?(?<![\w-])-p(?![\w-])')
GH_SECRET_BODY = re.compile(r'\bgh\s+secret\s+set\b[^;&|]*?(?<![\w-])(?:-b|--body)(?![\w-])')
USERPASS = re.compile(r'(?<![\w-])(?:-u|--user)(?:=|[\'"]?\s*,?\s*)[\'"]?[\w.@${}-]*:\$')
EXTRAHEADER = re.compile(r'(?i)\bhttp\.(?:\S*\.)?extraheader\b')
QUERY = re.compile(r'[?&](?:access_token|private_token|token|api_?key|apikey|key)=([^\s&\'"]+)')
DEFINE = re.compile(r'--dart-define(?:=|\s+)([A-Za-z_][A-Za-z0-9_]*)=(\S+)')
DEFINE_FILE = re.compile(r'--dart-define-from-file\b')  # credential-lint: allow (the lint's own pattern)

MESSAGE = {
    'url': 'a credential inside a URL (use a credential helper, or a header from a file or stdin)',
    'header': 'a credential in a header on the command line (read the header from a file or stdin: -H @-, curl --config -)',
    'option': 'a secret as an option value (read it from a file, stdin or the environment)',
    'extraheader': 'a credential in http.extraheader on the command line (write it into a git config file)',
    'query': 'a secret in a URL query string',
    'data': 'a secret in a request body on the command line (curl -d @file, or @- from stdin)',
    'env': 'a secret in an environment assignment on a command line (export it; docker -e NAME takes the name alone)',
    'define': 'a secret as a flutter build define',
    'argument': 'a secret as an argument of a program (pass it in the environment or on stdin)',
}

def secret_name(name):
    if SECRET_ID.search(name):
        return True
    return bool(SECRET_NAME.search(name)) and not NOT_SECRET_NAME.search(name)

def is_secret(text, bound):
    if GHA_SECRET.search(text):
        return True
    for m in VARS.finditer(text):
        name = next(g for g in m.groups() if g)
        if name in bound or secret_name(name):
            return True
    return False

def value_quoted(line, end):
    """The option's value: the quoted string or the word after `end` (an
    option ends at `=`, at blanks, or at its own closing quote and blanks or a
    comma: a shell array, a PowerShell or Python argument list), and whether
    it is single-quoted (not a Python f-string)."""
    rest = line[end:]
    m = re.match(r'(?:=|[\'"]\s*,\s*|[\'"]\s+|\s+)?((?:f(?=[\'"]))?)([\'"]?)', rest)
    q = m.group(2)
    rest = rest[m.end():]
    if q:
        i = rest.find(q)
        # no closing quote: the quote closed the string the option was in
        return (rest[:i] if i >= 0 else ''), q == "'" and not m.group(1)
    return re.match(r'[^\s,;)\]]*', rest).group(0), False

def value_after(line, end):
    return value_quoted(line, end)[0]

def literal(v, single, make):
    """A single-quoted value is not expanded by the shell (nor PowerShell),
    but GitHub expands ${{ }} first, and make expands $(X) / ${X} in a recipe."""
    return single and not make and '${{' not in v

def expanded(line, end, make):
    """The value, or '' where the shell passes it literally."""
    v, single = value_quoted(line, end)
    return '' if literal(v, single, make) else v

def word_value(w, make):
    """A word's value as the shell passes it ('' if single-quoted)."""
    if len(w) >= 2 and w[0] == w[-1] == "'":
        return '' if literal(w[1:-1], True, make) else w[1:-1]
    return w.strip('"')

def kv_secret(k, v, bound):
    return is_secret(v, bound) or (secret_name(k) and bool(EXPANSION.search(v)))

def classify(line, bound, make=False):
    """The classes a line falls in (the url class first). `make`: a Makefile
    line, where quotes do not stop make's own expansion."""
    out = []
    flat = EXPR.sub('$EXPR', line)
    for m in URL.finditer(flat):
        if '$' in m.group(1) or ':' in m.group(1):
            out.append('url')
            break
    if line.lstrip().startswith(('#', '//', 'REM ', '::')):
        return out  # a comment: only the url class
    # `${{ secrets.X }}` without its blanks, so that it reads as one word.
    line = GHA.sub(lambda m: '${{' + re.sub(r'\s+', '', m.group(1)) + '}}', line)
    for m in HEADER.finditer(line):
        text = value_after(line, m.end())
        if text.startswith('@'):
            continue
        name = text.split(':', 1)[0].strip().lower() if ':' in text else ''
        shown = expanded(line, m.end(), make)
        # a header that is wholly an expansion: its name cannot be read, the
        # variable's can (AUTH_HEADER, not ACCEPT_HEADER)
        whole = re.fullmatch(r'\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?|\$env:([A-Za-z_][A-Za-z0-9_]*)', shown.strip())
        whole = whole and re.search(r'(?i)auth|bearer|cookie|cred|token|secret|passw|key',
                                    whole.group(1) or whole.group(2))
        if name in SENSITIVE_HEADERS or is_secret(shown, bound) or whole:
            out.append('header')
            break
    hit = False
    for m in OPTION.finditer(line):
        if EXPANSION.search(expanded(line, m.end(), make)):
            hit = True
            break
    for m in OPTION_NAMED.finditer(line):
        if not NAMED_WHERE.search(m.group(0)) and is_secret(expanded(line, m.end(), make), bound):
            hit = True
    for rx in (PROGRAM_P, ZIP_P, SIGNTOOL_P, KEYGEN_P, OPENSSL_K, REDIS_A):
        m = rx.search(line)
        if m and EXPANSION.search(expanded(line, m.end(), make)):
            hit = True
    for rx in (ATTACHED_P, NPM_AUTH, NPM_OPT):
        m = rx.search(line)
        if m and EXPANSION.search(word_value(m.group(1), make)):
            hit = True
    for m in PASS_OPTION.finditer(line):
        v = expanded(line, m.end(), make)
        if v.startswith('pass:') and EXPANSION.search(v):
            hit = True
    for m in PASSWORD_OPTION.finditer(line):
        v = expanded(line, m.end(), make)
        if not v.startswith(('file:', 'env:', 'fd:', 'stdin')) and EXPANSION.search(v):
            hit = True
    for rx in SECURITY + (PUSH_KEY, DOCKER, GH_SECRET_BODY):
        m = rx.search(line)
        if m and EXPANSION.search(expanded(line, m.end(), make)):
            hit = True
    for rx in KV_OPTIONS:
        for m in rx.finditer(line):
            k, eq, val = expanded(line, m.end(), make).partition('=')
            if eq and not val.startswith(('@', '<')) and kv_secret(k, val, bound):
                hit = True
    for m in PROPERTY.finditer(line):
        v = expanded(line, m.end(), make)
        if is_secret(v, bound) or (PROPERTY_SECRET.search(m.group(1)) and EXPANSION.search(v)):
            hit = True
    m = AWS_SET.search(line)
    if m and kv_secret(m.group(1), expanded(line, m.end(), make), bound):
        hit = True
    for rx in WHOLE_ARGS:
        m = rx.search(line)
        if m and is_secret(m.group(1) if make else re.sub(r"'[^']*'", "''", m.group(1)), bound):
            hit = True
    m = POETRY.search(line)
    if m and EXPANSION.search(m.group(1) if make else re.sub(r"'[^']*'", "''", m.group(1))):
        hit = True
    for m in MSBUILD_P.finditer(line):
        w = re.match(r'''(?:"[^"]*"|'[^']*'|[^\s"'])*''', line[m.end():]).group(0)
        if not make:
            w = re.sub(r"'[^']*'", lambda q: q.group(0) if '${{' in q.group(0) else "''", w)
        for kv in w.split(';'):
            k, eq, v = kv.strip('"\'').partition('=')
            if eq and (is_secret(v, bound) or (PROPERTY_SECRET.search(k) and EXPANSION.search(v))):
                hit = True
    for m in CRED_HELPER.finditer(line):
        q = m.group(1)
        if q:
            rest = line[m.end():]
            i = rest.find(q)
            v, single = (rest[:i] if i >= 0 else rest), q == "'"
        else:
            v, single = value_quoted(line, m.end())
        if not literal(v, single, make) and is_secret(v, bound):
            hit = True
    if USERPASS.search(line):
        hit = True
    if hit:
        out.append('option')
    env_hit = False
    for m in DOCKER_E.finditer(line):
        k, eq, val = expanded(line, m.end(), make).partition('=')
        if eq and kv_secret(k, val, bound):
            env_hit = True
    m = ENV_CMD.search(line)
    if m:
        for a in ASSIGN.finditer(m.group(1)):
            if is_secret(word_value(a.group(2), make), bound):
                env_hit = True
    if env_hit:
        out.append('env')
    m = EXTRAHEADER.search(line)
    if m and '$' in line[m.end():]:
        out.append('extraheader')
    for m in QUERY.finditer(line):
        if is_secret(m.group(1), bound):
            out.append('query')
            break
    if re.search(r'\bcurl(?:\.exe)?\b', line):
        for m in DATA.finditer(line):
            v = expanded(line, m.end(), make)
            if v.startswith('@'):
                continue
            if FORM.fullmatch(m.group(0)) and re.match(r'[^=]*=[@<]', v):
                continue  # -F name=@file / name=<file: the file's content
            if is_secret(v, bound):
                out.append('data')
                break
    if DEFINE_FILE.search(line):
        out.append('define')
    else:
        for m in DEFINE.finditer(line):
            if is_secret(m.group(2), bound) or (SECRET_NAME.search(m.group(1)) and EXPANSION.search(m.group(2))):
                out.append('define')
                break
    return out

# The argument class: a shell's simple commands, split at its control
# operators outside quotes, and the words of each.
ARG_SPLIT = re.compile(r'\|\||&&|;;|[;|&(){}`]|\$\(|\b(?:then|do|else|elif|if|while|until)\b|!')
ARG_WORD = re.compile(r'''(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|[^\s"'])+''')
ARG_ASSIGN = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*(?:\[[^]]*\])?\+?=')
ARG_REDIRECT = re.compile(r'^\d*(?:<<<|<<-?|>>|>\||>&|<&|&>>?|>|<)')
ARG_WRAPPERS = {'sudo', 'exec', 'nohup', 'time', 'xcrun', 'npx', 'command', '&', 'call', 'nice', 'timeout'}
ARG_BUILTINS = set('''echo printf test [ [[ export local declare typeset readonly set unset read case esac
for select in function fi done return exit shift eval cd pushd popd source . : true false let wait trap
mapfile readarray getopts shopt alias unalias type hash builtin'''.split())
# ${{ ... }}, ${...}, a PowerShell hashtable @{...}, a call's argument list
# (Method(...), right after a name) and xargs's {}: held aside while the line
# is split (their braces, parentheses and bars are not operators).
ARG_HELD = re.compile(r'\$\{\{.*?\}\}|\$\{[^{}]*\}|@\{[^{}]*\}|(?<=[\w\]])\([^()]*\)|\{\}')
CMDLET = re.compile(r'^[A-Za-z]+-[A-Za-z]+$')
FUNCTION = re.compile(r'^\s*(?:function\s+([A-Za-z_][\w:-]*)|([A-Za-z_][\w:-]*)\s*\(\s*\))', re.M)
HEREDOC = re.compile(r'''<<-?\s*(["']?)([A-Za-z_]\w*)\1''')

def shell_lines(text, kind):
    """(line number, logical line) of what a shell or PowerShell runs: a
    workflow's run blocks (kind 'yaml'), a Makefile's recipe lines ('make'),
    a script's lines ('script'); none of a Python file ('python'). A line
    continued with a backslash is read with the next; a here-document's body
    is not read."""
    lines = text.split('\n')
    if kind == 'python':
        return
    if kind == 'yaml':
        picked, ind = [], None
        for n, l in enumerate(lines, 1):
            if ind is not None:
                if l.strip() and len(l) - len(l.lstrip()) <= ind:
                    ind = None
                else:
                    picked.append((n, l))
                    continue
            m = re.match(r'^(\s*)(?:-\s+)?run:\s*(.*)$', l)
            if m:
                v = m.group(2).strip()
                if re.fullmatch(r'[|>][+-]?\d*', v):
                    ind = len(m.group(1))
                elif v:
                    picked.append((n, m.group(2)))
    elif kind == 'make':
        picked = [(n, l) for n, l in enumerate(lines, 1) if l.startswith('\t')]
    else:
        picked = list(enumerate(lines, 1))
    doc, start, acc = None, None, ''
    for n, l in picked:
        if doc is not None:
            if l.strip() == doc:
                doc = None
            continue
        if start is None:
            start = n
        acc += l
        if l.endswith('\\'):
            acc = acc[:-1] + ' '
            continue
        m = HEREDOC.search(acc)
        if m:
            doc = m.group(2)
        yield start, acc
        start, acc = None, ''
    if acc:
        yield start, acc

def arg_split(line, backtick=True):
    """The simple commands of a line: split at ARG_SPLIT's operators, but not
    inside quotes. A single-quoted text is read whole; a double-quoted one
    too, but for a command substitution in it, $( ... ) or `...`, read as a
    command of its own (its text is shell again, quotes included), the
    command around it read without it. A backslash escapes the next
    character (outside single quotes), as in a POSIX shell, not as in
    PowerShell. A backtick left open at the end of the line is PowerShell's
    escape character (`t, `n, `"): the line is read again with backticks as
    plain text (`backtick` false), so the command around it is whole."""
    # stack: 'dq', or [its opener ('$(' or '`'), the depth of the parentheses
    # in a $(, the command around it] for a substitution in a dq
    out, cur, stack = [], '', []
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        top = stack[-1] if stack else None
        if top == 'dq':
            if c == '\\':
                cur += line[i:i + 2]
                i += 2
            elif c == '"':
                cur += c
                stack.pop()
                i += 1
            elif line.startswith('$(', i) or (backtick and c == '`'):
                stack.append(['$(' if c == '$' else '`', 0, cur])
                cur = ''
                i += 2 if c == '$' else 1
            else:
                cur += c
                i += 1
            continue
        if c == '\\':
            cur += line[i:i + 2]
            i += 2
            continue
        if c == "'":
            j = line.find("'", i + 1)
            j = n if j < 0 else j + 1
            cur += line[i:j]
            i = j
            continue
        if c == '"':
            cur += c
            stack.append('dq')
            i += 1
            continue
        if isinstance(top, list):
            closes = c == '`' if top[0] == '`' else (c == ')' and top[1] == 0)
            if closes:
                out.append(cur)
                cur = top[2]
                stack.pop()
                i += 1
                continue
            if top[0] == '$(' and c in '()':
                top[1] += 1 if c == '(' else -1
        m = ARG_SPLIT.match(line, i)
        if m:
            out.append(cur)
            cur = ''
            i = m.end()
            continue
        cur += c
        i += 1
    out.append(cur)
    open_bt = False
    while stack:  # a substitution left open in a dq: the command around it too
        top = stack.pop()
        if isinstance(top, list):
            out.append(top[2])
            open_bt = open_bt or top[0] == '`'
    if open_bt:
        out += arg_split(line, backtick=False)
    return out

def argument_secret(line, bound, make, functions):
    """A secret known to be one as an argument of a program on this line."""
    def known(v):
        # A secret whose name says it is an identifier, a location or a kind
        # (KEY_ID, ISSUER_ID, _URL, _NAME) is not read as one, as for names.
        for m in re.finditer(r'\$\{\{secrets\.([A-Za-z0-9_]+)\}\}|\$\{\{github\.token\}\}', v):
            if not m.group(1) or secret_name(m.group(1)) or not NOT_SECRET_NAME.search(m.group(1)):
                return True
        for m in VARS.finditer(v):
            name = next(g for g in m.groups() if g)
            if name in bound and (SECRET_ID.search(name) or not NOT_SECRET_NAME.search(name)):
                return True
        return False
    if line.lstrip().startswith(('#', '//', 'REM ', '::')):
        return False
    line = GHA.sub(lambda m: '${{' + re.sub(r'\s+', '', m.group(1)) + '}}', line)
    held = []
    def hold(m):
        held.append(m.group(0))
        return f'\0{len(held) - 1}\0'
    line = ARG_HELD.sub(hold, line)
    back = lambda w: re.sub(r'\0(\d+)\0', lambda m: held[int(m.group(1))], w)
    for cmd in arg_split(line):
        ws = [back(w) for w in ARG_WORD.findall(cmd)]
        i = 0
        while i < len(ws) and (ARG_ASSIGN.match(ws[i]) or ws[i] in ARG_WRAPPERS
                               or (ws[i].startswith('-') and i and ws[i - 1] in ARG_WRAPPERS)):
            i += 1
        if i >= len(ws):
            continue
        prog = ws[i].strip('"\'')
        if (prog in ARG_BUILTINS or prog in functions or CMDLET.match(prog) or prog.endswith(':')
                or prog.startswith('-')):
            continue  # a builtin, a function, a cmdlet, a label, an operator (-not, -eq)
        if i + 1 < len(ws) and re.match(r'^[-+*/]?=', ws[i + 1]):
            continue  # a PowerShell assignment or hashtable entry (`$x = ...`, `Name = ...`)
        if re.match(r'^\[[\w.]+\]::|^\$[\w:]+\.\w', prog):
            continue  # a .NET call ([Type]::Method(...), $obj.Method(...)): in the process
        skip = False
        for w in ws[i + 1:]:
            if skip:
                skip = False
                continue
            r = ARG_REDIRECT.match(w)
            if r:
                skip = r.end() == len(w)
                continue
            v = w if make else re.sub(r"'[^']*'", lambda q: q.group(0) if '${{' in q.group(0) else "''", w)
            v = re.sub(r'\$\{#\w+\}|\$\{\w+:?\+[^}]*\}', '', v)
            if known(v):
                return True
    return False

def findings(text, make=False, kind=None):
    """(line number, class, line) of each finding. `kind` says which lines a
    shell runs, for the argument class: 'yaml', 'make', 'python' or 'script'
    (a lone line, as the self-test passes it, reads as a script)."""
    bound = set(BOUND.findall(text))
    out = []
    lines = text.split('\n')
    for n, line in enumerate(lines, 1):
        if ALLOW in line:
            continue
        for c in classify(line, bound, make):
            out.append((n, c, line.strip()))
    kind = kind or ('make' if make else 'script')
    if bound or '${{' in text:
        functions = {a or b for a, b in FUNCTION.findall(text)}
        done = {n for n, _, _ in out}
        for n, logical in shell_lines(text, kind):
            if n in done or ALLOW in logical:
                continue
            if argument_secret(logical, bound, kind == 'make', functions):
                out.append((n, 'argument', lines[n - 1].strip()))
    return out

# The lines a repository keeps, each with its reason, in a file of its own
# (the format is in the head of this file).
EXCEPTIONS = 'ci/credential_lint_exceptions.txt'
ENTRY = re.compile(r'(\S.*?) \[([a-z]+)\]:\s*(.*)')

def read_exceptions(root):
    """The lines the repository accepts, {(path, class, whole line): the line
    number of its entry}, and what is wrong with the file, [(line number,
    text)]. No file: no exception."""
    accepted, wrong = {}, []
    try:
        with open(os.path.join(root, EXCEPTIONS), encoding='utf-8', newline='') as f:
            text = f.read()
    except FileNotFoundError:
        return accepted, wrong
    except (OSError, UnicodeDecodeError) as e:
        return accepted, [(0, f'cannot be read: {e}')]
    entry, lines = None, 0  # (path, class, line number), the lines read for it
    def close():
        if entry and not lines:
            wrong.append((entry[2], 'an entry without a line'))
    for n, raw in enumerate(text.split('\n'), 1):
        line = raw.strip()
        if not line or raw.startswith('#'):
            continue
        if raw[0] not in ' \t':
            close()
            m = ENTRY.fullmatch(line)
            entry, lines = ((m.group(1), m.group(2), n) if m else None), 0
            if not m:
                wrong.append((n, 'not `<path> [<class>]: <reason>`'))
            elif m.group(2) not in MESSAGE:
                wrong.append((n, f'no class {m.group(2)}'))
            elif not m.group(3):
                wrong.append((n, 'an entry without a reason'))
            continue
        lines += 1
        if entry is None:
            if lines == 1:
                wrong.append((n, 'a line without an entry before it'))
            continue
        key = (entry[0], entry[1], line)
        if key in accepted:
            wrong.append((n, f'the same line as line {accepted[key]}'))
        accepted.setdefault(key, n)
    close()
    return accepted, wrong

SCRIPT_EXT = ('.sh', '.bash', '.ps1', '.psm1', '.py', '.yml', '.yaml', '.mk', '.template', '.cmd', '.bat')
SCAN_DIRS = ('.github', 'tools', 'scripts', 'docker', 'ci', 'macos', 'windows', 'linux', 'ios', 'android')
SKIP_DIRS = {'.git', 'target', 'build', 'node_modules', '.dart_tool', '__pycache__', '.venv', 'Pods'}

def scannable(name):
    return (name.endswith(SCRIPT_EXT) or name in ('Makefile', 'GNUmakefile', 'action.yml', 'action.yaml')
            or name.startswith('Dockerfile') or name == 'entrypoint.sh')

def git_out(where, *args):
    try:
        return subprocess.run(['git', '-C', where, *args], capture_output=True, text=True,
                              timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ''

def repo_files(root):
    """Workflows, composite actions, workflow templates, the scripts and
    Makefiles of the tool directories, and the scripts a workflow or one of
    those runs (a repository path named in it), two levels deep. In a git
    checkout, only the files git does not ignore (no build output, no test
    scratch)."""
    listed = git_out(root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard')
    known = {os.path.join(root, x) for x in listed.split('\0') if x} if listed else None
    picked = set()
    for top in SCAN_DIRS:
        for d, ds, fs in os.walk(os.path.join(root, top)):
            ds[:] = [x for x in ds if x not in SKIP_DIRS]
            for f in fs:
                if top == '.github' or scannable(f):
                    picked.add(os.path.join(d, f))
    for f in os.listdir(root):
        p = os.path.join(root, f)
        if os.path.isfile(p) and (scannable(f) or f.endswith('.template')):
            picked.add(p)
    ref = re.compile(r'(?<![\w./-])((?:\./)?(?:[\w.-]+/)*[\w.-]+\.(?:sh|ps1|py|bash|mk))\b')
    todo = [p for p in picked if p.endswith(SCRIPT_EXT) or os.path.basename(p) in ('Makefile', 'GNUmakefile')]
    for _ in range(2):
        found = []
        for p in todo:
            try:
                text = open(p, errors='replace').read()
            except OSError:
                continue
            for m in ref.finditer(text):
                for base in (root, os.path.dirname(p)):
                    q = os.path.normpath(os.path.join(base, m.group(1)))
                    if q.startswith(root + os.sep) and os.path.isfile(q) and q not in picked:
                        picked.add(q)
                        found.append(q)
        todo = found
    return sorted(p for p in picked if known is None or p in known)

def lint(paths):
    bad, known, counts, known_counts = 0, 0, {}, {}
    for p in paths:
        whole = os.path.isdir(p)
        if whole:
            root = os.path.realpath(p)
        else:  # a file is read against the repository it is in, if any (its exceptions)
            top = git_out(os.path.dirname(os.path.realpath(p)), 'rev-parse', '--show-toplevel')
            root = os.path.realpath(top) if top else None
        accepted, wrong = read_exceptions(root) if root else ({}, [])
        for n, what in wrong:
            print(f'FAIL {EXCEPTIONS}:{n}: {what}')
            bad += 1
            counts['exceptions file'] = counts.get('exceptions file', 0) + 1
        files = repo_files(root) if whole else [os.path.realpath(p)]
        used = set()
        for f in files:
            try:
                text = open(f, errors='replace').read()
            except OSError:
                continue
            rel = os.path.relpath(f, root).replace(os.sep, '/') if root else f
            make = os.path.basename(f) in ('Makefile', 'GNUmakefile') or f.endswith('.mk')
            kind = ('make' if make else 'yaml' if f.endswith(('.yml', '.yaml'))
                    else 'python' if f.endswith('.py') else 'script')
            for n, c, line in findings(text, make, kind):
                if (rel, c, line) in accepted:
                    used.add((rel, c, line))
                    known += 1
                    known_counts[c] = known_counts.get(c, 0) + 1
                    continue
                print(f'FAIL {f}:{n}: [{c}] {MESSAGE[c]}: {line[:160]}')
                bad += 1
                counts[c] = counts.get(c, 0) + 1
        if whole:
            for (path, c, line), n in accepted.items():
                if (path, c, line) not in used:
                    print(f'FAIL {EXCEPTIONS}:{n}: stale, no [{c}] line of {path} reads like this one: '
                          f'remove it: {line[:160]}')
                    bad += 1
                    counts['stale exception'] = counts.get('stale exception', 0) + 1
    return bad, known, counts, known_counts

SELF = [  # (line, the classes it falls in)
    ('git clone "https://ci-user:${GIT_TOKEN}@github.com/example-org/private-crate.git"', ['url']),  # url-credential-lint: allow (a fixture)
    ('git clone "https://${GIT_TOKEN}@github.com/o/r.git" "$dir"', ['url']),  # url-credential-lint: allow (a fixture)
    ('git clone https://oauth2:$GIT_TOKEN@example.com/o/r.git r', ['url']),  # url-credential-lint: allow (a fixture)
    ('git config --global url."https://ci-user:${{ secrets.GIT_TOKEN }}@github.com/".insteadOf "https://github.com/"', ['url']),  # url-credential-lint: allow (a fixture)
    ('feed="${scheme}://reader:${FEED_PASSWORD:-}@${feed_host}/index.json"', ['url']),  # url-credential-lint: allow (a fixture)
    ('curl https://user:hunter2@example.com/x', ['url']),  # url-credential-lint: allow (a fixture)
    ('url = "https://$(cat token)@github.com/o/r"', ['url']),  # url-credential-lint: allow (a fixture)
    ('git clone https://github.com/example-org/private-crate.git', []),
    ('git clone ssh://git@github.com/o/r.git', []),
    ('echo "see https://github.com/o/r/releases/download/v${VERSION}/x.pkg"', []),
    ('git config --file "$cfg" url."https://github.com/".insteadOf "https://github.com/"', []),
    ('curl -fsS "http://127.0.0.1:${port}/mcp"', []),
    ('git clone "https://ci-user:${T}@github.com/o/r.git"  # url-credential-lint: allow (a fixture)', []),
    # header
    ('curl -H "Authorization: Bearer $TOKEN" https://api.example.com', ['header']),  # credential-lint: allow (a fixture)
    ("curl --header 'PRIVATE-TOKEN: ${GITLAB_TOKEN}' \"$api\"", ['header']),  # credential-lint: allow (a fixture)
    ('wget -q -O - --header="Authorization: token $GITHUB_TOKEN" "$api"', ['header']),  # credential-lint: allow (a fixture)
    ('curl -X PUT -H "X-NuGet-ApiKey: $KEY" --data-binary @pkg.nupkg "$feed"', ['header']),  # credential-lint: allow (a fixture)
    ('curl -H "X-Custom: ${{ secrets.ANY }}" "$u"', ['header']),  # credential-lint: allow (a fixture)
    ("subprocess.run(['curl', '-H', f'Authorization: Bearer {token}', url])", ['header']),  # credential-lint: allow (a fixture)
    ('printf "PRIVATE-TOKEN: %s\\n" "$GITLAB_TOKEN" | curl -H @- "$api"', []),
    ('gh api -H "Accept: application/vnd.github.raw" "repos/$R/contents/x"', []),
    ('sudo -H -u "$USER_" bash run.sh', []),
    # option
    ('gpg --batch --passphrase "${GPG_PASSPHRASE}" --import key.asc', ['option']),  # credential-lint: allow (a fixture)
    ('upload-tool --gpg-options="--batch --passphrase ${GPG_PASSPHRASE}" x.deb', ['option']),  # credential-lint: allow (a fixture)
    ('sh ./setup.sh --user "$U" --pin "$USER_PIN"', ['option']),  # credential-lint: allow (a fixture)
    ("$auth = @('-kva', $token)", ['option']),  # credential-lint: allow (a fixture)
    ('AzureSignTool sign -kvs "$env:SIGN_CLIENT_SECRET" -kvc cert x.exe', ['option']),  # credential-lint: allow (a fixture)
    ('security create-keychain -p "$KEYCHAIN_PASSWORD" build.keychain', ['option']),  # credential-lint: allow (a fixture)
    ('security import cert.p12 -P "${P12_PASSWORD}" -A -t cert -f pkcs12 -k "$K"', ['option']),  # credential-lint: allow (a fixture)
    ('choco push $pkg --source https://push.chocolatey.org/ -k $env:PUSH_KEY', ['option']),  # credential-lint: allow (a fixture)
    ('echo "$P" | docker login -u me --password-stdin ghcr.io', []),
    ('docker login -u me -p "$REGISTRY_PASSWORD" ghcr.io', ['option']),  # credential-lint: allow (a fixture)
    ('curl -u "ci-user:$GIT_TOKEN" "$api"', ['option']),  # credential-lint: allow (a fixture)
    ('gpg --batch --passphrase-file "$RUNNER_TEMP/pass" --import key.asc', []),
    ('security set-key-partition-list -S apple-tool:,apple: -s -k "$KEYCHAIN_PASSWORD" build.keychain', ['option']),  # credential-lint: allow (a fixture)
    ('security import cert.p12 -k "$KEYCHAIN_PATH" -T /usr/bin/codesign', []),
    ('security find-identity -v -p codesigning', []),
    ('openssl pkcs12 -in c.p12 -passin pass:$P12_PASSWORD -nokeys', ['option']),  # credential-lint: allow (a fixture)
    ('openssl pkcs12 -in c.p12 -passin env:P12_PASSWORD -nokeys', []),
    ('apksigner sign --ks k.jks --ks-pass pass:$KS_PASS app.apk', ['option']),  # credential-lint: allow (a fixture)
    ('apksigner sign --ks k.jks --ks-pass env:KS_PASS app.apk', []),
    ('proc = subprocess.run(command + ["-pass", f"env:{_PASS_ENV}"], input=data)', []),
    ('sudo chown -R "$(id -u):$(id -g)" "$HOME/.cache"', []),
    ('WRAP_ARGV="$(grep -nE -- \'--pin \' "$WRAPPER")"', []),
    ('PIN_ARGV="$(grep -nE -B1 -- \'--pin "\\$\' "$SCRIPT")"', []),
    ('args+=("--pin" "$USER_PIN")', ['option']),  # credential-lint: allow (a fixture)
    ('tool start --pin-file "$RUNNER_TEMP/pin"', []),
    ('#   --pin PIN    the PIN of the account', []),
    ("'--pin=[PIN]:PIN:_default' \\", []),
    ('GPG="gpg --batch --pinentry-mode loopback --passphrase="', []),
    # extraheader
    ('git -c http.extraheader="AUTHORIZATION: basic $B64" clone "$url"', ['extraheader']),  # credential-lint: allow (a fixture)
    ('git config http.https://github.com/.extraheader "Authorization: basic ${{ secrets.X }}"', ['extraheader']),  # credential-lint: allow (a fixture)
    ("printf '[http \"https://github.com/o/r\"]\\n\\textraheader = AUTHORIZATION: basic %s\\n' \"$B\" > \"$cfg\"", []),
    ('# (-c http.extraheader=...), in a comment', []),
    # query
    ('curl "https://api.example.com/x?token=${{ secrets.API_TOKEN }}"', ['query']),  # credential-lint: allow (a fixture)
    ('curl "$base/report?id=1&access_token=$ACCESS_TOKEN"', ['query']),  # credential-lint: allow (a fixture)
    ('curl "https://maps.example.com/q?key=$MAPS_API_KEY&q=x"', ['query']),  # credential-lint: allow (a fixture)
    ('curl "https://example.com/list?page=$PAGE&key=$SORT"', []),
    # define
    ('flutter build linux --dart-define=CLIENT_KEY=${CLIENT_KEY}', ['define']),  # credential-lint: allow (a fixture)
    ('flutter build macos --dart-define=X=${{ secrets.X }}', ['define']),  # credential-lint: allow (a fixture)
    ('flutter build linux --dart-define-from-file="$RUNNER_TEMP/defines.json"', ['define']),  # credential-lint: allow (a fixture)
    ('flutter test --dart-define=PROJECT_ROOT=$(CURDIR) --dart-define=RUN_ID=$(RUN_ID)', []),
    # option: the tokens, secrets and passwords of more publishing, login and archive tools, and their neighbours
    ('cargo publish --token "$CRATES_IO_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('gh auth login --token ${{ secrets.GH_PAT }}', ['option']),  # credential-lint: allow (a fixture)
    ('cli upload --auth-token=$UPLOAD_TOKEN x.zip', ['option']),  # credential-lint: allow (a fixture)
    ('tool deploy --deploy-token "$DEPLOY_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('az login --service-principal -u "$APP_ID" --client-secret "$AZ_SP" --tenant t', ['option']),  # credential-lint: allow (a fixture)
    ('tool --app-secret "$APP_SECRET"', ['option']),  # credential-lint: allow (a fixture)
    ('docker build --secret id=npm,src=$HOME/.npmrc .', []),
    ('cargo login --token-file "$RUNNER_TEMP/t"', []),
    ('gh auth login --with-token < "$RUNNER_TEMP/t"', []),
    ('npx vsce publish -p "$VSCE_PAT"', ['option']),  # credential-lint: allow (a fixture)
    ('twine upload -u __token__ -p "$PYPI_TOKEN" dist/*', ['option']),  # credential-lint: allow (a fixture)
    ('az login --service-principal -u "$ID" -p "$AZ_PASSWORD" --tenant t', ['option']),  # credential-lint: allow (a fixture)
    ('sshpass -p "$SSH_PASS" ssh user@host true', ['option']),  # credential-lint: allow (a fixture)
    ('mysql -u root -p"$MYSQL_ROOT_PASSWORD" -e "select 1"', ['option']),  # credential-lint: allow (a fixture)
    ('keytool -importkeystore -password "$KS_PASSWORD"', ['option']),  # credential-lint: allow (a fixture)
    ('mysql -u root -p -h db', []),
    ('ssh -p 2222 user@host', []),
    ('mkdir -p "$HOME/.cache"', []),
    ('unzip -P "$ZIP_PASSWORD" archive.zip', ['option']),  # credential-lint: allow (a fixture)
    ('7z x -p"$ARCHIVE_PASSWORD" a.7z', ['option']),  # credential-lint: allow (a fixture)
    ('unzip -q -o archive.zip -d out', []),
    ('npm config set //registry.npmjs.org/:_authToken "$NPM_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('npm config set "//npm.pkg.github.com/:_authToken=${{ github.token }}"', ['option']),  # credential-lint: allow (a fixture)
    ('echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc', []),
    # data, a header held in a variable, github.token in a query and in a URL
    ('curl -d "client_secret=$CLIENT_SECRET" "$token_url"', ['data']),  # credential-lint: allow (a fixture)
    ('curl --data-urlencode "client_secret=${{ secrets.AZ_SECRET }}" "$u"', ['data']),  # credential-lint: allow (a fixture)
    ('curl -F "token=$FORM_TOKEN" -F file=@x.txt "$u"', ['data']),  # credential-lint: allow (a fixture)
    ('curl -d @"$RUNNER_TEMP/body.json" "$u"', []),
    ('curl -d "{\\"ref\\":\\"$REF\\"}" "$u"', []),
    ('curl -fsS -H "$AUTH_HEADER" "$api"', ['header']),  # credential-lint: allow (a fixture)
    ('Invoke-WebRequest -H $env:AUTH_HEADER', ['header']),  # credential-lint: allow (a fixture)
    ('curl -H "Accept: $ACCEPT" "$api"', []),
    ('curl "$api/x?access_token=${{ github.token }}"', ['query']),  # credential-lint: allow (a fixture)
    ('git clone "https://ci-user:${{ github.token }}@github.com/o/r.git"', ['url']),  # credential-lint: allow (a fixture)
    # signing, container, cluster, cloud, registry and git tools given a secret as an option, a variable or a value (each puts it on a command line)
    ('xcrun altool --upload-app -f app.pkg -u "$APPLE_ID" -p "$APP_SPECIFIC_PASSWORD"', ['option']),  # credential-lint: allow (a fixture)
    ('signtool sign /f cert.pfx /p "$PFX_PASSWORD" /tr http://ts x.exe', ['option']),  # credential-lint: allow (a fixture)
    ('& "C:\\sdk\\signtool.exe" sign /f c.pfx /p $env:PFX_PASSWORD x.exe', ['option']),  # credential-lint: allow (a fixture)
    ('docker run --rm -e GITHUB_TOKEN="$GITHUB_TOKEN" image:tag', ['env']),  # credential-lint: allow (a fixture)
    ('docker run --rm -e "MYSQL_ROOT_PASSWORD=$DB_PASSWORD" mysql:8', ['env']),  # credential-lint: allow (a fixture)
    ('kubectl create secret generic db --from-literal=password="$DB_PASSWORD"', ['option']),  # credential-lint: allow (a fixture)
    ('terraform apply -auto-approve -var "db_password=$DB_PASSWORD"', ['option']),  # credential-lint: allow (a fixture)
    ('gh api -X PUT repos/o/r/actions/secrets/X -f encrypted_value="$ENC_SECRET" -f key_id="$KEY_ID"', ['option']),  # credential-lint: allow (a fixture)
    ('curl --oauth2-bearer "$ACCESS_TOKEN" "$api"', ['option']),  # credential-lint: allow (a fixture)
    ('aws configure set aws_secret_access_key "$AWS_SECRET_ACCESS_KEY"', ['option']),  # credential-lint: allow (a fixture)
    ('vault login "$VAULT_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('ovsx publish -p "$OVSX_PAT"', ['option']),  # credential-lint: allow (a fixture)
    ('npm publish --//registry.npmjs.org/:_authToken=$NPM_TOKEN', ['option']),  # credential-lint: allow (a fixture)
    ('git -c credential.helper="!f() { echo password=$GH_TOKEN; }; f" fetch origin', ['option']),  # credential-lint: allow (a fixture)
    ('ssh-keygen -t ed25519 -N "$KEY_PASSPHRASE" -f k', ['option']),  # credential-lint: allow (a fixture)
    ('bundle config set --global rubygems.pkg.github.com "x:$GH_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('env GH_TOKEN=$GH_TOKEN gh release list', ['env']),  # credential-lint: allow (a fixture)
    ('sudo NPM_TOKEN="$NPM_TOKEN" npm publish', ['env']),  # credential-lint: allow (a fixture)
    # ordinary lines that resemble a secret option (an install, a path, a file, an identifier, a name alone), and their secret neighbours
    ('pip install twine && mkdir -p "$DIST_DIR"', []),
    ('sudo apt-get install -y sshpass && mkdir -p "$HOME/.ssh"', []),
    ('tar -xzf az.tar.gz -C /opt && mkdir -p "$INSTALL_DIR"', []),
    ('openssl pkcs12 -in cert.p12 -nodes -password file:"$RUNNER_TEMP/p12pass" -out cert.pem', []),
    ('openssl pkcs12 -in cert.p12 -nodes -password pass:"$P12_PASSWORD" -out cert.pem', ['option']),  # credential-lint: allow (a fixture)
    ("npm config set //registry.npmjs.org/:_authToken '${NPM_TOKEN}'", []),  # credential-lint: allow (a fixture: its own quotes are not read here)
    ("npm config set //npm.pkg.github.com/:_authToken '${{ secrets.NPM_TOKEN }}'", ['option']),  # credential-lint: allow (a fixture)
    ('curl -fsS -F "file=@$KEY_FILE" "$UPLOAD_URL"', []),
    ('curl -d "token_type=$TOKEN_TYPE" "$u"', []),
    ('curl -fsS -H "$ACCEPT_HEADER" "$api"', []),
    ('tool --secret-file "$SECRET_PATH"', []),
    ('vault write auth/approle/login role_id="$ROLE_ID" secret_id="$VAULT_SECRET_ID"', []),
    ('curl -d "secret_id=$VAULT_SECRET_ID" "$u"', ['data']),  # credential-lint: allow (a fixture)
    ('GH_TOKEN=$GH_TOKEN gh release list', []),
    ('env -i HOME="$t/home" PATH="$PATH" bash step.sh', []),
    ('docker run --rm -e GITHUB_TOKEN image:tag', []),
    ('docker run --rm -e "RUST_LOG=$LOG_LEVEL" image:tag', []),
    ('ssh-keygen -t ed25519 -N "" -f k', []),
    ('aws configure set region "$AWS_REGION"', []),
    ('terraform plan -var "region=$REGION" -var-file "$VARS_FILE"', []),
    ('gh api repos/o/r/actions/secrets/public-key -f key_id="$KEY_ID"', []),
    ("git config --global credential.helper '!f() { echo password=$GH_TOKEN; }; f'", []),
    ("git -c credential.helper= -c 'credential.helper=!f() { echo \"password=$GIT_TOKEN\"; }; f' push", []),
    ('git -c "credential.helper=!f() { echo password=$GH_TOKEN; }; f" fetch', ['option']),  # credential-lint: allow (a fixture)
    ('git -c credential.helper= -c "${cred_key}=${helper}" "$@"', []),
    # not on a command line: PowerShell's own request, and a header from echo, the shell's builtin
    ('Invoke-WebRequest -Uri $u -Headers @{Authorization="Bearer $env:API_TOKEN"}', []),
    ('curl -s "$api" -H @<(echo "Authorization: Bearer $TOKEN")', []),
    # option: vsce, gh secret set, openssl enc, docker --build-arg, Maven and Gradle properties, and their ordinary neighbours
    ('npx @vscode/vsce publish --pat "$VSCE_PAT"', ['option']),  # credential-lint: allow (a fixture)
    ('gh secret set DEPLOY_KEY --body "$DEPLOY_KEY_VALUE"', ['option']),  # credential-lint: allow (a fixture)
    ('gh secret set DEPLOY_KEY -b "${{ secrets.DEPLOY }}"', ['option']),  # credential-lint: allow (a fixture)
    ('gh secret set DEPLOY_KEY < "$KEY_FILE"', []),
    ('gh issue create --title t --body "$BODY"', []),
    ('openssl enc -aes-256-cbc -k "$ENC_KEY" -in a -out b', ['option']),  # credential-lint: allow (a fixture)
    ('openssl enc -d -aes-256-cbc -K "$HEX_KEY" -iv "$IV" -in a -out b', ['option']),  # credential-lint: allow (a fixture)
    ('openssl enc -d -aes-256-cbc -kfile "$KEY_FILE" -in a -out b', []),
    ('openssl req -new -key k.pem -keyout "$KEY_PATH" -out c.csr', []),
    ('docker build --build-arg NPM_TOKEN="$NPM_TOKEN" -t img .', ['option']),  # credential-lint: allow (a fixture)
    ('docker build --build-arg "GH_PAT=${{ secrets.GH_PAT }}" -t img .', ['option']),  # credential-lint: allow (a fixture)
    ('docker build --build-arg VERSION="$VERSION" --build-arg NPM_TOKEN -t img .', []),
    ('mvn -B deploy -Dgpg.passphrase="$GPG_PASSPHRASE"', ['option']),  # credential-lint: allow (a fixture)
    ('mvn -B deploy -Dsonar.login=${{ secrets.SONAR }}', ['option']),  # credential-lint: allow (a fixture)
    ('mvn -B deploy -DskipTests=true -Drevision="$VERSION"', []),
    ('./gradlew publish -PsigningPassword="$SIGNING_PASSWORD"', ['option']),  # credential-lint: allow (a fixture)
    ('./gradlew build -Pversion="$VERSION" -PkeyFile="$KEY_FILE"', []),
    ('cmake -DOPENSSL_ROOT_DIR="$OPENSSL_DIR" -DCMAKE_BUILD_TYPE=Release ..', []),
    # option: wget, redis-cli, cargo login, poetry, MSBuild properties and snyk, and their neighbours
    ('wget --http-password="$HTTP_PW" "$URL"', ['option']),  # credential-lint: allow (a fixture)
    ('wget --proxy-passwd "$P" "$URL"', ['option']),  # credential-lint: allow (a fixture)
    ('wget --http-user="$U" --no-password "$URL"', []),
    ('redis-cli -h "$HOST" -a "$REDIS_PASSWORD" ping', ['option']),  # credential-lint: allow (a fixture)
    ('redis-cli -h "$HOST" -p 6379 ping', []),
    ('cargo login "$CARGO_REGISTRY_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('cargo login --registry r < "$TOKEN_FILE"', []),
    ('poetry config pypi-token.pypi "$PYPI_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('poetry config http-basic.corp "$U" "$P"', ['option']),  # credential-lint: allow (a fixture)
    ('poetry config virtualenvs.create false', []),
    ('msbuild app.sln /p:Configuration=Release;PackageCertificatePassword="$PFX_PASSWORD"', ['option']),  # credential-lint: allow (a fixture)
    ('dotnet build -p:SigningToken=${{ secrets.SIGN }}', ['option']),  # credential-lint: allow (a fixture)
    ('msbuild app.sln /p:Configuration=Release /p:Version="$V"', []),
    ('snyk auth "$SNYK_TOKEN"', ['option']),  # credential-lint: allow (a fixture)
    ('snyk test --all-projects', []),
    # each listed option and header, given a variable whose name says nothing
    *((f'tool {o} "$V"', ['option']) for o in (
        '--passphrase', '--password', '--http-password', '--proxy-passwd', '--key-passphrase', '--pin', '--api-key',
        '--apikey', '--azure-key-vault-client-secret', '--azure-key-vault-accesstoken', '-kva', '-kvs', '-storepass',
        '-srcstorepass', '-deststorepass', '-keypass', '--token', '--auth-token', '--access-token', '--client-secret',
        '--oauth2-bearer', '--pat')),
    *((f'curl -H "{h}: $V" "$u"', ['header']) for h in (
        'Authorization', 'Proxy-Authorization', 'PRIVATE-TOKEN', 'JOB-TOKEN', 'X-NuGet-ApiKey', 'X-Api-Key',
        'Api-Key', 'X-Auth-Token', 'Cookie')),
    ('mvn -B deploy -Dgpg.passphrase="$V"', ['option']),  # credential-lint: allow (a fixture)
    ('msbuild app.sln /p:CertificatePassword="$V"', ['option']),  # credential-lint: allow (a fixture)
    # a file named by a variable whose name says it holds a secret, a comment
    ('curl -F "key=@$SIGNING_KEY" "$u"', []),
    ('curl -d "@$SIGNING_KEY" "$u"', []),
    ('tool --secret-file "$SECRET"', []),
    ('# tool --password "$P"', []),  # credential-lint: allow (a fixture)
]
# The argument class reads which lines a shell runs: (text, kind, classes).
ARGS = [
    ('run: tool --anything "${{ secrets.X }}" a', 'yaml', ['argument']),  # credential-lint: allow (a fixture)
    ('run: tool --anything "${{ github.token }}"', 'yaml', ['argument']),  # credential-lint: allow (a fixture)
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      tool --opt "$T"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      tool \\\n        --opt "${T}"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      if tool --check "$T"; then :; fi', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & signer.exe sign $env:T', 'yaml', ['argument']),
    ('deploy:\n\ttool --x "${{ secrets.X }}"\nVAR = ${{ secrets.Y }}', 'make', ['argument']),
    ('run: tool -d ${{ secrets.SIGN_KEY_ID }} -s ${{ secrets.SECRET_ID }}', 'yaml', ['argument']),  # credential-lint: allow (a fixture)
    # builtins, assignments, redirections, here-strings and here-documents, functions
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      echo "$T" | tool --stdin\n      printf %s "$T" > f\n'
     '      [ -n "$T" ]\n      X="$T" tool\n      export Y="$T"\n      tool <<< "$T"\n      tool --len ${#T} ${T:+--auth}', 'yaml', []),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      cat > f <<EOF\n      password: $T\n      EOF\n      ok', 'yaml', []),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      f() { :; }\n      f "$T"', 'yaml', []),
    ("env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      tool '$T'", 'yaml', []),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      echo a && tool "$T"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      A=1 B="$T" tool', 'yaml', []),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      cat > f <<EOF\n      tool $T\n      EOF\n      ok', 'yaml', []),
    # not a run block, a Python file, a name that only says it holds a secret
    ('env:\n  T: ${{ secrets.X }}\n  with:\n    token: ${{ secrets.X }}', 'yaml', []),
    ('x = subprocess.run(["tool", "${{ secrets.X }}"])', 'python', []),
    ('tool --opt "$KEY" "$token.rb"', 'script', []),
    # PowerShell: a cmdlet, an assignment, a hashtable, a .NET call
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      Invoke-RestMethod -Headers @{ Authorization = "Bearer $env:T" }\n'
     '      $h = "Bearer $env:T"\n      [W]::Write($a, $env:T)\n      $o.Set($env:T)\n      @{\n        Secret = $env:T\n      }', 'yaml', []),
    # a secret whose name says it is an identifier
    ('env:\n  K_ID: ${{ secrets.K_ID }}\nsteps:\n  - run: |\n      xcrun notarytool store-credentials -k k.p8 -d "${K_ID}" p', 'yaml', []),
    # quotes: an operator inside one splits nothing, but a $( in a double-quoted one runs a command
    ('env:\n  P: ${{ secrets.P }}\nsteps:\n  - run: |\n      sed -i "s/#{P}#/${P}/g" f', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      tool --opt "a|$T"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      echo "v=$(tool --t "$T")"', 'yaml', ['argument']),
    ('run: echo "out: `mytool --key ${{ secrets.K }}`"', 'yaml', ['argument']),  # credential-lint: allow (a fixture)
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - run: |\n      echo "v=`printf %s "$T"` and $(echo "$T")"', 'yaml', []),
    # PowerShell's escape character (a backtick) inside double quotes is no substitution
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & mytool.exe "x`t" "$env:T"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & mytool.exe "x`t" "${{ secrets.X }}"', 'yaml', ['argument']),  # credential-lint: allow (a fixture)
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & mytool.exe run "a`tb" "$env:T"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & mytool.exe "Get`-Item" $env:T', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & mytool.exe "a`tb" "c" $env:T', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      mytool.exe /desc:"a`tb" /token "$env:T"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & mytool.exe "a`"b" "$env:T"', 'yaml', ['argument']),
    ('env:\n  T: ${{ secrets.X }}\nsteps:\n  - shell: pwsh\n    run: |\n      & mytool.exe "a``b" "$env:T"', 'yaml', ['argument']),
    ('env:\n  P: ${{ secrets.P }}\nsteps:\n  - run: |\n      perl -pi -e \'s/#\\{P\\}#/$ENV{P}/g\' f\n'
     '      echo "v=$(printf %s "$P")" > f', 'yaml', []),
]

# The exceptions file, over a small repository: (case, tools/a.sh, its
# entries, what the lint says).
KEEP = 'sign --password "$P"'  # credential-lint: allow (a fixture)
DOC = '# the shape `https://user:PASSWORD@host`'  # url-credential-lint: allow (a fixture)
ENTRY_KEEP = f'tools/a.sh [option]: takes it only so\n    {KEEP}\n'
ENTRY_DOC = f'tools/a.sh [url]: a placeholder\n    {DOC}\n'
EXCEPTION_CASES = [
    ('no exceptions file', [KEEP], None, ['option']),
    ('an accepted line, indented in the file', ['  ' + KEEP], ENTRY_KEEP, []),
    ('an accepted line that stands there twice', [KEEP, 'if x; then', '  ' + KEEP], ENTRY_KEEP, []),
    ('two entries, comments and blank lines', [KEEP, DOC], f'# kept\n\n{ENTRY_KEEP}\n# text\n{ENTRY_DOC}', []),
    ('an entry of two lines', [KEEP, KEEP + ' b'], f'{ENTRY_KEEP}    {KEEP} b\n', []),
    ('CRLF line ends', [KEEP], ENTRY_KEEP.replace('\n', '\r\n'), []),
    ('another line of the same shape', [KEEP, KEEP + ' b'], ENTRY_KEEP, ['option']),
    ('a credential added to an accepted line', [DOC + ' https://bot:hunter2@example.com/r'], ENTRY_DOC,  # url-credential-lint: allow (a fixture)
     ['stale', 'url']),
    ('a new line that holds an accepted one', [DOC, f'x="{DOC} https://bot:hunter2@example.com"'], ENTRY_DOC,  # url-credential-lint: allow (a fixture)
     ['url']),
    ('the accepted line gone', ['true'], ENTRY_KEEP, ['stale']),
    ('one line of an entry gone', [KEEP], f'{ENTRY_KEEP}    {KEEP} b\n', ['stale']),
    ('the entry of another file', [KEEP], ENTRY_KEEP.replace('a.sh', 'b.sh'), ['option', 'stale']),
    ('the entry of another class', [KEEP], ENTRY_KEEP.replace('[option]', '[url]'), ['option', 'stale']),
    ('an accepted line that opts out as well', [KEEP + '  # credential-lint: allow (x)'],
     f'{ENTRY_KEEP}', ['stale']),
    ('an entry without a reason', [KEEP], f'tools/a.sh [option]:\n    {KEEP}\n', ['format']),
    ('an entry of a class that does not exist', ['true'], 'tools/a.sh [options]: x\n    y\n', ['format', 'stale']),
    ('an entry without a class', [KEEP], f'tools/a.sh: x\n    {KEEP}\n', ['format', 'option']),
    ('an entry without a line', ['true'], 'tools/a.sh [option]: x\n', ['format']),
    ('an entry without a line before another', [KEEP], f'tools/b.sh [option]: x\n{ENTRY_KEEP}', ['format']),
    ('a line before any entry', ['true'], f'    {KEEP}\n', ['format']),
    ('the same line twice', [KEEP], f'{ENTRY_KEEP}{ENTRY_KEEP}', ['format']),
]

def exception_case(script, entries, git=True, one_file=False):
    """What the lint says of a repository that holds tools/a.sh and those
    entries, as sorted kinds: a class, 'stale' or 'format'."""
    import contextlib, io, tempfile
    with tempfile.TemporaryDirectory() as d:
        root = os.path.realpath(d)
        if git:
            subprocess.run(['git', 'init', '-q', root], check=True)
        for name, text in (('tools/a.sh', '\n'.join(['#!/bin/sh', *script, ''])), (EXCEPTIONS, entries)):
            if text is not None:
                os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
                with open(os.path.join(root, name), 'w', newline='') as f:
                    f.write(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            bad = lint([os.path.join(root, 'tools', 'a.sh') if one_file else root])[0]
    said = out.getvalue().splitlines()
    kinds = {'stale' if ': stale, ' in x else 'format' if x.startswith(f'FAIL {EXCEPTIONS}:')
             else re.search(r': \[(\w+)\] ', x).group(1) for x in said}
    return sorted(kinds) if bad == len(said) else ['a count that is not the lines printed']

if __name__ == '__main__':
    if sys.argv[1:] == ['--self-test']:
        wrong = [(l, want) for l, want in SELF if [c for _, c, _ in findings(l)] != want]
        # a name bound to a secret in the same file
        bound = findings('env:\n  VAULT: ${{ secrets.V }}\nrun: curl -H "X-Vault: $VAULT" "$u"')  # credential-lint: allow (a fixture)
        if [c for _, c, _ in bound] != ['header']:
            wrong.append(('(a header from a name bound to a secret)', ['header']))
        bound = findings('env:\n  GHT: ${{ github.token }}\nrun: curl "$u?token=$GHT"')  # credential-lint: allow (a fixture)
        if [c for _, c, _ in bound] != ['query']:
            wrong.append(('(a query from a name bound to github.token)', ['query']))
        made = findings("\tnpm config set //r/:_authToken '${NPM_TOKEN}'", make=True)  # credential-lint: allow (a fixture)
        if [c for _, c, _ in made] != ['option']:
            wrong.append(('(a Makefile recipe: make expands a single-quoted ${X})', ['option']))
        for text, kind, want in ARGS:
            if [c for _, c, _ in findings(text, kind == 'make', kind)] != want:
                wrong.append((f'({kind}) {text!r}', want))
        extra = 3 + len(ARGS)
        for case, script, entries, want in EXCEPTION_CASES:
            extra += 1
            got = exception_case(script, entries)
            if got != want:
                wrong.append((f'(the exceptions file: {case}: {got})', want))
        # a directory that is no git checkout; a file alone: its repository's
        # exceptions, and no entry is stale for the files not read
        for case, script, entries, opts, want in (
                ('no git checkout', [KEEP], ENTRY_KEEP, {'git': False}, []),
                ('a file alone', [KEEP], ENTRY_KEEP, {'one_file': True}, []),
                ('a file alone, other entries', [KEEP], ENTRY_DOC + ENTRY_KEEP, {'one_file': True}, []),
                ('a file alone, a finding', [KEEP], ENTRY_DOC, {'one_file': True}, ['option'])):
            extra += 1
            got = exception_case(script, entries, **opts)
            if got != want:
                wrong.append((f'(the exceptions file: {case}: {got})', want))
        for l, want in wrong:
            print(f'FAIL lint self-test: wanted {want}: {l}')
        print(f'lint self-test: {len(SELF) + extra - len(wrong)}/{len(SELF) + extra} cases OK')
        sys.exit(1 if wrong else 0)
    n, known, counts, known_counts = lint(sys.argv[1:])
    per = lambda d: ', '.join(f'{c} {d[c]}' for c in [*MESSAGE, 'stale exception', 'exceptions file'] if c in d) or 'none'
    print(f'credential lint: {n} finding(s) ({per(counts)}); {known} accepted, with a reason, in {EXCEPTIONS} ({per(known_counts)})')
    if any(c in counts for c in MESSAGE):
        print(f'credential lint: a line that has to stay goes into {EXCEPTIONS}, with its reason')
    sys.exit(1 if n else 0)
PY


if [ "${1:-}" = "--self-test" ]; then
  python3 -c "$lint_py" --self-test
  exit $?
fi

[ "$#" -gt 0 ] || set -- "$here"

fails=0
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
file_mode() { stat -L -c %a "$1" 2>/dev/null || stat -L -f %Lp "$1"; }  # GNU, else BSD

python3 -c "$lint_py" --self-test > /dev/null || fail "the lint's self-test (run with --self-test)"
python3 -c "$lint_py" "$@" || fails=$((fails + 1))

work="$(mktemp -d "${TMPDIR:-/tmp}/gitcred-test.XXXXXX")" && [ -d "$work" ] \
  || { echo "FAIL could not create a work directory"; exit 1; }
trap 'rm -rf "$work"' EXIT

# --- extract the step bodies -------------------------------------------------
python3 - "$work" "$@" <<'PY' || exit 1
import os, re, sys
work, paths = sys.argv[1], sys.argv[2:]
SETUP = re.compile(r'configure git\b.*\bprivate\b', re.I)
CLEAN = 'Remove the git credentials'
FETCH = re.compile(r'fetch the dependencies\b', re.I)
CARGO_FETCH = re.compile(r'^[^#\n]*\bcargo fetch\b', re.M)
# The variables the harness gives the made-up token to.
TOKEN = re.compile(r'\$\{?([A-Z][A-Z0-9_]*TOKEN)\b')

def files(p):
    if os.path.isfile(p):
        return [p]
    out = []
    d = os.path.join(p, '.github', 'workflows')
    if os.path.isdir(d):
        out += [os.path.join(d, f) for f in sorted(os.listdir(d)) if f.endswith(('.yml', '.yaml'))]
    out += [os.path.join(p, f) for f in sorted(os.listdir(p)) if f.endswith('.yml.template')]
    return out

def steps(lines):
    """(name, start, end, item indent) of every `- name:` step."""
    out = []
    for i, l in enumerate(lines):
        m = re.match(r'^(\s*)- name:\s*["\']?(.*?)["\']?\s*$', l)
        if not m:
            continue
        ind = len(m.group(1))
        e = i + 1
        while e < len(lines) and (not lines[e].strip() or len(lines[e]) - len(lines[e].lstrip()) > ind):
            e += 1
        out.append((m.group(2), i, e, ind))
    return out

def run_body(lines, s, e, ind):
    for j in range(s, e):
        m = re.match(r'^(\s*)run:\s*\|\s*$', lines[j])
        if m and len(m.group(1)) == ind + 2:
            k = j + 1
            body = []
            col = None
            while k < e:
                l = lines[k]
                if l.strip():
                    c = len(l) - len(l.lstrip())
                    if c <= ind + 2:
                        break
                    col = c if col is None else min(col, c)
                body.append(l)
                k += 1
            return '\n'.join(x[col:] if x.strip() else '' for x in body).rstrip('\n') + '\n'
    return None

def ind_of(l):
    return len(l) - len(l.lstrip())

def shells_named(v):
    """The shell a `shell:` value runs a body with: bash, sh (sh, ash, dash,
    alpine.sh) or pwsh (pwsh, powershell); none for another (cmd, python)."""
    v = v.strip().strip('"\'')
    prog = os.path.basename(v.split()[0]) if v else ''
    if prog == 'bash':
        return ('bash',)
    if prog in ('sh', 'ash', 'dash', 'alpine.sh'):
        return ('sh',)
    if prog in ('pwsh', 'powershell'):
        return ('pwsh',)
    return ()

WINDOWS_LABEL = re.compile(r'windows|(^|[^a-z0-9])win([^a-z0-9]|\d|$)', re.I)

def runner_default(lines, start, end, keys):
    """The runner's default shell for a job's step: pwsh on Windows, bash
    elsewhere. A `runs-on` that is an expression (a matrix) names Windows
    when the job does: then both."""
    for j in range(start, end):
        m = re.match(r'^(\s*)runs-on:\s*(.*?)\s*$', lines[j])
        if not m or len(m.group(1)) != keys:
            continue
        value = m.group(2)
        k = j + 1  # a list on the following lines
        while k < end and (not lines[k].strip() or ind_of(lines[k]) > keys):
            value += ' ' + lines[k].strip()
            k += 1
        if '${{' in value:
            job = '\n'.join(lines[start:end])
            return ('bash', 'pwsh') if WINDOWS_LABEL.search(job) else ('bash',)
        return ('pwsh',) if WINDOWS_LABEL.search(value) else ('bash',)
    return ('bash',)

def defaults_shell(lines, start, end, keys):
    """`defaults: run: shell:` among the keys at indent `keys` of lines[start:end]."""
    for j in range(start, end):
        if ind_of(lines[j]) == keys and re.match(r'^\s*defaults:\s*$', lines[j]):
            k = j + 1
            while k < end and (not lines[k].strip() or ind_of(lines[k]) > keys):
                m = re.match(r'^\s*shell:\s*(.+?)\s*$', lines[k])
                if m:
                    return shells_named(m.group(1))
                k += 1
    return None

def step_shells(lines, s, e, ind):
    """The shells GitHub runs a step's body with: the step's `shell:`, else
    the job's or the workflow's `defaults.run.shell`, else the runner's
    default: pwsh on Windows, bash elsewhere, and in a container job bash
    or sh, whichever the image has (both are run)."""
    for j in range(s, e):
        m = re.match(r'^(\s*)shell:\s*(.+?)\s*$', lines[j])
        if m and len(m.group(1)) == ind + 2:
            return shells_named(m.group(2))
    j = s - 1
    while j >= 0 and not (re.match(r'^\s*steps:\s*$', lines[j]) and ind_of(lines[j]) <= ind):
        j -= 1
    if j < 0:
        return ('bash', 'sh')
    keys = ind_of(lines[j])
    h = j - 1
    while h >= 0 and (not lines[h].strip() or lines[h].lstrip().startswith('#') or ind_of(lines[h]) >= keys):
        h -= 1
    if h < 0:
        return ('bash', 'sh')
    end = h + 1
    while end < len(lines) and (not lines[end].strip() or lines[end].lstrip().startswith('#')
                                or ind_of(lines[end]) > ind_of(lines[h])):
        end += 1
    found = defaults_shell(lines, h + 1, end, keys)
    if found is None:
        found = defaults_shell(lines, 0, len(lines), 0)
    if found is not None:
        return found
    if any(ind_of(lines[k]) == keys and re.match(r'^\s*container:', lines[k]) for k in range(h + 1, end)):
        return ('bash', 'sh')
    return runner_default(lines, h + 1, end, keys)

bodies = {'setup': {}, 'hosted': {}, 'clean': {}, 'fetch': {}}
shells = {}  # a hosted body: the shells its steps run it with
problems = []
for p in paths:
    for f in files(p):
        lines = open(f).read().split('\n')
        st = steps(lines)
        for idx, (name, s, e, ind) in enumerate(st):
            body = run_body(lines, s, e, ind)
            if not body:
                continue
            sh = step_shells(lines, s, e, ind)
            is_setup = SETUP.match(name) or 'credential.https://github.com.helper' in body
            is_fetch = not is_setup and (FETCH.match(name) or (CARGO_FETCH.search(body) and TOKEN.search(body)))
            if (is_setup or is_fetch) and not TOKEN.search(body):
                problems.append(f'{f}:{s + 1}: "{name}" reads no variable whose name ends in TOKEN (the harness has none to give the token to)')
            if is_setup and 'GIT_CONFIG_GLOBAL=' in body:
                bodies['setup'].setdefault(body, []).append(f'{f}:{s + 1}')
                if sh != ('bash',):
                    problems.append(f'{f}:{s + 1}: "{name}" runs under {"/".join(sh) or "another shell"}, not bash (the harness runs a self-hosted setup under bash)')
                # the cleanup must close the same job: the last step at this indent
                same = [x for x in st[idx + 1:] if x[3] == ind]
                last = None
                for x in same:
                    gap = lines[st[idx][2]:x[1]]
                    if any(l.strip() and not l.lstrip().startswith('#') and len(l) - len(l.lstrip()) < ind for l in gap):
                        break
                    last = x
                if last is None or last[0] != CLEAN:
                    problems.append(f'{f}:{s + 1}: the job does not end with "{CLEAN}"')
                else:
                    blk = '\n'.join(lines[last[1]:last[2]])
                    if not re.search(r'^\s*if:\s*always\(\)\s*$', blk, re.M):
                        problems.append(f'{f}:{last[1] + 1}: "{CLEAN}" is not if: always()')
            elif is_setup:
                if 'credential.https://github.com.helper' not in body:
                    problems.append(f'{f}:{s + 1}: "{name}" gives git the token without the credential helper')
                bodies['hosted'].setdefault(body, []).append(f'{f}:{s + 1}')
                if not sh:
                    problems.append(f'{f}:{s + 1}: "{name}" runs under a shell that is not bash, sh or pwsh')
                shells.setdefault(body, set()).update(sh)
            if name == CLEAN:
                bodies['clean'].setdefault(body, []).append(f'{f}:{s + 1}')
            if is_fetch:
                bodies['fetch'].setdefault(body, []).append(f'{f}:{s + 1}')
            if (name == CLEAN or is_fetch) and sh != ('bash',):
                problems.append(f'{f}:{s + 1}: "{name}" runs under {"/".join(sh) or "another shell"}, not bash (the harness runs it under bash)')

for kind, d in bodies.items():
    for n, (body, where) in enumerate(d.items()):
        with open(os.path.join(work, f'{kind}{n}.sh'), 'w') as fh:
            fh.write(body)
        with open(os.path.join(work, f'{kind}{n}.where'), 'w') as fh:
            fh.write('\n'.join(where) + '\n')
        with open(os.path.join(work, f'{kind}{n}.vars'), 'w') as fh:
            fh.write(' '.join(sorted(set(TOKEN.findall(body)))) + '\n')
        if kind == 'hosted':
            with open(os.path.join(work, f'{kind}{n}.shells'), 'w') as fh:
                fh.write(' '.join(x for x in ('bash', 'sh', 'pwsh') if x in shells[body]) + '\n')
count = lambda k: sum(len(v) for v in bodies[k].values())
with open(os.path.join(work, 'counts'), 'w') as fh:
    fh.write(''.join(f'{k}={len(d)}\n' for k, d in bodies.items()))
print(f'found {count("setup")} self-hosted setup step(s) in {len(bodies["setup"])} variant(s), '
      f'{count("clean")} cleanup step(s) in {len(bodies["clean"])} variant(s), '
      f'{count("hosted")} hosted setup step(s) in {len(bodies["hosted"])} variant(s), '
      f'{count("fetch")} fetch step(s) in {len(bodies["fetch"])} variant(s)')
for p in problems:
    print(f'FAIL {p}')
if problems:
    sys.exit(1)
PY

shopt -s nullglob
setups=("$work"/setup*.sh)
cleans=("$work"/clean*.sh)
hosted=("$work"/hosted*.sh)
fetches=("$work"/fetch*.sh)
if [ "${#setups[@]}" -gt 0 ] && [ "${#cleans[@]}" -eq 0 ]; then
  echo "FAIL a self-hosted setup without any cleanup step"
  exit 1
fi
# The bodies written are the variants the extraction found.
found() { sed -n "s/^$1=//p" "$work/counts" 2>/dev/null; }
for kind in setup:${#setups[@]} clean:${#cleans[@]} hosted:${#hosted[@]} fetch:${#fetches[@]}; do
  if [ "$(found "${kind%%:*}")" != "${kind#*:}" ]; then
    echo "FAIL ${kind%%:*}: the extraction found '$(found "${kind%%:*}")' variant(s), ${kind#*:} written"
    exit 1
  fi
done
ran_selfhosted=0 ran_hosted=0 ran_fetch=0 ran_concurrent=0 ran_failed=0 untested=0

# The bash a self-hosted step runs under: the one on PATH (GitHub's `shell:
# bash`), and where /bin/bash is bash 3 (macOS) and not that one, /bin/bash
# too.
step_bashes=(bash)
# shellcheck disable=SC2016  # the child shell expands its own variables
if [ -x /bin/bash ] && [ "$(/bin/bash -c 'echo "${BASH_VERSINFO[0]}"')" = 3 ] \
   && [ "$(/bin/bash -c 'echo "$BASH_VERSION"')" != "$(env -i PATH="$PATH" bash -c 'echo "$BASH_VERSION"')" ]; then
  step_bashes+=(/bin/bash)
fi
step_bash=bash sb_tag='' sb_note=''

# --- the harness itself must fail a failing pipeline (as GitHub's bash does) --
if bash --noprofile --norc -eo pipefail -c 'false | true' 2>/dev/null; then
  echo "FAIL harness: bash -eo pipefail did not fail 'false | true'"
  exit 1
fi

JOB='job-token-0123'
OTHER='other-token-4567'

# A helper of the account's own, as a keychain would be: it records every call.
own_helper() {  # dir
  # shellcheck disable=SC2016  # the helper script expands its own $1
  printf '#!/bin/sh\necho "$1" >> "%s/own-helper.log"\n' "$1" > "$1/own-helper"
  chmod +x "$1/own-helper"
}

state_mode() {  # state: the mode of its ~/.gitconfig
  case $1 in rewrite-0444) echo 444 ;; rewrite-0400) echo 400 ;; *) echo 640 ;; esac
}

# NAME=<the job's token> for each variable a body reads its token from, in
# the array `given`.
give_token() {  # body
  given=()
  local -a names
  local v
  read -r -a names < "${1%.sh}.vars" || names=()
  for v in ${names[@]+"${names[@]}"}; do given+=("$v=$JOB"); done
}

# An identity a setup step gives git: one for the whole repository.
note_identity() {  # name/email
  echo "$1" >> "$work/identities"
}

write_state() {  # dir state
  local t=$1 state=$2
  case $state in
    none) ;;
    plain)
      own_helper "$t"
      printf '[safe]\n\tdirectory = *\n[user]\n\tname = Someone Else\n\temail = someone@example.com\n[credential]\n\thelper = %s/own-helper\n' "$t" > "$t/home/.gitconfig" ;;
    rewrite|rewrite-crlf|rewrite-link|rewrite-0444|rewrite-0400)
      own_helper "$t"
      local g="$t/home/.gitconfig"
      if [ "$state" = rewrite-link ]; then
        mkdir -p "$t/dotfiles"
        ln -s ../dotfiles/gitconfig "$g"
        g="$t/dotfiles/gitconfig"
      fi
      printf '[safe]\n\tdirectory = *\n[url "https://ci-user:%s@github.com/"]\n\tinsteadOf = https://github.com/\n\tpushInsteadOf = https://github.com/\n[credential]\n\thelper = %s/own-helper\n[core]\n\tautocrlf = false\n' "$OTHER" "$t" > "$g"  # url-credential-lint: allow (a fixture)
      if [ "$state" = rewrite-crlf ]; then
        sed 's/$/\r/' "$g" > "$t/crlf" && mv "$t/crlf" "$g"
      fi
      chmod "$(state_mode "$state")" "$g" ;;
  esac
}

# What git does in a job step once the setup ran: no rewritten URL, the job's
# token from the helper for github.com only, no other helper asked or told.
check_git() {  # label t genv...
  local label=$1 t=$2; shift 2
  local -a genv=("$@")
  rm -rf "$t/repo"
  "${genv[@]}" git init -q "$t/repo"
  "${genv[@]}" git -C "$t/repo" remote add origin https://github.com/example-org/private-crate.git
  local url
  url=$("${genv[@]}" git -C "$t/repo" remote get-url origin)
  [ "$url" = "https://github.com/example-org/private-crate.git" ] \
    || fail "$label: github.com is rewritten: ${url//$JOB/<job token>}"
  url=$("${genv[@]}" git -C "$t/repo" remote get-url --push origin)
  [ "$url" = "https://github.com/example-org/private-crate.git" ] \
    || fail "$label: github.com is rewritten for a push (pushInsteadOf): ${url//$OTHER/<the other token>}"
  local filled
  filled=$(printf 'protocol=https\nhost=github.com\npath=example-org/private-crate.git\n\n' \
    | "${genv[@]}" GIT_TERMINAL_PROMPT=0 git -C "$t/repo" credential fill 2>"$t/fill.err")
  case $filled in
    *"password=$JOB"*) ;;
    *"password=$OTHER"*) fail "$label: the helper answers the other token" ;;
    *) fail "$label: git credential fill does not answer the job's token: $(tr '\n' ' ' < "$t/fill.err")" ;;
  esac
  printf 'protocol=https\nhost=github.com\nusername=ci-user\npassword=%s\n\n' "$JOB" \
    | "${genv[@]}" git -C "$t/repo" credential approve 2>/dev/null || true
  if [ -s "$t/own-helper.log" ]; then
    fail "$label: the account's own helper was called for github.com ($(tr '\n' ' ' < "$t/own-helper.log"))"
  fi
  local other
  other=$(printf 'protocol=https\nhost=example.com\n\n' \
    | "${genv[@]}" GIT_TERMINAL_PROMPT=0 git -C "$t/repo" credential fill 2>/dev/null || true)
  case $other in *"$JOB"*) fail "$label: the job's token is answered for another host" ;; esac
}

no_token_in_configs() {  # label t file...
  local label=$1 t=$2; shift 2
  local f
  for f in "$@" "$t/github_env"; do
    if [ -f "$f" ] && grep -q "$JOB" "$f"; then fail "$label: $(basename "$f") holds the token"; fi
  done
}

token_file_ok() {  # label t
  local label=$1 t=$2 tok mode n=0
  while IFS= read -r tok; do
    n=$((n + 1))
    [ "$(cat "$tok")" = "$JOB" ] || fail "$label: $(basename "$tok") holds more than the job's token"
    # shellcheck disable=SC2012  # ls -l reads the mode alike on macOS and Linux (stat does not)
    mode=$(ls -l "$tok" | cut -c1-10)
    [ "$mode" = "-rw-------" ] || fail "$label: the token file is $mode, not owner-only"
  done < <(grep -rl -- "$JOB" "$t/temp" 2>/dev/null)
  [ "$n" = 1 ] || fail "$label: $n files under RUNNER_TEMP hold the job's token, not 1"
}

run_selfhosted() {  # setup cleanup state
  ran_selfhosted=$((ran_selfhosted + 1))
  local setup=$1 clean=$2 state=$3
  local t
  t="$work/run-$(basename "$setup" .sh)-$(basename "$clean" .sh)-$state$sb_tag"
  mkdir -p "$t/home" "$t/temp" "$t/xdg"
  : > "$t/github_env"
  write_state "$t" "$state"
  [ -f "$t/home/.gitconfig" ] && cp "$t/home/.gitconfig" "$t/before"

  local -a given
  give_token "$setup"
  local -a envs=(env -i PATH="$PATH" HOME="$t/home" XDG_CONFIG_HOME="$t/xdg" GIT_CONFIG_NOSYSTEM=1
                 RUNNER_TEMP="$t/temp" GITHUB_ENV="$t/github_env" ${given[@]+"${given[@]}"})
  local label
  label="$(basename "$setup" .sh)+$(basename "$clean" .sh) [$state$sb_note]"

  if ! "${envs[@]}" "$step_bash" --noprofile --norc -eo pipefail "$setup" > "$t/setup.out" 2>&1; then
    fail "$label: the setup step exited non-zero: $(tail -3 "$t/setup.out")"; return
  fi
  local cfg
  cfg=$(sed -n 's/^GIT_CONFIG_GLOBAL=//p' "$t/github_env" | tail -1)
  if [ -z "$cfg" ] || [ ! -f "$cfg" ]; then fail "$label: no GIT_CONFIG_GLOBAL file written"; return; fi
  grep -q '^CARGO_NET_GIT_FETCH_WITH_CLI=true$' "$t/github_env" || fail "$label: CARGO_NET_GIT_FETCH_WITH_CLI not exported"
  local mode
  # shellcheck disable=SC2012  # ls -l reads the mode alike on macOS and Linux (stat does not)
  mode=$(ls -l "$cfg" | cut -c1-10)
  [ "$mode" = "-rw-------" ] || fail "$label: the config file is $mode, not owner-only"
  token_file_ok "$label" "$t"
  no_token_in_configs "$label" "$t" "$cfg"

  local -a genv=(env -i PATH="$PATH" HOME="$t/home" XDG_CONFIG_HOME="$t/xdg" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$cfg")
  check_git "$label" "$t" "${genv[@]}"
  local who own
  who=$("${genv[@]}" git -C "$t/repo" config user.name)/$("${genv[@]}" git -C "$t/repo" config user.email)
  own=$(git config --file "$cfg" user.name)/$(git config --file "$cfg" user.email)
  case $own in /* | */) fail "$label: the setup does not set the job's identity (user.name and user.email): '$own'" ;; esac
  [ "$who" = "$own" ] || fail "$label: the identity is '$who', not the one the setup sets, '$own'"
  note_identity "$own"
  if [ "$state" != none ]; then
    "${genv[@]}" git -C "$t/repo" config --get-all safe.directory | grep -qx '\*' \
      || fail "$label: the account's own settings (safe.directory) are not read"
  fi

  # The cleanup, in the same job environment (GIT_CONFIG_GLOBAL set by the setup).
  if ! "${envs[@]}" GIT_CONFIG_GLOBAL="$cfg" "$step_bash" --noprofile --norc -eo pipefail "$clean" > "$t/clean.out" 2>&1; then
    fail "$label: the cleanup step exited non-zero: $(tail -3 "$t/clean.out")"; return
  fi
  [ -e "$cfg" ] && fail "$label: the job's config file is still there"
  local kept
  kept=$(find "$t/temp" -mindepth 1 | sed "s|^$t/temp/||" | tr '\n' ' ')
  [ -z "$kept" ] || fail "$label: the cleanup left under RUNNER_TEMP: $kept"
  local -a henv=(env -i PATH="$PATH" HOME="$t/home" GIT_CONFIG_NOSYSTEM=1)
  case $state in
    none) [ -e "$t/home/.gitconfig" ] && fail "$label: the cleanup created ~/.gitconfig" ;;
    plain) cmp -s "$t/before" "$t/home/.gitconfig" || fail "$label: the cleanup changed a ~/.gitconfig with no token" ;;
    rewrite|rewrite-crlf|rewrite-link|rewrite-0444|rewrite-0400)
      if [ "$state" = rewrite-link ]; then
        [ -L "$t/home/.gitconfig" ] && [ "$(readlink "$t/home/.gitconfig")" = ../dotfiles/gitconfig ] \
          || fail "$label: the cleanup replaced the ~/.gitconfig link"
        for x in "$t/dotfiles"/gitconfig.* "$t/home"/.gitconfig.*; do
          [ -e "$x" ] && fail "$label: the cleanup left $(basename "$x")"
        done
      fi
      local m target="$t/home/.gitconfig"
      [ "$state" = rewrite-link ] && target="$t/dotfiles/gitconfig"
      m=$(file_mode "$target")
      [ "$m" = "$(state_mode "$state")" ] \
        || fail "$label: the cleanup changed the mode of ~/.gitconfig ($(state_mode "$state"), now $m)"
      for x in "$t/home"/.gitconfig.*; do
        [ -e "$x" ] && fail "$label: the cleanup left $(basename "$x")"
      done
      grep -q "$OTHER" "$t/home/.gitconfig" && fail "$label: the rewrite's credential is still in ~/.gitconfig"
      "${henv[@]}" git config --global --get-all safe.directory | grep -qx '\*' \
        || fail "$label: the cleanup removed more than the rewrite (safe.directory)"
      "${henv[@]}" git config --global --get core.autocrlf | grep -qx false \
        || fail "$label: the cleanup removed more than the rewrite (the section after it)"
      "${henv[@]}" git config --global --get credential.helper > /dev/null \
        || fail "$label: the cleanup removed more than the rewrite (the account's helper)" ;;
  esac
  return 0
}

run_hosted() {  # setup state shell
  ran_hosted=$((ran_hosted + 1))
  local setup=$1 state=$2 sh=$3
  local t
  t="$work/run-$(basename "$setup" .sh)-$state-$sh"
  mkdir -p "$t/home" "$t/temp" "$t/xdg"
  : > "$t/github_env"
  write_state "$t" "$state"
  local -a given
  give_token "$setup"
  local -a envs=(env -i PATH="$PATH" HOME="$t/home" XDG_CONFIG_HOME="$t/xdg" GIT_CONFIG_NOSYSTEM=1
                 RUNNER_TEMP="$t/temp" GITHUB_ENV="$t/github_env" ${given[@]+"${given[@]}"})
  local label
  label="$(basename "$setup" .sh) [$state, $sh]"
  local -a shell
  case $sh in
    bash) shell=(bash --noprofile --norc -eo pipefail "$setup") ;;
    sh) shell=(sh -e "$setup") ;;
    pwsh)
      # As GitHub runs a pwsh step: a .ps1 that stops on an error and exits
      # with the last native command's status.
      if ! command -v pwsh > /dev/null 2>&1; then
        if [ "${GITHUB_ACTIONS:-}" = true ]; then
          fail "$label: the step runs under pwsh, which this runner lacks (UNTESTED is for a developer's machine)"
          return
        fi
        echo "UNTESTED $label: the step runs under pwsh, which is not installed here"
        untested=$((untested + 1))
        return
      fi
      # shellcheck disable=SC2016  # PowerShell expands $LASTEXITCODE
      { echo "\$ErrorActionPreference = 'stop'"; cat "$setup"; echo
        echo 'if ((Test-Path -LiteralPath variable:\LASTEXITCODE)) { exit $LASTEXITCODE }'; } > "$t/step.ps1"
      shell=(env NO_COLOR=1 pwsh -NoLogo -NoProfile -NonInteractive -Command ". '$t/step.ps1'") ;;
  esac
  # Twice, as a job that runs the step again would: the helper list must not grow.
  local i
  for i in 1 2; do
    if ! "${envs[@]}" "${shell[@]}" > "$t/setup.out" 2>&1; then
      fail "$label: the setup step exited non-zero (run $i): $(tail -3 "$t/setup.out")"; return
    fi
  done
  grep -q '^CARGO_NET_GIT_FETCH_WITH_CLI=true$' "$t/github_env" || fail "$label: CARGO_NET_GIT_FETCH_WITH_CLI not exported"
  token_file_ok "$label" "$t"
  no_token_in_configs "$label" "$t" "$t/home/.gitconfig"
  if [ "$state" = none ] && git config --file "$t/home/.gitconfig" --get-regexp '^user\.' > /dev/null; then
    note_identity "$(git config --file "$t/home/.gitconfig" user.name)/$(git config --file "$t/home/.gitconfig" user.email)"
  fi
  local n
  n=$(env -i PATH="$PATH" HOME="$t/home" GIT_CONFIG_NOSYSTEM=1 git config --global --get-all credential.https://github.com.helper | wc -l | tr -d ' ')
  [ "$n" = 2 ] || fail "$label: $n github.com helper entries after two runs, not 2 (the reset and the job's)"
  check_git "$label" "$t" env -i PATH="$PATH" HOME="$t/home" XDG_CONFIG_HOME="$t/xdg" GIT_CONFIG_NOSYSTEM=1
}

run_fetch() {  # fetch body
  ran_fetch=$((ran_fetch + 1))
  local body=$1
  local label t
  label="$(basename "$body" .sh)"
  t="$work/run-$label"
  mkdir -p "$t/home" "$t/temp" "$t/xdg/git" "$t/bin"
  # What `cargo fetch` does with git here: ask for github.com's credential,
  # then hand the answer back, as git does once the fetch authenticated.
  cat > "$t/bin/cargo" <<'CARGO'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$T/cargo.argv"
printf '%s\n' "${CARGO_NET_GIT_FETCH_WITH_CLI:-}" > "$T/cargo.cli"
git config --get-regexp '^url\.' > "$T/url.rewrites" 2>/dev/null || true
printf 'protocol=https\nhost=github.com\npath=example-org/private-crate.git\n\n' \
  | GIT_TRACE="$T/git.trace" git credential fill > "$T/cred" 2> "$T/cred.err" || echo "git credential fill failed" >&2
if grep -q '^password=' "$T/cred"; then
  { cat "$T/cred"; echo; } | GIT_TRACE="$T/git.trace" git credential approve 2>> "$T/cred.err" \
    || echo "git credential approve failed" >&2
fi
exit "${FAKE_CARGO_RC:-0}"
CARGO
  # Every git the step or cargo starts logs its command line.
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "$T/git.argv"\nexec %q "$@"\n' "$(command -v git)" > "$t/bin/git"
  # A helper configured before the step (a keychain, a store): it records
  # every call, and must get none.
  # shellcheck disable=SC2016  # the helper script expands its own $1 and $2
  printf '#!/bin/sh\necho "$2 (the $1 helper)" >> "%s/recorded.log"\n' "$t" > "$t/bin/recording-helper"
  chmod +x "$t/bin/cargo" "$t/bin/git" "$t/bin/recording-helper"
  printf '[credential]\n\thelper = %s/bin/recording-helper global\n' "$t" > "$t/xdg/git/config"
  local -a sys
  if git --version | grep -q 'Apple Git'; then
    sys=(GIT_CONFIG_NOSYSTEM=1)
  else
    printf '[credential]\n\thelper = %s/bin/recording-helper system\n' "$t" > "$t/system.gitconfig"
    sys=(GIT_CONFIG_SYSTEM="$t/system.gitconfig")
  fi
  local -a given
  give_token "$body"
  local -a envs=(env -i PATH="$t/bin:$PATH" HOME="$t/home" XDG_CONFIG_HOME="$t/xdg" "${sys[@]}"
                 RUNNER_TEMP="$t/temp" T="$t" ${given[@]+"${given[@]}"})

  if ! "${envs[@]}" bash --noprofile --norc -eo pipefail "$body" > "$t/step.out" 2>&1; then
    fail "$label: the fetch step exited non-zero: $(tail -3 "$t/step.out")"; return
  fi
  [ -f "$t/cargo.argv" ] || { fail "$label: the step did not run cargo"; return; }
  [ "$(tr '\n' ' ' < "$t/cargo.argv")" = "fetch --locked " ] \
    || fail "$label: cargo ran as: cargo $(tr '\n' ' ' < "$t/cargo.argv")"
  [ "$(cat "$t/cargo.cli")" = true ] || fail "$label: cargo does not fetch with git (CARGO_NET_GIT_FETCH_WITH_CLI)"
  if [ -s "$t/url.rewrites" ]; then
    local rw
    rw=$(cut -d' ' -f1 "$t/url.rewrites")
    fail "$label: git rewrites URLs: ${rw//$JOB/<job token>}"
  fi
  grep -qx "password=$JOB" "$t/cred" || fail "$label: git does not get the job's token: $(cat "$t/cred.err")"
  grep -q "approve failed" "$t/step.out" && fail "$label: git credential approve failed: $(cat "$t/cred.err")"
  grep -q 'run_command' "$t/git.trace" || fail "$label: git ran no credential helper (no run_command in its trace)"
  if [ -s "$t/recorded.log" ]; then
    fail "$label: a helper configured before the step was called: $(tr '\n' ' ' < "$t/recorded.log")"
  fi
  grep -q "$JOB" "$t/git.trace" && fail "$label: the token is on a command line git ran"
  grep -q "$JOB" "$t/cargo.argv" && fail "$label: the token is on cargo's command line"
  grep -q "$JOB" "$t/git.argv" && fail "$label: the token is on a git command line"
  grep -q "$JOB" "$t/step.out" && fail "$label: the step prints the token"
  local held
  held=$(grep -rl "$JOB" "$t/home" "$t/temp" "$t/xdg" 2>/dev/null | sed "s|^$t/||" | tr '\n' ' ')
  [ -n "$held" ] && fail "$label: a file the step left holds the token: $held"
  [ -e "$t/home/.gitconfig" ] && fail "$label: the step wrote ~/.gitconfig"

  # A failing cargo fails the step.
  if "${envs[@]}" FAKE_CARGO_RC=101 bash --noprofile --norc -eo pipefail "$body" > "$t/step-fail.out" 2>&1; then
    fail "$label: a failing cargo fetch did not fail the step"
  fi
  return 0
}

# Six cleanups at once on one ~/.gitconfig, ten times: none may fail, leave a
# temporary file, or lose a section of the account's.
run_concurrent_cleanup() {  # cleanup
  ran_concurrent=$((ran_concurrent + 1))
  local clean=$1
  local label t round i st left n m
  label="$(basename "$clean" .sh) [6 at once, rewrite$sb_note]"
  t="$work/run-$(basename "$clean" .sh)-concurrent$sb_tag"
  mkdir -p "$t/home" "$t/ref" "$t/temp0"
  # The rewrite state with sections of the account's after it (a longer file
  # keeps a cleanup busy longer).
  write_state "$t" rewrite
  for ((n = 1; n <= 200; n++)); do
    printf '[test-section "s%d"]\n\tkey = value %d\n' "$n" "$n"
  done >> "$t/home/.gitconfig"
  cp "$t/home/.gitconfig" "$t/initial"
  # What one cleanup alone leaves: what six at once must leave.
  cp "$t/initial" "$t/ref/.gitconfig"
  if ! env -i PATH="$PATH" HOME="$t/ref" GIT_CONFIG_NOSYSTEM=1 RUNNER_TEMP="$t/temp0" \
      "$step_bash" --noprofile --norc -eo pipefail "$clean" > "$t/clean0.out" 2>&1; then
    fail "$label: the cleanup alone exited non-zero: $(tail -3 "$t/clean0.out")"; return
  fi
  if grep -q "$OTHER" "$t/ref/.gitconfig" || [ "$(grep -c '^\[test-section ' "$t/ref/.gitconfig")" != 200 ]; then
    fail "$label: the cleanup alone did not leave the account's sections without the rewrite"; return
  fi
  for round in 1 2 3 4 5 6 7 8 9 10; do
    cp "$t/initial" "$t/home/.gitconfig"
    local -a pids=()
    for i in 1 2 3 4 5 6; do
      mkdir -p "$t/temp$i"
      env -i PATH="$PATH" HOME="$t/home" GIT_CONFIG_NOSYSTEM=1 RUNNER_TEMP="$t/temp$i" \
        "$step_bash" --noprofile --norc -eo pipefail "$clean" > "$t/clean$i.out" 2>&1 &
      pids+=("$!")
    done
    st=0
    for i in "${pids[@]}"; do wait "$i" || st=1; done
    [ "$st" = 0 ] || { fail "$label: a cleanup exited non-zero (round $round): $(cat "$t"/clean[1-6].out | tail -3)"; return; }
    left=""
    for i in "$t/home"/.[!.]* "$t/home"/*; do
      [ "$i" = "$t/home/.gitconfig" ] || left="$left${i##*/} "
    done
    [ -z "$left" ] || { fail "$label: round $round left $left"; return; }
    cmp -s "$t/ref/.gitconfig" "$t/home/.gitconfig" \
      || { fail "$label: ~/.gitconfig differs from one cleanup's (round $round: $(grep -c '' "$t/home/.gitconfig") lines, not $(grep -c '' "$t/ref/.gitconfig"))"; return; }
    m=$(file_mode "$t/home/.gitconfig")
    [ "$m" = 640 ] || { fail "$label: round $round changed the mode of ~/.gitconfig (640, now $m)"; return; }
  done
  return 0
}

# A cleanup whose copy of ~/.gitconfig cannot be written (here the file size
# limit, which breaks the write in the middle of the file): it must fail,
# leave the file as it was and no temporary file, and print only its error (a
# fixed text of the step, nothing expanded in it) and the shell's write error.
run_failed_write() {  # cleanup
  ran_failed=$((ran_failed + 1))
  local clean=$1
  local label t n x rc line said=0
  label="$(basename "$clean" .sh) [rewrite, the copy cannot be written$sb_note]"
  t="$work/run-$(basename "$clean" .sh)-failed-write$sb_tag"
  mkdir -p "$t/home" "$t/temp"
  write_state "$t" rewrite
  for ((n = 1; n <= 200; n++)); do
    printf '[test-section "s%d"]\n\tkey = value %d\n' "$n" "$n"
  done >> "$t/home/.gitconfig"
  cp "$t/home/.gitconfig" "$t/before"
  # 512-byte blocks; the output goes through a pipe, which the limit does not cover.
  ( trap '' XFSZ; ulimit -f 1; exec env -i PATH="$PATH" HOME="$t/home" GIT_CONFIG_NOSYSTEM=1 RUNNER_TEMP="$t/temp" \
      "$step_bash" --noprofile --norc -eo pipefail "$clean" ) 2>&1 | cat > "$t/clean.out"
  rc=${PIPESTATUS[0]}
  [ "$rc" != 0 ] || fail "$label: the cleanup exited 0"
  cmp -s "$t/before" "$t/home/.gitconfig" || fail "$label: the cleanup changed ~/.gitconfig"
  for x in "$t/home"/.gitconfig.*; do
    [ -e "$x" ] && fail "$label: the cleanup left $(basename "$x")"
  done
  [ "$(file_mode "$t/home/.gitconfig")" = 640 ] || fail "$label: the cleanup changed the mode of ~/.gitconfig"
  while IFS= read -r line; do
    case $line in
      *'write error'*) continue ;;
      '::error::'?*) if grep -qF -- "$line" "$clean"; then said=1; continue; fi ;;
    esac
    fail "$label: the cleanup printed a line of ~/.gitconfig, or a part of one: ${line//$OTHER/<the other token>}"
  done < "$t/clean.out"
  [ "$said" = 1 ] || fail "$label: the cleanup did not say why it failed: $(tail -2 "$t/clean.out")"
  return 0
}

# ${a[@]+"${a[@]}"}: an empty array is unbound under set -u in bash < 4.4 (macOS's).
# shellcheck disable=SC2016  # the child shell expands its own variable
for step_bash in "${step_bashes[@]}"; do
  sb_tag='' sb_note=''
  if [ "$step_bash" != bash ]; then
    sb_tag=-binbash
    sb_note=", $step_bash $("$step_bash" -c 'echo "$BASH_VERSION"')"
  fi
  for s in ${setups[@]+"${setups[@]}"}; do
    for c in ${cleans[@]+"${cleans[@]}"}; do
      for state in none plain rewrite rewrite-crlf rewrite-link rewrite-0444 rewrite-0400; do
        run_selfhosted "$s" "$c" "$state"
      done
    done
  done
  for c in ${cleans[@]+"${cleans[@]}"}; do
    run_concurrent_cleanup "$c"
    run_failed_write "$c"
  done
done
step_bash=bash sb_tag='' sb_note=''
# A hosted body runs under the shells its steps run it with (the step's
# shell:, the defaults, else bash; a container job's default, bash or sh).
hosted_runs=0
for h in ${hosted[@]+"${hosted[@]}"}; do
  read -r -a hsh < "${h%.sh}.shells" || hsh=()
  if [ "${#hsh[@]}" -eq 0 ]; then
    fail "$(basename "$h" .sh): no shell to run it with"
    continue
  fi
  hosted_runs=$((hosted_runs + 2 * ${#hsh[@]}))
  for state in none plain; do
    for sh in "${hsh[@]}"; do
      run_hosted "$h" "$state" "$sh"
    done
  done
done
for f in ${fetches[@]+"${fetches[@]}"}; do
  run_fetch "$f"
done

if [ -f "$work/identities" ] && [ "$(sort -u "$work/identities" | grep -c '')" != 1 ]; then
  fail "the setup steps set more than one identity: $(sort -u "$work/identities" | tr '\n' ' ')"
fi

# Every variant found ran, in every state, under every step bash.
nb=${#step_bashes[@]}
want="$(( ${#setups[@]} * ${#cleans[@]} * 7 * nb ))/${hosted_runs}/${#fetches[@]}/$(( ${#cleans[@]} * nb ))/$(( ${#cleans[@]} * nb ))"
if [ "$ran_selfhosted/$ran_hosted/$ran_fetch/$ran_concurrent/$ran_failed" != "$want" ]; then
  fail "ran $ran_selfhosted/$ran_hosted/$ran_fetch/$ran_concurrent/$ran_failed self-hosted/hosted/fetch/concurrent/failed-write runs, not $want"
fi

if [ "$fails" -gt 0 ]; then
  echo "test_git_credentials_steps: $fails failure(s). The steps:"
  # nullglob: with no step file the glob is empty, and a bare cat would
  # read the terminal.
  cat "$work"/*.where 2>/dev/null </dev/null | sed 's/^/  /'
  exit 1
fi
selfhosted="${#setups[@]} self-hosted setup x ${#cleans[@]} cleanup variant(s) x 7 states"
if [ "${#cleans[@]}" -gt 0 ]; then selfhosted="$selfhosted (+ 6 cleanups at once x 10, + a failed write)"; fi
# shellcheck disable=SC2016  # the child shell expands its own variable
if [ "$nb" -gt 1 ]; then selfhosted="$selfhosted, under bash $(bash -c 'echo "$BASH_VERSION"') and /bin/bash $(/bin/bash -c 'echo "$BASH_VERSION"')"; fi
untested_note=""
if [ "$untested" -gt 0 ]; then untested_note=", $untested run(s) UNTESTED (no pwsh here)"; fi
echo "test_git_credentials_steps: $selfhosted, ${#hosted[@]} hosted variant(s) x 2 states x their shell(s) (${hosted_runs} runs${untested_note}), ${#fetches[@]} fetch variant(s), the credential lint: OK"
