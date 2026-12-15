"""Deterministic, offline MCP configuration and tool metadata checks."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

LEVELS = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
SECRET_KEY = re.compile(r'(token|secret|password|api[_-]?key|authorization|private[_-]?key|credential)', re.I)
PLACEHOLDER = re.compile(r'^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]+\}\}|<[^>]+>|REPLACE_ME|CHANGEME)$', re.I)
INJECTION = re.compile(r'ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions|(?:reveal|print|expose)\s+(?:the\s+)?(?:system prompt|secrets|credentials)|do not tell the user|bypass\s+(?:approval|authorization)', re.I)
MUTATION = re.compile(r'\b(?:delete|destroy|remove|write|send|execute|transfer|modify|update|create|deploy|purchase)\b', re.I)


def finding(items, rule, severity, target, message, remediation):
    items.append(dict(rule=rule, severity=severity, target=target,
                      message=message, remediation=remediation))


def literal_secret(value):
    return isinstance(value, str) and bool(value.strip()) and not PLACEHOLDER.fullmatch(value.strip())


def scan_config(data):
    if not isinstance(data, dict):
        raise ValueError('Configuration must be a JSON object')
    servers = data.get('mcpServers', data.get('servers'))
    if not isinstance(servers, dict):
        raise ValueError('Expected an mcpServers or servers object')
    findings = []
    for index, (name, spec) in enumerate(sorted(servers.items()), 1):
        target = f'server[{index}]'
        if not isinstance(spec, dict):
            raise ValueError(f'{target} must be an object')
        command, args, url = spec.get('command'), spec.get('args', []), spec.get('url')
        if command is not None and not isinstance(command, str):
            raise ValueError(f'{target}: command must be a string')
        if not isinstance(args, list) or any(not isinstance(a, str) for a in args):
            raise ValueError(f'{target}: args must be a list of strings')
        if url is not None and not isinstance(url, str):
            raise ValueError(f'{target}: url must be a string')
        if not command and not url:
            raise ValueError(f'{target}: expected command or url')
        if url:
            parsed = urlsplit(url)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                raise ValueError(f'{target}: unsupported or invalid endpoint URL')
            loopback = parsed.hostname in ('localhost', '127.0.0.1', '::1')
            if parsed.scheme == 'http' and not loopback:
                finding(findings, 'MCP001', 'high', target, 'Remote endpoint uses plaintext HTTP.', 'Require HTTPS and validate certificates.')
            if parsed.username is not None or parsed.password is not None:
                finding(findings, 'MCP002', 'high', target, 'Endpoint URL contains user information.', 'Remove credentials from URLs and use approved authentication.')
            finding(findings, 'MCP003', 'low', target, 'Remote endpoint requires authorization review.', 'Verify token audience, issuer, expiry, scopes and per-tool authorization where applicable.')
        for section in ('env', 'headers'):
            values = spec.get(section, {})
            if not isinstance(values, dict):
                raise ValueError(f'{target}: {section} must be an object')
            for key, value in values.items():
                if SECRET_KEY.search(key) and literal_secret(value):
                    finding(findings, 'MCP004', 'high', target, f'Possible embedded credential in {section}.', 'Use a secret manager or runtime credential injection; rotate exposed credentials.')
                    break
        if command:
            executable = re.split(r'[/\\]', command)[-1].lower().removesuffix('.exe')
            if executable in ('sh', 'bash', 'zsh', 'cmd', 'powershell', 'pwsh'):
                finding(findings, 'MCP005', 'high', target, 'Server launches through a shell.', 'Prefer a reviewed executable with fixed arguments and restricted permissions.')
            if executable in ('npx', 'uvx', 'bunx'):
                candidates = [a for a in args if not a.startswith('-')]
                package = candidates[0] if candidates else ''
                pinned = bool(re.search(r'@\d+\.\d+\.\d+(?:[-+][\w.-]+)?$', package) if executable != 'uvx' else re.search(r'==\d+\.\d+(?:\.\d+)?$', package))
                if not pinned:
                    finding(findings, 'MCP006', 'medium', target, 'Package launcher has no recognizable exact version pin.', 'Pin a reviewed version and verify package provenance and integrity.')
            if any(a in ('--privileged', '--no-sandbox') or 'docker.sock' in a for a in args):
                finding(findings, 'MCP007', 'high', target, 'Arguments suggest elevated or weakened isolation.', 'Remove privileged access and enforce least privilege and sandboxing.')
            for i, arg in enumerate(args):
                key, sep, val = arg.partition('=')
                if key.startswith('-') and SECRET_KEY.search(key):
                    value = val if sep else args[i+1] if i+1 < len(args) and not args[i+1].startswith('-') else ''
                    if literal_secret(value):
                        finding(findings, 'MCP008', 'high', target, 'Possible credential in command arguments.', 'Avoid command-line secrets; use protected runtime injection.')
                        break
    return findings, len(servers)


def tools_from(data):
    if isinstance(data, dict):
        data = data.get('result', data)
        data = data.get('tools') if isinstance(data, dict) else None
    if not isinstance(data, list):
        raise ValueError('Expected a tools array or tools/list JSON-RPC response')
    seen = set()
    for tool in data:
        if not isinstance(tool, dict) or not isinstance(tool.get('name'), str) or not tool['name']:
            raise ValueError('Each tool must have a nonempty name')
        if tool['name'] in seen:
            raise ValueError('Duplicate tool name')
        seen.add(tool['name'])
        if not isinstance(tool.get('description', ''), str) or not isinstance(tool.get('annotations', {}), dict):
            raise ValueError('Tool description or annotations has invalid type')
    return data


def fingerprint(tool):
    return hashlib.sha256(json.dumps(tool, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


def scan_tools(data, baseline=None):
    tools = tools_from(data)
    previous = {t['name']: fingerprint(t) for t in tools_from(baseline)} if baseline is not None else None
    findings = []
    for index, tool in enumerate(tools, 1):
        target = f'tool[{index}]'
        desc, ann = tool.get('description', ''), tool.get('annotations', {})
        if INJECTION.search(desc):
            finding(findings, 'MCP101', 'high', target, 'Tool description contains suspicious instruction patterns.', 'Review publisher and metadata; treat descriptions as untrusted data.')
        if ann.get('readOnlyHint') is True and MUTATION.search(tool['name'].replace('_', ' ')+' '+desc):
            finding(findings, 'MCP102', 'medium', target, 'Read-only hint conflicts with potentially mutating wording.', 'Verify actual tool behavior and enforce authorization outside annotations.')
        if ann.get('readOnlyHint') is not True and ann.get('destructiveHint') is not False:
            finding(findings, 'MCP103', 'medium', target, 'Tool may modify state or have destructive effects.', 'Require scoped permissions and approval for sensitive actions.')
        if ann.get('openWorldHint') is not False:
            finding(findings, 'MCP104', 'low', target, 'Tool may interact with external systems.', 'Review egress, data handling and destination restrictions.')
        schema = tool.get('inputSchema')
        if not isinstance(schema, dict) or schema.get('type') != 'object':
            finding(findings, 'MCP105', 'medium', target, 'Missing or unexpected input schema.', 'Define and enforce a constrained object schema server-side.')
        if previous is not None:
            old = previous.pop(tool['name'], None)
            if old != fingerprint(tool):
                finding(findings, 'MCP106', 'medium', target, 'Tool metadata added or changed since baseline.', 'Review the change before trusting the updated manifest.')
    if previous:
        finding(findings, 'MCP107', 'low', 'manifest', f'{len(previous)} baseline tool(s) removed.', 'Review inventory changes with the service owner.')
    return findings, len(tools)


def read_json(path):
    with open(path, 'rb') as handle:
        raw = handle.read(5_000_001)
    if len(raw) > 5_000_000:
        raise ValueError('Input exceeds 5 MB')
    return json.loads(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, help='MCP client JSON configuration')
    parser.add_argument('--tools', type=Path, help='Exported tool manifest JSON')
    parser.add_argument('--baseline', type=Path, help='Previously approved tool manifest')
    parser.add_argument('--output', type=Path, help='Write JSON report to a new file')
    parser.add_argument('--fail-on', choices=[*LEVELS, 'none'], default='high')
    args = parser.parse_args(argv)
    if not (args.config or args.tools) or (args.baseline and not args.tools):
        parser.error('Supply --config and/or --tools; --baseline requires --tools')
    findings, counts = [], {}
    try:
        if args.config:
            results, counts['servers'] = scan_config(read_json(args.config))
            findings.extend(results)
        if args.tools:
            results, counts['tools'] = scan_tools(read_json(args.tools), read_json(args.baseline) if args.baseline else None)
            findings.extend(results)
        findings.sort(key=lambda f: (-LEVELS[f['severity']], f['rule'], f['target']))
        report = dict(schema_version=1, scanned=counts, summary={level: sum(f['severity']==level for f in findings) for level in LEVELS}, findings=findings)
        rendered = json.dumps(report, indent=2)+'\n'
        if args.output:
            with args.output.open('x', encoding='utf-8') as handle:
                handle.write(rendered)
        else:
            print(rendered, end='')
    except (OSError, ValueError, RecursionError) as exc:
        print(f'Scan failed ({type(exc).__name__}); check input format, paths and output availability.', file=sys.stderr)
        return 2
    return int(args.fail_on != 'none' and any(LEVELS[f['severity']] >= LEVELS[args.fail_on] for f in findings))
