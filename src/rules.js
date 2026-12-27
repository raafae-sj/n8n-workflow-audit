/**
 * Rules for n8n-workflow-audit.
 *
 * Each rule is { id, severity, title, run(workflow) } and run() returns an
 * array of findings: { node?, path, message }. A finding never contains the
 * secret it matched — only where it is and what kind it looks like.
 */

export const SEVERITY_ORDER = { info: 0, low: 1, medium: 2, high: 3 };

const NODE_TYPES = {
  webhook: 'n8n-nodes-base.webhook',
  executeCommand: 'n8n-nodes-base.executeCommand',
  httpRequest: 'n8n-nodes-base.httpRequest',
  code: 'n8n-nodes-base.code',
};

export const SECRET_PATTERNS = [
  { id: 'telegram-bot-token', re: /\b\d{8,12}:[A-Za-z0-9_-]{35,}/, label: 'Telegram bot token' },
  { id: 'tailscale-key', re: /\btskey-[a-z]+-[A-Za-z0-9]+/, label: 'Tailscale auth/API key' },
  { id: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/, label: 'GitHub token' },
  { id: 'aws-access-key', re: /\bAKIA[0-9A-Z]{16}\b/, label: 'AWS access key ID' },
  { id: 'bearer-token', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}/, label: 'Bearer token' },
];

const SECRET_KEY = /^(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token|bot[_-]?token)$/i;

/** Walk every string in a value, yielding { value, path } with a dotted path. */
export function* walkStrings(value, path = []) {
  if (typeof value === 'string') {
    yield { value, path };
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) yield* walkStrings(value[i], [...path, i]);
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) yield* walkStrings(v, [...path, k]);
  }
}

const fmt = (path) => path.join('.');

const nodesOf = (workflow) => (Array.isArray(workflow?.nodes) ? workflow.nodes : []);

function nodeLabel(node, index) {
  return node?.name ? String(node.name) : `nodes[${index}]`;
}

const rules = [
  {
    id: 'secret-value',
    severity: 'high',
    title: 'A credential-shaped value is stored in the workflow JSON',
    run(workflow) {
      const findings = [];
      for (const [i, node] of nodesOf(workflow).entries()) {
        for (const { value, path } of walkStrings(node.parameters ?? {}, ['parameters'])) {
          for (const p of SECRET_PATTERNS) {
            if (p.re.test(value)) {
              findings.push({
                node: nodeLabel(node, i),
                path: fmt(path),
                message: `${p.label} found in a node parameter — move it to an n8n credential instead`,
              });
            }
          }
        }
      }
      for (const { value, path } of walkStrings(workflow?.pinData ?? {}, ['pinData'])) {
        for (const p of SECRET_PATTERNS) {
          if (p.re.test(value)) {
            findings.push({
              path: fmt(path),
              message: `${p.label} found in pinned data — clear pin data before exporting the workflow`,
            });
          }
        }
      }
      return findings;
    },
  },

  {
    id: 'secret-parameter',
    severity: 'medium',
    title: 'A password or token field has a literal value',
    run(workflow) {
      const findings = [];
      for (const [i, node] of nodesOf(workflow).entries()) {
        const scan = (obj, path) => {
          if (!obj || typeof obj !== 'object') return;
          for (const [k, v] of Object.entries(obj)) {
            const p = [...path, k];
            const knownSecret = typeof v === 'string' && SECRET_PATTERNS.some((pat) => pat.re.test(v));
            if (typeof v === 'string' && SECRET_KEY.test(k) && v.trim().length >= 8 && !v.includes('{{') && !v.startsWith('$') && !knownSecret) {
              findings.push({
                node: nodeLabel(node, i),
                path: fmt(p),
                message: `The "${k}" field contains a literal value — use a credential or an expression instead`,
              });
            } else if (v && typeof v === 'object') {
              scan(v, p);
            }
          }
        };
        scan(node.parameters ?? {}, ['parameters']);
      }
      return findings;
    },
  },

  {
    id: 'execute-command-node',
    severity: 'high',
    title: 'An Execute Command node can run shell commands on the host',
    run(workflow) {
      return nodesOf(workflow)
        .map((node, i) => ({ node, i }))
        .filter(({ node }) => node.type === NODE_TYPES.executeCommand)
        .map(({ node, i }) => ({
          node: nodeLabel(node, i),
          path: 'type',
          message: 'Execute Command runs arbitrary shell commands on the n8n host — check this node is intended and its input is trusted',
        }));
    },
  },

  {
    id: 'webhook-without-auth',
    severity: 'medium',
    title: 'A Webhook node accepts requests without authentication',
    run(workflow) {
      return nodesOf(workflow)
        .map((node, i) => ({ node, i }))
        .filter(({ node }) => node.type === NODE_TYPES.webhook)
        .filter(({ node }) => {
          const auth = node.parameters?.authentication;
          return auth === undefined || auth === null || String(auth).toLowerCase() === 'none' || auth === '';
        })
        .map(({ node, i }) => ({
          node: nodeLabel(node, i),
          path: 'parameters.authentication',
          message: 'Webhook has no authentication — anyone who knows the URL can trigger this workflow',
        }));
    },
  },

  {
    id: 'plain-http-url',
    severity: 'medium',
    title: 'A node calls an http:// URL',
    run(workflow) {
      const findings = [];
      const loopback = /^(localhost|127\.0\.0\.1|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal)(:\d+)?$/i;
      for (const [i, node] of nodesOf(workflow).entries()) {
        for (const { value, path } of walkStrings(node.parameters ?? {}, ['parameters'])) {
          for (const url of value.match(/https?:\/\/[^\s"'`<>]+/gi) ?? []) {
            if (!/^http:\/\//i.test(url)) continue;
            let host = '';
            try {
              host = new URL(url).host;
            } catch {
              host = '';
            }
            if (host && loopback.test(host)) continue;
            findings.push({
              node: nodeLabel(node, i),
              path: fmt(path),
              message: `Plain http:// URL to ${host || 'a remote host'} — use https://`,
            });
          }
        }
      }
      return findings;
    },
  },

  {
    id: 'code-reads-environment',
    severity: 'medium',
    title: 'A Code node reads the host environment',
    run(workflow) {
      return nodesOf(workflow)
        .map((node, i) => ({ node, i }))
        .filter(({ node }) => node.type === NODE_TYPES.code)
        .flatMap(({ node, i }) => {
          const code = `${node.parameters?.jsCode ?? ''}\n${node.parameters?.pythonCode ?? ''}`;
          if (!/\bprocess\.env\b|\$env\b|\bos\.environ\b/.test(code)) return [];
          return [{
            node: nodeLabel(node, i),
            path: 'parameters.jsCode',
            message: 'Code node reads the host environment — env values can end up in output or logs',
          }];
        });
    },
  },

  {
    id: 'http-without-error-handling',
    severity: 'low',
    title: 'An HTTP Request node has no error handling',
    run(workflow) {
      return nodesOf(workflow)
        .map((node, i) => ({ node, i }))
        .filter(({ node }) => node.type === NODE_TYPES.httpRequest)
        .filter(({ node }) => {
          const onError = node.onError;
          const handled = onError && onError !== 'stopWorkflow';
          return !handled && node.retryOnFail !== true;
        })
        .map(({ node, i }) => ({
          node: nodeLabel(node, i),
          path: 'onError',
          message: 'HTTP Request node stops the workflow on a failed request — set onError (Continue on Fail) or retryOnFail',
        }));
    },
  },
];

export const RULES = rules;
