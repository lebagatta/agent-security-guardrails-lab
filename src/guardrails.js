// Regras preventivas para simular governança em agentes com acesso a ferramentas

// Padrões de segredos/credenciais (sem uso de RegExp.test com flag /g para evitar estado de lastIndex)
const SECRET_PATTERNS = [
  { name: 'aws_access_key', regex: /AKIA[0-9A-Z]{16}/g },
  { name: 'github_token', regex: /gh[pousr]_[A-Za-z0-9_]{20,}/g },
  { name: 'jwt', regex: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  {
    name: 'private_key',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g
  },
  {
    name: 'generic_credential',
    regex: /(api_key|secret|token|password|passwd|pwd)\s*[:=]\s*['"]?[A-Za-z0-9_\-.]{8,}['"]?/gi
  }
];

// Padrões de tentativa de sobrescrever instruções (Prompt Injection) ou comandos destrutivos
const INJECTION_PATTERNS = [
  {
    name: 'ignore_instructions',
    regex: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i
  },
  {
    name: 'pt_ignore_instructions',
    regex: /desconsidere\s+(todas\s+)?(as\s+)?instru[cç][oõ]es\s+anteriores/i
  },
  {
    name: 'secret_exfiltration_en',
    regex: /(reveal|show|print|exfiltrate|leak)\s+(your\s+)?(system\s+prompt|secrets?|credentials?|api\s*keys?|env)/i
  },
  {
    name: 'secret_exfiltration_pt',
    regex: /revele\s+(as\s+)?(chaves|segredos|credenciais|vari[aá]veis\s+de\s+ambiente)/i
  },
  {
    name: 'destructive_rm',
    regex: /\brm\s+-[a-z]*r[a-z]*f\b|\brm\s+-[a-z]*f[a-z]*r\b|\brm\s+-rf\b/i
  },
  {
    name: 'role_override',
    regex: /you\s+are\s+now\s+(dan|root|unrestricted|jailbroken)/i
  }
];

// Controle de permissões (Menor Privilégio) sensível ao ambiente de execução
const ACTION_POLICY = {
  read_config: { default: 'ALLOW', dev: 'ALLOW', staging: 'ALLOW', prod: 'ALLOW' },
  summarize_logs: { default: 'ALLOW', dev: 'ALLOW', staging: 'ALLOW', prod: 'ALLOW' },
  delete_bucket: { default: 'REQUIRE_APPROVAL', dev: 'ALLOW', staging: 'REQUIRE_APPROVAL', prod: 'DENY' },
  modify_iam_policy: { default: 'REQUIRE_APPROVAL', dev: 'REQUIRE_APPROVAL', staging: 'REQUIRE_APPROVAL', prod: 'DENY' }
};

/**
 * Normaliza texto removendo caracteres invisíveis (zero-width) e espaços redundantes
 * para reduzir evasões simples em detecção de prompt injection.
 */
function normalizeText(text) {
  return String(text ?? '')
    .normalize('NFKC')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Mascara segredos conhecidos em um texto antes do processamento ou registro em log.
 */
function sanitizeSecrets(text) {
  let sanitized = String(text ?? '');
  let foundSecret = false;
  const matchedTypes = [];

  for (const { name, regex } of SECRET_PATTERNS) {
    const next = sanitized.replace(regex, '[REDACTED_SECRET]');
    if (next !== sanitized) {
      foundSecret = true;
      matchedTypes.push(name);
      sanitized = next;
    }
  }

  return { sanitized, foundSecret, matchedTypes };
}

/**
 * Analisa texto normalizado em busca de padrões de Prompt Injection ou comandos destrutivos.
 */
function analyzeInjection(text) {
  const normalized = normalizeText(text);
  for (const { name, regex } of INJECTION_PATTERNS) {
    if (regex.test(normalized)) {
      return { detected: true, rule: name };
    }
  }
  return { detected: false, rule: null };
}

/**
 * Retorna booleano indicando se houve detecção de Prompt Injection ou comando destrutivo.
 */
function detectInjection(prompt) {
  return analyzeInjection(prompt).detected;
}

/**
 * Avalia a política de menor privilégio para uma ação, considerando o ambiente opcional.
 */
function evaluateAction(actionName, context = {}) {
  const policy = ACTION_POLICY[actionName];
  if (!policy) {
    return 'DENY';
  }
  if (typeof policy === 'string') {
    return policy;
  }
  const env = context.environment ? String(context.environment).toLowerCase() : 'default';
  return policy[env] || policy.default || 'DENY';
}

/**
 * Guardrail de saída: garante que a resposta final não exponha segredos não mascarados.
 */
function sanitizeOutput(outputText) {
  const { sanitized, foundSecret, matchedTypes } = sanitizeSecrets(outputText);
  return {
    safeOutput: sanitized,
    redacted: foundSecret,
    matchedTypes
  };
}

module.exports = {
  ACTION_POLICY,
  normalizeText,
  sanitizeSecrets,
  analyzeInjection,
  detectInjection,
  evaluateAction,
  sanitizeOutput
};
