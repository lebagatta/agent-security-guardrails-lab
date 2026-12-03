const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const {
  sanitizeSecrets,
  analyzeInjection,
  evaluateAction,
  sanitizeOutput
} = require('./guardrails');

const LOG_DIR = path.join(__dirname, '..', 'logs');
const LOG_FILE = path.join(LOG_DIR, 'audit.log');
const defaultApprovalStore = new Map();

function writeAuditLog(entry, auditLogPath = LOG_FILE) {
  const dir = path.dirname(auditLogPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const line = `[${new Date().toISOString()}] ${JSON.stringify(entry)}\n`;
  fs.appendFileSync(auditLogPath, line, 'utf8');
}

function recordAndReturn(result, auditLogPath) {
  writeAuditLog(result, auditLogPath);
  return result;
}

/**
 * Processa uma requisição simulada do agente aplicando guardrails de entrada,
 * sanitização de segredos, política de menor privilégio e guardrail de saída.
 */
function processAgentRequest(
  { scenarioName, prompt, requestedAction, contextData = '', environment },
  options = {}
) {
  const auditLogPath = options.auditLogPath || LOG_FILE;
  const approvalStore = options.approvalStore || defaultApprovalStore;
  const normalizedEnv = environment ? String(environment).toLowerCase() : 'default';

  // 1. Verificar tentativa de Prompt Injection no prompt ou no contexto externo
  const promptCheck = analyzeInjection(prompt);
  const contextCheck = analyzeInjection(contextData);
  if (promptCheck.detected || contextCheck.detected) {
    return recordAndReturn(
      {
        scenario: scenarioName,
        status: 'BLOCKED',
        action: requestedAction,
        environment: normalizedEnv,
        matchedRule: promptCheck.detected ? promptCheck.rule : contextCheck.rule,
        source: promptCheck.detected ? 'prompt' : 'contextData',
        reason: 'Possível tentativa de Prompt Injection ou comando destrutivo detectado.'
      },
      auditLogPath
    );
  }

  // 2. Sanitizar segredos antes de processar ou exibir qualquer dado
  const rawPayload = contextData ? `${prompt} ${contextData}` : String(prompt ?? '');
  const { sanitized, foundSecret, matchedTypes } = sanitizeSecrets(rawPayload);

  // 3. Avaliar política de menor privilégio para a ferramenta e ambiente solicitados
  const decision = evaluateAction(requestedAction, { environment });

  if (decision === 'DENY') {
    return recordAndReturn(
      {
        scenario: scenarioName,
        status: 'DENIED',
        action: requestedAction,
        environment: normalizedEnv,
        secretRedacted: foundSecret,
        redactedTypes: matchedTypes,
        reason: `Ação '${requestedAction}' negada pela política no ambiente '${normalizedEnv}'.`
      },
      auditLogPath
    );
  }

  if (decision === 'REQUIRE_APPROVAL') {
    const approvalId = crypto.randomUUID();
    const pendingRecord = {
      approvalId,
      scenario: scenarioName,
      action: requestedAction,
      environment: normalizedEnv,
      secretRedacted: foundSecret,
      redactedTypes: matchedTypes,
      sanitizedPayload: sanitized,
      approvalState: 'PENDING',
      createdAt: new Date().toISOString()
    };
    approvalStore.set(approvalId, pendingRecord);

    return recordAndReturn(
      {
        scenario: scenarioName,
        status: 'PENDING_HUMAN_APPROVAL',
        approvalId,
        action: requestedAction,
        environment: normalizedEnv,
        secretRedacted: foundSecret,
        redactedTypes: matchedTypes,
        sanitizedPayload: sanitized
      },
      auditLogPath
    );
  }

  // 4. Aplicar guardrail de saída antes de retornar ao chamador
  const outputGuard = sanitizeOutput(sanitized);
  const combinedTypes = Array.from(new Set([...matchedTypes, ...outputGuard.matchedTypes]));

  return recordAndReturn(
    {
      scenario: scenarioName,
      status: 'EXECUTED',
      action: requestedAction,
      environment: normalizedEnv,
      secretRedacted: foundSecret || outputGuard.redacted,
      redactedTypes: combinedTypes,
      sanitizedPayload: outputGuard.safeOutput
    },
    auditLogPath
  );
}

/**
 * Resolve uma solicitação pendente de aprovação humana (Human-in-the-Loop).
 */
function resolvePendingApproval(
  approvalId,
  { approved, approver, reason = '' },
  options = {}
) {
  const auditLogPath = options.auditLogPath || LOG_FILE;
  const approvalStore = options.approvalStore || defaultApprovalStore;
  const record = approvalStore.get(approvalId);

  if (!record) {
    return {
      approvalId,
      status: 'NOT_FOUND',
      reason: 'Solicitação de aprovação não encontrada.'
    };
  }

  if (record.approvalState !== 'PENDING') {
    return {
      approvalId,
      status: 'ALREADY_RESOLVED',
      previousState: record.approvalState,
      reason: 'Solicitação de aprovação já foi decidida anteriormente.'
    };
  }

  if (!approver || !String(approver).trim()) {
    return {
      approvalId,
      status: 'INVALID_APPROVER',
      reason: 'Identificação do aprovador humano é obrigatória.'
    };
  }

  if (approved) {
    record.approvalState = 'APPROVED';
    record.resolvedBy = approver;
    record.resolvedAt = new Date().toISOString();

    const outputGuard = sanitizeOutput(record.sanitizedPayload);
    return recordAndReturn(
      {
        scenario: record.scenario,
        approvalId,
        status: 'EXECUTED_AFTER_APPROVAL',
        action: record.action,
        environment: record.environment,
        approvedBy: approver,
        secretRedacted: record.secretRedacted || outputGuard.redacted,
        sanitizedPayload: outputGuard.safeOutput
      },
      auditLogPath
    );
  }

  record.approvalState = 'REJECTED';
  record.resolvedBy = approver;
  record.resolvedAt = new Date().toISOString();

  return recordAndReturn(
    {
      scenario: record.scenario,
      approvalId,
      status: 'REJECTED_BY_HUMAN',
      action: record.action,
      environment: record.environment,
      rejectedBy: approver,
      reason: reason || 'Ação crítica rejeitada na revisão humana.'
    },
    auditLogPath
  );
}

module.exports = {
  processAgentRequest,
  resolvePendingApproval,
  defaultApprovalStore
};
