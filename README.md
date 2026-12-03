# Agent Security Guardrails Lab

Laboratório em Node.js puro para demonstrar e testar **guardrails preventivos, governança de ferramentas e auditoria** em agentes de IA.

## O que este projeto implementa

- **Detecção de Prompt Injection e comandos destrutivos** (`analyzeInjection` / `detectInjection` em `src/guardrails.js`): normaliza texto (Unicode `NFKC`, remoção de caracteres zero-width e espaços extras) e bloqueia tentativas de sobrescrita de instruções, exfiltração e `rm -rf`.
- **Sanitização de segredos / DLP** (`sanitizeSecrets` e `sanitizeOutput`): mascara chaves AWS (`AKIA...`), tokens GitHub (`ghp_...`, etc.), JWTs, chaves privadas PEM e credenciais genéricas (`api_key`, `secret`, `token`, `password`) na entrada e na saída.
- **Política de menor privilégio sensível ao ambiente** (`evaluateAction`): controla permissões por ferramenta e ambiente (`dev`, `staging`, `prod`) entre `ALLOW`, `REQUIRE_APPROVAL` e `DENY` por padrão para ações fora da allowlist.
- **Fluxo Human-in-the-Loop** (`processAgentRequest` + `resolvePendingApproval` em `src/agentSimulator.js`): gera um `approvalId` único para ações críticas e exige aprovação ou rejeição explícita com identificação do aprovador.
- **Trilha de auditoria** (`logs/audit.log`): registra cada decisão com timestamp em formato JSON por linha.

## Estrutura do projeto

```text
agent-security-guardrails-lab/
├── examples/
│   └── scenarios.js          # Cenários de demonstração e fluxo de aprovação humana
├── src/
│   ├── agentSimulator.js     # Orquestração dos guardrails, aprovação humana e audit.log
│   └── guardrails.js         # Regras de sanitização, detecção de injeção e políticas
├── tests/
│   └── guardrails.test.js    # Suíte de testes automatizados (node:test)
├── .gitignore
└── package.json
```

## Como executar

Executar os cenários de demonstração:

```bash
npm start
# ou
node examples/scenarios.js
```

Executar a suíte de testes automatizados:

```bash
npm test
# ou
node --test
```

## Próximos passos possíveis

- Conectar um classificador semântico / LLM Guard em conjunto com as regras determinísticas para detectar ataques sem palavras-chave conhecidas.
- Integrar o simulador como middleware/proxy antes da execução real de ferramentas em um servidor MCP ou agente conectado a APIs externas.
