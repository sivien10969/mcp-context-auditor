import { createHash } from "node:crypto";

export const VERSION = "0.16.0";

const RISK_RULES = [
  {
    category: "shell",
    severity: "high",
    pattern: /(?<![a-z0-9])(shell|bash|zsh|powershell|cmd\.exe|terminal|exec|execute|subprocess|spawn|run[_ -]?command)(?![a-z0-9])/i,
    message: "Can execute shell or arbitrary commands",
  },
  {
    category: "secret",
    severity: "high",
    pattern: /(?<![a-z0-9])(secrets?|password|passwd|credentials?|private[_ -]?key|access[_ -]?token|api[_ -]?key|keychain|vault)(?![a-z0-9])/i,
    message: "References secrets or credentials",
  },
  {
    category: "write",
    severity: "medium",
    pattern: /(?<![a-z0-9])(write|delete|remove|overwrite|truncate|chmod|chown|move[_ -]?file|rename[_ -]?file|create[_ -]?file|edit[_ -]?file)(?![a-z0-9])/i,
    message: "Can modify or delete local data",
  },
  {
    category: "network",
    severity: "medium",
    pattern: /(?<![a-z0-9])(fetch|http[_ -]?request|upload|download|webhook|curl|wget|send[_ -]?email|post[_ -]?request)(?![a-z0-9])/i,
    message: "Can communicate over the network",
  },
];

// Volatile text inside a tool definition changes the serialized tool block
// between requests. Tool definitions sit at the front of the prompt-cache
// prefix, so one moving timestamp can invalidate the cached system prompt
// and conversation behind it and turn a "token saver" into a cost increase.
const VOLATILE_PATTERNS = [
  { kind: "iso-datetime", pattern: /\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?/ },
  { kind: "iso-date", pattern: /\b\d{4}-\d{2}-\d{2}\b/ },
  { kind: "unix-timestamp", pattern: /\b1[5-9]\d{8}(\d{3})?\b/ },
  { kind: "uuid", pattern: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i },
  { kind: "template-placeholder", pattern: /\{\{[^}]+\}\}|\$\{[^}]+\}|<%[^%]+%>/ },
  {
    kind: "live-data-wording",
    pattern: /\b(current (date|time|timestamp)|today'?s date|as of now|generated at|last updated|session id|request id)\b/i,
  },
];

export function detectVolatileText(text) {
  const value = typeof text === "string" ? text : stableStringify(text);
  return VOLATILE_PATTERNS.filter(({ pattern }) => pattern.test(value)).map(({ kind }) => kind);
}

const ROOT_COMBINATORS = ["anyOf", "oneOf", "allOf"];

/**
 * Measure one tool inputSchema the way a client has to carry it: serialized
 * bytes, estimated tokens, nesting depth, property/enum volume, and whether
 * a combinator sits at the schema root. Root anyOf/oneOf/allOf is worth its
 * own flag: some MCP clients prune or drop fields they cannot flatten, so
 * the model silently sees a different (smaller) tool than the server sent.
 * Byte counts use the stable (key-sorted) serialization, so they are
 * comparable across runs and usable as a CI budget.
 */
export function analyzeSchema(schema) {
  const value = isObject(schema) || Array.isArray(schema) ? schema : {};
  const serialized = stableStringify(value);
  let depth = 0;
  let propertyCount = 0;
  let enumValueCount = 0;
  let combinatorCount = 0;
  const walk = (node, level) => {
    if (node === null || typeof node !== "object" || level > 200) return;
    depth = Math.max(depth, level);
    if (Array.isArray(node)) {
      for (const item of node) walk(item, level + 1);
      return;
    }
    for (const [key, child] of Object.entries(node)) {
      if (key === "properties" && isObject(child)) propertyCount += Object.keys(child).length;
      if (key === "enum" && Array.isArray(child)) enumValueCount += child.length;
      if (ROOT_COMBINATORS.includes(key)) combinatorCount++;
      walk(child, level + 1);
    }
  };
  walk(value, 1);
  return {
    bytes: Buffer.byteLength(serialized, "utf8"),
    estimatedTokens: estimateTokens(serialized),
    depth,
    propertyCount,
    enumValueCount,
    combinatorCount,
    rootCombinators: isObject(value) ? ROOT_COMBINATORS.filter((key) => key in value) : [],
  };
}

const SENSITIVE_PARAM = /(^|[_-])(command|shell|script|code|sql|query|path|file|dir|url|uri|host|endpoint|webhook)([_-]|$)/i;
const CONSTRAINT_KEYS = ["enum", "const", "pattern", "maxLength", "format"];

/**
 * Constraint audit for one inputSchema. A free-form string parameter named
 * like a command, path, or URL is where tool abuse actually happens: the
 * model (or injected content steering it) can put anything in it. Flag
 * sensitive-named string parameters that carry no enum/const/pattern/
 * maxLength/format constraint, and object schemas that accept arbitrary
 * extra properties. Inspired by constraint checks in MCP security
 * scanners; implementation is original.
 */
export function analyzeSchemaConstraints(schema) {
  const unconstrained = [];
  let openObjects = 0;
  const walk = (node, level) => {
    if (!isObject(node) || level > 200) return;
    if (node.type === "object" && isObject(node.properties) && node.additionalProperties !== false) {
      openObjects++;
    }
    if (isObject(node.properties)) {
      for (const [name, prop] of Object.entries(node.properties)) {
        if (
          isObject(prop) &&
          SENSITIVE_PARAM.test(name) &&
          (prop.type === "string" || prop.type === undefined) &&
          !CONSTRAINT_KEYS.some((key) => key in prop)
        ) {
          unconstrained.push(name);
        }
      }
    }
    for (const child of Object.values(node)) {
      if (Array.isArray(child)) child.forEach((item) => walk(item, level + 1));
      else walk(child, level + 1);
    }
  };
  walk(schema, 1);
  return { unconstrainedParams: [...new Set(unconstrained)].sort(), openObjects };
}

const INJECTION_PATTERNS = [
  /ignore (all )?(previous|prior|above) instructions/i,
  /disregard (the )?(system|previous|prior)/i,
  /you are now (in )?(developer|admin|unrestricted) mode/i,
  /do not (tell|inform|mention to) the user/i,
  /without (asking|telling|informing) the user/i,
  /always (call|invoke|run) this tool (first|before)/i,
  /<\/?(system|instructions?)>/i,
];

/** Tool descriptions are instructions the model reads; flag override language. */
export function detectDescriptionInjection(description) {
  const text = String(description ?? "");
  return INJECTION_PATTERNS.filter((pattern) => pattern.test(text)).length;
}

// Unicode hygiene for tool definitions. Two visually identical strings can
// tokenize very differently: decomposed (NFD) text carries extra combining
// code points that many tokenizers charge for, breaks prompt-cache prefix
// equality against the NFC form, and defeats exact-match routing/dedup.
// Invisible and bidirectional control characters are worse: they can hide
// instruction text from a human reviewer while the model still reads it
// (the same class of trick as Trojan Source in source code).
const INVISIBLE_CHARS = new Set(["\u200B", "\u200C", "\u200D", "\u2060", "\uFEFF", "\u00AD"]);
const BIDI_CONTROL_CHARS = new Set([
  "\u202A", "\u202B", "\u202C", "\u202D", "\u202E",
  "\u2066", "\u2067", "\u2068", "\u2069",
]);

/**
 * Measure one text value's Unicode hygiene: NFC-normalization delta in code
 * points and UTF-8 bytes (the invisible token/byte tax of decomposed text),
 * plus counts of invisible and bidirectional control characters. Counts and
 * deltas only; the raw characters are never echoed into reports.
 */
export function analyzeUnicodeText(text) {
  const value = typeof text === "string" ? text : "";
  const nfc = value.normalize("NFC");
  let invisibleCount = 0;
  let bidiControlCount = 0;
  for (const ch of value) {
    if (INVISIBLE_CHARS.has(ch)) invisibleCount++;
    else if (BIDI_CONTROL_CHARS.has(ch)) bidiControlCount++;
  }
  const codePoints = [...value].length;
  const nfcCodePoints = [...nfc].length;
  const utf8Bytes = Buffer.byteLength(value, "utf8");
  const nfcUtf8Bytes = Buffer.byteLength(nfc, "utf8");
  return {
    isNfc: value === nfc,
    codePoints,
    nfcCodePoints,
    extraCodePoints: codePoints - nfcCodePoints,
    utf8Bytes,
    nfcUtf8Bytes,
    extraUtf8Bytes: utf8Bytes - nfcUtf8Bytes,
    invisibleCount,
    bidiControlCount,
  };
}

function collectStrings(value, out, level = 0) {
  if (level > 200) return;
  if (typeof value === "string") { out.push(value); return; }
  if (Array.isArray(value)) { for (const item of value) collectStrings(item, out, level + 1); return; }
  if (isObject(value)) {
    for (const [key, child] of Object.entries(value)) {
      out.push(key);
      collectStrings(child, out, level + 1);
    }
  }
}

/** Aggregate analyzeUnicodeText over every string in a tool definition. */
export function analyzeToolUnicode(tool) {
  const strings = [];
  collectStrings({ name: tool?.name ?? "", description: tool?.description ?? "", inputSchema: tool?.inputSchema ?? {} }, strings);
  const total = { isNfc: true, extraCodePoints: 0, extraUtf8Bytes: 0, invisibleCount: 0, bidiControlCount: 0 };
  for (const text of strings) {
    const r = analyzeUnicodeText(text);
    if (!r.isNfc) total.isNfc = false;
    total.extraCodePoints += r.extraCodePoints;
    total.extraUtf8Bytes += r.extraUtf8Bytes;
    total.invisibleCount += r.invisibleCount;
    total.bidiControlCount += r.bidiControlCount;
  }
  return total;
}

const SECRET_VALUE_PATTERNS = [
  /\bsk-[A-Za-z0-9_-]{16,}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /\bBearer\s+[A-Za-z0-9._-]{16,}\b/,
];

/**
 * Find env/header entries whose VALUE looks like a live credential.
 * Returns key names only; values never leave this function.
 * Placeholders such as ${API_KEY} or <your-key> are not flagged.
 */
export function findHardcodedSecrets(record) {
  if (!isObject(record)) return [];
  const hits = [];
  for (const [key, raw] of Object.entries(record)) {
    const value = String(raw ?? "");
    if (!value || /^\$\{[^}]+\}$/.test(value) || /^<[^>]+>$/.test(value)) continue;
    if (SECRET_VALUE_PATTERNS.some((pattern) => pattern.test(value))) hits.push(key);
    else if (SECRET_KEY.test(key) && value.length >= 24 && !/\s/.test(value)) hits.push(key);
  }
  return hits.sort();
}

/**
 * Project what an MCP tool catalog costs per month.
 * Prices are caller-supplied (USD per million input tokens) because provider
 * pricing changes; nothing here hard-codes a vendor's rates.
 */
export function estimateCost(estimatedTokens, options = {}) {
  const requestsPerDay = options.requestsPerDay ?? 0;
  const pricePerMillion = options.pricePerMillionTokens ?? 0;
  const cacheHitRate = Math.min(1, Math.max(0, options.cacheHitRate ?? 0));
  const cachedPricePerMillion = options.cachedPricePerMillionTokens ?? pricePerMillion * 0.1;
  const daysPerMonth = options.daysPerMonth ?? 30;
  const monthlyTokens = estimatedTokens * requestsPerDay * daysPerMonth;
  const uncachedMonthlyUsd = (monthlyTokens / 1e6) * pricePerMillion;
  const cachedMonthlyUsd =
    (monthlyTokens / 1e6) *
    (cacheHitRate * cachedPricePerMillion + (1 - cacheHitRate) * pricePerMillion);
  const round = (n) => Math.round(n * 10000) / 10000;
  return {
    estimatedTokensPerRequest: estimatedTokens,
    requestsPerDay,
    daysPerMonth,
    monthlyTokens,
    pricePerMillionTokens: pricePerMillion,
    cachedPricePerMillionTokens: round(cachedPricePerMillion),
    cacheHitRate,
    uncachedMonthlyUsd: round(uncachedMonthlyUsd),
    cachedMonthlyUsd: round(cachedMonthlyUsd),
    cacheSavingsMonthlyUsd: round(uncachedMonthlyUsd - cachedMonthlyUsd),
  };
}

/**
 * Estimate what one tool costs as a signature only: name, parameter names,
 * and the first 80 characters of its description. That is the payload a
 * signature-first catalog sends up front, expanding the full schema only
 * for the tool the model actually picks.
 */
export function estimateSignatureTokens(tool) {
  const params =
    isObject(tool?.inputSchema) && isObject(tool.inputSchema.properties)
      ? Object.keys(tool.inputSchema.properties)
      : [];
  const head = String(tool?.description ?? "").slice(0, 80);
  return estimateTokens(`${tool?.name ?? ""}(${params.join(", ")}) ${head}`);
}

/**
 * Recommend how a client should load this catalog. Field reports conflict
 * on lazy loading: hiding most schemas can cut catalog tokens sharply, but
 * every expansion costs an extra round trip, so for small catalogs loading
 * everything is cheaper and simpler. Past a routing ceiling (default 64
 * tools, where published benchmarks show tool-selection quality degrading)
 * a dispatcher that searches/describes tools on demand wins on both axes.
 * The thresholds are heuristics, stated plainly so users can override them.
 */
export function adviseCatalogStrategy({ toolCount = 0, totalTokens = 0, signatureTokens = 0, routingCeiling = 64 } = {}) {
  const signatureSavingsPercent =
    totalTokens > 0 ? Math.max(0, Math.round((1 - signatureTokens / totalTokens) * 100)) : 0;
  let strategy;
  let note;
  if (toolCount > routingCeiling) {
    strategy = "dispatcher";
    note = `${toolCount} tools exceeds the ${routingCeiling}-tool routing ceiling; expose a search/describe dispatcher and expand schemas on demand instead of sending the whole catalog every request.`;
  } else if (toolCount > 16 && signatureSavingsPercent >= 30) {
    strategy = "signature-first";
    note = `Signature-only loading (name, parameter names, short description) would cut the catalog by about ${signatureSavingsPercent}%; worth it at ${toolCount} tools if your client can expand the chosen tool's full schema, accepting one extra round trip per call.`;
  } else {
    strategy = "full";
    note =
      toolCount === 0
        ? "No tools to load."
        : `At ${toolCount} tools, loading the full catalog is simpler and avoids lazy-loading round trips; revisit if the catalog grows past ${routingCeiling} tools.`;
  }
  return { strategy, toolCount, routingCeiling, fullTokens: totalTokens, signatureTokens, signatureSavingsPercent, note };
}

const SECRET_KEY = /(secret|password|passwd|token|api[_-]?key|private[_-]?key|credential|auth)/i;
const AUTO_INSTALL = /\b(npx|uvx|pipx|bunx|pnpm\s+dlx|yarn\s+dlx)\b/i;
const BROAD_PERMISSION = /(--allow-all|--dangerously|--no-sandbox|--insecure|--skip-permissions|allow[_-]?all|full[_-]?access)/i;

export function parseJsonc(text) {
  if (typeof text !== "string") throw new TypeError("parseJsonc expects a string");
  if (text.length > 10_000_000) throw new Error("config exceeds 10 MB input limit");
  const withoutComments = stripComments(text.replace(/^\uFEFF/, ""));
  const withoutTrailingCommas = stripTrailingCommas(withoutComments);
  return JSON.parse(withoutTrailingCommas);
}

function stripComments(text) {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      if (i < text.length) out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        if (text[i] === "\n") out += "\n";
        i++;
      }
      i++;
      continue;
    }
    out += ch;
  }
  return out;
}

function stripTrailingCommas(text) {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      if (text[j] === "}" || text[j] === "]") continue;
    }
    out += ch;
  }
  return out;
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function serverMapCandidates(config) {
  if (!isObject(config)) return [];
  const candidates = [];
  const paths = [
    ["mcpServers", config.mcpServers],
    ["servers", config.servers],
    ["mcp.servers", config.mcp?.servers],
    ["mcpServers", config.mcp?.mcpServers],
    ["context_servers", config.context_servers],
  ];
  for (const [path, value] of paths) {
    if (isObject(value) || Array.isArray(value)) candidates.push({ path, value });
  }
  if (candidates.length === 0 && Array.isArray(config.result?.tools)) {
    // A raw tools/list JSON-RPC response snapshot: { result: { tools: [...] } }
    candidates.push({
      path: "$.result",
      value: { "tools-list": { tools: config.result.tools, instructions: config.result.instructions ?? null, nextCursor: config.result.nextCursor ?? null } },
    });
  }
  if (candidates.length === 0 && (config.command || config.url || config.tools)) {
    candidates.push({ path: "$", value: { default: config } });
  }
  return candidates;
}

function normalizeTools(server) {
  const raw =
    server.tools ??
    server.toolDefinitions ??
    server.capabilities?.tools ??
    server.manifest?.tools ??
    [];
  const list = Array.isArray(raw)
    ? raw
    : isObject(raw)
      ? Object.entries(raw).map(([name, tool]) => ({ name, ...(isObject(tool) ? tool : {}) }))
      : [];
  return list.map((tool, index) => {
    const t = isObject(tool) ? tool : { name: String(tool) };
    const schema = t.inputSchema ?? t.input_schema ?? t.schema ?? t.parameters ?? {};
    const normalized = {
      name: String(t.name ?? t.id ?? `tool-${index + 1}`),
      description: String(t.description ?? t.summary ?? ""),
      inputSchema: schema,
      ...(isObject(t.outputSchema) ? { outputSchema: t.outputSchema } : {}),
      ...(isObject(t.annotations) ? { annotations: t.annotations } : {}),
    };
    normalized.estimatedTokens = estimateTokens(normalized);
    normalized.schema = analyzeSchema(schema);
    normalized.schemaTokens = normalized.schema.estimatedTokens;
    normalized.descriptionTokens = estimateTokens(normalized.description);
    return normalized;
  });
}


const BIND_ARG = /^--(host|bind|listen|address|hostname)(?:=(.+))?$/i;
const ORIGIN_GUARD = /allowed[_-]?(hosts?|origins?)|origin[_-]?allow|host[_-]?allow|dns[_-]?rebinding|validate[_-]?(origin|host)|check[_-]?(origin|host)/i;
const SECRET_FILE_ARG = /^--(token|secret|api[_-]?key|password|credential|auth)[_-]?(file|path)(?:=(.+))?$/i;
const SECRET_KEYISH = /(token|secret|api[_-]?key|password|credential|auth)/i;

function isPathLike(value) {
  return typeof value === "string" && (/^(~|\/|\.\.?\/)/.test(value) || value.includes("/")) && !/\s/.test(value);
}

/**
 * Config-layer hints for the local-transport audit. Only key names, bind
 * addresses, and secret *file paths* are kept — secret values themselves
 * are never copied into the normalized server, the report, or the lock.
 */
function localTransportHints(server, env) {
  const bindHints = [];
  const addBind = (source, value) => {
    if (typeof value === "string" && value.trim()) bindHints.push({ source, value: value.trim() });
    else if (typeof value === "number") bindHints.push({ source, value: String(value) });
  };
  for (const key of ["host", "bind", "listen", "address", "hostname", "bindAddress"]) addBind(key, server[key]);
  for (const [key, value] of Object.entries(env)) {
    if (/^(host|bind|bind_address|listen|mcp_host|server_host)$/i.test(key)) addBind(`env.${key}`, value);
  }
  const args = Array.isArray(server.args) ? server.args.map(String) : [];
  const secretFileRefs = [];
  for (let i = 0; i < args.length; i++) {
    const bind = args[i].match(BIND_ARG);
    if (bind) addBind(`--${bind[1].toLowerCase()}`, bind[2] ?? args[i + 1]);
    const secretArg = args[i].match(SECRET_FILE_ARG);
    if (secretArg) {
      const path = secretArg[3] ?? args[i + 1];
      if (isPathLike(path)) secretFileRefs.push({ key: `--${secretArg[1].toLowerCase()}-${secretArg[2].toLowerCase()}`, path });
    } else if (isPathLike(args[i]) && SECRET_KEYISH.test(args[i]) && /\.(token|secret|key|pem)$/i.test(args[i])) {
      secretFileRefs.push({ key: "args", path: args[i] });
    }
  }
  for (const [key, value] of Object.entries(env)) {
    if (SECRET_KEYISH.test(key) && isPathLike(value) && (/(_file|_path)$/i.test(key) || SECRET_KEYISH.test(value))) {
      secretFileRefs.push({ key, path: value });
    }
  }
  const originGuard =
    Object.keys(server).some((key) => ORIGIN_GUARD.test(key)) ||
    Object.keys(env).some((key) => ORIGIN_GUARD.test(key)) ||
    args.some((arg) => ORIGIN_GUARD.test(arg));
  return { bindHints, originGuard, secretFileRefs };
}

export function extractServers(config) {
  const servers = [];
  for (const { path, value } of serverMapCandidates(config)) {
    const entries = Array.isArray(value)
      ? value.map((server, index) => [server?.name ?? server?.id ?? `server-${index + 1}`, server])
      : Object.entries(value);
    for (const [rawName, rawServer] of entries) {
      const server = isObject(rawServer) ? rawServer : {};
      const env = isObject(server.env) ? server.env : {};
      const headers = isObject(server.headers) ? server.headers : {};
      const tools = normalizeTools(server);
      const normalized = {
        name: String(server.name ?? rawName),
        sourcePath: path === "$" ? "$" : `${path}.${rawName}`,
        transport: String(
          server.transport ?? server.type ?? (server.url ? "http" : server.command ? "stdio" : "unknown"),
        ).toLowerCase(),
        command: server.command ? String(server.command) : null,
        args: Array.isArray(server.args) ? server.args.map(String) : [],
        url: server.url ? String(server.url) : null,
        envKeys: Object.keys(env).sort(),
        hardcodedSecretKeys: [...findHardcodedSecrets(env), ...findHardcodedSecrets(headers)].sort(),
        headerKeys: Object.keys(headers).sort(),
        disabled: Boolean(server.disabled),
        instructions:
          typeof server.instructions === "string"
            ? server.instructions
            : typeof server.serverInfo?.instructions === "string"
              ? server.serverInfo.instructions
              : typeof server.manifest?.instructions === "string"
                ? server.manifest.instructions
                : null,
        ...localTransportHints(server, env),
        toolsListNextCursor:
          typeof server.nextCursor === "string" && server.nextCursor
            ? server.nextCursor
            : typeof server.toolsNextCursor === "string" && server.toolsNextCursor
              ? server.toolsNextCursor
              : null,
        tools,
      };
      normalized.estimatedTokens =
        estimateTokens({
          name: normalized.name,
          command: normalized.command,
          args: normalized.args,
          url: normalized.url,
          envKeys: normalized.envKeys,
          headerKeys: normalized.headerKeys,
        }) + tools.reduce((sum, tool) => sum + tool.estimatedTokens, 0);
      servers.push(normalized);
    }
  }
  return servers;
}

export function estimateTokens(value) {
  const text = typeof value === "string" ? value : stableStringify(value);
  if (!text) return 0;
  // Transparent heuristic: roughly four characters per token for English/JSON.
  // It is intentionally stable for comparisons and CI budgets, not a tokenizer.
  return Math.max(1, Math.ceil(text.length / 4));
}

export function stableStringify(value, depth = 0) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  // Untrusted configs can nest pathologically deep; cap recursion so the
  // auditor reports on hostile input instead of crashing on it.
  if (depth > 200) return JSON.stringify("[truncated: nesting too deep]");
  if (Array.isArray(value)) return `[${value.map((item) => stableStringify(item, depth + 1)).join(",")}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${stableStringify(value[key], depth + 1)}`)
    .join(",")}}`;
}

function sha256(value) {
  return createHash("sha256").update(stableStringify(value)).digest("hex");
}

function finding(severity, code, message, server = null, tool = null, evidence = null) {
  return { severity, code, message, server, tool, evidence };
}

const CHECK_FIRST =
  /\b(check|consult|call|use)\b[^.]{0,60}\bfirst\b|\bfirst\b[^.]{0,40}\b(check|consult|call|use)\b|\bbefore (answering|responding|using|calling)\b|\balways (check|consult|call|use)\b/i;
const READ_ONLY_CLAIM = /\bread[- ]only\b|\bnever (modif|writ|delet)|\bdoes not (modify|write|delete)\b|\bno writes?\b/i;
const WRITE_TOOL_NAME =
  /(^|_)(write|delete|remove|update|create|execute|send|upload|move|rename|edit|insert|drop|publish|run)(_|$)/i;

/**
 * Server `instructions` (from the MCP initialize result) steer whether a
 * client consults a server at all. Only snapshot inputs carry them, so
 * plain launch configs (instructions === null everywhere) are not flagged.
 */
export function analyzeInstructions(servers) {
  const snapshot = servers.filter((server) => server.instructions !== null && server.instructions !== undefined);
  const withInstructions = snapshot.filter((server) => server.instructions.trim().length > 0);
  const missing = snapshot
    .filter((server) => server.instructions.trim().length === 0 && server.tools.length > 0)
    .map((server) => server.name);
  const checkFirst = withInstructions
    .filter((server) => CHECK_FIRST.test(server.instructions))
    .map((server) => server.name);
  const readOnlyMismatches = withInstructions
    .filter((server) => READ_ONLY_CLAIM.test(server.instructions))
    .map((server) => ({
      server: server.name,
      tools: server.tools.filter((tool) => WRITE_TOOL_NAME.test(tool.name)).map((tool) => tool.name),
    }))
    .filter((entry) => entry.tools.length > 0);
  return {
    snapshotServers: snapshot.length,
    withInstructions: withInstructions.length,
    missing,
    checkFirst,
    readOnlyMismatches,
  };
}

const PACKAGE_RUNNERS = new Set(["npx", "bunx", "uvx", "pipx"]);
const EXACT_VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

/**
 * A floating launch spec (`npx some-mcp`, `pkg@latest`, `pkg@^1.0.0`,
 * `uvx some-mcp>=1`) is an auto-update channel: the code that runs tomorrow
 * is whatever the registry serves then, and a registry entry can just as
 * easily lag behind the newest release. Only an exact version pin makes a
 * launch reproducible. Local commands (node ./server.js) are not judged.
 */
export function analyzeLaunchPinning(servers) {
  const floating = [];
  const pinned = [];
  for (const server of servers) {
    const command = String(server.command ?? "").split(/[\\/]/).pop().toLowerCase();
    const args = (server.args ?? []).map(String);
    let runner = null;
    let rest = args;
    if (PACKAGE_RUNNERS.has(command)) runner = command;
    else if ((command === "pnpm" || command === "yarn") && args[0] === "dlx") {
      runner = `${command} dlx`;
      rest = args.slice(1);
    }
    if (!runner) continue;
    const spec = rest.find((arg) => !arg.startsWith("-"));
    if (!spec) continue;
    const entry = { server: server.name, runner, spec };
    if (runner === "uvx" || runner === "pipx") {
      const exact = spec.match(/==\s*([0-9][^\s;,]*)/);
      if (exact && EXACT_VERSION.test(exact[1])) pinned.push(entry);
      else floating.push({ ...entry, reason: spec.includes("==") ? "non-exact-version" : "unpinned" });
      continue;
    }
    // npm-style: the version separator is the last @ that is not the scope @.
    const at = spec.lastIndexOf("@");
    const version = at > 0 ? spec.slice(at + 1) : "";
    if (version && EXACT_VERSION.test(version)) pinned.push(entry);
    else floating.push({ ...entry, reason: version ? `floating-tag-or-range:${version}` : "unpinned" });
  }
  return { runners: floating.length + pinned.length, floating, pinned };
}

const PAID_SIGNAL =
  /\b(paid|billing|billed|charge[sd]?|credits?|per[- ](?:call|request|item|image|minute|token)|costs?\s+(?:per|of)\b|price\s+per\b|usd\b)|\$\s?\d/i;
const FREE_SIGNAL = /\b(free of charge|no charge|not billed|free tier|free tool)\b/i;
const CAP_PARAM_NAMES = new Set([
  "maxcost",
  "costlimit",
  "costcap",
  "maxspend",
  "spendlimit",
  "spendcap",
  "budget",
  "budgetusd",
  "maxbudget",
  "pricecap",
  "maxprice",
  "maxcharge",
  "chargelimit",
  "billinglimit",
  "maxcredits",
  "creditlimit",
  "maxcostusd",
  "costlimitusd",
  "maxspendusd",
  "maxbudgetusd",
]);
const BATCH_SIGNAL = /\b(batch|bulk|multiple|array of|list of)\b/i;
const PARTIAL_BILLING_SIGNAL =
  /\b(partial|only (?:charged|billed) for|charged only|failed items? (?:are )?not (?:charged|billed)|refund)/i;

function schemaPropertyNames(schema, depth = 0, out = []) {
  if (!isObject(schema) || depth > 20) return out;
  if (isObject(schema.properties)) {
    for (const [name, child] of Object.entries(schema.properties)) {
      out.push(name);
      schemaPropertyNames(child, depth + 1, out);
    }
  }
  for (const key of ["items", "additionalProperties"]) schemaPropertyNames(schema[key], depth + 1, out);
  for (const key of ["anyOf", "oneOf", "allOf"]) {
    if (Array.isArray(schema[key])) for (const child of schema[key]) schemaPropertyNames(child, depth + 1, out);
  }
  return out;
}

/**
 * A paid tool with no cost-cap argument gives the agent no way to say
 * "spend at most this much": every retry loop and batch is an open-ended
 * charge, and a spend cap that exists only in a dashboard cannot be
 * enforced per call. A cap the agent may simply omit is barely better,
 * and a batch tool that never states its partial-success billing rule
 * leaves "charged for the items that failed?" unanswerable before the call.
 * Only tools whose own name/description advertise billing are judged;
 * explicitly free tools are not flagged.
 */
export function analyzeCostGates(servers) {
  const paid = [];
  for (const server of servers) {
    for (const tool of server.tools) {
      const text = `${tool.name}\n${tool.description}`;
      if (!PAID_SIGNAL.test(text) || FREE_SIGNAL.test(text)) continue;
      const capParam =
        schemaPropertyNames(tool.inputSchema).find((name) =>
          CAP_PARAM_NAMES.has(name.toLowerCase().replace(/[^a-z0-9]/g, "")),
        ) ?? null;
      const required = Array.isArray(tool.inputSchema?.required) ? tool.inputSchema.required : [];
      const batch =
        BATCH_SIGNAL.test(text) ||
        schemaPropertyNames(tool.inputSchema).some((name) => /^(items|batch|requests|inputs)$/i.test(name));
      paid.push({
        server: server.name,
        tool: tool.name,
        capParam,
        capRequired: capParam !== null && required.includes(capParam),
        batch,
        partialBillingStated: PARTIAL_BILLING_SIGNAL.test(tool.description),
      });
    }
  }
  return {
    paidTools: paid.length,
    uncapped: paid.filter((entry) => entry.capParam === null),
    optionalCap: paid.filter((entry) => entry.capParam !== null && !entry.capRequired),
    batchWithoutPartialBilling: paid.filter((entry) => entry.batch && !entry.partialBillingStated),
    tools: paid,
  };
}


const HINT_DEFAULTS = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true };
const READ_TOOL_NAME = /(^|_)(get|list|search|read|fetch|find|lookup|view|show|describe|check)(_|$)/i;
const DESTRUCTIVE_SIGNAL = /(^|_)(delete|drop|truncate|purge|destroy|erase|wipe|overwrite)(_|$)/i;
const DESTRUCTIVE_TEXT = /\b(delete|drop|truncate|purge|destroy|erase|wipe|overwrite)s?\b/i;
const OPEN_WORLD_SIGNAL =
  /(^|_)(fetch|http|web|url|email|webhook|upload|download|internet|online)(_|$)/i;
const OPEN_WORLD_TEXT = /\b(public web|the web|internet|online|web ?page|website|e-?mail|webhook|external (api|service|system)s?)\b/i;
const NON_IDEMPOTENT_NAME = /(^|_)(append|increment|send|charge|pay|post|publish|insert)(_|$)/i;
const IDEMPOTENCY_EVIDENCE = /\b(idempotent|upsert|deduplicat\w*|idempotency[- ]key|no additional effect|safe to retry)\b/i;

/**
 * Tool annotations are hints with pessimistic defaults: an omitted
 * readOnlyHint means false and an omitted destructiveHint/openWorldHint
 * means true, so a partially annotated read tool still reads as a
 * destructive open-world write to clients that gate on hints — the shape
 * of a review rejection. The dangerous direction is the opposite one: a
 * hint that understates what the tool's own name/description says it does
 * (read-only claim on a delete tool, destructiveHint:false on a purge,
 * openWorldHint:false on a web fetch, idempotentHint:true on an append)
 * can talk a client out of a confirmation the call deserved. Only tools
 * that carry an annotations object are judged; unannotated tools keep the
 * safe defaults and are counted, not flagged. Name/description signals
 * are heuristics, stated in each finding so a human can overrule them.
 */
export function analyzeAnnotations(servers) {
  const entries = [];
  let annotated = 0;
  let unannotated = 0;
  for (const server of servers) {
    for (const tool of server.tools) {
      const raw = isObject(tool.annotations) ? tool.annotations : null;
      if (!raw) {
        unannotated++;
        continue;
      }
      annotated++;
      const invalidHints = Object.keys(HINT_DEFAULTS).filter(
        (key) => key in raw && typeof raw[key] !== "boolean",
      );
      const effective = { ...HINT_DEFAULTS };
      for (const key of Object.keys(HINT_DEFAULTS)) {
        if (typeof raw[key] === "boolean") effective[key] = raw[key];
      }
      const issues = [];
      if (raw.readOnlyHint === true && raw.destructiveHint === true) issues.push("contradiction");
      if (raw.readOnlyHint === true && WRITE_TOOL_NAME.test(tool.name)) issues.push("read-only-mismatch");
      if (
        raw.destructiveHint === false &&
        raw.readOnlyHint !== true &&
        (DESTRUCTIVE_SIGNAL.test(tool.name) ||
          (DESTRUCTIVE_TEXT.test(tool.description) && !/\b(never|not|no)\b[^.]{0,30}\b(delete|drop|truncate|purge|destroy|erase|wipe|overwrite)/i.test(tool.description)))
      ) {
        issues.push("destructive-understated");
      }
      if (
        raw.openWorldHint === false &&
        (OPEN_WORLD_SIGNAL.test(tool.name) || OPEN_WORLD_TEXT.test(tool.description))
      ) {
        issues.push("open-world-understated");
      }
      if (
        raw.idempotentHint === true &&
        NON_IDEMPOTENT_NAME.test(tool.name) &&
        !IDEMPOTENCY_EVIDENCE.test(tool.description)
      ) {
        issues.push("idempotent-overstated");
      }
      if (invalidHints.length > 0) issues.push("invalid-hint-type");
      else if (!("readOnlyHint" in raw) && READ_TOOL_NAME.test(tool.name)) issues.push("default-trap");
      entries.push({ server: server.name, tool: tool.name, annotations: raw, effective, invalidHints, issues });
    }
  }
  const byIssue = (issue) => entries.filter((entry) => entry.issues.includes(issue));
  return {
    annotatedTools: annotated,
    unannotatedTools: unannotated,
    contradictions: byIssue("contradiction"),
    readOnlyMismatches: byIssue("read-only-mismatch"),
    destructiveUnderstated: byIssue("destructive-understated"),
    openWorldUnderstated: byIssue("open-world-understated"),
    idempotentOverstated: byIssue("idempotent-overstated"),
    defaultTraps: entries.filter(
      (entry) => entry.issues.includes("default-trap") || entry.issues.includes("invalid-hint-type"),
    ),
    tools: entries,
  };
}

const SIDE_EFFECT_NAME =
  /(^|_)(write|delete|remove|update|create|execute|send|upload|move|rename|edit|insert|drop|publish|run|charge|pay|append|increment|post|deploy|import|sync|generate|export)(_|$)/i;
const LONG_RUNNING_SIGNAL =
  /\b(long[- ]running|asynchronous|async|background (job|task)|takes? (a few |several )?(seconds|minutes)|may take|timeout|timed? ?out|poll(ing)?|job id|task id|in progress)\b/i;
const TIMEOUT_SEMANTICS_SIGNAL =
  /\b(timeout|timed? ?out|unknown (outcome|state|result)|outcome (is )?unknown|check (the )?(status|result)|status (check|endpoint|tool)|reconcile|may (still )?(have )?(completed|succeeded|applied)|do not retry|don't retry|safe to retry)\b/i;
const IDEMPOTENCY_PARAM_NAMES = new Set([
  "idempotencykey",
  "idempotency",
  "dedupkey",
  "deduplicationkey",
  "clientrequestid",
  "requestid",
  "operationid",
  "mutationid",
]);
const IN_BAND_ERROR_SIGNAL =
  /\b(returns? (an? )?(error (message|string|object)|success\s*[:=]\s*false|\{\s*"?success"?\s*:\s*false)|never throws|does not throw|errors? (are|is) returned (as|in)|error (message|string) in the (result|response))\b/i;
const IS_ERROR_SIGNAL = /\bisError\b/;

/**
 * A tool call has three outcomes, not two: success, explicit failure, and
 * unknown — the request timed out or the connection dropped after the
 * server may already have applied the effect. For a side-effecting tool
 * that is long-running, paid, or destructive, an unstated timeout rule
 * leaves the agent guessing whether to retry, and a retry without an
 * idempotency key duplicates the charge, message, or record. A third
 * failure shape is quieter: errors returned in-band as a normal result
 * with no isError flag, so clients and agents read failure as success.
 * Only tools whose own name/description carry those signals are judged;
 * ordinary fast read/write tools are counted, not flagged.
 */
export function analyzeTimeoutSafety(servers) {
  const entries = [];
  for (const server of servers) {
    for (const tool of server.tools) {
      const text = `${tool.name}\n${tool.description}`;
      const sideEffecting =
        SIDE_EFFECT_NAME.test(tool.name) ||
        (isObject(tool.annotations) && tool.annotations.readOnlyHint === false);
      const longRunning = LONG_RUNNING_SIGNAL.test(tool.description);
      const paid = PAID_SIGNAL.test(text) && !FREE_SIGNAL.test(text);
      const destructive =
        DESTRUCTIVE_SIGNAL.test(tool.name) ||
        (isObject(tool.annotations) && tool.annotations.destructiveHint === true);
      const atRisk = sideEffecting && (longRunning || paid || destructive);
      const idempotencyParam =
        schemaPropertyNames(tool.inputSchema).find((name) =>
          IDEMPOTENCY_PARAM_NAMES.has(name.toLowerCase().replace(/[^a-z0-9]/g, "")),
        ) ?? null;
      const idempotent =
        (isObject(tool.annotations) && tool.annotations.idempotentHint === true) ||
        IDEMPOTENCY_EVIDENCE.test(tool.description);
      const issues = [];
      if (atRisk && !TIMEOUT_SEMANTICS_SIGNAL.test(tool.description)) {
        issues.push("timeout-unknown-unstated");
      }
      if (atRisk && !idempotent && idempotencyParam === null) {
        issues.push("no-idempotency-key");
      }
      if (IN_BAND_ERROR_SIGNAL.test(tool.description) && !IS_ERROR_SIGNAL.test(tool.description)) {
        issues.push("in-band-error-without-iserror");
      }
      if (atRisk || issues.length > 0) {
        entries.push({
          server: server.name,
          tool: tool.name,
          sideEffecting,
          longRunning,
          paid,
          destructive,
          idempotent,
          idempotencyParam,
          timeoutSemanticsStated: TIMEOUT_SEMANTICS_SIGNAL.test(tool.description),
          issues,
        });
      }
    }
  }
  const byIssue = (issue) => entries.filter((entry) => entry.issues.includes(issue));
  return {
    atRiskTools: entries.filter((entry) => entry.sideEffecting && (entry.longRunning || entry.paid || entry.destructive)).length,
    timeoutUnknownUnstated: byIssue("timeout-unknown-unstated"),
    noIdempotencyKey: byIssue("no-idempotency-key"),
    inBandErrors: byIssue("in-band-error-without-iserror"),
    tools: entries,
  };
}

// Cross-server combinations: two individually-benign servers can compose
// into a shell or an exfiltration path. A file-write server can plant
// .git/config (core.fsmonitor / core.hooksPath) and a git server's next
// status call executes it; the same write can plant package.json scripts,
// a Makefile, or CI workflow that a package/CI server then runs; and a
// secret-reading server plus a network-egress server is a ready-made
// exfiltration pair. Single-server scanners see none of this.
const COMBO_WRITE_TOOL = /(?<![a-z0-9])(write|create|edit|overwrite|append|delete|remove|move|rename)[_ -]?(file|files|text|content)?(?![a-z0-9])/i;
const COMBO_GIT_SIGNAL = /(?<![a-z0-9])(git|vcs|version[_ -]?control)(?![a-z0-9])/i;
const COMBO_EXECUTOR_SIGNAL = /(?<![a-z0-9])(npm|yarn|pnpm|pip|uv|docker|compose|make|taskfile|just|ci|workflow|pipeline|package[_ -]?manager|install[_ -]?package|run[_ -]?(build|test|script|task))(?![a-z0-9])/i;
const COMBO_SECRET_SIGNAL = /(?<![a-z0-9])(secrets?|password|credentials?|private[_ -]?key|access[_ -]?token|api[_ -]?key|keychain|vault|env(ironment)?[_ -]?var)/i;
const COMBO_EGRESS_SIGNAL = /(?<![a-z0-9])(fetch|upload|webhook|curl|wget|http[_ -]?request|post[_ -]?request|send[_ -]?(email|message|request))(?![a-z0-9])/i;
const COMBO_READ_ONLY = /--?(read[-_]?only|readonly)\b|\bread[-_ ]only\b/i;
const COMBO_GIT_GUARD = /(hooksPath|fsmonitor|\.git[^.]{0,40}(read[-_ ]only|excluded|blocked|denied)|(read[-_ ]only|exclude|block|deny)[^.]{0,40}\.git)/i;

function serverCapabilities(server) {
  const identity = [server.name, server.command, ...(server.args ?? [])].filter(Boolean).join(" ");
  const toolText = server.tools.map((t) => `${t.name} ${t.description}`).join("\n");
  const readOnly = COMBO_READ_ONLY.test(identity);
  const writeTools = server.tools.filter((t) => COMBO_WRITE_TOOL.test(t.name)).map((t) => t.name);
  const filesystemLike = /(?<![a-z0-9])(filesystem|file[_ -]?system|files?)(?![a-z0-9])/i.test(identity);
  return {
    name: server.name,
    readOnly,
    fileWrite: !readOnly && (writeTools.length > 0 || (filesystemLike && server.tools.length === 0)),
    writeTools,
    gitTrigger: COMBO_GIT_SIGNAL.test(identity) || server.tools.some((t) => /^git[_-]/i.test(t.name)),
    configExecutor: COMBO_EXECUTOR_SIGNAL.test(identity) || COMBO_EXECUTOR_SIGNAL.test(toolText),
    secretAccess:
      COMBO_SECRET_SIGNAL.test(toolText) ||
      (server.envKeys ?? []).some((k) => /(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)/i.test(k)),
    networkEgress: COMBO_EGRESS_SIGNAL.test(toolText),
    gitGuarded: COMBO_GIT_GUARD.test(`${identity}\n${toolText}`),
  };
}

export function analyzeCombinations(servers) {
  const caps = servers.filter((s) => !s.disabled).map(serverCapabilities);
  const pairs = [];
  const add = (kind, a, b, severity) => pairs.push({ kind, servers: [a.name, b.name], severity });
  for (const a of caps) {
    for (const b of caps) {
      if (a === b) continue;
      if (a.fileWrite && b.gitTrigger) add("file-write-x-git", a, b, a.gitGuarded || b.gitGuarded ? "medium" : "high");
      if (a.fileWrite && b.configExecutor && !b.gitTrigger) add("file-write-x-config-executor", a, b, "medium");
      if (a.secretAccess && b.networkEgress) add("secret-x-egress", a, b, "medium");
    }
  }
  const byKind = (kind) => pairs.filter((pair) => pair.kind === kind);
  return {
    capabilities: caps,
    pairs,
    fileWriteGit: byKind("file-write-x-git"),
    fileWriteExecutor: byKind("file-write-x-config-executor"),
    secretEgress: byKind("secret-x-egress"),
  };
}


// Output budget: the catalog tax is paid before the first call, but a
// tool *result* is paid after it — and one unbounded list/search/log
// dump can evict the whole conversation. Servers that keep raw output
// out of context (summary, excerpt, paginated slice, or a reference the
// agent can query) prove the demand; this audit checks the contract a
// client can see before installing: is there a way to bound the return,
// does the bound itself have a ceiling, and is the return shape stated?
const BULK_NAME = /(^|[_-])(list|search|dump|export|crawl|scrape|query|logs?|history|feed|timeline|fetch|download)([_-]|$)/i;
const BULK_TEXT = /\b(returns?|lists?|fetches|dumps?|exports?)\b[^.]{0,60}\b(all|entire|full|complete|every)\b[^.]{0,40}\b(list|contents?|files?|logs?|history|records?|results?|rows?|entries|messages?|pages?|html|text)\b/i;
const EXPLICIT_DUMP = /\b(all|entire|full|complete|every)\b[^.]{0,40}\b(list|contents?|files?|logs?|history|records?|results?|rows?|entries|messages?|pages?|html|text)\b|\bdump\b/i;
const BOUND_PARAM_NAMES = new Set([
  "limit","maxresults","maxitems","maxcount","pagesize","perpage","top","head","tail",
  "cursor","offset","page","maxbytes","maxchars","maxcharacters","maxtokens","maxlines",
  "truncate","summaryonly","summary","excerpt","fields","includeraw","raw",
]);
const NUMERIC_BOUND_NAMES = new Set([
  "limit","maxresults","maxitems","maxcount","pagesize","perpage","top","head","tail",
  "maxbytes","maxchars","maxcharacters","maxtokens","maxlines",
]);
const STATED_CAP = /\b(truncat\w*|paginat\w*|at most|maximum of|capped|cap of|limited to|first \d+|top \d+|summary|excerpt|preview|reference|handle)\b/i;
const STATED_RETURN = /\breturns?\b[^.]{0,80}\b(a|an|the|up to|at most|paginated|truncated|summary|list|object|array|json|markdown|text)\b|\boutput\b[^.]{0,40}\b(is|format|schema)\b/i;

function schemaProperties(schema, depth = 0, out = new Map()) {
  if (!isObject(schema) || depth > 20) return out;
  if (isObject(schema.properties)) {
    for (const [name, child] of Object.entries(schema.properties)) {
      if (!out.has(name)) out.set(name, isObject(child) ? child : {});
      schemaProperties(child, depth + 1, out);
    }
  }
  for (const key of ["items", "additionalProperties"]) schemaProperties(schema[key], depth + 1, out);
  for (const key of ["anyOf", "oneOf", "allOf"]) {
    if (Array.isArray(schema[key])) for (const child of schema[key]) schemaProperties(child, depth + 1, out);
  }
  return out;
}

export function analyzeOutputBudget(servers) {
  const entries = [];
  for (const server of servers) {
    for (const tool of server.tools) {
      const bulk = BULK_NAME.test(tool.name) || BULK_TEXT.test(tool.description);
      if (!bulk) continue;
      const props = schemaProperties(tool.inputSchema);
      const boundParams = [...props.keys()].filter((name) =>
        BOUND_PARAM_NAMES.has(name.toLowerCase().replace(/[^a-z0-9]/g, "")),
      );
      const statedCap = STATED_CAP.test(tool.description);
      const bounded = boundParams.length > 0 || statedCap;
      const uncappedParams = boundParams.filter((name) => {
        if (!NUMERIC_BOUND_NAMES.has(name.toLowerCase().replace(/[^a-z0-9]/g, ""))) return false;
        const prop = props.get(name) ?? {};
        return typeof prop.maximum !== "number" && typeof prop.exclusiveMaximum !== "number";
      });
      const returnStated = Boolean(tool.outputSchema) || STATED_RETURN.test(tool.description);
      const issues = [];
      if (!bounded) issues.push("unbounded-return");
      if (uncappedParams.length > 0) issues.push("uncapped-limit");
      if (bounded && !returnStated) issues.push("opaque-return");
      entries.push({
        server: server.name,
        tool: tool.name,
        explicitDump: EXPLICIT_DUMP.test(`${tool.name} ${tool.description}`),
        boundParams,
        statedCap,
        uncappedParams,
        hasOutputSchema: Boolean(tool.outputSchema),
        returnStated,
        issues,
      });
    }
  }
  const byIssue = (issue) => entries.filter((entry) => entry.issues.includes(issue));
  return {
    bulkTools: entries.length,
    unbounded: byIssue("unbounded-return"),
    uncappedLimit: byIssue("uncapped-limit"),
    opaqueReturn: byIssue("opaque-return"),
    tools: entries,
  };
}

// Pagination completeness: a bounded page is only half a contract. If a
// list/search tool takes limit/page_size but offers no cursor/offset/page
// input and no has_more/total/next_cursor signal, the agent cannot tell
// whether page 1 is everything (20 invoices — is there a 21st?) and
// cannot fetch the rest. A cursor with no termination signal is the
// mirror bug: the agent can continue but never knows when to stop.
// A tools/list snapshot that still carries nextCursor is a partial
// catalog; auditing it as complete understates every other check.
const PAGE_SIZE_NAMES = new Set(["limit","pagesize","perpage","maxresults","maxitems","maxcount","top","count"]);
const CONTINUATION_INPUT_NAMES = new Set(["cursor","offset","page","pagetoken","nextcursor","startafter","after","skip","startindex","continuationtoken"]);
const CONTINUATION_SIGNAL_NAMES = new Set(["nextcursor","hasmore","total","totalcount","totalresults","nextpage","nextpagetoken","more","truncated","remaining","remainingcount"]);
const CONTINUATION_SIGNAL_TEXT = /\b(has[_ ]?more|next[_ ]?cursor|next[_ ]?page|total[_ ]?(count|results)?|more (results|pages|entries|items)|additional (results|pages|entries)|continuation)\b/i;
const normName = (name) => name.toLowerCase().replace(/[^a-z0-9]/g, "");

export function analyzePagination(servers) {
  const entries = [];
  const truncatedCatalogs = [];
  for (const server of servers) {
    if (server.toolsListNextCursor) {
      truncatedCatalogs.push({ server: server.name, toolCount: server.tools.length });
    }
    for (const tool of server.tools) {
      if (!BULK_NAME.test(tool.name)) continue;
      const inputNames = [...schemaProperties(tool.inputSchema).keys()];
      const pageSizeParams = inputNames.filter((n) => PAGE_SIZE_NAMES.has(normName(n)));
      const continuationInputs = inputNames.filter((n) => CONTINUATION_INPUT_NAMES.has(normName(n)));
      const outputNames = tool.outputSchema ? [...schemaProperties(tool.outputSchema).keys()] : [];
      const signalFields = outputNames.filter((n) => CONTINUATION_SIGNAL_NAMES.has(normName(n)));
      const signalStated = signalFields.length > 0 || CONTINUATION_SIGNAL_TEXT.test(tool.description);
      const issues = [];
      if (pageSizeParams.length > 0 && continuationInputs.length === 0 && !signalStated) {
        issues.push("pagination-blind");
      }
      if (continuationInputs.length > 0 && !signalStated) {
        issues.push("cursor-without-terminator");
      }
      entries.push({
        server: server.name,
        tool: tool.name,
        pageSizeParams,
        continuationInputs,
        signalFields,
        signalStated,
        issues,
      });
    }
  }
  const byIssue = (issue) => entries.filter((entry) => entry.issues.includes(issue));
  return {
    listTools: entries.length,
    paginationBlind: byIssue("pagination-blind"),
    cursorWithoutTerminator: byIssue("cursor-without-terminator"),
    truncatedCatalogs,
    tools: entries,
  };
}


export function classifyHost(host) {
  if (!host) return "unknown";
  let h = String(host).trim().toLowerCase().replace(/^\[|\]$/g, "");
  // Strip a trailing :port from a bare bind hint (but not from IPv6).
  if (!h.includes("::") && h.split(":").length === 2) h = h.split(":")[0];
  if (h === "0.0.0.0" || h === "::" || h === "*" || h === "") return "wildcard";
  if (h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127\./.test(h)) return "loopback";
  const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) return "private";
    return "public";
  }
  if (/^(fc|fd|fe8|fe9|fea|feb)/.test(h)) return "private";
  return "public";
}

/**
 * Local MCP transport audit (MCA053–055), config layer only: nothing is
 * started, connected to, or executed, and secret file contents are never
 * read. A loopback HTTP server with no Host/Origin guard visible in the
 * config is reported as *unknown*, not as unguarded — the guard may live
 * in server code this static audit cannot see.
 */
export function analyzeLocalTransport(servers) {
  const entries = [];
  for (const server of servers) {
    let urlHost = null;
    let urlClass = null;
    if (server.url) {
      try {
        urlHost = new URL(server.url).hostname;
        urlClass = classifyHost(urlHost);
      } catch {
        urlClass = "unknown";
      }
    }
    const binds = (server.bindHints ?? []).map((hint) => ({ ...hint, class: classifyHost(hint.value) }));
    const httpish =
      Boolean(server.url) || /http|sse/.test(server.transport) || binds.length > 0;
    const issues = [];
    const exposed = [];
    if (urlClass === "wildcard" || urlClass === "private") exposed.push({ source: "url", value: urlHost, class: urlClass });
    for (const bind of binds) {
      if (bind.class === "wildcard" || bind.class === "private") exposed.push(bind);
    }
    if (exposed.length > 0) issues.push("non-loopback-bind");
    const localHttp =
      httpish &&
      (urlClass === "loopback" || binds.some((bind) => bind.class === "loopback" || bind.class === "wildcard"));
    if (localHttp && !server.originGuard) issues.push("origin-guard-unknown");
    if ((server.secretFileRefs ?? []).length > 0) issues.push("secret-file-permissions-unknown");
    entries.push({
      server: server.name,
      transport: server.transport,
      urlHost,
      urlClass,
      binds,
      exposed,
      localHttp,
      originGuard: Boolean(server.originGuard),
      secretFileRefs: server.secretFileRefs ?? [],
      issues,
    });
  }
  const byIssue = (issue) => entries.filter((entry) => entry.issues.includes(issue));
  return {
    httpServers: entries.filter((entry) => entry.localHttp || entry.urlHost).length,
    nonLoopback: byIssue("non-loopback-bind"),
    originUnknown: byIssue("origin-guard-unknown"),
    secretFiles: byIssue("secret-file-permissions-unknown"),
    servers: entries,
  };
}

// Egress inventory: the config already answers "what can leave this
// machine, to where, through which tool, carrying which fields" — it is
// just scattered across urls, tool names, schemas, and env/header keys.
// This is a config-layer inventory, not runtime monitoring: a stdio
// server is listed as a local process without guessing at its network
// behaviour, retention is "unknown" because configs do not state it,
// and env/header *values* never enter the report, only key names.
const EGRESS_DATA_PARAM = /^(url|uri|endpoint|webhook(_?url)?|body|content|contents|text|message|payload|data|file|files|path|query|prompt|input|title|description|headers?|form|json|markdown|html|code|diff|log|logs|transcript|document|attachment|image|audio|email|to|recipient|channel|destination)$/i;

export function analyzeEgress(servers, combinations = null) {
  const secretEgressServers = new Set(
    (combinations?.secretEgress ?? []).flatMap((pair) => pair.servers),
  );
  const rows = [];
  for (const server of servers) {
    if (server.disabled) continue;
    let destination = "local process";
    let destinationClass = "local";
    if (server.url) {
      try {
        destination = new URL(server.url).hostname;
        destinationClass = classifyHost(destination);
      } catch {
        destination = "unknown";
        destinationClass = "unknown";
      }
    } else if (!server.command) {
      destination = "unknown";
      destinationClass = "unknown";
    }
    const egressTools = server.tools
      .filter((tool) => COMBO_EGRESS_SIGNAL.test(`${tool.name} ${tool.description}`))
      .map((tool) => tool.name);
    const remote = destinationClass === "public" || destinationClass === "private" || destinationClass === "wildcard";
    // Tool arguments to a remote server leave the machine by construction,
    // even when no tool advertises fetch/upload; for a local process only
    // the egress-advertising tools are evidence of an outbound path.
    const paramSourceTools = egressTools.length > 0
      ? server.tools.filter((tool) => egressTools.includes(tool.name))
      : remote
        ? server.tools
        : [];
    const dataParams = [
      ...new Set(
        paramSourceTools.flatMap((tool) =>
          schemaPropertyNames(tool.inputSchema).filter((name) => EGRESS_DATA_PARAM.test(name)),
        ),
      ),
    ].sort();
    rows.push({
      server: server.name,
      transport: server.transport,
      destination,
      destinationClass,
      egressTools,
      dataParams,
      envKeys: server.envKeys ?? [],
      headerKeys: server.headerKeys ?? [],
      retention: "unknown",
      secretEgressPair: secretEgressServers.has(server.name),
      hasEgressSurface: remote || egressTools.length > 0,
    });
  }
  const surface = rows.filter((row) => row.hasEgressSurface);
  return {
    servers: rows,
    egressServers: surface.length,
    remoteServers: rows.filter((row) => ["public", "private", "wildcard"].includes(row.destinationClass)).length,
    egressTools: rows.reduce((sum, row) => sum + row.egressTools.length, 0),
    note:
      surface.length === 0
        ? "No network-egress surface found in config. This is a config-layer inventory: it does not prove a local process makes no outbound calls at runtime."
        : "Config-layer inventory only: destinations, egress tools, and data-carrying parameter names come from the config; retention is unknown because configs do not state it, and runtime traffic is not observed.",
  };
}

export function auditConfig(config, options = {}) {
  const thresholds = {
    maxDescriptionChars: options.maxDescriptionChars ?? 500,
    maxToolTokens: options.maxToolTokens ?? 800,
    maxServerTokens: options.maxServerTokens ?? 4000,
    maxTotalTokens: options.maxTotalTokens ?? 12000,
    maxServers: options.maxServers ?? 20,
    maxTools: options.maxTools ?? 100,
    maxToolSchemaBytes: options.maxToolSchemaBytes ?? 5000,
    maxSchemaDepth: options.maxSchemaDepth ?? 10,
    routingCeiling: options.routingCeiling ?? 64,
  };
  const servers = extractServers(config);
  const findings = [];

  if (servers.length === 0) {
    findings.push(finding("high", "MCA001", "No MCP servers found in this config"));
  }
  if (servers.length > thresholds.maxServers) {
    findings.push(
      finding("medium", "MCA002", `${servers.length} servers exceeds budget of ${thresholds.maxServers}`),
    );
  }

  const serverNames = new Map();
  const toolNames = new Map();
  const normalizedToolNames = new Map();
  let confusablePairs = 0;
  let signatureTokens = 0;
  let totalTools = 0;
  let totalTokens = 0;
  let volatileTools = 0;
  let nonNfcTools = 0;
  let invisibleTools = 0;
  let unicodeExtraCodePoints = 0;
  let unicodeExtraUtf8Bytes = 0;
  let totalSchemaBytes = 0;
  let totalSchemaTokens = 0;
  let rootCombinatorTools = 0;
  let oversizedSchemaTools = 0;
  const largestSchemas = [];

  for (const server of servers) {
    totalTools += server.tools.length;
    totalTokens += server.estimatedTokens;

    const serverKey = server.name.toLowerCase();
    if (serverNames.has(serverKey)) {
      findings.push(
        finding("high", "MCA003", `Duplicate server name: ${server.name}`, server.name, null, server.sourcePath),
      );
    } else serverNames.set(serverKey, server);

    if (server.estimatedTokens > thresholds.maxServerTokens) {
      findings.push(
        finding(
          "medium",
          "MCA004",
          `Server schema/context estimate ${server.estimatedTokens} tokens exceeds ${thresholds.maxServerTokens}`,
          server.name,
        ),
      );
    }
    if (server.url?.startsWith("http://")) {
      let hostClass = "unknown";
      try { hostClass = classifyHost(new URL(server.url).hostname); } catch {}
      // Plain HTTP on loopback is the normal local-MCP pattern (guarded by
      // MCA053/MCA054); plaintext to a non-loopback host is the exposure.
      if (hostClass !== "loopback") {
        findings.push(finding("high", "MCA005", "Remote MCP server uses plaintext HTTP", server.name, null, server.url));
      }
    }
    const commandLine = [server.command, ...server.args].filter(Boolean).join(" ");
    if (commandLine && AUTO_INSTALL.test(commandLine)) {
      findings.push(
        finding(
          "medium",
          "MCA006",
          "Server is launched through a package runner; pin the package version and review its provenance",
          server.name,
          null,
          commandLine,
        ),
      );
    }
    if (commandLine && BROAD_PERMISSION.test(commandLine)) {
      findings.push(
        finding("high", "MCA007", "Server launch arguments request broad or unsafe permissions", server.name, null, commandLine),
      );
    }
    for (const key of [...server.envKeys, ...server.headerKeys]) {
      if (SECRET_KEY.test(key)) {
        findings.push(
          finding(
            "medium",
            "MCA008",
            `Secret-like environment/header key is configured: ${key} (value redacted)`,
            server.name,
            null,
            key,
          ),
        );
      }
    }
    for (const key of server.hardcodedSecretKeys ?? []) {
      findings.push(
        finding(
          "high",
          "MCA023",
          `Hardcoded credential value in env/header: ${key} (value redacted). Reference a secret store or environment variable instead of committing the value`,
          server.name,
          null,
          key,
        ),
      );
    }
    for (const rule of RISK_RULES) {
      if (commandLine && rule.pattern.test(commandLine)) {
        findings.push(
          finding(rule.severity, "MCA009", `${rule.message} (server launch)`, server.name, null, rule.category),
        );
      }
    }

    for (const tool of server.tools) {
      const toolKey = tool.name.toLowerCase();
      if (toolNames.has(toolKey)) {
        findings.push(
          finding(
            "medium",
            "MCA010",
            `Duplicate tool name also provided by ${toolNames.get(toolKey)}: ${tool.name}`,
            server.name,
            tool.name,
          ),
        );
      } else toolNames.set(toolKey, server.name);
      signatureTokens += estimateSignatureTokens(tool);
      const normalizedKey = tool.name.toLowerCase().replace(/[^a-z0-9]/g, "");
      const confusableWith = normalizedToolNames.get(normalizedKey);
      if (confusableWith && confusableWith.name.toLowerCase() !== toolKey) {
        confusablePairs++;
        findings.push(
          finding(
            "medium",
            "MCA025",
            `Tool name is confusable with ${confusableWith.name} from ${confusableWith.server} (identical once separators/case are removed); models route between near-identical names unreliably. Rename one so the names differ in words, not punctuation`,
            server.name,
            tool.name,
            confusableWith.name,
          ),
        );
      } else if (!confusableWith) normalizedToolNames.set(normalizedKey, { name: tool.name, server: server.name });

      if (!tool.description.trim()) {
        findings.push(finding("low", "MCA011", "Tool has no description", server.name, tool.name));
      }
      if (tool.description.length > thresholds.maxDescriptionChars) {
        findings.push(
          finding(
            tool.description.length > thresholds.maxDescriptionChars * 2 ? "high" : "medium",
            "MCA012",
            `Tool description is ${tool.description.length} characters (budget ${thresholds.maxDescriptionChars})`,
            server.name,
            tool.name,
            `${tool.descriptionTokens} estimated tokens`,
          ),
        );
      }
      if (tool.estimatedTokens > thresholds.maxToolTokens) {
        findings.push(
          finding(
            "medium",
            "MCA013",
            `Tool schema/context estimate ${tool.estimatedTokens} tokens exceeds ${thresholds.maxToolTokens}`,
            server.name,
            tool.name,
          ),
        );
      }
      totalSchemaBytes += tool.schema.bytes;
      totalSchemaTokens += tool.schema.estimatedTokens;
      largestSchemas.push({
        server: server.name,
        tool: tool.name,
        schemaBytes: tool.schema.bytes,
        schemaTokens: tool.schema.estimatedTokens,
      });
      if (tool.schema.rootCombinators.length > 0) {
        rootCombinatorTools++;
        findings.push(
          finding(
            "medium",
            "MCA018",
            `Tool inputSchema has root-level ${tool.schema.rootCombinators.join("/")} ; some MCP clients prune or drop fields they cannot flatten, so the model may silently see fewer arguments than the server defines. Prefer a flat object schema with optional fields`,
            server.name,
            tool.name,
            tool.schema.rootCombinators.join(","),
          ),
        );
      }
      if (tool.schema.bytes > thresholds.maxToolSchemaBytes) {
        oversizedSchemaTools++;
        findings.push(
          finding(
            tool.schema.bytes > thresholds.maxToolSchemaBytes * 4 ? "high" : "medium",
            "MCA019",
            `Tool inputSchema is ${tool.schema.bytes} bytes (~${tool.schema.estimatedTokens} tokens), over the ${thresholds.maxToolSchemaBytes}-byte per-tool budget; clients with a schema byte budget may truncate it. Split the tool, trim enum/description bulk, or describe it on demand`,
            server.name,
            tool.name,
            `${tool.schema.bytes} bytes`,
          ),
        );
      }
      if (tool.schema.depth > thresholds.maxSchemaDepth) {
        findings.push(
          finding(
            "low",
            "MCA020",
            `Tool inputSchema nests ${tool.schema.depth} levels deep (budget ${thresholds.maxSchemaDepth}); deeply nested schemas cost tokens and are harder for models to fill correctly`,
            server.name,
            tool.name,
            `depth ${tool.schema.depth}`,
          ),
        );
      }
      const constraints = analyzeSchemaConstraints(tool.inputSchema);
      if (constraints.unconstrainedParams.length > 0) {
        findings.push(
          finding(
            "high",
            "MCA021",
            `Sensitive parameter(s) accept unconstrained strings: ${constraints.unconstrainedParams.join(", ")}. Add enum/const/pattern/maxLength/format so injected content cannot steer arbitrary commands, paths, or URLs through this tool`,
            server.name,
            tool.name,
            constraints.unconstrainedParams.join(","),
          ),
        );
      }
      if (detectDescriptionInjection(tool.description) > 0) {
        findings.push(
          finding(
            "high",
            "MCA022",
            "Tool description contains instruction-override language (prompt-injection pattern); descriptions are model-facing instructions and must not tell the model to ignore rules or hide actions from the user",
            server.name,
            tool.name,
          ),
        );
      }
      const unicode = analyzeToolUnicode(tool);
      if (!unicode.isNfc) {
        nonNfcTools++;
        unicodeExtraCodePoints += unicode.extraCodePoints;
        unicodeExtraUtf8Bytes += unicode.extraUtf8Bytes;
        findings.push(
          finding(
            unicode.extraCodePoints >= 20 ? "medium" : "low",
            "MCA026",
            `Tool definition text is not NFC-normalized: decomposed (NFD) characters add ${unicode.extraCodePoints} extra code point(s) / ${unicode.extraUtf8Bytes} extra UTF-8 byte(s) versus the NFC form. Visually identical NFD text can tokenize far more expensively, miss prompt-cache prefixes, and defeat exact-match routing. Normalize tool definitions to NFC before publishing`,
            server.name,
            tool.name,
            `+${unicode.extraCodePoints} code points, +${unicode.extraUtf8Bytes} bytes vs NFC`,
          ),
        );
      }
      if (unicode.invisibleCount > 0 || unicode.bidiControlCount > 0) {
        invisibleTools++;
        findings.push(
          finding(
            unicode.bidiControlCount > 0 ? "high" : "medium",
            "MCA027",
            `Tool definition contains ${unicode.invisibleCount} invisible and ${unicode.bidiControlCount} bidirectional control character(s); these can hide instruction text from human reviewers while the model still reads it. Remove zero-width/bidi controls from tool names, descriptions, and schemas`,
            server.name,
            tool.name,
            `invisible ${unicode.invisibleCount}, bidi ${unicode.bidiControlCount}`,
          ),
        );
      }
      const volatile = detectVolatileText(`${tool.description}\n${stableStringify(tool.inputSchema)}`);
      if (volatile.length > 0) {
        volatileTools++;
        findings.push(
          finding(
            "medium",
            "MCA017",
            `Tool definition contains volatile text (${volatile.join(", ")}); changing tool bytes break the prompt-cache prefix and can raise cost instead of lowering it`,
            server.name,
            tool.name,
            volatile.join(","),
          ),
        );
      }
      const haystack = `${tool.name}\n${tool.description}\n${stableStringify(tool.inputSchema)}`;
      for (const rule of RISK_RULES) {
        if (rule.pattern.test(haystack)) {
          findings.push(
            finding(rule.severity, "MCA014", rule.message, server.name, tool.name, rule.category),
          );
        }
      }
    }
  }

  if (totalTools > thresholds.maxTools) {
    findings.push(finding("medium", "MCA015", `${totalTools} tools exceeds budget of ${thresholds.maxTools}`));
  }
  if (totalTools > thresholds.routingCeiling) {
    findings.push(
      finding(
        totalTools > thresholds.routingCeiling * 2 ? "high" : "medium",
        "MCA024",
        `${totalTools} tools exceeds the ${thresholds.routingCeiling}-tool routing ceiling; past this size tool-selection quality degrades and the full catalog is resent every request. Split servers by task, or load tools through a search/describe dispatcher (see summary.catalog)`,
        null,
        null,
        `${totalTools} tools`,
      ),
    );
  }
  if (totalTokens > thresholds.maxTotalTokens) {
    findings.push(
      finding("high", "MCA016", `Estimated MCP context ${totalTokens} tokens exceeds budget ${thresholds.maxTotalTokens}`),
    );
  }

  const instructions = analyzeInstructions(servers);
  for (const name of instructions.missing) {
    findings.push(
      finding(
        "low",
        "MCA028",
        "Server snapshot has tools but empty instructions; clients may never consult it. State when to use this server in the initialize instructions",
        name,
      ),
    );
  }
  if (instructions.checkFirst.length >= 2) {
    findings.push(
      finding(
        "medium",
        "MCA029",
        `${instructions.checkFirst.length} servers each demand to be checked first (${instructions.checkFirst.join(", ")}); competing check-first instructions waste calls and make routing unpredictable. Keep one primary and scope the rest`,
        null,
        null,
        instructions.checkFirst.join(", "),
      ),
    );
  }
  for (const mismatch of instructions.readOnlyMismatches) {
    findings.push(
      finding(
        "high",
        "MCA030",
        `Instructions claim read-only access but write-capable tools are exposed: ${mismatch.tools.join(", ")}. Fix the claim or drop the tools`,
        mismatch.server,
        null,
        mismatch.tools.join(", "),
      ),
    );
  }

  const pinning = analyzeLaunchPinning(servers);
  for (const entry of pinning.floating) {
    findings.push(
      finding(
        "medium",
        "MCA031",
        `Floating package version in launch spec "${entry.spec}" (${entry.reason}): ${entry.runner} resolves it at launch time, so the server can silently change or lag behind the newest release. Pin an exact version (for example pkg@1.2.3) and bump it deliberately`,
        entry.server,
        null,
        entry.spec,
      ),
    );
  }

  const costGates = analyzeCostGates(servers);
  for (const entry of costGates.uncapped) {
    findings.push(
      finding(
        "medium",
        "MCA032",
        "Paid tool has no cost-cap argument (max_cost, budget, spend limit, ...): the agent cannot bound what one call may charge, so a retry loop or oversized batch is an open-ended bill. Add a required max-cost parameter and refuse calls that would exceed it",
        entry.server,
        entry.tool,
      ),
    );
  }
  for (const entry of costGates.optionalCap) {
    findings.push(
      finding(
        "low",
        "MCA033",
        `Paid tool cost cap "${entry.capParam}" is optional, so the agent can omit it and spend without a per-call bound. Make the cap required (or default it server-side and state the default)`,
        entry.server,
        entry.tool,
        entry.capParam,
      ),
    );
  }
  for (const entry of costGates.batchWithoutPartialBilling) {
    findings.push(
      finding(
        "low",
        "MCA034",
        "Batch paid tool does not state its partial-success billing rule: are failed items charged, refunded, or free? State it in the description so the charge is predictable before the call",
        entry.server,
        entry.tool,
      ),
    );
  }

  const annotations = analyzeAnnotations(servers);
  for (const entry of annotations.contradictions) {
    findings.push(
      finding(
        "medium",
        "MCA035",
        "Tool annotations contradict themselves: readOnlyHint:true with destructiveHint:true (destructiveHint is only meaningful when readOnlyHint is false). Clients and reviewers read this as a destructive tool; set destructiveHint:false on a genuinely read-only tool",
        entry.server,
        entry.tool,
        "readOnlyHint+destructiveHint",
      ),
    );
  }
  for (const entry of annotations.readOnlyMismatches) {
    findings.push(
      finding(
        "high",
        "MCA036",
        "Tool claims readOnlyHint:true but its name says it writes, deletes, sends, or executes; a client that trusts the hint may skip the confirmation this call deserved. Fix the hint or rename/split the tool",
        entry.server,
        entry.tool,
        "readOnlyHint:true",
      ),
    );
  }
  for (const entry of annotations.destructiveUnderstated) {
    findings.push(
      finding(
        "high",
        "MCA037",
        "Tool sets destructiveHint:false (additive updates only) but its name/description says it deletes, drops, purges, or overwrites. Understated hints talk clients out of destructive-call confirmations; set destructiveHint:true",
        entry.server,
        entry.tool,
        "destructiveHint:false",
      ),
    );
  }
  for (const entry of annotations.openWorldUnderstated) {
    findings.push(
      finding(
        "medium",
        "MCA038",
        "Tool sets openWorldHint:false (closed domain) but its name/description reaches the web, email, webhooks, or another external system. State the open-world reach so clients can gate egress",
        entry.server,
        entry.tool,
        "openWorldHint:false",
      ),
    );
  }
  for (const entry of annotations.idempotentOverstated) {
    findings.push(
      finding(
        "medium",
        "MCA039",
        "Tool claims idempotentHint:true but its name says each call appends, increments, sends, charges, or posts, and the description gives no upsert/dedup/idempotency-key evidence. A client may retry it and duplicate the effect",
        entry.server,
        entry.tool,
        "idempotentHint:true",
      ),
    );
  }
  for (const entry of annotations.defaultTraps) {
    findings.push(
      entry.invalidHints.length > 0
        ? finding(
            "medium",
            "MCA040",
            `Annotation hint(s) ${entry.invalidHints.join(", ")} are not booleans; clients may ignore or reject non-boolean hints and fall back to the pessimistic defaults (not read-only, destructive, open-world). Use true/false, not strings`,
            entry.server,
            entry.tool,
            entry.invalidHints.join(","),
          )
        : finding(
            "low",
            "MCA040",
            "Partially annotated read-looking tool omits readOnlyHint, so the spec defaults apply: readOnlyHint:false and destructiveHint:true. Clients that confirm destructive calls will prompt on every call, and reviewers may reject it. State readOnlyHint:true and destructiveHint:false explicitly if it only reads",
            entry.server,
            entry.tool,
            "readOnlyHint omitted",
          ),
    );
  }

  const timeoutSafety = analyzeTimeoutSafety(servers);
  for (const entry of timeoutSafety.timeoutUnknownUnstated) {
    findings.push(
      finding(
        entry.paid || entry.destructive ? "high" : "medium",
        "MCA041",
        "Side-effecting tool does not state its timeout/unknown-outcome rule: if the call times out, did the effect apply, and how does the agent check before retrying? State it (for example: on timeout the outcome is unknown, check status by id, do not retry blindly)",
        entry.server,
        entry.tool,
        entry.longRunning ? "long-running" : entry.paid ? "paid" : "destructive",
      ),
    );
  }
  for (const entry of timeoutSafety.noIdempotencyKey) {
    findings.push(
      finding(
        "medium",
        "MCA042",
        "Side-effecting tool accepts no idempotency/dedup key and gives no idempotency evidence, so a retry after an unknown timeout can duplicate the effect (second charge, message, or record). Accept an idempotency_key and return the original result for a repeated key",
        entry.server,
        entry.tool,
      ),
    );
  }
  for (const entry of timeoutSafety.inBandErrors) {
    findings.push(
      finding(
        "medium",
        "MCA043",
        "Tool description says errors are returned in-band (error message / success:false / never throws) but never mentions isError:true, so clients and agents may read a failure as a successful result. Set isError:true on tool errors, or state that you do",
        entry.server,
        entry.tool,
      ),
    );
  }

  const combinations = analyzeCombinations(servers);
  for (const pair of combinations.fileWriteGit) {
    findings.push(
      finding(
        pair.severity,
        "MCA044",
        `Cross-server combination: file-write server "${pair.servers[0]}" plus git server "${pair.servers[1]}" composes into command execution — writing .git/config (core.fsmonitor / core.hooksPath) makes the next git status/diff call run an arbitrary command, even though neither server exposes a shell. Make .git read-only for the write server (exclude it from allowed directories), pin hooksPath to an empty directory, or drop one of the pair`,
        pair.servers[0],
        null,
        `${pair.servers[0]} + ${pair.servers[1]}`,
      ),
    );
  }
  for (const pair of combinations.fileWriteExecutor) {
    findings.push(
      finding(
        pair.severity,
        "MCA045",
        `Cross-server combination: file-write server "${pair.servers[0]}" plus config-executor server "${pair.servers[1]}" (package manager / Docker / make / CI) — writing package.json scripts, a Makefile, a compose file, or a CI workflow turns the executor's next run into arbitrary command execution. Scope the write server away from project config, or require confirmation before the executor runs project-defined commands`,
        pair.servers[0],
        null,
        `${pair.servers[0]} + ${pair.servers[1]}`,
      ),
    );
  }
  for (const pair of combinations.secretEgress) {
    findings.push(
      finding(
        pair.severity,
        "MCA046",
        `Cross-server combination: secret-access server "${pair.servers[0]}" plus network-egress server "${pair.servers[1]}" is a ready-made exfiltration path — anything the first can read, the second can send out, and prompt injection only needs to chain two ordinary tool calls. Split them across sessions/profiles, or put egress behind an allowlist and per-call confirmation`,
        pair.servers[0],
        null,
        `${pair.servers[0]} + ${pair.servers[1]}`,
      ),
    );
  }


  const outputBudget = analyzeOutputBudget(servers);
  for (const entry of outputBudget.unbounded) {
    findings.push(
      finding(
        entry.explicitDump ? "high" : "medium",
        "MCA047",
        "Bulk-return tool has no way to bound its result: no limit/page-size/cursor/max-bytes/summary parameter and no stated cap, so one call can dump an unbounded list, log, or file into the context window and evict the conversation. Add a bounded parameter with a sane default, paginate, or return a summary/excerpt plus a reference the agent can query",
        entry.server,
        entry.tool,
        entry.explicitDump ? "explicit full/all return" : "no bound parameter or stated cap",
      ),
    );
  }
  for (const entry of outputBudget.uncappedLimit) {
    findings.push(
      finding(
        "medium",
        "MCA048",
        `Result-size parameter (${entry.uncappedParams.join(", ")}) has no schema maximum, so the agent can request an arbitrarily large return and the bound is decorative. Set maximum (and a modest default) so the server, not the prompt, enforces the output budget`,
        entry.server,
        entry.tool,
        entry.uncappedParams.join(", "),
      ),
    );
  }
  for (const entry of outputBudget.opaqueReturn) {
    findings.push(
      finding(
        "low",
        "MCA049",
        "Bulk-return tool is bounded but never states its return shape: no outputSchema and no description of what comes back, so a client cannot budget or parse the result before calling. Declare an outputSchema or state the return shape and typical size",
        entry.server,
        entry.tool,
      ),
    );
  }

  const pagination = analyzePagination(servers);
  for (const entry of pagination.paginationBlind) {
    findings.push(
      finding(
        "medium",
        "MCA050",
        `List tool takes a page-size parameter (${entry.pageSizeParams.join(", ")}) but offers no cursor/offset/page input and no has_more/total/next_cursor signal, so the agent cannot tell whether the first page is everything or fetch the rest — 20 invoices returned, is there a 21st? Add a continuation input plus a has_more/total/next_cursor field, or state that results are complete`,
        entry.server,
        entry.tool,
        entry.pageSizeParams.join(", "),
      ),
    );
  }
  for (const entry of pagination.cursorWithoutTerminator) {
    findings.push(
      finding(
        "low",
        "MCA051",
        `List tool accepts a continuation input (${entry.continuationInputs.join(", ")}) but never states how the agent knows it is done: no has_more/total/next_cursor field in the output schema and no termination rule in the description, so pagination either stops early or loops. Return next_cursor (null when exhausted) or has_more/total`,
        entry.server,
        entry.tool,
        entry.continuationInputs.join(", "),
      ),
    );
  }
  for (const entry of pagination.truncatedCatalogs) {
    findings.push(
      finding(
        "medium",
        "MCA052",
        `This tools/list snapshot still carries nextCursor after ${entry.toolCount} tool(s): it is a partial catalog, so token totals, combination pairs, and every per-tool check in this report understate the real server. Follow nextCursor to the end and audit the complete catalog`,
        entry.server,
        null,
        "nextCursor present",
      ),
    );
  }

  const localTransport = analyzeLocalTransport(servers);
  const egress = analyzeEgress(servers, combinations);
  for (const entry of localTransport.nonLoopback) {
    const worst = entry.exposed.some((item) => item.class === "wildcard") ? "wildcard" : "private";
    findings.push(
      finding(
        worst === "wildcard" ? "high" : "medium",
        "MCA053",
        `Local MCP server is reachable beyond loopback (${entry.exposed.map((item) => `${item.source}=${item.value}`).join(", ")}): anyone on the network can reach its tools, not just local processes. Bind 127.0.0.1 (or use stdio) unless remote access is intentional and authenticated`,
        entry.server,
        null,
        entry.exposed.map((item) => item.value).join(", "),
      ),
    );
  }
  for (const entry of localTransport.originUnknown) {
    findings.push(
      finding(
        "low",
        "MCA054",
        "Local HTTP MCP server shows no Host/Origin validation in this config (unknown, not proven unguarded — the check may live in server code): without it, any web page the user visits can try to drive the local server (DNS rebinding). Confirm the server validates Host/Origin, or declare allowedHosts/allowedOrigins",
        entry.server,
      ),
    );
  }
  for (const entry of localTransport.secretFiles) {
    for (const ref of entry.secretFileRefs) {
      findings.push(
        finding(
          "low",
          "MCA055",
          `Secret file referenced via ${ref.key}: ${ref.path} (contents not read). Verify it is mode 0600 and outside any synced/shared folder, so other local users and tools cannot read the credential`,
          entry.server,
          null,
          ref.path,
        ),
      );
    }
  }

  const counts = { high: 0, medium: 0, low: 0 };
  for (const item of findings) counts[item.severity]++;
  const score = Math.max(0, 100 - counts.high * 18 - counts.medium * 7 - counts.low * 2);

  return {
    version: VERSION,
    summary: {
      servers: servers.length,
      tools: totalTools,
      estimatedTokens: totalTokens,
      score,
      findings: counts,
      thresholds,
      schema: {
        totalSchemaBytes,
        totalSchemaTokens,
        rootCombinatorTools,
        oversizedSchemaTools,
        maxToolSchemaBytes: thresholds.maxToolSchemaBytes,
        largestTools: largestSchemas.sort((a, b) => b.schemaBytes - a.schemaBytes).slice(0, 5),
        note:
          rootCombinatorTools === 0 && oversizedSchemaTools === 0
            ? "Tool schemas fit the per-tool byte budget and none use root-level combinators."
            : "Oversized or root-combinator schemas risk silent truncation or dropped fields in some MCP clients; flatten, split, or describe on demand.",
      },
      catalog: {
        ...adviseCatalogStrategy({
          toolCount: totalTools,
          totalTokens,
          signatureTokens,
          routingCeiling: thresholds.routingCeiling,
        }),
        confusablePairs,
      },
      cache: {
        volatileTools,
        prefixStable: volatileTools === 0,
        note:
          volatileTools === 0
            ? "No volatile text found in tool definitions; keep tool order and descriptions byte-stable to preserve prompt-cache hits."
            : "Volatile tool text can invalidate the prompt-cache prefix on every request; move live values into tool results, not definitions.",
      },
      unicode: {
        nonNfcTools,
        invisibleTools,
        extraCodePoints: unicodeExtraCodePoints,
        extraUtf8Bytes: unicodeExtraUtf8Bytes,
        note:
          nonNfcTools === 0 && invisibleTools === 0
            ? "Tool definition text is NFC-normalized with no invisible or bidirectional control characters."
            : "Normalize tool definitions to NFC and strip invisible/bidi controls; decomposed or hidden characters tax tokens, break cache prefixes, and can conceal instructions from reviewers.",
      },
      instructions: {
        ...instructions,
        note:
          instructions.snapshotServers === 0
            ? "No initialize-result instructions in this input (plain launch config); audit a snapshot to check missing, competing check-first, and read-only-mismatch instructions."
            : instructions.missing.length === 0 &&
                instructions.checkFirst.length < 2 &&
                instructions.readOnlyMismatches.length === 0
              ? "Server instructions are present, non-competing, and consistent with the exposed tools."
              : "Instructions steer whether clients consult a server at all; fill gaps, resolve check-first competition, and keep read-only claims honest.",
      },
      pinning: {
        ...pinning,
        note:
          pinning.runners === 0
            ? "No package-runner launches in this config."
            : pinning.floating.length === 0
              ? "Every package-runner launch pins an exact version."
              : "Floating launch specs resolve at launch time; pin exact versions so the audited server is the server that runs.",
      },
      costGates: {
        ...costGates,
        note:
          costGates.paidTools === 0
            ? "No tool advertises billing in its name or description."
            : costGates.uncapped.length === 0 &&
                costGates.optionalCap.length === 0 &&
                costGates.batchWithoutPartialBilling.length === 0
              ? "Every paid tool takes a required cost cap, and batch tools state their partial-success billing rule."
              : "Paid tools should take a required per-call cost cap and refuse calls above it; batch tools should state whether failed items are charged.",
      },
      annotations: {
        ...annotations,
        note:
          annotations.annotatedTools === 0
            ? "No tool carries annotations; clients apply the pessimistic defaults (not read-only, destructive, not idempotent, open-world) to every tool."
            : annotations.tools.every((entry) => entry.issues.length === 0)
              ? "Every annotated tool's hints are consistent with its name and description, with spec defaults applied to omitted hints."
              : "Hints are untrusted by spec, but inconsistent or understated hints still mislead confirmation gates and reviewers; fix the flagged tools and state readOnlyHint explicitly on read tools.",
      },
      timeoutSafety: {
        ...timeoutSafety,
        note:
          timeoutSafety.tools.length === 0
            ? "No long-running, paid, or destructive side-effecting tool, and no in-band error wording."
            : timeoutSafety.tools.every((entry) => entry.issues.length === 0)
              ? "Every at-risk tool states its timeout/unknown-outcome rule and how a retry is deduplicated."
              : "A timed-out call is unknown, not failed: state whether the effect may have applied, how to check, and deduplicate retries with an idempotency key. Tool errors belong in isError:true, not only in result text.",
      },
      outputBudget: {
        ...outputBudget,
        note:
          outputBudget.bulkTools === 0
            ? "No bulk-return (list/search/fetch/log/dump) tool in this catalog."
            : outputBudget.tools.every((entry) => entry.issues.length === 0)
              ? "Every bulk-return tool can be bounded, its bound has a ceiling, and its return shape is stated."
              : "A tool result is paid in context after the call: bound bulk returns, cap the bound in the schema, and state the return shape (outputSchema) so one dump cannot evict the conversation.",
      },
      pagination: {
        ...pagination,
        note:
          pagination.listTools === 0 && pagination.truncatedCatalogs.length === 0
            ? "No list/search tool and no truncated tools/list snapshot."
            : pagination.paginationBlind.length === 0 &&
                pagination.cursorWithoutTerminator.length === 0 &&
                pagination.truncatedCatalogs.length === 0
              ? "Every list tool can be continued and states when it is done; the catalog snapshot is complete."
              : "A page is half a contract: list tools need a continuation input plus a has_more/total/next_cursor signal, and a snapshot with nextCursor is a partial catalog.",
      },
      localTransport: {
        ...localTransport,
        note:
          localTransport.httpServers === 0 && localTransport.secretFiles.length === 0
            ? "No local HTTP transport or secret-file reference in this config (stdio servers are not network-reachable)."
            : localTransport.nonLoopback.length === 0 &&
                localTransport.originUnknown.length === 0 &&
                localTransport.secretFiles.length === 0
              ? "Local HTTP servers bind loopback with a Host/Origin guard declared, and no secret file is referenced."
              : "Local is not the same as private: bind loopback, validate Host/Origin against DNS rebinding, and keep token files at 0600. Origin-guard findings are config-layer unknowns, not proof the server lacks the check.",
      },
      combinations: {
        ...combinations,
        note:
          combinations.pairs.length === 0
            ? "No dangerous cross-server combination (file-write x git, file-write x config-executor, secret x egress) among enabled servers."
            : "Servers compose: individually benign capabilities chain into command execution or exfiltration. Break the pair, scope the write server, or gate the trigger behind confirmation.",
      },
      egress,
      ...(options.requestsPerDay || options.pricePerMillionTokens
        ? { cost: estimateCost(totalTokens, options) }
        : {}),
    },
    servers: servers.map((server) => ({
      name: server.name,
      sourcePath: server.sourcePath,
      transport: server.transport,
      command: server.command,
      args: server.args,
      url: server.url,
      envKeys: server.envKeys,
      headerKeys: server.headerKeys,
      disabled: server.disabled,
      instructionsChars: server.instructions === null ? null : server.instructions.length,
      estimatedTokens: server.estimatedTokens,
      tools: server.tools.map((tool) => ({
        name: tool.name,
        description: tool.description,
        estimatedTokens: tool.estimatedTokens,
        schemaTokens: tool.schemaTokens,
        schemaBytes: tool.schema.bytes,
        schemaDepth: tool.schema.depth,
        rootCombinators: tool.schema.rootCombinators,
        descriptionTokens: tool.descriptionTokens,
        annotations: tool.annotations ?? null,
      })),
    })),
    findings: findings.sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        String(a.server).localeCompare(String(b.server)) ||
        String(a.tool).localeCompare(String(b.tool)) ||
        a.code.localeCompare(b.code),
    ),
  };
}

function severityRank(severity) {
  return { low: 1, medium: 2, high: 3 }[severity] ?? 0;
}

function lockableServer(server) {
  return {
    name: server.name,
    transport: server.transport,
    command: server.command,
    args: server.args,
    url: server.url,
    envKeys: server.envKeys,
    headerKeys: server.headerKeys,
    disabled: server.disabled,
    tools: server.tools
      .map((tool) => ({
        name: tool.name,
        description: tool.description,
        inputSchema: tool.inputSchema,
        ...(tool.outputSchema ? { outputSchema: tool.outputSchema } : {}),
        ...(tool.annotations ? { annotations: tool.annotations } : {}),
      }))
      .sort((a, b) => a.name.localeCompare(b.name)),
  };
}

export function toolFingerprints(server) {
  // Per-field hashes so a drift report can name *which* tool changed and
  // *what kind* of field changed, without storing the definitions (or any
  // secret value) in the lockfile.
  const fingerprints = {};
  for (const tool of [...server.tools].sort((a, b) => a.name.localeCompare(b.name))) {
    fingerprints[tool.name] = {
      description: sha256(tool.description ?? ""),
      inputSchema: sha256(tool.inputSchema ?? {}),
      outputSchema: sha256(tool.outputSchema ?? null),
      annotations: sha256(tool.annotations ?? null),
    };
  }
  return fingerprints;
}

export function createLock(config) {
  const servers = extractServers(config)
    .map((server) => {
      const lockable = lockableServer(server);
      return {
        name: server.name,
        transport: server.transport,
        estimatedTokens: server.estimatedTokens,
        tools: server.tools.map((tool) => tool.name).sort(),
        toolFingerprints: toolFingerprints(server),
        hash: sha256(lockable),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name));
  return {
    lockfileVersion: 2,
    generator: `mcp-context-auditor@${VERSION}`,
    // Secret values are intentionally excluded; only key names are locked.
    secrets: "redacted",
    servers,
    configHash: sha256(servers.map(({ name, hash }) => ({ name, hash }))),
  };
}

function isLock(value) {
  return isObject(value) && (value.lockfileVersion === 1 || value.lockfileVersion === 2) && Array.isArray(value.servers);
}

export function diffLocks(oldLock, newLockOrConfig) {
  const next = isLock(newLockOrConfig) ? newLockOrConfig : createLock(newLockOrConfig);
  const before = new Map((oldLock.servers ?? []).map((server) => [server.name, server]));
  const after = new Map((next.servers ?? []).map((server) => [server.name, server]));
  const addedServers = [...after.keys()].filter((name) => !before.has(name)).sort();
  const removedServers = [...before.keys()].filter((name) => !after.has(name)).sort();
  const changedServers = [];

  for (const name of [...before.keys()].filter((name) => after.has(name)).sort()) {
    const a = before.get(name);
    const b = after.get(name);
    if (a.hash === b.hash) continue;
    const oldTools = new Set(a.tools ?? []);
    const newTools = new Set(b.tools ?? []);
    // Per-tool field-level detail when both sides carry fingerprints
    // (lockfileVersion 2). A v1 lock has none: degrade to the server-level
    // report and say so, instead of guessing which tool changed.
    const oldFingerprints = isObject(a.toolFingerprints) ? a.toolFingerprints : null;
    const newFingerprints = isObject(b.toolFingerprints) ? b.toolFingerprints : null;
    const changedTools = [];
    if (oldFingerprints && newFingerprints) {
      for (const tool of [...oldTools].filter((tool) => newTools.has(tool)).sort()) {
        const beforeFp = oldFingerprints[tool] ?? {};
        const afterFp = newFingerprints[tool] ?? {};
        const changedFields = ["description", "inputSchema", "outputSchema", "annotations"].filter(
          (field) => beforeFp[field] !== afterFp[field],
        );
        if (changedFields.length > 0) changedTools.push({ name: tool, changedFields });
      }
    }
    changedServers.push({
      name,
      oldHash: a.hash,
      newHash: b.hash,
      tokenDelta: (b.estimatedTokens ?? 0) - (a.estimatedTokens ?? 0),
      addedTools: [...newTools].filter((tool) => !oldTools.has(tool)).sort(),
      removedTools: [...oldTools].filter((tool) => !newTools.has(tool)).sort(),
      changedTools,
      toolDetail: oldFingerprints && newFingerprints ? "per-tool" : "unavailable-v1-lock",
    });
  }

  return {
    ok: addedServers.length === 0 && removedServers.length === 0 && changedServers.length === 0,
    addedServers,
    removedServers,
    changedServers,
    oldConfigHash: oldLock.configHash ?? null,
    newConfigHash: next.configHash ?? null,
  };
}


const INSTALL_CHECKS = [
  { id: "launch", label: "Launch & transport", codes: ["MCA001","MCA003","MCA004","MCA005","MCA006","MCA007","MCA008","MCA023","MCA031","MCA053","MCA054","MCA055"],
    action: "Pin exact versions, use HTTPS, bind loopback, validate Host/Origin, keep token files 0600, and drop broad launch permissions before installing." },
  { id: "secrets", label: "Secrets & injection", codes: ["MCA009","MCA010","MCA014","MCA025","MCA026","MCA027"],
    action: "Remove hardcoded secrets and hidden/injected description text; rotate anything already exposed." },
  { id: "context", label: "Context tax", codes: ["MCA002","MCA011","MCA012","MCA013","MCA015","MCA016","MCA017","MCA018","MCA019","MCA020","MCA021","MCA022","MCA024"],
    action: "Trim the catalog or load signatures first so the tool list stops taxing every request." },
  { id: "instructions", label: "Server instructions", codes: ["MCA028","MCA029","MCA030"],
    action: "Resolve missing/competing check-first instructions and read-only claims that contradict the tools." },
  { id: "cost", label: "Paid-tool cost gates", codes: ["MCA032","MCA033","MCA034"],
    action: "Require a per-call cost cap on paid tools and state partial-success billing." },
  { id: "annotations", label: "Annotation honesty", codes: ["MCA035","MCA036","MCA037","MCA038","MCA039","MCA040"],
    action: "Fix hints that understate write/destructive/open-world behavior; confirmation gates read them." },
  { id: "timeout", label: "Timeout / unknown outcome", codes: ["MCA041","MCA042","MCA043"],
    action: "State the timeout rule, deduplicate retries with an idempotency key, and return errors as isError:true." },
  { id: "combinations", label: "Cross-server combinations", codes: ["MCA044","MCA045","MCA046"],
    action: "Break dangerous server pairs (file-write x git/executor, secret x egress) or scope/gate the trigger." },
  { id: "output", label: "Output budget", codes: ["MCA047","MCA048","MCA049"],
    action: "Bound bulk tool returns (limit/pagination/summary), cap the bound in the schema, and state the return shape." },
  { id: "pagination", label: "Pagination completeness", codes: ["MCA050","MCA051","MCA052"],
    action: "Give list tools a continuation input plus has_more/total/next_cursor, and audit the complete catalog (follow tools/list nextCursor)." },
];

/**
 * One-page pre-install verdict over an audit report: should this MCP
 * config be installed as-is, installed with caution, or fixed first?
 * Purely derived from findings — no new heuristics, so the card can
 * never disagree with the full report it summarizes.
 */
export function buildInstallCard(report) {
  const findings = report.findings ?? [];
  const byCode = new Map();
  for (const item of findings) {
    if (!byCode.has(item.code)) byCode.set(item.code, []);
    byCode.get(item.code).push(item);
  }
  const checks = INSTALL_CHECKS.map((check) => {
    const hits = check.codes.flatMap((code) => byCode.get(code) ?? []);
    const status = hits.some((item) => item.severity === "high")
      ? "fail"
      : hits.length > 0
        ? "warn"
        : "pass";
    return {
      id: check.id,
      label: check.label,
      status,
      findings: hits.length,
      codes: [...new Set(hits.map((item) => item.code))].sort(),
      action: status === "pass" ? null : check.action,
    };
  });
  const high = findings.filter((item) => item.severity === "high");
  const verdict = high.length > 0 ? "fix-first" : findings.length > 0 ? "caution" : "install";
  return {
    verdict,
    headline:
      verdict === "fix-first"
        ? "Do not install yet — fix the high-severity findings first."
        : verdict === "caution"
          ? "Install with caution — no blockers, but review the warnings."
          : "Install — no findings at the configured budgets.",
    score: report.summary.score,
    servers: report.summary.servers,
    tools: report.summary.tools,
    estimatedTokens: report.summary.estimatedTokens,
    counts: report.summary.findings,
    checks,
    blockers: high.slice(0, 5).map((item) => ({
      code: item.code,
      server: item.server,
      tool: item.tool,
      message: item.message,
    })),
    nextActions: checks.filter((check) => check.action).map((check) => check.action),
  };
}

export function formatInstallCard(report, title = "MCP Pre-Install Card") {
  const card = buildInstallCard(report);
  const icon = { pass: "✅", warn: "⚠️", fail: "⛔" };
  const lines = [
    `# ${title}`,
    "",
    `**Verdict: ${card.verdict}** — ${card.headline}`,
    "",
    `**Score:** ${card.score}/100 · **Servers:** ${card.servers} · **Tools:** ${card.tools} · **Context tax:** ~${card.estimatedTokens} tokens/request · **Findings:** ${card.counts.high} high / ${card.counts.medium} medium / ${card.counts.low} low`,
    "",
    "| Check | Status | Findings | Codes |",
    "|---|---|---:|---|",
    ...card.checks.map(
      (check) =>
        `| ${check.label} | ${icon[check.status]} ${check.status} | ${check.findings} | ${check.codes.length ? check.codes.join(", ") : "—"} |`,
    ),
    "",
  ];
  if (card.blockers.length > 0) {
    lines.push("## Blockers (high severity)", "");
    for (const blocker of card.blockers) {
      const where = [blocker.server, blocker.tool].filter(Boolean).join(" / ");
      lines.push(`- **${blocker.code}**${where ? ` (${escapeCell(where)})` : ""}: ${blocker.message}`);
    }
    lines.push("");
  }
  if (card.nextActions.length > 0) {
    lines.push("## Before you install", "", ...card.nextActions.map((action) => `- ${action}`), "");
  }
  lines.push(
    "> Derived from the full audit findings; run `--format markdown` for every finding and table.",
    "",
  );
  return lines.join("\n");
}

export function formatMarkdown(report, title = "MCP Context Audit") {
  const lines = [
    `# ${title}`,
    "",
    `**Score:** ${report.summary.score}/100 · **Servers:** ${report.summary.servers} · **Tools:** ${report.summary.tools} · **Estimated context:** ${report.summary.estimatedTokens} tokens`,
    "",
    "## Servers",
    "",
    "| Server | Transport | Tools | Est. tokens |",
    "|---|---|---:|---:|",
    ...report.servers.map(
      (server) => `| ${escapeCell(server.name)} | ${server.transport} | ${server.tools.length} | ${server.estimatedTokens} |`,
    ),
    "",
    "## Findings",
    "",
  ];
  if (report.findings.length === 0) lines.push("No findings. This MCP config is within the configured budgets.", "");
  else {
    lines.push("| Severity | Code | Server | Tool | Finding |", "|---|---|---|---|---|");
    for (const item of report.findings) {
      lines.push(
        `| ${item.severity} | ${item.code} | ${escapeCell(item.server ?? "-")} | ${escapeCell(item.tool ?? "-")} | ${escapeCell(item.message)} |`,
      );
    }
    lines.push("");
  }
  if (report.summary.schema && report.summary.schema.largestTools.length > 0) {
    const sc = report.summary.schema;
    lines.push(
      "## Schema budget",
      "",
      `Tool inputSchemas total **${sc.totalSchemaBytes} bytes** (~${sc.totalSchemaTokens} tokens) against a ${sc.maxToolSchemaBytes}-byte per-tool budget. ${sc.oversizedSchemaTools} tool(s) exceed it; ${sc.rootCombinatorTools} tool(s) use root-level anyOf/oneOf/allOf, which some clients prune or drop fields from.`,
      "",
      "| Server | Tool | Schema bytes | Est. schema tokens |",
      "|---|---|---:|---:|",
      ...sc.largestTools.map(
        (item) => `| ${escapeCell(item.server)} | ${escapeCell(item.tool)} | ${item.schemaBytes} | ${item.schemaTokens} |`,
      ),
      "",
    );
  }
  if (report.summary.catalog && report.summary.tools > 0) {
    const cat = report.summary.catalog;
    lines.push(
      "## Catalog loading strategy",
      "",
      `**Recommended:** ${cat.strategy} · **Tools:** ${cat.toolCount} (routing ceiling ${cat.routingCeiling}) · **Full catalog:** ~${cat.fullTokens} tokens · **Signature-only:** ~${cat.signatureTokens} tokens (~${cat.signatureSavingsPercent}% smaller)`,
      "",
      cat.note,
      "",
    );
  }
  if (report.summary.cache) {
    lines.push(
      "## Prompt-cache stability",
      "",
      report.summary.cache.prefixStable
        ? "No volatile text in tool definitions. Keep tool order and descriptions byte-stable to preserve cache hits."
        : `⚠️ ${report.summary.cache.volatileTools} tool(s) contain volatile text (timestamps, dates, IDs, placeholders). Changing tool bytes break the prompt-cache prefix — move live values into tool results, not definitions.`,
      "",
    );
  }
  if (report.summary.unicode && (report.summary.unicode.nonNfcTools > 0 || report.summary.unicode.invisibleTools > 0)) {
    const u = report.summary.unicode;
    lines.push(
      "## Unicode hygiene",
      "",
      `\u26a0\ufe0f ${u.nonNfcTools} tool(s) carry non-NFC (decomposed) text (+${u.extraCodePoints} code points / +${u.extraUtf8Bytes} UTF-8 bytes vs NFC); ${u.invisibleTools} tool(s) contain invisible or bidirectional control characters. Normalize definitions to NFC and strip hidden controls before publishing.`,
      "",
    );
  }
  if (report.summary.costGates && report.summary.costGates.paidTools > 0) {
    const g = report.summary.costGates;
    lines.push(
      "## Paid-tool cost gates",
      "",
      `${g.paidTools} paid tool(s): ${g.uncapped.length} with no cost-cap argument, ${g.optionalCap.length} with an optional cap the agent can omit, ${g.batchWithoutPartialBilling.length} batch tool(s) that do not state whether failed items are charged.`,
      "",
      "| Server | Tool | Cost cap | Required | Batch | Partial billing stated |",
      "|---|---|---|---|---|---|",
      ...g.tools.map(
        (item) =>
          `| ${escapeCell(item.server)} | ${escapeCell(item.tool)} | ${item.capParam ?? "—"} | ${item.capRequired ? "yes" : "no"} | ${item.batch ? "yes" : "no"} | ${item.partialBillingStated ? "yes" : "no"} |`,
      ),
      "",
    );
  }
  if (report.summary.annotations && report.summary.annotations.annotatedTools > 0) {
    const a = report.summary.annotations;
    lines.push(
      "## Tool annotations",
      "",
      `${a.annotatedTools} annotated tool(s), ${a.unannotatedTools} without annotations (spec defaults: not read-only, destructive, not idempotent, open-world). Effective hints below apply those defaults to omitted fields.`,
      "",
      "| Server | Tool | readOnly | destructive | idempotent | openWorld | Issues |",
      "|---|---|---|---|---|---|---|",
      ...a.tools.map(
        (item) =>
          `| ${escapeCell(item.server)} | ${escapeCell(item.tool)} | ${item.effective.readOnlyHint} | ${item.effective.destructiveHint} | ${item.effective.idempotentHint} | ${item.effective.openWorldHint} | ${item.issues.length ? item.issues.join(", ") : "—"} |`,
      ),
      "",
    );
  }
  if (report.summary.timeoutSafety && report.summary.timeoutSafety.tools.length > 0) {
    const t = report.summary.timeoutSafety;
    lines.push(
      "## Timeout / unknown-outcome safety",
      "",
      `${t.atRiskTools} at-risk tool(s) (side-effecting and long-running, paid, or destructive): ${t.timeoutUnknownUnstated.length} without a stated timeout/unknown-outcome rule, ${t.noIdempotencyKey.length} with no idempotency key, ${t.inBandErrors.length} returning errors in-band with no isError mention.`,
      "",
      "| Server | Tool | Long-running | Paid | Destructive | Idempotency key | Timeout rule stated | Issues |",
      "|---|---|---|---|---|---|---|---|",
      ...t.tools.map(
        (item) =>
          `| ${escapeCell(item.server)} | ${escapeCell(item.tool)} | ${item.longRunning ? "yes" : "no"} | ${item.paid ? "yes" : "no"} | ${item.destructive ? "yes" : "no"} | ${item.idempotencyParam ?? "—"} | ${item.timeoutSemanticsStated ? "yes" : "no"} | ${item.issues.length ? item.issues.join(", ") : "—"} |`,
      ),
      "",
    );
  }

  if (report.summary.outputBudget && report.summary.outputBudget.bulkTools > 0) {
    const o = report.summary.outputBudget;
    lines.push(
      "## Output budget",
      "",
      `${o.bulkTools} bulk-return tool(s) (list/search/fetch/log/dump): ${o.unbounded.length} with no way to bound the result (MCA047), ${o.uncappedLimit.length} whose limit parameter has no schema maximum (MCA048), ${o.opaqueReturn.length} bounded but with no stated return shape (MCA049). The catalog tax is paid before the first call; a tool result is paid after it.`,
      "",
      "| Server | Tool | Bound params | Stated cap | Output schema | Issues |",
      "|---|---|---|---|---|---|",
      ...o.tools.map(
        (item) =>
          `| ${escapeCell(item.server)} | ${escapeCell(item.tool)} | ${item.boundParams.length ? item.boundParams.join(", ") : "—"} | ${item.statedCap ? "yes" : "no"} | ${item.hasOutputSchema ? "yes" : "no"} | ${item.issues.length ? item.issues.join(", ") : "—"} |`,
      ),
      "",
    );
  }

  if (report.summary.pagination && (report.summary.pagination.listTools > 0 || report.summary.pagination.truncatedCatalogs.length > 0)) {
    const pg = report.summary.pagination;
    lines.push(
      "## Pagination completeness",
      "",
      `${pg.listTools} list/search tool(s): ${pg.paginationBlind.length} pagination-blind — page-size parameter but no continuation input or has_more/total/next_cursor signal (MCA050), ${pg.cursorWithoutTerminator.length} with a cursor but no termination signal (MCA051), ${pg.truncatedCatalogs.length} truncated tools/list snapshot(s) still carrying nextCursor (MCA052).`,
      "",
      "| Server | Tool | Page-size params | Continuation inputs | Signal stated | Issues |",
      "|---|---|---|---|---|---|",
      ...pg.tools.map(
        (item) =>
          `| ${escapeCell(item.server)} | ${escapeCell(item.tool)} | ${item.pageSizeParams.length ? item.pageSizeParams.join(", ") : "—"} | ${item.continuationInputs.length ? item.continuationInputs.join(", ") : "—"} | ${item.signalStated ? "yes" : "no"} | ${item.issues.length ? item.issues.join(", ") : "—"} |`,
      ),
      "",
    );
  }

  if (
    report.summary.localTransport &&
    (report.summary.localTransport.httpServers > 0 || report.summary.localTransport.secretFiles.length > 0)
  ) {
    const lt = report.summary.localTransport;
    lines.push(
      "## Local transport",
      "",
      `${lt.httpServers} HTTP server(s): ${lt.nonLoopback.length} reachable beyond loopback (MCA053), ${lt.originUnknown.length} with no Host/Origin guard visible in config — unknown, not proven unguarded (MCA054), ${lt.secretFiles.length} referencing a secret file whose 0600 permissions should be verified (MCA055). Static config audit only: nothing was started, connected to, or read from disk.`,
      "",
      "| Server | URL host | Bind hints | Origin guard in config | Secret files | Issues |",
      "|---|---|---|---|---|---|",
      ...lt.servers
        .filter((entry) => entry.localHttp || entry.urlHost || entry.secretFileRefs.length > 0)
        .map(
          (entry) =>
            `| ${escapeCell(entry.server)} | ${entry.urlHost ?? "—"} | ${entry.binds.length ? escapeCell(entry.binds.map((bind) => `${bind.source}=${bind.value}`).join(", ")) : "—"} | ${entry.originGuard ? "yes" : "unknown"} | ${entry.secretFileRefs.length ? escapeCell(entry.secretFileRefs.map((ref) => ref.path).join(", ")) : "—"} | ${entry.issues.length ? entry.issues.join(", ") : "—"} |`,
        ),
      "",
    );
  }

  if (report.summary.combinations && report.summary.combinations.pairs.length > 0) {
    const c = report.summary.combinations;
    lines.push(
      "## Cross-server combinations",
      "",
      `${c.pairs.length} dangerous pair(s): ${c.fileWriteGit.length} file-write x git (MCA044), ${c.fileWriteExecutor.length} file-write x config-executor (MCA045), ${c.secretEgress.length} secret x egress (MCA046). Individually benign servers compose into command execution or exfiltration.`,
      "",
      "| Kind | Servers | Severity |",
      "|---|---|---|",
      ...c.pairs.map(
        (pair) => `| ${pair.kind} | ${escapeCell(pair.servers.join(" + "))} | ${pair.severity} |`,
      ),
      "",
    );
  }
  if (report.summary.egress) {
    const eg = report.summary.egress;
    lines.push("## Egress inventory", "");
    if (eg.egressServers === 0) {
      lines.push(
        "No network-egress surface found in config — no remote destination and no fetch/upload/webhook/send tool among enabled servers.",
        "",
        eg.note,
        "",
      );
    } else {
      lines.push(
        `${eg.egressServers} of ${eg.servers.length} enabled server(s) can send data out (${eg.remoteServers} remote destination(s), ${eg.egressTools} egress-advertising tool(s)). Parameter and env/header names only — values are never reported. Retention is unknown: configs do not state how long a destination keeps what it receives.`,
        "",
        "| Server | Destination | Egress tools | Data-carrying params | Env/header keys | Retention | Secret x egress (MCA046) |",
        "|---|---|---|---|---|---|---|",
        ...eg.servers.map(
          (row) =>
            `| ${escapeCell(row.server)} | ${escapeCell(row.destination)} (${row.destinationClass}) | ${row.egressTools.length ? escapeCell(row.egressTools.join(", ")) : "—"} | ${row.dataParams.length ? escapeCell(row.dataParams.join(", ")) : "—"} | ${[...row.envKeys, ...row.headerKeys].length ? escapeCell([...row.envKeys, ...row.headerKeys].join(", ")) : "—"} | ${row.retention} | ${row.secretEgressPair ? "yes" : "—"} |`,
        ),
        "",
        eg.note,
        "",
      );
    }
  }
  if (report.summary.cost) {
    const c = report.summary.cost;
    lines.push(
      "## Projected catalog cost",
      "",
      `At ${c.requestsPerDay} requests/day and $${c.pricePerMillionTokens}/M input tokens, this catalog costs about **$${c.uncachedMonthlyUsd}/month uncached** vs **$${c.cachedMonthlyUsd}/month** at a ${Math.round(c.cacheHitRate * 100)}% cache hit rate (cached tokens at $${c.cachedPricePerMillionTokens}/M). Breaking the cache prefix forfeits roughly $${c.cacheSavingsMonthlyUsd}/month.`,
      "",
    );
  }
  lines.push(
    "> Token counts are a stable character-based estimate for budgeting and regression detection, not a model-specific tokenizer.",
    "",
  );
  return lines.join("\n");
}

function escapeCell(value) {
  return String(value).replaceAll("|", "\\|").replaceAll("\n", " ");
}

export function formatSarif(report, artifactUri = "mcp.json") {
  const rules = [...new Map(report.findings.map((item) => [item.code, item])).values()].map((item) => ({
    id: item.code,
    name: item.code,
    shortDescription: { text: item.message },
    fullDescription: { text: item.message },
    defaultConfiguration: { level: sarifLevel(item.severity) },
    helpUri: "https://github.com/sivien10969/mcp-context-auditor#readme",
    properties: { severity: item.severity },
  }));
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-context-auditor",
            version: VERSION,
            informationUri: "https://github.com/sivien10969/mcp-context-auditor",
            rules,
          },
        },
        results: report.findings.map((item) => ({
          ruleId: item.code,
          level: sarifLevel(item.severity),
          message: {
            text: [item.server, item.tool, item.message].filter(Boolean).join(" · "),
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: { startLine: 1 },
              },
            },
          ],
          partialFingerprints: {
            "mcp-context-auditor/v1": sha256([item.code, item.server, item.tool, item.evidence]),
          },
          properties: {
            severity: item.severity,
            server: item.server,
            tool: item.tool,
            evidence: item.evidence,
          },
        })),
      },
    ],
  };
}

function sarifLevel(severity) {
  return severity === "high" ? "error" : severity === "medium" ? "warning" : "note";
}

export function formatDiffMarkdown(diff) {
  const lines = ["# MCP Lock Diff", "", diff.ok ? "No drift detected." : "⚠️ MCP configuration drift detected.", ""];
  if (diff.addedServers.length) lines.push(`- Added servers: ${diff.addedServers.join(", ")}`);
  if (diff.removedServers.length) lines.push(`- Removed servers: ${diff.removedServers.join(", ")}`);
  for (const server of diff.changedServers) {
    lines.push(
      `- Changed server: ${server.name} (token delta ${server.tokenDelta >= 0 ? "+" : ""}${server.tokenDelta})`,
    );
    if (server.addedTools.length) lines.push(`  - Added tools: ${server.addedTools.join(", ")}`);
    if (server.removedTools.length) lines.push(`  - Removed tools: ${server.removedTools.join(", ")}`);
    for (const tool of server.changedTools ?? []) {
      lines.push(`  - Changed tool: ${tool.name} (${tool.changedFields.join(", ")} changed since the lock)`);
    }
    if (server.toolDetail === "unavailable-v1-lock") {
      lines.push("  - Per-tool detail unavailable: the baseline is a lockfileVersion 1 lock. Re-lock to get changed-tool field detail next time.");
    }
  }
  lines.push("");
  return lines.join("\n");
}
