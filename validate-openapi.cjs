/* OpenAPI spec validator: parse + basic structural checks.
 * js-yaml is a root devDependency — run `npm install` at the repo root first. */
const fs = require('fs');
const path = require('path');

let yaml;
try {
  yaml = require('js-yaml');
} catch (e) {
  console.error('js-yaml not found — run `npm install` at the repository root:', e.message);
  process.exit(2);
}

const specPath = path.join(__dirname, 'openapi', 'unified-network-manager.openapi.yaml');
const doc = yaml.load(fs.readFileSync(specPath, 'utf8'));

let errors = [];

// 1. All $refs resolve.
function collectRefs(node, acc) {
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      if (typeof v === 'string' && v.startsWith('#/')) acc.push(v);
      else collectRefs(v, acc);
    }
  } else if (Array.isArray(node)) {
    node.forEach((x) => collectRefs(x, acc));
  }
}
const refs = [];
collectRefs(doc, refs);
for (const ref of new Set(refs)) {
  const parts = ref.replace(/^#\//, '').split('/');
  let cur = doc;
  for (const p of parts) {
    if (!cur || typeof cur !== 'object' || !(p in cur)) {
      errors.push(`Unresolved $ref: ${ref}`);
      break;
    }
    cur = cur[p];
  }
}

// 2. Every path has at least one operation with responses.
for (const [p, ops] of Object.entries(doc.paths ?? {})) {
  for (const method of ['get', 'post', 'put', 'delete']) {
    if (ops[method]) {
      if (!ops[method].responses) errors.push(`${method.toUpperCase()} ${p}: missing responses`);
    }
  }
}

// 3. No `nullable: true` without a sibling `type` (validator startup crash).
//    oneOf/anyOf do NOT exempt: ajv still compiles the sibling schema and
//    throws '"nullable" cannot be used without "type"' — which 500s EVERY
//    request, not just the route owning the schema (v0.26.0 CaIdentity).
function checkNullable(node, where) {
  if (node && typeof node === 'object' && !Array.isArray(node)) {
    for (const [k, v] of Object.entries(node)) {
      if (v && typeof v === 'object') {
        if (v.nullable === true && !('type' in v)) {
          errors.push(`nullable without type at ${where}.${k}`);
        }
        checkNullable(v, `${where}.${k}`);
      }
    }
  } else if (Array.isArray(node)) {
    node.forEach((x, i) => checkNullable(x, `${where}[${i}]`));
  }
}
checkNullable(doc, 'doc');

// 4. New multi-plugin surface exists.
const requiredPaths = [
  '/devices/{id}/plugins',
  '/devices/{id}/plugins/{pluginId}',
  '/devices/{id}/plugins/{pluginId}/options',
  '/devices/{id}/plugins/{pluginId}/settings',
];
for (const p of requiredPaths) {
  if (!doc.paths[p]) errors.push(`Missing path: ${p}`);
}
const schemas = doc.components?.schemas ?? {};
for (const s of ['DevicePluginAssignment', 'DevicePluginAssignmentInput', 'PluginTelemetrySnapshot']) {
  if (!schemas[s]) errors.push(`Missing schema: ${s}`);
}

// 5. Every router route mounted AFTER the OpenAPI validator must exist in the
//    spec — the validator 404s undocumented paths at runtime (silent breakage,
//    caught here instead). Routers mounted before the validator (internal /
//    plugin-facing surface) are exempt by design; see api/src/index.ts.
{
  const indexTs = fs.readFileSync(path.join(__dirname, 'api', 'src', 'index.ts'), 'utf8');

  // import varName -> route file path
  const varToFile = {};
  for (const m of indexTs.matchAll(/import\s+([\w,\s]+?)\s+from\s+'([^']+)'/g)) {
    const names = m[1].split(',').map((n) => n.trim()).filter(Boolean);
    if (!m[2].startsWith('./routes/')) continue;
    const base = path.join(__dirname, 'api', 'src', m[2].replace('./', ''));
    for (const cand of [base + '.ts', path.join(base, 'index.ts'), base]) {
      if (fs.existsSync(cand)) {
        for (const n of names) varToFile[n] = cand;
        break;
      }
    }
  }

  const parseMounts = (src) =>
    [...src.matchAll(/api\.use\(([^)]*)\)\s*;/g)].map((m) => {
      const args = m[1].split(',').map((a) => a.trim()).filter(Boolean);
      let prefix = '';
      let varname = null;
      for (const a of args) {
        if (a[0] === "'" || a[0] === '"') prefix = a.slice(1, -1);
        else varname = a.endsWith('()') ? a.slice(0, -3) : a;
      }
      return { prefix, varname, at: m.index };
    });

  const mounts = parseMounts(indexTs);
  const validatorAt = indexTs.indexOf('OpenApiValidator.middleware');
  const exempt = new Set(mounts.filter((mt) => mt.at < validatorAt).map((mt) => mt.varname));

  const norm = (p) =>
    p.replace(/:[A-Za-z_]\w*/g, '{P}').replace(/\{[^}]+\}/g, '{P}').replace(/\/+$/, '');
  const specPaths = new Set(Object.keys(doc.paths ?? {}).map(norm));

  for (const { prefix, varname } of mounts) {
    if (!varname || exempt.has(varname) || !varToFile[varname]) continue;
    const src = fs.readFileSync(varToFile[varname], 'utf8');
    for (const m of src.matchAll(/router\.(get|post|put|delete|patch)\(\s*['"`]([^'"`]+)['"`]/g)) {
      if (!specPaths.has(norm(prefix + m[2]))) {
        errors.push(`Route not in OpenAPI spec (validator 404s it): ${prefix}${m[2]} [${varname}]`);
      }
    }
  }
}

if (errors.length) {
  console.error('SPEC ERRORS:');
  for (const e of errors) console.error(' -', e);
  process.exit(1);
}
console.log(`OK — spec valid. paths=${Object.keys(doc.paths).length}, schemas=${Object.keys(schemas).length}`);
