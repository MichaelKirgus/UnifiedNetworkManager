/**
 * @unm/plugin-sdk — vendor-neutral firewall alias resolution.
 *
 * Firewall plugins (OPNsense, RouterOS, …) collect rules whose address fields
 * reference aliases / address-lists by name. Every vendor spells those
 * references differently — bare names, `<angle-bracket>` wrappers, comma or
 * newline lists, nested group aliases, even cycles and runaway chains — but
 * the job is the same: turn one rule-field value into the concrete list of
 * members it stands for. This module is the ONE place that does it, so every
 * firewall plugin reports expanded addresses the same way. The semantics are
 * pinned by firewallAliases.test.ts.
 */

/** One alias / address-list definition as collected from a vendor device. */
export interface AliasDef {
  /** Alias/list name as it appears in rule references (lookup is case-insensitive). */
  name: string;
  /** Raw member text — may contain newlines/commas and nested alias names. */
  members: string[];
  /** Vendor-reported type; the resolver IGNORES it (documentation only). */
  type?: 'hosts' | 'networks' | 'ports' | 'urltable' | 'unknown';
}

/** Expands rule-field values that reference aliases / address-lists. */
export interface AliasResolver {
  /** Expands one rule-field value (single ref or comma/semicolon/newline list).
   *  Unknown refs pass through unchanged; cycles and runaway nesting are capped. */
  resolveRef(ref: string): string;
}

/** Default cap on alias nesting depth before a reference gives up expanding. */
export const DEFAULT_MAX_DEPTH = 5;
/** Default cap on the number of expanded tokens in a resolved value. */
export const DEFAULT_MAX_TOKENS = 500;

/** Splits raw member/ref text into tokens: commas, semicolons and newlines
 *  separate; `<angle-bracket>` wrappers are stripped per token; empties drop. */
function tokenize(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[,;\n]+/)) {
    const t = raw.replace(/^<+/, '').replace(/>+$/, '').trim();
    if (t) out.push(t);
  }
  return out;
}

/**
 * Creates a resolver over the given alias definitions.
 *
 * Lookup is case-insensitive (trimmed, lowercased name); on duplicate names
 * the FIRST definition wins. A value expands token by token: known aliases
 * recurse into their members (capped at `maxDepth`, cycles emit the name
 * as-is), literal tokens pass through, and the result is deduped preserving
 * first-seen order and truncated to `maxTokens`. When NOTHING expanded, the
 * original ref string is returned unchanged — callers compare
 * `resolveRef(v) !== v` to decide whether to flag the field.
 */
export function createAliasResolver(defs: AliasDef[], opts?: { maxDepth?: number; maxTokens?: number }): AliasResolver {
  const maxDepth = opts?.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxTokens = opts?.maxTokens ?? DEFAULT_MAX_TOKENS;
  const index = new Map<string, AliasDef>();
  for (const d of defs) {
    const key = d.name.trim().toLowerCase();
    if (key && !index.has(key)) index.set(key, d); // first definition wins
  }

  /**
   * Expands one token list. Returns null when NOTHING in the list expanded —
   * the caller then keeps the literal token (or, at the top level, the
   * original ref string). A token counts as expanded when it was replaced by
   * an alias's content, when it is a cycle reference emitted as-is, or when
   * it is literal content of a member list (depth >= 1). A known alias at
   * the depth cap, or one whose expansion failed, stays literal AND does not
   * count as expanded, so cap failures propagate to the top while per-token
   * partial resolution of the remaining tokens still works.
   */
  function expand(tokens: string[], depth: number, path: Set<string>): string[] | null {
    const out: string[] = [];
    const seen = new Set<string>();
    let any = false;
    const push = (t: string): void => {
      const k = t.toLowerCase();
      if (!seen.has(k)) { seen.add(k); out.push(t); }
    };
    for (const token of tokens) {
      const key = token.toLowerCase();
      const def = index.get(key);
      if (def && depth < maxDepth) {
        if (path.has(key)) { push(token); any = true; continue; } // cycle → emit the name
        const child = expand(tokenize(def.members.join('\n')), depth + 1, new Set([...path, key]));
        if (child) { any = true; child.forEach(push); continue; }
        // empty content or a depth-capped chain → the alias name stays literal
        // and this level counts as unexpanded so the failure propagates upward.
        push(token);
        continue;
      }
      push(token);
      if (!def && depth > 0) any = true; // literal member content IS expansion content
    }
    return any ? out : null;
  }

  return {
    resolveRef(ref: string): string {
      if (!ref || !ref.trim()) return ref;
      const expanded = expand(tokenize(ref), 0, new Set());
      if (!expanded) return ref; // nothing expanded → unchanged (case/wrapping preserved)
      const capped = expanded.length > maxTokens ? expanded.slice(0, maxTokens) : expanded;
      return capped.join(', ');
    },
  };
}