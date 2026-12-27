/**
 * Small colored "type" pill (firewall rule kind, share protocol, certificate
 * kind, tunnel technology, service init system, filesystem type). Consolidates
 * the six former per-page TypeBadge copies (Storage's FsTypeBadge among them).
 * Callers own their `styles` map; `labels` optionally maps a raw type key to a
 * display string (Shares renders friendly protocol names like "SMB/CIFS"), and
 * `uppercase` toggles the CSS upper-casing — Shares renders mixed-case labels
 * so it passes `uppercase={false}`, while the four single-word kind pills keep
 * the default.
 */
export function TypeBadge({
  type,
  styles,
  labels,
  uppercase = true,
}: {
  type: string;
  styles: Record<string, string>;
  labels?: Record<string, string>;
  uppercase?: boolean;
}) {
  const text = labels ? (labels[type] ?? type) : type;
  return (
    <span
      className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium${uppercase ? ' uppercase' : ''} ${styles[type] ?? 'bg-muted text-secondary'}`}
    >
      {text}
    </span>
  );
}
