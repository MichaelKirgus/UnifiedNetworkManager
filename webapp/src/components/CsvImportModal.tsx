import { useMemo, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Upload } from 'lucide-react';
import { parseCsv } from '../utils/csv';
import { DialogShell } from './DialogShell';
import { bannerWarningCls, btnGhostCls, btnPrimaryCls, btnSecondaryCls, fieldCompactCls } from './styles';

// ---------------------------------------------------------------------------
// CSV import modal (flexible header mapping) — shared by the Documented Hosts
// and Documented Networks pages (task 20c).
//
// The two page-local copies were ~250 lines each and byte-identical except
// for: the dialog title, the field definitions + header-suggestion function,
// the match-by prompt/options/default, the update-existing checkbox label,
// the row builder (buildPayload) and the import API call. Everything else —
// state machine, file parsing, preview table, mapping grid, results panel,
// footer — is preserved verbatim here; the page-specific parts arrive via
// props. Verified against the pre-refactor sources by a throwaway
// render/string-diff harness (see task-20-report.md).
// ---------------------------------------------------------------------------

export interface CsvImportMatchByConfig<TMatchBy extends string> {
  /** Prompt label rendered before the select, e.g. "Match existing networks by". */
  label: string;
  defaultValue: TMatchBy;
  options: { value: TMatchBy; label: string }[];
}

/** Import-run summary returned by both documented-host and documented-network imports. */
export interface CsvImportResult {
  created: number;
  updated: number;
  skipped: number;
  errors: { index: number; error: string }[];
}

export interface CsvImportModalProps<TField extends string, TMatchBy extends string, TRow> {
  title: string;
  fields: { field: TField; label: string; hint: string }[];
  suggestMapping: (headers: string[]) => Partial<Record<TField, number>>;
  matchByConfig: CsvImportMatchByConfig<TMatchBy>;
  updateExistingLabel: string;
  /** Builds the structured import rows from the current mapping (page-specific). */
  buildPayload: (rows: string[][], mapping: Partial<Record<TField, number>>) => { items: TRow[]; localErrors: { index: number; error: string }[] };
  /** Performs the import API call (page-specific; wire payload unchanged). */
  importFn: (body: { items: TRow[]; matchBy: TMatchBy; updateExisting: boolean }) => Promise<CsvImportResult>;
  onClose: () => void;
  onDone: () => void;
}

export function CsvImportModal<TField extends string, TMatchBy extends string, TRow>({
  title,
  fields,
  suggestMapping,
  matchByConfig,
  updateExistingLabel,
  buildPayload,
  importFn,
  onClose,
  onDone,
}: CsvImportModalProps<TField, TMatchBy, TRow>) {
  const [headers, setHeaders] = useState<string[]>([]);
  const [rows, setRows] = useState<string[][]>([]);
  const [fileName, setFileName] = useState('');
  const [mapping, setMapping] = useState<Partial<Record<TField, number>>>({});
  const [matchBy, setMatchBy] = useState<TMatchBy>(matchByConfig.defaultValue);
  const [updateExisting, setUpdateExisting] = useState(true);
  // Client-side mapping errors (bad site/layer names, missing values) — shown
  // alongside the server's per-row validation errors after an import run.
  const [localErrors, setLocalErrors] = useState<{ index: number; error: string }[]>([]);
  const [result, setResult] = useState<CsvImportResult | null>(null);

  function handleFile(file: File) {
    file.text().then((text) => {
      const matrix = parseCsv(text);
      if (matrix.length < 2) return;
      const head = matrix[0].map((h, i) => h.trim() || `Column ${i + 1}`);
      setHeaders(head);
      setRows(matrix.slice(1));
      setMapping(suggestMapping(head));
      setFileName(file.name);
      setResult(null);
    });
  }

  const importMutation = useMutation({
    mutationFn: (body: { items: TRow[]; matchBy: TMatchBy; updateExisting: boolean }) => importFn(body),
    onSuccess: (res) => {
      setResult(res);
      onDone();
    },
  });

  function runImport() {
    const { items, localErrors } = buildPayload(rows, mapping);
    setLocalErrors(localErrors);
    if (items.length === 0) return;
    importMutation.mutate({ items, matchBy, updateExisting });
  }

  /** True when a column index is claimed by any mapped field. */
  const usedColumns = useMemo(() => new Set(Object.values(mapping).filter((c): c is number => typeof c === 'number' && c >= 0)), [mapping]);

  const previewRows = rows.slice(0, 5);

  return (
    <DialogShell
      title={title}
      onClose={onClose}
      zIndex="z-40"
      maxWidth="max-w-3xl"
      footer={
        result ? (
          <div className="flex justify-end gap-2">
            <button type="button" onClick={onClose} className={btnGhostCls}>
              Close
            </button>
            <button
              type="button"
              onClick={() => { setHeaders([]); setRows([]); setFileName(''); setResult(null); setLocalErrors([]); }}
              className={btnSecondaryCls}
            >
              Import another file
            </button>
          </div>
        ) : headers.length > 0 ? (
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => { setHeaders([]); setRows([]); setFileName(''); setResult(null); setLocalErrors([]); }} className={btnGhostCls}>
              Choose another file
            </button>
            <button
              type="button"
              disabled={importMutation.isPending}
              onClick={runImport}
              className={btnPrimaryCls}
            >
              <Upload className="h-4 w-4" /> Import {rows.length} row(s)
            </button>
          </div>
        ) : undefined
      }
    >
        {/* Step 1 — pick the file */}
        {headers.length === 0 && (
          <label className="flex cursor-pointer flex-col items-center gap-2 rounded-md border-2 border-dashed border-border p-8 text-sm text-secondary hover:bg-muted">
            <Upload className="h-6 w-6" />
            Choose a CSV file (exported from your spreadsheet)
            <input type="file" accept=".csv,text/csv,text/plain" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; if (f) handleFile(f); }} />
          </label>
        )}

        {/* Step 2 — header mapping */}
        {headers.length > 0 && !result && (
          <>
            <p className="mb-3 text-sm text-secondary">
              <span className="font-mono">{fileName}</span> — {rows.length} data row(s), {headers.length} column(s). Map each field to a
              column; unmapped fields are left empty.
            </p>

            {/* Preview */}
            <div className="mb-4 overflow-x-auto rounded-md border border-border">
              <table className="w-full text-left text-xs">
                <thead className="bg-muted">
                  <tr>
                    {headers.map((h, i) => (
                      <th key={i} className={`whitespace-nowrap px-2 py-1.5 font-medium ${usedColumns.has(i) ? 'text-primary' : ''}`}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {previewRows.map((r, i) => (
                    <tr key={i} className="border-t border-border">
                      {headers.map((_, j) => (
                        <td key={j} className="max-w-[180px] truncate whitespace-nowrap px-2 py-1 font-mono">{r[j] ?? ''}</td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Mapping grid */}
            <div className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {fields.map(({ field, label, hint }) => (
                <label key={field} className="flex items-center justify-between gap-3 rounded-md border border-border px-3 py-2 text-sm" title={hint}>
                  <span className="text-secondary">{label}</span>
                  <select
                    className={`${fieldCompactCls} max-w-[180px]`}
                    value={mapping[field] ?? -1}
                    onChange={(e) => setMapping((m) => ({ ...m, [field]: Number(e.target.value) }))}
                  >
                    <option value={-1}>— skip —</option>
                    {headers.map((h, i) => (
                      <option key={i} value={i}>{h}</option>
                    ))}
                  </select>
                </label>
              ))}
            </div>

            {/* Options */}
            <div className="mb-4 flex flex-wrap items-center gap-5 text-sm">
              <label className="flex items-center gap-2">
                {matchByConfig.label}
                <select className={fieldCompactCls} value={matchBy} onChange={(e) => setMatchBy(e.target.value as TMatchBy)}>
                  {matchByConfig.options.map((o) => (
                    <option key={o.value} value={o.value}>{o.label}</option>
                  ))}
                </select>
              </label>
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={updateExisting} onChange={(e) => setUpdateExisting(e.target.checked)} />
                {updateExistingLabel}
              </label>
            </div>

          </>
        )}

        {/* Step 3 — result */}
        {result && (
          <>
            <div className="mb-4 flex flex-wrap gap-2 text-sm">
              <span className="rounded bg-success px-2 py-1 font-medium text-success-fg">{result.created} created</span>
              <span className="rounded bg-info px-2 py-1 font-medium text-info-fg">{result.updated} updated</span>
              {result.skipped > 0 && <span className="rounded bg-muted px-2 py-1 font-medium text-secondary">{result.skipped} skipped</span>}
            </div>
            {[...localErrors, ...result.errors].length > 0 && (
              <div className={`mb-4 max-h-48 overflow-y-auto text-warning-fg ${bannerWarningCls}`}>
                {[...localErrors, ...result.errors].slice(0, 50).map((e, i) => (
                  <p key={i}>Line {e.index}: {e.error}</p>
                ))}
                {[...localErrors, ...result.errors].length > 50 && <p>…and {[...localErrors, ...result.errors].length - 50} more</p>}
              </div>
            )}
          </>
        )}
    </DialogShell>
  );
}
