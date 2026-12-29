import { useState } from 'react';
import { useQuery, useQueryClient, useMutation } from '@tanstack/react-query';
import { Globe, Pencil, Plus, Trash2, X } from 'lucide-react';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { DeviceScopeEditor } from '../components/DeviceScopeEditor';
import { api, Role, DeviceScope } from '../api/client';
import { can, findOrphanPermissions, groupPermissionCatalog } from '../auth/permissions';
import { bannerDangerCls, btnIconCls, btnPrimaryCls } from '../components/styles';

const emptyRole = { name: '', description: '' };

export default function Roles() {
  const queryClient = useQueryClient();
  const canWrite = can('users:write');

  const [showForm, setShowForm] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [editingName, setEditingName] = useState<string | null>(null);
  const [role, setRole] = useState(emptyRole);
  const [draftPermissions, setDraftPermissions] = useState<string[]>([]);
  const [draftScope, setDraftScope] = useState<DeviceScope>({});
  const [createScope, setCreateScope] = useState<DeviceScope>({});

  const rolesQuery = useQuery({ queryKey: ['roles'], queryFn: api.roles });
  const catalogQuery = useQuery({ queryKey: ['permissionCatalog'], queryFn: api.permissionCatalog });

  const createRole = useMutation({
    mutationFn: (body: { name: string; description?: string; permissions: string[]; deviceScope?: DeviceScope }) => api.createRole(body),
    onSuccess: () => resetForm(),
    onError: (err: unknown) => setFormError((err as Error).message),
  });

  const updateRole = useMutation({
    mutationFn: (body: { description?: string | null; permissions?: string[]; deviceScope?: DeviceScope }) => api.updateRole(editingName!, body),
    onSuccess: () => resetForm(),
    onError: (err: unknown) => setFormError((err as Error).message),
  });

  const deleteRole = useMutation({
    mutationFn: (name: string) => api.deleteRole(name),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['roles'] }),
    onError: (err: unknown) => setFormError((err as Error).message),
  });

  function resetForm() {
    queryClient.invalidateQueries({ queryKey: ['roles'] });
    setShowForm(false);
    setEditingName(null);
    setRole(emptyRole);
    setDraftPermissions([]);
    setDraftScope({});
    setCreateScope({});
    setFormError(null);
  }

  function openEdit(row: Role) {
    setRole({ name: row.name, description: row.description ?? '' });
    setDraftPermissions([...row.permissions]);
    setDraftScope(row.deviceScope ?? {});
    setEditingName(row.name);
    setShowForm(true);
    setFormError(null);
  }

  function handleSubmit() {
    if (editingName) {
      updateRole.mutate({ description: role.description.trim() || null, permissions: draftPermissions, deviceScope: draftScope });
    } else {
      createRole.mutate({ name: role.name.trim(), description: role.description.trim() || undefined, permissions: draftPermissions, deviceScope: createScope });
    }
  }

  function handleDelete(row: Role) {
    if (!window.confirm(`Delete role "${row.name}"? Users carrying it must be updated first.`)) return;
    deleteRole.mutate(row.name);
  }

  const catalog = catalogQuery.data;

  const columns: DataTableColumn<Role>[] = [
    { header: 'Name', key: 'name' },
    { header: 'Description', key: 'description', render: (row) => row.description || <span className="text-faint">—</span> },
    {
      header: 'Permissions',
      key: 'permissions',
      render: (row) =>
        row.permissions.length > 0 ? (
          <div className="flex max-w-md flex-wrap gap-1">
            {row.permissions.map((p) => (
              <span key={p} className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-secondary">
                {p}
              </span>
            ))}
          </div>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    {
      header: 'Scope',
      key: 'deviceScope',
      sortable: false as const,
      render: (row) => {
        const s = row.deviceScope ?? {};
        if (!s.siteIds?.length && !s.tags?.length && !s.deviceIds?.length && !s.groupIds?.length)
          return <span className="text-faint">—</span>;
        return (
          <span
            title={`Limited to ${s.siteIds?.length ?? 0} site(s), ${s.tags?.length ?? 0} tag(s), ${s.deviceIds?.length ?? 0} device(s), ${s.groupIds?.length ?? 0} group(s).`}
            className="inline-flex items-center gap-1 rounded-full bg-info px-2 py-0.5 text-xs font-medium text-info-fg"
          >
            <Globe className="h-3 w-3" />
            device-restricted
          </span>
        );
      },
    },
    ...(canWrite
      ? [
          {
            header: 'Actions',
            key: 'actions',
            excludeFromExport: true,
            width: 110,
            sortable: false as const,
            render: (row: Role) => (
              <div className="flex gap-1">
                <button
                  type="button"
                  aria-label={`Edit ${row.name}`}
                  title="Edit role"
                  className={btnIconCls}
                  onClick={() => openEdit(row)}
                >
                  <Pencil className="h-4 w-4" />
                </button>
                {/* The built-in admin role can never be deleted (server 409s it too). */}
                {row.name !== 'admin' && (
                  <button
                    type="button"
                    aria-label={`Delete ${row.name}`}
                    title="Delete role"
                    className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg"
                    onClick={() => handleDelete(row)}
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                )}
              </div>
            ),
          },
        ]
      : []),
  ];

  return (
    <Layout
      title="Roles"
      actions={
        canWrite && !showForm && (
          <button
            type="button"
            onClick={() => setShowForm(true)}
            className={btnPrimaryCls}
          >
            <Plus className="h-4 w-4" /> New role
          </button>
        )
      }
    >

      {formError && (
        <div className={`mb-4 text-danger-fg ${bannerDangerCls}`}>{formError}</div>
      )}

      {/* Inline create/edit panel */}
      {showForm && canWrite && (
        <div className="mb-4 rounded-md border border-border bg-card p-4 shadow-sm">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-base font-semibold text-foreground">{editingName ? `Edit role — ${editingName}` : 'New role'}</h2>
            <button type="button" aria-label="Close form" onClick={resetForm} className={btnIconCls}>
              <X className="h-4 w-4" />
            </button>
          </div>

          {catalog && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSubmit();
              }}
              className="grid grid-cols-1 gap-4 sm:grid-cols-2"
            >
              <div>
                <label className="mb-1 block text-sm font-medium text-secondary">Name *</label>
                <input
                  className="w-full rounded-md border border-border px-3 py-2 text-sm focus:border-focus-ring focus:outline-none"
                  value={role.name}
                  onChange={(e) => setRole({ ...role, name: e.target.value })}
                  disabled={Boolean(editingName)}
                  required
                />
              </div>
              <div>
                <label className="mb-1 block text-sm font-medium text-secondary">Description</label>
                <input
                  className="w-full rounded-md border border-border px-3 py-2 text-sm focus:border-focus-ring focus:outline-none"
                  value={role.description}
                  onChange={(e) => setRole({ ...role, description: e.target.value })}
                />
              </div>

              <fieldset className="sm:col-span-2">
                <legend className="mb-2 text-sm font-medium text-secondary">Permissions</legend>
                <p className="mb-2 text-xs text-faint">
                  Users with this role get these permissions in addition to their explicit grants (applied at next login).
                </p>
                <div className="max-h-64 space-y-2 overflow-y-auto pr-1">
                  {groupPermissionCatalog(catalog.permissions).map((section) => (
                    <div key={section.name}>
                      <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-faint">{section.name}</p>
                      <div className="space-y-1">
                        {section.permissions.map((p) => (
                          <label key={p.id} title={p.description} className="flex items-start gap-2 py-1 text-sm text-secondary">
                            <input
                              type="checkbox"
                              className="mt-0.5"
                              checked={draftPermissions.includes(p.id)}
                              onChange={() =>
                                setDraftPermissions((prev) => (prev.includes(p.id) ? prev.filter((x) => x !== p.id) : [...prev, p.id]))
                              }
                            />
                            <span>
                              {p.id}
                              <span className="block text-xs font-normal text-faint">{p.description}</span>
                            </span>
                          </label>
                        ))}
                      </div>
                    </div>
                  ))}
                  {/* Orphan surfacing (Review Focus #1/#8): stored ids no installed
                      plugin declares anymore render as disabled chips, never silent. */}
                  {findOrphanPermissions(draftPermissions, catalog.permissions).map((id) => (
                    <div key={id} className="py-1 text-sm text-faint">
                      <span
                        aria-disabled="true"
                        title="Not declared by any installed plugin"
                        className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-faint opacity-60"
                      >
                        {id}
                      </span>
                      <span className="ml-2 text-xs text-faint">Not declared by any installed plugin</span>
                    </div>
                  ))}
                </div>
              </fieldset>

              <div className="sm:col-span-2">
                <h3 className="mb-2 text-sm font-medium text-secondary">Device access</h3>
                <DeviceScopeEditor value={editingName ? draftScope : createScope} onChange={editingName ? setDraftScope : setCreateScope} />
              </div>

              <div className="flex items-center gap-2 sm:col-span-2">
                <button
                  type="submit"
                  disabled={createRole.isPending || updateRole.isPending}
                  className={btnPrimaryCls}
                >
                  {editingName ? 'Save changes' : 'Create role'}
                </button>
                <button type="button" onClick={resetForm} className="rounded-md px-4 py-2 text-sm font-medium text-secondary hover:bg-muted">
                  Cancel
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {rolesQuery.isLoading && <p className="text-sm text-muted-foreground">Loading roles...</p>}
      {rolesQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load roles: {(rolesQuery.error as Error).message}</p>
      )}
      {rolesQuery.data && (
        <DataTable columns={columns} rows={rolesQuery.data} rowKey={(row) => row.name} storageKey="roles" emptyMessage="No roles yet." />
      )}
    </Layout>
  );
}
