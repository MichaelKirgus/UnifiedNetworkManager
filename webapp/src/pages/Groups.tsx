import { useState } from 'react';
import { Layout } from '../components/Layout';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { can } from '../auth/permissions';
import { api, type DeviceGroup } from '../api/client';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus, Trash2, Users, Star, X, ChevronDown, ChevronUp } from 'lucide-react';

const emptyForm = { name: '', description: '', siteId: '' };

export default function Groups() {
  const queryClient = useQueryClient();
  const canWrite = can('groups:write');

  const [showForm, setShowForm] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState(emptyForm);
  const [managedId, setManagedId] = useState<string | null>(null);
  const [managedMembers, setManagedMembers] = useState<Set<string>>(new Set());
  const [managedSourceId, setManagedSourceId] = useState<string | null>(null);

  const groupsQuery = useQuery({ queryKey: ['groups'], queryFn: api.groups });
  const sitesQuery = useQuery({ queryKey: ['sites'], queryFn: api.sites });
  const devicesQuery = useQuery({ queryKey: ['devices'], queryFn: api.devices });

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['groups'] });
    queryClient.invalidateQueries({ queryKey: ['devices'] });
  };

  const createGroup = useMutation({
    mutationFn: (body: { name: string; description?: string; siteId?: string | null }) =>
      api.createGroup(body),
    onSuccess: () => resetForm(),
    onError: (err: unknown) => setFormError((err as Error).message),
  });

  const updateGroup = useMutation({
    mutationFn: (body: { name?: string; description?: string | null; siteId?: string | null }) =>
      api.updateGroup(editingId!, body),
    onSuccess: () => resetForm(),
    onError: (err: unknown) => setFormError((err as Error).message),
  });

  const deleteGroup = useMutation({
    mutationFn: (id: string) => api.deleteGroup(id),
    onSuccess: () => invalidate(),
    onError: (err: unknown) => setFormError((err as Error).message),
  });

  const setMembers = useMutation({
    mutationFn: ({ id, deviceIds, sourceDeviceId }: { id: string; deviceIds: string[]; sourceDeviceId: string | null }) =>
      api.setGroupMembers(id, deviceIds).then(async (group) => {
        if (group.sourceDeviceId !== sourceDeviceId) {
          return api.updateGroup(id, { sourceDeviceId });
        }
        return group;
      }),
    onSuccess: () => {
      setManagedId(null);
      invalidate();
    },
    onError: (err: unknown) => setFormError((err as Error).message),
  });

  function resetForm() {
    invalidate();
    setShowForm(false);
    setEditingId(null);
    setForm(emptyForm);
    setFormError(null);
  }

  function openCreate() {
    setEditingId(null);
    setForm(emptyForm);
    setFormError(null);
    setShowForm(true);
  }

  function openEdit(group: DeviceGroup) {
    setEditingId(group.id);
    setForm({ name: group.name, description: group.description ?? '', siteId: group.siteId ?? '' });
    setFormError(null);
    setShowForm(true);
  }

  function handleSubmit() {
    if (!form.name.trim()) {
      setFormError('Name is required.');
      return;
    }
    const body: { name: string; description?: string; siteId?: string | null } = {
      name: form.name.trim(),
      description: form.description.trim() || undefined,
      siteId: form.siteId || null,
    };
    if (editingId) updateGroup.mutate(body);
    else createGroup.mutate(body);
  }

  function openManaged(group: DeviceGroup) {
    setManagedId(group.id);
    setManagedMembers(new Set((group.members ?? []).map((m) => m.id)));
    setManagedSourceId(group.sourceDeviceId ?? null);
    setFormError(null);
  }

  function toggleMember(deviceId: string) {
    setManagedMembers((prev) => {
      const next = new Set(prev);
      if (next.has(deviceId)) {
        next.delete(deviceId);
        if (managedSourceId === deviceId) setManagedSourceId(null);
      } else {
        next.add(deviceId);
      }
      return next;
    });
  }

  function saveManaged() {
    if (!managedId) return;
    const deviceIds = Array.from(managedMembers);
    // The elected source must belong to the group — if it doesn't, drop it.
    const sourceDeviceId = managedSourceId && managedMembers.has(managedSourceId) ? managedSourceId : null;
    setMembers.mutate({ id: managedId, deviceIds, sourceDeviceId });
  }

  const columns: DataTableColumn<DeviceGroup>[] = [
    {
      header: 'Name',
      key: 'name',
      sortable: true,
      sortAccessor: (row: DeviceGroup) => row.name,
      render: (row: DeviceGroup) => (
        <div>
          <div className="font-medium text-foreground">{row.name}</div>
          {row.description && <div className="text-xs text-muted-foreground">{row.description}</div>}
        </div>
      ),
    },
    {
      header: 'Site',
      key: 'siteName',
      sortable: true,
      sortAccessor: (row: DeviceGroup) => row.siteName ?? '',
      render: (row: DeviceGroup) => row.siteName ?? <span className="text-faint">—</span>,
    },
    {
      header: 'Members',
      key: 'memberCount',
      sortable: true,
      sortAccessor: (row: DeviceGroup) => row.memberCount,
      render: (row: DeviceGroup) => <span className="tabular-nums">{row.memberCount}</span>,
    },
    {
      header: 'HA source',
      key: 'sourceDeviceName',
      sortable: true,
      sortAccessor: (row: DeviceGroup) => row.sourceDeviceName ?? '',
      render: (row: DeviceGroup) =>
        row.sourceDeviceName ? (
          <span className="inline-flex items-center gap-1 text-xs" title="Elected source member">
            <Star className="h-3 w-3 text-primary" /> {row.sourceDeviceName}
          </span>
        ) : (
          <span className="text-xs text-faint">not elected</span>
        ),
    },
    {
      header: 'Created',
      key: 'createdAt',
      sortable: true,
      sortAccessor: (row: DeviceGroup) => row.createdAt ?? '',
      render: (row: DeviceGroup) => row.createdAt ? new Date(row.createdAt).toLocaleDateString() : '',
    },
  ];

  if (canWrite) {
    columns.push({
      header: '',
      key: 'actions',
      sortable: false,
      filterable: false,
      excludeFromExport: true,
      render: (row: DeviceGroup) => (
        <div className="flex gap-1">
          <button
            type="button"
            aria-label={`Manage ${row.name}`}
            title="Manage members + source"
            className="rounded-md p-1.5 text-secondary hover:bg-muted hover:text-foreground"
            onClick={() => openManaged(row)}
          >
            <Users className="h-4 w-4" />
          </button>
          <button
            type="button"
            aria-label={`Edit ${row.name}`}
            title="Edit group"
            className="rounded-md p-1.5 text-secondary hover:bg-muted hover:text-foreground"
            onClick={() => openEdit(row)}
          >
            <Pencil className="h-4 w-4" />
          </button>
          <button
            type="button"
            aria-label={`Delete ${row.name}`}
            title="Delete group"
            className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg"
            onClick={() => {
              if (window.confirm(`Delete group "${row.name}"? Member devices are ungrouped, not deleted.`)) {
                deleteGroup.mutate(row.id);
              }
            }}
          >
            <Trash2 className="h-4 w-4" />
          </button>
        </div>
      ),
    });
  }

  const managedGroup = managedId ? groupsQuery.data?.find((g) => g.id === managedId) ?? null : null;
  // Full device list (including unassigned ones) for the picker.
  const allDevices = devicesQuery.data ?? [];

  return (
    <Layout
      title="Groups"
      actions={
        canWrite && !showForm && !managedId && (
          <button
            type="button"
            onClick={openCreate}
            className="inline-flex items-center gap-2 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover"
          >
            <Plus className="h-4 w-4" /> New group
          </button>
        )
      }
    >
      {formError && (
        <div className="mb-4 rounded-md border border-danger-border bg-danger px-3 py-2 text-sm text-danger-fg">
          {formError}
        </div>
      )}

      {/* Inline create/edit panel */}
      {showForm && canWrite && (
        <div className="mb-4 rounded-md border border-border bg-card p-4 shadow-sm">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-base font-semibold text-foreground">{editingId ? 'Edit group' : 'New group'}</h2>
            <button type="button" aria-label="Close form" onClick={resetForm} className="rounded p-1 text-faint hover:bg-muted">
              <X className="h-4 w-4" />
            </button>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSubmit();
            }}
            className="grid grid-cols-1 gap-3 sm:grid-cols-2"
          >
            <div>
              <label className="mb-1 block text-sm font-medium text-secondary">Name *</label>
              <input
                className="w-full rounded-md border border-border px-3 py-2 text-sm"
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                required
                maxLength={200}
              />
            </div>
            <div>
              <label className="mb-1 block text-sm font-medium text-secondary">Site (optional)</label>
              <select
                className="w-full rounded-md border border-border px-3 py-2 text-sm"
                value={form.siteId}
                onChange={(e) => setForm({ ...form, siteId: e.target.value })}
              >
                <option value="">— none —</option>
                {(sitesQuery.data ?? []).map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-sm font-medium text-secondary">Description</label>
              <textarea
                className="w-full rounded-md border border-border px-3 py-2 text-sm"
                rows={2}
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                maxLength={1000}
              />
            </div>

            <div className="flex items-center gap-2 sm:col-span-2">
              <button
                type="submit"
                disabled={createGroup.isPending || updateGroup.isPending}
                className="rounded-md bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
              >
                {editingId ? 'Save changes' : 'Create group'}
              </button>
              <button type="button" onClick={resetForm} className="rounded-md px-4 py-2 text-sm font-medium text-secondary hover:bg-muted">
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Inline manage panel */}
      {managedGroup && canWrite && (
        <div className="mb-4 rounded-md border border-border bg-card p-4 shadow-sm">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-base font-semibold text-foreground">
              Manage — {managedGroup.name}
            </h2>
            <button
              type="button"
              aria-label="Close manage"
              onClick={() => setManagedId(null)}
              className="rounded p-1 text-faint hover:bg-muted"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <p className="mb-2 text-xs text-muted-foreground">
            Toggle member devices. Tick the star on the device that should anchor the group's HA drift detection
            (optional — can also be unset here). Devices in another group are reassigned.
          </p>

          {devicesQuery.isLoading && <p className="text-sm text-muted-foreground">Loading devices...</p>}
          {devicesQuery.isError && (
            <p className="text-sm text-danger-fg">Failed to load devices: {(devicesQuery.error as Error).message}</p>
          )}
          {devicesQuery.data && (
            <ul className="max-h-80 divide-y divide-border overflow-y-auto rounded-md border border-border">
              {allDevices.map((d) => {
                const isMember = managedMembers.has(d.id);
                const inOtherGroup = d.groupId && d.groupId !== managedGroup.id ? d.groupName ?? 'another group' : null;
                return (
                  <li key={d.id} className="flex items-center gap-2 px-3 py-2">
                    <input
                      id={`member-${d.id}`}
                      type="checkbox"
                      checked={isMember}
                      onChange={() => toggleMember(d.id)}
                      className="h-4 w-4 rounded border-border"
                    />
                    <label htmlFor={`member-${d.id}`} className="flex-1 cursor-pointer text-sm text-foreground">
                      {d.name}
                      <span className="ml-2 text-xs text-faint">{d.vendor}</span>
                      {inOtherGroup && (
                        <span className="ml-2 text-xs text-warning">(in {inOtherGroup})</span>
                      )}
                    </label>
                    {isMember && (
                      <button
                        type="button"
                        onClick={() => setManagedSourceId(managedSourceId === d.id ? null : d.id)}
                        title={managedSourceId === d.id ? 'Clear HA source election' : 'Elect as HA source member'}
                        className={`rounded-md p-1.5 ${
                          managedSourceId === d.id
                            ? 'text-primary'
                            : 'text-faint hover:bg-muted hover:text-foreground'
                        }`}
                      >
                        <Star className="h-4 w-4" fill={managedSourceId === d.id ? 'currentColor' : 'none'} />
                      </button>
                    )}
                  </li>
                );
              })}
              {allDevices.length === 0 && (
                <li className="px-3 py-4 text-center text-sm text-muted-foreground">No devices yet.</li>
              )}
            </ul>
          )}

          <div className="mt-3 flex items-center gap-2">
            <button
              type="button"
              onClick={saveManaged}
              disabled={setMembers.isPending}
              className="rounded-md bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-hover disabled:opacity-50"
            >
              {setMembers.isPending ? 'Saving…' : 'Save membership'}
            </button>
            <button
              type="button"
              onClick={() => setManagedId(null)}
              className="rounded-md px-4 py-2 text-sm font-medium text-secondary hover:bg-muted"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {groupsQuery.isLoading && <p className="text-sm text-muted-foreground">Loading groups...</p>}
      {groupsQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load groups: {(groupsQuery.error as Error).message}</p>
      )}
      {groupsQuery.data && !managedGroup && (
        <DataTable
          columns={columns}
          rows={groupsQuery.data}
          rowKey={(row: DeviceGroup) => row.id}
          storageKey="groups"
          emptyMessage="No groups yet."
        />
      )}
    </Layout>
  );
}
