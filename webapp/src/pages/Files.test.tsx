// @vitest-environment jsdom
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Files from './Files';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// Every api method the page touches (enumerated with `grep -oE 'api\.[a-zA-Z]+'`):
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    applyRetentionPolicyToMatching: vi.fn(),
    bulkRepoFiles: vi.fn(),
    createRetentionPolicy: vi.fn(),
    deleteRepoFile: vi.fn(),
    deleteRetentionPolicy: vi.fn(),
    downloadRepoFile: vi.fn(),
    listRepoTags: vi.fn(),
    listRetentionPolicies: vi.fn(),
    repoFileProviders: vi.fn(),
    repoFileUses: vi.fn(),
    repoFiles: vi.fn(),
    runRetentionSweep: vi.fn(),
    setFileRetentionPolicy: vi.fn(),
    setRepoFileTags: vi.fn(),
    updateRepoFile: vi.fn(),
    updateRetentionPolicy: vi.fn(),
    uploadRepoFile: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api, type RepoFileEntry, type RetentionPolicy } from '../api/client';

const apiMock = api as unknown as {
  [K in
    | 'applyRetentionPolicyToMatching'
    | 'bulkRepoFiles'
    | 'createRetentionPolicy'
    | 'deleteRepoFile'
    | 'deleteRetentionPolicy'
    | 'downloadRepoFile'
    | 'listRepoTags'
    | 'listRetentionPolicies'
    | 'repoFileProviders'
    | 'repoFileUses'
    | 'repoFiles'
    | 'runRetentionSweep'
    | 'setFileRetentionPolicy'
    | 'setRepoFileTags'
    | 'updateRepoFile'
    | 'updateRetentionPolicy'
    | 'uploadRepoFile']: ReturnType<typeof vi.fn>;
};

// Sizes stay under 1000 B so formatBytes never emits locale grouping.
const fileRow: RepoFileEntry = {
  id: 'file-1',
  name: 'ubuntu-24.04.iso',
  category: 'iso',
  tags: ['vm-install'],
  sizeBytes: 900,
  sha256: 'aa11bb22',
  uploadedBy: null,
  createdAt: '2026-12-30T10:00:00Z',
};

const policyRow: RetentionPolicy = {
  id: 'pol-1',
  name: 'Config backups (30 days)',
  category: 'config-backup',
  maxAgeDays: 30,
  keepLatestPerDevice: 7,
  enabled: true,
  createdAt: '2026-12-01T00:00:00Z',
  updatedAt: '2026-12-30T00:00:00Z',
  fileCount: 2,
};

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false, staleTime: 60_000 },
      mutations: { retry: false },
    },
  });
  return render(
    <MemoryRouter>
      <QueryClientProvider client={queryClient}>
        <Files />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  // The real can() helper reads this key fresh on every call — seed write
  // access for most tests; the read-only test overrides it before render.
  localStorage.setItem('unm:permissions', JSON.stringify(['files:read', 'files:write']));
  apiMock.repoFiles.mockResolvedValue({ files: [fileRow] });
  apiMock.listRepoTags.mockResolvedValue({ tags: ['vm-install'] });
  apiMock.repoFileProviders.mockResolvedValue({
    providers: [{ id: 'repo-local', name: 'Local repo', endpoint: '/var/lib/unm/files', online: true }],
    defaultProviderId: 'repo-local',
  });
  apiMock.listRetentionPolicies.mockResolvedValue({ policies: [policyRow] });
  apiMock.uploadRepoFile.mockResolvedValue({ file: fileRow, deduplicated: false });
  apiMock.deleteRepoFile.mockResolvedValue(undefined);
  apiMock.bulkRepoFiles.mockResolvedValue({ affected: 1 });
  apiMock.downloadRepoFile.mockResolvedValue(new Blob());
  apiMock.repoFileUses.mockResolvedValue({ uses: [] });
  apiMock.createRetentionPolicy.mockResolvedValue({ policy: policyRow });
  apiMock.updateRetentionPolicy.mockResolvedValue({ policy: policyRow });
  apiMock.deleteRetentionPolicy.mockResolvedValue(undefined);
  apiMock.applyRetentionPolicyToMatching.mockResolvedValue({ assigned: 0 });
  apiMock.runRetentionSweep.mockResolvedValue({ totalDeleted: 0, perPolicy: [] });
  apiMock.setFileRetentionPolicy.mockResolvedValue({ file: fileRow });
  apiMock.setRepoFileTags.mockResolvedValue({ file: fileRow });
  apiMock.updateRepoFile.mockResolvedValue({ file: fileRow });
});

afterEach(() => {
  cleanup();
  localStorage.removeItem('unm:permissions');
});

describe('Files page — Files / Retention policies / Upload tabs', () => {
  it('defaults to the Files tab: table + filters visible, other tab panels absent', async () => {
    renderPage();
    // Data-dependent first (house rule): the row exists only once the query lands.
    await screen.findByText('ubuntu-24.04.iso');
    expect(screen.getByRole('tab', { name: /^Files/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: /Retention policies/ })).toHaveAttribute('aria-selected', 'false');
    expect(screen.getByRole('tab', { name: /^Upload/ })).toHaveAttribute('aria-selected', 'false');
    expect(screen.getByPlaceholderText('Search files…')).toBeInTheDocument();
    // Upload controls + retention panel are NOT mounted on the Files tab.
    expect(screen.queryByRole('button', { name: /Upload file/ })).not.toBeInTheDocument();
    expect(screen.queryByText('Run sweep now')).not.toBeInTheDocument();
  });

  it('switches to Retention: policy panel + sweep action, file table unmounts', async () => {
    renderPage();
    await screen.findByText('ubuntu-24.04.iso');
    await userEvent.click(screen.getByRole('tab', { name: /Retention policies/ }));
    // Data-dependent first: the policy row proves the panel's query landed.
    await screen.findByText('Config backups (30 days)');
    expect(screen.getByRole('tab', { name: /Retention policies/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Run sweep now')).toBeInTheDocument();
    // Tab content is exclusive — the files table is gone.
    expect(screen.queryByPlaceholderText('Search files…')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Upload file/ })).not.toBeInTheDocument();
  });

  it('switches to Upload: upload controls appear, file table unmounts', async () => {
    renderPage();
    await screen.findByText('ubuntu-24.04.iso');
    await userEvent.click(screen.getByRole('tab', { name: /^Upload/ }));
    await screen.findByRole('button', { name: /Upload file/ });
    expect(screen.getByRole('tab', { name: /^Upload/ })).toHaveAttribute('aria-selected', 'true');
    // Category select preselects 'iso'; tags input carries its placeholder.
    expect(screen.getByDisplayValue('iso')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('tags (comma-separated, optional)')).toBeInTheDocument();
    expect(screen.queryByPlaceholderText('Search files…')).not.toBeInTheDocument();
    expect(screen.queryByText('Run sweep now')).not.toBeInTheDocument();
  });

  it('switching back to Files restores the table and filters', async () => {
    renderPage();
    await screen.findByText('ubuntu-24.04.iso');
    await userEvent.click(screen.getByRole('tab', { name: /^Upload/ }));
    await screen.findByRole('button', { name: /Upload file/ });
    await userEvent.click(screen.getByRole('tab', { name: /^Files/ }));
    await screen.findByText('ubuntu-24.04.iso');
    expect(screen.getByRole('tab', { name: /^Files/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByPlaceholderText('Search files…')).toBeInTheDocument();
  });

  it('read-only users get a permission notice on the Upload tab instead of controls', async () => {
    localStorage.setItem('unm:permissions', JSON.stringify(['files:read']));
    renderPage();
    await screen.findByText('ubuntu-24.04.iso');
    await userEvent.click(screen.getByRole('tab', { name: /^Upload/ }));
    // The notice's contiguous text sits in the <p> (the mono span splits it).
    expect(await screen.findByText(/permission to upload files/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Upload file/ })).not.toBeInTheDocument();
  });
});