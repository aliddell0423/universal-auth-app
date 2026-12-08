import { describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { App } from './App'
import { Modal } from './Modal'
import type { Capabilities, Entry, VaultClient } from './client'

const desktopCaps: Capabilities = { manage: true, generate: true, nativeCopy: false }
const androidCaps: Capabilities = { manage: false, generate: false, nativeCopy: true }

const entries: Entry[] = [
  { credential_id: 'id-login', kind: 'login', resource: 'https://mail.example.test', account: 'alice@example.test', updated_at: '2024-06-01T00:00:00Z' },
  { credential_id: 'id-secret', kind: 'secret', resource: 'api-keys/widget', account: '', updated_at: '2024-05-01T00:00:00Z' },
  { credential_id: 'id-ssh', kind: 'ssh_key', resource: 'keys/build-host', account: 'deploy', updated_at: '2024-07-01T00:00:00Z' },
]

function mockClient(overrides: Partial<VaultClient> = {}, caps: Capabilities = desktopCaps): VaultClient {
  return {
    status: vi.fn(async () => caps),
    listEntries: vi.fn(async () => entries),
    discoverFields: vi.fn(async () => ['token', 'endpoint']),
    copyField: vi.fn(async () => undefined),
    editFields: vi.fn(async () => ({ username: 'alice', password: 'pw' })),
    create: vi.fn(async () => undefined),
    update: vi.fn(async () => undefined),
    delete: vi.fn(async () => undefined),
    generate: vi.fn(async () => 'generated-value'),
    cancel: vi.fn(),
    lock: vi.fn(async () => undefined),
    ...overrides,
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (error: unknown) => void
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej })
  return { promise, resolve, reject }
}

const click = (element: Element) => fireEvent.click(element)
const change = (element: Element, value: string) => fireEvent.change(element, { target: { value } })

async function loadVault(client: VaultClient) {
  render(<App client={client} />)
  await waitFor(() => expect(client.status).toHaveBeenCalled())
  click(screen.getByRole('button', { name: 'Load my vault' }))
  await screen.findByText('https://mail.example.test')
}

describe('App', () => {
  it('encrypts local paths only after acknowledging key retention and clears file controls on lock', async () => {
    const client = mockClient({ encryptFiles: vi.fn(async () => ({ keyId: 'archive-key' })), decryptFiles: vi.fn(async () => undefined) }, { ...desktopCaps, fileEncryption: true })
    render(<App client={client} />)
    await waitFor(() => expect(client.status).toHaveBeenCalled())
    click(screen.getByRole('button', { name: 'Open navigation' }))
    click(await screen.findByRole('button', { name: 'File encryption' }))
    change(screen.getByLabelText('File or folder to encrypt'), '/home/alice/private')
    change(screen.getByLabelText('New encrypted archive path'), '/home/alice/backup.uaf')
    change(screen.getByLabelText('Vault key label'), 'Documents')
    expect(screen.getByRole('button', { name: 'Approve and encrypt' })).toBeDisabled()
    click(screen.getByRole('checkbox'))
    click(screen.getByRole('button', { name: 'Approve and encrypt' }))
    await waitFor(() => expect(client.encryptFiles).toHaveBeenCalledWith({ source: '/home/alice/private', destination: '/home/alice/backup.uaf', label: 'Documents' }))
    await screen.findByText(/Archive encrypted/)
    click(screen.getByRole('button', { name: 'Decrypt' }))
    change(screen.getByLabelText('Encrypted archive file'), '/home/alice/backup.uaf')
    change(screen.getByLabelText('New extraction folder path'), '/home/alice/opened')
    click(screen.getByRole('checkbox'))
    click(screen.getByRole('button', { name: 'Approve and decrypt' }))
    await waitFor(() => expect(client.decryptFiles).toHaveBeenCalledWith({ source: '/home/alice/backup.uaf', destination: '/home/alice/opened' }))
    fireEvent(window, new Event('pagehide'))
    expect(screen.queryByLabelText('Encrypted archive file')).not.toBeInTheDocument()
  })

  it('does not offer file encryption on Android', async () => {
    render(<App client={mockClient({}, androidCaps)} />)
    click(screen.getByRole('button', { name: 'Open navigation' }))
    expect(screen.queryByRole('button', { name: 'File encryption' })).not.toBeInTheDocument()
  })

  it('shows a connection error when status fails', async () => {
    const client = mockClient({ status: vi.fn(async () => { throw new Error('down') }) })
    render(<App client={client} />)
    await screen.findByRole('alert')
    expect(screen.getByRole('alert').textContent).toContain('Cannot connect')
  })

  it('lists, searches and filters entries by kind', async () => {
    const client = mockClient()
    await loadVault(client)
    expect(screen.getByText('3 items')).toBeInTheDocument()

    change(screen.getByLabelText('Search vault'), 'widget')
    expect(screen.queryByText('https://mail.example.test')).not.toBeInTheDocument()
    expect(screen.getByText('api-keys/widget')).toBeInTheDocument()

    change(screen.getByLabelText('Search vault'), '')
    click(screen.getByRole('button', { name: 'Open navigation' }))
    click(screen.getByRole('button', { name: 'SSH keys' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(screen.getByText('1 item')).toBeInTheDocument()
    expect(screen.getByText('keys/build-host')).toBeInTheDocument()
    expect(screen.queryByText('api-keys/widget')).not.toBeInTheDocument()
  })

  it('reviews approvals inside the vault and denies a request', async () => {
    const request = { id: 'request-1', kind: 'credential_release', source: 'Desktop', resource: 'mail.example.test', message: 'Copy password' }
    const client = mockClient({ listApprovals: vi.fn().mockResolvedValueOnce([request]).mockResolvedValue([]), approveRequest: vi.fn(async () => undefined), denyRequest: vi.fn(async () => undefined) }, androidCaps)
    render(<App client={client} />)
    click(screen.getByRole('button', { name: 'Open navigation' }))
    click(screen.getByRole('button', { name: 'Approvals' }))
    click(screen.getByRole('button', { name: 'Refresh requests' }))
    await screen.findByText('mail.example.test')
    click(screen.getByRole('button', { name: 'Deny' }))
    await waitFor(() => expect(client.denyRequest).toHaveBeenCalledWith('request-1'))
    expect(await screen.findByText('No pending requests.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Open approvals' })).not.toBeInTheDocument()
  })

  it('hands a selected approval to native biometrics without claiming success', async () => {
    const client = mockClient({ listApprovals: vi.fn(async () => [{ id: 'request-2', kind: 'vault_write', source: 'Desktop', resource: 'api/widget', message: 'Update entry' }]), approveRequest: vi.fn(async () => undefined), denyRequest: vi.fn(async () => undefined) }, androidCaps)
    render(<App client={client} />)
    click(screen.getByRole('button', { name: 'Open navigation' }))
    click(screen.getByRole('button', { name: 'Approvals' }))
    click(screen.getByRole('button', { name: 'Refresh requests' }))
    await screen.findByText('api/widget')
    click(screen.getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(client.approveRequest).toHaveBeenCalledWith('request-2'))
    expect(await screen.findByText('Refresh requests to check for pending approvals.')).toBeInTheDocument()
  })

  it('shows username/password for a login without discovery and calls copyField fresh each time', async () => {
    const client = mockClient()
    await loadVault(client)
    click(screen.getByText('https://mail.example.test'))

    expect(client.discoverFields).not.toHaveBeenCalled()
    const copyButtons = await screen.findAllByRole('button', { name: /Copy / })
    expect(copyButtons).toHaveLength(2)

    click(screen.getByRole('button', { name: 'Copy password' }))
    await waitFor(() => expect(client.copyField).toHaveBeenCalledWith('id-login', 'password'))
    await screen.findByText(/password copied/)

    click(screen.getByRole('button', { name: 'Copy username' }))
    await waitFor(() => expect(client.copyField).toHaveBeenCalledWith('id-login', 'username'))
    expect(client.copyField).toHaveBeenCalledTimes(2)
  })

  it('uses generic discoverable field names for non-login kinds', async () => {
    const client = mockClient()
    await loadVault(client)
    click(screen.getByText('api-keys/widget'))
    click(await screen.findByRole('button', { name: 'Discover fields' }))
    await waitFor(() => expect(client.discoverFields).toHaveBeenCalledWith('id-secret'))
    expect(await screen.findByText('token')).toBeInTheDocument()
    expect(screen.getByText('endpoint')).toBeInTheDocument()
    expect(screen.queryByText('password')).not.toBeInTheDocument()
  })

  it('is read-only on Android: no edit or create controls', async () => {
    const client = mockClient({}, androidCaps)
    await loadVault(client)
    expect(screen.queryByRole('button', { name: 'New entry' })).not.toBeInTheDocument()
    click(screen.getByText('https://mail.example.test'))
    expect(await screen.findByText(/Read-only on Android/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Edit entry' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument()
  })

  it('opens the create editor and saves a new entry', async () => {
    const client = mockClient()
    await loadVault(client)
    click(screen.getByRole('button', { name: 'New entry' }))
    expect(await screen.findByRole('dialog')).toBeInTheDocument()

    change(document.getElementById('entry-resource')!, 'https://new.example.test')
    change(document.getElementById('field-value-0')!, 'bob')
    change(document.getElementById('field-value-1')!, 'secret-pw')
    click(screen.getByRole('button', { name: 'Save entry' }))

    await waitFor(() => expect(client.create).toHaveBeenCalledWith({
      kind: 'login',
      resource: 'https://new.example.test',
      account: '',
      fields: { username: 'bob', password: 'secret-pw' },
    }))
    await waitFor(() => expect(client.listEntries).toHaveBeenCalledTimes(2))
    expect(await screen.findByText('Entry saved.')).toBeInTheDocument()
  })

  it('shows an error when an approval is denied and applies no stale result', async () => {
    const client = mockClient({
      copyField: vi.fn(async () => { throw new Error('denied') }),
    })
    await loadVault(client)
    click(screen.getByText('https://mail.example.test'))
    click(await screen.findByRole('button', { name: 'Copy password' }))
    await screen.findByRole('alert')
    expect(screen.getByRole('alert').textContent).toContain('did not complete')
    expect(screen.queryByText(/copied\./)).not.toBeInTheDocument()
  })

  it('cancels a pending operation and ignores its late result', async () => {
    const pending = deferred<string[]>()
    const client = mockClient({ discoverFields: vi.fn(() => pending.promise) })
    await loadVault(client)
    click(screen.getByText('api-keys/widget'))
    click(await screen.findByRole('button', { name: 'Discover fields' }))
    await screen.findByText('Approve field discovery on your Pixel…')
    click(screen.getByRole('button', { name: 'Cancel' }))
    expect(client.cancel).toHaveBeenCalled()
    expect(await screen.findByText(/Cancelled\./)).toBeInTheDocument()
    pending.resolve(['stale-field'])
    await waitFor(() => expect(screen.queryByText('stale-field')).not.toBeInTheDocument())
  })

  it('locks and clears entries when the page is hidden', async () => {
    const client = mockClient()
    await loadVault(client)
    fireEvent(window, new Event('pagehide'))
    expect(client.cancel).toHaveBeenCalled()
    expect(client.lock).toHaveBeenCalled()
    expect(await screen.findByText(/Session locked/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'New entry' })).not.toBeInTheDocument()
    expect(screen.queryByText('https://mail.example.test')).not.toBeInTheDocument()
  })

  it('deletes an entry after approval', async () => {
    const client = mockClient({ listEntries: vi.fn().mockResolvedValueOnce(entries).mockResolvedValue(entries.slice(1)) })
    await loadVault(client)
    click(screen.getByText('https://mail.example.test'))
    click(await screen.findByRole('button', { name: 'Delete' }))
    click(screen.getByRole('button', { name: 'Approve deletion' }))
    await waitFor(() => expect(client.delete).toHaveBeenCalledWith('id-login'))
    expect(await screen.findByText('Entry deleted.')).toBeInTheDocument()
    expect(screen.queryByText('https://mail.example.test')).not.toBeInTheDocument()
  })
})

describe('Modal', () => {
  it('opens as a modal dialog and closes via the close button', async () => {
    const onClose = vi.fn()
    render(<Modal title="Test dialog" onClose={onClose}><p>body</p></Modal>)
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveAttribute('open')
    expect(screen.getByText('Test dialog')).toBeInTheDocument()
    click(screen.getByRole('button', { name: 'Close dialog' }))
    expect(onClose).toHaveBeenCalled()
  })
})
