import { Capacitor, registerPlugin } from '@capacitor/core'

export type Kind = 'login' | 'secret' | 'ssh_key'
export interface Entry {
  credential_id: string
  kind: Kind
  resource: string
  account: string
  created_at?: string
  updated_at?: string
}
export interface ApprovalRequest { id: string; kind: string; source: string; resource: string; message: string }
export interface Capabilities { manage: boolean; generate: boolean; nativeCopy: boolean; fileEncryption?: boolean }
export interface FileOperation { source: string; destination: string }
export interface EncryptFiles extends FileOperation { label: string }
export class VaultError extends Error {}
export interface Draft { kind: Kind; resource: string; account: string; fields: Record<string, string> }
export interface VaultClient {
  status(): Promise<Capabilities>
  listEntries(): Promise<Entry[]>
  discoverFields(id: string): Promise<string[]>
  copyField(id: string, field: string): Promise<void>
  editFields(id: string): Promise<Record<string, string>>
  create(draft: Draft): Promise<void>
  update(id: string, draft: Draft): Promise<void>
  delete(id: string): Promise<void>
  generate(length: number, symbols: boolean): Promise<string>
  cancel(): void
  lock(): Promise<void>
  encryptFiles?(options: EncryptFiles): Promise<{ keyId: string }>
  decryptFiles?(options: FileOperation): Promise<void>
  listApprovals?(): Promise<ApprovalRequest[]>
  approveRequest?(id: string): Promise<void>
  denyRequest?(id: string): Promise<void>
}

interface NativeVault {
  status(): Promise<Capabilities>
  listEntries(): Promise<{ entries: Entry[] }>
  discoverFields(options: { id: string }): Promise<{ fields: string[] }>
  copyField(options: { id: string; field: string }): Promise<void>
  cancel(): Promise<void>
  listApprovals(): Promise<{ requests: ApprovalRequest[] }>
  approveRequest(options: { id: string }): Promise<void>
  denyRequest(options: { id: string }): Promise<void>
}

const unsupported = async (): Promise<never> => { throw new Error('Manage this entry from the desktop vault.') }

export class DesktopClient implements VaultClient {
  private csrf = ''
  private active = new Set<AbortController>()
  private bootstrap: Promise<void> | undefined

  private async request<T>(path: string, body?: unknown): Promise<T> {
    const controller = new AbortController()
    this.active.add(controller)
    try {
      const response = await fetch(`/api/${path}`, {
        method: body === undefined ? 'GET' : 'POST',
        credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal,
        headers: body === undefined ? {} : { 'Content-Type': 'application/json', 'X-UA-CSRF': this.csrf },
        body: body === undefined ? undefined : JSON.stringify(body),
      })
      if (!response.ok) {
        if (response.status === 401) throw new VaultError('Session expired. Open a fresh launch link from the desktop agent.')
        if (response.status === 504) throw new VaultError('Pixel approval expired. Start the action again for a fresh approval.')
        if (response.status === 499) throw new VaultError('Operation cancelled. Refresh before retrying a write.')
        let code = ''
        try { code = (await response.json() as { code?: string }).code ?? '' } catch { code = '' }
        if (code === 'invalid_paths') throw new VaultError('Use absolute local paths without symlinks. The source and destination parent must exist; the destination itself must not exist.')
        if (code === 'invalid_archive') throw new VaultError('Choose a supported encrypted archive file.')
        if (code === 'invalid_key') throw new VaultError('This archive does not reference a supported file encryption key in your vault.')
        if (code === 'file_encryption_failed') throw new VaultError('Encryption did not complete. Its key was preserved in your vault. Check Pixel approval, local paths and available disk space before retrying. Originals were not removed.')
        if (code === 'file_decryption_failed') throw new VaultError('Decryption did not complete. Check archive integrity, available disk space, and the new destination path. Originals were not removed.')
        if (code === 'denied') throw new VaultError('Denied on your Pixel. Nothing was released.')
        if (code === 'busy') throw new VaultError('Another vault operation is in progress. Wait or cancel it first.')
        if (response.status === 409) throw new VaultError('The entry changed or already exists. Refresh the vault before retrying.')
        throw new VaultError('Vault operation failed. Check the connection or approval and try again.')
      }
      return await response.json() as T
    } finally {
      this.active.delete(controller)
    }
  }

  async status(): Promise<Capabilities> {
    if (new URLSearchParams(window.location.hash.slice(1)).has('launch')) this.bootstrap = undefined
    if (!this.bootstrap) {
      this.bootstrap = (async () => {
        const fragment = new URLSearchParams(window.location.hash.slice(1))
        const capability = fragment.get('launch')
        window.history.replaceState(null, '', window.location.pathname)
        if (capability) await this.request('session', { capability })
      })()
    }
    try { await this.bootstrap } catch (error) { this.bootstrap = undefined; throw error }
    const result = await this.request<Capabilities & { csrfToken: string }>('status')
    this.csrf = result.csrfToken
    return result
  }

  encryptFiles(options: EncryptFiles) { return this.request<{ keyId: string }>('files/encrypt', options) }
  async decryptFiles(options: FileOperation) { await this.request('files/decrypt', options) }
  listEntries() { return this.request<Entry[]>('entries') }
  async discoverFields(id: string) { return (await this.request<{ fields: string[] }>('fields', { id })).fields }
  async copyField(id: string, field: string) {
    if (!navigator.clipboard?.writeText) throw new VaultError('Clipboard access is unavailable in this browser.')
    const result = await this.request<{ value: string }>('copy', { id, field })
    try {
      await navigator.clipboard.writeText(result.value)
    } catch {
      throw new VaultError('Clipboard permission was denied. Allow clipboard access and try Copy again; a fresh approval is required.')
    } finally {
      result.value = ''
    }
  }
  async editFields(id: string) { return (await this.request<{ fields: Record<string, string> }>('edit', { id })).fields }
  async create(draft: Draft) { await this.request('create', draft) }
  async update(id: string, draft: Draft) { await this.request('update', { id, resource: draft.resource, account: draft.account, fields: draft.fields }) }
  async delete(id: string) { await this.request('delete', { id }) }
  async generate(length: number, symbols: boolean) { return (await this.request<{ value: string }>('generate', { length, symbols })).value }
  cancel() { for (const controller of this.active) controller.abort(); this.active.clear() }
  async lock() {
    this.cancel()
    if (!this.csrf) {
      const response = await fetch('/api/status', { credentials: 'same-origin', cache: 'no-store', redirect: 'error', keepalive: true })
      if (response.status === 401) return
      if (!response.ok) throw new Error('Session termination failed.')
      this.csrf = (await response.json() as { csrfToken: string }).csrfToken
    }
    const response = await fetch('/api/lock', {
      method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error', keepalive: true,
      headers: { 'Content-Type': 'application/json', 'X-UA-CSRF': this.csrf }, body: '{}',
    })
    this.csrf = ''
    if (!response.ok && response.status !== 401) throw new Error('Session termination failed.')
  }
}

export function createClient(): VaultClient {
  if (!Capacitor.isNativePlatform()) return new DesktopClient()
  const plugin = registerPlugin<NativeVault>('Vault')
  return {
    status: () => plugin.status(),
    listEntries: async () => (await plugin.listEntries()).entries,
    discoverFields: async id => (await plugin.discoverFields({ id })).fields,
    copyField: (id, field) => plugin.copyField({ id, field }),
    editFields: unsupported, create: unsupported, update: unsupported, delete: unsupported, generate: unsupported,
    cancel: () => { void plugin.cancel().catch(() => undefined) },
    lock: () => plugin.cancel(),
    listApprovals: async () => (await plugin.listApprovals()).requests,
    approveRequest: id => plugin.approveRequest({ id }),
    denyRequest: id => plugin.denyRequest({ id }),
  }
}
