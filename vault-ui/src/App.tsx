import { useCallback, useEffect, useRef, useState } from 'react'
import type { ApprovalRequest, Capabilities, Draft, Entry, Kind, VaultClient } from './client'
import { VaultError } from './client'
import { Editor } from './Editor'
import { FileEncryption } from './FileEncryption'
import { Modal } from './Modal'

const kindLabels: Record<Kind, string> = { login: 'Login', secret: 'Secret', ssh_key: 'SSH key' }
const filters: [Kind | 'all', string][] = [['all', 'All items'], ['login', 'Logins'], ['secret', 'Secrets'], ['ssh_key', 'SSH keys']]

export function App({ client }: { client: VaultClient }) {
  const [capabilities, setCapabilities] = useState<Capabilities>()
  const [entries, setEntries] = useState<Entry[]>()
  const [selected, setSelected] = useState<Entry>()
  const [fieldNames, setFieldNames] = useState<string[]>()
  const [filter, setFilter] = useState<Kind | 'all'>('all')
  const [navigation, setNavigation] = useState(false)
  const [section, setSection] = useState<'vault' | 'approvals' | 'files'>('vault')
  const [requests, setRequests] = useState<ApprovalRequest[]>()
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState('name')
  const [page, setPage] = useState(0)
  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [editor, setEditor] = useState<{ initial?: Draft; id?: string }>()
  const [deleting, setDeleting] = useState(false)
  const [theme, setTheme] = useState(() => {
    try { return localStorage.getItem('vault-theme') ?? 'system' } catch { return 'system' }
  })
  const operation = useRef(0)
  const locked = useRef(false)
  const active = useRef(false)
  const lock = useCallback(() => {
    operation.current++
    active.current = false
    locked.current = true
    client.cancel()
    void client.lock().catch(() => setError('Could not confirm session termination. Close this tab and stop the desktop agent.'))
    setCapabilities(undefined)
    setRequests(undefined); setNavigation(false)
    setEntries(undefined); setSelected(undefined); setFieldNames(undefined); setEditor(undefined); setDeleting(false)
    setBusy(''); setNotice(client.listApprovals ? 'Vault locked. Authenticate to load it again.' : 'Session locked. Open a new launch link from the desktop agent to continue.'); setError(''); setQuery('')
  }, [client])

  useEffect(() => {
    let mounted = true
    const token = operation.current
    void client.status().then(value => { if (mounted && token === operation.current) setCapabilities(value) }).catch(() => {
      if (mounted && token === operation.current) setError('Cannot connect. Open a fresh desktop launch link, or check the Android vault connection and pairing.')
    })
    return () => { mounted = false; client.cancel() }
  }, [client])

  useEffect(() => {
    const media = matchMedia('(prefers-color-scheme: dark)')
    const apply = () => document.documentElement.setAttribute('data-theme', theme === 'system' ? (media.matches ? 'dark' : 'light') : theme)
    apply()
    media.addEventListener('change', apply)
    try { localStorage.setItem('vault-theme', theme) } catch { return () => media.removeEventListener('change', apply) }
    return () => media.removeEventListener('change', apply)
  }, [theme])

  useEffect(() => {
    const hide = () => { if (document.visibilityState === 'hidden') lock() }
    const back = () => {
      setSelected(undefined); setFieldNames(undefined); setEditor(undefined); setDeleting(false)
      if (active.current) { client.cancel(); setNotice('Cancelled. Refresh the vault before another action.') }
      operation.current++; active.current = false; setBusy('')
    }
    document.addEventListener('visibilitychange', hide)
    window.addEventListener('pagehide', lock)
    window.addEventListener('popstate', back)
    return () => { document.removeEventListener('visibilitychange', hide); window.removeEventListener('pagehide', lock); window.removeEventListener('popstate', back) }
  }, [client, lock])

  useEffect(() => {
    if (!editor) return
    const timer = window.setTimeout(lock, 120_000)
    return () => window.clearTimeout(timer)
  }, [editor, lock])

  async function perform<T>(message: string, action: () => Promise<T>, success: (value: T) => void, completed: string | ((value: T) => string) = '') {
    if (active.current) return
    active.current = true
    const token = ++operation.current
    setBusy(message); setError(''); setNotice('')
    try {
      const value = await action()
      if (token === operation.current) { success(value); setNotice(typeof completed === 'function' ? completed(value) : completed) }
    } catch (error) {
      if (token === operation.current) setError(error instanceof VaultError ? error.message : 'Operation did not complete. Check your connection, permissions or Pixel approval. Refresh before retrying a write.')
    } finally {
      if (token === operation.current) { active.current = false; setBusy('') }
    }
  }

  function load() {
    void perform('Loading vault metadata…', async () => {
      const status = await client.status()
      const list = await client.listEntries()
      return { status, list }
    }, ({ status, list }) => {
      locked.current = false
      setCapabilities(status); setEntries(list); setSelected(undefined); setFieldNames(undefined)
    })
  }

  function choose(entry: Entry) {
    setSelected(entry); setFieldNames(undefined); setError(''); setNotice('')
    if (window.location.hash !== '#entry') window.history.pushState(null, '', '#entry')
  }

  function cancel() {
    operation.current++; active.current = false; client.cancel(); setBusy(''); setEditor(undefined); setDeleting(false)
    setNotice('Cancelled. If a write already completed, refresh to check its result.')
  }

  const visible = entries?.filter(entry => (filter === 'all' || entry.kind === filter) && `${entry.resource} ${entry.account}`.toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a, b) => sort === 'updated' ? (b.updated_at ?? '').localeCompare(a.updated_at ?? '') : a.resource.localeCompare(b.resource) || a.account.localeCompare(b.account)) ?? []
  const archiveKey = selected?.kind === 'secret' && selected.resource.startsWith('file-archive/')
  const names = selected?.kind === 'login' ? ['username', 'password'] : fieldNames
  const PAGE_SIZE = 25
  const pages = Math.max(1, Math.ceil(visible.length / PAGE_SIZE))
  const current = Math.min(page, pages - 1)
  const pageEntries = visible.slice(current * PAGE_SIZE, current * PAGE_SIZE + PAGE_SIZE)

  useEffect(() => setPage(0), [filter, query, sort])

  async function save(draft: Draft) {
    if (active.current || locked.current) throw new Error('Vault unavailable.')
    active.current = true
    const token = ++operation.current
    setBusy(editor?.id ? 'Approve saving this change on your Pixel…' : 'Encrypting and saving entry…')
    try {
      await (editor?.id ? client.update(editor.id, draft) : client.create(draft))
      if (token !== operation.current || locked.current) return
      setEditor(undefined); setSelected(undefined); setFieldNames(undefined)
      setNotice('Entry saved.')
      const list = await client.listEntries()
      if (token === operation.current && !locked.current) setEntries(list)
    } finally {
      if (token === operation.current) { active.current = false; setBusy('') }
    }
  }

  return <div className="app-shell h-dvh flex flex-col overflow-hidden bg-base-200 text-base-content">
    <a className="link sr-only focus:not-sr-only" href="#vault-main">Skip to vault</a>
    <header className="navbar shrink-0 bg-base-100 border-b border-base-300 px-4 md:px-6 gap-3">
      <button className="btn btn-ghost btn-square" aria-label="Open navigation" aria-expanded={navigation} onClick={() => setNavigation(true)}><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16" /></svg></button>
      <div className="avatar avatar-placeholder"><div className="bg-primary text-primary-content rounded-xl w-10"><span className="font-bold">UA</span></div></div>
      <div className="flex-1"><span className="font-semibold tracking-tight">Universal Auth</span><p className="text-xs opacity-60">Your vault. Your Pixel. Your keys.</p></div>
      <button className="btn btn-ghost btn-sm" onClick={lock}>Lock</button>
    </header>
    {navigation && <Modal flyout title="Personal vault" onClose={() => setNavigation(false)}>
      <nav aria-label="Vault categories"><ul className="menu w-full gap-2">
        {filters.map(([kind, label]) => <li key={kind}><button className={section === 'vault' && filter === kind ? 'menu-active' : ''} aria-current={section === 'vault' && filter === kind ? 'page' : undefined} disabled={!!busy} onClick={() => { setFilter(kind); setSection('vault'); setSelected(undefined); setFieldNames(undefined); setNavigation(false) }}>{label}</button></li>)}
        {client.listApprovals && <li><button className={section === 'approvals' ? 'menu-active' : ''} disabled={!!busy} onClick={() => { setSection('approvals'); setNavigation(false); setSelected(undefined); setFieldNames(undefined); setNotice(''); setError('') }}>Approvals</button></li>}
        {capabilities?.fileEncryption && client.encryptFiles && client.decryptFiles && <li><button className={section === 'files' ? 'menu-active' : ''} aria-current={section === 'files' ? 'page' : undefined} disabled={!!busy} onClick={() => { setSection('files'); setNavigation(false); setSelected(undefined); setFieldNames(undefined); setNotice(''); setError('') }}>File encryption</button></li>}
      </ul></nav>
      <div className="border-t border-base-300 mt-6 pt-6 space-y-4">
        <label className="flex items-center justify-between gap-4" htmlFor="theme">Appearance<select id="theme" className="select select-sm w-32" value={theme} onChange={event => setTheme(event.target.value)}><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></label>
        <p className="text-xs opacity-60">Pixel protected. Every secret retrieval needs fresh approval.</p>
      </div>
    </Modal>}
    <div className="w-full max-w-6xl mx-auto flex flex-col flex-1 min-h-0">
      <main id="vault-main" className="p-4 md:p-8 min-w-0 min-h-0 flex-1 flex flex-col overflow-y-auto">
        <div className="flex flex-wrap justify-between items-center gap-3 mb-5">
          <div><h1 className="text-2xl font-semibold tracking-tight">{section === 'files' ? 'File encryption' : section === 'approvals' ? 'Approvals' : filters.find(([kind]) => kind === filter)?.[1]}</h1><p className="text-sm opacity-60">{section === 'files' ? 'Local files. Encrypted archives. Pixel approved.' : section === 'approvals' ? 'Review requests without leaving your vault.' : 'Passwords and secrets, together.'}</p></div>
          {section !== 'files' && <div className="join">
            <button className="btn join-item" disabled={!!busy} onClick={() => { if (section === 'approvals') { void perform('Loading requests…', () => client.listApprovals!(), setRequests) } else load() }}>{section === 'approvals' ? 'Refresh requests' : entries ? 'Refresh' : 'Load vault'}</button>
            {section === 'vault' && capabilities?.manage && <button className="btn btn-primary join-item" disabled={!!busy} onClick={() => { locked.current = false; setEditor({}) }}>New entry</button>}
          </div>}
        </div>
        <div aria-live="polite" aria-atomic="true" className="space-y-3 mb-4">
          {busy && <div className="alert alert-info"><span className="loading loading-spinner loading-sm" /><span>{busy}</span><button className="btn btn-sm btn-ghost" onClick={cancel}>Cancel</button></div>}
          {notice && <div className="alert alert-soft" role="status">{notice}</div>}
        </div>
        {error && <div className="alert alert-error mb-4" role="alert">{error}</div>}
        {section === 'files' ? capabilities?.fileEncryption && client.encryptFiles && client.decryptFiles ? <FileEncryption busy={!!busy}
          onEncrypt={options => { void perform('Approve the archive key on your Pixel, then wait for encryption…', () => client.encryptFiles!(options), () => setEntries(undefined), result => `Archive encrypted. Vault key ID: ${result.keyId}. Keep this key; originals were not removed.`) }}
          onDecrypt={options => { void perform('Approve decryption on your Pixel, then wait for the archive to open…', () => client.decryptFiles!(options), () => undefined, 'Archive opened. A folder is mounted writable and saves back when unmounted, locked, or closed. A single file was extracted into the new folder.') }}
        /> : <p className="text-sm opacity-70">Open a fresh desktop launch link to use file encryption.</p> : section === 'approvals' ? <section aria-label="Pending approvals" className="space-y-3">
          <p className="text-sm opacity-60">Approve only requests you initiated. Biometric confirmation stays on your Pixel.</p>
          {requests === undefined ? <div className="card bg-base-100 border border-base-300 p-8 text-center">Refresh requests to check for pending approvals.</div> : requests.length === 0 ? <div className="card bg-base-100 border border-base-300 p-8 text-center">No pending requests.</div> : requests.map(request => <article key={request.id} className="card bg-base-100 border border-base-300"><div className="card-body">
            <span className="text-xs uppercase tracking-wide opacity-60">{request.kind.replaceAll('_', ' ')}</span><h2 className="card-title break-secret">{request.resource}</h2><p className="text-sm break-secret">{request.source}</p>{request.message && <p className="text-sm opacity-70 break-secret">{request.message}</p>}
            <div className="card-actions justify-end mt-3"><button className="btn btn-ghost text-error" disabled={!!busy} onClick={() => { void perform('Denying request…', async () => { await client.denyRequest!(request.id); return client.listApprovals!() }, setRequests, 'Request denied.') }}>Deny</button><button className="btn btn-primary" disabled={!!busy} onClick={() => { void perform('Opening biometric confirmation…', () => client.approveRequest!(request.id), () => setRequests(undefined)) }}>Approve</button></div>
          </div></article>)}
        </section> : !entries ? <section className="hero card bg-base-100 rounded-box border border-base-300 min-h-80 anim-fade-in">
          <div className="hero-content text-center"><div className="max-w-md space-y-4">
            <span className="badge badge-outline">Encrypted by design</span><h2 className="text-2xl font-semibold">Everything important, in one place.</h2>
            <p className="opacity-70">Load your vault to find a password or secret. On Android, authenticate to view the list. Secret values stay protected until you approve an action.</p>
            <button className="btn btn-primary" disabled={!!busy} onClick={load}>Load my vault</button>
          </div></div>
        </section> : <div className="grid lg:grid-cols-[minmax(260px,0.85fr)_minmax(0,1.3fr)] gap-4 items-start flex-1 min-h-0 grid-rows-[minmax(0,1fr)]">
          <section aria-label="Entries" className={`card bg-base-100 border border-base-300 anim-fade-in flex flex-col h-full min-h-0 overflow-hidden ${selected ? 'hidden lg:flex' : ''}`}>
            <div className="card-body flex-none p-4 gap-3">
              <label className="input w-full"><span className="opacity-50" aria-hidden="true">⌕</span><input aria-label="Search vault" type="search" placeholder="Search site or account" value={query} onChange={event => setQuery(event.target.value)} /></label>
              <div className="flex justify-between items-center gap-2 text-xs"><span className="opacity-60">{visible.length} {visible.length === 1 ? 'item' : 'items'}</span><select className="select select-xs w-36" aria-label="Sort entries" value={sort} onChange={event => setSort(event.target.value)}><option value="name">Name A–Z</option><option value="updated">Recently updated</option></select></div>
            </div>
            <ul className="list px-2 pb-2 overflow-y-auto min-h-0 flex-1">
              {pageEntries.map((entry, index) => <li key={entry.credential_id} className="anim-fade-up" style={{ animationDelay: `${Math.min(index, 10) * 30}ms` }}><button className={`list-row vault-row w-full text-left cursor-pointer rounded-box hover:bg-base-200 ${selected?.credential_id === entry.credential_id ? 'bg-base-200' : ''}`} disabled={!!busy} onClick={() => choose(entry)}>
                <div className="avatar avatar-placeholder"><div className="bg-base-300 rounded-xl w-10"><span>{entry.resource.replace(/^https?:\/\//, '').slice(0, 1).toUpperCase()}</span></div></div>
                <div className="list-col-grow min-w-0"><p className="font-medium break-secret">{entry.resource}</p><p className="text-xs opacity-60 break-secret">{entry.account || (entry.kind === 'login' ? 'Saved login' : 'Named fields')}</p></div>
                <span className="badge badge-ghost badge-sm">{kindLabels[entry.kind]}</span>
              </button></li>)}
            </ul>
            {!visible.length && <div className="p-8 text-center opacity-65">{query ? 'No matching entries. Try another search.' : 'No entries in this category yet.'}</div>}
            {visible.length > PAGE_SIZE && <div className="flex items-center justify-center gap-3 border-t border-base-300 px-3 py-2 shrink-0">
              <button className="btn btn-sm" disabled={!!busy || current === 0} onClick={() => setPage(current - 1)}>Previous</button>
              <span className="text-sm opacity-70 tabular-nums">Page {current + 1} of {pages}</span>
              <button className="btn btn-sm" disabled={!!busy || current >= pages - 1} onClick={() => setPage(current + 1)}>Next</button>
            </div>}
          </section>
          {selected ? <section key={selected.credential_id} aria-label="Entry details" className="card bg-base-100 border border-base-300 min-w-0 anim-fade-in max-h-full overflow-y-auto">
            <div className="card-body gap-5">
              <button className="btn btn-ghost btn-sm self-start lg:hidden" disabled={!!busy} onClick={() => window.history.back()}>Back to entries</button>
              <div><span className="badge badge-soft mb-3">{kindLabels[selected.kind]}</span><h2 className="card-title text-xl break-secret">{selected.resource}</h2><p className="text-sm opacity-60 break-secret mt-1">{selected.account || 'No account label'}</p></div>
              {archiveKey && <p role="note" className="alert alert-warning text-sm">This key protects an encrypted archive. Editing is disabled. Deleting it can permanently prevent decryption. Key ID: {selected.credential_id}</p>}
              <div className="alert alert-soft text-sm">{capabilities?.nativeCopy ? 'Authenticate to fetch the encrypted package, then authenticate to decrypt and copy. Values stay outside the web renderer.' : 'Copy requests approval on your Pixel. Only the selected field is returned to this browser.'}</div>
              {!names ? <div className="space-y-3"><p className="text-sm opacity-70">Field names are encrypted too. Approve discovery to list them; copying a value requires a fresh approval.</p><button className="btn btn-outline" disabled={!!busy} onClick={() => { void perform('Approve field discovery on your Pixel…', () => client.discoverFields(selected.credential_id), setFieldNames) }}>Discover fields</button></div> : <ul className="list">
                {names.map(field => <li key={field} className="list-row px-0"><div className="list-col-grow min-w-0"><p className="text-sm font-medium break-secret">{field}</p><p className="font-mono tracking-widest opacity-45" aria-label="Value hidden">••••••••••••</p></div><button className="btn btn-outline btn-sm" disabled={!!busy} aria-label={`Copy ${field}`} onClick={() => { void perform(`Approve copying ${field} on your Pixel…`, () => client.copyField(selected.credential_id, field), () => undefined, `${field} copied. Clipboard contents may be accessible to other applications.`) }}>Copy</button></li>)}
              </ul>}
              {selected.updated_at && <p className="text-xs opacity-60">Updated {new Date(selected.updated_at).toLocaleString()}</p>}
              <div className="divider my-0" />
              {capabilities?.manage ? <div className="flex justify-between gap-3">
                {!archiveKey && <button className="btn btn-outline" disabled={!!busy} onClick={() => { void perform('Approve loading fields for editing on your Pixel…', () => client.editFields(selected.credential_id), fields => { locked.current = false; setEditor({ id: selected.credential_id, initial: { kind: selected.kind, resource: selected.resource, account: selected.account, fields } }) }) }}>Edit entry</button>}
                <button className="btn btn-ghost text-error" disabled={!!busy} onClick={() => setDeleting(true)}>Delete</button>
              </div> : <p className="text-sm opacity-60">Read-only on Android. Add or edit entries in your desktop vault.</p>}
            </div>
          </section> : <section className="hidden lg:flex card border border-dashed border-base-300 min-h-96 items-center justify-center p-8 text-center anim-fade-in"><h2 className="text-lg font-medium">Your secrets stay yours.</h2><p className="text-sm opacity-60 mt-2">Select an entry to see its details and available actions.</p></section>}
        </div>}
      </main>
    </div>
    {editor && <Editor client={client} initial={editor.initial} editing={!!editor.id} onClose={cancel} onSave={save} />}
    {deleting && selected && <Modal title="Delete entry?" onClose={cancel}><p className="break-secret">Delete {selected.resource}{selected.account ? ` (${selected.account})` : ''}? This cannot be undone and requires Pixel approval.{archiveKey && ' This is an archive encryption key. Deleting it may permanently destroy access to every archive using it.'}</p><div className="modal-action"><button className="btn" onClick={cancel}>Keep entry</button><button className="btn btn-error" disabled={!!busy} onClick={() => { void perform('Approve deletion on your Pixel…', async () => { await client.delete(selected.credential_id); return client.listEntries() }, list => { setEntries(list); setSelected(undefined); setDeleting(false) }, 'Entry deleted.') }}>Approve deletion</button></div></Modal>}
  </div>
}
