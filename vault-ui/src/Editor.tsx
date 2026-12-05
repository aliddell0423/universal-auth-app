import { useState, type FormEvent } from 'react'
import type { Draft, Kind, VaultClient } from './client'
import { VaultError } from './client'
import { Modal } from './Modal'

export function Editor({ initial, editing, client, onClose, onSave }: {
  initial?: Draft; editing: boolean; client: VaultClient; onClose: () => void; onSave: (draft: Draft) => Promise<void>
}) {
  const [kind, setKind] = useState<Kind>(initial?.kind ?? 'login')
  const [resource, setResource] = useState(initial?.resource ?? '')
  const [account, setAccount] = useState(initial?.account ?? '')
  const [fields, setFields] = useState<[string, string][]>(Object.entries(initial?.fields ?? { username: '', password: '' }))
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [length, setLength] = useState(24)
  const [symbols, setSymbols] = useState(true)
  const changeKind = (next: Kind) => {
    setKind(next)
    setFields(next === 'login' ? [['username', ''], ['password', '']] : [[next === 'ssh_key' ? 'private_key' : 'key', '']])
  }
  const changeField = (index: number, key: string, value: string) => setFields(current => current.map((pair, i) => i === index ? [key, value] : pair))
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (busy) return
    const names = fields.map(([name]) => name)
    const encoder = new TextEncoder()
    if (!names.length || names.length > 32 || names.some(name => !name.trim() || name.trim() !== name || /[\u0000-\u001f\u007f-\u009f]/.test(name) || encoder.encode(name).length > 128) || new Set(names).size !== names.length) {
      setError('Use up to 32 unique field names without surrounding spaces or control characters (128 bytes each).'); return
    }
    if (fields.some(([, value]) => encoder.encode(value).length > 65536)) {
      setError('Each field value must be 64 KiB or smaller.'); return
    }
    if (kind === 'login' && !fields.find(([name]) => name === 'password')?.[1]) { setError('A password is required.'); return }
    setBusy(true); setError('')
    try {
      await onSave({ kind, resource, account, fields: Object.fromEntries(fields) })
    } catch (error) {
      setError(error instanceof VaultError ? error.message : 'Could not save. Check the resource, field values, connection and approval before retrying.')
    } finally { setBusy(false) }
  }
  async function generate() {
    setBusy(true); setError('')
    try {
      const password = await client.generate(length, symbols)
      setFields(current => current.map(([key, value]) => [key, key === 'password' ? password : value]))
    } catch { setError('Could not generate a password.') }
    finally { setBusy(false) }
  }
  return <Modal title={editing ? 'Edit entry' : 'New entry'} onClose={onClose}>
    <form onSubmit={event => { void submit(event) }} autoComplete="off" className="space-y-4">
      <div role="note" className="alert alert-soft text-sm">{editing ? 'Saving this change requires a separate Pixel approval.' : 'New entries are encrypted to your Pixel’s public key. Creating an entry does not require approval.'}</div>
      <fieldset className="fieldset" disabled={busy}>
        <label className="label" htmlFor="entry-kind">Entry type</label>
        <select id="entry-kind" className="select w-full" value={kind} disabled={editing} onChange={event => changeKind(event.target.value as Kind)}>
          <option value="login">Login</option><option value="secret">Secret / API key</option><option value="ssh_key">SSH key</option>
        </select>
        <label className="label" htmlFor="entry-resource">{kind === 'login' ? 'Website origin' : 'Secret name'}</label>
        <input id="entry-resource" className="input validator w-full" required maxLength={kind === 'login' ? 2048 : 128} placeholder={kind === 'login' ? 'https://example.com' : 'api-keys/my-app'} value={resource} onChange={event => setResource(event.target.value)} />
        {kind !== 'login' && <p className="text-xs opacity-70">Lowercase letters, digits, dots, underscores, hyphens and slashes.</p>}
        <label className="label" htmlFor="entry-account">Account label (optional)</label>
        <input id="entry-account" className="input w-full" maxLength={256} value={account} onChange={event => setAccount(event.target.value)} />
        <div className="divider">Encrypted fields</div>
        {fields.map(([key, value], index) => <div key={index} className="space-y-2 mb-4">
          <label className="label" htmlFor={`field-name-${index}`}>Field name {index + 1}</label>
          <input id={`field-name-${index}`} className="input w-full" required maxLength={128} value={key} readOnly={kind === 'login' && ['username', 'password'].includes(key)} onChange={event => changeField(index, event.target.value, value)} />
          <label className="label" htmlFor={`field-value-${index}`}>Value for {key || 'field'}</label>
          <textarea id={`field-value-${index}`} className="textarea w-full font-mono" rows={key === 'private_key' ? 5 : 2} spellCheck={false} autoCapitalize="off" maxLength={131072} value={value} onChange={event => changeField(index, key, event.target.value)} />
          {!(kind === 'login' && ['username', 'password'].includes(key)) && <button type="button" className="btn btn-ghost btn-sm" onClick={() => setFields(current => current.filter((_, i) => i !== index))}>Remove field {index + 1}</button>}
        </div>)}
        {kind !== 'login' && <button className="btn btn-outline btn-sm" type="button" disabled={fields.length >= 32} onClick={() => setFields(current => [...current, ['', '']])}>Add field</button>}
        {kind === 'login' && <div className="card bg-base-200 mt-4"><div className="card-body p-4">
          <h3 className="font-semibold">Password generator</h3>
          <label className="label" htmlFor="password-length">Length</label>
          <input id="password-length" className="input w-full" type="number" min={12} max={128} value={length} onChange={event => setLength(Number(event.target.value))} />
          <label className="label justify-start gap-2"><input className="checkbox checkbox-sm" type="checkbox" checked={symbols} onChange={event => setSymbols(event.target.checked)} /> Include symbols</label>
          <button className="btn btn-outline" type="button" onClick={() => { void generate() }}>Generate password</button>
        </div></div>}
      </fieldset>
      {error && <div className="alert alert-error" role="alert">{error}</div>}
      <div className="modal-action">
        <button className="btn btn-ghost" type="button" onClick={onClose}>Cancel</button>
        <button className="btn btn-primary" type="submit" disabled={busy}>{busy && <span className="loading loading-spinner loading-sm" />} {editing ? 'Approve and save' : 'Save entry'}</button>
      </div>
    </form>
  </Modal>
}
