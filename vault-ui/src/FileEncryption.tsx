import { useState, type FormEvent } from 'react'
import type { EncryptFiles, FileOperation } from './client'

export function FileEncryption({ busy, onEncrypt, onDecrypt }: {
  busy: boolean
  onEncrypt: (options: EncryptFiles) => void
  onDecrypt: (options: FileOperation) => void
}) {
  const [mode, setMode] = useState<'encrypt' | 'decrypt'>('encrypt')
  const [source, setSource] = useState('')
  const [destination, setDestination] = useState('')
  const [label, setLabel] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  function submit(event: FormEvent) {
    event.preventDefault()
    if (busy || !confirmed) return
    if (mode === 'encrypt') onEncrypt({ source, destination, label })
    else onDecrypt({ source, destination })
  }
  return <section aria-label="File encryption" className="max-w-2xl w-full mx-auto space-y-5 pb-4">
    <div className="join w-full" role="group" aria-label="Archive operation">
      {(['encrypt', 'decrypt'] as const).map(value => <button key={value} className={`btn join-item flex-1 ${mode === value ? 'btn-primary' : ''}`} aria-pressed={mode === value} disabled={busy} onClick={() => { setMode(value); setSource(''); setDestination(''); setConfirmed(false) }}>{value === 'encrypt' ? 'Encrypt' : 'Decrypt'}</button>)}
    </div>
    <form className="card bg-base-100 border border-base-300" onSubmit={submit} autoComplete="off">
      <div className="card-body gap-4">
        <div><h2 className="card-title">{mode === 'encrypt' ? 'Seal a file or folder' : 'Open an encrypted archive'}</h2><p className="text-sm opacity-65 mt-1">{mode === 'encrypt' ? 'Create one encrypted archive. Your originals stay untouched.' : 'Approve on your Pixel. A folder archive mounts writable; a single-file archive extracts into a new folder.'}</p></div>
        <p className="text-sm opacity-70">Enter absolute paths on the computer running the desktop agent. Files are processed locally, not uploaded to the vault. Linux and Windows paths are supported on their respective systems.</p>
        <fieldset className="fieldset gap-3" disabled={busy}>
          <label htmlFor="archive-source" className="label">{mode === 'encrypt' ? 'File or folder to encrypt' : 'Encrypted archive file'}</label>
          <input id="archive-source" className="input w-full font-mono" required maxLength={4096} spellCheck={false} placeholder={mode === 'encrypt' ? '/home/you/Documents/private or C:\\Users\\you\\Documents\\private' : '/home/you/Backups/private.uaf'} value={source} onChange={event => setSource(event.target.value)} />
          <label htmlFor="archive-destination" className="label">{mode === 'encrypt' ? 'New encrypted archive path' : 'New folder path'}</label>
          <input id="archive-destination" className="input w-full font-mono" required maxLength={4096} spellCheck={false} placeholder={mode === 'encrypt' ? '/home/you/Backups/private.uaf' : '/home/you/Documents/private-opened'} value={destination} onChange={event => setDestination(event.target.value)} />
          <p className="text-xs opacity-65">The destination must not already exist. Its parent folder must exist.{mode === 'encrypt' && ' Save archives outside the folder you are encrypting.'}</p>
          {mode === 'encrypt' && <><label htmlFor="archive-label" className="label">Vault key label</label><input id="archive-label" className="input w-full" required maxLength={256} placeholder="Personal documents backup" value={label} onChange={event => setLabel(event.target.value)} /></>}
          <label className="flex items-start gap-3 mt-2 cursor-pointer"><input type="checkbox" className="checkbox checkbox-sm mt-1 shrink-0" required checked={confirmed} onChange={event => setConfirmed(event.target.checked)} /><span className="text-sm">{mode === 'encrypt' ? 'I understand this archive needs its vault key and Pixel approval to decrypt. I will not delete or edit that key, and will keep a separate recovery backup.' : 'I understand a mounted folder is writable plaintext while open. Unmounting, locking, or closing saves edits back into the opened archive. A single-file archive still extracts to a new folder that stays on disk.'}</span></label>
          <button type="submit" className="btn btn-primary mt-2" disabled={busy || !confirmed}>{mode === 'encrypt' ? 'Approve and encrypt' : 'Approve and decrypt'}</button>
        </fieldset>
      </div>
    </form>
    <details className="collapse collapse-arrow bg-base-100 border border-base-300"><summary className="collapse-title font-medium">Editing and closing a folder</summary><div className="collapse-content text-sm space-y-2"><p>Decrypting a folder mounts it writable. Unmount the folder, or lock or close the vault, to save edits back into the archive that was opened. Decrypting a single file still extracts into a new folder.</p><p>Original plaintext files and vault keys are not deleted automatically. Limits: 64 GiB of file contents and 100,000 entries. Names must be Windows-compatible even on Linux. Symlinks and special files are not supported; permissions and platform-specific metadata may not be preserved.</p></div></details>
  </section>
}
