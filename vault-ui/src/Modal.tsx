import { useEffect, useRef, type ReactNode } from 'react'

export function Modal({ title, children, onClose, flyout = false }: { title: string; children: ReactNode; onClose: () => void; flyout?: boolean }) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null
    const element = dialog.current!
    element.showModal()
    return () => { element.close(); previous?.focus() }
  }, [])
  return <dialog ref={dialog} className={`modal ${flyout ? 'nav-flyout' : ''}`} aria-labelledby="modal-title" onCancel={event => { event.preventDefault(); onClose() }}>
    <div className="modal-box max-w-2xl">
      <div className="flex items-center justify-between gap-4 mb-4">
        <h2 id="modal-title" className="text-xl font-semibold">{title}</h2>
        <button className="btn btn-ghost btn-sm" type="button" onClick={onClose} aria-label="Close dialog">Close</button>
      </div>
      {children}
    </div>
  </dialog>
}
