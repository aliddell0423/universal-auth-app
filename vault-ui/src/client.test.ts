import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { DesktopClient } from './client'

const caps = { manage: true, generate: true, nativeCopy: false, csrfToken: 'csrf-abc' }

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function fetchMock(handler: (path: string, init: RequestInit) => Response | Promise<Response>) {
  const mock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => Promise.resolve(handler(String(input), init ?? {})))
  vi.stubGlobal('fetch', mock)
  return mock
}

function stubClipboard(impl?: () => Promise<void>) {
  const writeText = vi.fn(impl ?? (async () => undefined))
  Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText } })
  return writeText
}

const requests = (mock: ReturnType<typeof vi.fn>) => mock.mock.calls.map(([input, init]) => ({ path: String(input), init: init as RequestInit }))

beforeEach(() => {
  window.history.replaceState(null, '', '/')
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('DesktopClient', () => {
  it('exchanges the launch fragment for a session once, then strips it from the URL', async () => {
    window.location.hash = 'launch=cap-123'
    const mock = fetchMock(path => jsonResponse(path.endsWith('session') ? {} : caps))
    const client = new DesktopClient()

    await client.status()
    const [session, status] = requests(mock)
    expect(session.path).toBe('/api/session')
    expect(session.init.method).toBe('POST')
    expect(JSON.parse(String(session.init.body))).toEqual({ capability: 'cap-123' })
    expect(status.path).toBe('/api/status')
    expect(status.init.method).toBe('GET')
    expect(window.location.hash).toBe('')

    mock.mockClear()
    await client.status()
    expect(requests(mock)).toHaveLength(1)
    expect(requests(mock)[0].path).toBe('/api/status')
  })

  it('skips the session exchange when no launch fragment is present', async () => {
    const mock = fetchMock(() => jsonResponse(caps))
    await new DesktopClient().status()
    expect(requests(mock)).toHaveLength(1)
    expect(requests(mock)[0].path).toBe('/api/status')
  })

  it('sends the CSRF token from status on every POST', async () => {
    const mock = fetchMock(path => jsonResponse(path.endsWith('status') ? caps : {}))
    const client = new DesktopClient()
    await client.status()
    await client.delete('cred-1')
    const post = requests(mock)[1]
    expect(post.path).toBe('/api/delete')
    expect((post.init.headers as Record<string, string>)['X-UA-CSRF']).toBe('csrf-abc')
    expect(JSON.parse(String(post.init.body))).toEqual({ id: 'cred-1' })
  })

  it('sends file operations to the local agent with CSRF, without receiving key material', async () => {
    const mock = fetchMock(path => jsonResponse(path.endsWith('status') ? { ...caps, fileEncryption: true } : path.endsWith('encrypt') ? { keyId: 'archive-key' } : {}))
    const client = new DesktopClient()
    await client.status()
    await expect(client.encryptFiles({ source: '/private', destination: '/backup.uaf', label: 'Documents' })).resolves.toEqual({ keyId: 'archive-key' })
    await client.decryptFiles({ source: '/backup.uaf', destination: '/opened' })
    const posts = requests(mock).slice(1)
    expect(posts.map(post => post.path)).toEqual(['/api/files/encrypt', '/api/files/decrypt'])
    for (const post of posts) expect((post.init.headers as Record<string, string>)['X-UA-CSRF']).toBe('csrf-abc')
    expect(JSON.parse(String(posts[0].init.body))).toEqual({ source: '/private', destination: '/backup.uaf', label: 'Documents' })
  })

  it('copies the returned value to the clipboard', async () => {
    const mock = fetchMock(path => jsonResponse(path.endsWith('copy') ? { value: 'copied-secret' } : caps))
    const writeText = stubClipboard()
    const client = new DesktopClient()
    await client.status()
    await client.copyField('cred-1', 'password')
    expect(requests(mock)[1].path).toBe('/api/copy')
    expect(writeText).toHaveBeenCalledWith('copied-secret')
  })

  it('does not touch the clipboard when the copy request is denied', async () => {
    fetchMock(path => path.endsWith('copy') ? jsonResponse({ error: 'denied' }, 403) : jsonResponse(caps))
    const writeText = stubClipboard()
    const client = new DesktopClient()
    await client.status()
    await expect(client.copyField('cred-1', 'password')).rejects.toThrow('Vault operation failed')
    expect(writeText).not.toHaveBeenCalled()
  })

  it('reports a dedicated error when clipboard permission is denied', async () => {
    fetchMock(path => jsonResponse(path.endsWith('copy') ? { value: 'copied-secret' } : caps))
    stubClipboard(() => Promise.reject(new Error('denied')))
    const client = new DesktopClient()
    await client.status()
    await expect(client.copyField('cred-1', 'password')).rejects.toThrow('Clipboard permission was denied')
  })

  it('maps 401 to a session-expired error and 409 to a conflict error', async () => {
    fetchMock(path => jsonResponse(path.endsWith('status') ? caps : {}, path.endsWith('entries') ? 401 : 200))
    const client = new DesktopClient()
    await client.status()
    await expect(client.listEntries()).rejects.toThrow('Session expired')

    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(jsonResponse({}, 409))))
    await expect(client.delete('x')).rejects.toThrow('changed or already exists')
  })

  it('accepts a fresh launch fragment in the same tab after locking', async () => {
    const mock = fetchMock(path => jsonResponse(path.endsWith('status') ? caps : {}))
    const client = new DesktopClient()
    await client.status()
    await client.lock()
    window.history.replaceState(null, '', '/#launch=fresh-capability')
    await client.status()
    expect(requests(mock).filter(request => request.path === '/api/session')).toHaveLength(1)
    expect(window.location.hash).toBe('')
  })

  it('revokes the authenticated session with keepalive on lock', async () => {
    const mock = fetchMock(path => jsonResponse(path.endsWith('status') ? caps : {}))
    const client = new DesktopClient()
    await client.status()
    await client.lock()
    const lock = requests(mock).find(request => request.path === '/api/lock')!
    expect(lock.init.keepalive).toBe(true)
    expect((lock.init.headers as Record<string, string>)['X-UA-CSRF']).toBe('csrf-abc')
    expect(lock.init.body).toBe('{}')
  })

  it('aborts in-flight requests on cancel', async () => {
    let observedSignal: AbortSignal | undefined
    const mock = fetchMock((path, init) => {
      if (path.endsWith('status')) return jsonResponse(caps)
      observedSignal = init.signal as AbortSignal
      return new Promise<Response>((_, reject) => {
        init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
      })
    })
    const client = new DesktopClient()
    await client.status()
    const pending = client.listEntries()
    client.cancel()
    await expect(pending).rejects.toThrow()
    expect(observedSignal?.aborted).toBe(true)
    expect(mock).toHaveBeenCalled()
  })
})
