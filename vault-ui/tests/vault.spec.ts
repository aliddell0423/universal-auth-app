import { test, expect, type Page, type Route } from '@playwright/test'

const SYNTHETIC_VALUE = 'synthetic-copy-value'
const entries = [
  { credential_id: 'pw-login', kind: 'login', resource: 'https://mail.example.test', account: 'alice@example.test', updated_at: '2024-06-01T00:00:00Z' },
  { credential_id: 'pw-secret', kind: 'secret', resource: 'api-keys/widget', account: '', updated_at: '2024-05-01T00:00:00Z' },
]

async function mockApi(page: Page) {
  await page.route('**/api/**', (route: Route) => {
    const url = new URL(route.request().url())
    const path = url.pathname.replace('/api/', '')
    const respond = (body: unknown, status = 200) =>
      route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })
    switch (path) {
      case 'session': return respond({})
      case 'status': return respond({ manage: true, generate: true, nativeCopy: false, csrfToken: 'test-csrf' })
      case 'entries': return respond(entries)
      case 'fields': return respond({ fields: ['token', 'endpoint'] })
      case 'copy': return respond({ value: SYNTHETIC_VALUE })
      default: return respond({ error: 'unmocked' }, 404)
    }
  })
}

async function openLoadedVault(page: Page) {
  await page.goto('/')
  await page.getByRole('button', { name: 'Load my vault' }).click()
  await expect(page.getByText('https://mail.example.test')).toBeVisible()
}

test.beforeEach(async ({ page }) => {
  await mockApi(page)
})

test('renders vault metadata with no secret values in the DOM or storage', async ({ page }) => {
  await openLoadedVault(page)
  await page.getByText('https://mail.example.test').click()
  await expect(page.getByRole('button', { name: 'Copy password' })).toBeVisible()

  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.getByRole('button', { name: 'Copy password' }).click()
  await expect(page.getByText(/password copied/)).toBeVisible()

  await expect(page.locator('body')).not.toContainText(SYNTHETIC_VALUE)
  const storage = await page.evaluate(() => ({ local: Object.entries({ ...localStorage }), session: Object.entries({ ...sessionStorage }) }))
  expect(JSON.stringify(storage)).not.toContain(SYNTHETIC_VALUE)
  expect(Object.keys(Object.fromEntries(storage.local)).sort()).toEqual(['vault-theme'])
})

test('switches light and dark themes on document element', async ({ page }) => {
  await page.goto('/')
  const theme = page.locator('#theme')
  await theme.selectOption('dark')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  await theme.selectOption('light')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
  await page.reload()
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light')
})

test('desktop layout shows filters sidebar and detail pane together', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop', 'desktop only')
  await openLoadedVault(page)
  await expect(page.getByRole('button', { name: 'Logins' })).toBeVisible()
  await page.getByText('https://mail.example.test').click()
  await expect(page.getByRole('button', { name: 'Copy password' })).toBeVisible()
  await expect(page.getByText('2 items')).toBeVisible()
})

test('mobile layout swaps entry list for detail pane', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'mobile', 'mobile only')
  await openLoadedVault(page)
  await page.getByText('https://mail.example.test').click()
  await expect(page.getByRole('button', { name: 'Copy password' })).toBeVisible()
  await expect(page.getByText('2 items')).toBeHidden()
  await page.getByRole('button', { name: 'Back to entries' }).click()
  await expect(page.getByText('2 items')).toBeVisible()
})
