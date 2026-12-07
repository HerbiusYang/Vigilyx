import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { expect, it, vi } from 'vitest'

import i18n from '../../i18n'
import { createEmailSession } from '../../test/factories'
import { apiFetch } from '../../utils/api'
import EncryptedLogs from './EncryptedLogs'

vi.mock('../../utils/api', () => ({ apiFetch: vi.fn() }))

it('keeps TLS badges for transported mail while opening only readable sessions', async () => {
  await i18n.changeLanguage('zh')
  const items = [
    createEmailSession({ id: 'proxy', source: 'mta_proxy', server_port: 465, transport_tls: true, subject: 'Proxy receipt' }),
    createEmailSession({ id: 'wire', source: 'sniffer', server_port: 465, subject: 'Mirror receipt' }),
    createEmailSession({ id: 'legacy', source: 'mta_proxy', server_port: 465, subject: 'Legacy receipt' }),
  ]
  vi.mocked(apiFetch).mockResolvedValue({
    ok: true, json: async () => ({ success: true, data: { items, total: 3, total_pages: 1 } }),
  } as Response)
  render(<MemoryRouter><EncryptedLogs /></MemoryRouter>)
  const proxy = within((await screen.findByText('Proxy receipt')).closest('tr')!)
  expect(proxy.getByText('TLS')).toBeVisible()
  expect(proxy.getByRole('link')).toHaveAttribute('href', '/emails/proxy')
  const mirror = within(screen.getByText('Mirror receipt').closest('tr')!)
  expect(mirror.getByText('TLS')).toBeVisible()
  expect(mirror.queryByRole('link')).not.toBeInTheDocument()
  const legacy = within(screen.getByText('Legacy receipt').closest('tr')!)
  expect(legacy.getByRole('link')).toHaveAttribute('href', '/emails/legacy')
  expect(legacy.queryByText('TLS')).not.toBeInTheDocument()
})

