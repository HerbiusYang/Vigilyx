import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { apiFetch } from '../../utils/api'
import DeploymentSettings from './DeploymentSettings'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))
vi.mock('../../utils/api', () => ({ apiFetch: vi.fn() }))

const apiMock = vi.mocked(apiFetch)
const endpoint = '/api/config/deployment-mode'

function response(data: unknown): Response {
  return { json: async () => ({ success: true, data }) } as Response
}

function deployment(mta_config: Record<string, unknown> = {}) {
  return { mode: 'mta', locked: true, mta_config }
}

function putPayloads() {
  return apiMock.mock.calls
    .filter(([input, init]) => input === endpoint && init?.method === 'PUT')
    .map(([, init]) => JSON.parse(String(init?.body)))
}

async function tick(ms = 1500) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms) })
}

describe('MTA settings autosave', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    apiMock.mockReset()
    localStorage.clear()
    apiMock.mockImplementation(async (input, init) => {
      if (input === endpoint && init?.method === 'PUT') return response(deployment())
      return response(input === endpoint ? deployment() : {})
    })
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
  })

  it('keeps the first edit and leaves the outbound host and port overrides untouched', async () => {
    await act(async () => { render(<DeploymentSettings />) })
    await tick()
    expect(putPayloads()).toEqual([])

    fireEvent.click(screen.getByRole('checkbox', { name: 'settings.deployment.outboundStarttls' }))
    await tick()
    expect(putPayloads()).toEqual([{ mta_outbound_starttls: false }])
    expect(screen.getByRole('status')).toHaveTextContent('settings.deployment.configSaved')
  })

  it('flushes an explicit local-domain clear before leaving the settings screen', async () => {
    apiMock.mockResolvedValue(response(deployment({ mta_local_domains: 'example.test' })))
    const view = await act(async () => render(<DeploymentSettings />))

    fireEvent.change(screen.getByRole('textbox', { name: 'settings.deployment.localDomains' }), {
      target: { value: '' },
    })
    expect(putPayloads()).toEqual([])
    await act(async () => { view.unmount() })

    expect(putPayloads()).toEqual([{ mta_local_domains: '' }])
    expect(apiMock.mock.calls.find(([, init]) => init?.method === 'PUT')?.[1]?.keepalive).toBe(true)
  })

  it('displays API failures and retries with the same unsaved edits', async () => {
    let writes = 0
    apiMock.mockImplementation(async (input, init) => {
      if (input === endpoint && init?.method === 'PUT') {
        if (writes++ === 0) throw new Error('The settings service is unavailable')
        return response(deployment({ mta_hostname: 'normalized.example.test' }))
      }
      return response(input === endpoint ? deployment() : {})
    })
    await act(async () => { render(<DeploymentSettings />) })

    const hostname = screen.getByRole('textbox', { name: 'settings.deployment.hostname' })
    fireEvent.change(hostname, { target: { value: 'NORMALIZED.example.test' } })
    await tick()
    expect(screen.getByRole('alert')).toHaveTextContent('The settings service is unavailable')
    expect(hostname).toHaveValue('NORMALIZED.example.test')

    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'settings.deployment.retrySave' })) })
    expect(putPayloads()).toEqual([
      { mta_hostname: 'NORMALIZED.example.test' },
      { mta_hostname: 'NORMALIZED.example.test' },
    ])
    expect(hostname).toHaveValue('normalized.example.test')
  })

  it('serializes later edits without replacing the draft with an older save response', async () => {
    let resolveFirst: (value: Response) => void = () => {}
    const firstWrite = new Promise<Response>(resolve => { resolveFirst = resolve })
    let writes = 0
    apiMock.mockImplementation(async (input, init) => {
      if (input === endpoint && init?.method === 'PUT') {
        if (writes++ === 0) return firstWrite
        return response(deployment({ mta_hostname: 'second.example.test' }))
      }
      return response(input === endpoint ? deployment() : {})
    })
    await act(async () => { render(<DeploymentSettings />) })

    const hostname = screen.getByRole('textbox', { name: 'settings.deployment.hostname' })
    fireEvent.change(hostname, { target: { value: 'FIRST.example.test' } })
    await tick()
    fireEvent.change(hostname, { target: { value: 'second.example.test' } })
    await tick()
    expect(putPayloads()).toEqual([{ mta_hostname: 'FIRST.example.test' }])

    await act(async () => { resolveFirst(response(deployment({ mta_hostname: 'first.example.test' }))) })
    expect(hostname).toHaveValue('second.example.test')
    expect(putPayloads()).toEqual([
      { mta_hostname: 'FIRST.example.test' },
      { mta_hostname: 'second.example.test' },
    ])
  })
})
