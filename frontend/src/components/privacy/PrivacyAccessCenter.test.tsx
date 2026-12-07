import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import i18n from '../../i18n'
import type { PrivacyAccessContext } from '../../types'
import { apiFetch } from '../../utils/api'
import PrivacyAccessCenter from './PrivacyAccessCenter'

vi.mock('../../utils/api', () => ({ apiFetch: vi.fn() }))
const apiMock = vi.mocked(apiFetch)

function jsonResponse(data: unknown, success = true): Response {
  return {
    ok: success,
    json: async () => (success ? { success: true, data } : { success: false, error: 'failed' }),
  } as Response
}

function makeContext(roleId: string, role: string, permissions: string[]): PrivacyAccessContext {
  return {
    current_user: {
      id: `user-${role}`,
      role_id: roleId,
      username: role,
      display_name: role.toUpperCase(),
      role,
      permissions,
      factor_configured: true,
    },
    active_leases: [],
  }
}

describe('PrivacyAccessCenter global policy toggle', () => {
  beforeEach(async () => {
    apiMock.mockReset()
    await i18n.changeLanguage('zh')
  })

  afterEach(() => {
    cleanup()
  })

  it('allows role-admin to enable and disable global privacy mode from settings', async () => {
    let policyEnabled = false
    const putPayloads: Array<{ enabled: boolean }> = []

    apiMock.mockImplementation(async (input, init) => {
      const path = String(input)
      if (path === '/api/privacy/context') {
        return jsonResponse(makeContext('role-admin', 'admin', ['platform.manage', 'privacy.request', 'privacy.reveal']))
      }
      if (path.startsWith('/api/privacy/access-requests')) {
        return jsonResponse([])
      }
      if (path === '/api/config/privacy' && init?.method === 'PUT') {
        const parsed = JSON.parse(String(init.body)) as { enabled: boolean }
        putPayloads.push(parsed)
        policyEnabled = parsed.enabled
        return jsonResponse({ enabled: policyEnabled })
      }
      if (path === '/api/config/privacy') {
        return jsonResponse({ enabled: policyEnabled })
      }
      return jsonResponse(null, false)
    })

    render(<PrivacyAccessCenter />)

    const enableBtn = await screen.findByRole('button', { name: '启用隐私模式' })
    expect(enableBtn).toBeEnabled()

    fireEvent.click(enableBtn)

    const disableBtn = await screen.findByRole('button', { name: '关闭隐私模式' })
    expect(disableBtn).toBeEnabled()
    expect(putPayloads).toEqual([{ enabled: true }])
    expect(screen.getByText('全局隐私模式已更新。')).toBeInTheDocument()

    fireEvent.click(disableBtn)

    await waitFor(() => {
      expect(screen.getByRole('button', { name: '启用隐私模式' })).toBeEnabled()
    })
    expect(putPayloads).toEqual([{ enabled: true }, { enabled: false }])
  })

  it('hides the policy toggle for audit users and displays the admin-only note', async () => {
    apiMock.mockImplementation(async input => {
      const path = String(input)
      if (path === '/api/privacy/context') {
        return jsonResponse(makeContext('role-audit', 'audit', ['privacy.approve', 'privacy.reveal']))
      }
      if (path.startsWith('/api/privacy/access-requests')) {
        return jsonResponse([])
      }
      if (path === '/api/config/privacy') {
        return jsonResponse({ enabled: true })
      }
      return jsonResponse(null, false)
    })

    render(<PrivacyAccessCenter />)

    await screen.findByText('只有 admin 可以修改全局隐私模式。')
    expect(screen.queryByRole('button', { name: '启用隐私模式' })).toBeNull()
    expect(screen.queryByRole('button', { name: '关闭隐私模式' })).toBeNull()
  })

  it('shows an error alert when updating global privacy mode fails', async () => {
    apiMock.mockImplementation(async (input, init) => {
      const path = String(input)
      if (path === '/api/privacy/context') {
        return jsonResponse(makeContext('role-admin', 'admin', ['platform.manage', 'privacy.request']))
      }
      if (path.startsWith('/api/privacy/access-requests')) {
        return jsonResponse([])
      }
      if (path === '/api/config/privacy' && init?.method === 'PUT') {
        return jsonResponse(null, false)
      }
      if (path === '/api/config/privacy') {
        return jsonResponse({ enabled: false })
      }
      return jsonResponse(null, false)
    })

    render(<PrivacyAccessCenter />)

    const enableBtn = await screen.findByRole('button', { name: '启用隐私模式' })
    fireEvent.click(enableBtn)

    await screen.findByText('全局隐私模式更新失败，请稍后重试。')
  })
})
