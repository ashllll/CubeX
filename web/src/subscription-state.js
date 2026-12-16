export function createSubscriptionState({ apiFetch, refreshIR = async () => {}, onRollbackOpen = () => {} }) {
  const state = {
    subscriptions: [],
    snapshotCounts: {},
    batchFailures: [],
    rollbackTarget: null,
    rollbackSnapshots: [],
    loadingSnapshots: false,
    rollingBack: false
  }

  async function request(path, options) {
    const response = await apiFetch(path, options)
    return response.json()
  }

  return {
    ...state,
    setSubscriptions(subscriptions) {
      this.subscriptions = Array.isArray(subscriptions) ? subscriptions : []
    },
    async refreshOne(id) {
      try {
        const data = await request('/api/v1/config/subscriptions/update', { method: 'POST', json: { id }, timeoutMs: 45000 })
        if (data.ok || data.status === 'fetch_failed' || data.error_category) await refreshIR()
        if (data.ok && (data.reload_error || data.warning || (data.status !== 'skipped_unchanged' && data.status !== 'circuit_broken'))) {
          this.batchFailures = this.batchFailures.filter(f => f.id !== id)
        }
        return { data }
      } catch (error) {
        await refreshIR()
        return { error, network: true }
      }
    },
    async refreshAll() {
      try {
        const data = await request('/api/v1/config/subscriptions/update', { method: 'POST', json: {}, timeoutMs: 60000 })
        if (data.ok) {
          this.batchFailures = Array.isArray(data.failed_items) ? data.failed_items : []
          await refreshIR()
        }
        return { data }
      } catch (error) {
        await refreshIR()
        return { error, network: true }
      }
    },
    async delete(id) {
      try {
        const data = await request('/api/v1/config/subscriptions/delete', { method: 'POST', json: { id } })
        if (data.ok) await refreshIR()
        return { data }
      } catch (error) { return { error, network: true } }
    },
    async toggle(id, enabled) {
      try {
        const data = await request('/api/v1/config/subscriptions/toggle', { method: 'POST', json: { id, enabled } })
        if (data.ok) await refreshIR()
        return { data }
      } catch (error) { return { error, network: true } }
    },
    async toggleAutoUpdate(sub) {
      if (!sub || !sub.id) return { ignored: true }
      const enabled = sub.auto_update === false
      try {
        const response = await apiFetch('/api/v1/config/subscriptions/edit', { method: 'POST', json: { id: sub.id, name: sub.name || '', url: sub.url || '', auto_update: enabled }, timeoutMs: 15000 })
        const data = await response.json().catch(() => ({}))
        if (data?.ok) await refreshIR()
        return { data, enabled }
      } catch (error) { return { error, network: true } }
    },
    async edit(id, name, url) {
      try {
        const data = await request('/api/v1/config/subscriptions/edit', { method: 'POST', json: { id, name, url }, timeoutMs: 45000 })
        if (data.ok) await refreshIR()
        return { data }
      } catch (error) { return { error, network: true } }
    },
    async fetchSnapshotCounts() {
      try {
        const data = await request('/api/v1/config/subscriptions/snapshots', { timeoutMs: 4000 })
        if (data?.ok && data.counts) this.snapshotCounts = data.counts
        return { data }
      } catch (error) { return { error, network: true } }
    },
    async openRollback(sub) {
      if (!sub || !sub.id) return { ignored: true }
      this.rollbackTarget = sub
      this.rollbackSnapshots = []
      this.loadingSnapshots = true
      try {
        await onRollbackOpen()
        const data = await request(`/api/v1/config/subscriptions/snapshots?id=${encodeURIComponent(sub.id)}`, { timeoutMs: 5000 })
        this.rollbackSnapshots = Array.isArray(data?.snapshots) ? data.snapshots : []
        return { data }
      } catch (error) { return { error, network: true } }
      finally { this.loadingSnapshots = false }
    },
    closeRollback() { this.rollbackTarget = null },
    async rollback(snapshotId) {
      const target = this.rollbackTarget
      if (!target || !target.id || this.rollingBack) return { ignored: true }
      this.rollingBack = true
      try {
        const data = await request('/api/v1/config/subscriptions/rollback', { method: 'POST', json: { id: target.id, snapshot_id: snapshotId || '' }, timeoutMs: 30000 })
        if (data?.ok) {
          this.batchFailures = this.batchFailures.filter(f => f.id !== target.id)
          this.closeRollback()
          await refreshIR()
        }
        return { data, target }
      } catch (error) { return { error, network: true } }
      finally { this.rollingBack = false }
    }
  }
}
