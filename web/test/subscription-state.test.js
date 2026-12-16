import test from 'node:test'
import assert from 'node:assert/strict'
import { createSubscriptionState } from '../src/subscription-state.js'

function fakeApi(responses) {
  const calls = []
  return { calls, apiFetch: async (...args) => {
    calls.push(args)
    const response = responses.shift()
    if (response instanceof Error) throw response
    return { json: async () => response }
  } }
}

test('unchanged single refresh keeps its failure while refreshing state', async () => {
  const fake = fakeApi([{ ok: true, status: 'skipped_unchanged' }])
  let refreshed = 0
  const state = createSubscriptionState({ apiFetch: fake.apiFetch, refreshIR: async () => { refreshed++ } })
  state.batchFailures = [{ id: 'sub-1' }, { id: 'sub-2' }]

  const result = await state.refreshOne('sub-1')

  assert.deepEqual(fake.calls, [[ '/api/v1/config/subscriptions/update', { method: 'POST', json: { id: 'sub-1' }, timeoutMs: 45000 }]])
  assert.equal(refreshed, 1)
  assert.equal(result.data.status, 'skipped_unchanged')
  assert.deepEqual(state.batchFailures, [{ id: 'sub-1' }, { id: 'sub-2' }])
})

test('refresh-all records failures and refreshes the list on success', async () => {
  const fake = fakeApi([{ ok: true, failed_items: [{ id: 'sub-1' }], failed_count: 1 }])
  let refreshed = 0
  const state = createSubscriptionState({ apiFetch: fake.apiFetch, refreshIR: async () => { refreshed++ } })

  await state.refreshAll()

  assert.deepEqual(fake.calls, [[ '/api/v1/config/subscriptions/update', { method: 'POST', json: {}, timeoutMs: 60000 }]])
  assert.deepEqual(state.batchFailures, [{ id: 'sub-1' }])
  assert.equal(refreshed, 1)
})

test('delete, enabled toggle, auto-update toggle, and edit preserve endpoint payloads', async () => {
  const fake = fakeApi([{ ok: true }, { ok: true }, { ok: true }, { ok: true, node_count: 3 }])
  let refreshed = 0
  const state = createSubscriptionState({ apiFetch: fake.apiFetch, refreshIR: async () => { refreshed++ } })

  await state.delete('sub-1')
  await state.toggle('sub-1', false)
  await state.toggleAutoUpdate({ id: 'sub-1', name: 'One', url: 'https://example.test/feed', auto_update: false })
  await state.edit('sub-1', 'Renamed', 'https://example.test/new')

  assert.deepEqual(fake.calls, [
    ['/api/v1/config/subscriptions/delete', { method: 'POST', json: { id: 'sub-1' } }],
    ['/api/v1/config/subscriptions/toggle', { method: 'POST', json: { id: 'sub-1', enabled: false } }],
    ['/api/v1/config/subscriptions/edit', { method: 'POST', json: { id: 'sub-1', name: 'One', url: 'https://example.test/feed', auto_update: true }, timeoutMs: 15000 }],
    ['/api/v1/config/subscriptions/edit', { method: 'POST', json: { id: 'sub-1', name: 'Renamed', url: 'https://example.test/new' }, timeoutMs: 45000 }]
  ])
  assert.equal(refreshed, 4)
})

test('snapshot counts and rollback loading update state; a failed rollback preserves the target', async () => {
  const fake = fakeApi([
    { ok: true, counts: { 'sub-1': 2 } },
    { ok: true, snapshots: [{ snapshot_id: 'snap-1' }] },
    { ok: false, error: 'bad snapshot' }
  ])
  const state = createSubscriptionState({ apiFetch: fake.apiFetch })
  state.batchFailures = [{ id: 'sub-1' }, { id: 'sub-2' }]

  await state.fetchSnapshotCounts()
  await state.openRollback({ id: 'sub-1', name: 'One' })
  const result = await state.rollback('snap-2')

  assert.deepEqual(state.snapshotCounts, { 'sub-1': 2 })
  assert.deepEqual(state.rollbackSnapshots, [{ snapshot_id: 'snap-1' }])
  assert.deepEqual(fake.calls[1], ['/api/v1/config/subscriptions/snapshots?id=sub-1', { timeoutMs: 5000 }])
  assert.deepEqual(fake.calls[2], ['/api/v1/config/subscriptions/rollback', { method: 'POST', json: { id: 'sub-1', snapshot_id: 'snap-2' }, timeoutMs: 30000 }])
  assert.equal(result.data.ok, false)
  assert.equal(state.rollbackTarget.id, 'sub-1')
  assert.equal(state.rollingBack, false)
  assert.deepEqual(state.batchFailures, [{ id: 'sub-1' }, { id: 'sub-2' }])
})

test('a successful rollback clears its failure, closes its target, and refreshes the list', async () => {
  const fake = fakeApi([{ ok: true }])
  let refreshed = 0
  const state = createSubscriptionState({ apiFetch: fake.apiFetch, refreshIR: async () => { refreshed++ } })
  state.rollbackTarget = { id: 'sub-1', name: 'One' }
  state.batchFailures = [{ id: 'sub-1' }, { id: 'sub-2' }]

  const result = await state.rollback('snap-1')

  assert.equal(result.data.ok, true)
  assert.equal(state.rollbackTarget, null)
  assert.deepEqual(state.batchFailures, [{ id: 'sub-2' }])
  assert.equal(state.rollingBack, false)
  assert.equal(refreshed, 1)
})

test('setting the subscription list preserves the latest API result', () => {
  const state = createSubscriptionState({ apiFetch: async () => { throw new Error('unexpected request') } })
  const subscriptions = [{ id: 'sub-1', name: 'One' }]

  state.setSubscriptions(subscriptions)

  assert.deepEqual(state.subscriptions, subscriptions)
  assert.equal(state.subscriptions, subscriptions)
})

test('network failures do not discard cached subscription and rollback state', async () => {
  const fake = fakeApi([new Error('offline')])
  const state = createSubscriptionState({ apiFetch: fake.apiFetch })
  state.subscriptions = [{ id: 'sub-1' }]

  const result = await state.delete('sub-1')

  assert.equal(result.network, true)
  assert.deepEqual(state.subscriptions, [{ id: 'sub-1' }])
})
