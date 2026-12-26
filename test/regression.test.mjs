import assert from 'node:assert/strict'
import test from 'node:test'
import { mergeConfig, DEFAULT_CONFIG } from '../src/config.js'

test('无效选项使用默认值且不共享数组', () => {
  const result = mergeConfig({ timeoutMs: 2 ** 31, maxBytes: null, maxRedirects: 1.2,
    blockedPorts: ['invalid'], allowedProtocols: [] })
  for (const key of ['timeoutMs', 'maxBytes', 'maxRedirects', 'blockedPorts', 'allowedProtocols']) {
    assert.deepEqual(result[key], DEFAULT_CONFIG[key])
  }
  assert.notEqual(result.allowedProtocols, DEFAULT_CONFIG.allowedProtocols)
  assert.notEqual(result.blockedPorts, DEFAULT_CONFIG.blockedPorts)
  const explicit = mergeConfig({ maxRedirects: '0', maxBytes: 0, blockedPorts: [] })
  assert.equal(explicit.maxRedirects, 0)
  assert.equal(explicit.maxBytes, 0)
  assert.deepEqual(explicit.blockedPorts, [])
})
