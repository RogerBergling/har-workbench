import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts', 'server/**/*.test.mjs'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json-summary'],
      include: ['src/lib/**/*.ts', 'src/demo/**/*.ts'],
      exclude: ['src/lib/har/types.ts'],
      thresholds: {
        statements: 82,
        branches: 65,
        functions: 85,
        lines: 88,
      },
    },
  },
})
