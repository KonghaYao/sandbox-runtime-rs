// 避免 bun 吞掉 script 后第一个 `--`；其余行为运行真实、未修改的 TS 入口。
process.argv = [
  process.execPath,
  'src/cli.ts',
  ...JSON.parse(process.env.SRT_GOLDEN_ARGV!),
]
await import('../src/cli.ts')
