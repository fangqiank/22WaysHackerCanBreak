'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { vulns, type Mode, type RunResult } from '@/lib/vulns';

export default function DemoPage() {
  const { slug } = useParams<{ slug: string }>();
  const v = vulns.find((x) => x.slug === slug);
  const [fields, setFields] = useState<Record<string, string>>(() =>
    Object.fromEntries((v?.fields ?? []).map((f) => [f.name, f.value])));
  const [running, setRunning] = useState<Mode | null>(null);
  const [result, setResult] = useState<RunResult | null>(null);
  const [lastMode, setLastMode] = useState<Mode>('vuln');

  if (!v) {
    return (
      <main className="container">
        <p>未知漏洞。 <Link href="/">← 返回首页</Link></p>
      </main>
    );
  }

  const attack = async (mode: Mode) => {
    setRunning(mode);
    try {
      setResult(await v.run(fields, mode));
      setLastMode(mode);
    } finally {
      setRunning(null);
    }
  };

  const reset = async () => {
    await fetch('/api/reset');
    setResult(null);
  };

  const Result = v.Result;

  return (
    <main className="container">
      <p><Link href="/">← 返回 22 个攻击手法</Link> · <button className="link-btn" onClick={reset}>重置演示数据</button></p>

      <h1><span className="num">{String(v.num).padStart(2, '0')}</span> {v.title}</h1>
      <p className="dim">{v.subtitle}</p>

      <section className="panel">
        <h3>🔴 攻击原理</h3>
        <p>{v.attack}</p>
        <h3>🟢 修复要点</h3>
        <p>{v.fix}</p>
      </section>

      <section className="panel">
        <h3>模拟请求</h3>
        {v.fields.map((f) => (
          <label key={f.name} className="field">
            <span className="dim">{f.label}</span>
            {f.textarea ? (
              <textarea
                rows={4}
                value={fields[f.name] ?? ''}
                onChange={(e) => setFields({ ...fields, [f.name]: e.target.value })}
              />
            ) : (
              <input
                value={fields[f.name] ?? ''}
                onChange={(e) => setFields({ ...fields, [f.name]: e.target.value })}
              />
            )}
          </label>
        ))}
        <div className="btns">
          <button className="btn danger" disabled={!!running} onClick={() => attack('vuln')}>
            {running === 'vuln' ? '攻击中…' : '🔴 打有漏洞的版本'}
          </button>
          <button className="btn ok" disabled={!!running} onClick={() => attack('fixed')}>
            {running === 'fixed' ? '请求中…' : '🟢 打修复后的版本'}
          </button>
        </div>
        <p className="dim hint">同一个接口，只有 <code>?mode=vuln</code> / <code>?mode=fixed</code> 的差别 — 对比看修复前后攻击结果的差异。</p>
      </section>

      {result && (
        <section className="panel">
          <h3>
            响应 <span className={`badge ${result.status < 300 ? (lastMode === 'vuln' ? 'red' : 'green') : 'red'}`}>
              HTTP {result.status}
            </span> <span className="dim">· {result.ms}ms</span>
          </h3>
          {Result && <Result result={result} mode={lastMode} />}
          <pre>{JSON.stringify(result.data, null, 2)}</pre>
        </section>
      )}

      <p className="disclaimer">⚠️ 教学演示 — 漏洞写法仅存在于本项目的 vuln 分支中，请勿用于生产或未授权测试。</p>
    </main>
  );
}
