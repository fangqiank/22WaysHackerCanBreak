import { vulns } from '@/lib/vulns';

export default function Home() {
  return (
    <main className="container">
      <header className="hero">
        <h1>黑客的入侵方式 · 教学演示</h1>
        <p className="dim">22 个常见 Web 攻击手法（15 个类别），每个都有 🔴 可真实利用的漏洞版 和 🟢 修复版，一键对比。</p>
        <p className="disclaimer">
          ⚠️ 仅供安全学习与教学。所有漏洞代码都存在于本演示项目内部，请勿将其中任何写法用于生产环境或未授权测试。
        </p>
      </header>

      <div className="grid">
        {vulns.map((v) => (
          <a key={v.slug} className="card" href={`/demo/${v.slug}`}>
            <span className="num">{String(v.num).padStart(2, '0')}</span>
            <h2>{v.title}</h2>
            <p className="dim">{v.subtitle}</p>
          </a>
        ))}
      </div>

      <footer className="dim footer">
        技术栈：Next.js App Router，所有攻击在 <code>/api/[vuln]</code> 服务端真实生效 · 数据存内存，重启即重置
      </footer>
    </main>
  );
}
