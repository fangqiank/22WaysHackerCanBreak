import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: '黑客的 22 种入侵方式 — 教学演示',
  description: '14 个常见 Web 安全漏洞的可交互教学演示。仅供学习，请勿用于未授权测试。',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="zh-CN">
      <body>{children}</body>
    </html>
  );
}
