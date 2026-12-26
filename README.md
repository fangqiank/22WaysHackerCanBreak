# 22 Ways Hackers Can Break In — Web 攻击手法教学演示

![Architecture](architecture.svg)

22 个常见 Web 攻击手法（对应视频《22 Ways Hackers Can Break In》的 15 个类别、20+ 例子）的可交互教学 Demo。

每个场景都有：

- 🔴 **漏洞版** — 攻击真实生效（在服务端 Route Handler 里真实执行）
- 🟢 **修复版** — 同一个请求加 `?mode=fixed`，攻击被拦截，一键对比

> ⚠️ **仅供安全学习与教学。** 所有漏洞写法仅存在于本演示项目的 vuln 分支中，请勿用于生产环境或未授权测试。

## 运行

```bash
npm install
npm run dev
# 打开 http://localhost:3000
```

要求 Node.js 20+（Next.js 16）。

## 22 个攻击手法

| # | 手法 | 攻击效果 |
|---|------|---------|
| 1 | IDOR 越权访问 | 改发票 id 看别人的账单 |
| 2 | RLS 缺失 | 匿名 key select 全表 profiles |
| 3 | 数据泄露 | `SELECT *` 把 passwordHash/ssn 发给客户端 |
| 4 | 信任客户端数据 | 请求体里加 `role=admin` 直接写库 |
| 5 | 支付篡改 | 改单价 1 元买耳机；负数数量倒赚差价 |
| 6 | Webhook 伪造 | 不验签，POST 一句 payment.succeeded 白拿货 |
| 7 | JWT 伪造 | `alg:none` + 自造 payload 变 admin |
| 8 | 限流缺失：OTP | 验证码无限次尝试（万 IP 并行爆破） |
| 9 | 限流缺失：昂贵服务 | 12 万条短信刷出 $42,000 账单 |
| 10 | 竞态条件 | 并发 10 个请求，余额读写互相覆盖 |
| 11 | SQL 注入 | `' OR '1'='1` 拖走全表（模拟） |
| 12 | 命令注入 | git clone 拼接 `; curl evil.com`（模拟） |
| 13 | 路径穿越 | `../lib/db.ts` 真实读到源码 |
| 14 | 存储型 XSS | 评论区一条评论全站执行 |
| 15 | 供应链攻击 | npm postinstall 偷 .env（模拟日志） |
| 16 | Prompt 注入 | 工单藏指令，邮箱经 markdown 图片外传 |
| 17 | CSRF | 恶意页面自动表单替你转账（见 `/evil`） |
| 18 | CORS 配置错误 | Origin 反射 + credentials，evil.com 可读响应 |
| 19 | 缓存泄露 | `Cache-Control: public` 把私有数据存进 CDN |
| 20 | 恶意文件上传 | SVG 夹带 `<script>`，打开即执行 |
| 21 | ReDoS | 嵌套量词正则被一条字符串卡死进程 |
| 22 | 时序攻击 | 响应时间差枚举有效用户名 |

## 项目结构

```
app/
  page.tsx              # 首页：22 张漏洞卡片
  demo/[slug]/page.tsx  # 通用演示页：攻击表单 + 🔴/🟢 对比
  evil/page.tsx         # CSRF 演示的"攻击者页面"
  api/[vuln]/route.ts   # 全部 22 个场景的 API（mode 参数切换漏洞/修复分支）
lib/
  vulns.tsx             # 场景注册表：标题/原理/修复要点/攻击逻辑
  db.ts                 # 内存数据库（重启即重置）
demo-files/             # 路径穿越演示的沙盒目录
```

## 技术栈

- Next.js 16 App Router（Route Handlers 做真实后端，无任何外部依赖）
- 所有状态在内存，重启即重置；每页有「重置演示数据」按钮
- TypeScript strict，`tsc --noEmit` 通过
